use std::{collections::VecDeque, mem::take};

use crate::WireError;

const MAX_AUTH_LINE: usize = 4096;
const MAX_AUTH_BUFFER: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthPhase {
    AwaitInitialNul,
    AwaitCommand,
    AwaitResponse,
    AwaitChallenge,
    Authenticated,
    BeginPending,
    Binary,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthAction {
    Send(Vec<u8>),
    ForwardBinary(Vec<u8>),
    Begin,
    UnixFdNegotiated(Vec<u8>),
    None,
}

#[derive(Clone, Copy)]
enum PendingServerReply {
    Authentication { mechanism_present: bool },
    ChallengeResponse,
    Cancellation,
    ClientError,
    UnixFdNegotiation,
}

pub struct AuthMachine {
    phase: AuthPhase,
    stable_phase: AuthPhase,
    buffer: Vec<u8>,
    pending_server_replies: VecDeque<PendingServerReply>,
    unix_fd_agreed: bool,
    unix_fd_requested: bool,
    reply_backlog: usize,
    maximum_line_bytes: usize,
    maximum_buffer_bytes: usize,
}

impl AuthMachine {
    pub fn new() -> Self {
        Self {
            phase: AuthPhase::AwaitInitialNul,
            stable_phase: AuthPhase::AwaitInitialNul,
            buffer: Vec::new(),
            pending_server_replies: VecDeque::new(),
            unix_fd_agreed: false,
            unix_fd_requested: false,
            reply_backlog: 0,
            maximum_line_bytes: MAX_AUTH_LINE,
            maximum_buffer_bytes: MAX_AUTH_BUFFER,
        }
    }

    pub fn with_limits(
        maximum_line_bytes: usize,
        maximum_buffer_bytes: usize,
    ) -> Result<Self, WireError> {
        let minimum_buffer_bytes = maximum_line_bytes
            .checked_add(2)
            .ok_or(WireError::BufferTooLarge)?;
        if maximum_line_bytes == 0 || maximum_buffer_bytes < minimum_buffer_bytes {
            return Err(WireError::BufferTooLarge);
        }
        Ok(Self {
            maximum_line_bytes,
            maximum_buffer_bytes,
            ..Self::new()
        })
    }

    pub fn phase(&self) -> AuthPhase {
        self.phase
    }

    /// Returns whether a client command is awaiting its backend reply.
    ///
    /// The gate opens when `receive_server` accepts the reply, before its bytes
    /// have necessarily been drained to the client.
    pub fn waiting_for_server_reply(&self) -> bool {
        !self.pending_server_replies.is_empty()
    }

    pub fn unix_fd_agreed(&self) -> bool {
        self.unix_fd_agreed
    }

    pub fn reply_started(&mut self, byte_count: usize) -> Result<(), WireError> {
        if matches!(self.phase, AuthPhase::Binary | AuthPhase::Failed) {
            return Err(WireError::InvalidState);
        }
        self.reply_backlog = self
            .reply_backlog
            .checked_add(byte_count)
            .filter(|size| *size <= self.maximum_buffer_bytes)
            .ok_or(WireError::BufferTooLarge)?;
        Ok(())
    }

    pub fn reply_drained(&mut self, byte_count: usize) -> Result<Option<AuthAction>, WireError> {
        self.reply_backlog = self
            .reply_backlog
            .checked_sub(byte_count)
            .ok_or(WireError::InvalidState)?;
        if self.phase == AuthPhase::BeginPending && self.reply_backlog == 0 {
            self.phase = AuthPhase::Binary;
            self.stable_phase = AuthPhase::Binary;
        }
        let action = if self.phase == AuthPhase::Binary && !self.buffer.is_empty() {
            Some(AuthAction::ForwardBinary(take(&mut self.buffer)))
        } else {
            None
        };
        Ok(action)
    }

    pub fn receive_client(&mut self, bytes: &[u8]) -> Result<Vec<AuthAction>, WireError> {
        if bytes.is_empty() {
            return Ok(vec![AuthAction::None]);
        }
        if self.phase == AuthPhase::Binary {
            return Ok(vec![AuthAction::ForwardBinary(bytes.to_vec())]);
        }
        if self.phase == AuthPhase::Failed {
            return Err(WireError::InvalidState);
        }
        if self.phase == AuthPhase::BeginPending {
            self.buffer
                .len()
                .checked_add(bytes.len())
                .filter(|size| *size <= self.maximum_buffer_bytes)
                .ok_or_else(|| self.fail(WireError::BufferTooLarge))?;
            self.buffer.extend_from_slice(bytes);
            return Ok(vec![AuthAction::None]);
        }
        self.buffer
            .len()
            .checked_add(bytes.len())
            .filter(|size| *size <= self.maximum_buffer_bytes)
            .ok_or_else(|| self.fail(WireError::BufferTooLarge))?;
        self.buffer.extend_from_slice(bytes);
        let mut actions = Vec::new();
        if self.phase == AuthPhase::AwaitInitialNul {
            if self.buffer.first() != Some(&0) {
                return Err(self.fail(WireError::InvalidCommand));
            }
            self.buffer.remove(0);
            self.phase = AuthPhase::AwaitCommand;
            self.stable_phase = AuthPhase::AwaitCommand;
            actions.push(AuthAction::Send(vec![0]));
        }
        while let Some(end) = find_crlf(&self.buffer) {
            if end > self.maximum_line_bytes {
                return Err(self.fail(WireError::LineTooLong));
            }
            let line = self.buffer.drain(..end + 2).collect::<Vec<_>>();
            let command = parse_client_line(&line[..end]).map_err(|error| self.fail(error))?;
            let has_pending_reply = !self.pending_server_replies.is_empty();
            match command.as_slice() {
                b"BEGIN"
                    if line == b"BEGIN\r\n"
                        && !has_pending_reply
                        && self.stable_phase == AuthPhase::Authenticated
                        && (!self.unix_fd_requested || self.unix_fd_agreed) =>
                {
                    self.phase = if self.reply_backlog == 0 {
                        AuthPhase::Binary
                    } else {
                        AuthPhase::BeginPending
                    };
                    self.stable_phase = self.phase;
                    actions.push(AuthAction::Begin);
                    break;
                }
                b"NEGOTIATE_UNIX_FD"
                    if line == b"NEGOTIATE_UNIX_FD\r\n"
                        && !has_pending_reply
                        && self.stable_phase == AuthPhase::Authenticated =>
                {
                    if self.unix_fd_requested {
                        return Err(self.fail(WireError::InvalidState));
                    }
                    self.unix_fd_requested = true;
                    self.pending_server_replies
                        .push_back(PendingServerReply::UnixFdNegotiation);
                    self.phase = AuthPhase::AwaitResponse;
                    actions.push(AuthAction::Send(line));
                }
                b"AUTH" if !has_pending_reply && self.stable_phase == AuthPhase::AwaitCommand => {
                    let mechanism_present = line
                        .strip_prefix(b"AUTH ")
                        .and_then(|arguments| arguments.strip_suffix(b"\r\n"))
                        .is_some_and(|arguments| {
                            arguments
                                .split(|byte| *byte == b' ')
                                .next()
                                .is_some_and(|mechanism| !mechanism.is_empty())
                        });
                    self.pending_server_replies
                        .push_back(PendingServerReply::Authentication { mechanism_present });
                    self.phase = AuthPhase::AwaitResponse;
                    actions.push(AuthAction::Send(line));
                }
                b"CANCEL"
                    if line == b"CANCEL\r\n"
                        && self.stable_phase != AuthPhase::AwaitInitialNul
                        && !matches!(
                            self.stable_phase,
                            AuthPhase::BeginPending | AuthPhase::Binary | AuthPhase::Failed
                        ) =>
                {
                    self.pending_server_replies
                        .push_back(PendingServerReply::Cancellation);
                    self.phase = AuthPhase::AwaitResponse;
                    actions.push(AuthAction::Send(line));
                }
                b"DATA" if !has_pending_reply && self.stable_phase == AuthPhase::AwaitChallenge => {
                    self.pending_server_replies
                        .push_back(PendingServerReply::ChallengeResponse);
                    self.phase = AuthPhase::AwaitResponse;
                    actions.push(AuthAction::Send(line));
                }
                b"ERROR"
                    if self.stable_phase != AuthPhase::AwaitInitialNul
                        && !matches!(
                            self.stable_phase,
                            AuthPhase::BeginPending | AuthPhase::Binary | AuthPhase::Failed
                        ) =>
                {
                    self.pending_server_replies
                        .push_back(PendingServerReply::ClientError);
                    self.phase = AuthPhase::AwaitResponse;
                    actions.push(AuthAction::Send(line));
                }
                _ => return Err(self.fail(WireError::InvalidState)),
            }
        }
        if self.buffer.len() > self.maximum_line_bytes.saturating_add(1) {
            return Err(self.fail(WireError::LineTooLong));
        }
        if self.phase == AuthPhase::Binary && !self.buffer.is_empty() {
            let remaining = take(&mut self.buffer);
            actions.push(AuthAction::ForwardBinary(remaining));
        }
        Ok(actions)
    }

    pub fn receive_server(&mut self, line: &[u8]) -> Result<AuthAction, WireError> {
        if !line.ends_with(b"\r\n") || line.len().saturating_sub(2) > self.maximum_line_bytes {
            return Err(self.fail(WireError::LineTooLong));
        }
        validate_ascii_line(&line[..line.len() - 2]).map_err(|error| self.fail(error))?;
        let command = &line[..line.len() - 2];
        let word = command
            .split(|byte| *byte == b' ')
            .next()
            .unwrap_or_default();
        let Some(pending) = self.pending_server_replies.front().copied() else {
            return Err(self.fail(WireError::InvalidState));
        };
        let (next_phase, action) = match (pending, word) {
            (
                PendingServerReply::Authentication {
                    mechanism_present: true,
                }
                | PendingServerReply::ChallengeResponse,
                b"OK",
            ) if valid_ok_reply(command) => {
                (AuthPhase::Authenticated, AuthAction::Send(line.to_vec()))
            }
            (
                PendingServerReply::Authentication {
                    mechanism_present: true,
                }
                | PendingServerReply::ChallengeResponse,
                b"DATA",
            ) => (AuthPhase::AwaitChallenge, AuthAction::Send(line.to_vec())),
            (
                PendingServerReply::Authentication { .. }
                | PendingServerReply::ChallengeResponse
                | PendingServerReply::Cancellation
                | PendingServerReply::ClientError,
                b"REJECTED",
            ) => {
                self.unix_fd_requested = false;
                self.unix_fd_agreed = false;
                (AuthPhase::AwaitCommand, AuthAction::Send(line.to_vec()))
            }
            (
                PendingServerReply::Authentication { .. } | PendingServerReply::ChallengeResponse,
                b"ERROR",
            ) => (self.stable_phase, AuthAction::Send(line.to_vec())),
            (PendingServerReply::UnixFdNegotiation, b"AGREE_UNIX_FD")
                if line == b"AGREE_UNIX_FD\r\n" =>
            {
                self.unix_fd_agreed = true;
                (
                    AuthPhase::Authenticated,
                    AuthAction::UnixFdNegotiated(line.to_vec()),
                )
            }
            (PendingServerReply::UnixFdNegotiation, b"ERROR") => {
                self.unix_fd_requested = false;
                (AuthPhase::Authenticated, AuthAction::Send(line.to_vec()))
            }
            _ => return Err(self.fail(WireError::InvalidState)),
        };
        self.pending_server_replies.pop_front();
        self.stable_phase = next_phase;
        self.phase = if self.pending_server_replies.is_empty() {
            next_phase
        } else {
            AuthPhase::AwaitResponse
        };
        self.reply_started(line.len())
            .map_err(|error| self.fail(error))?;
        Ok(action)
    }

    fn fail(&mut self, error: WireError) -> WireError {
        self.phase = AuthPhase::Failed;
        self.buffer.clear();
        error
    }
}

impl Default for AuthMachine {
    fn default() -> Self {
        Self::new()
    }
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|window| window == b"\r\n")
}

fn valid_ok_reply(command: &[u8]) -> bool {
    command
        .strip_prefix(b"OK ")
        .is_some_and(|guid| guid.len() == 32 && guid.iter().all(|byte| byte.is_ascii_hexdigit()))
}

fn parse_client_line(line: &[u8]) -> Result<Vec<u8>, WireError> {
    validate_ascii_line(line)?;
    let command_end = line
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(line.len());
    let command = &line[..command_end];
    if command.is_empty()
        || !command
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || *byte == b'_')
    {
        return Err(WireError::InvalidCommand);
    }
    Ok(command.to_vec())
}

fn validate_ascii_line(line: &[u8]) -> Result<(), WireError> {
    if line
        .iter()
        .any(|byte| !byte.is_ascii() || *byte < 0x20 || *byte == 0x7f)
    {
        return Err(WireError::InvalidAscii);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{AuthAction, AuthMachine, AuthPhase};

    #[test]
    fn accepts_unix_fd_agreement_without_arguments() {
        let mut machine = AuthMachine::new();
        assert_eq!(
            machine.receive_client(&[0]).unwrap(),
            vec![AuthAction::Send(vec![0])]
        );
        assert_eq!(
            machine
                .receive_client(b"AUTH EXTERNAL 31303030\r\n")
                .unwrap(),
            vec![AuthAction::Send(b"AUTH EXTERNAL 31303030\r\n".to_vec())]
        );
        let response = b"OK 0123456789abcdef0123456789abcdef\r\n";
        assert_eq!(
            machine.receive_server(response).unwrap(),
            AuthAction::Send(response.to_vec())
        );
        machine.reply_drained(response.len()).unwrap();
        assert_eq!(
            machine.receive_client(b"NEGOTIATE_UNIX_FD\r\n").unwrap(),
            vec![AuthAction::Send(b"NEGOTIATE_UNIX_FD\r\n".to_vec())]
        );
        assert_eq!(
            machine.receive_server(b"AGREE_UNIX_FD\r\n").unwrap(),
            AuthAction::UnixFdNegotiated(b"AGREE_UNIX_FD\r\n".to_vec())
        );
        assert!(machine.unix_fd_agreed());
    }

    #[test]
    fn reports_when_a_client_command_is_waiting_for_its_server_reply() {
        let mut machine = AuthMachine::new();
        assert!(!machine.waiting_for_server_reply());

        machine.receive_client(&[0]).unwrap();
        assert!(!machine.waiting_for_server_reply());
        machine
            .receive_client(b"AUTH EXTERNAL 31303030\r\n")
            .unwrap();
        assert!(machine.waiting_for_server_reply());

        let auth_reply = b"OK 0123456789abcdef0123456789abcdef\r\n";
        machine.receive_server(auth_reply).unwrap();
        assert!(!machine.waiting_for_server_reply());
        machine.reply_drained(auth_reply.len()).unwrap();

        machine.receive_client(b"NEGOTIATE_UNIX_FD\r\n").unwrap();
        assert!(machine.waiting_for_server_reply());
        machine.receive_server(b"AGREE_UNIX_FD\r\n").unwrap();
        assert!(!machine.waiting_for_server_reply());
    }

    #[test]
    fn rejects_ok_without_a_guid_and_replies_for_another_command() {
        let mut malformed = AuthMachine::new();
        malformed.receive_client(&[0]).unwrap();
        malformed
            .receive_client(b"AUTH EXTERNAL 31303030\r\n")
            .unwrap();
        assert!(malformed.receive_server(b"OK\r\n").is_err());

        let mut mismatched = AuthMachine::new();
        mismatched.receive_client(&[0]).unwrap();
        mismatched
            .receive_client(b"AUTH EXTERNAL 31303030\r\n")
            .unwrap();
        assert!(mismatched.receive_server(b"AGREE_UNIX_FD\r\n").is_err());
    }

    #[test]
    fn empty_auth_cannot_be_completed_by_ok_or_data() {
        let mut accepted = AuthMachine::new();
        accepted.receive_client(&[0]).unwrap();
        accepted.receive_client(b"AUTH\r\n").unwrap();
        assert!(
            accepted
                .receive_server(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .is_err()
        );

        let mut challenged = AuthMachine::new();
        challenged.receive_client(&[0]).unwrap();
        challenged.receive_client(b"AUTH\r\n").unwrap();
        assert!(challenged.receive_server(b"DATA\r\n").is_err());

        let mut rejected = AuthMachine::new();
        rejected.receive_client(&[0]).unwrap();
        rejected.receive_client(b"AUTH\r\n").unwrap();
        assert_eq!(
            rejected.receive_server(b"REJECTED EXTERNAL\r\n").unwrap(),
            AuthAction::Send(b"REJECTED EXTERNAL\r\n".to_vec())
        );
        assert_eq!(rejected.phase(), AuthPhase::AwaitCommand);
    }

    #[test]
    fn accepts_cancel_before_authentication_and_after_authentication() {
        let mut machine = AuthMachine::new();
        machine.receive_client(&[0]).unwrap();
        machine.receive_client(b"CANCEL\r\n").unwrap();
        machine.receive_server(b"REJECTED EXTERNAL\r\n").unwrap();
        assert_eq!(machine.phase(), AuthPhase::AwaitCommand);

        machine
            .receive_client(b"AUTH EXTERNAL 31303030\r\n")
            .unwrap();
        let response = b"OK 0123456789abcdef0123456789abcdef\r\n";
        machine.receive_server(response).unwrap();
        machine.reply_drained(response.len()).unwrap();
        machine.receive_client(b"CANCEL\r\n").unwrap();
        machine.receive_server(b"REJECTED\r\n").unwrap();
        assert_eq!(machine.phase(), AuthPhase::AwaitCommand);
    }

    #[test]
    fn relays_client_error_and_requires_rejected_response() {
        let mut machine = AuthMachine::new();
        machine.receive_client(&[0]).unwrap();
        assert_eq!(
            machine.receive_client(b"ERROR unsupported\r\n").unwrap(),
            vec![AuthAction::Send(b"ERROR unsupported\r\n".to_vec())]
        );
        assert_eq!(
            machine.receive_server(b"REJECTED\r\n").unwrap(),
            AuthAction::Send(b"REJECTED\r\n".to_vec())
        );
        assert_eq!(machine.phase(), AuthPhase::AwaitCommand);
    }

    #[test]
    fn rejects_error_responses_to_cancel_and_client_error() {
        for command in [b"CANCEL\r\n".as_slice(), b"ERROR unsupported\r\n"] {
            let mut machine = AuthMachine::new();
            machine.receive_client(&[0]).unwrap();
            machine.receive_client(command).unwrap();

            assert!(
                machine
                    .receive_server(b"ERROR invalid response\r\n")
                    .is_err()
            );
            assert_eq!(machine.phase(), AuthPhase::Failed);
        }
    }

    #[test]
    fn accepts_a_client_auth_line_at_the_configured_body_limit() {
        let mut machine = AuthMachine::with_limits(4, 6).unwrap();
        machine.receive_client(&[0]).unwrap();
        machine.receive_client(b"AUTH\r").unwrap();

        assert_eq!(
            machine.receive_client(b"\n").unwrap(),
            vec![AuthAction::Send(b"AUTH\r\n".to_vec())]
        );
    }

    #[test]
    fn accepts_server_auth_lines_at_the_limit_and_rejects_overflowing_limits() {
        let mut machine = AuthMachine::with_limits(8, 10).unwrap();
        machine.receive_client(&[0]).unwrap();
        machine.receive_client(b"AUTH\r\n").unwrap();

        assert_eq!(
            machine.receive_server(b"REJECTED\r\n").unwrap(),
            AuthAction::Send(b"REJECTED\r\n".to_vec())
        );
        assert!(AuthMachine::with_limits(usize::MAX, usize::MAX).is_err());
    }
}
