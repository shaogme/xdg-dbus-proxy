use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use dbus_wire::{Header, MessageKind};

use crate::{SerialMap, SerialMapError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplyStateError {
    SerialMap(SerialMapError),
    InvalidDeadline,
    InvalidReply,
    UnknownReply,
    Expired,
    UnexpectedBackend,
    UnexpectedSender,
    UnexpectedDestination,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedReply {
    pub client_serial: u32,
    pub kind: MessageKind,
    pub reply_sender_alias: Option<String>,
    pub forward_reply_destination: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExpectedSender {
    Absent,
    Exact(String),
    OwnerOf { name: String, owner: Option<String> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExpectedDestination {
    Any,
    Exact(Option<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplyExpectation {
    backend: String,
    expected_sender: ExpectedSender,
    expected_destination: ExpectedDestination,
    reply_sender_alias: Option<String>,
    forward_reply_destination: Option<String>,
    request_kind: MessageKind,
}

impl ReplyExpectation {
    pub fn method_call(
        backend: impl Into<String>,
        expected_sender: ExpectedSender,
        expected_destination: ExpectedDestination,
        reply_sender_alias: Option<String>,
    ) -> Self {
        Self {
            backend: backend.into(),
            expected_sender,
            expected_destination,
            reply_sender_alias,
            forward_reply_destination: None,
            request_kind: MessageKind::MethodCall,
        }
    }

    pub fn with_forward_reply_destination(mut self, destination: impl Into<String>) -> Self {
        self.forward_reply_destination = Some(destination.into());
        self
    }
}

#[derive(Clone, Debug)]
struct PendingReply {
    original_serial: u32,
    mapped_serial: u32,
    backend: String,
    expected_sender: ExpectedSender,
    expected_destination: ExpectedDestination,
    reply_sender_alias: Option<String>,
    forward_reply_destination: Option<String>,
    request_kind: MessageKind,
    deadline: Instant,
}

#[derive(Clone, Debug)]
pub struct ReplyState {
    serials: SerialMap,
    pending: HashMap<u32, PendingReply>,
    timeout: Duration,
}

impl ReplyState {
    pub fn new(maximum_pending: usize, timeout: Duration) -> Result<Self, ReplyStateError> {
        if timeout.is_zero() {
            return Err(ReplyStateError::InvalidDeadline);
        }
        let serials = SerialMap::new(maximum_pending).map_err(ReplyStateError::SerialMap)?;
        Ok(Self {
            serials,
            pending: HashMap::new(),
            timeout,
        })
    }

    pub fn register_call(
        &mut self,
        client_serial: u32,
        expectation: ReplyExpectation,
        now: Instant,
    ) -> Result<u32, ReplyStateError> {
        let deadline = now
            .checked_add(self.timeout)
            .ok_or(ReplyStateError::InvalidDeadline)?;
        self.register_call_with_deadline(client_serial, expectation, deadline)
    }

    pub fn register_call_with_deadline(
        &mut self,
        client_serial: u32,
        expectation: ReplyExpectation,
        deadline: Instant,
    ) -> Result<u32, ReplyStateError> {
        let backend_serial = self
            .serials
            .allocate(client_serial)
            .map_err(ReplyStateError::SerialMap)?;
        self.pending.insert(
            backend_serial,
            PendingReply {
                original_serial: client_serial,
                mapped_serial: backend_serial,
                backend: expectation.backend,
                expected_sender: expectation.expected_sender,
                expected_destination: expectation.expected_destination,
                reply_sender_alias: expectation.reply_sender_alias,
                forward_reply_destination: expectation.forward_reply_destination,
                request_kind: expectation.request_kind,
                deadline,
            },
        );
        Ok(backend_serial)
    }

    pub fn allocate_transient_serial(&mut self) -> Result<u32, ReplyStateError> {
        self.serials
            .allocate_transient_serial()
            .map_err(ReplyStateError::SerialMap)
    }

    pub fn accept_reply(
        &mut self,
        backend: &str,
        header: &Header,
        now: Instant,
        resolve_owner: impl FnOnce(&str) -> Option<String>,
    ) -> Result<AcceptedReply, ReplyStateError> {
        if !matches!(
            header.kind(),
            MessageKind::MethodReturn | MessageKind::Error
        ) {
            return Err(ReplyStateError::InvalidReply);
        }
        let backend_serial = header.reply_serial().ok_or(ReplyStateError::InvalidReply)?;
        let pending = self
            .pending
            .get(&backend_serial)
            .ok_or(ReplyStateError::UnknownReply)?;
        if pending.mapped_serial != backend_serial
            || self.serials.client_serial(backend_serial) != Some(pending.original_serial)
            || pending.request_kind != MessageKind::MethodCall
        {
            return Err(ReplyStateError::UnknownReply);
        }
        if pending.backend != backend {
            return Err(ReplyStateError::UnexpectedBackend);
        }
        if pending.deadline <= now {
            self.pending.remove(&backend_serial);
            self.serials.abandon(backend_serial);
            return Err(ReplyStateError::Expired);
        }
        let sender_matches = match &pending.expected_sender {
            ExpectedSender::Absent => header.sender().is_none(),
            ExpectedSender::Exact(sender) => header.sender() == Some(sender),
            ExpectedSender::OwnerOf { name, owner } => match owner.as_deref() {
                Some(owner) => header.sender() == Some(owner),
                None => {
                    header.sender() == Some(name.as_str())
                        || resolve_owner(name)
                            .as_deref()
                            .is_some_and(|owner| header.sender() == Some(owner))
                }
            },
        };
        if !sender_matches {
            return Err(ReplyStateError::UnexpectedSender);
        }
        let destination_matches = match &pending.expected_destination {
            ExpectedDestination::Any => true,
            ExpectedDestination::Exact(destination) => {
                header.destination() == destination.as_deref()
            }
        };
        if !destination_matches {
            return Err(ReplyStateError::UnexpectedDestination);
        }
        let reply_sender_alias = pending.reply_sender_alias.clone();
        let forward_reply_destination = pending.forward_reply_destination.clone();
        self.pending.remove(&backend_serial);
        let client_serial = self
            .serials
            .complete(backend_serial)
            .map_err(ReplyStateError::SerialMap)?;
        Ok(AcceptedReply {
            client_serial,
            kind: header.kind(),
            reply_sender_alias,
            forward_reply_destination,
        })
    }

    pub fn expire(&mut self, now: Instant) -> Vec<u32> {
        self.expire_entries(now)
            .into_iter()
            .map(|(_, client_serial)| client_serial)
            .collect()
    }

    pub fn expire_backend_serials(&mut self, now: Instant) -> Vec<u32> {
        self.expire_entries(now)
            .into_iter()
            .map(|(backend_serial, _)| backend_serial)
            .collect()
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }

    fn expire_entries(&mut self, now: Instant) -> Vec<(u32, u32)> {
        let expired = self
            .pending
            .iter()
            .filter_map(|(serial, pending)| (pending.deadline <= now).then_some(*serial))
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|serial| {
                self.pending.remove(&serial)?;
                self.serials.abandon(serial).map(|client| (serial, client))
            })
            .collect()
    }

    pub fn cancel_all(&mut self) -> Vec<u32> {
        let client_serials = self
            .pending
            .keys()
            .filter_map(|backend_serial| self.serials.client_serial(*backend_serial))
            .collect();
        for backend_serial in self.pending.keys().copied().collect::<Vec<_>>() {
            self.serials.abandon(backend_serial);
        }
        self.pending.clear();
        client_serials
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use dbus_wire::{ByteOrder, Frame, MessageBuilder, MessageKind};

    use super::{
        ExpectedDestination, ExpectedSender, ReplyExpectation, ReplyState, ReplyStateError,
    };

    #[test]
    fn reply_uses_the_bound_owner_and_alias_and_wrong_sources_do_not_consume_it() {
        let now = Instant::now();
        let mut replies = ReplyState::new(4, Duration::from_secs(1)).unwrap();
        let mapped_serial = replies
            .register_call(
                37,
                ReplyExpectation::method_call(
                    "host",
                    ExpectedSender::OwnerOf {
                        name: String::from("org.example.Service"),
                        owner: Some(String::from(":1.7")),
                    },
                    ExpectedDestination::Exact(Some(String::from(":1.8"))),
                    Some(String::from("org.example.VisibleService")),
                ),
                now,
            )
            .unwrap();
        assert_eq!(replies.next_deadline(), Some(now + Duration::from_secs(1)));

        let wrong_backend = reply(mapped_serial, Some(":1.7"), Some(":1.8"));
        assert_eq!(
            replies.accept_reply("container", wrong_backend.header(), now, |_| None),
            Err(ReplyStateError::UnexpectedBackend)
        );

        let wrong_sender = reply(mapped_serial, Some(":1.99"), Some(":1.8"));
        assert_eq!(
            replies.accept_reply("host", wrong_sender.header(), now, |_| {
                Some(String::from(":1.99"))
            }),
            Err(ReplyStateError::UnexpectedSender)
        );

        let well_known_sender = reply(mapped_serial, Some("org.example.Service"), Some(":1.8"));
        assert_eq!(
            replies.accept_reply("host", well_known_sender.header(), now, |_| None),
            Err(ReplyStateError::UnexpectedSender)
        );

        let wrong_destination = reply(mapped_serial, Some(":1.7"), Some(":1.9"));
        assert_eq!(
            replies.accept_reply("host", wrong_destination.header(), now, |_| None),
            Err(ReplyStateError::UnexpectedDestination)
        );
        assert_eq!(replies.pending_len(), 1);

        let valid = reply(mapped_serial, Some(":1.7"), Some(":1.8"));
        let accepted = replies
            .accept_reply("host", valid.header(), now, |_| Some(String::from(":1.99")))
            .unwrap();
        assert_eq!(accepted.client_serial, 37);
        assert_eq!(
            accepted.reply_sender_alias.as_deref(),
            Some("org.example.VisibleService")
        );
        assert_eq!(replies.pending_len(), 0);
        assert_eq!(replies.next_deadline(), None);
        assert_eq!(
            replies.accept_reply("host", valid.header(), now, |_| None),
            Err(ReplyStateError::UnknownReply)
        );
    }

    #[test]
    fn reply_allows_the_owner_created_by_name_activation() {
        let now = Instant::now();
        let mut replies = ReplyState::new(2, Duration::from_secs(1)).unwrap();
        let mapped_serial = replies
            .register_call(
                52,
                ReplyExpectation::method_call(
                    "host",
                    ExpectedSender::OwnerOf {
                        name: String::from("org.example.Activated"),
                        owner: None,
                    },
                    ExpectedDestination::Any,
                    None,
                ),
                now,
            )
            .unwrap();
        let activated_reply = reply(mapped_serial, Some(":1.77"), None);
        let accepted = replies
            .accept_reply("host", activated_reply.header(), now, |_| {
                Some(String::from(":1.77"))
            })
            .unwrap();
        assert_eq!(accepted.client_serial, 52);
    }

    fn reply(serial: u32, sender: Option<&str>, destination: Option<&str>) -> Frame {
        let mut builder = MessageBuilder::new(MessageKind::MethodReturn, 81, ByteOrder::Little)
            .reply_serial(serial);
        if let Some(sender) = sender {
            builder = builder.sender(sender);
        }
        if let Some(destination) = destination {
            builder = builder.destination(destination);
        }
        Frame::parse(builder.build().unwrap(), 1024).unwrap()
    }
}
