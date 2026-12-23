use std::{
    io::{Error, ErrorKind, Result},
    os::fd::AsFd,
};

use dbus_wire::{AuthAction, AuthMachine, AuthPhase, WireError};
use libc::geteuid;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::UnixStream,
    select,
    time::timeout,
};

use crate::{
    ancillary::{AncillaryReader, AncillaryWriter, PeerCredentials},
    pump::{OpaquePump, PumpLimits},
};

pub struct AuthenticatedPump;

pub struct AuthenticatedStreams {
    client: UnixStream,
    backend: UnixStream,
    limits: PumpLimits,
}

pub struct AuthenticatedParts {
    pub client: UnixStream,
    pub backend: UnixStream,
    pub limits: PumpLimits,
}

struct RelayResult {
    client: UnixStream,
    backend: UnixStream,
    unix_fds_negotiated: bool,
}

impl AuthenticatedStreams {
    pub fn into_parts(self) -> AuthenticatedParts {
        AuthenticatedParts {
            client: self.client,
            backend: self.backend,
            limits: self.limits,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthIdentity {
    Proxy,
    Peer,
}

impl AuthenticatedPump {
    pub async fn run(client: UnixStream, backend: UnixStream, limits: PumpLimits) -> Result<()> {
        Self::run_with_identity(client, backend, limits, AuthIdentity::Proxy).await
    }

    pub async fn run_with_identity(
        client: UnixStream,
        backend: UnixStream,
        limits: PumpLimits,
        identity: AuthIdentity,
    ) -> Result<()> {
        let authenticated = Self::authenticate(client, backend, limits, identity).await?;
        let parts = authenticated.into_parts();
        OpaquePump::run(parts.client, parts.backend, parts.limits).await
    }

    pub async fn authenticate(
        client: UnixStream,
        backend: UnixStream,
        limits: PumpLimits,
        identity: AuthIdentity,
    ) -> Result<AuthenticatedStreams> {
        let relay = timeout(
            limits.authentication_timeout(),
            relay_authentication(client, backend, &limits, identity),
        )
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "D-Bus authentication timed out"))??;
        if relay.unix_fds_negotiated && !limits.unix_fds_negotiated() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "Unix FD negotiation is disabled for this connection",
            ));
        }
        let limits = limits.with_negotiated_unix_fds(relay.unix_fds_negotiated);
        Ok(AuthenticatedStreams {
            client: relay.client,
            backend: relay.backend,
            limits,
        })
    }

    pub async fn authenticate_backend(
        mut backend: UnixStream,
        limits: PumpLimits,
        identity: AuthIdentity,
        peer_credentials: Option<PeerCredentials>,
    ) -> Result<(UnixStream, PumpLimits)> {
        let unix_fds_negotiated = timeout(
            limits.authentication_timeout(),
            authenticate_backend_inner(&mut backend, &limits, identity, peer_credentials),
        )
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "backend authentication timed out"))??;
        let agreed_limits = limits.with_negotiated_unix_fds(unix_fds_negotiated);
        Ok((backend, agreed_limits))
    }

    pub(super) async fn read_auth_line(
        stream: &mut UnixStream,
        maximum_line_bytes: usize,
    ) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            line.push(byte[0]);
            if line.len() > maximum_line_bytes.saturating_add(2) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "backend authentication line is too long",
                ));
            }
            if line.ends_with(b"\r\n") {
                return Ok(line);
            }
        }
    }

    pub(super) fn encode_external_identity(user_id: u32) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";

        let decimal = user_id.to_string();
        let mut encoded = String::with_capacity(decimal.len() * 2);
        for byte in decimal.bytes() {
            encoded.push(HEX[usize::from(byte >> 4)] as char);
            encoded.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        encoded
    }
}

async fn authenticate_backend_inner(
    backend: &mut UnixStream,
    limits: &PumpLimits,
    identity: AuthIdentity,
    peer_credentials: Option<PeerCredentials>,
) -> Result<bool> {
    let credentials = match identity {
        AuthIdentity::Proxy => None,
        AuthIdentity::Peer => Some(peer_credentials.ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "peer authentication requires accepted client credentials",
            )
        })?),
    };
    #[cfg(target_os = "linux")]
    let user_id = credentials.map_or_else(|| unsafe { geteuid() }, PeerCredentials::uid);
    #[cfg(not(target_os = "linux"))]
    let user_id = {
        if identity == AuthIdentity::Peer {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "peer credentials cannot be relayed on this platform",
            ));
        }
        unsafe { geteuid() }
    };
    let mut machine =
        AuthMachine::with_limits(limits.max_auth_line_bytes(), limits.max_auth_buffer_bytes())
            .map_err(wire_error)?;
    machine.receive_client(&[0]).map_err(wire_error)?;
    send_auth_bytes(backend, &[0], credentials).await?;
    let auth = format!(
        "AUTH EXTERNAL {}\r\n",
        AuthenticatedPump::encode_external_identity(user_id)
    );
    machine
        .receive_client(auth.as_bytes())
        .map_err(wire_error)?;
    backend.write_all(auth.as_bytes()).await?;
    let reply = AuthenticatedPump::read_auth_line(backend, limits.max_auth_line_bytes()).await?;
    machine.receive_server(&reply).map_err(wire_error)?;
    machine.reply_drained(reply.len()).map_err(wire_error)?;
    if machine.phase() != AuthPhase::Authenticated {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "backend rejected EXTERNAL authentication",
        ));
    }
    if limits.unix_fds_negotiated() {
        machine
            .receive_client(b"NEGOTIATE_UNIX_FD\r\n")
            .map_err(wire_error)?;
        backend.write_all(b"NEGOTIATE_UNIX_FD\r\n").await?;
        let reply =
            AuthenticatedPump::read_auth_line(backend, limits.max_auth_line_bytes()).await?;
        machine.receive_server(&reply).map_err(wire_error)?;
        machine.reply_drained(reply.len()).map_err(wire_error)?;
    }
    machine.receive_client(b"BEGIN\r\n").map_err(wire_error)?;
    backend.write_all(b"BEGIN\r\n").await?;
    if machine.phase() != AuthPhase::Binary {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "backend authentication did not enter binary mode",
        ));
    }
    Ok(machine.unix_fd_agreed())
}

async fn relay_authentication(
    mut client: UnixStream,
    mut backend: UnixStream,
    limits: &PumpLimits,
    identity: AuthIdentity,
) -> Result<RelayResult> {
    let client_reader = AncillaryReader::new(limits.max_fds());
    let backend_reader = AncillaryReader::new(limits.max_fds());
    let mut peer_credentials = match identity {
        AuthIdentity::Proxy => None,
        AuthIdentity::Peer => Some(PeerCredentials::read(client.as_fd())?),
    };
    let peer_identity_uid = peer_credentials.map(PeerCredentials::uid);
    let peer_identity_required = identity == AuthIdentity::Peer;
    let mut initial_marker_pending = true;
    let mut machine =
        AuthMachine::with_limits(limits.max_auth_line_bytes(), limits.max_auth_buffer_bytes())
            .map_err(wire_error)?;
    let mut backend_line = Vec::new();

    loop {
        if machine.phase() == AuthPhase::Binary {
            return Ok(RelayResult {
                client,
                backend,
                unix_fds_negotiated: machine.unix_fd_agreed(),
            });
        }

        select! {
            result = receive_control_byte(&client, &client_reader), if !machine.waiting_for_server_reply() => {
                let (byte, descriptors) = result?;
                if descriptors {
                    return Err(Error::new(ErrorKind::InvalidData, "received descriptors during client authentication"));
                }
                let Some(byte) = byte else {
                    return Err(Error::new(ErrorKind::UnexpectedEof, "client closed during authentication"));
                };
                for action in machine.receive_client(&[byte]).map_err(wire_error)? {
                    match action {
                        AuthAction::Send(bytes) => {
                            let is_initial_marker = initial_marker_pending;
                            let credentials = if initial_marker_pending {
                                initial_marker_pending = false;
                                if bytes.as_slice() != [0] {
                                    return Err(Error::new(
                                        ErrorKind::InvalidData,
                                        "authentication did not begin with the NUL marker",
                                    ));
                                }
                                if peer_identity_required {
                                    Some(peer_credentials.take().ok_or_else(|| {
                                        Error::new(
                                            ErrorKind::InvalidData,
                                            "peer credentials are unavailable",
                                        )
                                    })?)
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            let forwarded_bytes = if peer_identity_required && !is_initial_marker {
                                let user_id = peer_identity_uid.ok_or_else(|| {
                                    Error::new(
                                        ErrorKind::InvalidData,
                                        "peer credentials are unavailable",
                                    )
                                })?;
                                bind_peer_auth_identity(&bytes, user_id)?
                            } else {
                                bytes
                            };
                            send_auth_bytes(&mut backend, &forwarded_bytes, credentials).await?;
                        }
                        AuthAction::Begin => backend.write_all(b"BEGIN\r\n").await?,
                        AuthAction::ForwardBinary(_) => {
                            return Err(Error::new(ErrorKind::InvalidData, "binary data crossed the authentication relay boundary"));
                        }
                        AuthAction::UnixFdNegotiated(_) => {
                            return Err(Error::new(ErrorKind::InvalidData, "unexpected client-side FD negotiation reply"));
                        }
                        AuthAction::None => {}
                    }
                }
            }
            result = receive_control_byte(&backend, &backend_reader) => {
                let (byte, descriptors) = result?;
                if descriptors {
                    return Err(Error::new(ErrorKind::InvalidData, "received descriptors during backend authentication"));
                }
                let Some(byte) = byte else {
                    return Err(Error::new(ErrorKind::UnexpectedEof, "backend closed during authentication"));
                };
                backend_line.push(byte);
                if backend_line.len() > limits.max_auth_line_bytes().saturating_add(2) {
                    return Err(Error::new(ErrorKind::InvalidData, "backend authentication line is too long"));
                }
                if backend_line.ends_with(b"\r\n") {
                    let action = machine.receive_server(&backend_line).map_err(wire_error)?;
                    match action {
                        AuthAction::Send(bytes) | AuthAction::UnixFdNegotiated(bytes) => {
                            client.write_all(&bytes).await?;
                        }
                        AuthAction::Begin | AuthAction::ForwardBinary(_) | AuthAction::None => {
                            return Err(Error::new(ErrorKind::InvalidData, "unexpected backend authentication action"));
                        }
                    }
                    if let Some(AuthAction::ForwardBinary(_)) = machine
                        .reply_drained(backend_line.len())
                        .map_err(wire_error)?
                    {
                        return Err(Error::new(ErrorKind::InvalidData, "binary data crossed the authentication relay boundary"));
                    }
                    backend_line.clear();
                }
            }
        }
    }
}

fn bind_peer_auth_identity(bytes: &[u8], user_id: u32) -> Result<Vec<u8>> {
    let line = bytes.strip_suffix(b"\r\n").ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidData,
            "peer authentication command is not CRLF terminated",
        )
    })?;
    if line == b"AUTH" {
        return Ok(bytes.to_vec());
    }
    if let Some(arguments) = line.strip_prefix(b"AUTH ") {
        let mechanism = arguments
            .split(|byte| *byte == b' ')
            .next()
            .unwrap_or_default();
        if mechanism != b"EXTERNAL" {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "peer authentication only permits the EXTERNAL mechanism",
            ));
        }
        return Ok(format!(
            "AUTH EXTERNAL {}\r\n",
            AuthenticatedPump::encode_external_identity(user_id)
        )
        .into_bytes());
    }
    let command = line.split(|byte| *byte == b' ').next().unwrap_or_default();
    if command == b"DATA" {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "peer EXTERNAL authentication does not permit challenge responses",
        ));
    }
    Ok(bytes.to_vec())
}

async fn send_auth_bytes(
    stream: &mut UnixStream,
    bytes: &[u8],
    credentials: Option<PeerCredentials>,
) -> Result<()> {
    let Some(credentials) = credentials else {
        stream.writable().await?;
        stream.write_all(bytes).await?;
        return Ok(());
    };
    let mut writer =
        AncillaryWriter::with_peer_credentials(bytes.to_vec(), Vec::new(), credentials);
    while !writer.is_complete() {
        stream.writable().await?;
        match stream.try_io(Interest::WRITABLE, || writer.try_send(stream.as_fd())) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn receive_control_byte(
    stream: &UnixStream,
    reader: &AncillaryReader,
) -> Result<(Option<u8>, bool)> {
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || {
            reader.receive_limited(stream.as_fd(), 0, 1)
        }) {
            Ok((chunk, descriptors)) => {
                let has_descriptors = descriptors.is_some();
                return Ok((chunk.bytes().first().copied(), has_descriptors));
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

fn wire_error(error: WireError) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("invalid D-Bus authentication exchange: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Error, ErrorKind, Result},
        mem::{size_of_val, zeroed},
        os::fd::AsRawFd,
        ptr,
        time::Duration,
    };

    use dbus_wire::Frame;
    use libc::{
        CMSG_DATA, CMSG_FIRSTHDR, MSG_DONTWAIT, SO_PASSCRED, SOL_SOCKET, getegid, geteuid, getpid,
        iovec, msghdr, recvmsg, setsockopt,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, Interest},
        net::UnixStream,
        spawn,
        time::timeout,
    };

    use super::{AuthIdentity, AuthenticatedPump};
    use crate::{ancillary::PeerCredentials, pump::PumpLimits};

    #[cfg(target_os = "linux")]
    use libc::{SCM_CREDENTIALS, socklen_t, ucred};

    #[tokio::test]
    async fn auth_without_unix_fd_negotiation_enters_opaque_forwarding() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 4, 1024, true).unwrap();
        let pump = spawn(AuthenticatedPump::run_with_identity(
            client,
            backend,
            limits,
            AuthIdentity::Proxy,
        ));

        client_peer
            .write_all(b"\0AUTH EXTERNAL 30\r\n")
            .await
            .unwrap();
        let mut forwarded_auth = [0; 19];
        timeout(
            Duration::from_secs(2),
            bus_peer.read_exact(&mut forwarded_auth),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&forwarded_auth, b"\0AUTH EXTERNAL 30\r\n");
        bus_peer
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .await
            .unwrap();
        let mut auth_reply = [0; 37];
        timeout(
            Duration::from_secs(2),
            client_peer.read_exact(&mut auth_reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&auth_reply, b"OK 0123456789abcdef0123456789abcdef\r\n");
        client_peer.write_all(b"BEGIN\r\n").await.unwrap();
        let mut begin = [0; 7];
        timeout(Duration::from_secs(2), bus_peer.read_exact(&mut begin))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&begin, b"BEGIN\r\n");

        let frame = [b'l', 9, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        Frame::parse(frame.to_vec(), 1024).unwrap();
        client_peer.write_all(&frame).await.unwrap();
        let mut forwarded = vec![0; frame.len()];
        timeout(Duration::from_secs(2), bus_peer.read_exact(&mut forwarded))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(forwarded, frame);

        drop(client_peer);
        drop(bus_peer);
        pump.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn client_can_pipeline_commands_through_unix_fd_agreement() {
        assert_pipelined_authentication(b"AGREE_UNIX_FD\r\n", true).await;
    }

    #[tokio::test]
    async fn client_can_pipeline_begin_after_unix_fd_negotiation_error() {
        assert_pipelined_authentication(b"ERROR unsupported\r\n", false).await;
    }

    async fn assert_pipelined_authentication(
        fd_reply: &'static [u8],
        expected_fd_negotiated: bool,
    ) {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 4, 1024, true).unwrap();
        let authentication = spawn(AuthenticatedPump::authenticate(
            client,
            backend,
            limits,
            AuthIdentity::Proxy,
        ));

        client_peer
            .write_all(b"\0AUTH EXTERNAL 30\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n")
            .await
            .unwrap();

        let mut marker = [0; 1];
        timeout(Duration::from_secs(2), bus_peer.read_exact(&mut marker))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marker, [0]);
        let auth = timeout(
            Duration::from_secs(2),
            AuthenticatedPump::read_auth_line(&mut bus_peer, 4096),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(auth, b"AUTH EXTERNAL 30\r\n");
        assert!(
            timeout(Duration::from_millis(50), bus_peer.read_u8())
                .await
                .is_err()
        );

        let auth_reply = b"OK 0123456789abcdef0123456789abcdef\r\n";
        bus_peer.write_all(auth_reply).await.unwrap();
        let relayed_auth_reply = timeout(
            Duration::from_secs(2),
            AuthenticatedPump::read_auth_line(&mut client_peer, 4096),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(relayed_auth_reply, auth_reply);

        let negotiation = timeout(
            Duration::from_secs(2),
            AuthenticatedPump::read_auth_line(&mut bus_peer, 4096),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(negotiation, b"NEGOTIATE_UNIX_FD\r\n");
        assert!(
            timeout(Duration::from_millis(50), bus_peer.read_u8())
                .await
                .is_err()
        );

        bus_peer.write_all(fd_reply).await.unwrap();
        let relayed_fd_reply = timeout(
            Duration::from_secs(2),
            AuthenticatedPump::read_auth_line(&mut client_peer, 4096),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(relayed_fd_reply, fd_reply);
        let begin = timeout(
            Duration::from_secs(2),
            AuthenticatedPump::read_auth_line(&mut bus_peer, 4096),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(begin, b"BEGIN\r\n");

        let authenticated = timeout(Duration::from_secs(2), authentication)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            authenticated.into_parts().limits.unix_fds_negotiated(),
            expected_fd_negotiated
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peer_authentication_rewrites_client_external_identity() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let pass_credentials = 1i32;
        assert_eq!(
            unsafe {
                setsockopt(
                    bus_peer.as_raw_fd(),
                    SOL_SOCKET,
                    SO_PASSCRED,
                    (&pass_credentials as *const i32).cast(),
                    size_of_val(&pass_credentials) as socklen_t,
                )
            },
            0
        );
        let limits = PumpLimits::new(1024, 4, 1024, false).unwrap();
        let pump = spawn(AuthenticatedPump::run_with_identity(
            client,
            backend,
            limits,
            AuthIdentity::Peer,
        ));

        client_peer
            .write_all(b"\0AUTH EXTERNAL 3939393939393939\r\n")
            .await
            .unwrap();
        bus_peer.readable().await.unwrap();
        let (marker, credentials) = bus_peer
            .try_io(Interest::READABLE, || receive_peer_credentials(&bus_peer))
            .unwrap();
        assert_eq!(marker, 0);
        assert_eq!(credentials.uid, unsafe { geteuid() });
        assert_eq!(credentials.gid, unsafe { getegid() });
        assert_eq!(credentials.pid, unsafe { getpid() });
        let expected_auth = format!(
            "AUTH EXTERNAL {}\r\n",
            AuthenticatedPump::encode_external_identity(unsafe { geteuid() })
        );
        let auth = AuthenticatedPump::read_auth_line(&mut bus_peer, 4096)
            .await
            .unwrap();
        assert_eq!(auth, expected_auth.as_bytes());

        bus_peer
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .await
            .unwrap();
        let mut reply = [0; 37];
        timeout(Duration::from_secs(2), client_peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        client_peer.write_all(b"BEGIN\r\n").await.unwrap();
        let mut begin = [0; 7];
        timeout(Duration::from_secs(2), bus_peer.read_exact(&mut begin))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&begin, b"BEGIN\r\n");

        drop(client_peer);
        drop(bus_peer);
        pump.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peer_authentication_rejects_other_sasl_mechanisms() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 4, 1024, false).unwrap();
        let pump = spawn(AuthenticatedPump::run_with_identity(
            client,
            backend,
            limits,
            AuthIdentity::Peer,
        ));

        client_peer
            .write_all(b"\0AUTH ANONYMOUS\r\n")
            .await
            .unwrap();
        let mut marker = [0; 1];
        bus_peer.read_exact(&mut marker).await.unwrap();
        assert_eq!(marker, [0]);
        let error = timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        let mut remaining = Vec::new();
        bus_peer.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peer_authentication_rejects_external_challenge_responses() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 4, 1024, false).unwrap();
        let pump = spawn(AuthenticatedPump::run_with_identity(
            client,
            backend,
            limits,
            AuthIdentity::Peer,
        ));

        client_peer
            .write_all(b"\0AUTH EXTERNAL 3939393939393939\r\n")
            .await
            .unwrap();
        let mut marker = [0; 1];
        bus_peer.read_exact(&mut marker).await.unwrap();
        assert_eq!(marker, [0]);
        let auth = AuthenticatedPump::read_auth_line(&mut bus_peer, 4096)
            .await
            .unwrap();
        assert!(auth.starts_with(b"AUTH EXTERNAL "));
        bus_peer.write_all(b"DATA challenge\r\n").await.unwrap();
        let challenge = AuthenticatedPump::read_auth_line(&mut client_peer, 4096)
            .await
            .unwrap();
        assert_eq!(challenge, b"DATA challenge\r\n");
        client_peer.write_all(b"DATA 3939\r\n").await.unwrap();

        let error = timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        let mut remaining = Vec::new();
        bus_peer.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
    }

    #[tokio::test]
    async fn backend_without_fd_support_completes_authentication_without_enabling_fds() {
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let backend_task = spawn(async move {
            let mut marker = [0; 1];
            backend_peer.read_exact(&mut marker).await.unwrap();
            assert_eq!(marker, [0]);
            let auth = AuthenticatedPump::read_auth_line(&mut backend_peer, 4096)
                .await
                .unwrap();
            assert!(auth.starts_with(b"AUTH EXTERNAL "));
            backend_peer
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let negotiation = AuthenticatedPump::read_auth_line(&mut backend_peer, 4096)
                .await
                .unwrap();
            assert_eq!(negotiation, b"NEGOTIATE_UNIX_FD\r\n");
            backend_peer
                .write_all(b"ERROR unsupported\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            backend_peer.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
        });
        let limits = PumpLimits::new(1024, 1, 1024, true).unwrap();
        let (backend, agreed_limits) =
            AuthenticatedPump::authenticate_backend(backend, limits, AuthIdentity::Proxy, None)
                .await
                .unwrap();
        assert!(!agreed_limits.unix_fds_negotiated());
        drop(backend);
        backend_task.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peer_authentication_relays_cross_uid_credentials_or_fails_closed() {
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let pass_credentials = 1i32;
        assert_eq!(
            unsafe {
                setsockopt(
                    bus_peer.as_raw_fd(),
                    SOL_SOCKET,
                    SO_PASSCRED,
                    (&pass_credentials as *const i32).cast(),
                    size_of_val(&pass_credentials) as socklen_t,
                )
            },
            0
        );
        let running_uid = unsafe { geteuid() };
        let running_gid = unsafe { getegid() };
        let cross_uid_is_permitted = running_uid == 0;
        let peer_uid = if cross_uid_is_permitted {
            65_534
        } else {
            running_uid.saturating_add(1)
        };
        let peer_gid = if cross_uid_is_permitted {
            65_534
        } else {
            running_gid
        };
        let credentials = PeerCredentials::for_test(unsafe { getpid() } as u32, peer_uid, peer_gid);
        let backend_task = spawn(async move {
            bus_peer.readable().await.unwrap();
            let (marker, received) = bus_peer
                .try_io(Interest::READABLE, || receive_peer_credentials(&bus_peer))
                .unwrap();
            assert_eq!(marker, 0);
            assert_eq!(received.uid, peer_uid);
            assert_eq!(received.gid, peer_gid);
            assert_eq!(received.pid, unsafe { getpid() });
            let expected_auth = format!(
                "AUTH EXTERNAL {}\r\n",
                AuthenticatedPump::encode_external_identity(peer_uid)
            );
            let auth = AuthenticatedPump::read_auth_line(&mut bus_peer, 4096)
                .await
                .unwrap();
            assert_eq!(auth, expected_auth.as_bytes());
            bus_peer
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            bus_peer.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
        });
        let limits = PumpLimits::new(1024, 4, 1024, false).unwrap();
        let result = AuthenticatedPump::authenticate_backend(
            backend,
            limits,
            AuthIdentity::Peer,
            Some(credentials),
        )
        .await;
        if cross_uid_is_permitted {
            let (backend, _) = result.unwrap();
            drop(backend);
            backend_task.await.unwrap();
        } else {
            match result {
                Err(error) => assert_eq!(
                    error.kind(),
                    ErrorKind::PermissionDenied,
                    "a proxy without permission to forward another UID must fail closed"
                ),
                Ok(_) => panic!("proxy forwarded a cross-UID credential without permission"),
            }
            backend_task.abort();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn peer_authentication_uses_the_relay_process_pid_for_scm_credentials() {
        let (backend, mut bus_peer) = UnixStream::pair().unwrap();
        let pass_credentials = 1i32;
        assert_eq!(
            unsafe {
                setsockopt(
                    bus_peer.as_raw_fd(),
                    SOL_SOCKET,
                    SO_PASSCRED,
                    (&pass_credentials as *const i32).cast(),
                    size_of_val(&pass_credentials) as socklen_t,
                )
            },
            0
        );
        let proxy_pid = unsafe { getpid() };
        let credentials = PeerCredentials::for_test(
            u32::try_from(proxy_pid).unwrap() + 1,
            unsafe { geteuid() },
            unsafe { getegid() },
        );
        let backend_task = spawn(async move {
            bus_peer.readable().await.unwrap();
            let (marker, received) = bus_peer
                .try_io(Interest::READABLE, || receive_peer_credentials(&bus_peer))
                .unwrap();
            assert_eq!(marker, 0);
            assert_eq!(received.pid, unsafe { getpid() });
            assert_eq!(received.uid, unsafe { geteuid() });
            assert_eq!(received.gid, unsafe { getegid() });
            let expected_auth = format!(
                "AUTH EXTERNAL {}\r\n",
                AuthenticatedPump::encode_external_identity(unsafe { geteuid() })
            );
            let auth = AuthenticatedPump::read_auth_line(&mut bus_peer, 4096)
                .await
                .unwrap();
            assert_eq!(auth, expected_auth.as_bytes());
            bus_peer
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            bus_peer.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
        });
        let limits = PumpLimits::new(1024, 4, 1024, false).unwrap();
        let (backend, _) = AuthenticatedPump::authenticate_backend(
            backend,
            limits,
            AuthIdentity::Peer,
            Some(credentials),
        )
        .await
        .unwrap();
        drop(backend);
        backend_task.await.unwrap();
    }

    #[test]
    fn external_identity_hex_encodes_the_decimal_uid_text() {
        assert_eq!(
            AuthenticatedPump::encode_external_identity(1000),
            "31303030"
        );
        assert_eq!(AuthenticatedPump::encode_external_identity(0), "30");
    }

    #[cfg(target_os = "linux")]
    fn receive_peer_credentials(stream: &UnixStream) -> Result<(u8, ucred)> {
        let mut byte = 0u8;
        let mut vector = iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        let mut message = unsafe { zeroed::<msghdr>() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        // The local iovec and control buffer remain live until recvmsg completes.
        let received = unsafe { recvmsg(stream.as_raw_fd(), &mut message, MSG_DONTWAIT) };
        if received < 0 {
            return Err(Error::last_os_error());
        }
        if received != 1 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "missing auth marker"));
        }
        let header = unsafe { CMSG_FIRSTHDR(&message) };
        if header.is_null()
            || unsafe { (*header).cmsg_level } != SOL_SOCKET
            || unsafe { (*header).cmsg_type } != SCM_CREDENTIALS
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "peer credentials were not attached to the auth marker",
            ));
        }
        let credentials = unsafe { ptr::read(CMSG_DATA(header).cast::<ucred>()) };
        Ok((byte, credentials))
    }
}
