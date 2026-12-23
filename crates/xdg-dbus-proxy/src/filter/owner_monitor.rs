use std::{
    collections::{HashSet, VecDeque},
    io::{Error, ErrorKind, Result},
    path::PathBuf,
};

use dbus_wire::{BodyValue, ByteOrder, Frame, FrameDecoder, Header, MessageBuilder, MessageKind};
use proxy_policy::{
    NameOwnerChange, NamePattern, Policy, Router, SharedOwnerLease, SharedOwnerTracker,
};
use proxy_transport::{AuthIdentity, AuthenticatedPump, PumpLimits};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    select,
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

use crate::{logging::LogHandle, runtime::RuntimeLimitValues};

const BUS_NAME: &str = "org.freedesktop.DBus";
const OWNER_MATCH_RULE: &str = "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'";
const NAME_NOT_FOUND: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

#[derive(Clone)]
pub(crate) struct OwnerPidPolicy {
    policy: Policy,
    router: Router,
    backend: String,
}

pub(crate) struct OwnerMonitorOptions {
    pub(crate) backend: String,
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) owners: SharedOwnerTracker,
    pub(crate) pid_policies: Vec<OwnerPidPolicy>,
    pub(crate) limits: RuntimeLimitValues,
    pub(crate) logger: LogHandle,
}

pub(crate) struct OwnerMonitor {
    backend: String,
    paths: Vec<PathBuf>,
    owners: SharedOwnerTracker,
    pid_patterns: Vec<NamePattern>,
    pid_alias_sources: HashSet<String>,
    pending_pid_owners: VecDeque<String>,
    active_pid_owner: Option<String>,
    _lease: SharedOwnerLease,
    limits: RuntimeLimitValues,
    monitor_unique_name: Option<String>,
    next_serial: u32,
    initialization_deadline: Option<Instant>,
    logger: LogHandle,
}

struct OwnerRequest {
    serial: u32,
    bytes: Vec<u8>,
}

impl OwnerPidPolicy {
    pub(crate) fn new(policy: Policy, router: Router, backend: String) -> Self {
        Self {
            policy,
            router,
            backend,
        }
    }

    pub(crate) fn has_pid_patterns(&self) -> bool {
        !self.policy.pid_suffix_patterns().is_empty()
    }
}

impl OwnerMonitor {
    pub(crate) fn new(options: OwnerMonitorOptions) -> Result<Self> {
        if options.paths.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "owner monitor has no Unix backend address",
            ));
        }
        let mut pid_patterns = Vec::new();
        let mut pid_alias_sources = HashSet::new();
        for requirement in options.pid_policies {
            let patterns = requirement.policy.pid_suffix_patterns();
            for pattern in &patterns {
                if !pid_patterns.contains(pattern) {
                    pid_patterns.push(pattern.clone());
                }
            }
            for (visible, source) in requirement.router.aliases_for_backend(&requirement.backend) {
                if patterns
                    .iter()
                    .any(|pattern| pattern.has_canonical_pid_suffix(visible))
                {
                    pid_alias_sources.insert(source.to_owned());
                }
            }
        }
        let lease = options.owners.attach_monitor();
        Ok(Self {
            backend: options.backend,
            paths: options.paths,
            owners: options.owners,
            pid_patterns,
            pid_alias_sources,
            pending_pid_owners: VecDeque::new(),
            active_pid_owner: None,
            _lease: lease,
            limits: options.limits,
            monitor_unique_name: None,
            next_serial: 1,
            initialization_deadline: None,
            logger: options.logger,
        })
    }

    pub(crate) async fn initialize(&mut self) -> Result<(UnixStream, FrameDecoder)> {
        let result = self.initialize_inner().await;
        if let Err(error) = &result {
            self.logger
                .listener_failed(Some(&self.backend), error.kind());
        }
        result
    }

    async fn initialize_inner(&mut self) -> Result<(UnixStream, FrameDecoder)> {
        let result = self.initialize_with_deadline().await;
        self.initialization_deadline = None;
        result
    }

    async fn initialize_with_deadline(&mut self) -> Result<(UnixStream, FrameDecoder)> {
        let mut stream = self.connect().await?;
        self.initialization_deadline = Some(
            Instant::now()
                .checked_add(self.limits.reply_timeout)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "owner monitor deadline is out of range",
                    )
                })?,
        );
        let mut decoder = FrameDecoder::new(self.limits.max_message_bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid owner monitor limit"))?;
        let mut serial = 1;
        let hello_serial = Self::take_serial(&mut serial)?;
        let hello = Self::build_call(hello_serial, "Hello", None)?;
        let hello_reply = self
            .request(&mut stream, &mut decoder, hello_serial, hello)
            .await?;
        let unique_name = Self::reply_string(&hello_reply, "invalid owner monitor Hello reply")?;
        if !Header::is_valid_unique_name(&unique_name) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "owner monitor received an invalid unique name",
            ));
        }
        if hello_reply.header().destination() != Some(unique_name.as_str()) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "owner monitor Hello reply has an invalid destination",
            ));
        }
        self.monitor_unique_name = Some(unique_name);

        self.owners
            .begin_snapshot()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "owner snapshot already active"))?;
        let result = self
            .load_snapshot(&mut stream, &mut decoder, &mut serial)
            .await;
        match result {
            Ok(snapshot) => {
                let (names, process_ids) = snapshot;
                if self
                    .owners
                    .apply_snapshot_with_process_ids(names, process_ids)
                    .is_err()
                {
                    self.owners.finish_snapshot(false);
                    return Err(Error::new(ErrorKind::InvalidData, "invalid owner snapshot"));
                }
                self.owners.finish_snapshot(true);
                self.query_missing_process_ids(&mut stream, &mut decoder, &mut serial)
                    .await?;
                self.next_serial = serial;
                Ok((stream, decoder))
            }
            Err(error) => {
                self.owners.finish_snapshot(false);
                Err(error)
            }
        }
    }

    pub(crate) async fn run(
        self,
        stream: UnixStream,
        decoder: FrameDecoder,
        shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let backend = self.backend.clone();
        let logger = self.logger.clone();
        let result = self.run_inner(stream, decoder, shutdown).await;
        if let Err(error) = &result {
            logger.listener_failed(Some(&backend), error.kind());
        }
        result
    }

    async fn run_inner(
        mut self,
        mut stream: UnixStream,
        mut decoder: FrameDecoder,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            if let Some(owner) = self.pending_pid_owners.pop_front() {
                if !self.owners.read().process_id_query_pending(&owner) {
                    continue;
                }
                self.active_pid_owner = Some(owner.clone());
                let serial = Self::take_serial(&mut self.next_serial)?;
                let request = Self::build_call(serial, "GetConnectionUnixProcessID", Some(&owner))?;
                let deadline = Instant::now()
                    .checked_add(self.limits.reply_timeout)
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidInput,
                            "owner PID deadline is out of range",
                        )
                    })?;
                let result = self
                    .request_with_deadline(
                        &mut stream,
                        &mut decoder,
                        OwnerRequest {
                            serial,
                            bytes: request,
                        },
                        deadline,
                    )
                    .await;
                self.active_pid_owner = None;
                match result {
                    Ok(reply) => {
                        self.owners
                            .finish_process_id_query(&owner, Self::reply_process_id(&reply));
                    }
                    Err(error) if error.kind() == ErrorKind::TimedOut => {
                        self.owners.finish_process_id_query(&owner, None);
                    }
                    Err(error) => {
                        self.owners.finish_process_id_query(&owner, None);
                        return Err(error);
                    }
                }
                continue;
            }
            select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                result = Self::read_frame(&mut stream, &mut decoder) => {
                    let frame = result?;
                    self.observe_change(&frame)?;
                }
            }
        }
    }

    async fn connect(&self) -> Result<UnixStream> {
        let limits = PumpLimits::new(
            self.limits.max_message_bytes,
            self.limits.max_fds_per_message,
            self.limits.max_queued_bytes_per_direction,
            false,
        )?
        .with_authentication_timeout(self.limits.auth_timeout)?
        .with_authentication_buffer_limits(
            self.limits.max_auth_line_bytes,
            self.limits.max_auth_buffer_bytes,
        )?;
        let mut last_error = None;
        for path in &self.paths {
            match timeout(self.limits.auth_timeout, UnixStream::connect(path)).await {
                Ok(Ok(stream)) => {
                    return AuthenticatedPump::authenticate_backend(
                        stream,
                        limits,
                        AuthIdentity::Proxy,
                        None,
                    )
                    .await
                    .map(|(stream, _)| stream);
                }
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => {
                    last_error = Some(Error::new(
                        ErrorKind::TimedOut,
                        "owner monitor backend connection timed out",
                    ));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "owner monitor has no usable Unix backend address",
            )
        }))
    }

    async fn load_snapshot(
        &mut self,
        stream: &mut UnixStream,
        decoder: &mut FrameDecoder,
        serial: &mut u32,
    ) -> Result<(Vec<(String, String)>, Vec<(String, u32)>)> {
        let add_match_serial = Self::take_serial(serial)?;
        let rule = MessageBuilder::encode_string(OWNER_MATCH_RULE, ByteOrder::Little)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode owner match rule"))?;
        let add_match =
            MessageBuilder::new(MessageKind::MethodCall, add_match_serial, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface(BUS_NAME)
                .member("AddMatch")
                .destination(BUS_NAME)
                .signature("s")
                .body(rule)
                .build()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build owner match call"))?;
        let add_match_reply = self
            .request(stream, decoder, add_match_serial, add_match)
            .await?;
        if add_match_reply.header().kind() != MessageKind::MethodReturn
            || !add_match_reply.header().signature().is_empty()
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "backend rejected the shared owner subscription",
            ));
        }

        let list_serial = Self::take_serial(serial)?;
        let list = Self::build_call(list_serial, "ListNames", None)?;
        let list_reply = self.request(stream, decoder, list_serial, list).await?;
        if list_reply.header().kind() != MessageKind::MethodReturn
            || list_reply.header().signature() != "as"
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "backend returned an invalid owner name list",
            ));
        }
        let names = list_reply
            .header()
            .decode_body_string_array_limited(
                &list_reply.bytes()[list_reply.header().header_len()..],
                self.limits.max_names_per_backend,
            )
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid owner name list"))?;
        let mut snapshot = Vec::with_capacity(names.len());
        let mut process_ids = Vec::new();
        let mut queried_owners = HashSet::new();
        for name in names {
            if self.monitor_unique_name.as_deref() == Some(name.as_str()) {
                continue;
            }
            if Header::is_valid_unique_name(&name) {
                snapshot.push((name.clone(), name));
                continue;
            }
            if !Header::is_valid_bus_name(&name) {
                return Err(Error::new(ErrorKind::InvalidData, "invalid owner name"));
            }
            let query_serial = Self::take_serial(serial)?;
            let query = Self::build_call(query_serial, "GetNameOwner", Some(&name))?;
            let reply = self.request(stream, decoder, query_serial, query).await?;
            if reply.header().kind() == MessageKind::Error
                && reply.header().error_name() == Some(NAME_NOT_FOUND)
            {
                continue;
            }
            let owner = Self::reply_string(&reply, "invalid owner query reply")?;
            if name == BUS_NAME && owner == BUS_NAME {
                continue;
            }
            if !Header::is_valid_unique_name(&owner) {
                return Err(Error::new(ErrorKind::InvalidData, "invalid queried owner"));
            }
            if self.requires_pid_query(&name) && queried_owners.insert(owner.clone()) {
                let pid_serial = Self::take_serial(serial)?;
                let pid_query =
                    Self::build_call(pid_serial, "GetConnectionUnixProcessID", Some(&owner))?;
                let pid_reply = self.request(stream, decoder, pid_serial, pid_query).await?;
                if let Some(process_id) = Self::reply_process_id(&pid_reply) {
                    process_ids.push((owner.clone(), process_id));
                }
            }
            snapshot.push((name, owner));
        }
        Ok((snapshot, process_ids))
    }

    async fn query_missing_process_ids(
        &mut self,
        stream: &mut UnixStream,
        decoder: &mut FrameDecoder,
        serial: &mut u32,
    ) -> Result<()> {
        let owners = self
            .owners
            .read()
            .names()
            .filter(|(name, _)| self.requires_pid_query(name))
            .map(|(_, owner)| owner.to_owned())
            .collect::<HashSet<_>>();
        for owner in owners {
            if self.owners.read().process_id_of_owner(&owner).is_some()
                || !self.owners.begin_process_id_query(owner.clone())
            {
                continue;
            }
            let query_serial = Self::take_serial(serial)?;
            let query = Self::build_call(query_serial, "GetConnectionUnixProcessID", Some(&owner))?;
            let reply = self.request(stream, decoder, query_serial, query).await;
            match reply {
                Ok(reply) => {
                    self.owners
                        .finish_process_id_query(&owner, Self::reply_process_id(&reply));
                }
                Err(error) if error.kind() == ErrorKind::TimedOut => {
                    self.owners.finish_process_id_query(&owner, None);
                    return Ok(());
                }
                Err(error) => {
                    self.owners.finish_process_id_query(&owner, None);
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    async fn request(
        &mut self,
        stream: &mut UnixStream,
        decoder: &mut FrameDecoder,
        serial: u32,
        bytes: Vec<u8>,
    ) -> Result<Frame> {
        let deadline = self.initialization_deadline.ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "owner monitor request has no initialization deadline",
            )
        })?;
        self.request_with_deadline(stream, decoder, OwnerRequest { serial, bytes }, deadline)
            .await
    }

    async fn request_with_deadline(
        &mut self,
        stream: &mut UnixStream,
        decoder: &mut FrameDecoder,
        request: OwnerRequest,
        deadline: Instant,
    ) -> Result<Frame> {
        timeout_at(deadline, async {
            stream.write_all(&request.bytes).await?;
            loop {
                let frame = Self::read_frame(stream, decoder).await?;
                self.observe_change(&frame)?;
                if frame.header().reply_serial() == Some(request.serial)
                    && matches!(
                        frame.header().kind(),
                        MessageKind::MethodReturn | MessageKind::Error
                    )
                {
                    if frame.header().sender() != Some(BUS_NAME)
                        || self
                            .monitor_unique_name
                            .as_deref()
                            .is_some_and(|name| frame.header().destination() != Some(name))
                    {
                        continue;
                    }
                    return Ok(frame);
                }
            }
        })
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::TimedOut,
                "owner monitor initialization request timed out",
            )
        })?
    }

    async fn read_frame(stream: &mut UnixStream, decoder: &mut FrameDecoder) -> Result<Frame> {
        loop {
            if let Some(frame) = decoder
                .next_frame()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid owner monitor frame"))?
            {
                return Ok(frame);
            }
            let mut bytes = [0; 8192];
            let length = stream.read(&mut bytes).await?;
            if length == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "owner monitor backend disconnected",
                ));
            }
            decoder.push(&bytes[..length]).map_err(|_| {
                Error::new(ErrorKind::InvalidData, "owner monitor frame is too large")
            })?;
        }
    }

    fn observe_change(&mut self, frame: &Frame) -> Result<()> {
        let header = frame.header();
        if header.kind() != MessageKind::Signal
            || header.sender() != Some(BUS_NAME)
            || header.interface() != Some(BUS_NAME)
            || header.member() != Some("NameOwnerChanged")
            || header.signature() != "sss"
        {
            return Ok(());
        }
        let values = header
            .decode_body_arguments(&frame.bytes()[header.header_len()..], &[0, 1, 2])
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid owner change signal"))?;
        let mut strings = values.into_iter().map(|value| match value {
            BodyValue::String(value) => Ok(value),
            _ => Err(Error::new(
                ErrorKind::InvalidData,
                "invalid owner change signal",
            )),
        });
        let name = strings
            .next()
            .transpose()?
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing owner change name"))?;
        if self.monitor_unique_name.as_deref() == Some(name.as_str()) {
            return Ok(());
        }
        let old_owner = strings
            .next()
            .transpose()?
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing previous owner"))?;
        let new_owner = strings
            .next()
            .transpose()?
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing new owner"))?;
        self.owners
            .observe_change(NameOwnerChange::new(
                name.clone(),
                Some(old_owner),
                Some(new_owner),
            ))
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid owner change"))?;
        let current_owner = self.owners.read().owner_of(&name).map(str::to_owned);
        if self.requires_pid_query(&name)
            && let Some(owner) = current_owner
            && self.owners.begin_process_id_query(owner.clone())
        {
            self.pending_pid_owners.push_back(owner);
        }
        Ok(())
    }

    fn requires_pid_query(&self, name: &str) -> bool {
        self.pid_alias_sources.contains(name)
            || self
                .pid_patterns
                .iter()
                .any(|pattern| pattern.has_canonical_pid_suffix(name))
    }

    fn build_call(serial: u32, member: &str, argument: Option<&str>) -> Result<Vec<u8>> {
        let order = ByteOrder::Little;
        let mut call = MessageBuilder::new(MessageKind::MethodCall, serial, order)
            .path("/org/freedesktop/DBus")
            .interface(BUS_NAME)
            .member(member)
            .destination(BUS_NAME);
        if let Some(argument) = argument {
            let body = MessageBuilder::encode_string(argument, order)
                .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode owner query"))?;
            call = call.signature("s").body(body);
        }
        call.build()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build owner monitor call"))
    }

    fn reply_string(frame: &Frame, message: &str) -> Result<String> {
        if frame.header().kind() != MessageKind::MethodReturn || frame.header().signature() != "s" {
            return Err(Error::new(ErrorKind::InvalidData, message));
        }
        let values = frame
            .header()
            .decode_body_arguments(&frame.bytes()[frame.header().header_len()..], &[0])
            .map_err(|_| Error::new(ErrorKind::InvalidData, message))?;
        match values.into_iter().next() {
            Some(BodyValue::String(value)) => Ok(value),
            _ => Err(Error::new(ErrorKind::InvalidData, message)),
        }
    }

    fn reply_process_id(frame: &Frame) -> Option<u32> {
        if frame.header().kind() != MessageKind::MethodReturn || frame.header().signature() != "u" {
            return None;
        }
        frame
            .header()
            .decode_body_arguments(&frame.bytes()[frame.header().header_len()..], &[0])
            .ok()
            .and_then(|mut values| values.pop())
            .and_then(|value| match value {
                BodyValue::Uint32(process_id) if process_id > 0 => Some(process_id),
                _ => None,
            })
    }

    fn take_serial(serial: &mut u32) -> Result<u32> {
        let current = *serial;
        *serial = serial
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "owner monitor serial exhausted"))?;
        Ok(current)
    }
}

impl Drop for OwnerMonitor {
    fn drop(&mut self) {
        if let Some(owner) = self.active_pid_owner.take() {
            self.owners.finish_process_id_query(&owner, None);
        }
        for owner in self.pending_pid_owners.drain(..) {
            self.owners.finish_process_id_query(&owner, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env::temp_dir,
        fs,
        future::pending,
        io::ErrorKind,
        path::PathBuf,
        process::id,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use dbus_wire::{ByteOrder, FrameDecoder, MessageBuilder, MessageKind};
    use proxy_policy::SharedOwnerTracker;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        spawn,
        time::timeout,
    };

    use super::{OwnerMonitor, OwnerMonitorOptions};
    use crate::{logging::LogHandle, runtime::RuntimeLimits};

    #[tokio::test]
    async fn initial_owner_request_times_out_and_releases_snapshot_state() {
        let socket_path = temporary_socket_path();
        let listener = UnixListener::bind(&socket_path).unwrap();
        let owners = SharedOwnerTracker::new(16).unwrap();
        let mut limits = RuntimeLimits::default().values();
        limits.reply_timeout = Duration::from_millis(50);
        let mut monitor = OwnerMonitor::new(OwnerMonitorOptions {
            backend: String::from("backend"),
            paths: vec![socket_path.clone()],
            owners: owners.clone(),
            pid_policies: Vec::new(),
            limits,
            logger: LogHandle::disabled("owner-monitor-test"),
        })
        .unwrap();
        let backend = spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_auth_marker_and_line(&mut stream).await;
            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            stream.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let mut decoder = FrameDecoder::new(1024).unwrap();
            let hello = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            assert_eq!(hello.header().member(), Some("Hello"));
            let body = MessageBuilder::encode_string(":1.500", ByteOrder::Little).unwrap();
            let reply = MessageBuilder::new(MessageKind::MethodReturn, 2, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.500")
                .reply_serial(hello.header().serial())
                .signature("s")
                .body(body)
                .build()
                .unwrap();
            stream.write_all(&reply).await.unwrap();
            let add_match = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            assert_eq!(add_match.header().member(), Some("AddMatch"));
            pending::<()>().await;
        });

        let error = match timeout(Duration::from_secs(2), monitor.initialize()).await {
            Ok(Err(error)) => error,
            Ok(Ok(_)) => panic!("owner monitor initialization unexpectedly succeeded"),
            Err(_) => panic!("owner monitor initialization exceeded the test timeout"),
        };
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        owners.begin_snapshot().unwrap();
        owners.finish_snapshot(false);
        backend.abort();
        let _ = backend.await;
        fs::remove_file(socket_path).unwrap();
    }

    #[tokio::test]
    async fn owner_monitor_ignores_replies_from_other_backend_connections() {
        let socket_path = temporary_socket_path();
        let listener = UnixListener::bind(&socket_path).unwrap();
        let owners = SharedOwnerTracker::new(16).unwrap();
        let mut monitor = OwnerMonitor::new(OwnerMonitorOptions {
            backend: String::from("backend"),
            paths: vec![socket_path.clone()],
            owners: owners.clone(),
            pid_policies: Vec::new(),
            limits: RuntimeLimits::default().values(),
            logger: LogHandle::disabled("owner-monitor-test"),
        })
        .unwrap();
        let backend = spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_auth_marker_and_line(&mut stream).await;
            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            stream.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let mut decoder = FrameDecoder::new(1024).unwrap();

            let hello = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            for (sender, unique_name) in [(":1.999", ":1.999"), ("org.freedesktop.DBus", ":1.500")]
            {
                let reply = MessageBuilder::new(MessageKind::MethodReturn, 2, ByteOrder::Little)
                    .sender(sender)
                    .destination(unique_name)
                    .reply_serial(hello.header().serial())
                    .signature("s")
                    .body(MessageBuilder::encode_string(unique_name, ByteOrder::Little).unwrap())
                    .build()
                    .unwrap();
                stream.write_all(&reply).await.unwrap();
            }

            let add_match = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            let add_match_reply =
                MessageBuilder::new(MessageKind::MethodReturn, 3, ByteOrder::Little)
                    .sender("org.freedesktop.DBus")
                    .destination(":1.500")
                    .reply_serial(add_match.header().serial())
                    .build()
                    .unwrap();
            stream.write_all(&add_match_reply).await.unwrap();

            let list = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            let list_reply = MessageBuilder::new(MessageKind::MethodReturn, 4, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.500")
                .reply_serial(list.header().serial())
                .signature("as")
                .body(
                    MessageBuilder::encode_string_array(
                        &[String::from(":1.500"), String::from("org.example.Service")],
                        ByteOrder::Little,
                    )
                    .unwrap(),
                )
                .build()
                .unwrap();
            stream.write_all(&list_reply).await.unwrap();

            let query = OwnerMonitor::read_frame(&mut stream, &mut decoder)
                .await
                .unwrap();
            for ((sender, destination), owner) in [
                ((":1.999", ":1.500"), ":1.999"),
                (("org.freedesktop.DBus", ":1.999"), ":1.999"),
                (("org.freedesktop.DBus", ":1.500"), ":1.600"),
            ] {
                let reply = MessageBuilder::new(MessageKind::MethodReturn, 5, ByteOrder::Little)
                    .sender(sender)
                    .destination(destination)
                    .reply_serial(query.header().serial())
                    .signature("s")
                    .body(MessageBuilder::encode_string(owner, ByteOrder::Little).unwrap())
                    .build()
                    .unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        });

        let (stream, decoder) = timeout(Duration::from_secs(2), monitor.initialize())
            .await
            .unwrap()
            .unwrap();
        drop((stream, decoder));
        backend.await.unwrap();

        assert_eq!(
            owners.read().owner_of("org.example.Service"),
            Some(":1.600")
        );
        fs::remove_file(socket_path).unwrap();
    }

    async fn read_auth_marker_and_line(stream: &mut UnixStream) {
        let mut marker = [0; 1];
        stream.read_exact(&mut marker).await.unwrap();
        assert_eq!(marker, [0]);
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            let mut byte = [0; 1];
            stream.read_exact(&mut byte).await.unwrap();
            line.push(byte[0]);
        }
        assert!(line.starts_with(b"AUTH EXTERNAL "));
    }

    fn temporary_socket_path() -> PathBuf {
        temp_dir().join(format!(
            "xdp-owner-monitor-{}-{}.sock",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
}
