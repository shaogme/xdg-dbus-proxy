use std::{
    collections::VecDeque,
    io::{Error, ErrorKind, Result},
    os::fd::{AsFd, AsRawFd},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dbus_wire::{
    FdAssociationError, FdBundle, FrameDecoder, FrameError, FrameFdSet, MAX_MESSAGE_BYTES,
};
use libc::{SHUT_WR, shutdown};
use tokio::{io::Interest, net::UnixStream, pin, select, sync::Notify, try_join};

use crate::ancillary::{AncillaryReader, AncillaryWriter};

pub type PumpError = Error;

pub const MAX_QUEUED_FDS: usize = 65_536;

#[derive(Clone)]
pub struct PumpLimits {
    max_message_bytes: usize,
    max_fds: usize,
    max_queued_fds: usize,
    max_buffered_bytes: usize,
    unix_fds_negotiated: bool,
    authentication_timeout: Duration,
    max_auth_line_bytes: usize,
    max_auth_buffer_bytes: usize,
}

impl PumpLimits {
    pub fn new(
        max_message_bytes: usize,
        max_fds: usize,
        max_buffered_bytes: usize,
        unix_fds_negotiated: bool,
    ) -> Result<Self> {
        if max_message_bytes == 0
            || max_message_bytes > MAX_MESSAGE_BYTES
            || max_fds == 0
            || max_buffered_bytes < max_message_bytes
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid wire pump limits",
            ));
        }
        if max_fds > 253 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "max_fds exceeds the Linux SCM_RIGHTS limit of 253",
            ));
        }
        Ok(Self {
            max_message_bytes,
            max_fds,
            max_queued_fds: max_fds.saturating_mul(16).min(MAX_QUEUED_FDS),
            max_buffered_bytes,
            unix_fds_negotiated,
            authentication_timeout: Duration::from_secs(30),
            max_auth_line_bytes: 4096,
            max_auth_buffer_bytes: 8192,
        })
    }

    pub fn with_authentication_timeout(mut self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "authentication timeout must be positive",
            ));
        }
        self.authentication_timeout = timeout;
        Ok(self)
    }

    pub fn with_max_queued_fds(mut self, maximum: usize) -> Result<Self> {
        if maximum < self.max_fds || maximum > MAX_QUEUED_FDS {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "queued FD limit must fit one maximum-sized message and stay supported",
            ));
        }
        self.max_queued_fds = maximum;
        Ok(self)
    }

    pub fn with_authentication_buffer_limits(
        mut self,
        line_bytes: usize,
        buffer_bytes: usize,
    ) -> Result<Self> {
        let minimum_buffer_bytes = line_bytes.checked_add(2).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "authentication line limit is too large",
            )
        })?;
        if line_bytes == 0 || buffer_bytes < minimum_buffer_bytes {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "authentication buffer must fit one maximum-length line and its terminator",
            ));
        }
        self.max_auth_line_bytes = line_bytes;
        self.max_auth_buffer_bytes = buffer_bytes;
        Ok(self)
    }

    pub fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    pub fn max_fds(&self) -> usize {
        self.max_fds
    }

    pub fn max_queued_fds(&self) -> usize {
        self.max_queued_fds
    }

    pub fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    pub fn unix_fds_negotiated(&self) -> bool {
        self.unix_fds_negotiated
    }

    pub fn authentication_timeout(&self) -> Duration {
        self.authentication_timeout
    }

    pub fn max_auth_line_bytes(&self) -> usize {
        self.max_auth_line_bytes
    }

    pub fn max_auth_buffer_bytes(&self) -> usize {
        self.max_auth_buffer_bytes
    }

    pub(crate) fn with_negotiated_unix_fds(mut self, negotiated: bool) -> Self {
        self.unix_fds_negotiated = negotiated;
        self
    }
}

pub struct OpaquePump;

pub(super) struct QueuedFdBudget {
    maximum: usize,
    queued: AtomicUsize,
    released: Notify,
}

impl QueuedFdBudget {
    fn new(maximum: usize) -> Self {
        Self {
            maximum,
            queued: AtomicUsize::new(0),
            released: Notify::new(),
        }
    }

    fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    fn try_reserve(&self, descriptors: usize) -> Result<bool> {
        let mut queued = self.queued();
        loop {
            let next = queued.checked_add(descriptors).ok_or_else(|| {
                Error::new(ErrorKind::OutOfMemory, "session FD queue size overflow")
            })?;
            if next > self.maximum {
                return Ok(false);
            }
            match self.queued.compare_exchange_weak(
                queued,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(true),
                Err(actual) => queued = actual,
            }
        }
    }

    fn release(&self, descriptors: usize) -> Result<()> {
        if descriptors == 0 {
            return Ok(());
        }
        let mut queued = self.queued();
        loop {
            let next = queued
                .checked_sub(descriptors)
                .ok_or_else(|| Error::other("session FD queue accounting underflow"))?;
            match self.queued.compare_exchange_weak(
                queued,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.released.notify_waiters();
                    return Ok(());
                }
                Err(actual) => queued = actual,
            }
        }
    }
}

impl OpaquePump {
    pub async fn run(left: UnixStream, right: UnixStream, limits: PumpLimits) -> Result<()> {
        let queued_fds = Arc::new(QueuedFdBudget::new(limits.max_queued_fds()));
        try_join!(
            pump_direction(&left, &right, &limits, Arc::clone(&queued_fds)),
            pump_direction(&right, &left, &limits, queued_fds),
        )?;
        Ok(())
    }
}

async fn pump_direction(
    source: &UnixStream,
    destination: &UnixStream,
    limits: &PumpLimits,
    queued_fds: Arc<QueuedFdBudget>,
) -> Result<()> {
    let reader = AncillaryReader::new(limits.max_fds);
    let mut decoder = FrameDecoder::new(limits.max_message_bytes).map_err(|error| {
        Error::new(
            ErrorKind::InvalidData,
            format!("invalid frame decoder limit: {error:?}"),
        )
    })?;
    let mut output = VecDeque::<(AncillaryWriter, usize)>::new();
    let mut bundles = VecDeque::<FdBundle>::new();
    let mut queued_bytes = 0usize;
    let mut received_bytes = 0u64;
    let mut frame_start = 0u64;
    let mut source_eof = false;
    let mut input_paused = false;
    let high_water = limits.max_buffered_bytes;
    let low_water = high_water / 2;

    loop {
        let fd_budget_released = queued_fds.released.notified();
        pin!(fd_budget_released);
        fd_budget_released.as_mut().enable();
        if source_eof && output.is_empty() {
            if decoder.buffered_len() != 0 || !bundles.is_empty() {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "stream ended in an incomplete D-Bus frame",
                ));
            }
            if unsafe { shutdown(destination.as_raw_fd(), SHUT_WR) } < 0 {
                return Err(Error::last_os_error());
            }
            return Ok(());
        }
        if input_paused {
            if queued_bytes <= low_water {
                input_paused = false;
            }
        } else if queued_bytes >= high_water {
            input_paused = true;
        }
        let buffered_bytes = queued_bytes.saturating_add(decoder.buffered_len());
        let read_limit = high_water
            .saturating_sub(buffered_bytes)
            .min(decoder.bytes_until_frame_complete().map_err(frame_error)?);
        let input_frame_fds = bundles
            .iter()
            .try_fold(0usize, |total, bundle| total.checked_add(bundle.len()))
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "input FD count overflow"))?;
        if input_frame_fds > limits.max_fds {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "input frame exceeds configured Unix FD limit",
            ));
        }
        let frame_fd_reservation = limits.max_fds.saturating_sub(input_frame_fds);
        let can_read = !source_eof
            && !input_paused
            && read_limit != 0
            && queued_fds.queued().saturating_add(frame_fd_reservation) <= limits.max_queued_fds();
        let can_write = !output.is_empty();
        select! {
            ready = source.readable(), if can_read => {
                ready?;
                if !queued_fds.try_reserve(frame_fd_reservation)? {
                    continue;
                }
                let received = source.try_io(Interest::READABLE, || {
                    reader.receive_limited(
                        source.as_fd(),
                        received_bytes,
                        read_limit,
                    )
                });
                match received {
                    Ok((chunk, bundle)) => {
                        let received_fds = bundle.as_ref().map_or(0, FdBundle::len);
                        if received_fds > frame_fd_reservation {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "input frame exceeds configured Unix FD limit",
                            ));
                        }
                        queued_fds.release(frame_fd_reservation - received_fds)?;
                        if let Some(bundle) = bundle {
                            if !limits.unix_fds_negotiated {
                                return Err(Error::new(ErrorKind::InvalidData, "received Unix FDs without bilateral negotiation"));
                            }
                            bundles.push_back(bundle);
                        }
                        if chunk.is_empty() {
                            source_eof = true;
                            continue;
                        }
                        received_bytes = received_bytes
                            .checked_add(chunk.bytes().len() as u64)
                            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "stream byte offset overflow"))?;
                        decoder.push(chunk.bytes()).map_err(frame_error)?;
                        while let Some(frame) = decoder.next_frame().map_err(frame_error)? {
                            let frame_len = frame.bytes().len();
                            let frame_end = frame_start
                                .checked_add(frame_len as u64)
                                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "frame offset overflow"))?;
                            let mut frame_fds = FrameFdSet::new(frame_start, frame_len, limits.max_fds);
                            while bundles.front().is_some_and(|bundle| bundle.byte_offset() < frame_end) {
                                let bundle = bundles.pop_front().ok_or_else(|| Error::new(ErrorKind::InvalidData, "descriptor association queue changed"))?;
                                frame_fds.attach(bundle).map_err(fd_error)?;
                            }
                            if frame.header().unix_fds() as usize > limits.max_fds {
                                return Err(Error::new(ErrorKind::InvalidData, "frame exceeds configured Unix FD limit"));
                            }
                            let descriptors = frame_fds
                                .validate_count(frame.header().unix_fds())
                                .map_err(fd_error)?;
                            if !limits.unix_fds_negotiated && !descriptors.is_empty() {
                                return Err(Error::new(ErrorKind::InvalidData, "frame contains unnegotiated Unix FDs"));
                            }
                            queued_bytes = queued_bytes
                                .checked_add(frame_len)
                                .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "output buffer size overflow"))?;
                            if queued_bytes > limits.max_buffered_bytes {
                                return Err(Error::new(ErrorKind::OutOfMemory, "wire pump high-water limit exceeded"));
                            }
                            let descriptor_count = descriptors.len();
                            output.push_back((
                                AncillaryWriter::new(frame.into_bytes(), descriptors),
                                descriptor_count,
                            ));
                            frame_start = frame_end;
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        queued_fds.release(frame_fd_reservation)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            ready = destination.writable(), if can_write => {
                ready?;
                let (writer, _) = output
                    .front_mut()
                    .ok_or_else(|| Error::other("output queue was unexpectedly empty"))?;
                let sent = destination.try_io(Interest::WRITABLE, || writer.try_send(destination.as_fd()));
                match sent {
                    Ok(sent) => {
                        queued_bytes = queued_bytes.saturating_sub(sent);
                        if writer.is_complete() {
                            let (_, descriptors) = output
                                .pop_front()
                                .ok_or_else(|| Error::other("output queue was unexpectedly empty"))?;
                            queued_fds.release(descriptors)?;
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
            _ = &mut fd_budget_released, if !can_read => {}
            else => return Err(Error::other("wire pump has no runnable I/O operation")),
        }
    }
}

fn frame_error(error: FrameError) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("invalid D-Bus frame: {error:?}"),
    )
}

fn fd_error(error: FdAssociationError) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("invalid Unix FD association: {error:?}"),
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        io::{Error, ErrorKind, Result},
        mem::size_of,
        os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        sync::Arc,
        time::Duration,
    };

    use dbus_wire::{ByteOrder, MessageBuilder, MessageKind};
    use libc::{O_CLOEXEC, SO_SNDBUF, SOL_SOCKET, c_int, pipe2, setsockopt, socklen_t};
    use tokio::{io::AsyncWriteExt, io::Interest, net::UnixStream, spawn, time::timeout, try_join};

    use crate::ancillary::{AncillaryReader, AncillaryWriter};

    use super::{OpaquePump, PumpLimits, QueuedFdBudget};

    fn descriptor_frame(serial: u32, payload_bytes: usize) -> Vec<u8> {
        let payload_length = u32::try_from(payload_bytes).unwrap();
        let mut body = Vec::with_capacity(payload_bytes + 4);
        body.extend_from_slice(&payload_length.to_le_bytes());
        body.resize(payload_bytes + 4, b'x');
        MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("QueuedFd")
            .signature("ay")
            .unix_fds(1)
            .body(body)
            .build()
            .unwrap()
    }

    fn create_pipe() -> (OwnedFd, OwnedFd) {
        let mut descriptors = [-1; 2];
        assert_eq!(unsafe { pipe2(descriptors.as_mut_ptr(), O_CLOEXEC) }, 0);
        unsafe {
            (
                OwnedFd::from_raw_fd(descriptors[0]),
                OwnedFd::from_raw_fd(descriptors[1]),
            )
        }
    }

    fn use_small_send_buffer(stream: &UnixStream) {
        let size: c_int = 1024;
        let result = unsafe {
            setsockopt(
                stream.as_raw_fd(),
                SOL_SOCKET,
                SO_SNDBUF,
                (&size as *const c_int).cast(),
                socklen_t::try_from(size_of::<c_int>()).unwrap(),
            )
        };
        assert_eq!(result, 0);
    }

    async fn send_with_descriptor(
        stream: &UnixStream,
        bytes: Vec<u8>,
        descriptor: OwnedFd,
    ) -> Result<()> {
        let mut writer = AncillaryWriter::new(bytes, vec![descriptor]);
        while !writer.is_complete() {
            stream.writable().await?;
            match stream.try_io(Interest::WRITABLE, || writer.try_send(stream.as_fd())) {
                Ok(sent) => assert!(sent > 0),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn receive_frame_with_descriptor(
        stream: &UnixStream,
        expected: &[u8],
        frame_start: u64,
    ) -> Result<()> {
        let reader = AncillaryReader::new(1);
        let mut received = Vec::with_capacity(expected.len());
        let mut descriptor_bundle = None;
        while received.len() < expected.len() {
            stream.readable().await?;
            let frame_offset = frame_start + received.len() as u64;
            let maximum_bytes = expected.len() - received.len();
            match stream.try_io(Interest::READABLE, || {
                reader.receive_limited(stream.as_fd(), frame_offset, maximum_bytes)
            }) {
                Ok((chunk, bundle)) => {
                    if chunk.is_empty() {
                        return Err(Error::new(
                            ErrorKind::UnexpectedEof,
                            "stream ended before the queued frame was received",
                        ));
                    }
                    received.extend_from_slice(chunk.bytes());
                    if let Some(bundle) = bundle {
                        if descriptor_bundle.replace(bundle).is_some() {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "frame received multiple descriptor bundles",
                            ));
                        }
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        assert_eq!(received, expected);
        let descriptor_bundle = descriptor_bundle.expect("frame descriptor bundle");
        assert!(descriptor_bundle.belongs_to(frame_start, expected.len()));
        assert_eq!(descriptor_bundle.into_descriptors().len(), 1);
        Ok(())
    }

    #[test]
    fn opaque_session_fd_budget_is_shared_between_directions() {
        let client_to_backend = Arc::new(QueuedFdBudget::new(2));
        let backend_to_client = Arc::clone(&client_to_backend);

        assert!(client_to_backend.try_reserve(1).unwrap());
        assert!(backend_to_client.try_reserve(1).unwrap());
        assert!(!client_to_backend.try_reserve(1).unwrap());

        backend_to_client.release(1).unwrap();
        assert!(client_to_backend.try_reserve(1).unwrap());
        assert_eq!(client_to_backend.queued(), 2);
    }

    #[tokio::test]
    async fn opaque_pump_uses_queued_fd_limit_above_single_frame_limit() {
        let (left, mut left_peer) = UnixStream::pair().unwrap();
        let (right, mut right_peer) = UnixStream::pair().unwrap();
        use_small_send_buffer(&left);
        use_small_send_buffer(&right);
        let limits = PumpLimits::new(65_536, 1, 131_072, true)
            .unwrap()
            .with_max_queued_fds(2)
            .unwrap();
        let mut pump = spawn(OpaquePump::run(left, right, limits));
        let first_frame = descriptor_frame(1, 32_768);
        let second_frame = descriptor_frame(2, 32_768);
        let (first_descriptor, first_writer) = create_pipe();
        let (second_descriptor, second_writer) = create_pipe();
        send_with_descriptor(&left_peer, first_frame.clone(), first_descriptor)
            .await
            .unwrap();
        send_with_descriptor(&left_peer, second_frame.clone(), second_descriptor)
            .await
            .unwrap();
        left_peer.shutdown().await.unwrap();
        right_peer.shutdown().await.unwrap();

        assert!(
            timeout(Duration::from_millis(100), &mut pump)
                .await
                .is_err()
        );
        timeout(
            Duration::from_secs(2),
            receive_frame_with_descriptor(&right_peer, &first_frame, 0),
        )
        .await
        .unwrap()
        .unwrap();
        timeout(
            Duration::from_secs(2),
            receive_frame_with_descriptor(&right_peer, &second_frame, first_frame.len() as u64),
        )
        .await
        .unwrap()
        .unwrap();
        drop(first_writer);
        drop(second_writer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn opaque_pump_resumes_the_other_direction_after_fd_budget_is_released() {
        let (left, mut left_peer) = UnixStream::pair().unwrap();
        let (right, mut right_peer) = UnixStream::pair().unwrap();
        use_small_send_buffer(&left);
        use_small_send_buffer(&right);
        let limits = PumpLimits::new(65_536, 1, 131_072, true)
            .unwrap()
            .with_max_queued_fds(1)
            .unwrap();
        let pump = spawn(OpaquePump::run(left, right, limits));
        let left_frame = descriptor_frame(1, 32_768);
        let right_frame = descriptor_frame(2, 32_768);
        let (left_descriptor, left_writer) = create_pipe();
        let (right_descriptor, right_writer) = create_pipe();
        send_with_descriptor(&left_peer, left_frame.clone(), left_descriptor)
            .await
            .unwrap();
        send_with_descriptor(&right_peer, right_frame.clone(), right_descriptor)
            .await
            .unwrap();
        left_peer.shutdown().await.unwrap();
        right_peer.shutdown().await.unwrap();

        let received = timeout(Duration::from_secs(2), async {
            try_join!(
                receive_frame_with_descriptor(&left_peer, &right_frame, 0),
                receive_frame_with_descriptor(&right_peer, &left_frame, 0),
            )
        })
        .await
        .unwrap();
        received.unwrap();
        drop(left_writer);
        drop(right_writer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
