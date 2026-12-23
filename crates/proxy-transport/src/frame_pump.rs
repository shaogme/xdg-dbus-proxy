mod multi;

use std::{
    collections::VecDeque,
    future::{Future, pending},
    io::{Error, ErrorKind, Result},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    pin::Pin,
    time::Instant,
};

use dbus_wire::{FdAssociationError, FdBundle, Frame, FrameDecoder, FrameError, FrameFdSet};
use libc::{SHUT_WR, shutdown};
use tokio::{
    io::Interest,
    net::UnixStream,
    pin, select,
    time::{Instant as TokioInstant, sleep_until},
};

use crate::{
    ancillary::{AncillaryReader, AncillaryWriter},
    pump::PumpLimits,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameDirection {
    ClientToBackend,
    BackendToClient,
    BackendToClientAt(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameDestination {
    Client,
    Backend,
    BackendAt(usize),
}

pub struct OutboundFrame {
    destination: FrameDestination,
    bytes: Vec<u8>,
    descriptors: Vec<OwnedFd>,
}

pub struct OutboundFrameParts {
    pub destination: FrameDestination,
    pub bytes: Vec<u8>,
    pub descriptors: Vec<OwnedFd>,
}

pub trait FrameProcessor {
    fn next_deadline(&self) -> Option<Instant> {
        None
    }

    fn expire(&mut self, _now: Instant) -> Result<Vec<OutboundFrame>> {
        Ok(Vec::new())
    }

    fn should_pause_read(&self, _direction: FrameDirection) -> bool {
        false
    }

    fn additional_processing_fds(
        &self,
        _direction: FrameDirection,
        _frame: &Frame,
        _descriptor_count: usize,
    ) -> Result<usize> {
        Ok(0)
    }

    fn process<'a>(
        &'a mut self,
        direction: FrameDirection,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>>;
}

pub struct FilteredPump;

struct InputState {
    direction: FrameDirection,
    decoder: FrameDecoder,
    bundles: VecDeque<FdBundle>,
    bundled_fds: usize,
    received_bytes: u64,
    frame_start: u64,
    eof: bool,
}

pub(super) struct OutputQueues {
    to_client: VecDeque<(AncillaryWriter, usize)>,
    to_backend: VecDeque<(AncillaryWriter, usize)>,
    client_queued: usize,
    backend_queued: usize,
    client_queued_fds: usize,
    backend_queued_fds: usize,
}

struct InputChunk {
    bytes: Vec<u8>,
    bundle: Option<FdBundle>,
}

struct IngestContext<'a, P> {
    input: &'a mut InputState,
    outputs: &'a mut OutputQueues,
    limits: &'a PumpLimits,
    input_queued_fds: &'a mut usize,
    processor: &'a mut P,
}

impl OutputQueues {
    fn enqueue(
        &mut self,
        output: OutboundFrame,
        limits: &PumpLimits,
        input_queued_fds: usize,
    ) -> Result<()> {
        let output = output.into_parts();
        let output_len = output.bytes.len();
        let descriptor_count = output.descriptors.len();
        match output.destination {
            FrameDestination::Client => {
                let queued_bytes = self
                    .client_queued
                    .checked_add(output_len)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "queue size overflow"))?;
                let total_queued_fds = self
                    .client_queued_fds
                    .checked_add(self.backend_queued_fds)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?
                    .checked_add(input_queued_fds)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?
                    .checked_add(descriptor_count)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
                let queued_fds = self
                    .client_queued_fds
                    .checked_add(descriptor_count)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
                if queued_bytes > limits.max_buffered_bytes() {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "client output queue limit exceeded",
                    ));
                }
                if total_queued_fds > limits.max_queued_fds() {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "client output FD queue limit exceeded",
                    ));
                }
                self.client_queued = queued_bytes;
                self.client_queued_fds = queued_fds;
                self.to_client.push_back((
                    AncillaryWriter::new(output.bytes, output.descriptors),
                    descriptor_count,
                ));
            }
            FrameDestination::Backend | FrameDestination::BackendAt(0) => {
                let queued_bytes = self
                    .backend_queued
                    .checked_add(output_len)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "queue size overflow"))?;
                let total_queued_fds = self
                    .client_queued_fds
                    .checked_add(self.backend_queued_fds)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?
                    .checked_add(input_queued_fds)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?
                    .checked_add(descriptor_count)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
                let queued_fds = self
                    .backend_queued_fds
                    .checked_add(descriptor_count)
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
                if queued_bytes > limits.max_buffered_bytes() {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "backend output queue limit exceeded",
                    ));
                }
                if total_queued_fds > limits.max_queued_fds() {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "backend output FD queue limit exceeded",
                    ));
                }
                self.backend_queued = queued_bytes;
                self.backend_queued_fds = queued_fds;
                self.to_backend.push_back((
                    AncillaryWriter::new(output.bytes, output.descriptors),
                    descriptor_count,
                ));
            }
            FrameDestination::BackendAt(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "indexed backend output requires a multi-backend pump",
                ));
            }
        }
        Ok(())
    }
}

impl OutboundFrame {
    pub fn new(destination: FrameDestination, bytes: Vec<u8>, descriptors: Vec<OwnedFd>) -> Self {
        Self {
            destination,
            bytes,
            descriptors,
        }
    }

    pub fn into_parts(self) -> OutboundFrameParts {
        OutboundFrameParts {
            destination: self.destination,
            bytes: self.bytes,
            descriptors: self.descriptors,
        }
    }

    pub fn destination(&self) -> FrameDestination {
        self.destination
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn enqueue_processed_frames(
    messages: Vec<OutboundFrame>,
    outputs: &mut OutputQueues,
    limits: &PumpLimits,
    input_queued_fds: usize,
) -> Result<()> {
    for output in messages {
        let parsed = Frame::parse(output.bytes.clone(), limits.max_message_bytes())
            .map_err(FilteredPump::frame_error)?;
        if parsed.header().unix_fds() as usize != output.descriptors.len()
            || output.descriptors.len() > limits.max_fds()
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "filtered frame descriptor count does not match its header",
            ));
        }
        outputs.enqueue(output, limits, input_queued_fds)?;
    }
    Ok(())
}

impl FilteredPump {
    pub(super) fn decoder(limits: &PumpLimits) -> Result<FrameDecoder> {
        FrameDecoder::new(limits.max_message_bytes()).map_err(|error| {
            Error::new(
                ErrorKind::InvalidData,
                format!("invalid frame limit: {error:?}"),
            )
        })
    }

    pub(super) fn frame_error(error: FrameError) -> Error {
        Error::new(
            ErrorKind::InvalidData,
            format!("invalid D-Bus frame: {error:?}"),
        )
    }

    pub(super) fn fd_error(error: FdAssociationError) -> Error {
        Error::new(
            ErrorKind::InvalidData,
            format!("invalid Unix FD association: {error:?}"),
        )
    }

    pub(super) fn shutdown_write(stream: &UnixStream) -> Result<()> {
        if unsafe { shutdown(stream.as_raw_fd(), SHUT_WR) } < 0 {
            Err(Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub async fn run<P: FrameProcessor + Send>(
        client: UnixStream,
        backend: UnixStream,
        limits: PumpLimits,
        mut processor: P,
    ) -> Result<()> {
        let client_reader = AncillaryReader::new(limits.max_fds());
        let backend_reader = AncillaryReader::new(limits.max_fds());
        let mut client_input = InputState::new(FrameDirection::ClientToBackend, &limits)?;
        let mut backend_input = InputState::new(FrameDirection::BackendToClient, &limits)?;
        let mut outputs = OutputQueues {
            to_client: VecDeque::new(),
            to_backend: VecDeque::new(),
            client_queued: 0,
            backend_queued: 0,
            client_queued_fds: 0,
            backend_queued_fds: 0,
        };
        let mut input_queued_fds = 0usize;
        let mut client_write_closed = false;
        let mut backend_write_closed = false;
        let mut client_read_paused = false;
        let mut backend_read_paused = false;
        let high_water = limits.max_buffered_bytes();
        let low_water = high_water / 2;

        loop {
            if client_input.eof && outputs.to_backend.is_empty() && !backend_write_closed {
                Self::shutdown_write(&backend)?;
                backend_write_closed = true;
            }
            if backend_input.eof && outputs.to_client.is_empty() && !client_write_closed {
                Self::shutdown_write(&client)?;
                client_write_closed = true;
            }
            if client_input.eof
                && backend_input.eof
                && outputs.to_client.is_empty()
                && outputs.to_backend.is_empty()
            {
                return Ok(());
            }

            update_read_pause(
                &mut client_read_paused,
                outputs.backend_queued,
                high_water,
                low_water,
            );
            update_read_pause(
                &mut backend_read_paused,
                outputs.client_queued,
                high_water,
                low_water,
            );

            let can_read_fds = outputs
                .client_queued_fds
                .saturating_add(outputs.backend_queued_fds)
                < limits.max_queued_fds();
            let can_read_client = !client_input.eof
                && !client_read_paused
                && !processor.should_pause_read(FrameDirection::ClientToBackend)
                && can_read_fds
                && outputs
                    .backend_queued
                    .saturating_add(client_input.decoder.buffered_len())
                    < limits.max_buffered_bytes();
            let can_read_backend = !backend_input.eof
                && !backend_read_paused
                && !processor.should_pause_read(FrameDirection::BackendToClient)
                && can_read_fds
                && outputs
                    .client_queued
                    .saturating_add(backend_input.decoder.buffered_len())
                    < limits.max_buffered_bytes();
            let client_read_limit = limits
                .max_buffered_bytes()
                .saturating_sub(
                    outputs
                        .backend_queued
                        .saturating_add(client_input.decoder.buffered_len()),
                )
                .min(
                    client_input
                        .decoder
                        .bytes_until_frame_complete()
                        .map_err(FilteredPump::frame_error)?,
                );
            let backend_read_limit = limits
                .max_buffered_bytes()
                .saturating_sub(
                    outputs
                        .client_queued
                        .saturating_add(backend_input.decoder.buffered_len()),
                )
                .min(
                    backend_input
                        .decoder
                        .bytes_until_frame_complete()
                        .map_err(FilteredPump::frame_error)?,
                );
            let next_deadline = processor.next_deadline();
            let expiration = async {
                match next_deadline {
                    Some(deadline) => sleep_until(TokioInstant::from_std(deadline)).await,
                    None => pending().await,
                }
            };
            pin!(expiration);
            select! {
                biased;
                _ = &mut expiration => {
                    let messages = processor.expire(Instant::now())?;
                    enqueue_processed_frames(
                        messages,
                        &mut outputs,
                        &limits,
                        input_queued_fds,
                    )?;
                }
                ready = client.readable(), if can_read_client => {
                    ready?;
                    match client.try_io(Interest::READABLE, || {
                        client_reader.receive_limited(
                            client.as_fd(),
                            client_input.received_bytes,
                            client_read_limit,
                        )
                    }) {
                        Ok((chunk, bundle)) => {
                            client_input.eof = ingest(
                                InputChunk {
                                    bytes: chunk.into_bytes(),
                                    bundle,
                                },
                                IngestContext {
                                    input: &mut client_input,
                                    outputs: &mut outputs,
                                    limits: &limits,
                                    input_queued_fds: &mut input_queued_fds,
                                    processor: &mut processor,
                                },
                            ).await?;
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
                ready = backend.readable(), if can_read_backend => {
                    ready?;
                    match backend.try_io(Interest::READABLE, || {
                        backend_reader.receive_limited(
                            backend.as_fd(),
                            backend_input.received_bytes,
                            backend_read_limit,
                        )
                    }) {
                        Ok((chunk, bundle)) => {
                            backend_input.eof = ingest(
                                InputChunk {
                                    bytes: chunk.into_bytes(),
                                    bundle,
                                },
                                IngestContext {
                                    input: &mut backend_input,
                                    outputs: &mut outputs,
                                    limits: &limits,
                                    input_queued_fds: &mut input_queued_fds,
                                    processor: &mut processor,
                                },
                            ).await?;
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
                ready = client.writable(), if !outputs.to_client.is_empty() => {
                    ready?;
                    flush_output(
                        &client,
                        &mut outputs.to_client,
                        &mut outputs.client_queued,
                        &mut outputs.client_queued_fds,
                    )?;
                }
                ready = backend.writable(), if !outputs.to_backend.is_empty() => {
                    ready?;
                    flush_output(
                        &backend,
                        &mut outputs.to_backend,
                        &mut outputs.backend_queued,
                        &mut outputs.backend_queued_fds,
                    )?;
                }
                else => return Err(Error::other("filtered frame pump has no runnable I/O operation")),
            }
        }
    }

    pub async fn run_multi<P: FrameProcessor + Send>(
        client: UnixStream,
        backends: Vec<UnixStream>,
        limits: PumpLimits,
        backend_fd_negotiated: Vec<bool>,
        processor: P,
    ) -> Result<()> {
        multi::MultiPump::run(client, backends, limits, backend_fd_negotiated, processor).await
    }
}

impl InputState {
    fn new(direction: FrameDirection, limits: &PumpLimits) -> Result<Self> {
        Ok(Self {
            direction,
            decoder: FilteredPump::decoder(limits)?,
            bundles: VecDeque::new(),
            bundled_fds: 0,
            received_bytes: 0,
            frame_start: 0,
            eof: false,
        })
    }
}

fn update_read_pause(paused: &mut bool, queued_bytes: usize, high_water: usize, low_water: usize) {
    if *paused {
        if queued_bytes <= low_water {
            *paused = false;
        }
    } else if queued_bytes >= high_water {
        *paused = true;
    }
}

async fn ingest<P: FrameProcessor + Send>(
    chunk: InputChunk,
    context: IngestContext<'_, P>,
) -> Result<bool> {
    let IngestContext {
        input,
        outputs,
        limits,
        input_queued_fds,
        processor,
    } = context;
    let InputChunk { bytes, bundle } = chunk;
    if let Some(bundle) = bundle {
        if !limits.unix_fds_negotiated() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "received Unix FDs without bilateral negotiation",
            ));
        }
        input.bundled_fds = input
            .bundled_fds
            .checked_add(bundle.len())
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "input FD queue size overflow"))?;
        *input_queued_fds = input_queued_fds
            .checked_add(bundle.len())
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "input FD queue size overflow"))?;
        let total_queued_fds = outputs
            .client_queued_fds
            .checked_add(outputs.backend_queued_fds)
            .and_then(|queued| queued.checked_add(*input_queued_fds))
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
        if total_queued_fds > limits.max_queued_fds() {
            return Err(Error::new(
                ErrorKind::OutOfMemory,
                "input FD queue limit exceeded",
            ));
        }
        input.bundles.push_back(bundle);
    }
    if bytes.is_empty() {
        if input.decoder.buffered_len() != 0 || !input.bundles.is_empty() || input.bundled_fds != 0
        {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "stream ended in an incomplete D-Bus frame",
            ));
        }
        return Ok(true);
    }
    let chunk_len = bytes.len();
    input
        .decoder
        .push(&bytes)
        .map_err(FilteredPump::frame_error)?;
    input.received_bytes = input
        .received_bytes
        .checked_add(chunk_len as u64)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "stream byte offset overflow"))?;
    while let Some(frame) = input
        .decoder
        .next_frame()
        .map_err(FilteredPump::frame_error)?
    {
        let frame_len = frame.bytes().len();
        let frame_end = input
            .frame_start
            .checked_add(frame_len as u64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "frame offset overflow"))?;
        let mut fds = FrameFdSet::new(input.frame_start, frame_len, limits.max_fds());
        while input
            .bundles
            .front()
            .is_some_and(|item| item.byte_offset() < frame_end)
        {
            let bundle = input
                .bundles
                .pop_front()
                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "FD queue changed"))?;
            input.bundled_fds = input.bundled_fds.saturating_sub(bundle.len());
            *input_queued_fds = input_queued_fds.saturating_sub(bundle.len());
            fds.attach(bundle).map_err(FilteredPump::fd_error)?;
        }
        if frame.header().unix_fds() as usize > limits.max_fds() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "frame exceeds the configured Unix FD limit",
            ));
        }
        let descriptors = fds
            .validate_count(frame.header().unix_fds())
            .map_err(FilteredPump::fd_error)?;
        if !limits.unix_fds_negotiated() && !descriptors.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "frame contains unnegotiated Unix FDs",
            ));
        }
        let held_fds = outputs
            .client_queued_fds
            .checked_add(outputs.backend_queued_fds)
            .and_then(|queued| queued.checked_add(*input_queued_fds))
            .and_then(|queued| queued.checked_add(descriptors.len()))
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
        if held_fds > limits.max_queued_fds() {
            return Err(Error::new(
                ErrorKind::OutOfMemory,
                "session FD queue limit exceeded",
            ));
        }
        let messages = processor
            .process(input.direction, frame, descriptors)
            .await?;
        enqueue_processed_frames(messages, outputs, limits, *input_queued_fds)?;
        input.frame_start = frame_end;
    }
    Ok(false)
}

fn flush_output(
    stream: &UnixStream,
    queue: &mut VecDeque<(AncillaryWriter, usize)>,
    queued_bytes: &mut usize,
    queued_fds: &mut usize,
) -> Result<()> {
    let (writer, _) = queue
        .front_mut()
        .ok_or_else(|| Error::other("output queue was unexpectedly empty"))?;
    match stream.try_io(Interest::WRITABLE, || writer.try_send(stream.as_fd())) {
        Ok(sent) => {
            *queued_bytes = queued_bytes.saturating_sub(sent);
            if writer.is_complete() {
                let (_, descriptor_count) = queue
                    .pop_front()
                    .ok_or_else(|| Error::other("output queue was unexpectedly empty"))?;
                *queued_fds = queued_fds.saturating_sub(descriptor_count);
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        future::Future,
        io::{Error, ErrorKind, Result},
        os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };

    use dbus_wire::{ByteOrder, Frame, MessageBuilder, MessageKind};
    use libc::{F_DUPFD_CLOEXEC, O_CLOEXEC, fcntl, pipe2, read, write};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, Interest},
        join,
        net::UnixStream,
        spawn,
        time::timeout,
    };

    use crate::{
        ancillary::{AncillaryReader, AncillaryWriter},
        pump::PumpLimits,
    };

    use super::{
        FilteredPump, FrameDestination, FrameDirection, FrameProcessor, OutboundFrame, OutputQueues,
    };

    struct ForwardProcessor;

    struct FanoutProcessor;

    struct ReservedFanoutProcessor {
        process_count: Arc<AtomicUsize>,
    }

    struct GatedProcessor {
        paused: bool,
        released: bool,
    }

    struct MultiForwardProcessor {
        backend_count: usize,
    }

    struct DeadlineProcessor {
        deadline: Instant,
        expired: bool,
        frame: Vec<u8>,
    }

    impl DeadlineProcessor {
        fn new() -> Self {
            let frame = MessageBuilder::new(MessageKind::Signal, 7, ByteOrder::Little)
                .path("/org/example/Test")
                .interface("org.example.Test")
                .member("DeadlineExpired")
                .build()
                .unwrap();
            Self {
                deadline: Instant::now() + Duration::from_millis(10),
                expired: false,
                frame,
            }
        }
    }

    impl FrameProcessor for DeadlineProcessor {
        fn next_deadline(&self) -> Option<Instant> {
            (!self.expired).then_some(self.deadline)
        }

        fn expire(&mut self, now: Instant) -> Result<Vec<OutboundFrame>> {
            if now < self.deadline || self.expired {
                return Ok(Vec::new());
            }
            self.expired = true;
            Ok(vec![OutboundFrame::new(
                FrameDestination::Client,
                self.frame.clone(),
                Vec::new(),
            )])
        }

        fn process<'a>(
            &'a mut self,
            _direction: FrameDirection,
            _frame: Frame,
            _descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    impl FrameProcessor for ForwardProcessor {
        fn process<'a>(
            &'a mut self,
            direction: FrameDirection,
            frame: Frame,
            descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            Box::pin(async move {
                let destination = match direction {
                    FrameDirection::ClientToBackend => FrameDestination::Backend,
                    FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                        FrameDestination::Client
                    }
                };
                Ok(vec![OutboundFrame::new(
                    destination,
                    frame.into_bytes(),
                    descriptors,
                )])
            })
        }
    }

    impl FrameProcessor for GatedProcessor {
        fn should_pause_read(&self, direction: FrameDirection) -> bool {
            direction == FrameDirection::ClientToBackend && self.paused
        }

        fn process<'a>(
            &'a mut self,
            direction: FrameDirection,
            frame: Frame,
            descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            Box::pin(async move {
                let destination = match direction {
                    FrameDirection::ClientToBackend => {
                        if !self.released {
                            self.paused = true;
                        }
                        FrameDestination::BackendAt(0)
                    }
                    FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                        self.paused = false;
                        self.released = true;
                        FrameDestination::Client
                    }
                };
                Ok(vec![OutboundFrame::new(
                    destination,
                    frame.into_bytes(),
                    descriptors,
                )])
            })
        }
    }

    impl FrameProcessor for FanoutProcessor {
        fn additional_processing_fds(
            &self,
            _: FrameDirection,
            _: &Frame,
            descriptor_count: usize,
        ) -> Result<usize> {
            Ok(descriptor_count)
        }

        fn process<'a>(
            &'a mut self,
            _: FrameDirection,
            frame: Frame,
            descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            Box::pin(async move {
                let mut descriptors = descriptors.into_iter();
                let descriptor = descriptors.next().ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "fanout frame has no descriptor")
                })?;
                let duplicate = unsafe { fcntl(descriptor.as_raw_fd(), F_DUPFD_CLOEXEC, 0) };
                if duplicate < 0 {
                    return Err(Error::last_os_error());
                }
                let bytes = frame.into_bytes();
                Ok(vec![
                    OutboundFrame::new(
                        FrameDestination::BackendAt(0),
                        bytes.clone(),
                        vec![descriptor],
                    ),
                    OutboundFrame::new(
                        FrameDestination::BackendAt(1),
                        bytes,
                        vec![unsafe { OwnedFd::from_raw_fd(duplicate) }],
                    ),
                ])
            })
        }
    }

    impl FrameProcessor for ReservedFanoutProcessor {
        fn additional_processing_fds(
            &self,
            _: FrameDirection,
            _: &Frame,
            descriptor_count: usize,
        ) -> Result<usize> {
            Ok(descriptor_count)
        }

        fn process<'a>(
            &'a mut self,
            _: FrameDirection,
            frame: Frame,
            descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            self.process_count.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                Ok(vec![OutboundFrame::new(
                    FrameDestination::BackendAt(0),
                    frame.into_bytes(),
                    descriptors,
                )])
            })
        }
    }

    impl FrameProcessor for MultiForwardProcessor {
        fn process<'a>(
            &'a mut self,
            direction: FrameDirection,
            frame: Frame,
            descriptors: Vec<OwnedFd>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
            Box::pin(async move {
                let bytes = frame.into_bytes();
                match direction {
                    FrameDirection::ClientToBackend => {
                        if !descriptors.is_empty() && self.backend_count != 1 {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "test fanout cannot duplicate descriptors",
                            ));
                        }
                        let mut descriptors = Some(descriptors);
                        Ok((0..self.backend_count)
                            .map(|backend_index| {
                                OutboundFrame::new(
                                    FrameDestination::BackendAt(backend_index),
                                    bytes.clone(),
                                    descriptors.take().unwrap_or_default(),
                                )
                            })
                            .collect())
                    }
                    FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                        Ok(vec![OutboundFrame::new(
                            FrameDestination::Client,
                            bytes,
                            descriptors,
                        )])
                    }
                }
            })
        }
    }

    fn large_test_frame() -> Vec<u8> {
        let payload_len = 4096u32;
        let mut body = Vec::with_capacity(payload_len as usize + 4);
        body.extend_from_slice(&payload_len.to_le_bytes());
        body.resize(payload_len as usize + 4, b'x');
        MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("Backpressure")
            .signature("ay")
            .body(body)
            .build()
            .unwrap()
    }

    async fn send_pending_fd(stream: &mut UnixStream, prefix: &[u8]) {
        let mut descriptors = [-1; 2];
        assert_eq!(unsafe { pipe2(descriptors.as_mut_ptr(), O_CLOEXEC) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        drop(unsafe { OwnedFd::from_raw_fd(descriptors[1]) });
        let mut writer = AncillaryWriter::new(prefix.to_vec(), vec![descriptor]);
        while !writer.is_complete() {
            stream.writable().await.unwrap();
            stream
                .try_io(Interest::WRITABLE, || writer.try_send(stream.as_fd()))
                .unwrap();
        }
    }

    #[tokio::test]
    async fn filtered_pump_forwards_complete_frames_and_drains_both_halves() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let pump = spawn(FilteredPump::run(
            client,
            backend,
            PumpLimits::new(1024, 4, 1024, true).unwrap(),
            ForwardProcessor,
        ));
        let frame = [b'l', 9, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        client_peer.write_all(&frame).await.unwrap();
        client_peer.shutdown().await.unwrap();
        let mut received = [0; 16];
        timeout(
            Duration::from_secs(2),
            backend_peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, frame);
        drop(backend_peer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn filtered_pump_expires_processor_state_while_both_streams_are_idle() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, backend_peer) = UnixStream::pair().unwrap();
        let expected = DeadlineProcessor::new().frame;
        let pump = spawn(FilteredPump::run(
            client,
            backend,
            PumpLimits::new(1024, 4, 1024, true).unwrap(),
            DeadlineProcessor::new(),
        ));
        let mut received = vec![0; expected.len()];
        timeout(
            Duration::from_secs(2),
            client_peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, expected);
        drop(client_peer);
        drop(backend_peer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn multi_pump_expires_processor_state_while_all_streams_are_idle() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, backend_peer) = UnixStream::pair().unwrap();
        let expected = DeadlineProcessor::new().frame;
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend],
            PumpLimits::new(1024, 4, 1024, true).unwrap(),
            vec![true],
            DeadlineProcessor::new(),
        ));
        let mut received = vec![0; expected.len()];
        timeout(
            Duration::from_secs(2),
            client_peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, expected);
        drop(client_peer);
        drop(backend_peer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn filtered_pump_aggregates_incomplete_input_fds_across_both_directions() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 1, 1024, true)
            .unwrap()
            .with_max_queued_fds(1)
            .unwrap();
        let pump = spawn(FilteredPump::run(client, backend, limits, ForwardProcessor));
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("PendingFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();

        send_pending_fd(&mut client_peer, &frame[..1]).await;
        send_pending_fd(&mut backend_peer, &frame[..1]).await;

        let error = timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::OutOfMemory);
        assert!(error.to_string().contains("FD queue limit"));
    }

    #[tokio::test]
    async fn multi_backend_pump_aggregates_input_fds_across_backend_streams() {
        let (client, _client_peer) = UnixStream::pair().unwrap();
        let (backend_zero, mut backend_zero_peer) = UnixStream::pair().unwrap();
        let (backend_one, mut backend_one_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 1, 1024, true)
            .unwrap()
            .with_max_queued_fds(1)
            .unwrap();
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend_zero, backend_one],
            limits,
            vec![true, true],
            MultiForwardProcessor { backend_count: 2 },
        ));
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("PendingFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();

        send_pending_fd(&mut backend_zero_peer, &frame[..1]).await;
        send_pending_fd(&mut backend_one_peer, &frame[..1]).await;

        let error = timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::OutOfMemory);
        assert!(error.to_string().contains("FD queue limit"));
    }

    #[tokio::test]
    async fn filtered_pump_pauses_client_reads_until_backend_queue_drains() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let frame = large_test_frame();
        let frame_count = 512;
        let expected = frame.repeat(frame_count);
        let limits = PumpLimits::new(8192, 1, 8192, false).unwrap();
        let pump = spawn(FilteredPump::run(client, backend, limits, ForwardProcessor));
        let mut input_task = spawn(async move {
            for _ in 0..frame_count {
                client_peer.write_all(&frame).await?;
            }
            client_peer.shutdown().await
        });

        assert!(
            timeout(Duration::from_millis(100), &mut input_task)
                .await
                .is_err()
        );
        assert!(!pump.is_finished());
        let mut received = vec![0; expected.len()];
        timeout(
            Duration::from_secs(10),
            backend_peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, expected);
        timeout(Duration::from_secs(10), &mut input_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut eof = [0; 1];
        assert_eq!(backend_peer.read(&mut eof).await.unwrap(), 0);
        drop(backend_peer);
        timeout(Duration::from_secs(10), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn filtered_pump_pauses_backend_reads_until_client_queue_drains() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let frame = large_test_frame();
        let frame_count = 512;
        let expected = frame.repeat(frame_count);
        let limits = PumpLimits::new(8192, 1, 8192, false).unwrap();
        let pump = spawn(FilteredPump::run(client, backend, limits, ForwardProcessor));
        let mut input_task = spawn(async move {
            for _ in 0..frame_count {
                backend_peer.write_all(&frame).await?;
            }
            backend_peer.shutdown().await
        });

        assert!(
            timeout(Duration::from_millis(100), &mut input_task)
                .await
                .is_err()
        );
        assert!(!pump.is_finished());
        let mut received = vec![0; expected.len()];
        timeout(
            Duration::from_secs(10),
            client_peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, expected);
        timeout(Duration::from_secs(10), &mut input_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut eof = [0; 1];
        assert_eq!(client_peer.read(&mut eof).await.unwrap(), 0);
        drop(client_peer);
        timeout(Duration::from_secs(10), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn multi_backend_pump_pauses_fanout_until_all_backend_queues_drain() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend_zero, mut backend_zero_peer) = UnixStream::pair().unwrap();
        let (backend_one, mut backend_one_peer) = UnixStream::pair().unwrap();
        let frame = large_test_frame();
        let frame_count = 512;
        let expected = frame.repeat(frame_count);
        let limits = PumpLimits::new(8192, 1, 8192, false).unwrap();
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend_zero, backend_one],
            limits,
            vec![false, false],
            MultiForwardProcessor { backend_count: 2 },
        ));
        let mut input_task = spawn(async move {
            for _ in 0..frame_count {
                client_peer.write_all(&frame).await?;
            }
            client_peer.shutdown().await
        });

        assert!(
            timeout(Duration::from_millis(100), &mut input_task)
                .await
                .is_err()
        );
        assert!(!pump.is_finished());
        let mut received_zero = vec![0; expected.len()];
        let mut received_one = vec![0; expected.len()];
        let (read_zero, read_one) = timeout(Duration::from_secs(10), async {
            join!(
                backend_zero_peer.read_exact(&mut received_zero),
                backend_one_peer.read_exact(&mut received_one),
            )
        })
        .await
        .unwrap();
        read_zero.unwrap();
        read_one.unwrap();
        assert_eq!(received_zero, expected);
        assert_eq!(received_one, expected);
        timeout(Duration::from_secs(10), &mut input_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut eof = [0; 1];
        assert_eq!(backend_zero_peer.read(&mut eof).await.unwrap(), 0);
        assert_eq!(backend_one_peer.read(&mut eof).await.unwrap(), 0);
        drop(backend_zero_peer);
        drop(backend_one_peer);
        timeout(Duration::from_secs(10), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn multi_backend_pump_honors_processor_pause_until_hello_gate_opens() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend, mut backend_peer) = UnixStream::pair().unwrap();
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("Gate")
            .build()
            .unwrap();
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend],
            PumpLimits::new(1024, 1, 1024, false).unwrap(),
            vec![false],
            GatedProcessor {
                paused: false,
                released: false,
            },
        ));
        let mut client_input = frame.clone();
        client_input.extend_from_slice(&frame);
        client_peer.write_all(&client_input).await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut first = vec![0; frame.len()];
        timeout(Duration::from_secs(2), backend_peer.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, frame);
        let mut unexpected = [0; 1];
        assert!(
            timeout(
                Duration::from_millis(50),
                backend_peer.read(&mut unexpected)
            )
            .await
            .is_err()
        );

        backend_peer.write_all(&frame).await.unwrap();
        let mut client_reply = vec![0; frame.len()];
        timeout(
            Duration::from_secs(2),
            client_peer.read_exact(&mut client_reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(client_reply, frame);

        let mut second = vec![0; frame.len()];
        timeout(Duration::from_secs(2), backend_peer.read_exact(&mut second))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second, frame);
        backend_peer.shutdown().await.unwrap();
        let mut eof = [0; 1];
        assert_eq!(client_peer.read(&mut eof).await.unwrap(), 0);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn filtered_output_queue_caps_descriptors_independently_of_bytes() {
        let mut outputs = OutputQueues {
            to_client: VecDeque::new(),
            to_backend: VecDeque::new(),
            client_queued: 0,
            backend_queued: 0,
            client_queued_fds: 0,
            backend_queued_fds: 0,
        };
        let limits = PumpLimits::new(1024, 1, 1024, true)
            .unwrap()
            .with_max_queued_fds(1)
            .unwrap();
        for index in 0..2 {
            let mut descriptors = [-1; 2];
            assert_eq!(unsafe { pipe2(descriptors.as_mut_ptr(), O_CLOEXEC) }, 0);
            let descriptor = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
            drop(unsafe { OwnedFd::from_raw_fd(descriptors[1]) });
            let output =
                OutboundFrame::new(FrameDestination::Client, vec![index], vec![descriptor]);
            let result = outputs.enqueue(output, &limits, 0);
            if index == 0 {
                assert!(result.is_ok());
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), ErrorKind::OutOfMemory);
                assert!(error.to_string().contains("FD queue limit"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn multi_backend_fd_fanout_uses_the_queue_limit_instead_of_the_frame_limit() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend_zero, mut backend_zero_peer) = UnixStream::pair().unwrap();
        let (backend_one, mut backend_one_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 1, 1024, true)
            .unwrap()
            .with_max_queued_fds(2)
            .unwrap();
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend_zero, backend_one],
            limits,
            vec![true, true],
            FanoutProcessor,
        ));
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("ForwardFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let pipe_writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        let mut frame_writer = AncillaryWriter::new(frame.clone(), vec![descriptor]);
        while !frame_writer.is_complete() {
            client_peer.writable().await.unwrap();
            client_peer
                .try_io(Interest::WRITABLE, || {
                    frame_writer.try_send(client_peer.as_fd())
                })
                .unwrap();
        }
        for backend_peer in [&mut backend_zero_peer, &mut backend_one_peer] {
            backend_peer.readable().await.unwrap();
            let reader = AncillaryReader::new(1);
            let (first, bundle) = backend_peer
                .try_io(Interest::READABLE, || {
                    reader.receive_limited(backend_peer.as_fd(), 0, 1)
                })
                .unwrap();
            assert_eq!(first.bytes(), &frame[..1]);
            assert_eq!(bundle.unwrap().into_descriptors().len(), 1);
            let mut remainder = vec![0; frame.len() - 1];
            backend_peer.read_exact(&mut remainder).await.unwrap();
            assert_eq!(remainder, frame[1..]);
        }
        client_peer.shutdown().await.unwrap();
        for backend_peer in [&mut backend_zero_peer, &mut backend_one_peer] {
            let mut byte = [0; 1];
            let received = timeout(Duration::from_secs(2), backend_peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, 0);
        }
        drop(client_peer);
        drop(backend_zero_peer);
        drop(backend_one_peer);
        drop(pipe_writer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn multi_backend_pump_reserves_fd_fanout_copies_before_processing() {
        let (client, mut client_peer) = UnixStream::pair().unwrap();
        let (backend_zero, _backend_zero_peer) = UnixStream::pair().unwrap();
        let (backend_one, _backend_one_peer) = UnixStream::pair().unwrap();
        let limits = PumpLimits::new(1024, 1, 1024, true)
            .unwrap()
            .with_max_queued_fds(1)
            .unwrap();
        let process_count = Arc::new(AtomicUsize::new(0));
        let pump = spawn(FilteredPump::run_multi(
            client,
            vec![backend_zero, backend_one],
            limits,
            vec![true, true],
            ReservedFanoutProcessor {
                process_count: Arc::clone(&process_count),
            },
        ));
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("ForwardFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();

        send_pending_fd(&mut client_peer, &frame).await;

        let error = timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::OutOfMemory);
        assert!(error.to_string().contains("FD queue limit"));
        assert_eq!(process_count.load(Ordering::Relaxed), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn filtered_pump_keeps_fd_associated_after_a_plain_frame() {
        let plain_frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("BeforeFd")
            .build()
            .unwrap();
        let fd_frame = MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("ForwardFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();
        let (client, client_peer) = UnixStream::pair().unwrap();
        let (backend, backend_peer) = UnixStream::pair().unwrap();
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let pipe_writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        let pump = spawn(FilteredPump::run(
            client,
            backend,
            PumpLimits::new(1024, 4, 1024, true).unwrap(),
            ForwardProcessor,
        ));
        let mut client_peer = client_peer;
        client_peer.write_all(&plain_frame).await.unwrap();
        let mut writer = AncillaryWriter::new(fd_frame.clone(), vec![descriptor]);
        while !writer.is_complete() {
            client_peer.writable().await.unwrap();
            client_peer
                .try_io(Interest::WRITABLE, || writer.try_send(client_peer.as_fd()))
                .unwrap();
        }

        let expected = [plain_frame.as_slice(), fd_frame.as_slice()].concat();
        let reader = AncillaryReader::new(4);
        let mut received = Vec::with_capacity(expected.len());
        let mut fd_bundle = None;
        let mut fd_offset = None;
        while received.len() < expected.len() {
            backend_peer.readable().await.unwrap();
            let read_limit = if received.len() < plain_frame.len() {
                plain_frame.len() - received.len()
            } else {
                fd_frame.len() - (received.len() - plain_frame.len())
            };
            match backend_peer.try_io(Interest::READABLE, || {
                reader.receive_limited(backend_peer.as_fd(), received.len() as u64, read_limit)
            }) {
                Ok((chunk, bundle)) => {
                    received.extend_from_slice(chunk.bytes());
                    if bundle.is_some() {
                        fd_offset = Some(received.len() as u64 - chunk.bytes().len() as u64);
                        fd_bundle = bundle;
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("failed to receive forwarded frame: {error}"),
            }
        }
        assert_eq!(received, expected);
        assert_eq!(fd_offset, Some(plain_frame.len() as u64));
        let descriptors = fd_bundle
            .expect("the second frame's Unix FD bundle")
            .into_descriptors();
        assert_eq!(descriptors.len(), 1);
        assert_eq!(
            unsafe { write(pipe_writer.as_raw_fd(), b"f".as_ptr().cast(), 1,) },
            1
        );
        let mut byte = [0; 1];
        assert_eq!(
            unsafe { read(descriptors[0].as_raw_fd(), byte.as_mut_ptr().cast(), 1) },
            1
        );
        assert_eq!(byte, *b"f");
        drop(descriptors);
        drop(client_peer);
        drop(backend_peer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn filtered_pump_forwards_unix_descriptors_with_their_frame() {
        let (client, client_peer) = UnixStream::pair().unwrap();
        let (backend, backend_peer) = UnixStream::pair().unwrap();
        let (frame_descriptor, pipe_writer) = {
            let mut descriptors = [-1; 2];
            assert_eq!(unsafe { pipe2(descriptors.as_mut_ptr(), O_CLOEXEC) }, 0);
            unsafe {
                (
                    OwnedFd::from_raw_fd(descriptors[0]),
                    OwnedFd::from_raw_fd(descriptors[1]),
                )
            }
        };
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("ForwardFd")
            .signature("h")
            .unix_fds(1)
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();
        let pump = spawn(FilteredPump::run(
            client,
            backend,
            PumpLimits::new(1024, 4, 1024, true).unwrap(),
            ForwardProcessor,
        ));
        let mut writer = AncillaryWriter::new(frame.clone(), vec![frame_descriptor]);
        while !writer.is_complete() {
            client_peer.writable().await.unwrap();
            client_peer
                .try_io(Interest::WRITABLE, || writer.try_send(client_peer.as_fd()))
                .unwrap();
        }
        let reader = AncillaryReader::new(4);
        backend_peer.readable().await.unwrap();
        let (chunk, bundle) = backend_peer
            .try_io(Interest::READABLE, || {
                reader.receive(backend_peer.as_fd(), 0)
            })
            .unwrap();
        assert_eq!(chunk.bytes(), frame);
        let descriptors = bundle
            .expect("forwarded frame descriptors")
            .into_descriptors();
        assert_eq!(descriptors.len(), 1);
        let message = *b"f";
        assert_eq!(
            unsafe {
                write(
                    pipe_writer.as_raw_fd(),
                    message.as_ptr().cast(),
                    message.len(),
                )
            },
            1
        );
        let mut received = [0; 1];
        assert_eq!(
            unsafe {
                read(
                    descriptors[0].as_raw_fd(),
                    received.as_mut_ptr().cast(),
                    received.len(),
                )
            },
            1
        );
        assert_eq!(received, message);
        drop(descriptors);
        drop(client_peer);
        drop(backend_peer);
        timeout(Duration::from_secs(2), pump)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
