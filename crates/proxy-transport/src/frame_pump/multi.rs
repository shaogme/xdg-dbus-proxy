mod io;

use std::{
    collections::VecDeque,
    io::{Error, ErrorKind, Result},
    iter::once,
    sync::Arc,
    time::Instant,
};

use dbus_wire::{FdBundle, Frame, FrameDecoder, FrameFdSet};
use tokio::{
    net::UnixStream,
    select,
    sync::mpsc::{self, error::TrySendError},
    task::JoinSet,
    time::{Instant as TokioInstant, sleep_until},
};

use crate::{
    frame_pump::{FilteredPump, FrameDestination, FrameDirection, FrameProcessor, OutboundFrame},
    pump::PumpLimits,
};

use self::io::{MultiIo, MultiPumpEvent, MultiReadCommand, PendingOutput, WriteCommand};

struct ExpirationQueueContext<'a> {
    pending_outputs: &'a mut [VecDeque<PendingOutput>],
    queued_bytes: &'a mut [usize],
    queued_fds: &'a mut usize,
    input_queued_fds: usize,
    read_fd_reservations: &'a [usize],
    limits: &'a PumpLimits,
    stream_fd_negotiated: &'a [bool],
}

fn queue_expired_outputs(
    messages: Vec<OutboundFrame>,
    context: ExpirationQueueContext<'_>,
) -> Result<()> {
    for message in messages {
        let message = message.into_parts();
        let parsed = Frame::parse(message.bytes.clone(), context.limits.max_message_bytes())
            .map_err(FilteredPump::frame_error)?;
        let descriptor_count = message.descriptors.len();
        if parsed.header().unix_fds() as usize != descriptor_count
            || descriptor_count > context.limits.max_fds()
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "filtered frame descriptor count does not match its header",
            ));
        }
        let target = match message.destination {
            FrameDestination::Client => 0,
            FrameDestination::Backend => {
                if context.pending_outputs.len() != 2 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "unindexed backend output in a multi-backend session",
                    ));
                }
                1
            }
            FrameDestination::BackendAt(backend_index) => backend_index
                .checked_add(1)
                .filter(|index| *index < context.pending_outputs.len())
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "invalid backend output index")
                })?,
        };
        if descriptor_count != 0 && !context.stream_fd_negotiated[target] {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "cannot forward Unix FDs on a link without negotiation",
            ));
        }
        let output_len = message.bytes.len();
        let queued = context.queued_bytes[target]
            .checked_add(output_len)
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "queue size overflow"))?;
        if queued > context.limits.max_buffered_bytes() {
            return Err(Error::new(
                ErrorKind::OutOfMemory,
                "multi-backend output queue limit exceeded",
            ));
        }
        let total_queued_fds = context
            .queued_fds
            .checked_add(context.input_queued_fds)
            .and_then(|queued| queued.checked_add(descriptor_count))
            .and_then(|queued| {
                context
                    .read_fd_reservations
                    .iter()
                    .try_fold(queued, |total, reserved| total.checked_add(*reserved))
            })
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
        if total_queued_fds > context.limits.max_queued_fds() {
            return Err(Error::new(
                ErrorKind::OutOfMemory,
                "multi-backend session FD queue limit exceeded",
            ));
        }
        *context.queued_fds = context
            .queued_fds
            .checked_add(descriptor_count)
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
        context.queued_bytes[target] = queued;
        context.pending_outputs[target]
            .push_back(PendingOutput::new(message.bytes, message.descriptors));
    }
    Ok(())
}

struct MultiInputState {
    direction: FrameDirection,
    unix_fds_negotiated: bool,
    decoder: FrameDecoder,
    bundles: VecDeque<FdBundle>,
    bundled_fds: usize,
    received_bytes: u64,
    frame_start: u64,
    eof: bool,
}

pub(super) struct MultiPump;

impl MultiPump {
    pub(super) async fn run<P: FrameProcessor + Send>(
        client: UnixStream,
        backends: Vec<UnixStream>,
        limits: PumpLimits,
        backend_fd_negotiated: Vec<bool>,
        mut processor: P,
    ) -> Result<()> {
        if backends.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "multi-backend frame pump needs at least one backend",
            ));
        }
        let backend_count = backends.len();
        if backend_fd_negotiated.len() != backend_count {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "backend FD negotiation state does not match the backend count",
            ));
        }
        let mut streams = Vec::with_capacity(backend_count + 1);
        streams.push(Arc::new(client));
        streams.extend(backends.into_iter().map(Arc::new));
        let stream_fd_negotiated = once(limits.unix_fds_negotiated())
            .chain(backend_fd_negotiated)
            .collect::<Vec<_>>();
        let (event_sender, mut events) = mpsc::channel(streams.len().saturating_mul(2).max(2));
        let mut writers = Vec::with_capacity(streams.len());
        let mut readers = Vec::with_capacity(streams.len());
        let mut tasks = JoinSet::new();
        for (stream_index, stream) in streams.iter().cloned().enumerate() {
            let read_stream = Arc::clone(&stream);
            let (read_commands, read_receiver) = mpsc::channel(1);
            readers.push(read_commands);
            let (writer, commands) = mpsc::channel(1);
            writers.push(writer);
            let reader_events = event_sender.clone();
            let reader_limits = limits.clone();
            tasks.spawn(async move {
                MultiIo::read_pump_stream(
                    stream_index,
                    read_stream,
                    reader_limits,
                    read_receiver,
                    reader_events,
                )
                .await;
            });
            let writer_events = event_sender.clone();
            tasks.spawn(async move {
                MultiIo::write_pump_stream(stream_index, stream, commands, writer_events).await;
            });
        }
        drop(event_sender);

        let mut inputs = streams
            .iter()
            .enumerate()
            .map(|(stream_index, _)| {
                let direction = if stream_index == 0 {
                    FrameDirection::ClientToBackend
                } else {
                    FrameDirection::BackendToClientAt(stream_index - 1)
                };
                Ok(MultiInputState {
                    direction,
                    unix_fds_negotiated: stream_fd_negotiated[stream_index],
                    decoder: FilteredPump::decoder(&limits)?,
                    bundles: VecDeque::new(),
                    bundled_fds: 0,
                    received_bytes: 0,
                    frame_start: 0,
                    eof: false,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut pending_outputs = (0..streams.len())
            .map(|_| VecDeque::<PendingOutput>::new())
            .collect::<Vec<_>>();
        let mut queued_bytes = vec![0usize; streams.len()];
        let mut queued_fds = 0usize;
        let mut input_queued_fds = 0usize;
        let mut shutdown_sent = vec![false; streams.len()];
        let mut client_closed = false;
        let mut backend_closed = vec![false; backend_count];
        let mut client_write_closed = false;
        let mut read_pending = vec![false; streams.len()];
        let mut read_ready = vec![false; streams.len()];
        let mut read_fd_reservations = vec![0usize; streams.len()];
        let mut active_read_permit = None;
        let mut read_paused = vec![false; streams.len()];
        let high_water = limits.max_buffered_bytes();
        let low_water = high_water / 2;

        loop {
            for stream_index in 0..writers.len() {
                dispatch_pending(stream_index, &writers, &mut pending_outputs)?;
            }
            if client_closed {
                for backend_index in 0..backend_count {
                    let stream_index = backend_index + 1;
                    if pending_outputs[stream_index].is_empty() && !shutdown_sent[stream_index] {
                        match writers[stream_index].try_send(WriteCommand::Shutdown) {
                            Ok(()) => shutdown_sent[stream_index] = true,
                            Err(TrySendError::Full(_)) => {}
                            Err(TrySendError::Closed(_)) => {
                                return Err(Error::new(
                                    ErrorKind::BrokenPipe,
                                    "backend write task stopped before shutdown",
                                ));
                            }
                        }
                    }
                }
            }
            if client_closed
                && backend_closed.iter().all(|closed| *closed)
                && pending_outputs.iter().all(VecDeque::is_empty)
                && queued_bytes.iter().all(|queued| *queued == 0)
                && !client_write_closed
                && !shutdown_sent[0]
            {
                writers[0]
                    .send(WriteCommand::Shutdown)
                    .await
                    .map_err(|_| Error::new(ErrorKind::BrokenPipe, "client write task stopped"))?;
                shutdown_sent[0] = true;
            }
            if client_closed
                && backend_closed.iter().all(|closed| *closed)
                && pending_outputs.iter().all(VecDeque::is_empty)
                && queued_bytes.iter().all(|queued| *queued == 0)
                && client_write_closed
            {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Ok(());
            }

            if active_read_permit.is_none()
                && let Some(stream_index) = read_ready.iter().position(|ready| *ready)
            {
                let queued = queued_fds
                    .checked_add(input_queued_fds)
                    .and_then(|count| {
                        read_fd_reservations
                            .iter()
                            .try_fold(count, |total, reserved| total.checked_add(*reserved))
                    })
                    .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))?;
                let available = limits.max_queued_fds().saturating_sub(queued);
                let remaining_frame_fds = limits
                    .max_fds()
                    .saturating_sub(inputs[stream_index].bundled_fds);
                let maximum_descriptors = available.min(remaining_frame_fds);
                match readers[stream_index].try_send(MultiReadCommand::Permit {
                    maximum_descriptors,
                }) {
                    Ok(()) => {
                        read_ready[stream_index] = false;
                        read_fd_reservations[stream_index] = maximum_descriptors;
                        active_read_permit = Some(stream_index);
                    }
                    Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Closed(_)) => {
                        return Err(Error::new(
                            ErrorKind::BrokenPipe,
                            "frame input task stopped before read permit",
                        ));
                    }
                }
            }

            for stream_index in 0..inputs.len() {
                let output_range = if stream_index == 0 {
                    1..queued_bytes.len()
                } else {
                    0..1
                };
                let output_queues = &queued_bytes[output_range];
                let should_pause = output_queues.iter().any(|queued| *queued >= high_water);
                let can_resume = output_queues.iter().all(|queued| *queued <= low_water);
                if read_paused[stream_index] {
                    if can_resume {
                        read_paused[stream_index] = false;
                    }
                } else if should_pause {
                    read_paused[stream_index] = true;
                }
                if inputs[stream_index].eof
                    || read_pending[stream_index]
                    || read_paused[stream_index]
                    || processor.should_pause_read(inputs[stream_index].direction)
                {
                    continue;
                }
                let output_queue = output_queues.iter().copied().max().unwrap_or(0);
                let queue_capacity = high_water.saturating_sub(
                    output_queue.saturating_add(inputs[stream_index].decoder.buffered_len()),
                );
                let maximum_bytes = queue_capacity.min(
                    inputs[stream_index]
                        .decoder
                        .bytes_until_frame_complete()
                        .map_err(FilteredPump::frame_error)?,
                );
                if maximum_bytes == 0 {
                    continue;
                }
                match readers[stream_index].try_send(MultiReadCommand::Read { maximum_bytes }) {
                    Ok(()) => read_pending[stream_index] = true,
                    Err(TrySendError::Full(_)) => {}
                    Err(TrySendError::Closed(_)) => {
                        return Err(Error::new(
                            ErrorKind::BrokenPipe,
                            "frame input task stopped unexpectedly",
                        ));
                    }
                }
            }

            let event = match processor.next_deadline() {
                Some(deadline) => select! {
                    biased;
                    _ = sleep_until(TokioInstant::from_std(deadline)) => {
                        let messages = processor.expire(Instant::now())?;
                        queue_expired_outputs(
                            messages,
                            ExpirationQueueContext {
                                pending_outputs: &mut pending_outputs,
                                queued_bytes: &mut queued_bytes,
                                queued_fds: &mut queued_fds,
                                input_queued_fds,
                                read_fd_reservations: &read_fd_reservations,
                                limits: &limits,
                                stream_fd_negotiated: &stream_fd_negotiated,
                            },
                        )?;
                        continue;
                    },
                    event = events.recv() => event,
                },
                None => events.recv().await,
            }
            .ok_or_else(|| Error::other("multi-backend frame pump stopped unexpectedly"))?;
            match event {
                MultiPumpEvent::ReadReady { stream_index } => {
                    if !read_pending.get(stream_index).copied().unwrap_or(false) {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "read task became ready without a pending read",
                        ));
                    }
                    read_ready[stream_index] = true;
                }
                MultiPumpEvent::ReadNotReady { stream_index } => {
                    if active_read_permit != Some(stream_index) {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "read task released an inactive FD reservation",
                        ));
                    }
                    read_fd_reservations[stream_index] = 0;
                    active_read_permit = None;
                }
                MultiPumpEvent::Read {
                    stream_index,
                    bytes,
                    bundle,
                } => {
                    read_pending[stream_index] = false;
                    let read_reservation = read_fd_reservations[stream_index];
                    read_fd_reservations[stream_index] = 0;
                    if active_read_permit != Some(stream_index) {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "read task completed without an FD budget reservation",
                        ));
                    }
                    active_read_permit = None;
                    let input = inputs.get_mut(stream_index).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidData, "invalid input stream index")
                    })?;
                    if let Some(bundle) = bundle {
                        if bundle.len() > read_reservation {
                            return Err(Error::new(
                                ErrorKind::OutOfMemory,
                                "input FD queue limit exceeded",
                            ));
                        }
                        if !input.unix_fds_negotiated {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "received Unix FDs without bilateral negotiation",
                            ));
                        }
                        input.bundled_fds =
                            input.bundled_fds.checked_add(bundle.len()).ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "input FD queue size overflow")
                            })?;
                        input_queued_fds =
                            input_queued_fds.checked_add(bundle.len()).ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "input FD queue size overflow")
                            })?;
                        let total_queued_fds = read_fd_reservations
                            .iter()
                            .try_fold(
                                queued_fds.checked_add(input_queued_fds).ok_or_else(|| {
                                    Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                                })?,
                                |total, reserved| total.checked_add(*reserved),
                            )
                            .ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                            })?;
                        if total_queued_fds > limits.max_queued_fds() {
                            return Err(Error::new(
                                ErrorKind::OutOfMemory,
                                "input FD queue limit exceeded",
                            ));
                        }
                        input.bundles.push_back(bundle);
                    }
                    if bytes.is_empty() {
                        if input.decoder.buffered_len() != 0
                            || !input.bundles.is_empty()
                            || input.bundled_fds != 0
                        {
                            return Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "stream ended in an incomplete D-Bus frame",
                            ));
                        }
                        input.eof = true;
                        if stream_index == 0 {
                            client_closed = true;
                        } else {
                            backend_closed[stream_index - 1] = true;
                            if !client_closed {
                                return Err(Error::new(
                                    ErrorKind::UnexpectedEof,
                                    "backend closed before the client",
                                ));
                            }
                        }
                        continue;
                    }
                    let read_len = bytes.len();
                    input
                        .decoder
                        .push(&bytes)
                        .map_err(FilteredPump::frame_error)?;
                    input.received_bytes = input
                        .received_bytes
                        .checked_add(read_len as u64)
                        .ok_or_else(|| {
                            Error::new(ErrorKind::InvalidData, "stream byte offset overflow")
                        })?;
                    while let Some(frame) = input
                        .decoder
                        .next_frame()
                        .map_err(FilteredPump::frame_error)?
                    {
                        let frame_len = frame.bytes().len();
                        let frame_end = input
                            .frame_start
                            .checked_add(frame_len as u64)
                            .ok_or_else(|| {
                                Error::new(ErrorKind::InvalidData, "frame offset overflow")
                            })?;
                        let mut frame_fds =
                            FrameFdSet::new(input.frame_start, frame_len, limits.max_fds());
                        while input
                            .bundles
                            .front()
                            .is_some_and(|item| item.byte_offset() < frame_end)
                        {
                            let bundle = input.bundles.pop_front().ok_or_else(|| {
                                Error::new(ErrorKind::InvalidData, "FD queue changed")
                            })?;
                            input.bundled_fds = input.bundled_fds.saturating_sub(bundle.len());
                            input_queued_fds = input_queued_fds.saturating_sub(bundle.len());
                            frame_fds.attach(bundle).map_err(FilteredPump::fd_error)?;
                        }
                        if frame.header().unix_fds() as usize > limits.max_fds() {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "frame exceeds the configured Unix FD limit",
                            ));
                        }
                        let descriptors = frame_fds
                            .validate_count(frame.header().unix_fds())
                            .map_err(FilteredPump::fd_error)?;
                        if !input.unix_fds_negotiated && !descriptors.is_empty() {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "frame contains unnegotiated Unix FDs",
                            ));
                        }
                        let additional_processing_fds = processor.additional_processing_fds(
                            input.direction,
                            &frame,
                            descriptors.len(),
                        )?;
                        let processing_fds = descriptors
                            .len()
                            .checked_add(additional_processing_fds)
                            .ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                            })?;
                        let held_fds = read_fd_reservations
                            .iter()
                            .try_fold(
                                queued_fds.checked_add(input_queued_fds).ok_or_else(|| {
                                    Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                                })?,
                                |queued, reserved| queued.checked_add(*reserved),
                            )
                            .and_then(|queued| queued.checked_add(processing_fds))
                            .ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                            })?;
                        if held_fds > limits.max_queued_fds() {
                            return Err(Error::new(
                                ErrorKind::OutOfMemory,
                                "multi-backend session FD queue limit exceeded",
                            ));
                        }
                        let messages = processor
                            .process(input.direction, frame, descriptors)
                            .await?;
                        let messages = messages
                            .into_iter()
                            .map(|message| message.into_parts())
                            .collect::<Vec<_>>();
                        let output_fds = messages
                            .iter()
                            .try_fold(0usize, |count, message| {
                                count.checked_add(message.descriptors.len())
                            })
                            .ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                            })?;
                        if output_fds > processing_fds {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "frame processor exceeded its FD reservation",
                            ));
                        }
                        let mut remaining_processing_fds = processing_fds;
                        for message in messages {
                            let parsed =
                                Frame::parse(message.bytes.clone(), limits.max_message_bytes())
                                    .map_err(FilteredPump::frame_error)?;
                            if parsed.header().unix_fds() as usize != message.descriptors.len()
                                || message.descriptors.len() > limits.max_fds()
                            {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    "filtered frame descriptor count does not match its header",
                                ));
                            }
                            let target = match message.destination {
                                FrameDestination::Client => 0,
                                FrameDestination::Backend => {
                                    if backend_count != 1 {
                                        return Err(Error::new(
                                            ErrorKind::InvalidData,
                                            "unindexed backend output in a multi-backend session",
                                        ));
                                    }
                                    1
                                }
                                FrameDestination::BackendAt(backend_index) => backend_index
                                    .checked_add(1)
                                    .filter(|index| *index < writers.len())
                                    .ok_or_else(|| {
                                        Error::new(
                                            ErrorKind::InvalidData,
                                            "invalid backend output index",
                                        )
                                    })?,
                            };
                            let output_len = message.bytes.len();
                            let output_fds = message.descriptors.len();
                            remaining_processing_fds = remaining_processing_fds
                                .checked_sub(output_fds)
                                .ok_or_else(|| {
                                    Error::new(
                                        ErrorKind::InvalidData,
                                        "frame processor exceeded its FD reservation",
                                    )
                                })?;
                            if output_fds != 0 && !stream_fd_negotiated[target] {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    "cannot forward Unix FDs on a link without negotiation",
                                ));
                            }
                            queued_bytes[target] = queued_bytes[target]
                                .checked_add(output_len)
                                .ok_or_else(|| {
                                    Error::new(ErrorKind::OutOfMemory, "queue size overflow")
                                })?;
                            if queued_bytes[target] > limits.max_buffered_bytes() {
                                return Err(Error::new(
                                    ErrorKind::OutOfMemory,
                                    "multi-backend output queue limit exceeded",
                                ));
                            }
                            let total_queued_fds = queued_fds
                                .checked_add(input_queued_fds)
                                .and_then(|queued| queued.checked_add(output_fds))
                                .and_then(|queued| {
                                    read_fd_reservations
                                        .iter()
                                        .try_fold(queued, |total, reserved| {
                                            total.checked_add(*reserved)
                                        })
                                })
                                .and_then(|queued| queued.checked_add(remaining_processing_fds))
                                .ok_or_else(|| {
                                    Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                                })?;
                            if total_queued_fds > limits.max_queued_fds() {
                                return Err(Error::new(
                                    ErrorKind::OutOfMemory,
                                    "multi-backend session FD queue limit exceeded",
                                ));
                            }
                            queued_fds = queued_fds.checked_add(output_fds).ok_or_else(|| {
                                Error::new(ErrorKind::OutOfMemory, "FD queue size overflow")
                            })?;
                            pending_outputs[target]
                                .push_back(PendingOutput::new(message.bytes, message.descriptors));
                        }
                        input.frame_start = frame_end;
                    }
                }
                MultiPumpEvent::WriteComplete {
                    stream_index,
                    bytes,
                    descriptors,
                } => {
                    let queued = queued_bytes.get_mut(stream_index).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidData, "invalid output stream index")
                    })?;
                    *queued = queued.saturating_sub(bytes);
                    queued_fds = queued_fds.saturating_sub(descriptors);
                }
                MultiPumpEvent::WriteShutdown(stream_index) => {
                    if stream_index == 0 {
                        client_write_closed = true;
                    }
                }
                MultiPumpEvent::Failed(error) => return Err(error),
            }
        }
    }
}

fn dispatch_pending(
    stream_index: usize,
    writers: &[mpsc::Sender<WriteCommand>],
    pending_outputs: &mut [VecDeque<PendingOutput>],
) -> Result<()> {
    let Some(output) = pending_outputs[stream_index].pop_front() else {
        return Ok(());
    };
    match writers[stream_index].try_send(WriteCommand::Frame(output)) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(WriteCommand::Frame(output))) => {
            pending_outputs[stream_index].push_front(output);
            Ok(())
        }
        Err(TrySendError::Closed(_)) => Err(Error::new(
            ErrorKind::BrokenPipe,
            "frame output task stopped unexpectedly",
        )),
        Err(TrySendError::Full(WriteCommand::Shutdown)) => Err(Error::other(
            "frame output queue received an unexpected shutdown command",
        )),
    }
}
