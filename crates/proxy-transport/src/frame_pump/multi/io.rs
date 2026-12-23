use std::{
    io::{Error, ErrorKind},
    os::fd::{AsFd, OwnedFd},
    sync::Arc,
};

use dbus_wire::FdBundle;
use tokio::{io::Interest, net::UnixStream, sync::mpsc};

use crate::{
    ancillary::{AncillaryReader, AncillaryWriter},
    frame_pump::FilteredPump,
    pump::PumpLimits,
};

pub(super) enum MultiPumpEvent {
    ReadReady {
        stream_index: usize,
    },
    ReadNotReady {
        stream_index: usize,
    },
    Read {
        stream_index: usize,
        bytes: Vec<u8>,
        bundle: Option<FdBundle>,
    },
    WriteComplete {
        stream_index: usize,
        bytes: usize,
        descriptors: usize,
    },
    WriteShutdown(usize),
    Failed(Error),
}

pub(super) struct PendingOutput {
    writer: AncillaryWriter,
    bytes: usize,
    descriptors: usize,
}

impl PendingOutput {
    pub(super) fn new(bytes: Vec<u8>, descriptors: Vec<OwnedFd>) -> Self {
        let byte_count = bytes.len();
        let descriptor_count = descriptors.len();
        Self {
            writer: AncillaryWriter::new(bytes, descriptors),
            bytes: byte_count,
            descriptors: descriptor_count,
        }
    }
}

pub(super) enum WriteCommand {
    Frame(PendingOutput),
    Shutdown,
}

pub(super) enum MultiReadCommand {
    Read { maximum_bytes: usize },
    Permit { maximum_descriptors: usize },
}

pub(super) struct MultiIo;

impl MultiIo {
    pub(super) async fn read_pump_stream(
        stream_index: usize,
        stream: Arc<UnixStream>,
        limits: PumpLimits,
        mut commands: mpsc::Receiver<MultiReadCommand>,
        events: mpsc::Sender<MultiPumpEvent>,
    ) {
        let reader = AncillaryReader::new(limits.max_fds());
        let mut received_bytes = 0u64;
        while let Some(command) = commands.recv().await {
            let maximum_bytes = match command {
                MultiReadCommand::Read { maximum_bytes } => maximum_bytes,
                MultiReadCommand::Permit { .. } => {
                    let _ = events
                        .send(MultiPumpEvent::Failed(Error::other(
                            "frame input task received a permit without a pending read",
                        )))
                        .await;
                    return;
                }
            };
            loop {
                if let Err(error) = stream.readable().await {
                    let _ = events.send(MultiPumpEvent::Failed(error)).await;
                    return;
                }
                if events
                    .send(MultiPumpEvent::ReadReady { stream_index })
                    .await
                    .is_err()
                {
                    return;
                }
                let maximum_descriptors = match commands.recv().await {
                    Some(MultiReadCommand::Permit {
                        maximum_descriptors,
                    }) => maximum_descriptors,
                    Some(MultiReadCommand::Read { .. }) => {
                        let _ = events
                            .send(MultiPumpEvent::Failed(Error::other(
                                "frame input task received a read before its FD permit",
                            )))
                            .await;
                        return;
                    }
                    None => return,
                };
                match stream.try_io(Interest::READABLE, || {
                    reader.receive_limited_with_max_descriptors(
                        stream.as_fd(),
                        received_bytes,
                        maximum_bytes,
                        maximum_descriptors,
                    )
                }) {
                    Ok((chunk, bundle)) => {
                        let bytes = chunk.into_bytes();
                        received_bytes = match received_bytes.checked_add(bytes.len() as u64) {
                            Some(offset) => offset,
                            None => {
                                let _ = events
                                    .send(MultiPumpEvent::Failed(Error::new(
                                        ErrorKind::InvalidData,
                                        "stream byte offset overflow",
                                    )))
                                    .await;
                                return;
                            }
                        };
                        let is_eof = bytes.is_empty();
                        if events
                            .send(MultiPumpEvent::Read {
                                stream_index,
                                bytes,
                                bundle,
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if is_eof {
                            return;
                        }
                        break;
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if events
                            .send(MultiPumpEvent::ReadNotReady { stream_index })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(error)
                        if maximum_descriptors < limits.max_fds()
                            && error.to_string() == "truncated ancillary data" =>
                    {
                        let _ = events
                            .send(MultiPumpEvent::Failed(Error::new(
                                ErrorKind::OutOfMemory,
                                "multi-backend session FD queue limit exceeded",
                            )))
                            .await;
                        return;
                    }
                    Err(error) => {
                        let _ = events.send(MultiPumpEvent::Failed(error)).await;
                        return;
                    }
                }
            }
        }
    }

    pub(super) async fn write_pump_stream(
        stream_index: usize,
        stream: Arc<UnixStream>,
        mut commands: mpsc::Receiver<WriteCommand>,
        events: mpsc::Sender<MultiPumpEvent>,
    ) {
        while let Some(command) = commands.recv().await {
            match command {
                WriteCommand::Frame(mut output) => {
                    while !output.writer.is_complete() {
                        if let Err(error) = stream.writable().await {
                            let _ = events.send(MultiPumpEvent::Failed(error)).await;
                            return;
                        }
                        match stream.try_io(Interest::WRITABLE, || {
                            output.writer.try_send(stream.as_fd())
                        }) {
                            Ok(_) => {}
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                            Err(error) => {
                                let _ = events.send(MultiPumpEvent::Failed(error)).await;
                                return;
                            }
                        }
                    }
                    if events
                        .send(MultiPumpEvent::WriteComplete {
                            stream_index,
                            bytes: output.bytes,
                            descriptors: output.descriptors,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                WriteCommand::Shutdown => {
                    if let Err(error) = FilteredPump::shutdown_write(&stream) {
                        let _ = events.send(MultiPumpEvent::Failed(error)).await;
                    } else if events
                        .send(MultiPumpEvent::WriteShutdown(stream_index))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    return;
                }
            }
        }
    }
}
