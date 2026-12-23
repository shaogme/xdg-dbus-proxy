use std::{
    collections::{HashMap, HashSet},
    io::{Error, ErrorKind, Result},
};

use dbus_wire::{Frame, MessageKind};
use proxy_policy::NameOwnerChange;
use proxy_transport::{FrameDestination, OutboundFrame};

use crate::filter::{processor::FilterProcessor, shared::FrameTools};

use super::{
    HelloBackendState,
    fanout::FanoutResponse,
    virtual_bus::{VirtualBusContext, VirtualBusState, VirtualManagementCall},
};

pub(super) struct OutputMapContext<'a> {
    pub(super) maximum_message_bytes: usize,
    pub(super) max_serial_probes: usize,
    pub(super) hello_request_serial: &'a mut Option<u32>,
    pub(super) hello_backend_states: &'a mut [HelloBackendState],
    pub(super) hello_in_progress: bool,
    pub(super) pending_hello: &'a mut Option<FanoutResponse>,
    pub(super) backend_names: &'a [String],
    pub(super) default_backend: &'a str,
    pub(super) processors: &'a [FilterProcessor],
    pub(super) virtual_bus: &'a mut VirtualBusState,
    pub(super) virtual_management_calls: &'a mut HashMap<(usize, u32), VirtualManagementCall>,
    pub(super) client_method_calls: &'a mut HashMap<u32, (usize, u32)>,
    pub(super) next_client_serial: &'a mut u32,
    pub(super) used_client_serials: &'a mut HashSet<u32>,
}

pub(super) struct OutputMapper;

impl OutputMapper {
    pub(super) fn map(
        context: &mut OutputMapContext<'_>,
        backend_index: usize,
        outputs: Vec<OutboundFrame>,
        owner_change: Option<NameOwnerChange>,
    ) -> Result<Vec<OutboundFrame>> {
        let mut mapped = Vec::with_capacity(outputs.len());
        for output in outputs {
            let parts = output.into_parts();
            match parts.destination {
                FrameDestination::Backend => mapped.push(OutboundFrame::new(
                    FrameDestination::BackendAt(backend_index),
                    parts.bytes,
                    parts.descriptors,
                )),
                FrameDestination::BackendAt(target) => mapped.push(OutboundFrame::new(
                    FrameDestination::BackendAt(target),
                    parts.bytes,
                    parts.descriptors,
                )),
                FrameDestination::Client => {
                    let frame = Frame::parse(parts.bytes, context.maximum_message_bytes)
                        .map_err(FrameTools::frame_error)?;
                    if *context.hello_request_serial == frame.header().reply_serial()
                        && context.hello_backend_states[backend_index]
                            == HelloBackendState::WaitingForHello
                        && matches!(
                            frame.header().kind(),
                            MessageKind::MethodReturn | MessageKind::Error
                        )
                    {
                        let succeeded = frame.header().kind() == MessageKind::MethodReturn;
                        context.hello_backend_states[backend_index] = if succeeded {
                            HelloBackendState::WaitingForTracker
                        } else {
                            HelloBackendState::Failed
                        };
                        if !context.hello_in_progress
                            && context
                                .hello_backend_states
                                .iter()
                                .all(|state| *state != HelloBackendState::WaitingForHello)
                        {
                            *context.hello_request_serial = None;
                        }
                        if context.hello_in_progress
                            && context.backend_names[backend_index] == context.default_backend
                        {
                            *context.pending_hello = Some(FanoutResponse {
                                backend_index,
                                frame,
                                descriptors: parts.descriptors,
                            });
                        }
                        continue;
                    }
                    let frame = {
                        let mut bus_context = VirtualBusContext {
                            processors: context.processors,
                            backend_names: context.backend_names,
                            default_backend: context.default_backend,
                            virtual_management_calls: context.virtual_management_calls,
                        };
                        let frame = context.virtual_bus.rewrite_virtual_reply(
                            backend_index,
                            frame,
                            &mut bus_context,
                        )?;
                        let frame = context.virtual_bus.rewrite_owner_change(
                            backend_index,
                            frame,
                            owner_change.as_ref(),
                            &bus_context,
                        )?;
                        context.virtual_bus.rewrite_backend_names(
                            backend_index,
                            frame,
                            &bus_context,
                        )?
                    };
                    let original_serial = frame.header().serial();
                    let serial = Self::allocate_client_serial(context)?;
                    let frame = frame
                        .rewrite_serial(serial)
                        .map_err(FrameTools::frame_rewrite_error)?;
                    if frame.header().kind() == MessageKind::MethodCall
                        && frame.header().flags() & 1 == 0
                    {
                        context
                            .client_method_calls
                            .insert(serial, (backend_index, original_serial));
                    }
                    mapped.push(OutboundFrame::new(
                        FrameDestination::Client,
                        frame.into_bytes(),
                        parts.descriptors,
                    ));
                }
            }
        }
        Ok(mapped)
    }

    fn allocate_client_serial(context: &mut OutputMapContext<'_>) -> Result<u32> {
        for _ in 0..=context.max_serial_probes {
            let serial = *context.next_client_serial;
            *context.next_client_serial = if serial <= 1 { u32::MAX } else { serial - 1 };
            if context.used_client_serials.insert(serial) {
                return Ok(serial);
            }
        }
        Err(Error::new(
            ErrorKind::OutOfMemory,
            "virtual client serial space is exhausted",
        ))
    }
}
