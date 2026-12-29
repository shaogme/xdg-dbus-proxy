use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::{Error, ErrorKind, Result},
    mem::take,
    os::fd::OwnedFd,
    time::Instant,
};

use dbus_wire::{Frame, Header, MessageBuilder, MessageKind};
use proxy_policy::NameOwnerChange;
use proxy_transport::{FrameDestination, FrameDirection, FrameProcessor, OutboundFrame};

use crate::{
    filter::shared::FrameTools,
    logging::{LogDecision, PolicyLogReason},
};

use super::{
    super::processor::FilterProcessor,
    HelloBackendState,
    output::{OutputMapContext, OutputMapper},
    virtual_bus::{VirtualBusContext, VirtualBusState, VirtualManagementCall, VirtualReplyParts},
};

#[derive(Clone, Copy)]
pub(super) enum MatchChangeOperation {
    Add,
    Remove,
}

impl MatchChangeOperation {
    pub(super) fn inverse_member(self) -> &'static str {
        match self {
            Self::Add => "RemoveMatch",
            Self::Remove => "AddMatch",
        }
    }
}

pub(super) enum FanoutCallKind {
    MatchChange {
        operation: MatchChangeOperation,
        rule: Option<String>,
    },
    ActivatableNames {
        request: Box<Header>,
        names: BTreeSet<(usize, String)>,
    },
}

pub(super) struct FanoutResponse {
    pub(super) backend_index: usize,
    pub(super) frame: Frame,
    pub(super) descriptors: Vec<OwnedFd>,
}

pub(super) struct FanoutCall {
    pub(super) request_serial: u32,
    pub(super) request_header: Header,
    pub(super) failed: bool,
    pub(super) pending_backends: HashSet<usize>,
    pub(super) successful_backends: HashSet<usize>,
    pub(super) compensating: bool,
    pub(super) compensation_failed: bool,
    pub(super) kind: FanoutCallKind,
    pub(super) response: Option<FanoutResponse>,
}

pub(super) enum FanoutFailureOutput {
    Empty,
    Client(Vec<OutboundFrame>),
    Backend {
        backend_index: usize,
        outputs: Vec<OutboundFrame>,
    },
}

pub(super) struct FanoutCallTools;

impl FanoutCallTools {
    pub(super) fn discard_match_change(processors: &mut [FilterProcessor], request_serial: u32) {
        for processor in processors {
            processor.discard_match_change(request_serial);
        }
    }

    pub(super) fn failure_output(
        call: FanoutCall,
        client_serial: Option<u32>,
    ) -> Result<FanoutFailureOutput> {
        if call.request_header.flags() & 1 != 0 {
            return Ok(FanoutFailureOutput::Empty);
        }
        if call.failed {
            let serial = client_serial.ok_or_else(|| {
                Error::new(ErrorKind::InvalidData, "missing failed fanout reply serial")
            })?;
            return Ok(FanoutFailureOutput::Client(FrameTools::synthetic_error(
                &call.request_header,
                "org.freedesktop.DBus.Error.NoReply",
                "A backend did not confirm the bus operation.",
                FrameDestination::Client,
                serial,
            )?));
        }
        let Some(response) = call.response else {
            return Ok(FanoutFailureOutput::Empty);
        };
        Ok(FanoutFailureOutput::Backend {
            backend_index: response.backend_index,
            outputs: vec![OutboundFrame::new(
                FrameDestination::Client,
                response.frame.into_bytes(),
                response.descriptors,
            )],
        })
    }
}

pub(super) struct FanoutStartContext<'a> {
    pub(super) processors: &'a mut [FilterProcessor],
    pub(super) backend_names: &'a [String],
    pub(super) virtual_bus: &'a VirtualBusState,
    pub(super) request_header: Header,
    pub(super) expects_reply: bool,
    pub(super) maximum_message_bytes: usize,
}

pub(super) struct FanoutStart {
    pub(super) outputs: Vec<OutboundFrame>,
    pub(super) call: Option<FanoutCall>,
}

pub(super) struct FanoutCallStarter;

impl FanoutCallStarter {
    pub(super) async fn start(
        context: &mut FanoutStartContext<'_>,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
        kind: FanoutCallKind,
        request_serial: u32,
    ) -> Result<FanoutStart> {
        let is_match_change = matches!(&kind, FanoutCallKind::MatchChange { .. });
        let mut pending_backends = HashSet::new();
        let mut successful_backends = HashSet::new();
        let mut backend_outputs = Vec::new();
        let mut response = None;
        for backend_index in 0..context.processors.len() {
            let copy = Frame::parse(frame.bytes().to_vec(), context.maximum_message_bytes)
                .map_err(FrameTools::frame_error)?;
            let copies = FrameTools::duplicate_descriptors(&descriptors)?;
            let outputs = context.processors[backend_index]
                .process(FrameDirection::ClientToBackend, copy, copies)
                .await?;
            for output in outputs {
                let parts = output.into_parts();
                match parts.destination {
                    FrameDestination::Backend => {
                        pending_backends.insert(backend_index);
                        let bytes = if is_match_change {
                            context.virtual_bus.rewrite_match_rule_bytes_for_backend(
                                &context.backend_names[backend_index],
                                parts.bytes,
                                context.maximum_message_bytes,
                            )?
                        } else {
                            parts.bytes
                        };
                        backend_outputs.push(OutboundFrame::new(
                            FrameDestination::BackendAt(backend_index),
                            bytes,
                            parts.descriptors,
                        ));
                    }
                    FrameDestination::BackendAt(target) => {
                        pending_backends.insert(target);
                        let bytes = if is_match_change {
                            context.virtual_bus.rewrite_match_rule_bytes_for_backend(
                                &context.backend_names[target],
                                parts.bytes,
                                context.maximum_message_bytes,
                            )?
                        } else {
                            parts.bytes
                        };
                        backend_outputs.push(OutboundFrame::new(
                            FrameDestination::BackendAt(target),
                            bytes,
                            parts.descriptors,
                        ));
                    }
                    FrameDestination::Client => {
                        let reply = Frame::parse(parts.bytes, context.maximum_message_bytes)
                            .map_err(FrameTools::frame_error)?;
                        if is_match_change && reply.header().kind() == MessageKind::MethodReturn {
                            successful_backends.insert(backend_index);
                        }
                        let candidate = FanoutResponse {
                            backend_index,
                            frame: reply,
                            descriptors: parts.descriptors,
                        };
                        if response.as_ref().is_none_or(|current: &FanoutResponse| {
                            candidate.frame.header().kind() == MessageKind::Error
                                && current.frame.header().kind() != MessageKind::Error
                        }) {
                            response = Some(candidate);
                        }
                    }
                }
            }
        }
        if !context.expects_reply && !is_match_change {
            return Ok(FanoutStart {
                outputs: backend_outputs,
                call: None,
            });
        }
        Ok(FanoutStart {
            outputs: backend_outputs,
            call: Some(FanoutCall {
                request_serial,
                request_header: context.request_header.clone(),
                failed: false,
                pending_backends,
                successful_backends,
                compensating: false,
                compensation_failed: false,
                kind,
                response,
            }),
        })
    }
}

pub(super) struct FanoutReplyContext<'a> {
    pub(super) fanout_calls: &'a mut HashMap<u32, FanoutCall>,
    pub(super) maximum_message_bytes: usize,
    pub(super) maximum_names: usize,
}

pub(super) struct FanoutReplyResult {
    pub(super) matched: bool,
    pub(super) outputs: Vec<OutboundFrame>,
    pub(super) completed_call: Option<FanoutCall>,
}

pub(super) struct FanoutReplyCollector;

impl FanoutReplyCollector {
    pub(super) fn collect(
        context: &mut FanoutReplyContext<'_>,
        backend_index: usize,
        mut outputs: Vec<OutboundFrame>,
    ) -> Result<FanoutReplyResult> {
        let mut matched = None;
        for (index, output) in outputs.iter().enumerate() {
            if output.destination() != FrameDestination::Client {
                continue;
            }
            let frame = Frame::parse(output.bytes().to_vec(), context.maximum_message_bytes)
                .map_err(FrameTools::frame_error)?;
            let Some(reply_serial) = frame.header().reply_serial() else {
                continue;
            };
            if context
                .fanout_calls
                .get(&reply_serial)
                .is_some_and(|call| call.pending_backends.contains(&backend_index))
            {
                matched = Some((index, reply_serial));
                break;
            }
        }
        let Some((output_index, request_serial)) = matched else {
            return Ok(FanoutReplyResult {
                matched: false,
                outputs,
                completed_call: None,
            });
        };
        let parts = outputs.remove(output_index).into_parts();
        let frame = Frame::parse(parts.bytes, context.maximum_message_bytes)
            .map_err(FrameTools::frame_error)?;
        let completed = {
            let call = context
                .fanout_calls
                .get_mut(&request_serial)
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "fanout reply lost its call state")
                })?;
            if call.compensating {
                if frame.header().kind() != MessageKind::MethodReturn {
                    call.compensation_failed = true;
                }
            } else {
                match &mut call.kind {
                    FanoutCallKind::MatchChange { .. } => {
                        if frame.header().kind() == MessageKind::MethodReturn {
                            call.successful_backends.insert(backend_index);
                        }
                        if call.response.as_ref().is_none_or(|current| {
                            frame.header().kind() == MessageKind::Error
                                && current.frame.header().kind() != MessageKind::Error
                        }) {
                            call.response = Some(FanoutResponse {
                                backend_index,
                                frame,
                                descriptors: parts.descriptors,
                            });
                        }
                    }
                    FanoutCallKind::ActivatableNames { names, .. } => {
                        if frame.header().kind() == MessageKind::Error {
                            if call.response.as_ref().is_none_or(|current| {
                                current.frame.header().kind() != MessageKind::Error
                            }) {
                                call.response = Some(FanoutResponse {
                                    backend_index,
                                    frame,
                                    descriptors: parts.descriptors,
                                });
                            }
                        } else {
                            if frame.header().kind() != MessageKind::MethodReturn
                                || frame.header().signature() != "as"
                            {
                                return Err(Error::new(
                                    ErrorKind::InvalidData,
                                    "invalid activatable name reply",
                                ));
                            }
                            names.extend(
                                frame
                                    .header()
                                    .decode_body_string_array_limited(
                                        FrameTools::frame_body(&frame),
                                        context.maximum_names,
                                    )
                                    .map_err(|_| {
                                        Error::new(
                                            ErrorKind::InvalidData,
                                            "invalid activatable names",
                                        )
                                    })?
                                    .into_iter()
                                    .map(|name| (backend_index, name)),
                            );
                            if call.response.is_none() {
                                call.response = Some(FanoutResponse {
                                    backend_index,
                                    frame,
                                    descriptors: parts.descriptors,
                                });
                            }
                        }
                    }
                }
            }
            call.pending_backends.remove(&backend_index);
            call.pending_backends.is_empty()
        };
        let completed_call = if completed {
            Some(
                context
                    .fanout_calls
                    .remove(&request_serial)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidData, "fanout call disappeared"))?,
            )
        } else {
            None
        };
        Ok(FanoutReplyResult {
            matched: true,
            outputs,
            completed_call,
        })
    }
}

pub(super) struct FanoutCompletionContext<'a> {
    pub(super) processors: &'a mut [FilterProcessor],
    pub(super) fanout_calls: &'a mut HashMap<u32, FanoutCall>,
    pub(super) maximum_message_bytes: usize,
    pub(super) maximum_names: usize,
    pub(super) client_method_calls: &'a mut HashMap<u32, (usize, u32)>,
    pub(super) virtual_management_calls: &'a mut HashMap<(usize, u32), VirtualManagementCall>,
    pub(super) hello_request_serial: &'a mut Option<u32>,
    pub(super) hello_backend_states: &'a mut [HelloBackendState],
    pub(super) hello_in_progress: &'a mut bool,
    pub(super) pending_hello: &'a mut Option<FanoutResponse>,
    pub(super) backend_names: &'a [String],
    pub(super) default_backend: &'a str,
    pub(super) next_client_serial: &'a mut u32,
    pub(super) virtual_bus: &'a mut VirtualBusState,
}

pub(super) struct FanoutCompletion<'a> {
    context: FanoutCompletionContext<'a>,
}

impl<'a> FanoutCompletion<'a> {
    pub(super) fn new(context: FanoutCompletionContext<'a>) -> Self {
        Self { context }
    }

    pub(super) fn log_policy_decision(&self, decision: LogDecision, reason: PolicyLogReason) {
        if let Some(processor) = self.default_processor() {
            processor.log_policy_decision("client_to_backend", decision, reason, None);
        }
    }

    pub(super) fn log_route_denied(&self, reason: PolicyLogReason) {
        if let Some(processor) = self.default_processor() {
            processor.log_route_denied(reason);
            processor.log_policy_decision("client_to_backend", LogDecision::Deny, reason, None);
        }
    }

    pub(super) fn log_route_selected(&self, backend: &str, reason: PolicyLogReason) {
        if let Some(processor) = self.default_processor() {
            processor.log_route_selected(backend, reason);
        }
    }

    fn default_processor(&self) -> Option<&FilterProcessor> {
        let index = self
            .context
            .backend_names
            .iter()
            .position(|backend| backend == self.context.default_backend)?;
        self.context.processors.get(index)
    }

    pub(super) fn finish_hello_if_ready(&mut self) -> Result<Vec<OutboundFrame>> {
        let context = &mut self.context;
        let default_hello_failed = context
            .pending_hello
            .as_ref()
            .is_some_and(|hello| hello.frame.header().kind() == MessageKind::Error);
        let backends_ready = context
            .hello_backend_states
            .iter()
            .zip(context.processors.iter())
            .all(|(state, processor)| {
                *state == HelloBackendState::Failed
                    || (*state == HelloBackendState::WaitingForTracker
                        && processor.owner_tracker().is_initialized())
            });
        if !*context.hello_in_progress || (!default_hello_failed && !backends_ready) {
            return Ok(Vec::new());
        }
        let Some(hello) = context.pending_hello.take() else {
            return Ok(Vec::new());
        };
        *context.hello_in_progress = false;
        if context
            .hello_backend_states
            .iter()
            .all(|state| *state != HelloBackendState::WaitingForHello)
        {
            *context.hello_request_serial = None;
        }
        self.map_backend_outputs(
            hello.backend_index,
            vec![OutboundFrame::new(
                FrameDestination::Client,
                hello.frame.into_bytes(),
                hello.descriptors,
            )],
            None,
        )
    }

    pub(super) fn collect_fanout_reply(
        &mut self,
        backend_index: usize,
        outputs: &mut Vec<OutboundFrame>,
    ) -> Result<Option<Vec<OutboundFrame>>> {
        let result = {
            let mut context = FanoutReplyContext {
                fanout_calls: self.context.fanout_calls,
                maximum_message_bytes: self.context.maximum_message_bytes,
                maximum_names: self.context.maximum_names,
            };
            FanoutReplyCollector::collect(&mut context, backend_index, take(outputs))?
        };
        if !result.matched {
            *outputs = result.outputs;
            return Ok(None);
        }
        let mut mapped = self.map_backend_outputs(backend_index, result.outputs, None)?;
        if let Some(call) = result.completed_call {
            mapped.extend(self.finish_fanout_call(call)?);
        }
        Ok(Some(mapped))
    }

    pub(super) fn finish_fanout_call(
        &mut self,
        mut call: FanoutCall,
    ) -> Result<Vec<OutboundFrame>> {
        let match_change = matches!(&call.kind, FanoutCallKind::MatchChange { .. });
        let request_serial = call.request_serial;
        if call.compensating {
            if call.compensation_failed {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "backend could not roll back a partial match-rule change",
                ));
            }
            return self.finish_failed_fanout_call(call);
        }
        if call.failed {
            if match_change {
                return self.start_match_compensation(call);
            }
            return self.finish_failed_fanout_call(call);
        }
        let Some(response) = call.response.take() else {
            if match_change {
                if call.successful_backends.is_empty() {
                    FanoutCallTools::discard_match_change(self.context.processors, request_serial);
                } else {
                    return self.start_match_compensation(call);
                }
            }
            return Ok(Vec::new());
        };
        if match_change && response.frame.header().kind() == MessageKind::Error {
            call.response = Some(response);
            return self.start_match_compensation(call);
        }
        if match_change {
            for processor in self.context.processors.iter_mut() {
                if !processor.commit_match_change(request_serial) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "completed match-rule change was not staged",
                    ));
                }
            }
        }
        if call.request_header.flags() & 1 != 0 {
            return Ok(Vec::new());
        }
        let FanoutResponse {
            backend_index,
            frame,
            descriptors,
        } = response;
        match call.kind {
            FanoutCallKind::MatchChange { .. } => self.map_backend_outputs(
                backend_index,
                vec![OutboundFrame::new(
                    FrameDestination::Client,
                    frame.into_bytes(),
                    descriptors,
                )],
                None,
            ),
            FanoutCallKind::ActivatableNames { request, names } => {
                if frame.header().kind() == MessageKind::Error {
                    return self.map_backend_outputs(
                        backend_index,
                        vec![OutboundFrame::new(
                            FrameDestination::Client,
                            frame.into_bytes(),
                            descriptors,
                        )],
                        None,
                    );
                }
                let virtual_context = VirtualBusContext {
                    processors: self.context.processors,
                    backend_names: self.context.backend_names,
                    default_backend: self.context.default_backend,
                    virtual_management_calls: self.context.virtual_management_calls,
                };
                let filtered = self
                    .context
                    .virtual_bus
                    .filter_activatable_names(names, &virtual_context)?;
                let body = MessageBuilder::encode_string_array(&filtered, request.byte_order())
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "cannot encode virtual activatable names",
                        )
                    })?;
                let reply = self
                    .context
                    .virtual_bus
                    .virtual_method_return(VirtualReplyParts {
                        current: frame.header().clone(),
                        request: *request,
                        signature: String::from("as"),
                        body,
                    })?;
                self.log_default_decision(
                    LogDecision::Synthetic,
                    PolicyLogReason::VirtualManagementDecision,
                );
                self.map_backend_outputs(
                    backend_index,
                    vec![OutboundFrame::new(
                        FrameDestination::Client,
                        reply.into_bytes(),
                        descriptors,
                    )],
                    None,
                )
            }
        }
    }

    fn start_match_compensation(&mut self, mut call: FanoutCall) -> Result<Vec<OutboundFrame>> {
        FanoutCallTools::discard_match_change(self.context.processors, call.request_serial);
        let FanoutCallKind::MatchChange { operation, rule } = &call.kind else {
            return self.finish_failed_fanout_call(call);
        };
        if call.successful_backends.is_empty() {
            return self.finish_failed_fanout_call(call);
        }
        let rule = rule.as_deref().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "successful match change has no rule to compensate",
            )
        })?;
        let frame = FrameTools::match_change_call(
            call.request_serial,
            call.request_header.byte_order(),
            operation.inverse_member(),
            rule,
            self.context.maximum_message_bytes,
        )?;
        let mut outputs = Vec::new();
        call.compensating = true;
        call.pending_backends = take(&mut call.successful_backends);
        for backend_index in call.pending_backends.clone() {
            let copy = Frame::parse(frame.bytes().to_vec(), self.context.maximum_message_bytes)
                .map_err(FrameTools::frame_error)?;
            let copy = self
                .context
                .virtual_bus
                .rewrite_match_rule_for_backend(&self.context.backend_names[backend_index], copy)?;
            let backend_outputs =
                self.context.processors[backend_index].forward_match_compensation(copy)?;
            if !backend_outputs.iter().any(|output| {
                matches!(
                    output.destination(),
                    FrameDestination::Backend | FrameDestination::BackendAt(_)
                )
            }) {
                call.pending_backends.remove(&backend_index);
                call.compensation_failed = true;
            }
            outputs.extend(self.map_backend_outputs(backend_index, backend_outputs, None)?);
        }
        if call.pending_backends.is_empty() {
            return self.finish_fanout_call(call);
        }
        if self
            .context
            .fanout_calls
            .insert(call.request_serial, call)
            .is_some()
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "duplicate pending match compensation serial",
            ));
        }
        Ok(outputs)
    }

    fn finish_failed_fanout_call(&mut self, call: FanoutCall) -> Result<Vec<OutboundFrame>> {
        if call.failed && call.request_header.flags() & 1 == 0 {
            self.log_default_decision(
                LogDecision::Synthetic,
                PolicyLogReason::FanoutBackendFailure,
            );
        }
        let serial = (call.failed && call.request_header.flags() & 1 == 0)
            .then(|| self.allocate_client_serial())
            .transpose()?;
        match FanoutCallTools::failure_output(call, serial)? {
            FanoutFailureOutput::Empty => Ok(Vec::new()),
            FanoutFailureOutput::Client(outputs) => Ok(outputs),
            FanoutFailureOutput::Backend {
                backend_index,
                outputs,
            } => self.map_backend_outputs(backend_index, outputs, None),
        }
    }

    fn log_default_decision(&self, decision: LogDecision, reason: PolicyLogReason) {
        if let Some(index) = self
            .context
            .backend_names
            .iter()
            .position(|backend| backend == self.context.default_backend)
            && let Some(processor) = self.context.processors.get(index)
        {
            processor.log_policy_decision(
                "client_to_backend",
                decision,
                reason,
                Some(self.context.default_backend),
            );
        }
    }

    pub(super) fn map_backend_outputs(
        &mut self,
        backend_index: usize,
        outputs: Vec<OutboundFrame>,
        owner_change: Option<NameOwnerChange>,
    ) -> Result<Vec<OutboundFrame>> {
        let context = &mut self.context;
        let mut used_client_serials = context
            .client_method_calls
            .keys()
            .copied()
            .collect::<HashSet<_>>();
        used_client_serials.extend(context.fanout_calls.keys().copied());
        used_client_serials.extend(
            context
                .virtual_management_calls
                .keys()
                .map(|(_, serial)| *serial),
        );
        let mut output_context = OutputMapContext {
            maximum_message_bytes: context.maximum_message_bytes,
            max_serial_probes: context.client_method_calls.len()
                + context.fanout_calls.len()
                + context.virtual_management_calls.len(),
            hello_request_serial: context.hello_request_serial,
            hello_backend_states: context.hello_backend_states,
            hello_in_progress: *context.hello_in_progress,
            pending_hello: context.pending_hello,
            backend_names: context.backend_names,
            default_backend: context.default_backend,
            processors: context.processors,
            virtual_bus: context.virtual_bus,
            virtual_management_calls: context.virtual_management_calls,
            client_method_calls: context.client_method_calls,
            next_client_serial: context.next_client_serial,
            used_client_serials: &mut used_client_serials,
        };
        OutputMapper::map(&mut output_context, backend_index, outputs, owner_change)
    }

    pub(super) fn allocate_client_serial(&mut self) -> Result<u32> {
        let context = &mut self.context;
        let pending = context.client_method_calls.len()
            + context.fanout_calls.len()
            + context.virtual_management_calls.len();
        for _ in 0..=pending {
            let serial = *context.next_client_serial;
            *context.next_client_serial = if serial <= 1 { u32::MAX } else { serial - 1 };
            let has_virtual_call = context
                .virtual_management_calls
                .keys()
                .any(|(_, pending_serial)| *pending_serial == serial);
            if !context.client_method_calls.contains_key(&serial)
                && !context.fanout_calls.contains_key(&serial)
                && !has_virtual_call
            {
                return Ok(serial);
            }
        }
        Err(Error::new(
            ErrorKind::OutOfMemory,
            "virtual client serial space is exhausted",
        ))
    }

    pub(super) fn expire_pending_state(&mut self, now: Instant) -> Result<Vec<OutboundFrame>> {
        let mut expired_client_requests = Vec::new();
        let mut expired_backend_calls = HashSet::new();
        for (backend_index, processor) in self.context.processors.iter_mut().enumerate() {
            let expired = processor.expire_reply_state(now);
            if expired.owner_snapshot_failed {
                self.context.hello_backend_states[backend_index] = HelloBackendState::Failed;
            }
            expired_client_requests.extend(
                expired
                    .client_request_serials
                    .into_iter()
                    .map(|serial| (backend_index, serial)),
            );
            expired_backend_calls.extend(
                expired
                    .backend_call_serials
                    .into_iter()
                    .map(|serial| (backend_index, serial)),
            );
        }
        let expired_client_request_keys = expired_client_requests
            .iter()
            .copied()
            .collect::<HashSet<_>>();
        self.context
            .virtual_management_calls
            .retain(|key, _| !expired_client_request_keys.contains(key));
        self.context
            .client_method_calls
            .retain(|_, (backend, serial)| !expired_backend_calls.contains(&(*backend, *serial)));
        for (backend_index, serial) in &expired_client_requests {
            if let Some(call) = self.context.fanout_calls.get_mut(serial) {
                if call.compensating {
                    call.compensation_failed = true;
                } else {
                    call.failed = true;
                }
                call.pending_backends.remove(backend_index);
            }
        }
        let completed = self
            .context
            .fanout_calls
            .iter()
            .filter_map(|(serial, call)| call.pending_backends.is_empty().then_some(*serial))
            .collect::<Vec<_>>();
        let mut outputs = Vec::new();
        for serial in completed {
            if let Some(call) = self.context.fanout_calls.remove(&serial) {
                outputs.extend(self.finish_fanout_call(call)?);
            }
        }
        Ok(outputs)
    }
}
