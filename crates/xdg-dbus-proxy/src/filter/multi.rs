mod fanout;
mod output;
mod virtual_bus;

use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
    pin::Pin,
    time::Instant,
};

use dbus_wire::{Frame, Header, MessageBuilder, MessageKind};
use proxy_policy::{AccessLevel, NameOwnerChange, PolicyContext, RouteError, Router};
use proxy_transport::{FrameDestination, FrameDirection, FrameProcessor, OutboundFrame};

use self::virtual_bus::{
    HelloBackendState, VirtualBusContext, VirtualBusState, VirtualManagementCall,
};
use fanout::{
    FanoutCall, FanoutCallKind, FanoutCallStarter, FanoutCompletion, FanoutCompletionContext,
    FanoutResponse, FanoutStartContext, MatchChangeOperation,
};

use crate::{
    filter::{
        processor::{BUS_ERROR_NAME_NOT_FOUND, FilterProcessor, VirtualSenderContext},
        shared::{BUS_NAME, FrameTools},
    },
    logging::{LogDecision, PolicyLogReason},
};

pub(crate) struct MultiFilterProcessor {
    processors: Vec<FilterProcessor>,
    backend_names: Vec<String>,
    backend_indexes: HashMap<String, usize>,
    router: Router,
    default_backend: String,
    virtual_bus: VirtualBusState,
    maximum_names: usize,
    maximum_message_bytes: usize,
    next_client_serial: u32,
    client_method_calls: HashMap<u32, (usize, u32)>,
    virtual_management_calls: HashMap<(usize, u32), VirtualManagementCall>,
    fanout_calls: HashMap<u32, FanoutCall>,
    hello_backend_states: Vec<HelloBackendState>,
    hello_in_progress: bool,
    hello_request_serial: Option<u32>,
    pending_hello: Option<FanoutResponse>,
}

impl MultiFilterProcessor {
    pub(crate) fn new(
        router: Router,
        processors: Vec<(String, FilterProcessor)>,
        maximum_names: usize,
        maximum_message_bytes: usize,
    ) -> Result<Self> {
        let mut processors = processors;
        processors.sort_by(|left, right| left.0.cmp(&right.0));
        let mut backend_names = Vec::with_capacity(processors.len());
        let mut backend_indexes = HashMap::with_capacity(processors.len());
        let mut filter_processors = Vec::with_capacity(processors.len());
        for (backend, mut processor) in processors {
            let index = backend_names.len();
            if backend_indexes.insert(backend.clone(), index).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "duplicate multi-backend processor",
                ));
            }
            backend_names.push(backend);
            processor.defer_match_change_commits();
            filter_processors.push(processor);
        }
        let default_backend = router
            .default_backend()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing default backend"))?
            .to_owned();
        for backend in router.backend_names() {
            if !backend_indexes.contains_key(backend) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "multi-backend session is missing a configured backend",
                ));
            }
        }
        let session_id = filter_processors
            .first()
            .map(FilterProcessor::session_id)
            .unwrap_or(0);
        let virtual_bus = VirtualBusState::new(
            router.clone(),
            backend_names.len(),
            maximum_names,
            maximum_message_bytes,
            session_id,
        )?;
        let hello_backend_states = vec![HelloBackendState::WaitingForHello; backend_names.len()];
        Ok(Self {
            processors: filter_processors,
            backend_names,
            backend_indexes,
            router,
            default_backend,
            virtual_bus,
            maximum_names,
            maximum_message_bytes,
            next_client_serial: u32::MAX,
            client_method_calls: HashMap::new(),
            virtual_management_calls: HashMap::new(),
            fanout_calls: HashMap::new(),
            hello_backend_states,
            hello_in_progress: false,
            hello_request_serial: None,
            pending_hello: None,
        })
    }

    fn fanout_completion(&mut self) -> FanoutCompletion<'_> {
        FanoutCompletion::new(FanoutCompletionContext {
            processors: &mut self.processors,
            fanout_calls: &mut self.fanout_calls,
            maximum_message_bytes: self.maximum_message_bytes,
            maximum_names: self.maximum_names,
            client_method_calls: &mut self.client_method_calls,
            virtual_management_calls: &mut self.virtual_management_calls,
            hello_request_serial: &mut self.hello_request_serial,
            hello_backend_states: &mut self.hello_backend_states,
            hello_in_progress: &mut self.hello_in_progress,
            pending_hello: &mut self.pending_hello,
            backend_names: &self.backend_names,
            default_backend: &self.default_backend,
            next_client_serial: &mut self.next_client_serial,
            virtual_bus: &mut self.virtual_bus,
        })
    }

    async fn process_client_message(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        self.sync_unique_name_additions()?;
        if self.hello_in_progress {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "client frame was read while Hello processing is pending",
            ));
        }
        let header = frame.header().clone();
        if matches!(
            header.kind(),
            MessageKind::MethodReturn | MessageKind::Error
        ) {
            let Some(reply_serial) = header.reply_serial() else {
                return Ok(Vec::new());
            };
            let Some((backend_index, processor_serial)) =
                self.client_method_calls.get(&reply_serial).copied()
            else {
                return Ok(Vec::new());
            };
            let frame = frame
                .rewrite_reply_serial(processor_serial)
                .map_err(FrameTools::frame_rewrite_error)?;
            let outputs = self
                .process_at_backend(
                    backend_index,
                    FrameDirection::ClientToBackend,
                    frame,
                    descriptors,
                )
                .await?;
            if !outputs.is_empty() {
                self.client_method_calls.remove(&reply_serial);
            }
            return Ok(outputs);
        }
        let is_hello = FrameTools::is_bus_management_call(&header)
            && header.member() == Some("Hello")
            && header.signature().is_empty();
        if is_hello {
            if !descriptors.is_empty() {
                return Ok(Vec::new());
            }
            let expects_reply = header.flags() & 1 == 0;
            if expects_reply {
                self.hello_in_progress = true;
                self.hello_request_serial = Some(header.serial());
            }
            let mut outputs = Vec::new();
            for backend_index in 0..self.processors.len() {
                let copy = Frame::parse(frame.bytes().to_vec(), self.maximum_message_bytes)
                    .map_err(FrameTools::frame_error)?;
                outputs.extend(
                    self.process_at_backend(
                        backend_index,
                        FrameDirection::ClientToBackend,
                        copy,
                        Vec::new(),
                    )
                    .await?,
                );
            }
            return Ok(outputs);
        }
        if FrameTools::is_bus_management_call(&header)
            && let Some(operation) = match header.member() {
                Some("AddMatch") => Some(MatchChangeOperation::Add),
                Some("RemoveMatch") => Some(MatchChangeOperation::Remove),
                _ => None,
            }
        {
            let rule = FrameTools::decode_first_string(&header, FrameTools::frame_body(&frame));
            return self
                .process_fanout_call(
                    frame,
                    descriptors,
                    FanoutCallKind::MatchChange { operation, rule },
                )
                .await;
        }
        if FrameTools::is_bus_management_call(&header)
            && header.member() == Some("ListActivatableNames")
        {
            return self
                .process_fanout_call(
                    frame,
                    descriptors,
                    FanoutCallKind::ActivatableNames {
                        request: Box::new(header.clone()),
                        names: BTreeSet::new(),
                    },
                )
                .await;
        }
        if FrameTools::is_bus_management_call(&header)
            && header.signature() == "s"
            && header.flags() & 1 == 0
            && descriptors.is_empty()
            && matches!(header.member(), Some("GetNameOwner" | "NameHasOwner"))
            && let Some(name) =
                FrameTools::decode_first_string(&header, FrameTools::frame_body(&frame))
            && Header::is_valid_bus_name(&name)
        {
            return self.process_virtual_owner_query(frame, name);
        }
        if FrameTools::is_bus_management_call(&header)
            && matches!(
                header.member(),
                Some(
                    "GetConnectionUnixProcessID"
                        | "GetConnectionUnixUser"
                        | "GetConnectionCredentials"
                        | "GetConnectionSELinuxSecurityContext"
                        | "GetAdtAuditSessionData"
                )
            )
            && let Some(name) =
                FrameTools::decode_first_string(&header, FrameTools::frame_body(&frame))
            && Header::is_valid_bus_name(&name)
        {
            let target = if name.starts_with(':') {
                let Some(backend) = self.virtual_bus.backend_for_client_unique_name(&name) else {
                    self.fanout_completion()
                        .log_route_denied(PolicyLogReason::NoRoute);
                    return self.denied_management_query(&header);
                };
                let Some(backend_name) = self
                    .virtual_bus
                    .backend_name_for_client_unique_name(&backend, &name)
                else {
                    self.fanout_completion()
                        .log_route_denied(PolicyLogReason::NoRoute);
                    return self.denied_management_query(&header);
                };
                let body = MessageBuilder::encode_string(&backend_name, header.byte_order())
                    .map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "cannot encode queried name")
                    })?;
                let frame = FrameTools::replace_frame_body(frame, body)?;
                (backend, frame)
            } else {
                let target = match self.router.route(Some(&name)) {
                    Ok(target) => target,
                    Err(error) => {
                        let reason = multi_route_error_reason(&error);
                        self.fanout_completion().log_route_denied(reason);
                        return self.denied_management_query(&header);
                    }
                };
                self.fanout_completion()
                    .log_route_selected(&target.backend, PolicyLogReason::Destination);
                (target.backend, frame)
            };
            let Some(&backend_index) = self.backend_indexes.get(&target.0) else {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "management query route selected an unknown backend",
                ));
            };
            return self
                .process_at_backend(
                    backend_index,
                    FrameDirection::ClientToBackend,
                    target.1,
                    descriptors,
                )
                .await;
        }
        if header.kind() == MessageKind::Signal && header.destination().is_none() {
            return self.process_client_broadcast(frame, descriptors).await;
        }
        if FrameTools::is_bus_management_call(&header)
            && matches!(
                header.member(),
                Some("RequestName" | "ReleaseName" | "ListQueuedOwners" | "StartServiceByName")
            )
            && let Some(name) =
                FrameTools::decode_first_string(&header, FrameTools::frame_body(&frame))
            && Header::is_valid_bus_name(&name)
        {
            let target = match self.router.route(Some(&name)) {
                Ok(target) => target,
                Err(_) => {
                    self.fanout_completion()
                        .log_route_denied(PolicyLogReason::NoRoute);
                    return FrameTools::synthetic_error(
                        &header,
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "The proxy policy denied this request.",
                        FrameDestination::Client,
                        self.allocate_client_serial()?,
                    );
                }
            };
            self.fanout_completion()
                .log_route_selected(&target.backend, PolicyLogReason::Destination);
            let Some(&backend_index) = self.backend_indexes.get(&target.backend) else {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "management route selected an unknown backend",
                ));
            };
            return self
                .process_at_backend(
                    backend_index,
                    FrameDirection::ClientToBackend,
                    frame,
                    descriptors,
                )
                .await;
        }
        let selected_backend = match header.destination() {
            Some(destination) if destination.starts_with(':') => {
                self.virtual_bus.backend_for_client_unique_name(destination)
            }
            Some(destination) => self
                .router
                .route(Some(destination))
                .ok()
                .map(|target| target.backend),
            None => self.router.default_backend().map(str::to_owned),
        };
        let Some(backend) = selected_backend else {
            let index = self.backend_indexes[&self.default_backend];
            return self
                .process_at_backend(index, FrameDirection::ClientToBackend, frame, descriptors)
                .await;
        };
        let Some(&backend_index) = self.backend_indexes.get(&backend) else {
            return Ok(Vec::new());
        };
        self.process_at_backend(
            backend_index,
            FrameDirection::ClientToBackend,
            frame,
            descriptors,
        )
        .await
    }

    fn denied_management_query(&mut self, request: &Header) -> Result<Vec<OutboundFrame>> {
        self.fanout_completion().log_policy_decision(
            LogDecision::Synthetic,
            PolicyLogReason::VirtualManagementDecision,
        );
        FrameTools::synthetic_error(
            request,
            "org.freedesktop.DBus.Error.AccessDenied",
            "The proxy policy denied this request.",
            FrameDestination::Client,
            self.allocate_client_serial()?,
        )
    }

    fn process_virtual_owner_query(
        &mut self,
        frame: Frame,
        name: String,
    ) -> Result<Vec<OutboundFrame>> {
        self.sync_unique_name_additions()?;
        let request = frame.header().clone();
        let member = request.member().unwrap_or_default().to_owned();
        let (visible, owner) = {
            let context = VirtualBusContext {
                processors: &self.processors,
                backend_names: &self.backend_names,
                default_backend: &self.default_backend,
                virtual_management_calls: &mut self.virtual_management_calls,
            };
            let view = self.virtual_bus.virtual_view(&context)?;
            let owners = view
                .merged_owner_tracker()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid virtual owner view"))?;
            let default_index = self.backend_indexes[&self.default_backend];
            let processor = &context.processors[default_index];
            let policy_context = PolicyContext {
                owners: &owners,
                peers: None,
                endpoint: None,
                client_unique_name: processor.client_unique_name(),
                client_host_process_id: processor.client_host_process_id(),
                client_namespace_process_id: processor.client_namespace_process_id(),
                router: None,
                backend: None,
            };
            let visible = processor
                .policy()
                .level_for_session(&name, policy_context, processor.session())
                .is_some_and(|level| level >= AccessLevel::See);
            let owner = visible
                .then(|| view.name_owner(&name).ok().flatten())
                .flatten();
            (visible, owner)
        };
        let serial = self.allocate_client_serial()?;
        self.fanout_completion().log_policy_decision(
            if visible {
                LogDecision::Synthetic
            } else {
                LogDecision::Deny
            },
            PolicyLogReason::VirtualManagementDecision,
        );
        if member == "NameHasOwner" {
            return FrameTools::synthetic_boolean_reply(
                &request,
                visible && owner.is_some(),
                serial,
            );
        }
        let Some(owner) = owner else {
            return FrameTools::synthetic_error(
                &request,
                BUS_ERROR_NAME_NOT_FOUND,
                "The requested name has no visible owner.",
                FrameDestination::Client,
                serial,
            );
        };
        let body = MessageBuilder::encode_string(&owner, request.byte_order())
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode virtual owner"))?;
        let mut reply =
            MessageBuilder::new(MessageKind::MethodReturn, serial, request.byte_order())
                .reply_serial(request.serial())
                .sender(BUS_NAME)
                .signature("s")
                .body(body);
        if let Some(destination) = request.sender() {
            reply = reply.destination(destination);
        }
        Ok(vec![OutboundFrame::new(
            FrameDestination::Client,
            reply.build().map_err(|_| {
                Error::new(ErrorKind::InvalidData, "cannot build virtual owner reply")
            })?,
            Vec::new(),
        )])
    }

    async fn process_client_broadcast(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let mut outputs = Vec::new();
        for backend_index in 0..self.processors.len() {
            let copy = Frame::parse(frame.bytes().to_vec(), self.maximum_message_bytes)
                .map_err(FrameTools::frame_error)?;
            let copies = FrameTools::duplicate_descriptors(&descriptors)?;
            outputs.extend(
                self.process_at_backend(
                    backend_index,
                    FrameDirection::ClientToBackend,
                    copy,
                    copies,
                )
                .await?,
            );
        }
        Ok(outputs)
    }

    async fn process_fanout_call(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
        kind: FanoutCallKind,
    ) -> Result<Vec<OutboundFrame>> {
        self.sync_unique_name_additions()?;
        let client_serial = frame.header().serial();
        let request_header = frame.header().clone();
        let expects_reply = frame.header().flags() & 1 == 0;
        let is_match_change = matches!(&kind, FanoutCallKind::MatchChange { .. });
        let request_serial = if is_match_change && !expects_reply {
            self.allocate_client_serial()?
        } else {
            client_serial
        };
        let frame = if is_match_change && !expects_reply {
            FrameTools::expect_reply(frame, request_serial, self.maximum_message_bytes)?
        } else {
            frame
        };
        let mut context = FanoutStartContext {
            processors: &mut self.processors,
            backend_names: &self.backend_names,
            virtual_bus: &self.virtual_bus,
            request_header,
            expects_reply,
            maximum_message_bytes: self.maximum_message_bytes,
        };
        let started =
            FanoutCallStarter::start(&mut context, frame, descriptors, kind, request_serial)
                .await?;
        let Some(call) = started.call else {
            return Ok(started.outputs);
        };
        if call.pending_backends.is_empty() {
            return self.finish_fanout_call(call);
        }
        if self.fanout_calls.insert(request_serial, call).is_some() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "duplicate pending virtual bus call serial",
            ));
        }
        Ok(started.outputs)
    }

    async fn process_at_backend(
        &mut self,
        backend_index: usize,
        direction: FrameDirection,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let frame = match self
            .virtual_bus
            .rewrite_client_destination(&self.backend_names[backend_index], frame)?
        {
            Some(frame) => frame,
            None => return Ok(Vec::new()),
        };
        let frame = if direction == FrameDirection::ClientToBackend {
            self.virtual_bus
                .rewrite_match_rule_for_backend(&self.backend_names[backend_index], frame)?
        } else {
            frame
        };
        let management = if direction == FrameDirection::ClientToBackend {
            VirtualBusState::virtual_management_call(&frame)
        } else {
            None
        };
        let request_serial = frame.header().serial();
        let expects_reply = frame.header().flags() & 1 == 0;
        let client_virtual_unique_name = self.processors[backend_index]
            .client_unique_name()
            .and_then(|unique| {
                self.virtual_bus
                    .client_name_for_backend_unique_name(&self.backend_names[backend_index], unique)
            })
            .map(str::to_owned);
        let outputs = self.processors[backend_index]
            .process_with_virtual_sender(
                direction,
                frame,
                descriptors,
                Some(VirtualSenderContext {
                    client_virtual_sender: None,
                    client_virtual_unique_name,
                }),
            )
            .await?;
        let forwarded = outputs
            .iter()
            .any(|output| output.destination() == FrameDestination::Backend);
        if forwarded
            && expects_reply
            && let Some(call) = management
        {
            self.virtual_management_calls
                .insert((backend_index, request_serial), call);
        }
        self.map_backend_outputs(backend_index, outputs, None)
    }

    async fn process_backend_message(
        &mut self,
        backend_index: usize,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        self.sync_unique_name_additions()?;
        let client_virtual_sender = frame
            .header()
            .sender()
            .and_then(|sender| {
                self.virtual_bus
                    .client_name_for_backend_unique_name(&self.backend_names[backend_index], sender)
            })
            .map(str::to_owned);
        let client_virtual_unique_name = self.processors[backend_index]
            .client_unique_name()
            .and_then(|unique| {
                self.virtual_bus
                    .client_name_for_backend_unique_name(&self.backend_names[backend_index], unique)
            })
            .map(str::to_owned);
        let owner_change = VirtualBusState::decode_owner_change(&frame)?;
        let mut outputs = self.processors[backend_index]
            .process_with_virtual_sender(
                FrameDirection::BackendToClientAt(backend_index),
                frame,
                descriptors,
                Some(VirtualSenderContext {
                    client_virtual_sender,
                    client_virtual_unique_name,
                }),
            )
            .await?;
        self.sync_unique_name_additions()?;
        if let Some(fanout_outputs) = self.collect_fanout_reply(backend_index, &mut outputs)? {
            return Ok(fanout_outputs);
        }
        let mut mapped = self.map_backend_outputs(backend_index, outputs, owner_change)?;
        self.remove_stale_unique_names()?;
        mapped.extend(self.finish_hello_if_ready().await?);
        Ok(mapped)
    }

    async fn finish_hello_if_ready(&mut self) -> Result<Vec<OutboundFrame>> {
        self.fanout_completion().finish_hello_if_ready()
    }

    fn collect_fanout_reply(
        &mut self,
        backend_index: usize,
        outputs: &mut Vec<OutboundFrame>,
    ) -> Result<Option<Vec<OutboundFrame>>> {
        self.fanout_completion()
            .collect_fanout_reply(backend_index, outputs)
    }

    fn finish_fanout_call(&mut self, call: FanoutCall) -> Result<Vec<OutboundFrame>> {
        self.fanout_completion().finish_fanout_call(call)
    }

    fn map_backend_outputs(
        &mut self,
        backend_index: usize,
        outputs: Vec<OutboundFrame>,
        owner_change: Option<NameOwnerChange>,
    ) -> Result<Vec<OutboundFrame>> {
        self.fanout_completion()
            .map_backend_outputs(backend_index, outputs, owner_change)
    }

    fn allocate_client_serial(&mut self) -> Result<u32> {
        self.fanout_completion().allocate_client_serial()
    }

    fn sync_unique_name_additions(&mut self) -> Result<()> {
        let context = VirtualBusContext {
            processors: &self.processors,
            backend_names: &self.backend_names,
            default_backend: &self.default_backend,
            virtual_management_calls: &mut self.virtual_management_calls,
        };
        self.virtual_bus.sync_unique_name_additions(&context)
    }

    fn remove_stale_unique_names(&mut self) -> Result<()> {
        let context = VirtualBusContext {
            processors: &self.processors,
            backend_names: &self.backend_names,
            default_backend: &self.default_backend,
            virtual_management_calls: &mut self.virtual_management_calls,
        };
        self.virtual_bus.remove_stale_unique_names(&context)
    }

    fn expire_pending_state(&mut self, now: Instant) -> Result<Vec<OutboundFrame>> {
        self.fanout_completion().expire_pending_state(now)
    }
}

fn multi_route_error_reason(error: &RouteError) -> PolicyLogReason {
    match error {
        RouteError::Denied(_) => PolicyLogReason::DenyRule,
        _ => PolicyLogReason::NoRoute,
    }
}

impl FrameProcessor for MultiFilterProcessor {
    fn next_deadline(&self) -> Option<Instant> {
        self.processors
            .iter()
            .filter_map(FilterProcessor::next_deadline)
            .min()
    }

    fn expire(&mut self, now: Instant) -> Result<Vec<OutboundFrame>> {
        self.expire_pending_state(now)
    }

    fn should_pause_read(&self, direction: FrameDirection) -> bool {
        direction == FrameDirection::ClientToBackend && self.hello_in_progress
    }

    fn additional_processing_fds(
        &self,
        direction: FrameDirection,
        frame: &Frame,
        descriptor_count: usize,
    ) -> Result<usize> {
        let header = frame.header();
        let fanouts_to_backends = direction == FrameDirection::ClientToBackend
            && (header.kind() == MessageKind::Signal && header.destination().is_none()
                || FrameTools::is_bus_management_call(header)
                    && matches!(
                        header.member(),
                        Some("AddMatch" | "RemoveMatch" | "ListActivatableNames")
                    ));
        if !fanouts_to_backends {
            return Ok(0);
        }
        descriptor_count
            .checked_mul(self.processors.len())
            .ok_or_else(|| Error::new(ErrorKind::OutOfMemory, "FD queue size overflow"))
    }

    fn process<'a>(
        &'a mut self,
        direction: FrameDirection,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
        Box::pin(async move {
            let frame_header = frame.header().clone();
            let mut outputs = self.expire_pending_state(Instant::now())?;
            outputs.extend(self.finish_hello_if_ready().await?);
            let processed = match direction {
                FrameDirection::ClientToBackend => {
                    self.process_client_message(frame, descriptors).await
                }
                FrameDirection::BackendToClientAt(backend_index) => {
                    self.process_backend_message(backend_index, frame, descriptors)
                        .await
                }
                FrameDirection::BackendToClient => Err(Error::new(
                    ErrorKind::InvalidInput,
                    "backend index is required in a multi-backend session",
                )),
            }?;
            for outbound in &processed {
                let (direction_label, backend) = match direction {
                    FrameDirection::ClientToBackend => {
                        let backend = match outbound.destination() {
                            FrameDestination::Backend => Some(self.default_backend.as_str()),
                            FrameDestination::BackendAt(index) => {
                                self.backend_names.get(index).map(String::as_str)
                            }
                            FrameDestination::Client => None,
                        };
                        ("client_to_backend", backend)
                    }
                    FrameDirection::BackendToClientAt(index)
                        if outbound.destination() == FrameDestination::Client =>
                    {
                        (
                            "backend_to_client",
                            self.backend_names.get(index).map(String::as_str),
                        )
                    }
                    FrameDirection::BackendToClientAt(_) | FrameDirection::BackendToClient => {
                        ("backend_to_client", None)
                    }
                };
                if let Some(processor) = self.processors.first()
                    && (direction == FrameDirection::ClientToBackend && backend.is_some()
                        || outbound.destination() == FrameDestination::Client)
                {
                    processor.log_forwarded_frame(
                        direction_label,
                        outbound.bytes().len(),
                        &frame_header,
                        backend,
                    );
                }
            }
            outputs.extend(processed);
            Ok(outputs)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use dbus_wire::{BodyValue, ByteOrder, Frame, MatchRule, MessageBuilder, MessageKind};
    use proxy_policy::{
        AccessLevel, ActivationRule, AliasSpec, NameOwnerChange, NamePattern, NamePatternKind,
        PeerRegistry, Policy, RouteRule, Router, SharedOwnerTracker,
    };
    use proxy_transport::{FrameDestination, FrameDirection, FrameProcessor, OutboundFrame};
    use tokio::time::sleep;

    use super::MultiFilterProcessor;
    use crate::{
        filter::{
            processor::{FilterProcessor, FilterProcessorOptions},
            shared::FrameTools,
        },
        logging::LogHandle,
    };

    fn router() -> Router {
        Router::new(
            [String::from("container"), String::from("host")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    fn processor(
        backend: &str,
        router: Router,
        owners: SharedOwnerTracker,
        reply_timeout: Duration,
    ) -> FilterProcessor {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        policy.add_activation_start(
            ActivationRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
                None,
            )
            .unwrap(),
        );
        FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: backend.to_owned(),
            policy,
            maximum_pending: 8,
            reply_timeout,
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners,
            peers: PeerRegistry::new(),
            client_virtual_unique_name: None,
        })
        .unwrap()
    }

    fn management_processor(
        backend: &str,
        router: Router,
        owners: SharedOwnerTracker,
        reply_timeout: Duration,
        name: NamePattern,
    ) -> FilterProcessor {
        let mut policy = Policy::new();
        policy.add_own(name.clone()).unwrap();
        policy.add_access(AccessLevel::Talk, name).unwrap();
        FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: backend.to_owned(),
            policy,
            maximum_pending: 8,
            reply_timeout,
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners,
            peers: PeerRegistry::new(),
            client_virtual_unique_name: None,
        })
        .unwrap()
    }

    fn multi(reply_timeout: Duration) -> MultiFilterProcessor {
        let router = router();
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let processors = vec![
            (
                String::from("host"),
                processor("host", router.clone(), host_owners.clone(), reply_timeout),
            ),
            (
                String::from("container"),
                processor(
                    "container",
                    router.clone(),
                    container_owners.clone(),
                    reply_timeout,
                ),
            ),
        ];
        for owners in [&host_owners, &container_owners] {
            assert!(owners.claim_snapshot());
            owners.begin_snapshot().unwrap();
            owners.apply_snapshot([]).unwrap();
            owners.finish_snapshot(true);
        }
        MultiFilterProcessor::new(router, processors, 32, 4096).unwrap()
    }

    fn multi_with_denied_management_name(reply_timeout: Duration) -> MultiFilterProcessor {
        let name = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let router = Router::new(
            [String::from("container"), String::from("host")],
            Some(String::from("host")),
            vec![RouteRule::new(name.clone(), "container")],
            vec![name.clone()],
            Vec::new(),
        )
        .unwrap();
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let processors = vec![
            (
                String::from("host"),
                management_processor(
                    "host",
                    router.clone(),
                    host_owners.clone(),
                    reply_timeout,
                    name.clone(),
                ),
            ),
            (
                String::from("container"),
                management_processor(
                    "container",
                    router.clone(),
                    container_owners.clone(),
                    reply_timeout,
                    name,
                ),
            ),
        ];
        for owners in [&host_owners, &container_owners] {
            assert!(owners.claim_snapshot());
            owners.begin_snapshot().unwrap();
            owners.apply_snapshot([]).unwrap();
            owners.finish_snapshot(true);
        }
        MultiFilterProcessor::new(router, processors, 32, 4096).unwrap()
    }

    fn hello_call() -> Frame {
        hello_call_with_flags(0)
    }

    fn hello_call_with_flags(flags: u8) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .flags(flags)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("Hello")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn hello_call_without_destination() -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("Hello")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn named_management_call(serial: u32, member: &str, name: &str) -> Frame {
        let mut body = MessageBuilder::encode_string(name, ByteOrder::Little).unwrap();
        let signature = match member {
            "RequestName" | "StartServiceByName" => {
                while body.len() % 4 != 0 {
                    body.push(0);
                }
                body.extend_from_slice(&0u32.to_le_bytes());
                "su"
            }
            _ => "s",
        };
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member(member)
                .destination("org.freedesktop.DBus")
                .signature(signature)
                .body(body)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn match_rule_call(serial: u32, member: &str, rule: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member(member)
                .destination("org.freedesktop.DBus")
                .signature("s")
                .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn no_reply_match_rule_call(serial: u32, member: &str, rule: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                .flags(1)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member(member)
                .destination("org.freedesktop.DBus")
                .signature("s")
                .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn subscription_signal() -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 50, ByteOrder::Little)
                .path("/org/example/Signal")
                .interface("org.example.Signal")
                .member("Changed")
                .sender("org.example.Service")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn signal_from(sender: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 50, ByteOrder::Little)
                .path("/org/example/Signal")
                .interface("org.example.Signal")
                .member("Changed")
                .sender(sender)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn method_return(reply_serial: u32, destination: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodReturn, 60, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(destination)
                .reply_serial(reply_serial)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn match_error(reply_serial: u32, destination: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::Error, 61, ByteOrder::Little)
                .error_name("org.freedesktop.DBus.Error.OOM")
                .sender("org.freedesktop.DBus")
                .destination(destination)
                .reply_serial(reply_serial)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn hello_reply(serial: u32, unique_name: &str) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodReturn, 10, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .reply_serial(serial)
                .signature("s")
                .body(MessageBuilder::encode_string(unique_name, ByteOrder::Little).unwrap())
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    fn error_reply(serial: u32) -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::Error, 11, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.20")
                .error_name("org.freedesktop.DBus.Error.Failed")
                .reply_serial(serial)
                .signature("s")
                .body(
                    MessageBuilder::encode_string("backend rejected Hello", ByteOrder::Little)
                        .unwrap(),
                )
                .build()
                .unwrap(),
            4096,
        )
        .unwrap()
    }

    async fn complete_hello(multi: &mut MultiFilterProcessor) -> usize {
        let outputs = multi
            .process(FrameDirection::ClientToBackend, hello_call(), Vec::new())
            .await
            .unwrap();
        let host_index = multi.backend_indexes["host"];
        for backend_index in 0..multi.processors.len() {
            let call = outputs
                .iter()
                .find(|output| output.destination() == FrameDestination::BackendAt(backend_index))
                .unwrap();
            let serial = Frame::parse(call.bytes().to_vec(), 4096)
                .unwrap()
                .header()
                .serial();
            let name = if backend_index == host_index {
                ":1.20"
            } else {
                ":1.51"
            };
            multi
                .process(
                    FrameDirection::BackendToClientAt(backend_index),
                    hello_reply(serial, name),
                    Vec::new(),
                )
                .await
                .unwrap();
        }
        host_index
    }

    #[tokio::test]
    async fn backend_callback_destinations_use_only_the_current_backend_owners() {
        let mut multi = multi(Duration::from_secs(30));
        let host_index = complete_hello(&mut multi).await;
        let container_index = multi.backend_indexes["container"];
        assert_eq!(
            multi.processors[host_index].client_unique_name(),
            Some(":1.20")
        );
        assert_eq!(
            multi.processors[container_index].client_unique_name(),
            Some(":1.51")
        );
        multi.processors[host_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.ClientService",
                None,
                Some(String::from(":1.20")),
            ))
            .unwrap();
        multi.processors[container_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.ClientService",
                None,
                Some(String::from(":1.20")),
            ))
            .unwrap();
        multi.processors[container_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.ContainerService",
                None,
                Some(String::from(":1.51")),
            ))
            .unwrap();
        for index in [host_index, container_index] {
            multi.processors[index]
                .owner_tracker()
                .observe_change(NameOwnerChange::new(
                    "org.example.Service",
                    None,
                    Some(String::from(":1.42")),
                ))
                .unwrap();
        }

        let callback = |serial, destination| {
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/example/Service")
                    .interface("org.example.Service")
                    .member("Callback")
                    .sender("org.example.Service")
                    .destination(destination)
                    .build()
                    .unwrap(),
                4096,
            )
            .unwrap()
        };
        let signal = |serial, destination| {
            Frame::parse(
                MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
                    .path("/org/example/Events")
                    .interface("org.example.Events")
                    .member("Changed")
                    .sender("org.example.Service")
                    .destination(destination)
                    .build()
                    .unwrap(),
                4096,
            )
            .unwrap()
        };

        let host_call = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                callback(70, "org.example.ClientService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            host_call
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
        let host_signal = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                signal(71, "org.example.ClientService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            host_signal
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );

        let container_call = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                callback(72, "org.example.ClientService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            !container_call
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
        let container_signal = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                signal(73, "org.example.ClientService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            !container_signal
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );

        let container_owned_call = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                callback(74, "org.example.ContainerService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            container_owned_call
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
        let container_owned_signal = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                signal(75, "org.example.ContainerService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            container_owned_signal
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );

        let cross_backend_call = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                callback(76, "org.example.ContainerService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            !cross_backend_call
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
        let cross_backend_signal = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                signal(77, "org.example.ContainerService"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            !cross_backend_signal
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
    }

    #[tokio::test]
    async fn hello_corrects_a_unique_name_mapped_before_its_reply_arrives() {
        let mut multi = multi(Duration::from_secs(30));
        let host_index = multi.backend_indexes["host"];
        multi.processors[host_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                ":1.20",
                None,
                Some(String::from(":1.20")),
            ))
            .unwrap();
        multi.sync_unique_name_additions().unwrap();
        assert_ne!(
            multi
                .virtual_bus
                .client_name_for_backend_unique_name("host", ":1.20"),
            Some(":1.20")
        );

        complete_hello(&mut multi).await;

        assert_eq!(
            multi
                .virtual_bus
                .client_name_for_backend_unique_name("host", ":1.20"),
            Some(":1.20")
        );
    }

    #[tokio::test]
    async fn owner_queries_use_visibility_from_the_merged_virtual_tracker() {
        let service = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let router = Router::new(
            [String::from("container"), String::from("host")],
            Some(String::from("host")),
            vec![RouteRule::new(service, "container")],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let processors = vec![
            (
                String::from("host"),
                processor("host", router.clone(), host_owners, Duration::from_secs(30)),
            ),
            (
                String::from("container"),
                processor(
                    "container",
                    router.clone(),
                    container_owners.clone(),
                    Duration::from_secs(30),
                ),
            ),
        ];
        for tracker in [
            processors[0].1.owner_tracker().clone(),
            container_owners.clone(),
        ] {
            assert!(tracker.claim_snapshot());
            tracker.begin_snapshot().unwrap();
            tracker.apply_snapshot([]).unwrap();
            tracker.finish_snapshot(true);
        }
        let mut multi = MultiFilterProcessor::new(router, processors, 32, 4096).unwrap();
        let host_index = complete_hello(&mut multi).await;
        let container_index = multi.backend_indexes["container"];
        container_owners
            .observe_change(NameOwnerChange::new(
                ":1.51",
                None,
                Some(String::from(":1.51")),
            ))
            .unwrap();
        container_owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.51")),
            ))
            .unwrap();
        multi.sync_unique_name_additions().unwrap();
        let visible_unique = multi
            .virtual_bus
            .client_name_for_backend_unique_name("container", ":1.51")
            .unwrap()
            .to_owned();

        for (serial, member) in [(80, "GetNameOwner"), (81, "NameHasOwner")] {
            let query = Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/freedesktop/DBus")
                    .interface("org.freedesktop.DBus")
                    .member(member)
                    .destination("org.freedesktop.DBus")
                    .signature("s")
                    .body(
                        MessageBuilder::encode_string(&visible_unique, ByteOrder::Little).unwrap(),
                    )
                    .build()
                    .unwrap(),
                4096,
            )
            .unwrap();
            let output = multi
                .process(FrameDirection::ClientToBackend, query, Vec::new())
                .await
                .unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].destination(), FrameDestination::Client);
            let reply = Frame::parse(output[0].bytes().to_vec(), 4096).unwrap();
            assert_eq!(reply.header().kind(), MessageKind::MethodReturn);
            if member == "GetNameOwner" {
                assert_eq!(reply.header().signature(), "s");
                assert_eq!(
                    reply
                        .header()
                        .decode_body_arguments(&reply.bytes()[reply.header().header_len()..], &[0],)
                        .unwrap(),
                    vec![BodyValue::String(visible_unique.clone())]
                );
            } else {
                assert_eq!(reply.header().signature(), "b");
                assert_eq!(
                    reply
                        .header()
                        .decode_body_arguments(&reply.bytes()[reply.header().header_len()..], &[0],)
                        .unwrap(),
                    vec![BodyValue::Boolean(true)]
                );
            }
        }
        assert!(
            multi.processors[host_index]
                .owner_tracker()
                .is_initialized()
        );
        assert!(
            multi.processors[container_index]
                .owner_tracker()
                .is_initialized()
        );
    }

    #[tokio::test]
    async fn denied_management_names_do_not_fall_through_to_default_backend() {
        let mut multi = multi_with_denied_management_name(Duration::from_secs(30));
        for (serial, member) in [
            (70, "RequestName"),
            (71, "ReleaseName"),
            (72, "StartServiceByName"),
        ] {
            let outputs = multi
                .process(
                    FrameDirection::ClientToBackend,
                    named_management_call(serial, member, "org.example.Service"),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert_eq!(outputs.len(), 1);
            assert_eq!(outputs[0].destination(), FrameDestination::Client);
            let reply = Frame::parse(outputs[0].bytes().to_vec(), 4096).unwrap();
            assert_eq!(reply.header().kind(), MessageKind::Error);
            assert_eq!(
                reply.header().error_name(),
                Some("org.freedesktop.DBus.Error.AccessDenied")
            );
            assert_eq!(reply.header().reply_serial(), Some(serial));
        }
    }

    #[tokio::test]
    async fn start_service_allowlist_uses_visible_alias_and_selected_backend() {
        let visible = "org.public.Portal";
        let source = "org.internal.Portal";
        let namespace = "org.public.Firefox";
        let namespace_child = "org.public.Firefox.profile_1";
        let namespace_source_child = "org.internal.Firefox.profile_1";
        let unapproved = "org.public.Unapproved";
        let wrong_backend = "org.public.WrongBackend";
        let router = Router::new(
            [String::from("container"), String::from("host")],
            Some(String::from("host")),
            vec![RouteRule::new(
                NamePattern::new(NamePatternKind::Exact, unapproved).unwrap(),
                "container",
            )],
            Vec::new(),
            vec![
                AliasSpec::new("container", source, visible),
                AliasSpec::new("container", namespace_source_child, namespace_child),
            ],
        )
        .unwrap();
        let mut policy = Policy::new();
        policy.add_activation_start(
            ActivationRule::new(
                NamePattern::new(NamePatternKind::Exact, visible).unwrap(),
                Some(String::from("container")),
            )
            .unwrap(),
        );
        policy.add_activation_start(
            ActivationRule::new(
                NamePattern::new(NamePatternKind::Namespace, namespace).unwrap(),
                Some(String::from("container")),
            )
            .unwrap(),
        );
        policy.add_activation_start(
            ActivationRule::new(
                NamePattern::new(NamePatternKind::Exact, wrong_backend).unwrap(),
                Some(String::from("container")),
            )
            .unwrap(),
        );
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let processors = [
            ("host", host_owners.clone()),
            ("container", container_owners.clone()),
        ]
        .into_iter()
        .map(|(backend, owners)| {
            (
                String::from(backend),
                FilterProcessor::new(FilterProcessorOptions {
                    client_host_process_id: None,
                    client_namespace_process_id: None,
                    backend: String::from(backend),
                    policy: policy.clone(),
                    maximum_pending: 8,
                    reply_timeout: Duration::from_secs(30),
                    maximum_names: 32,
                    router: router.clone(),
                    dynamic_policy: None,
                    session_id: 0,
                    logger: LogHandle::disabled("test"),
                    owners,
                    peers: PeerRegistry::new(),
                    client_virtual_unique_name: None,
                })
                .unwrap(),
            )
        })
        .collect();
        for owners in [&host_owners, &container_owners] {
            assert!(owners.claim_snapshot());
            owners.begin_snapshot().unwrap();
            owners.apply_snapshot([]).unwrap();
            owners.finish_snapshot(true);
        }
        let mut multi = MultiFilterProcessor::new(router, processors, 32, 4096).unwrap();

        let container_index = multi.backend_indexes["container"];
        for (serial, name) in [(73, visible), (76, namespace_child)] {
            let allowed = multi
                .process(
                    FrameDirection::ClientToBackend,
                    named_management_call(serial, "StartServiceByName", name),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert_eq!(allowed.len(), 1);
            assert_eq!(
                allowed[0].destination(),
                FrameDestination::BackendAt(container_index)
            );
            let forwarded = Frame::parse(allowed[0].bytes().to_vec(), 4096).unwrap();
            let forwarded_name = if name == visible {
                source
            } else {
                namespace_source_child
            };
            assert_eq!(
                forwarded
                    .header()
                    .decode_body_arguments(
                        &forwarded.bytes()[forwarded.header().header_len()..],
                        &[0]
                    )
                    .unwrap(),
                vec![BodyValue::String(forwarded_name.to_owned())]
            );
        }

        for (serial, name) in [
            (74, source),
            (77, namespace_source_child),
            (75, unapproved),
            (78, wrong_backend),
        ] {
            let denied = multi
                .process(
                    FrameDirection::ClientToBackend,
                    named_management_call(serial, "StartServiceByName", name),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert_eq!(denied.len(), 1);
            assert_eq!(denied[0].destination(), FrameDestination::Client);
            let denied = Frame::parse(denied[0].bytes().to_vec(), 4096).unwrap();
            assert_eq!(denied.header().kind(), MessageKind::Error);
            assert_eq!(
                denied.header().error_name(),
                Some("org.freedesktop.DBus.Error.AccessDenied")
            );
            assert_eq!(denied.header().reply_serial(), Some(serial));
        }
    }

    #[tokio::test]
    async fn pid_id_ownership_requests_use_the_same_client_pid_on_each_backend() {
        struct OwnershipRequest<'a> {
            serial: u32,
            visible: &'a str,
            source: &'a str,
            backend: &'a str,
        }

        let host_source = "org.internal.HostWorker-42-1";
        let host_visible = "org.public.Worker-42-1";
        let container_source = "org.internal.ContainerWorker-42-2";
        let container_visible = "org.public.Worker-42-2";
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("host", host_source, host_visible),
                AliasSpec::new("container", container_source, container_visible),
            ],
        )
        .unwrap();
        let mut policy = Policy::new();
        policy
            .add_own(NamePattern::new(NamePatternKind::PidId, "org.public.Worker").unwrap())
            .unwrap();
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let processors = ["host", "container"]
            .into_iter()
            .map(|backend| {
                let owners = if backend == "host" {
                    host_owners.clone()
                } else {
                    container_owners.clone()
                };
                let processor = FilterProcessor::new(FilterProcessorOptions {
                    client_host_process_id: Some(4100),
                    client_namespace_process_id: Some(42),
                    backend: backend.to_owned(),
                    policy: policy.clone(),
                    maximum_pending: 8,
                    reply_timeout: Duration::from_secs(30),
                    maximum_names: 32,
                    router: router.clone(),
                    dynamic_policy: None,
                    session_id: 0,
                    logger: LogHandle::disabled("test"),
                    owners,
                    peers: PeerRegistry::new(),
                    client_virtual_unique_name: None,
                })
                .unwrap();
                (backend.to_owned(), processor)
            })
            .collect();
        let mut multi = MultiFilterProcessor::new(router, processors, 32, 4096).unwrap();
        assert!(multi.processors.iter().all(|processor| {
            processor.client_host_process_id() == Some(4100)
                && processor.client_namespace_process_id() == Some(42)
        }));

        for request in [
            OwnershipRequest {
                serial: 90,
                visible: host_visible,
                source: host_source,
                backend: "host",
            },
            OwnershipRequest {
                serial: 91,
                visible: container_visible,
                source: container_source,
                backend: "container",
            },
        ] {
            let output = multi
                .process(
                    FrameDirection::ClientToBackend,
                    named_management_call(request.serial, "RequestName", request.visible),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(
                output[0].destination(),
                FrameDestination::BackendAt(multi.backend_indexes[request.backend])
            );
            let forwarded = Frame::parse(output[0].bytes().to_vec(), 4096).unwrap();
            let body = &forwarded.bytes()[forwarded.header().header_len()..];
            assert_eq!(
                forwarded
                    .header()
                    .decode_body_arguments(body, &[0])
                    .unwrap(),
                vec![BodyValue::String(request.source.to_owned())]
            );
        }
    }

    #[tokio::test]
    async fn connection_credential_queries_route_by_the_queried_name() {
        let service = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let router = Router::new(
            [String::from("container"), String::from("host")],
            Some(String::from("host")),
            vec![RouteRule::new(service.clone(), "container")],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let host_owners = SharedOwnerTracker::new(32).unwrap();
        let container_owners = SharedOwnerTracker::new(32).unwrap();
        let mut policy = Policy::new();
        policy.add_access(AccessLevel::See, service).unwrap();
        let processors = ["host", "container"]
            .into_iter()
            .map(|backend| {
                let owners = if backend == "host" {
                    host_owners.clone()
                } else {
                    container_owners.clone()
                };
                let processor = FilterProcessor::new(FilterProcessorOptions {
                    client_host_process_id: None,
                    client_namespace_process_id: None,
                    backend: backend.to_owned(),
                    policy: policy.clone(),
                    maximum_pending: 8,
                    reply_timeout: Duration::from_secs(30),
                    maximum_names: 32,
                    router: router.clone(),
                    dynamic_policy: None,
                    session_id: 0,
                    logger: LogHandle::disabled("test"),
                    owners,
                    peers: PeerRegistry::new(),
                    client_virtual_unique_name: None,
                })
                .unwrap();
                (backend.to_owned(), processor)
            })
            .collect();
        for tracker in [&host_owners, &container_owners] {
            assert!(tracker.claim_snapshot());
            tracker.begin_snapshot().unwrap();
            tracker.apply_snapshot([]).unwrap();
            tracker.finish_snapshot(true);
        }
        let mut multi = MultiFilterProcessor::new(router, processors, 32, 4096).unwrap();
        let container_index = multi.backend_indexes["container"];
        complete_hello(&mut multi).await;

        for (serial, member) in [
            (80, "GetConnectionUnixProcessID"),
            (81, "GetConnectionUnixUser"),
            (82, "GetConnectionCredentials"),
            (83, "GetConnectionSELinuxSecurityContext"),
            (84, "GetAdtAuditSessionData"),
        ] {
            let query = Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/freedesktop/DBus")
                    .interface("org.freedesktop.DBus")
                    .member(member)
                    .destination("org.freedesktop.DBus")
                    .signature("s")
                    .body(
                        MessageBuilder::encode_string("org.example.Service", ByteOrder::Little)
                            .unwrap(),
                    )
                    .build()
                    .unwrap(),
                4096,
            )
            .unwrap();
            let outputs = multi
                .process(FrameDirection::ClientToBackend, query, Vec::new())
                .await
                .unwrap();

            assert_eq!(outputs.len(), 1);
            assert_eq!(
                outputs[0].destination(),
                FrameDestination::BackendAt(container_index)
            );
        }

        container_owners
            .observe_change(NameOwnerChange::new(
                ":1.70",
                None,
                Some(String::from(":1.70")),
            ))
            .unwrap();
        container_owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.70")),
            ))
            .unwrap();
        multi.sync_unique_name_additions().unwrap();
        let visible_unique = multi
            .virtual_bus
            .client_name_for_backend_unique_name("container", ":1.70")
            .unwrap()
            .to_owned();
        let query = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 85, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("GetConnectionUnixProcessID")
                .destination("org.freedesktop.DBus")
                .signature("s")
                .body(MessageBuilder::encode_string(&visible_unique, ByteOrder::Little).unwrap())
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let outputs = multi
            .process(FrameDirection::ClientToBackend, query, Vec::new())
            .await
            .unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(
            outputs[0].destination(),
            FrameDestination::BackendAt(container_index)
        );
        let forwarded = Frame::parse(outputs[0].bytes().to_vec(), 4096).unwrap();
        assert_eq!(
            forwarded
                .header()
                .decode_body_arguments(&forwarded.bytes()[forwarded.header().header_len()..], &[0],)
                .unwrap(),
            vec![BodyValue::String(String::from(":1.70"))]
        );
    }

    #[tokio::test]
    async fn no_reply_hello_fans_out_without_pausing_client_reads() {
        let mut multi = multi(Duration::from_secs(30));
        let outputs = multi
            .process(
                FrameDirection::ClientToBackend,
                hello_call_with_flags(1),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(outputs.len(), 2);
        assert!(!multi.should_pause_read(FrameDirection::ClientToBackend));
        assert!(!multi.hello_in_progress);
        assert_eq!(multi.hello_request_serial, None);

        let next_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 2, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .destination("org.example.Service")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let next_outputs = multi
            .process(FrameDirection::ClientToBackend, next_call, Vec::new())
            .await
            .unwrap();
        assert_eq!(next_outputs.len(), 1);
        assert_eq!(
            next_outputs[0].destination(),
            FrameDestination::BackendAt(multi.backend_indexes["host"])
        );
    }

    #[tokio::test]
    async fn hello_without_destination_fans_out_to_all_backends() {
        let mut multi = multi(Duration::from_secs(30));
        let outputs = multi
            .process(
                FrameDirection::ClientToBackend,
                hello_call_without_destination(),
                Vec::new(),
            )
            .await
            .unwrap();

        assert_eq!(outputs.len(), multi.processors.len());
        for backend_index in 0..multi.processors.len() {
            assert!(outputs.iter().any(|output| {
                output.destination() == FrameDestination::BackendAt(backend_index)
            }));
        }
        assert!(multi.should_pause_read(FrameDirection::ClientToBackend));
    }

    #[tokio::test]
    async fn secondary_hello_error_is_hidden_and_releases_deferred_client_calls() {
        let mut multi = multi(Duration::from_secs(30));
        let hello_outputs = multi
            .process(FrameDirection::ClientToBackend, hello_call(), Vec::new())
            .await
            .unwrap();
        let host_index = multi.backend_indexes["host"];
        let container_index = multi.backend_indexes["container"];
        let host_hello = hello_outputs
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .unwrap();
        let container_hello = hello_outputs
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(container_index))
            .unwrap();
        let host_serial = Frame::parse(host_hello.bytes().to_vec(), 4096)
            .unwrap()
            .header()
            .serial();
        let container_serial = Frame::parse(container_hello.bytes().to_vec(), 4096)
            .unwrap()
            .header()
            .serial();

        let hidden_error = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                error_reply(container_serial),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(hidden_error.is_empty());

        let hello_result = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                hello_reply(host_serial, ":1.20"),
                Vec::new(),
            )
            .await
            .unwrap();
        let client_hello = hello_result
            .iter()
            .filter(|output| output.destination() == FrameDestination::Client)
            .collect::<Vec<_>>();
        assert_eq!(client_hello.len(), 1);
        assert_eq!(
            Frame::parse(client_hello[0].bytes().to_vec(), 4096)
                .unwrap()
                .header()
                .kind(),
            MessageKind::MethodReturn
        );

        let get_id = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 2, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("GetId")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let forwarded = multi
            .process(FrameDirection::ClientToBackend, get_id, Vec::new())
            .await
            .unwrap();
        assert!(
            forwarded
                .iter()
                .any(|output| output.destination() == FrameDestination::BackendAt(host_index))
        );
    }

    #[tokio::test]
    async fn hello_pauses_client_reads_until_all_backend_trackers_are_ready() {
        let mut multi = multi(Duration::from_secs(30));
        let hello_outputs = multi
            .process(FrameDirection::ClientToBackend, hello_call(), Vec::new())
            .await
            .unwrap();
        assert!(multi.should_pause_read(FrameDirection::ClientToBackend));

        let host_index = multi.backend_indexes["host"];
        let hello = hello_outputs
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .unwrap();
        let serial = Frame::parse(hello.bytes().to_vec(), 4096)
            .unwrap()
            .header()
            .serial();
        multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                hello_reply(serial, ":1.20"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(multi.should_pause_read(FrameDirection::ClientToBackend));
        let container_index = multi.backend_indexes["container"];
        let container_hello = hello_outputs
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(container_index))
            .unwrap();
        let container_serial = Frame::parse(container_hello.bytes().to_vec(), 4096)
            .unwrap()
            .header()
            .serial();
        let released = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                hello_reply(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            released
                .iter()
                .any(|output| output.destination() == FrameDestination::Client)
        );
        assert!(!multi.should_pause_read(FrameDirection::ClientToBackend));
    }

    #[tokio::test]
    async fn expired_backend_method_call_mapping_is_removed() {
        let mut multi = multi(Duration::from_millis(1));
        let host_index = complete_hello(&mut multi).await;
        multi.processors[host_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.42")),
            ))
            .unwrap();

        let callback = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 30, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender("org.example.Service")
                .destination(":1.20")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let mapped = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                callback,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(multi.client_method_calls.len(), 1);
        assert_eq!(mapped.len(), 1);
        sleep(Duration::from_millis(5)).await;
        let get_id = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 31, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("GetId")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        multi
            .process(FrameDirection::ClientToBackend, get_id, Vec::new())
            .await
            .unwrap();
        assert!(multi.client_method_calls.is_empty());
    }

    #[tokio::test]
    async fn invalid_backend_callback_replies_do_not_consume_client_serial_mapping() {
        let mut multi = multi(Duration::from_secs(30));
        let host_index = complete_hello(&mut multi).await;
        multi.processors[host_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.42")),
            ))
            .unwrap();
        let callback = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 32, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender("org.example.Service")
                .destination(":1.20")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let delivered = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                callback,
                Vec::new(),
            )
            .await
            .unwrap()
            .pop()
            .unwrap();
        let client_call = Frame::parse(delivered.into_parts().bytes, 4096).unwrap();
        let client_serial = client_call.header().serial();

        let wrong_sender = Frame::parse(
            MessageBuilder::new(MessageKind::MethodReturn, 33, ByteOrder::Little)
                .sender(":1.20")
                .destination("org.example.Service")
                .reply_serial(client_serial)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        assert!(
            multi
                .process(FrameDirection::ClientToBackend, wrong_sender, Vec::new())
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(multi.client_method_calls.len(), 1);

        let wrong_destination = Frame::parse(
            MessageBuilder::new(MessageKind::MethodReturn, 34, ByteOrder::Little)
                .destination(":1.99")
                .reply_serial(client_serial)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        assert!(
            multi
                .process(
                    FrameDirection::ClientToBackend,
                    wrong_destination,
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(multi.client_method_calls.len(), 1);

        let valid = Frame::parse(
            MessageBuilder::new(MessageKind::MethodReturn, 35, ByteOrder::Little)
                .destination("org.example.Service")
                .reply_serial(client_serial)
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let forwarded = multi
            .process(FrameDirection::ClientToBackend, valid, Vec::new())
            .await
            .unwrap();
        assert_eq!(forwarded.len(), 1);
        assert_eq!(
            forwarded[0].destination(),
            FrameDestination::BackendAt(host_index)
        );
        assert!(multi.client_method_calls.is_empty());
    }

    #[tokio::test]
    async fn virtual_management_calls_skip_no_reply_and_expire_with_processor_state() {
        let mut multi = multi(Duration::from_millis(1));
        complete_hello(&mut multi).await;
        let call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 52, ByteOrder::Little)
                .flags(1)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("GetNameOwner")
                .destination("org.freedesktop.DBus")
                .signature("s")
                .body(
                    MessageBuilder::encode_string("org.example.Service", ByteOrder::Little)
                        .unwrap(),
                )
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let output = multi
            .process(FrameDirection::ClientToBackend, call, Vec::new())
            .await
            .unwrap();
        assert!(!output.is_empty());
        assert!(multi.virtual_management_calls.is_empty());

        let pending_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 53, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("ListNames")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        multi
            .process(FrameDirection::ClientToBackend, pending_call, Vec::new())
            .await
            .unwrap();
        assert_eq!(multi.virtual_management_calls.len(), 1);
        sleep(Duration::from_millis(5)).await;
        let get_id = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 54, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("GetId")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        multi
            .process(FrameDirection::ClientToBackend, get_id, Vec::new())
            .await
            .unwrap();
        assert!(multi.virtual_management_calls.is_empty());
    }

    #[tokio::test]
    async fn list_names_preserves_backend_errors() {
        let mut multi = multi(Duration::from_secs(30));
        let host_index = complete_hello(&mut multi).await;
        let request = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 55, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus")
                .member("ListNames")
                .destination("org.freedesktop.DBus")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let forwarded = multi
            .process(FrameDirection::ClientToBackend, request, Vec::new())
            .await
            .unwrap();
        let backend_call = forwarded
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .unwrap();
        let backend_serial = Frame::parse(backend_call.bytes().to_vec(), 4096)
            .unwrap()
            .header()
            .serial();

        let outputs = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                error_reply(backend_serial),
                Vec::new(),
            )
            .await
            .unwrap();

        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].destination(), FrameDestination::Client);
        let reply = Frame::parse(outputs[0].bytes().to_vec(), 4096).unwrap();
        assert_eq!(reply.header().kind(), MessageKind::Error);
        assert_eq!(
            reply.header().error_name(),
            Some("org.freedesktop.DBus.Error.Failed")
        );
        assert_eq!(reply.header().reply_serial(), Some(55));
    }

    #[tokio::test]
    async fn match_rules_map_virtual_unique_names_only_on_their_backend() {
        let mut multi = multi(Duration::from_secs(30));
        complete_hello(&mut multi).await;
        let host_index = multi.backend_indexes["host"];
        let container_index = multi.backend_indexes["container"];
        multi.processors[container_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                ":1.52",
                None,
                Some(String::from(":1.52")),
            ))
            .unwrap();
        multi.processors[container_index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.52")),
            ))
            .unwrap();
        multi.sync_unique_name_additions().unwrap();
        let virtual_name = multi
            .virtual_bus
            .client_name_for_backend_unique_name("container", ":1.52")
            .unwrap()
            .to_owned();
        let client_rule = format!(
            "type='signal',sender='{virtual_name}',interface='org.example.Signal',member='Changed'"
        );
        let backend_rule =
            "type='signal',sender=':1.52',interface='org.example.Signal',member='Changed'";

        let outputs = multi
            .process(
                FrameDirection::ClientToBackend,
                match_rule_call(70, "AddMatch", &client_rule),
                Vec::new(),
            )
            .await
            .unwrap();
        let forwarded_rule_for = |outputs: &[OutboundFrame], destination| {
            outputs
                .iter()
                .find(|output| output.destination() == destination)
                .map(|output| {
                    let frame = Frame::parse(output.bytes().to_vec(), 4096).unwrap();
                    FrameTools::decode_first_string(frame.header(), FrameTools::frame_body(&frame))
                        .unwrap()
                })
        };
        assert_eq!(
            forwarded_rule_for(&outputs, FrameDestination::BackendAt(host_index)).unwrap(),
            client_rule
        );
        assert_eq!(
            forwarded_rule_for(&outputs, FrameDestination::BackendAt(container_index)).unwrap(),
            backend_rule
        );

        let host_serial = Frame::parse(
            outputs
                .iter()
                .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
                .unwrap()
                .bytes()
                .to_vec(),
            4096,
        )
        .unwrap()
        .header()
        .serial();
        let container_serial = Frame::parse(
            outputs
                .iter()
                .find(|output| output.destination() == FrameDestination::BackendAt(container_index))
                .unwrap()
                .bytes()
                .to_vec(),
            4096,
        )
        .unwrap()
        .header()
        .serial();
        multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                method_return(host_serial, ":1.20"),
                Vec::new(),
            )
            .await
            .unwrap();
        multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                method_return(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            multi.processors[host_index]
                .session()
                .has_subscription(&MatchRule::parse(&client_rule).unwrap())
        );
        assert!(
            multi.processors[container_index]
                .session()
                .has_subscription(&MatchRule::parse(&client_rule).unwrap())
        );

        let container_signal = signal_from(":1.52");
        let delivered = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                container_signal,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].destination(), FrameDestination::Client);
        let delivered = Frame::parse(delivered[0].bytes().to_vec(), 4096).unwrap();
        assert_eq!(delivered.header().sender(), Some(virtual_name.as_str()));

        let other_backend_signal = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                signal_from(":1.52"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            other_backend_signal
                .iter()
                .all(|output| output.destination() != FrameDestination::Client)
        );

        let outputs = multi
            .process(
                FrameDirection::ClientToBackend,
                match_rule_call(71, "RemoveMatch", &client_rule),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            forwarded_rule_for(&outputs, FrameDestination::BackendAt(host_index)).unwrap(),
            client_rule
        );
        assert_eq!(
            forwarded_rule_for(&outputs, FrameDestination::BackendAt(container_index)).unwrap(),
            backend_rule
        );
        for (backend_index, client_unique_name) in
            [(host_index, ":1.20"), (container_index, ":1.51")]
        {
            let call = outputs
                .iter()
                .find(|output| output.destination() == FrameDestination::BackendAt(backend_index))
                .unwrap();
            let serial = Frame::parse(call.bytes().to_vec(), 4096)
                .unwrap()
                .header()
                .serial();
            multi
                .process(
                    FrameDirection::BackendToClientAt(backend_index),
                    method_return(serial, client_unique_name),
                    Vec::new(),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            multi.processors[host_index].session().subscription_count(),
            0
        );
        assert_eq!(
            multi.processors[container_index]
                .session()
                .subscription_count(),
            0
        );
        let delivered_after_remove = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                signal_from(":1.52"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            delivered_after_remove
                .iter()
                .all(|output| output.destination() != FrameDestination::Client)
        );
    }

    #[tokio::test]
    async fn no_reply_backend_method_call_does_not_reserve_client_serial() {
        let mut multi = multi(Duration::from_secs(30));
        let index = complete_hello(&mut multi).await;
        multi.processors[index]
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.42")),
            ))
            .unwrap();
        let callback = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 61, ByteOrder::Little)
                .flags(1)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Callback")
                .sender("org.example.Service")
                .destination(":1.20")
                .build()
                .unwrap(),
            4096,
        )
        .unwrap();
        let output = multi
            .process(
                FrameDirection::BackendToClientAt(index),
                callback,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.len(), 1);
        assert!(multi.client_method_calls.is_empty());
    }

    #[tokio::test]
    async fn fanout_match_change_compensates_partial_backend_changes() {
        let mut multi = multi(Duration::from_secs(30));
        complete_hello(&mut multi).await;
        let host_index = multi.backend_indexes["host"];
        let container_index = multi.backend_indexes["container"];
        let rule = "type='signal',sender='org.example.Service',interface='org.example.Signal',member='Changed'";
        let add_match = match_rule_call(70, "AddMatch", rule);
        let outputs = multi
            .process(FrameDirection::ClientToBackend, add_match, Vec::new())
            .await
            .unwrap();
        let backend_serials = outputs
            .iter()
            .map(|output| {
                let serial = Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .serial();
                let FrameDestination::BackendAt(backend_index) = output.destination() else {
                    panic!("match change was not sent to a backend");
                };
                (backend_index, serial)
            })
            .collect::<HashMap<_, _>>();
        let host_serial = backend_serials[&host_index];
        let container_serial = backend_serials[&container_index];

        assert!(
            multi
                .process(
                    FrameDirection::BackendToClientAt(host_index),
                    method_return(host_serial, ":1.20"),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        let rollback = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                match_error(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            rollback
                .iter()
                .all(|output| output.destination() != FrameDestination::Client)
        );
        let compensation = rollback
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .expect("successful backend match change should be compensated");
        let compensation = Frame::parse(compensation.bytes().to_vec(), 4096).unwrap();
        assert_eq!(compensation.header().member(), Some("RemoveMatch"));
        assert_eq!(compensation.header().flags() & 1, 0);
        assert_eq!(
            FrameTools::decode_first_string(
                compensation.header(),
                FrameTools::frame_body(&compensation),
            )
            .as_deref(),
            Some(rule)
        );
        let failed = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                method_return(compensation.header().serial(), ":1.20"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(failed.iter().any(|output| {
            output.destination() == FrameDestination::Client
                && Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .kind()
                    == MessageKind::Error
        }));
        assert_eq!(
            multi.processors[host_index].session().subscription_count(),
            0
        );
        assert_eq!(
            multi.processors[container_index]
                .session()
                .subscription_count(),
            0
        );

        for backend_index in [host_index, container_index] {
            let output = multi
                .process(
                    FrameDirection::BackendToClientAt(backend_index),
                    subscription_signal(),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert!(output.is_empty());
        }

        let add_match = match_rule_call(71, "AddMatch", rule);
        let outputs = multi
            .process(FrameDirection::ClientToBackend, add_match, Vec::new())
            .await
            .unwrap();
        let backend_serials = outputs
            .iter()
            .map(|output| {
                let serial = Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .serial();
                let FrameDestination::BackendAt(backend_index) = output.destination() else {
                    panic!("match change was not sent to a backend");
                };
                (backend_index, serial)
            })
            .collect::<HashMap<_, _>>();
        let host_serial = backend_serials[&host_index];
        let container_serial = backend_serials[&container_index];
        assert!(
            multi
                .process(
                    FrameDirection::BackendToClientAt(host_index),
                    method_return(host_serial, ":1.20"),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            multi
                .process(
                    FrameDirection::BackendToClientAt(host_index),
                    subscription_signal(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        let completed = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                method_return(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(completed.iter().any(|output| {
            output.destination() == FrameDestination::Client
                && Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .kind()
                    == MessageKind::MethodReturn
        }));
        let delivered = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                subscription_signal(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            delivered
                .iter()
                .filter(|output| output.destination() == FrameDestination::Client)
                .count(),
            1
        );

        let remove_match = match_rule_call(72, "RemoveMatch", rule);
        let outputs = multi
            .process(FrameDirection::ClientToBackend, remove_match, Vec::new())
            .await
            .unwrap();
        let backend_serials = outputs
            .iter()
            .map(|output| {
                let serial = Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .serial();
                let FrameDestination::BackendAt(backend_index) = output.destination() else {
                    panic!("match change was not sent to a backend");
                };
                (backend_index, serial)
            })
            .collect::<HashMap<_, _>>();
        let host_serial = backend_serials[&host_index];
        let container_serial = backend_serials[&container_index];
        assert!(
            multi
                .process(
                    FrameDirection::BackendToClientAt(host_index),
                    method_return(host_serial, ":1.20"),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        let rollback = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                match_error(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        let compensation = rollback
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .expect("successful backend match removal should be compensated");
        let compensation = Frame::parse(compensation.bytes().to_vec(), 4096).unwrap();
        assert_eq!(compensation.header().member(), Some("AddMatch"));
        assert_eq!(compensation.header().flags() & 1, 0);
        assert_eq!(
            FrameTools::decode_first_string(
                compensation.header(),
                FrameTools::frame_body(&compensation),
            )
            .as_deref(),
            Some(rule)
        );
        let failed = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                method_return(compensation.header().serial(), ":1.20"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(failed.iter().any(|output| {
            output.destination() == FrameDestination::Client
                && Frame::parse(output.bytes().to_vec(), 4096)
                    .unwrap()
                    .header()
                    .kind()
                    == MessageKind::Error
        }));
        assert_eq!(
            multi.processors[host_index].session().subscription_count(),
            1
        );
        assert_eq!(
            multi.processors[container_index]
                .session()
                .subscription_count(),
            1
        );
        let delivered = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                subscription_signal(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            delivered
                .iter()
                .filter(|output| output.destination() == FrameDestination::Client)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn no_reply_fanout_match_changes_fail_closed_if_compensation_fails() {
        let mut multi = multi(Duration::from_secs(30));
        complete_hello(&mut multi).await;
        let host_index = multi.backend_indexes["host"];
        let container_index = multi.backend_indexes["container"];
        let rule = "type='signal',sender='org.example.Service',interface='org.example.Signal',member='Changed'";
        let call = no_reply_match_rule_call(80, "AddMatch", rule);
        let outputs = multi
            .process(FrameDirection::ClientToBackend, call, Vec::new())
            .await
            .unwrap();
        let backend_serials = outputs
            .iter()
            .map(|output| {
                let frame = Frame::parse(output.bytes().to_vec(), 4096).unwrap();
                assert_eq!(frame.header().flags() & 1, 0);
                let FrameDestination::BackendAt(backend_index) = output.destination() else {
                    panic!("match change was not sent to a backend");
                };
                (backend_index, frame.header().serial())
            })
            .collect::<HashMap<_, _>>();
        let host_serial = backend_serials[&host_index];
        let container_serial = backend_serials[&container_index];
        assert!(
            multi
                .process(
                    FrameDirection::BackendToClientAt(host_index),
                    method_return(host_serial, ":1.20"),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        let rollback = multi
            .process(
                FrameDirection::BackendToClientAt(container_index),
                match_error(container_serial, ":1.51"),
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(
            rollback
                .iter()
                .all(|output| output.destination() != FrameDestination::Client)
        );
        let compensation = rollback
            .iter()
            .find(|output| output.destination() == FrameDestination::BackendAt(host_index))
            .expect("successful backend match change should be compensated");
        let compensation = Frame::parse(compensation.bytes().to_vec(), 4096).unwrap();
        assert_eq!(compensation.header().member(), Some("RemoveMatch"));
        assert_eq!(compensation.header().flags() & 1, 0);
        let completion = multi
            .process(
                FrameDirection::BackendToClientAt(host_index),
                match_error(compensation.header().serial(), ":1.20"),
                Vec::new(),
            )
            .await;
        assert!(completion.is_err());
        assert_eq!(
            multi.processors[host_index].session().subscription_count(),
            0
        );
        assert_eq!(
            multi.processors[container_index]
                .session()
                .subscription_count(),
            0
        );
    }
}
