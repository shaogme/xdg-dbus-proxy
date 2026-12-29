use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::{Error, ErrorKind, Result},
    process,
};

use crate::{
    filter::{
        processor::{BUS_ERROR_NAME_NOT_FOUND, FilterProcessor},
        shared::{BUS_NAME, FrameTools},
    },
    logging::{LogDecision, PolicyLogReason},
};
use dbus_wire::{BodyValue, Frame, Header, MatchRule, MessageBuilder, MessageKind};
use proxy_policy::{NameOwnerChange, PolicyContext, Router, UniqueNameMap};
use proxy_runtime::VirtualBusView;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum HelloBackendState {
    WaitingForHello,
    WaitingForTracker,
    Failed,
}

pub(super) enum VirtualManagementCall {
    ListNames(Header),
    GetNameOwner { request: Header, name: String },
    NameHasOwner { request: Header, name: String },
    ListQueuedOwners { request: Header, name: String },
}

pub(super) struct VirtualReplyParts {
    pub(super) current: Header,
    pub(super) request: Header,
    pub(super) signature: String,
    pub(super) body: Vec<u8>,
}

pub(super) struct VirtualBusContext<'a> {
    pub(super) processors: &'a [FilterProcessor],
    pub(super) backend_names: &'a [String],
    pub(super) default_backend: &'a str,
    pub(super) virtual_management_calls: &'a mut HashMap<(usize, u32), VirtualManagementCall>,
}

pub(super) struct VirtualBusState {
    router: Router,
    unique_names: UniqueNameMap,
    mapped_backend_names: HashSet<(String, String)>,
    next_unique_name: u64,
    session_id: u64,
    maximum_names: usize,
    maximum_message_bytes: usize,
}

impl VirtualBusState {
    pub(super) fn filter_activatable_names(
        &self,
        names: BTreeSet<(usize, String)>,
        context: &VirtualBusContext<'_>,
    ) -> Result<Vec<String>> {
        let mut visible_names = BTreeSet::new();
        for (backend_index, visible_name) in names {
            let Some(backend) = context.backend_names.get(backend_index) else {
                continue;
            };
            let Some(processor) = context.processors.get(backend_index) else {
                continue;
            };
            if processor
                .policy()
                .allows_activation_list(&visible_name, backend)
            {
                visible_names.insert(visible_name);
            }
        }
        Ok(visible_names.into_iter().collect())
    }

    pub(super) fn rewrite_match_rule_for_backend(
        &self,
        backend: &str,
        frame: Frame,
    ) -> Result<Frame> {
        if !FrameTools::is_bus_management_call(frame.header())
            || !matches!(frame.header().member(), Some("AddMatch" | "RemoveMatch"))
        {
            return Ok(frame);
        }
        let source =
            FrameTools::decode_first_string(frame.header(), FrameTools::frame_body(&frame))
                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid match rule body"))?;
        let mut rule = MatchRule::parse(&source)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid match rule"))?;
        rule.rewrite_alias_names(|name| {
            self.router
                .alias_target_for(name)
                .filter(|target| target.backend == backend)
                .map(|target| target.destination.clone())
                .or_else(|| self.backend_name_for_client_unique_name(backend, name))
        });
        let body =
            MessageBuilder::encode_string(&rule.to_wire_string(), frame.header().byte_order())
                .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode match rule"))?;
        frame
            .rewrite_body(body)
            .map_err(FrameTools::frame_rewrite_error)
    }

    pub(super) fn rewrite_match_rule_bytes_for_backend(
        &self,
        backend: &str,
        bytes: Vec<u8>,
        maximum_message_bytes: usize,
    ) -> Result<Vec<u8>> {
        let frame = Frame::parse(bytes, maximum_message_bytes).map_err(FrameTools::frame_error)?;
        self.rewrite_match_rule_for_backend(backend, frame)
            .map(Frame::into_bytes)
    }

    pub(super) fn rewrite_client_destination(
        &self,
        backend: &str,
        frame: Frame,
    ) -> Result<Option<Frame>> {
        let Some(destination) = frame.header().destination() else {
            return Ok(Some(frame));
        };
        if !destination.starts_with(':') {
            return Ok(Some(frame));
        }
        let Some((mapped_backend, backend_name)) = self.unique_names.backend_name(destination)
        else {
            return Ok(Some(frame));
        };
        if mapped_backend != backend {
            return Ok(None);
        }
        frame
            .rewrite_destination(Some(backend_name.to_owned()))
            .map(Some)
            .map_err(FrameTools::frame_rewrite_error)
    }

    pub(super) fn new(
        router: Router,
        backend_count: usize,
        maximum_names: usize,
        maximum_message_bytes: usize,
        session_id: u64,
    ) -> Result<Self> {
        let capacity = maximum_names
            .checked_mul(backend_count)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "unique name limit overflow"))?
            .max(1);
        let unique_names = UniqueNameMap::new(capacity)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid unique name limit"))?;
        Ok(Self {
            router,
            unique_names,
            mapped_backend_names: HashSet::new(),
            next_unique_name: 1,
            session_id,
            maximum_names,
            maximum_message_bytes,
        })
    }

    pub(super) fn rewrite_virtual_reply(
        &mut self,
        backend_index: usize,
        frame: Frame,
        context: &mut VirtualBusContext<'_>,
    ) -> Result<Frame> {
        let Some(reply_serial) = frame.header().reply_serial() else {
            return Ok(frame);
        };
        let Some(call) = context
            .virtual_management_calls
            .remove(&(backend_index, reply_serial))
        else {
            return Ok(frame);
        };
        let view = self.virtual_view(context)?;
        let request = match &call {
            VirtualManagementCall::ListNames(request)
            | VirtualManagementCall::ListQueuedOwners { request, .. }
            | VirtualManagementCall::GetNameOwner { request, .. }
            | VirtualManagementCall::NameHasOwner { request, .. } => request.clone(),
        };
        match call {
            VirtualManagementCall::ListNames(_) => {
                if frame.header().kind() == MessageKind::Error {
                    return Ok(frame);
                }
                if frame.header().kind() != MessageKind::MethodReturn
                    || frame.header().signature() != "as"
                {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "invalid ListNames reply",
                    ));
                }
                let names = view.list_names();
                let owners = view.merged_owner_tracker().map_err(|_| {
                    Error::new(ErrorKind::InvalidData, "invalid virtual owner view")
                })?;
                let processor = &context.processors[backend_index];
                let backend_name = &context.backend_names[backend_index];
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
                let filtered = processor.policy().filter_names_for_session(
                    names.iter().map(String::as_str),
                    policy_context,
                    processor.session(),
                );
                processor.log_policy_decision(
                    "client_to_backend",
                    LogDecision::Synthetic,
                    PolicyLogReason::VirtualManagementDecision,
                    Some(backend_name),
                );
                let body = MessageBuilder::encode_string_array(&filtered, request.byte_order())
                    .map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "cannot encode virtual names")
                    })?;
                self.virtual_method_return(VirtualReplyParts {
                    current: frame.header().clone(),
                    request,
                    signature: String::from("as"),
                    body,
                })
            }
            VirtualManagementCall::NameHasOwner { name, .. } => {
                let has_owner = view.name_has_owner(&name).unwrap_or(false);
                context.processors[backend_index].log_policy_decision(
                    "client_to_backend",
                    LogDecision::Synthetic,
                    PolicyLogReason::VirtualManagementDecision,
                    Some(&context.backend_names[backend_index]),
                );
                self.virtual_method_return(VirtualReplyParts {
                    current: frame.header().clone(),
                    request: request.clone(),
                    signature: String::from("b"),
                    body: MessageBuilder::encode_boolean(has_owner, request.byte_order()),
                })
            }
            VirtualManagementCall::ListQueuedOwners { name, .. } => {
                if frame.header().kind() == MessageKind::Error {
                    return Ok(frame);
                }
                if frame.header().signature() != "as" {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "invalid queued owner reply",
                    ));
                }
                let owners = frame
                    .header()
                    .decode_body_string_array_limited(
                        FrameTools::frame_body(&frame),
                        self.maximum_names,
                    )
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid queued owners"))?;
                let visible = view
                    .map_queued_owners(&name, owners)
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot map queued owners"))?;
                context.processors[backend_index].log_policy_decision(
                    "client_to_backend",
                    LogDecision::Synthetic,
                    PolicyLogReason::VirtualManagementDecision,
                    Some(&context.backend_names[backend_index]),
                );
                let body = MessageBuilder::encode_string_array(&visible, request.byte_order())
                    .map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "cannot encode queued owner reply")
                    })?;
                self.virtual_method_return(VirtualReplyParts {
                    current: frame.header().clone(),
                    request,
                    signature: String::from("as"),
                    body,
                })
            }
            VirtualManagementCall::GetNameOwner { name, .. } => {
                match view.name_owner(&name).ok().flatten() {
                    Some(owner) if frame.header().kind() == MessageKind::MethodReturn => {
                        context.processors[backend_index].log_policy_decision(
                            "client_to_backend",
                            LogDecision::Synthetic,
                            PolicyLogReason::VirtualManagementDecision,
                            Some(&context.backend_names[backend_index]),
                        );
                        let body = MessageBuilder::encode_string(&owner, request.byte_order())
                            .map_err(|_| {
                                Error::new(ErrorKind::InvalidData, "cannot encode virtual owner")
                            })?;
                        self.virtual_method_return(VirtualReplyParts {
                            current: frame.header().clone(),
                            request,
                            signature: String::from("s"),
                            body,
                        })
                    }
                    Some(owner) => {
                        context.processors[backend_index].log_policy_decision(
                            "client_to_backend",
                            LogDecision::Synthetic,
                            PolicyLogReason::VirtualManagementDecision,
                            Some(&context.backend_names[backend_index]),
                        );
                        let body = MessageBuilder::encode_string(&owner, request.byte_order())
                            .map_err(|_| {
                                Error::new(ErrorKind::InvalidData, "cannot encode virtual owner")
                            })?;
                        self.virtual_method_return(VirtualReplyParts {
                            current: frame.header().clone(),
                            request,
                            signature: String::from("s"),
                            body,
                        })
                    }
                    None if frame.header().kind() == MessageKind::Error => Ok(frame),
                    None => {
                        context.processors[backend_index].log_policy_decision(
                            "client_to_backend",
                            LogDecision::Synthetic,
                            PolicyLogReason::VirtualManagementDecision,
                            Some(&context.backend_names[backend_index]),
                        );
                        self.virtual_name_not_found(frame.header().clone(), request)
                    }
                }
            }
        }
    }

    pub(super) fn virtual_method_return(&self, parts: VirtualReplyParts) -> Result<Frame> {
        let mut reply = MessageBuilder::new(
            MessageKind::MethodReturn,
            parts.current.serial(),
            parts.request.byte_order(),
        )
        .reply_serial(parts.request.serial())
        .sender(BUS_NAME)
        .signature(&parts.signature)
        .body(parts.body);
        if let Some(destination) = parts.request.sender() {
            reply = reply.destination(destination);
        }
        Frame::parse(
            reply.build().map_err(|_| {
                Error::new(ErrorKind::InvalidData, "cannot build virtual owner reply")
            })?,
            self.maximum_message_bytes,
        )
        .map_err(FrameTools::frame_error)
    }

    fn virtual_name_not_found(&self, current: Header, request: Header) -> Result<Frame> {
        let body = MessageBuilder::encode_string(
            "The requested name has no visible owner.",
            request.byte_order(),
        )
        .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot encode virtual owner error"))?;
        let mut reply =
            MessageBuilder::new(MessageKind::Error, current.serial(), request.byte_order())
                .error_name(BUS_ERROR_NAME_NOT_FOUND)
                .reply_serial(request.serial())
                .sender(BUS_NAME)
                .signature("s")
                .body(body);
        if let Some(destination) = request.sender() {
            reply = reply.destination(destination);
        }
        Frame::parse(
            reply.build().map_err(|_| {
                Error::new(ErrorKind::InvalidData, "cannot build virtual owner error")
            })?,
            self.maximum_message_bytes,
        )
        .map_err(FrameTools::frame_error)
    }

    pub(super) fn rewrite_owner_change(
        &self,
        backend_index: usize,
        frame: Frame,
        change: Option<&NameOwnerChange>,
        context: &VirtualBusContext<'_>,
    ) -> Result<Frame> {
        let Some(change) = change else {
            return Ok(frame);
        };
        let view = self.virtual_view(context)?;
        let Some(visible) = view
            .translate_name_owner_change(&context.backend_names[backend_index], change)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot translate owner event"))?
        else {
            return Ok(frame);
        };
        let byte_order = frame.header().byte_order();
        FrameTools::replace_frame_body(
            frame,
            FrameTools::encode_body_strings(
                &[
                    visible.name,
                    visible.old_owner.unwrap_or_default(),
                    visible.new_owner.unwrap_or_default(),
                ],
                byte_order,
            )?,
        )
    }

    pub(super) fn rewrite_backend_names(
        &self,
        backend_index: usize,
        frame: Frame,
        context: &VirtualBusContext<'_>,
    ) -> Result<Frame> {
        let backend = &context.backend_names[backend_index];
        let mut rewritten = frame;
        if let Some(sender) = rewritten.header().sender()
            && sender.starts_with(':')
            && let Some(visible) = self.unique_names.client_name(backend, sender)
        {
            rewritten = rewritten
                .rewrite_sender(Some(visible.to_owned()))
                .map_err(FrameTools::frame_rewrite_error)?;
        }
        if let Some(destination) = rewritten.header().destination()
            && destination.starts_with(':')
            && let Some(visible) = self.unique_names.client_name(backend, destination)
        {
            rewritten = rewritten
                .rewrite_destination(Some(visible.to_owned()))
                .map_err(FrameTools::frame_rewrite_error)?;
        }
        Ok(rewritten)
    }

    pub(super) fn virtual_view(&self, context: &VirtualBusContext<'_>) -> Result<VirtualBusView> {
        let owners = context
            .backend_names
            .iter()
            .zip(context.processors.iter())
            .map(|(backend, processor)| (backend.clone(), processor.owner_tracker().read().clone()))
            .collect::<Vec<_>>();
        VirtualBusView::new(self.router.clone(), owners, self.unique_names.clone())
            .map_err(|_| Error::new(ErrorKind::InvalidData, "cannot build virtual bus view"))
    }

    pub(super) fn sync_unique_name_additions(
        &mut self,
        context: &VirtualBusContext<'_>,
    ) -> Result<()> {
        let mut additions = Vec::new();
        for (backend_index, processor) in context.processors.iter().enumerate() {
            let owners = processor.owner_tracker().read();
            for (name, _) in owners.names() {
                if name.starts_with(':') {
                    additions.push((backend_index, name.to_owned()));
                }
            }
        }
        for (backend_index, backend_name) in additions {
            let backend = context.backend_names[backend_index].clone();
            let key = (backend.clone(), backend_name.clone());
            let is_default_client_name = backend == context.default_backend
                && context.processors[backend_index].client_unique_name()
                    == Some(backend_name.as_str());
            if self.mapped_backend_names.contains(&key) {
                if is_default_client_name
                    && self.unique_names.client_name(&backend, &backend_name)
                        != Some(backend_name.as_str())
                {
                    if self
                        .unique_names
                        .client_name(&backend, &backend_name)
                        .is_some()
                    {
                        self.unique_names.unbind_backend(&backend, &backend_name);
                    }
                    self.unique_names
                        .bind(backend, backend_name.clone(), backend_name)
                        .map_err(|_| {
                            Error::new(ErrorKind::OutOfMemory, "virtual unique name limit reached")
                        })?;
                }
                continue;
            }
            let client_name = if is_default_client_name {
                backend_name.clone()
            } else {
                let unique = format!(
                    ":xdp_{}_{}.{}",
                    process::id(),
                    self.session_id,
                    self.next_unique_name
                );
                self.next_unique_name = self.next_unique_name.checked_add(1).ok_or_else(|| {
                    Error::new(
                        ErrorKind::OutOfMemory,
                        "virtual unique name space is exhausted",
                    )
                })?;
                unique
            };
            self.unique_names
                .bind(backend.clone(), backend_name.clone(), client_name)
                .map_err(|_| {
                    Error::new(ErrorKind::OutOfMemory, "virtual unique name limit reached")
                })?;
            self.mapped_backend_names.insert(key);
        }
        Ok(())
    }

    pub(super) fn remove_stale_unique_names(
        &mut self,
        context: &VirtualBusContext<'_>,
    ) -> Result<()> {
        let mut active = HashSet::new();
        for (backend_index, processor) in context.processors.iter().enumerate() {
            let owners = processor.owner_tracker().read();
            for (name, _) in owners.names() {
                if name.starts_with(':') {
                    active.insert((backend_index, name.to_owned()));
                }
            }
        }
        let stale = self
            .mapped_backend_names
            .iter()
            .filter_map(|(backend, name)| {
                let index = context
                    .backend_names
                    .iter()
                    .position(|name| name == backend)?;
                (!active.contains(&(index, name.clone())))
                    .then_some((backend.clone(), name.clone()))
            })
            .collect::<Vec<_>>();
        for (backend, name) in stale {
            self.unique_names.unbind_backend(&backend, &name);
            self.mapped_backend_names.remove(&(backend, name));
        }
        Ok(())
    }
}

impl VirtualBusState {
    pub(super) fn backend_for_client_unique_name(&self, name: &str) -> Option<String> {
        self.unique_names
            .backend_name(name)
            .map(|(backend, _)| backend.to_owned())
    }

    pub(super) fn backend_name_for_client_unique_name(
        &self,
        backend: &str,
        name: &str,
    ) -> Option<String> {
        self.unique_names
            .backend_name(name)
            .filter(|(mapped_backend, _)| *mapped_backend == backend)
            .map(|(_, backend_name)| backend_name.to_owned())
    }

    pub(super) fn client_name_for_backend_unique_name(
        &self,
        backend: &str,
        backend_name: &str,
    ) -> Option<&str> {
        self.unique_names.client_name(backend, backend_name)
    }
}

impl VirtualBusState {
    pub(super) fn virtual_management_call(frame: &Frame) -> Option<VirtualManagementCall> {
        let header = frame.header();
        if header.kind() != MessageKind::MethodCall
            || header
                .destination()
                .is_some_and(|destination| destination != BUS_NAME)
            || header.path() != Some("/org/freedesktop/DBus")
            || header
                .interface()
                .is_some_and(|interface| interface != BUS_NAME)
        {
            return None;
        }
        match header.member()? {
            "ListNames" => Some(VirtualManagementCall::ListNames(header.clone())),
            "GetNameOwner" | "NameHasOwner" | "ListQueuedOwners" => {
                let name = FrameTools::decode_first_string(header, FrameTools::frame_body(frame))?;
                if header.member() == Some("GetNameOwner") {
                    Some(VirtualManagementCall::GetNameOwner {
                        request: header.clone(),
                        name,
                    })
                } else if header.member() == Some("NameHasOwner") {
                    Some(VirtualManagementCall::NameHasOwner {
                        request: header.clone(),
                        name,
                    })
                } else {
                    Some(VirtualManagementCall::ListQueuedOwners {
                        request: header.clone(),
                        name,
                    })
                }
            }
            _ => None,
        }
    }

    pub(super) fn decode_owner_change(frame: &Frame) -> Result<Option<NameOwnerChange>> {
        let header = frame.header();
        if header.kind() != MessageKind::Signal
            || header.sender() != Some(BUS_NAME)
            || header.interface() != Some(BUS_NAME)
            || header.member() != Some("NameOwnerChanged")
            || header.signature() != "sss"
        {
            return Ok(None);
        }
        let values = header
            .decode_body_arguments(FrameTools::frame_body(frame), &[0, 1, 2])
            .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid NameOwnerChanged signal"))?;
        let names = values
            .into_iter()
            .map(|value| match value {
                BodyValue::String(value) => Ok(value),
                _ => Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid NameOwnerChanged signal arguments",
                )),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(NameOwnerChange::new(
            names[0].clone(),
            nonempty_owner(&names[1]),
            nonempty_owner(&names[2]),
        )))
    }
}

fn nonempty_owner(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeSet, HashMap},
        time::Duration,
    };

    use dbus_wire::{ByteOrder, Frame, MessageBuilder, MessageKind};
    use proxy_policy::{
        ActivationRule, AliasSpec, NamePattern, NamePatternKind, PeerRegistry, Policy, Router,
        SharedOwnerTracker,
    };

    use super::{VirtualBusContext, VirtualBusState};
    use crate::{
        filter::processor::{FilterProcessor, FilterProcessorOptions},
        logging::LogHandle,
    };

    fn virtual_bus() -> VirtualBusState {
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("valid router");
        let mut virtual_bus = VirtualBusState::new(router, 2, 8, 1024, 1).expect("virtual bus");
        virtual_bus
            .unique_names
            .bind("container", ":1.27", ":xdp_1_1.1")
            .expect("unique name mapping");
        virtual_bus
    }

    fn virtual_call() -> Frame {
        Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .destination(":xdp_1_1.1")
                .path("/org/example/Object")
                .member("Ping")
                .build()
                .expect("valid method call"),
            1024,
        )
        .expect("valid frame")
    }

    #[test]
    fn client_virtual_unique_destination_is_rewritten_for_its_backend() {
        let rewritten = virtual_bus()
            .rewrite_client_destination("container", virtual_call())
            .expect("rewrite succeeds")
            .expect("destination belongs to backend");

        assert_eq!(rewritten.header().destination(), Some(":1.27"));
    }

    #[test]
    fn client_virtual_unique_destination_is_not_forwarded_to_another_backend() {
        let rewritten = virtual_bus()
            .rewrite_client_destination("host", virtual_call())
            .expect("rewrite succeeds");

        assert!(rewritten.is_none());
    }

    #[test]
    fn activatable_names_are_not_translated_twice_across_alias_chains() {
        let source_a = "org.source.A";
        let source_b = "org.source.B";
        let visible_b = "org.visible.B";
        let visible_c = "org.visible.C";
        let router = Router::new(
            [String::from("host")],
            Some(String::from("host")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("host", source_a, visible_b),
                AliasSpec::new("host", source_b, visible_c),
            ],
        )
        .expect("valid alias chain");
        let translated_names = [source_a, source_b]
            .into_iter()
            .map(|name| {
                router
                    .visible_alias_for_unique_source("host", name)
                    .unwrap_or(name)
                    .to_owned()
            })
            .collect::<Vec<_>>();
        let mut policy = Policy::new();
        for name in [visible_b, visible_c] {
            policy.add_activation_list(
                ActivationRule::new(
                    NamePattern::new(NamePatternKind::Exact, name).expect("valid name pattern"),
                    None,
                )
                .expect("valid activation rule"),
            );
        }
        let processor = FilterProcessor::new(FilterProcessorOptions {
            backend: String::from("host"),
            client_host_process_id: None,
            client_namespace_process_id: None,
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(1),
            maximum_names: 8,
            router: router.clone(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(8).expect("valid owner tracker"),
            peers: PeerRegistry::new(),
            client_virtual_unique_name: None,
        })
        .expect("valid filter processor");
        let processors = [processor];
        let backend_names = [String::from("host")];
        let mut virtual_management_calls = HashMap::new();
        let context = VirtualBusContext {
            processors: &processors,
            backend_names: &backend_names,
            default_backend: "host",
            virtual_management_calls: &mut virtual_management_calls,
        };
        let state = VirtualBusState::new(router, 1, 8, 1024, 0).expect("virtual bus");
        let names = translated_names
            .into_iter()
            .map(|name| (0, name))
            .collect::<BTreeSet<_>>();

        let filtered = state
            .filter_activatable_names(names, &context)
            .expect("valid activatable list");

        assert_eq!(filtered, vec![visible_b.to_owned(), visible_c.to_owned()]);
    }
}
