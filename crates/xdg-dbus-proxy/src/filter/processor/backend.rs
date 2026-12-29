use std::{
    collections::{HashMap, HashSet},
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
    time::Instant,
};

use dbus_wire::{
    BodyValue, ByteOrder, Frame, Header, MatchArgument, MatchMessage, MessageBuilder, MessageKind,
};
use proxy_policy::{
    AccessLevel, NameOwnerChange, Policy, PolicyContext, Router, SessionPolicyState,
    SharedOwnerTracker,
};
use proxy_runtime::{
    ExpectedDestination, ExpectedSender, ReplyExpectation, ReplyState, ReplyStateError,
    SerialMapError,
};
use proxy_transport::{FrameDestination, OutboundFrame};

use crate::{
    filter::shared::{BUS_ERROR_ACCESS_DENIED, BUS_ERROR_LIMITS_EXCEEDED, BUS_NAME, FrameTools},
    logging::{LogDecision, LogHandle, PolicyLogData, PolicyLogReason},
};

use super::{
    owner_snapshot::OwnerSnapshot,
    state::{ClientCallKind, MatchChange, PendingClientCall},
};

pub(super) struct BackendFrameContext<'a> {
    pub(super) backend: &'a str,
    pub(super) policy: &'a Policy,
    pub(super) router: &'a Router,
    pub(super) logger: &'a LogHandle,
    pub(super) session_id: u64,
    pub(super) owners: &'a SharedOwnerTracker,
    pub(super) session: &'a mut SessionPolicyState,
    pub(super) client_virtual_sender: Option<&'a str>,
    pub(super) client_unique_name: &'a mut Option<String>,
    pub(super) client_host_process_id: Option<u32>,
    pub(super) client_namespace_process_id: Option<u32>,
    pub(super) client_replies: &'a mut ReplyState,
    pub(super) backend_replies: &'a mut ReplyState,
    pub(super) pending_client_calls: &'a mut HashMap<u32, PendingClientCall>,
    pub(super) staged_match_changes: &'a mut HashMap<u32, MatchChange>,
    pub(super) defer_match_changes: bool,
    pub(super) maximum_names: usize,
    pub(super) owner_snapshot: &'a mut OwnerSnapshot,
    pub(super) next_internal_client_serial: &'a mut u32,
}

pub(super) struct BackendFrameProcessor;

impl BackendFrameProcessor {
    pub(super) fn process_backend_message(
        context: &mut BackendFrameContext<'_>,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        match frame.header().kind() {
            MessageKind::MethodCall => {
                let header = frame.header();
                let allowed = {
                    let owners = context.owners.read();
                    context.policy.allows_backend_inbound(
                        header,
                        PolicyContext {
                            owners: &owners,
                            client_unique_name: context.client_unique_name.as_deref(),
                            client_host_process_id: context.client_host_process_id,
                            client_namespace_process_id: context.client_namespace_process_id,
                            router: Some(context.router),
                            backend: Some(context.backend),
                        },
                    )
                };
                context.logger.policy_decision(PolicyLogData {
                    session_id: context.session_id,
                    direction: "backend_to_client",
                    decision: if allowed {
                        LogDecision::Allow
                    } else {
                        LogDecision::Deny
                    },
                    reason: PolicyLogReason::BackendMethodPolicy,
                    backend: Some(context.backend),
                });
                if !allowed {
                    return FrameTools::synthetic_error(
                        header,
                        BUS_ERROR_ACCESS_DENIED,
                        "The proxy policy denied this request.",
                        FrameDestination::Backend,
                        allocate_serial(context.client_replies)?,
                    );
                }
                observe_peer(context.session, header.sender())?;
                let sender_alias = visible_sender_alias(context, header);
                let source_sender = header.sender().map(str::to_owned);
                let visible_destination = sender_alias.clone().or_else(|| source_sender.clone());
                let mut expectation = ReplyExpectation::method_call(
                    context.backend.to_owned(),
                    ExpectedSender::Absent,
                    ExpectedDestination::Exact(visible_destination),
                    None,
                );
                if let Some(source_sender) = source_sender
                    && sender_alias
                        .as_deref()
                        .is_some_and(|alias| alias != source_sender)
                {
                    expectation = expectation.with_forward_reply_destination(source_sender);
                }
                let mapped = if header.flags() & 1 != 0 {
                    allocate_serial(context.backend_replies)?
                } else {
                    match context.backend_replies.register_call(
                        header.serial(),
                        expectation,
                        Instant::now(),
                    ) {
                        Ok(mapped) => mapped,
                        Err(ReplyStateError::SerialMap(
                            SerialMapError::AtCapacity | SerialMapError::Exhausted,
                        )) => {
                            return FrameTools::synthetic_error(
                                header,
                                BUS_ERROR_LIMITS_EXCEEDED,
                                "The session pending-reply limit was reached.",
                                FrameDestination::Backend,
                                allocate_serial(context.client_replies)?,
                            );
                        }
                        Err(_) => {
                            return Err(Error::new(
                                ErrorKind::OutOfMemory,
                                "cannot register pending D-Bus reply",
                            ));
                        }
                    }
                };
                let mut rewritten = frame;
                if let Some(alias) = sender_alias
                    && rewritten.header().sender() != Some(alias.as_str())
                {
                    rewritten = rewritten
                        .rewrite_sender(Some(alias))
                        .map_err(FrameTools::frame_rewrite_error)?;
                }
                let rewritten = rewritten
                    .rewrite_serial(mapped)
                    .map_err(FrameTools::frame_rewrite_error)?;
                Ok(vec![OutboundFrame::new(
                    FrameDestination::Client,
                    rewritten.into_bytes(),
                    descriptors,
                )])
            }
            MessageKind::Signal => {
                let mut signal = frame;
                let source_header = signal.header().clone();
                let is_name_owner_changed = source_header.sender() == Some(BUS_NAME)
                    && source_header.interface() == Some(BUS_NAME)
                    && source_header.member() == Some("NameOwnerChanged")
                    && source_header.signature() == "sss";
                if is_name_owner_changed {
                    let values = source_header
                        .decode_body_arguments(FrameTools::frame_body(&signal), &[0, 1, 2])
                        .map_err(|_| {
                            Error::new(ErrorKind::InvalidData, "invalid NameOwnerChanged signal")
                        })?;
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
                    let name = names[0].clone();
                    context
                        .owners
                        .observe_change(NameOwnerChange::new(
                            name.clone(),
                            nonempty_owner(&names[1]),
                            nonempty_owner(&names[2]),
                        ))
                        .map_err(|_| {
                            Error::new(ErrorKind::InvalidData, "invalid owner state change")
                        })?;
                    let peer_disconnected =
                        Header::is_valid_unique_name(&name) && names[2].is_empty();
                    let visible_name = context
                        .router
                        .visible_alias_for_unique_source(context.backend, &name)
                        .unwrap_or(&name)
                        .to_owned();
                    let is_visible = {
                        let owners = context.owners.read();
                        context
                            .policy
                            .level_for_session(
                                &visible_name,
                                PolicyContext {
                                    owners: &owners,
                                    client_unique_name: context.client_unique_name.as_deref(),
                                    client_host_process_id: context.client_host_process_id,
                                    client_namespace_process_id: context
                                        .client_namespace_process_id,
                                    router: Some(context.router),
                                    backend: Some(context.backend),
                                },
                                context.session,
                            )
                            .is_some_and(|level| level >= AccessLevel::See)
                    };
                    if peer_disconnected {
                        context.session.forget_peer(&name);
                    }
                    if !is_visible {
                        context.logger.policy_decision(PolicyLogData {
                            session_id: context.session_id,
                            direction: "backend_to_client",
                            decision: LogDecision::Deny,
                            reason: PolicyLogReason::BackendUnicastSignalPolicy,
                            backend: Some(context.backend),
                        });
                        return Ok(Vec::new());
                    }
                    if visible_name != name {
                        let mapped = vec![visible_name, names[1].clone(), names[2].clone()];
                        signal = FrameTools::replace_frame_body(
                            signal,
                            FrameTools::encode_body_strings(&mapped, source_header.byte_order())?,
                        )?;
                    }
                }
                let has_destination = source_header.destination().is_some();
                let sender_alias = visible_sender_alias(context, &source_header);
                if !has_destination
                    && let Some(alias) = sender_alias.as_ref()
                    && signal.header().sender() != Some(alias.as_str())
                {
                    signal = signal
                        .rewrite_sender(Some(alias.clone()))
                        .map_err(FrameTools::frame_rewrite_error)?;
                }
                let allowed = {
                    let owners = context.owners.read();
                    let policy_context = PolicyContext {
                        owners: &owners,
                        client_unique_name: context.client_unique_name.as_deref(),
                        client_host_process_id: context.client_host_process_id,
                        client_namespace_process_id: context.client_namespace_process_id,
                        router: Some(context.router),
                        backend: Some(context.backend),
                    };
                    if has_destination {
                        context
                            .policy
                            .allows_backend_inbound(&source_header, policy_context)
                    } else {
                        let header = signal.header();
                        let body = FrameTools::frame_body(&signal);
                        let values = header.decode_body_match_arguments(body).map_err(|_| {
                            Error::new(ErrorKind::InvalidData, "invalid signal match arguments")
                        })?;
                        let arguments = values
                            .iter()
                            .filter_map(|(index, value)| match value {
                                BodyValue::String(value) => {
                                    Some((*index, MatchArgument::String(value)))
                                }
                                BodyValue::ObjectPath(value) => {
                                    Some((*index, MatchArgument::ObjectPath(value)))
                                }
                                _ => None,
                            })
                            .collect::<Vec<_>>();
                        context
                            .policy
                            .allows_backend_broadcast_signal_with_virtual_sender(
                                MatchMessage {
                                    header,
                                    arguments: &arguments,
                                },
                                context.session,
                                policy_context,
                                context.client_virtual_sender,
                            )
                    }
                };
                let reason = if has_destination {
                    PolicyLogReason::BackendUnicastSignalPolicy
                } else {
                    PolicyLogReason::BackendBroadcastSignalPolicy
                };
                context.logger.policy_decision(PolicyLogData {
                    session_id: context.session_id,
                    direction: "backend_to_client",
                    decision: if allowed {
                        LogDecision::Allow
                    } else {
                        LogDecision::Deny
                    },
                    reason,
                    backend: Some(context.backend),
                });
                if allowed {
                    observe_peer(context.session, source_header.sender())?;
                    if has_destination
                        && let Some(alias) = sender_alias
                        && signal.header().sender() != Some(alias.as_str())
                    {
                        signal = signal
                            .rewrite_sender(Some(alias))
                            .map_err(FrameTools::frame_rewrite_error)?;
                    }
                    let rewritten = signal
                        .rewrite_serial(allocate_serial(context.backend_replies)?)
                        .map_err(FrameTools::frame_rewrite_error)?;
                    Ok(vec![OutboundFrame::new(
                        FrameDestination::Client,
                        rewritten.into_bytes(),
                        descriptors,
                    )])
                } else {
                    Ok(Vec::new())
                }
            }
            MessageKind::MethodReturn | MessageKind::Error => Ok(Vec::new()),
            MessageKind::Unknown(_) => Ok(Vec::new()),
        }
    }

    pub(super) fn process_backend_reply(
        context: &mut BackendFrameContext<'_>,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let header = frame.header();
        let body = FrameTools::frame_body(&frame);
        let Some(reply_serial) = header.reply_serial() else {
            return Ok(Vec::new());
        };
        let Some(pending) = context.pending_client_calls.get(&reply_serial) else {
            return Ok(Vec::new());
        };
        let kind = pending.kind.clone();
        let backend = pending.backend.clone();
        let accepted = {
            let owners = context.owners.read();
            context
                .client_replies
                .accept_reply(context.backend, header, Instant::now(), |name| {
                    owners.owner_of(name).map(str::to_owned)
                })
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(
                ReplyStateError::UnexpectedBackend
                | ReplyStateError::UnexpectedSender
                | ReplyStateError::UnexpectedDestination,
            ) => return Ok(Vec::new()),
            Err(_) => {
                context.pending_client_calls.remove(&reply_serial);
                if matches!(&kind, ClientCallKind::AddMatch(_)) {
                    context.session.cancel_subscription_reservation();
                }
                if kind.is_owner_snapshot() {
                    context.owner_snapshot.fail(context.owners);
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "owner snapshot reply did not correlate with its request",
                    ));
                }
                return Ok(Vec::new());
            }
        };
        context.pending_client_calls.remove(&reply_serial);
        if matches!(&kind, ClientCallKind::AddMatch(_))
            && header.kind() != MessageKind::MethodReturn
        {
            context.session.cancel_subscription_reservation();
        }
        if let Some(sender) = header
            .sender()
            .filter(|name| Header::is_valid_unique_name(name))
        {
            context
                .session
                .observe_peer(sender.to_owned())
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid peer unique name"))?;
        }
        if matches!(&kind, ClientCallKind::Hello) && header.kind() != MessageKind::MethodReturn {
            context.owner_snapshot.clear_deadline();
        }
        match kind {
            ClientCallKind::InternalOwnerMatch { snapshot_owner } => {
                if !snapshot_owner {
                    return Ok(Vec::new());
                }
                if header.kind() != MessageKind::MethodReturn || !header.signature().is_empty() {
                    context.owner_snapshot.fail(context.owners);
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "backend rejected the owner match subscription",
                    ));
                }
                return Ok(vec![Self::build_owner_list_call(
                    context,
                    header.byte_order(),
                )?]);
            }
            ClientCallKind::InternalOwnerList => {
                if header.kind() != MessageKind::MethodReturn || header.signature() != "as" {
                    context.owner_snapshot.fail(context.owners);
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "backend returned an invalid owner list",
                    ));
                }
                if let Err(error) =
                    context
                        .owner_snapshot
                        .load_names(header, body, context.maximum_names)
                {
                    context.owner_snapshot.fail(context.owners);
                    return Err(error);
                }
                return Self::next_owner_query(context, header.byte_order());
            }
            ClientCallKind::InternalOwnerQuery(name) => {
                if let Err(error) = context
                    .owner_snapshot
                    .record_owner_reply(name, header, body)
                {
                    context.owner_snapshot.fail(context.owners);
                    return Err(error);
                }
                return Self::next_owner_query(context, header.byte_order());
            }
            ClientCallKind::AddMatch(_) | ClientCallKind::RemoveMatch(_)
                if header.kind() == MessageKind::MethodReturn =>
            {
                if !header.signature().is_empty() {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "invalid match-rule reply",
                    ));
                }
                let change = match kind.clone() {
                    ClientCallKind::AddMatch(rule) => MatchChange::Add(rule),
                    ClientCallKind::RemoveMatch(rule) => MatchChange::Remove(rule),
                    _ => {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "invalid match-rule change state",
                        ));
                    }
                };
                if context.defer_match_changes {
                    if context
                        .staged_match_changes
                        .insert(accepted.client_serial, change)
                        .is_some()
                    {
                        return Err(Error::new(
                            ErrorKind::InvalidData,
                            "duplicate completed match-rule change",
                        ));
                    }
                } else if !change.apply(context.session) {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "session match-rule limit exceeded",
                    ));
                }
            }
            _ => {}
        }
        let mut replacement_body = None;
        let mut internal_call = None;
        match kind {
            ClientCallKind::Hello if header.kind() == MessageKind::MethodReturn => {
                let Some(BodyValue::String(name)) = header
                    .decode_body_arguments(body, &[0])
                    .ok()
                    .and_then(|mut values| values.pop())
                else {
                    return Err(Error::new(ErrorKind::InvalidData, "invalid Hello reply"));
                };
                if !Header::is_valid_unique_name(&name) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "invalid bus unique name",
                    ));
                }
                context
                    .session
                    .observe_peer(name.clone())
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid bus unique name"))?;
                *context.client_unique_name = Some(name);
                if !context.owners.is_externally_monitored() {
                    let snapshot_owner = context.owners.claim_snapshot();
                    context.owner_snapshot.claim(snapshot_owner);
                    internal_call = Some(Self::build_owner_match_call(
                        context,
                        snapshot_owner,
                        header.byte_order(),
                    )?);
                }
            }
            ClientCallKind::ListNames | ClientCallKind::ListActivatableNames
                if header.kind() == MessageKind::MethodReturn =>
            {
                if header.signature() != "as" {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "invalid name list reply",
                    ));
                }
                let names = header
                    .decode_body_string_array_limited(body, context.maximum_names)
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid name list reply"))?;
                let mut seen = HashSet::new();
                let visible_names = names
                    .iter()
                    .map(|name| {
                        context
                            .router
                            .visible_alias_for_unique_source(&backend, name)
                            .unwrap_or(name)
                            .to_owned()
                    })
                    .filter(|name| seen.insert(name.clone()))
                    .collect::<Vec<_>>();
                let filtered = if matches!(&kind, ClientCallKind::ListActivatableNames) {
                    visible_names
                } else {
                    let owners = context.owners.read();
                    context.policy.filter_names_for_session(
                        visible_names.iter().map(String::as_str),
                        PolicyContext {
                            owners: &owners,
                            client_unique_name: context.client_unique_name.as_deref(),
                            client_host_process_id: context.client_host_process_id,
                            client_namespace_process_id: context.client_namespace_process_id,
                            router: Some(context.router),
                            backend: Some(context.backend),
                        },
                        context.session,
                    )
                };
                replacement_body = Some(
                    MessageBuilder::encode_string_array(&filtered, header.byte_order()).map_err(
                        |_| Error::new(ErrorKind::InvalidData, "cannot filter name list"),
                    )?,
                );
            }
            _ => {}
        }
        let sender_alias = accepted.reply_sender_alias.clone().or_else(|| {
            header.sender().and_then(|sender| {
                context
                    .router
                    .visible_alias_for(&backend, sender)
                    .map(str::to_owned)
            })
        });
        let serial = Self::allocate_client_serial(context)?;
        let mut rewritten = frame
            .rewrite_reply_serial(accepted.client_serial)
            .and_then(|frame| frame.rewrite_serial(serial))
            .map_err(FrameTools::frame_rewrite_error)?;
        if let Some(sender) = sender_alias {
            rewritten = rewritten
                .rewrite_sender(Some(sender))
                .map_err(FrameTools::frame_rewrite_error)?;
        }
        if let Some(replacement_body) = replacement_body {
            rewritten = rewritten
                .rewrite_body(replacement_body)
                .map_err(FrameTools::frame_rewrite_error)?;
        }
        let bytes = rewritten.into_bytes();
        let mut output = vec![OutboundFrame::new(
            FrameDestination::Client,
            bytes,
            descriptors,
        )];
        if let Some(internal_call) = internal_call {
            output.push(internal_call);
        }
        Ok(output)
    }

    fn build_owner_match_call(
        context: &mut BackendFrameContext<'_>,
        snapshot_owner: bool,
        order: ByteOrder,
    ) -> Result<OutboundFrame> {
        if snapshot_owner {
            context
                .owners
                .begin_snapshot()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "owner snapshot is active"))?;
        }
        let serial = match Self::reserve_internal_call(
            context,
            ClientCallKind::InternalOwnerMatch { snapshot_owner },
        ) {
            Ok(serial) => serial,
            Err(error) => {
                if snapshot_owner {
                    context.owner_snapshot.fail(context.owners);
                }
                return Err(error);
            }
        };
        let bytes = OwnerSnapshot::owner_match_call(serial, order)?;
        Ok(OutboundFrame::new(
            FrameDestination::Backend,
            bytes,
            Vec::new(),
        ))
    }

    fn build_owner_list_call(
        context: &mut BackendFrameContext<'_>,
        order: ByteOrder,
    ) -> Result<OutboundFrame> {
        let serial = Self::reserve_internal_call(context, ClientCallKind::InternalOwnerList)?;
        let bytes = OwnerSnapshot::owner_list_call(serial, order)?;
        Ok(OutboundFrame::new(
            FrameDestination::Backend,
            bytes,
            Vec::new(),
        ))
    }

    fn build_owner_query_call(
        context: &mut BackendFrameContext<'_>,
        name: String,
        order: ByteOrder,
    ) -> Result<OutboundFrame> {
        let serial =
            Self::reserve_internal_call(context, ClientCallKind::InternalOwnerQuery(name.clone()))?;
        let bytes = OwnerSnapshot::owner_query_call(serial, &name, order)?;
        Ok(OutboundFrame::new(
            FrameDestination::Backend,
            bytes,
            Vec::new(),
        ))
    }

    fn next_owner_query(
        context: &mut BackendFrameContext<'_>,
        order: ByteOrder,
    ) -> Result<Vec<OutboundFrame>> {
        let Some(name) = context.owner_snapshot.pop_next_query() else {
            return Self::finish_owner_snapshot(context);
        };
        Ok(vec![Self::build_owner_query_call(context, name, order)?])
    }

    fn finish_owner_snapshot(context: &mut BackendFrameContext<'_>) -> Result<Vec<OutboundFrame>> {
        context.owner_snapshot.finish(context.owners)?;
        Ok(Vec::new())
    }

    fn reserve_internal_call(
        context: &mut BackendFrameContext<'_>,
        kind: ClientCallKind,
    ) -> Result<u32> {
        let snapshot_deadline = match &kind {
            ClientCallKind::InternalOwnerMatch {
                snapshot_owner: true,
            }
            | ClientCallKind::InternalOwnerList
            | ClientCallKind::InternalOwnerQuery(_) => {
                Some(context.owner_snapshot.deadline().ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "owner snapshot has no deadline")
                })?)
            }
            _ => None,
        };
        for _ in 0..context.pending_client_calls.len().saturating_add(2) {
            let client_serial = *context.next_internal_client_serial;
            *context.next_internal_client_serial = if client_serial <= 1 {
                u32::MAX
            } else {
                client_serial - 1
            };
            let expected_owner = context.owners.read().owner_of(BUS_NAME).map(str::to_owned);
            let expectation = ReplyExpectation::method_call(
                context.backend.to_owned(),
                ExpectedSender::OwnerOf {
                    name: BUS_NAME.to_owned(),
                    owner: expected_owner,
                },
                ExpectedDestination::Exact(context.client_unique_name.clone()),
                None,
            );
            let registration = if let Some(deadline) = snapshot_deadline {
                context.client_replies.register_call_with_deadline(
                    client_serial,
                    expectation,
                    deadline,
                )
            } else {
                context
                    .client_replies
                    .register_call(client_serial, expectation, Instant::now())
            };
            match registration {
                Ok(serial) => {
                    context.pending_client_calls.insert(
                        serial,
                        PendingClientCall {
                            kind,
                            backend: context.backend.to_owned(),
                            request_serial: client_serial,
                        },
                    );
                    return Ok(serial);
                }
                Err(ReplyStateError::SerialMap(SerialMapError::DuplicateClientSerial)) => {}
                Err(_) => {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "cannot reserve an internal D-Bus call",
                    ));
                }
            }
        }
        Err(Error::new(
            ErrorKind::OutOfMemory,
            "cannot allocate an internal D-Bus call serial",
        ))
    }

    fn allocate_client_serial(context: &mut BackendFrameContext<'_>) -> Result<u32> {
        context
            .backend_replies
            .allocate_transient_serial()
            .map_err(|_| Error::new(ErrorKind::OutOfMemory, "D-Bus serial space is exhausted"))
    }
}

fn visible_sender_alias(context: &BackendFrameContext<'_>, header: &Header) -> Option<String> {
    let sender = header.sender()?;
    let direct_alias = context
        .router
        .visible_alias_for_unique_source(context.backend, sender)
        .map(str::to_owned);
    if direct_alias.is_some() {
        return direct_alias;
    }
    let owners = context.owners.read();
    if !owners.snapshot_complete() {
        return None;
    }
    owners.names_owned_by(sender).find_map(|name| {
        context
            .router
            .visible_alias_for_unique_source(context.backend, name)
            .map(str::to_owned)
    })
}

fn allocate_serial(replies: &mut ReplyState) -> Result<u32> {
    replies
        .allocate_transient_serial()
        .map_err(|_| Error::new(ErrorKind::OutOfMemory, "D-Bus serial space is exhausted"))
}

fn observe_peer(session: &mut SessionPolicyState, sender: Option<&str>) -> Result<()> {
    let Some(sender) = sender.filter(|name| Header::is_valid_unique_name(name)) else {
        return Ok(());
    };
    session
        .observe_peer(sender.to_owned())
        .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid peer unique name"))
}

fn nonempty_owner(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}
