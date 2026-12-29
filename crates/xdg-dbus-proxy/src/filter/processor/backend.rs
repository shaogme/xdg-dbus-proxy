mod reply;

pub(super) use reply::BackendReplyProcessor;

use super::{
    owner_snapshot::OwnerSnapshot,
    state::{MatchChange, PendingClientCall},
};

use std::{
    collections::HashMap,
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
    time::Instant,
};

use dbus_wire::{BodyValue, Frame, Header, MatchArgument, MatchMessage, MessageKind};
use proxy_policy::{
    AccessLevel, EndpointIdentity, NameOwnerChange, PeerLease, PeerRegistry, Policy, PolicyContext,
    Router, SessionPolicyState, SharedOwnerTracker,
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

pub(super) struct BackendFrameContext<'a> {
    pub(super) backend: &'a str,
    pub(super) policy: &'a Policy,
    pub(super) router: &'a Router,
    pub(super) logger: &'a LogHandle,
    pub(super) session_id: u64,
    pub(super) owners: &'a SharedOwnerTracker,
    pub(super) peers: &'a PeerRegistry,
    pub(super) peer_lease: &'a mut Option<PeerLease>,
    pub(super) session: &'a mut SessionPolicyState,
    pub(super) client_virtual_sender: Option<&'a str>,
    pub(super) client_unique_name: &'a mut Option<String>,
    pub(super) client_virtual_unique_name: Option<&'a str>,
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
                    let endpoint = context.client_unique_name.as_deref().and_then(|unique| {
                        EndpointIdentity::resolve(
                            context.backend,
                            unique,
                            context.client_virtual_unique_name,
                            &owners,
                            Some(context.router),
                        )
                    });
                    context.policy.allows_backend_inbound(
                        header,
                        PolicyContext {
                            owners: &owners,
                            peers: Some(context.peers),
                            endpoint: endpoint.as_ref(),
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
                    let owner_change_applied = context
                        .owners
                        .observe_change_status(NameOwnerChange::new(
                            name.clone(),
                            nonempty_owner(&names[1]),
                            nonempty_owner(&names[2]),
                        ))
                        .map_err(|_| {
                            Error::new(ErrorKind::InvalidData, "invalid owner state change")
                        })?;
                    let peer_disconnected = owner_change_applied
                        && Header::is_valid_unique_name(&name)
                        && names[2].is_empty();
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
                                    peers: Some(context.peers),
                                    endpoint: None,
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
                        context.peers.remove_disconnected(context.backend, &name);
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
                    let endpoint = context.client_unique_name.as_deref().and_then(|unique| {
                        EndpointIdentity::resolve(
                            context.backend,
                            unique,
                            context.client_virtual_unique_name,
                            &owners,
                            Some(context.router),
                        )
                    });
                    let policy_context = PolicyContext {
                        owners: &owners,
                        peers: Some(context.peers),
                        endpoint: endpoint.as_ref(),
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
