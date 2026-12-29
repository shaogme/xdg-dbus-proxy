use std::{
    collections::HashMap,
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
    time::{Duration, Instant},
};

use dbus_wire::{Frame, Header, MatchRule};
use proxy_policy::{
    BusManagementCall, EndpointIdentity, ManagementDecision, OwnerTracker, PeerRegistry, Policy,
    PolicyContext, Router, SessionPolicyState, SharedOwnerTracker,
};
use proxy_runtime::{
    DynamicPolicyClient, ExpectedDestination, ExpectedSender, ReplyExpectation, ReplyState,
    ReplyStateError, SerialMapError,
};
use proxy_transport::{FrameDestination, OutboundFrame};

use crate::{
    filter::shared::{BUS_ERROR_ACCESS_DENIED, BUS_ERROR_LIMITS_EXCEEDED, BUS_NAME, FrameTools},
    logging::{LogDecision, LogHandle, PolicyLogData, PolicyLogReason},
};

use super::{
    CallRouteContext,
    client_policy::{CallPolicyContext, ClientCallPolicy},
    owner_snapshot::OwnerSnapshot,
    state::{ClientCallKind, PendingClientCall},
};

const BUS_ERROR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const BUS_ERROR_MATCH_RULE: &str = "org.freedesktop.DBus.Error.MatchRuleInvalid";
const BUS_ERROR_NAME_NOT_FOUND: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

pub(super) struct ClientCallState<'a> {
    pub(super) backend: &'a str,
    pub(super) policy: &'a Policy,
    pub(super) router: &'a Router,
    pub(super) owners: &'a SharedOwnerTracker,
    pub(super) peers: &'a PeerRegistry,
    pub(super) session: &'a mut SessionPolicyState,
    pub(super) client_unique_name: &'a Option<String>,
    pub(super) client_virtual_unique_name: Option<&'a str>,
    pub(super) client_host_process_id: Option<u32>,
    pub(super) client_namespace_process_id: Option<u32>,
    pub(super) client_replies: &'a mut ReplyState,
    pub(super) backend_replies: &'a mut ReplyState,
    pub(super) pending_client_calls: &'a mut HashMap<u32, PendingClientCall>,
    pub(super) dynamic_policy: Option<&'a DynamicPolicyClient>,
    pub(super) maximum_pending: usize,
    pub(super) reply_timeout: Duration,
    pub(super) owner_snapshot: &'a mut OwnerSnapshot,
    pub(super) logger: &'a LogHandle,
    pub(super) session_id: u64,
}

pub(super) struct ClientCallProcessor<'a> {
    backend: &'a str,
    policy: &'a Policy,
    router: &'a Router,
    owners: &'a SharedOwnerTracker,
    peers: &'a PeerRegistry,
    session: &'a mut SessionPolicyState,
    client_unique_name: &'a Option<String>,
    client_virtual_unique_name: Option<&'a str>,
    client_host_process_id: Option<u32>,
    client_namespace_process_id: Option<u32>,
    client_replies: &'a mut ReplyState,
    backend_replies: &'a mut ReplyState,
    pending_client_calls: &'a mut HashMap<u32, PendingClientCall>,
    dynamic_policy: Option<&'a DynamicPolicyClient>,
    maximum_pending: usize,
    reply_timeout: Duration,
    owner_snapshot: &'a mut OwnerSnapshot,
    logger: &'a LogHandle,
    session_id: u64,
}

impl<'a> ClientCallProcessor<'a> {
    pub(super) fn new(state: ClientCallState<'a>) -> Self {
        Self {
            backend: state.backend,
            policy: state.policy,
            router: state.router,
            owners: state.owners,
            peers: state.peers,
            session: state.session,
            client_unique_name: state.client_unique_name,
            client_virtual_unique_name: state.client_virtual_unique_name,
            client_host_process_id: state.client_host_process_id,
            client_namespace_process_id: state.client_namespace_process_id,
            client_replies: state.client_replies,
            backend_replies: state.backend_replies,
            pending_client_calls: state.pending_client_calls,
            dynamic_policy: state.dynamic_policy,
            maximum_pending: state.maximum_pending,
            reply_timeout: state.reply_timeout,
            owner_snapshot: state.owner_snapshot,
            logger: state.logger,
            session_id: state.session_id,
        }
    }

    pub(super) async fn process_client_method_call(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let header = frame.header();
        let body = FrameTools::frame_body(&frame);
        if FrameTools::is_bus_management_call(header) {
            let first_string = FrameTools::decode_first_string(header, body);
            let member = header.member().unwrap_or_default().to_owned();
            let call =
                BusManagementCall::new(member.clone(), header.signature(), first_string.clone());
            let decision = {
                let owners = self.owners.read();
                let context = PolicyContext {
                    owners: &owners,
                    peers: Some(self.peers),
                    endpoint: None,
                    client_unique_name: self.client_unique_name.as_deref(),
                    client_host_process_id: self.client_host_process_id,
                    client_namespace_process_id: self.client_namespace_process_id,
                    router: Some(self.router),
                    backend: Some(self.backend),
                };
                self.policy
                    .authorize_management_call(header, &call, self.session, context)
            };
            let (log_decision, log_reason) = ClientCallPolicy::management_log_decision(&decision);
            self.logger.policy_decision(PolicyLogData {
                session_id: self.session_id,
                direction: "client_to_backend",
                decision: log_decision,
                reason: log_reason,
                backend: Some(self.backend),
            });
            return match decision {
                ManagementDecision::Forward { .. } => {
                    let request_header = header.clone();
                    let kind = match member.as_str() {
                        "Hello" => ClientCallKind::Hello,
                        "AddMatch" => {
                            let source = first_string.as_deref().ok_or_else(|| {
                                Error::new(ErrorKind::InvalidData, "missing match rule")
                            })?;
                            let rule = MatchRule::parse(source).map_err(|_| {
                                Error::new(ErrorKind::InvalidData, "invalid match rule")
                            })?;
                            ClientCallKind::AddMatch(rule)
                        }
                        "RemoveMatch" => {
                            let source = first_string.as_deref().ok_or_else(|| {
                                Error::new(ErrorKind::InvalidData, "missing match rule")
                            })?;
                            let rule = MatchRule::parse(source).map_err(|_| {
                                Error::new(ErrorKind::InvalidData, "invalid match rule")
                            })?;
                            ClientCallKind::RemoveMatch(rule)
                        }
                        "ListNames" => ClientCallKind::ListNames,
                        "ListActivatableNames" => ClientCallKind::ListActivatableNames,
                        _ => ClientCallKind::Ordinary,
                    };
                    let frame = match FrameTools::rewrite_management_arguments(
                        frame,
                        &member,
                        first_string.as_deref(),
                        self.router,
                    ) {
                        Ok(frame) => frame,
                        Err(()) => {
                            self.logger.policy_decision(PolicyLogData {
                                session_id: self.session_id,
                                direction: "client_to_backend",
                                decision: LogDecision::Synthetic,
                                reason: PolicyLogReason::NoRoute,
                                backend: Some(self.backend),
                            });
                            return FrameTools::synthetic_error(
                                &request_header,
                                BUS_ERROR_ACCESS_DENIED,
                                "The proxy policy denied this request.",
                                FrameDestination::Client,
                                self.allocate_client_serial()?,
                            );
                        }
                    };
                    let is_add_match = matches!(&kind, ClientCallKind::AddMatch(_));
                    let is_remove_match = matches!(&kind, ClientCallKind::RemoveMatch(_));
                    if is_add_match || is_remove_match {
                        if is_add_match && !self.session.reserve_subscription() {
                            let configured = self.session.subscription_limit();
                            self.logger.resource_limit_reached(
                                self.session_id,
                                "match_rules_per_session",
                                configured,
                                configured.saturating_add(1),
                            );
                            return FrameTools::synthetic_error(
                                &request_header,
                                BUS_ERROR_LIMITS_EXCEEDED,
                                "The session match-rule limit was reached.",
                                FrameDestination::Client,
                                self.allocate_client_serial()?,
                            );
                        }
                        let no_reply = request_header.flags() & 1 != 0;
                        let no_reply_change = no_reply.then(|| kind.clone());
                        match self.forward_client_call(frame, descriptors, kind) {
                            Ok(outputs) => {
                                if let Some(change) = no_reply_change {
                                    match change {
                                        ClientCallKind::AddMatch(rule) => {
                                            self.session.cancel_subscription_reservation();
                                            if !self.session.register_subscription(rule) {
                                                return Err(Error::new(
                                                    ErrorKind::OutOfMemory,
                                                    "session match-rule limit exceeded",
                                                ));
                                            }
                                        }
                                        ClientCallKind::RemoveMatch(rule) => {
                                            self.session.remove_subscription(&rule);
                                        }
                                        _ => {}
                                    }
                                }
                                Ok(outputs)
                            }
                            Err(error) => {
                                if is_add_match {
                                    self.session.cancel_subscription_reservation();
                                }
                                Err(error)
                            }
                        }
                    } else {
                        self.forward_client_call(frame, descriptors, kind)
                    }
                }
                ManagementDecision::SyntheticNameHasNoOwner => FrameTools::synthetic_boolean_reply(
                    header,
                    false,
                    self.allocate_client_serial()?,
                ),
                ManagementDecision::SyntheticNameNotFound => FrameTools::synthetic_error(
                    header,
                    BUS_ERROR_NAME_NOT_FOUND,
                    "The requested name is not visible.",
                    FrameDestination::Client,
                    self.allocate_client_serial()?,
                ),
                ManagementDecision::InvalidRequest => FrameTools::synthetic_error(
                    header,
                    BUS_ERROR_INVALID_ARGS,
                    "The D-Bus management request is invalid.",
                    FrameDestination::Client,
                    self.allocate_client_serial()?,
                ),
                ManagementDecision::InvalidMatchRule => FrameTools::synthetic_error(
                    header,
                    BUS_ERROR_MATCH_RULE,
                    "The D-Bus match rule is invalid.",
                    FrameDestination::Client,
                    self.allocate_client_serial()?,
                ),
                ManagementDecision::Deny => FrameTools::synthetic_error(
                    header,
                    BUS_ERROR_ACCESS_DENIED,
                    "The proxy policy denied this request.",
                    FrameDestination::Client,
                    self.allocate_client_serial()?,
                ),
            };
        }
        let destination = header.destination().unwrap_or(BUS_NAME);
        let call_route = {
            let owners = self.owners.read();
            let route = if header.destination().is_none() {
                self.router.route(None)
            } else {
                ClientCallPolicy::route_destination(self.router, destination, &owners, self.backend)
            };
            let activation_allowed = ClientCallPolicy::activation_allowed(
                self.policy,
                &owners,
                header.destination(),
                &route,
            );
            let endpoint = self.client_unique_name.as_deref().and_then(|unique| {
                EndpointIdentity::resolve(
                    self.backend,
                    unique,
                    self.client_virtual_unique_name,
                    &owners,
                    Some(self.router),
                )
            });
            let context = self.context(&owners, endpoint.as_ref());
            let peer_message = header.destination().and_then(|target| {
                let sender = endpoint.as_ref()?;
                let destination = self.policy.resolve_peer_endpoint(target, context)?;
                (sender.physical_unique_name() != destination.physical_unique_name()).then(|| {
                    self.policy
                        .allows_peer_message(sender, &destination, header, context)
                })
            });
            let policy_names = route
                .as_ref()
                .map(|target| {
                    ClientCallPolicy::policy_names_for_destination(
                        self.router,
                        &target.backend,
                        destination,
                        &owners,
                    )
                })
                .unwrap_or_else(|_| vec![destination.to_owned()]);
            let broad_access = self.policy.has_broad_talk_access(destination, context);
            let matching_rules = if broad_access {
                Vec::new()
            } else {
                policy_names
                    .into_iter()
                    .filter(|name| !Header::is_valid_unique_name(name))
                    .flat_map(|name| {
                        self.policy
                            .matching_client_call_rules_with_body(&name, header, body, context)
                            .into_iter()
                            .map(move |rule| (name.clone(), rule.clone()))
                    })
                    .collect()
            };
            CallRouteContext {
                route,
                activation_allowed,
                broad_access,
                matching_rules,
                peer_message,
            }
        };
        let decision = ClientCallPolicy::evaluate(CallPolicyContext {
            backend: self.backend,
            dynamic_policy: self.dynamic_policy,
            logger: self.logger,
            session_id: self.session_id,
            header,
            body,
            route: call_route.route,
            activation_allowed: call_route.activation_allowed,
            broad_access: call_route.broad_access,
            matching_rules: call_route.matching_rules,
            peer_message: call_route.peer_message,
        })
        .await;
        if let Some(synthetic) = decision.synthetic {
            return FrameTools::synthetic_method_reply(
                header,
                &synthetic.signature,
                synthetic.body,
                self.allocate_client_serial()?,
            );
        }
        let Some(route) = decision.route else {
            return FrameTools::synthetic_error(
                header,
                BUS_ERROR_ACCESS_DENIED,
                "The proxy policy denied this request.",
                FrameDestination::Client,
                self.allocate_client_serial()?,
            );
        };
        if !decision.permitted {
            return FrameTools::synthetic_error(
                header,
                BUS_ERROR_ACCESS_DENIED,
                "The proxy policy denied this request.",
                FrameDestination::Client,
                self.allocate_client_serial()?,
            );
        }
        let activation_allowed = {
            let owners = self.owners.read();
            ClientCallPolicy::activation_allowed_for_target(
                self.policy,
                &owners,
                header.destination(),
                &route,
            )
        };
        if !activation_allowed {
            self.logger.policy_decision(PolicyLogData {
                session_id: self.session_id,
                direction: "client_to_backend",
                decision: LogDecision::Deny,
                reason: PolicyLogReason::ActivationPolicy,
                backend: Some(&route.backend),
            });
            return FrameTools::synthetic_error(
                header,
                BUS_ERROR_ACCESS_DENIED,
                "The proxy policy denied this request.",
                FrameDestination::Client,
                self.allocate_client_serial()?,
            );
        }
        let frame = if route.destination.as_deref() != Some(destination) {
            frame
                .rewrite_destination(route.destination)
                .map_err(FrameTools::frame_rewrite_error)?
        } else {
            frame
        };
        self.forward_client_call(frame, descriptors, ClientCallKind::Ordinary)
    }

    pub(super) fn forward_client_call(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
        kind: ClientCallKind,
    ) -> Result<Vec<OutboundFrame>> {
        let header = frame.header();
        let mapped_serial = if header.flags() & 1 != 0 {
            self.allocate_backend_serial()?
        } else {
            let request_header = header.clone();
            let expected_sender = header.destination().unwrap_or(BUS_NAME).to_owned();
            let (expected_owner, reply_sender_alias) = {
                let owners = self.owners.read();
                (
                    owners.owner_of(&expected_sender).map(str::to_owned),
                    self.router
                        .visible_alias_for(self.backend, &expected_sender)
                        .map(str::to_owned),
                )
            };
            let expected_destination = if matches!(&kind, ClientCallKind::Hello) {
                ExpectedDestination::Any
            } else {
                ExpectedDestination::Exact(self.client_unique_name.clone())
            };
            let deadline = Instant::now()
                .checked_add(self.reply_timeout)
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "D-Bus reply deadline is out of range",
                    )
                })?;
            let mapped = match self.client_replies.register_call_with_deadline(
                header.serial(),
                ReplyExpectation::method_call(
                    self.backend.to_owned(),
                    ExpectedSender::OwnerOf {
                        name: expected_sender,
                        owner: expected_owner,
                    },
                    expected_destination,
                    reply_sender_alias,
                ),
                deadline,
            ) {
                Ok(mapped) => mapped,
                Err(ReplyStateError::SerialMap(
                    SerialMapError::AtCapacity | SerialMapError::Exhausted,
                )) => {
                    if self.client_replies.pending_len() >= self.maximum_pending {
                        self.logger.resource_limit_reached(
                            self.session_id,
                            "pending_replies_per_session",
                            self.maximum_pending,
                            self.client_replies.pending_len().saturating_add(1),
                        );
                    }
                    if matches!(&kind, ClientCallKind::AddMatch(_)) {
                        self.session.cancel_subscription_reservation();
                    }
                    return FrameTools::synthetic_error(
                        &request_header,
                        BUS_ERROR_LIMITS_EXCEEDED,
                        "The session pending-reply limit was reached.",
                        FrameDestination::Client,
                        self.allocate_client_serial()?,
                    );
                }
                Err(_) => {
                    return Err(Error::new(
                        ErrorKind::OutOfMemory,
                        "cannot register pending D-Bus reply",
                    ));
                }
            };
            if matches!(&kind, ClientCallKind::Hello) {
                self.owner_snapshot.set_deadline(deadline);
            }
            self.pending_client_calls.insert(
                mapped,
                PendingClientCall {
                    kind,
                    backend: self.backend.to_owned(),
                    request_serial: header.serial(),
                },
            );
            mapped
        };
        let rewritten = frame
            .rewrite_serial(mapped_serial)
            .map_err(FrameTools::frame_rewrite_error)?;
        Ok(vec![OutboundFrame::new(
            FrameDestination::Backend,
            rewritten.into_bytes(),
            descriptors,
        )])
    }

    fn context<'b>(
        &'b self,
        owners: &'b OwnerTracker,
        endpoint: Option<&'b EndpointIdentity>,
    ) -> PolicyContext<'b> {
        PolicyContext {
            owners,
            peers: Some(self.peers),
            endpoint,
            client_unique_name: self.client_unique_name.as_deref(),
            client_host_process_id: self.client_host_process_id,
            client_namespace_process_id: self.client_namespace_process_id,
            router: Some(self.router),
            backend: Some(self.backend),
        }
    }

    fn allocate_backend_serial(&mut self) -> Result<u32> {
        self.client_replies
            .allocate_transient_serial()
            .map_err(|_| Error::new(ErrorKind::OutOfMemory, "D-Bus serial space is exhausted"))
    }

    fn allocate_client_serial(&mut self) -> Result<u32> {
        self.backend_replies
            .allocate_transient_serial()
            .map_err(|_| Error::new(ErrorKind::OutOfMemory, "D-Bus serial space is exhausted"))
    }
}
