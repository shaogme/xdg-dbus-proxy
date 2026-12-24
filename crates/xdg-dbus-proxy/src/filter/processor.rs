mod backend;
mod client_policy;
mod owner_snapshot;
mod state;

pub(crate) use state::FilterProcessorOptions;

use backend::{BackendFrameContext, BackendFrameProcessor};
use client_policy::{CallPolicyContext, ClientCallPolicy};
use owner_snapshot::OwnerSnapshot;
use state::{CallRouteContext, ClientCallKind, ExpiredReplies, MatchChange, PendingClientCall};

use crate::{
    filter::shared::FrameTools,
    logging::{FrameLogData, LogDecision, LogHandle, PolicyLogData, PolicyLogReason},
};

use std::{
    collections::HashMap,
    future::Future,
    io::{Error, ErrorKind, Result},
    os::fd::OwnedFd,
    pin::Pin,
    time::{Duration, Instant},
};

use dbus_wire::{Frame, Header, MatchRule, MessageKind};
use proxy_policy::{
    BusManagementCall, ManagementDecision, OwnerTracker, Policy, PolicyContext, Router,
    SessionPolicyState, SharedOwnerLease, SharedOwnerTracker,
};
use proxy_runtime::{
    DynamicPolicyClient, ExpectedDestination, ExpectedSender, ReplyExpectation, ReplyState,
    ReplyStateError, SerialMapError,
};
use proxy_transport::{FrameDestination, FrameDirection, FrameProcessor, OutboundFrame};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_ERROR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const BUS_ERROR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const BUS_ERROR_MATCH_RULE: &str = "org.freedesktop.DBus.Error.MatchRuleInvalid";
const BUS_ERROR_LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
pub(super) const BUS_ERROR_NAME_NOT_FOUND: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

pub(crate) struct FilterProcessor {
    backend: String,
    policy: Policy,
    router: Router,
    owners: SharedOwnerTracker,
    _owner_lease: SharedOwnerLease,
    session: SessionPolicyState,
    client_unique_name: Option<String>,
    client_host_process_id: Option<u32>,
    client_namespace_process_id: Option<u32>,
    client_replies: ReplyState,
    backend_replies: ReplyState,
    pending_client_calls: HashMap<u32, PendingClientCall>,
    staged_match_changes: HashMap<u32, MatchChange>,
    defer_match_changes: bool,
    dynamic_policy: Option<DynamicPolicyClient>,
    next_internal_client_serial: u32,
    maximum_names: usize,
    reply_timeout: Duration,
    owner_snapshot: OwnerSnapshot,
    session_id: u64,
    logger: LogHandle,
}

impl FilterProcessor {
    pub(super) fn bus_name() -> &'static str {
        BUS_NAME
    }

    pub(super) fn access_denied_error_name() -> &'static str {
        BUS_ERROR_ACCESS_DENIED
    }

    pub(super) fn limits_exceeded_error_name() -> &'static str {
        BUS_ERROR_LIMITS_EXCEEDED
    }

    pub(crate) fn new(options: FilterProcessorOptions) -> Result<Self> {
        let owner_lease = options.owners.attach_session();
        let client_replies = ReplyState::new(options.maximum_pending, options.reply_timeout)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid client reply limit"))?;
        let backend_replies = ReplyState::new(options.maximum_pending, options.reply_timeout)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid backend reply limit"))?;
        Ok(Self {
            backend: options.backend,
            policy: options.policy,
            router: options.router,
            owners: options.owners,
            _owner_lease: owner_lease,
            session: SessionPolicyState::default(),
            client_unique_name: None,
            client_host_process_id: options.client_host_process_id,
            client_namespace_process_id: options.client_namespace_process_id,
            client_replies,
            backend_replies,
            pending_client_calls: HashMap::new(),
            staged_match_changes: HashMap::new(),
            defer_match_changes: false,
            dynamic_policy: options.dynamic_policy.map(DynamicPolicyClient::new),
            next_internal_client_serial: u32::MAX,
            maximum_names: options.maximum_names,
            reply_timeout: options.reply_timeout,
            owner_snapshot: OwnerSnapshot::default(),
            session_id: options.session_id,
            logger: options.logger,
        })
    }

    pub(super) fn owner_tracker(&self) -> &SharedOwnerTracker {
        &self.owners
    }

    pub(super) fn client_unique_name(&self) -> Option<&str> {
        self.client_unique_name.as_deref()
    }

    pub(super) fn client_host_process_id(&self) -> Option<u32> {
        self.client_host_process_id
    }

    pub(super) fn client_namespace_process_id(&self) -> Option<u32> {
        self.client_namespace_process_id
    }

    pub(super) fn policy(&self) -> &Policy {
        &self.policy
    }

    pub(super) fn session(&self) -> &SessionPolicyState {
        &self.session
    }

    pub(super) fn session_id(&self) -> u64 {
        self.session_id
    }

    pub(super) fn log_policy_decision(
        &self,
        direction: &'static str,
        decision: LogDecision,
        reason: PolicyLogReason,
        backend: Option<&str>,
    ) {
        self.logger.policy_decision(PolicyLogData {
            session_id: self.session_id,
            direction,
            decision,
            reason,
            backend,
        });
    }

    pub(super) fn log_route_denied(&self, reason: PolicyLogReason) {
        self.logger.route_denied(self.session_id, reason);
    }

    pub(super) fn log_route_selected(&self, backend: &str, reason: PolicyLogReason) {
        self.logger.route_selected(self.session_id, backend, reason);
    }

    pub(super) fn defer_match_change_commits(&mut self) {
        self.defer_match_changes = true;
    }

    pub(super) fn commit_match_change(&mut self, request_serial: u32) -> bool {
        self.staged_match_changes
            .remove(&request_serial)
            .is_some_and(|change| change.apply(&mut self.session))
    }

    pub(super) fn discard_match_change(&mut self, request_serial: u32) {
        if matches!(
            self.staged_match_changes.remove(&request_serial),
            Some(MatchChange::Add(_))
        ) {
            self.session.cancel_subscription_reservation();
        }
    }

    pub(super) fn forward_match_compensation(
        &mut self,
        frame: Frame,
    ) -> Result<Vec<OutboundFrame>> {
        let member = frame
            .header()
            .member()
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing match method"))?
            .to_owned();
        let rule = FrameTools::decode_first_string(frame.header(), FrameTools::frame_body(&frame));
        let rewritten =
            FrameTools::rewrite_management_arguments(frame, &member, rule.as_deref(), &self.router)
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid match compensation"))?;
        self.forward_client_call(rewritten, Vec::new(), ClientCallKind::Ordinary)
    }

    pub(super) fn expire_reply_state(&mut self, now: Instant) -> ExpiredReplies {
        let mut client_request_serials = Vec::new();
        let mut owner_snapshot_failed = false;
        for serial in self.client_replies.expire_backend_serials(now) {
            if let Some(pending) = self.pending_client_calls.remove(&serial) {
                if matches!(&pending.kind, ClientCallKind::AddMatch(_)) {
                    self.session.cancel_subscription_reservation();
                }
                if matches!(&pending.kind, ClientCallKind::Hello) {
                    self.owner_snapshot.clear_deadline();
                }
                if pending.kind.is_owner_snapshot() && self.owner_snapshot.is_active() {
                    self.owner_snapshot.fail(&self.owners);
                    owner_snapshot_failed = true;
                }
                client_request_serials.push(pending.request_serial);
            }
        }
        ExpiredReplies {
            client_request_serials,
            backend_call_serials: self.backend_replies.expire_backend_serials(now),
            owner_snapshot_failed,
        }
    }

    fn context<'a>(&'a self, owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            owners,
            client_unique_name: self.client_unique_name.as_deref(),
            client_host_process_id: self.client_host_process_id,
            client_namespace_process_id: self.client_namespace_process_id,
            router: Some(&self.router),
            backend: Some(&self.backend),
        }
    }

    async fn process_client_frame(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let header = frame.header();
        match header.kind() {
            MessageKind::MethodCall => self.process_client_method_call(frame, descriptors).await,
            MessageKind::Signal => {
                let (signal_allowed, route) = {
                    let owners = self.owners.read();
                    let context = self.context(&owners);
                    let route = header
                        .destination()
                        .map(|destination| {
                            ClientCallPolicy::route_destination(&self.router, destination, &owners)
                        })
                        .transpose();
                    let signal_allowed = match header.destination() {
                        None => self.policy.allows_client_signal(header, context),
                        Some(destination) => {
                            self.policy.allows_unicast_signal(destination, context)
                        }
                    };
                    (signal_allowed, route)
                };
                if let Err(error) = &route {
                    let reason = ClientCallPolicy::route_error_reason(error);
                    self.logger.route_denied(self.session_id, reason);
                    self.logger.policy_decision(PolicyLogData {
                        session_id: self.session_id,
                        direction: "client_to_backend",
                        decision: LogDecision::Deny,
                        reason,
                        backend: Some(&self.backend),
                    });
                    return Ok(Vec::new());
                }
                self.logger.policy_decision(PolicyLogData {
                    session_id: self.session_id,
                    direction: "client_to_backend",
                    decision: if signal_allowed {
                        LogDecision::Allow
                    } else {
                        LogDecision::Deny
                    },
                    reason: if header.destination().is_some() {
                        PolicyLogReason::ClientUnicastSignalPolicy
                    } else {
                        PolicyLogReason::ClientBroadcastSignalPolicy
                    },
                    backend: Some(&self.backend),
                });
                if signal_allowed {
                    let original_destination = header.destination().map(str::to_owned);
                    let Ok(route) = route else {
                        return Ok(Vec::new());
                    };
                    if let Some(target) = route.as_ref() {
                        self.logger.route_selected(
                            self.session_id,
                            &target.backend,
                            if original_destination.is_some() {
                                PolicyLogReason::Destination
                            } else {
                                PolicyLogReason::DefaultBackend
                            },
                        );
                    }
                    let mut frame = frame;
                    if let Some(target) = route {
                        if target.destination.as_deref() != original_destination.as_deref() {
                            frame = frame
                                .rewrite_destination(target.destination)
                                .map_err(FrameTools::frame_rewrite_error)?;
                        }
                    }
                    let serial = self.allocate_backend_serial()?;
                    FrameTools::forward_rewritten(
                        frame,
                        descriptors,
                        FrameDestination::Backend,
                        serial,
                        None,
                    )
                } else {
                    Ok(Vec::new())
                }
            }
            MessageKind::MethodReturn | MessageKind::Error => {
                let now = Instant::now();
                match self
                    .backend_replies
                    .accept_reply(&self.backend, header, now, |_| None)
                {
                    Ok(accepted) => {
                        let mut rewritten = frame
                            .rewrite_reply_serial(accepted.client_serial)
                            .map_err(FrameTools::frame_rewrite_error)?
                            .rewrite_serial(self.allocate_backend_serial()?)
                            .map_err(FrameTools::frame_rewrite_error)?;
                        if let Some(destination) = accepted.forward_reply_destination {
                            rewritten = rewritten
                                .rewrite_destination(Some(destination))
                                .map_err(FrameTools::frame_rewrite_error)?;
                        }
                        Ok(vec![OutboundFrame::new(
                            FrameDestination::Backend,
                            rewritten.into_bytes(),
                            descriptors,
                        )])
                    }
                    Err(_) => Ok(Vec::new()),
                }
            }
            MessageKind::Unknown(_) => Ok(Vec::new()),
        }
    }

    async fn process_client_method_call(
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
                    client_unique_name: self.client_unique_name.as_deref(),
                    client_host_process_id: self.client_host_process_id,
                    client_namespace_process_id: self.client_namespace_process_id,
                    router: Some(&self.router),
                    backend: Some(&self.backend),
                };
                self.policy
                    .authorize_management_call(header, &call, &mut self.session, context)
            };
            let (log_decision, log_reason) = ClientCallPolicy::management_log_decision(&decision);
            self.logger.policy_decision(PolicyLogData {
                session_id: self.session_id,
                direction: "client_to_backend",
                decision: log_decision,
                reason: log_reason,
                backend: Some(&self.backend),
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
                        &self.router,
                    ) {
                        Ok(frame) => frame,
                        Err(()) => {
                            self.logger.policy_decision(PolicyLogData {
                                session_id: self.session_id,
                                direction: "client_to_backend",
                                decision: LogDecision::Synthetic,
                                reason: PolicyLogReason::NoRoute,
                                backend: Some(&self.backend),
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
                ClientCallPolicy::route_destination(&self.router, destination, &owners)
            };
            let context = self.context(&owners);
            let policy_names = route
                .as_ref()
                .map(|target| {
                    ClientCallPolicy::policy_names_for_destination(
                        &self.router,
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
                            .matching_call_rules_with_body(&name, header, body, context)
                            .into_iter()
                            .map(move |rule| (name.clone(), rule.clone()))
                    })
                    .collect()
            };
            CallRouteContext {
                route,
                broad_access,
                matching_rules,
            }
        };
        let decision = ClientCallPolicy::evaluate(CallPolicyContext {
            backend: &self.backend,
            dynamic_policy: self.dynamic_policy.as_ref(),
            logger: &self.logger,
            session_id: self.session_id,
            header,
            body,
            route: call_route.route,
            broad_access: call_route.broad_access,
            matching_rules: call_route.matching_rules,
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
        let frame = if route.destination.as_deref() != Some(destination) {
            frame
                .rewrite_destination(route.destination)
                .map_err(FrameTools::frame_rewrite_error)?
        } else {
            frame
        };
        self.forward_client_call(frame, descriptors, ClientCallKind::Ordinary)
    }

    fn forward_client_call(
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
                        .visible_alias_for(&self.backend, &expected_sender)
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
                    self.backend.clone(),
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
                    backend: self.backend.clone(),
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

    fn process_backend_frame(
        &mut self,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Vec<OutboundFrame>> {
        let mut context = BackendFrameContext {
            backend: &self.backend,
            policy: &self.policy,
            router: &self.router,
            logger: &self.logger,
            session_id: self.session_id,
            owners: &self.owners,
            session: &mut self.session,
            client_unique_name: &mut self.client_unique_name,
            client_host_process_id: self.client_host_process_id,
            client_namespace_process_id: self.client_namespace_process_id,
            client_replies: &mut self.client_replies,
            backend_replies: &mut self.backend_replies,
            pending_client_calls: &mut self.pending_client_calls,
            staged_match_changes: &mut self.staged_match_changes,
            defer_match_changes: self.defer_match_changes,
            maximum_names: self.maximum_names,
            owner_snapshot: &mut self.owner_snapshot,
            next_internal_client_serial: &mut self.next_internal_client_serial,
        };
        if matches!(
            frame.header().kind(),
            MessageKind::MethodReturn | MessageKind::Error
        ) {
            return BackendFrameProcessor::process_backend_reply(&mut context, frame, descriptors);
        }
        BackendFrameProcessor::process_backend_message(&mut context, frame, descriptors)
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

impl FrameProcessor for FilterProcessor {
    fn next_deadline(&self) -> Option<Instant> {
        self.client_replies
            .next_deadline()
            .into_iter()
            .chain(self.backend_replies.next_deadline())
            .min()
    }

    fn expire(&mut self, now: Instant) -> Result<Vec<OutboundFrame>> {
        self.expire_reply_state(now);
        Ok(Vec::new())
    }

    fn process<'a>(
        &'a mut self,
        direction: FrameDirection,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
        Box::pin(async move {
            let now = Instant::now();
            self.expire_reply_state(now);
            let log_metadata = self
                .logger
                .message_enabled()
                .then(|| (frame.bytes().len(), frame.header().clone()));
            let output = match direction {
                FrameDirection::ClientToBackend => {
                    self.process_client_frame(frame, descriptors).await
                }
                FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                    self.process_backend_frame(frame, descriptors)
                }
            }?;
            if let Some((frame_bytes, header)) = log_metadata
                && output.iter().any(|frame| match direction {
                    FrameDirection::ClientToBackend => matches!(
                        frame.destination(),
                        FrameDestination::Backend | FrameDestination::BackendAt(_)
                    ),
                    FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                        frame.destination() == FrameDestination::Client
                    }
                })
            {
                self.logger.forwarded_frame(FrameLogData {
                    session_id: self.session_id,
                    direction: frame_direction_label(direction),
                    frame_bytes,
                    backend: Some(&self.backend),
                    header: Some(&header),
                });
            }
            Ok(output)
        })
    }
}

fn frame_direction_label(direction: FrameDirection) -> &'static str {
    match direction {
        FrameDirection::ClientToBackend => "client_to_backend",
        FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
            "backend_to_client"
        }
    }
}

impl Drop for FilterProcessor {
    fn drop(&mut self) {
        if self.owner_snapshot.is_active() {
            self.owner_snapshot.fail(&self.owners);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{os::fd::OwnedFd, time::Duration};

    use crate::logging::LogHandle;
    use dbus_wire::{BodyValue, ByteOrder, Frame, MatchRule, MessageBuilder, MessageKind};
    use proxy_policy::{
        AccessLevel, AliasSpec, BroadcastRule, BusManagementCall, ClientDestinationSelector,
        InboundRule, ManagementDecision, MessageRule, NameOwnerChange, NamePattern,
        NamePatternKind, PathPattern, PathPatternKind, Policy, PolicyContext, PolicyNameSelector,
        RouteRule, Router, SharedOwnerTracker,
    };
    use proxy_transport::{FrameDestination, FrameDirection, FrameProcessor};

    use tokio::time::sleep;

    use super::{FilterProcessor, FilterProcessorOptions, FrameTools};

    fn default_router() -> Router {
        Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    fn message_call(serial: u32, destination: &str, member: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member(member)
            .destination(destination)
            .build()
            .unwrap()
    }

    fn add_match_call(serial: u32, rule: &str) -> Vec<u8> {
        match_rule_call(serial, "AddMatch", rule)
    }

    fn remove_match_call(serial: u32, rule: &str) -> Vec<u8> {
        match_rule_call(serial, "RemoveMatch", rule)
    }

    fn match_rule_call(serial: u32, member: &str, rule: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
            .build()
            .unwrap()
    }

    fn management_su_call(serial: u32, member: &str, name: &str, flags: u32) -> Vec<u8> {
        let mut body = MessageBuilder::encode_string(name, ByteOrder::Little).unwrap();
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&flags.to_le_bytes());
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("su")
            .body(body)
            .build()
            .unwrap()
    }

    fn management_s_call(serial: u32, member: &str, name: &str) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member(member)
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(name, ByteOrder::Little).unwrap())
            .build()
            .unwrap()
    }

    fn processor_with_talk() -> FilterProcessor {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap()
    }

    fn processor_with_policy(policy: Policy) -> FilterProcessor {
        FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap()
    }

    fn backend_callback(serial: u32) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Callback")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap()
    }

    fn backend_unicast_signal(serial: u32) -> Vec<u8> {
        MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Changed")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn owner_snapshot_reuses_the_deadline_started_by_hello() {
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy: Policy::new(),
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(1),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let hello = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("Hello")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        let hello_output = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(hello, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let hello_backend_serial = Frame::parse(hello_output[0].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        let deadline = processor.next_deadline().unwrap();

        sleep(Duration::from_millis(5)).await;
        let hello_reply = MessageBuilder::new(MessageKind::MethodReturn, 80, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(hello_backend_serial)
            .signature("s")
            .body(MessageBuilder::encode_string(":1.42", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let owner_match_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(hello_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let owner_match_serial = Frame::parse(owner_match_output[1].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        assert_eq!(processor.next_deadline(), Some(deadline));

        sleep(Duration::from_millis(5)).await;
        let owner_match_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 81, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.42")
                .reply_serial(owner_match_serial)
                .build()
                .unwrap();
        let owner_list_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(owner_match_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let owner_list_serial = Frame::parse(owner_list_output[0].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        assert_eq!(processor.next_deadline(), Some(deadline));

        sleep(Duration::from_millis(5)).await;
        let names = vec![
            String::from("org.example.First"),
            String::from("org.example.Second"),
        ];
        let owner_list_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 82, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.42")
                .reply_serial(owner_list_serial)
                .signature("as")
                .body(MessageBuilder::encode_string_array(&names, ByteOrder::Little).unwrap())
                .build()
                .unwrap();
        let first_query_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(owner_list_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let first_query_serial = Frame::parse(first_query_output[0].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        assert_eq!(processor.next_deadline(), Some(deadline));

        sleep(Duration::from_millis(5)).await;
        let first_owner_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 83, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.42")
                .reply_serial(first_query_serial)
                .signature("s")
                .body(MessageBuilder::encode_string(":1.7", ByteOrder::Little).unwrap())
                .build()
                .unwrap();
        let second_query_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(first_owner_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let second_query_serial = Frame::parse(second_query_output[0].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        assert_eq!(processor.next_deadline(), Some(deadline));

        let second_owner_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 84, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.42")
                .reply_serial(second_query_serial)
                .signature("s")
                .body(MessageBuilder::encode_string(":1.8", ByteOrder::Little).unwrap())
                .build()
                .unwrap();
        processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(second_owner_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(processor.next_deadline(), None);
    }

    #[tokio::test]
    async fn denies_ungranted_calls_with_an_access_denied_reply() {
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy: Policy::new(),
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let frame = Frame::parse(message_call(17, "org.example.Service", "Ping"), 1024).unwrap();
        let output = processor
            .process(
                FrameDirection::ClientToBackend,
                frame,
                Vec::<OwnedFd>::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.len(), 1);
        let denied_bytes = output.into_iter().next().unwrap().into_parts().bytes;
        let denied = Frame::parse(denied_bytes, 1024).unwrap();
        assert_eq!(denied.header().kind(), MessageKind::Error);
        assert_eq!(denied.header().reply_serial(), Some(17));
        assert_eq!(
            denied.header().error_name(),
            Some(FilterProcessor::access_denied_error_name())
        );
    }

    #[tokio::test]
    async fn request_name_forwards_with_empty_or_pending_owner_tracker() {
        let name = "org.example.Worker-42-1";
        for pending in [false, true] {
            let owners = SharedOwnerTracker::new(32).unwrap();
            if pending {
                owners.begin_snapshot().unwrap();
            }
            let mut policy = Policy::new();
            policy
                .add_own(NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap())
                .unwrap();
            let mut processor = FilterProcessor::new(FilterProcessorOptions {
                client_host_process_id: Some(42),
                client_namespace_process_id: Some(42),
                backend: String::from("backend"),
                policy,
                maximum_pending: 8,
                reply_timeout: Duration::from_secs(30),
                maximum_names: 32,
                router: default_router(),
                dynamic_policy: None,
                session_id: 0,
                logger: LogHandle::disabled("test"),
                owners,
            })
            .unwrap();
            let output = processor
                .process(
                    FrameDirection::ClientToBackend,
                    Frame::parse(management_su_call(1, "RequestName", name, 0), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap();

            assert_eq!(output.len(), 1);
            assert_eq!(output[0].destination(), FrameDestination::Backend);
            let forwarded = Frame::parse(output[0].bytes().to_vec(), 1024).unwrap();
            assert_eq!(forwarded.header().member(), Some("RequestName"));
            assert_eq!(forwarded.header().signature(), "su");
        }
    }

    #[tokio::test]
    async fn release_name_uses_the_requester_pid_and_standard_signature() {
        let mut policy = Policy::new();
        policy
            .add_own(NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap())
            .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: Some(42),
            client_namespace_process_id: Some(42),
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let output = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(
                    management_s_call(1, "ReleaseName", "org.example.Worker-42-1"),
                    1024,
                )
                .unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();

        assert_eq!(output.len(), 1);
        assert_eq!(output[0].destination(), FrameDestination::Backend);
        assert_eq!(
            Frame::parse(output[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .signature(),
            "s"
        );
    }

    #[tokio::test]
    async fn pending_reply_limit_returns_limits_exceeded_and_keeps_session_usable() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 1,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();

        let first_output = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(message_call(10, "org.example.Service", "First"), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let first_backend_serial = Frame::parse(first_output[0].bytes().to_vec(), 1024)
            .unwrap()
            .header()
            .serial();
        assert_eq!(first_output[0].destination(), FrameDestination::Backend);

        let rejected = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(message_call(11, "org.example.Service", "Second"), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let rejected = Frame::parse(rejected[0].bytes().to_vec(), 1024).unwrap();
        assert_eq!(rejected.header().kind(), MessageKind::Error);
        assert_eq!(rejected.header().reply_serial(), Some(11));
        assert_eq!(
            rejected.header().error_name(),
            Some("org.freedesktop.DBus.Error.LimitsExceeded")
        );

        let first_reply = MessageBuilder::new(MessageKind::MethodReturn, 80, ByteOrder::Little)
            .sender("org.example.Service")
            .reply_serial(first_backend_serial)
            .build()
            .unwrap();
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(first_reply, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );

        let after_reply = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(message_call(12, "org.example.Service", "AfterReply"), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(after_reply[0].destination(), FrameDestination::Backend);
    }

    #[tokio::test]
    async fn backend_call_reply_limit_returns_limits_exceeded_to_backend() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            )
            .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 1,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        processor.client_unique_name = Some(String::from(":1.42"));
        processor
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.41")),
            ))
            .unwrap();
        let backend_call = |serial| {
            MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Call")
                .sender("org.example.Service")
                .destination(":1.42")
                .build()
                .unwrap()
        };

        let first = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(backend_call(20), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(first[0].destination(), FrameDestination::Client);

        let rejected = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(backend_call(21), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let rejected = Frame::parse(rejected[0].bytes().to_vec(), 1024).unwrap();
        assert_eq!(rejected.header().kind(), MessageKind::Error);
        assert_eq!(rejected.header().reply_serial(), Some(21));
        assert_eq!(
            rejected.header().error_name(),
            Some(FilterProcessor::limits_exceeded_error_name())
        );
    }

    #[tokio::test]
    async fn forwards_destinationless_calls_to_the_default_backend() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, FilterProcessor::bus_name()).unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend"), String::from("other")],
            Some(String::from("backend")),
            vec![RouteRule::new(
                NamePattern::new(NamePatternKind::Exact, FilterProcessor::bus_name()).unwrap(),
                "other",
            )],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let frame = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 18, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();

        let output = processor
            .process(FrameDirection::ClientToBackend, frame, Vec::new())
            .await
            .unwrap();

        assert_eq!(output.len(), 1);
        assert_eq!(output[0].destination(), FrameDestination::Backend);
        let forwarded = Frame::parse(output[0].bytes().to_vec(), 1024).unwrap();
        assert_eq!(forwarded.header().destination(), None);
    }

    #[tokio::test]
    async fn rejects_destinationless_calls_without_a_default_backend() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, FilterProcessor::bus_name()).unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend")],
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let frame = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 19, ByteOrder::Little)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();

        let output = processor
            .process(FrameDirection::ClientToBackend, frame, Vec::new())
            .await
            .unwrap();

        let denied = Frame::parse(output[0].bytes().to_vec(), 1024).unwrap();
        assert_eq!(denied.header().kind(), MessageKind::Error);
    }

    #[tokio::test]
    async fn call_rule_visibility_does_not_grant_unmatched_method_calls() {
        let mut policy = Policy::new();
        policy.add_call_rule(
            MessageRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
                None,
                Some(String::from("org.example.Service")),
                Some(String::from("Allowed")),
            )
            .unwrap(),
        );
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();

        let denied = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(message_call(17, "org.example.Service", "Denied"), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let denied =
            Frame::parse(denied.into_iter().next().unwrap().into_parts().bytes, 1024).unwrap();
        assert_eq!(denied.header().kind(), MessageKind::Error);

        let allowed = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(message_call(18, "org.example.Service", "Allowed"), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].destination(), FrameDestination::Backend);
    }

    #[tokio::test]
    async fn forwards_opaque_body_bytes_without_decoding_them() {
        let mut processor = processor_with_talk();
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 23, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Ping")
            .destination("org.example.Service")
            .signature("s")
            .body(MessageBuilder::encode_string("opaque", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let frame = Frame::parse(bytes.clone(), 1024).unwrap();
        let body_start = frame.header().header_len();
        let body_end = bytes.len() - 1;
        bytes[body_end] = 1;
        let frame = Frame::parse(bytes.clone(), 1024).unwrap();

        let output = processor
            .process(FrameDirection::ClientToBackend, frame, Vec::new())
            .await
            .unwrap();

        assert_eq!(output.len(), 1);
        let forwarded = output.into_iter().next().unwrap().into_parts().bytes;
        let forwarded = Frame::parse(forwarded, 1024).unwrap();
        assert_eq!(
            &forwarded.bytes()[forwarded.header().header_len()..],
            &bytes[body_start..]
        );
    }

    #[tokio::test]
    async fn maps_method_call_and_reply_serials_across_the_proxy() {
        let mut processor = processor_with_talk();
        let call = Frame::parse(message_call(37, "org.example.Service", "Ping"), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, call, Vec::new())
            .await
            .unwrap();
        let backend_call_bytes = forwarded.into_iter().next().unwrap().into_parts().bytes;
        let backend_call = Frame::parse(backend_call_bytes, 1024).unwrap();
        assert_eq!(backend_call.header().serial(), 1);

        let reply = MessageBuilder::new(MessageKind::MethodReturn, 91, ByteOrder::Little)
            .sender("org.example.Service")
            .reply_serial(backend_call.header().serial())
            .build()
            .unwrap();
        let reply = Frame::parse(reply, 1024).unwrap();
        let returned = processor
            .process(FrameDirection::BackendToClient, reply, Vec::new())
            .await
            .unwrap();
        let client_reply_bytes = returned.into_iter().next().unwrap().into_parts().bytes;
        let client_reply = Frame::parse(client_reply_bytes, 1024).unwrap();
        assert_eq!(client_reply.header().reply_serial(), Some(37));
    }

    #[tokio::test]
    async fn rejects_wrong_reply_source_or_destination_without_consuming_the_call() {
        let mut processor = processor_with_talk();
        processor.client_unique_name = Some(String::from(":1.10"));
        let call = Frame::parse(message_call(38, "org.example.Service", "Ping"), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, call, Vec::new())
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mapped_serial = Frame::parse(forwarded.into_parts().bytes, 1024)
            .unwrap()
            .header()
            .serial();

        let wrong_sender = MessageBuilder::new(MessageKind::MethodReturn, 92, ByteOrder::Little)
            .sender(":1.99")
            .destination(":1.10")
            .reply_serial(mapped_serial)
            .build()
            .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(wrong_sender, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let wrong_destination =
            MessageBuilder::new(MessageKind::MethodReturn, 93, ByteOrder::Little)
                .sender("org.example.Service")
                .destination(":1.11")
                .reply_serial(mapped_serial)
                .build()
                .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(wrong_destination, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let valid = MessageBuilder::new(MessageKind::MethodReturn, 94, ByteOrder::Little)
            .sender("org.example.Service")
            .destination(":1.10")
            .reply_serial(mapped_serial)
            .build()
            .unwrap();
        let output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(valid, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.len(), 1);
        assert_eq!(
            Frame::parse(output[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .reply_serial(),
            Some(38)
        );
    }

    #[tokio::test]
    async fn backend_call_replies_are_bound_to_the_original_sender_and_client_identity() {
        let mut processor = processor_with_talk();
        processor.client_unique_name = Some(String::from(":1.10"));
        processor
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.42")),
            ))
            .unwrap();
        let callback = MessageBuilder::new(MessageKind::MethodCall, 44, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Callback")
            .sender("org.example.Service")
            .destination(":1.10")
            .build()
            .unwrap();
        let forwarded = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(callback, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap()
            .pop()
            .unwrap();
        let client_call = Frame::parse(forwarded.into_parts().bytes, 1024).unwrap();

        let wrong_sender = MessageBuilder::new(MessageKind::MethodReturn, 95, ByteOrder::Little)
            .sender(":1.10")
            .destination("org.example.Service")
            .reply_serial(client_call.header().serial())
            .build()
            .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::ClientToBackend,
                    Frame::parse(wrong_sender, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let wrong_destination =
            MessageBuilder::new(MessageKind::MethodReturn, 96, ByteOrder::Little)
                .destination(":1.42")
                .reply_serial(client_call.header().serial())
                .build()
                .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::ClientToBackend,
                    Frame::parse(wrong_destination, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let valid = MessageBuilder::new(MessageKind::MethodReturn, 97, ByteOrder::Little)
            .destination("org.example.Service")
            .reply_serial(client_call.header().serial())
            .build()
            .unwrap();
        let output = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(valid, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].destination(), FrameDestination::Backend);
        assert_eq!(
            Frame::parse(output[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .reply_serial(),
            Some(44)
        );
    }

    #[tokio::test]
    async fn unique_talk_policy_allows_inbound_calls_and_signals_before_peer_recording() {
        let callback = Frame::parse(backend_callback(50), 1024).unwrap();
        let signal = Frame::parse(backend_unicast_signal(51), 1024).unwrap();

        let mut default_processor = processor_with_policy(Policy::new());
        default_processor.client_unique_name = Some(String::from(":1.10"));
        let denied_call = default_processor
            .process(
                FrameDirection::BackendToClientAt(0),
                callback.clone(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(denied_call.len(), 1);
        assert_eq!(
            Frame::parse(denied_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Error
        );
        assert!(!default_processor.session.knows_peer(":1.42"));
        assert!(
            default_processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    signal.clone(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!default_processor.session.knows_peer(":1.42"));

        let mut see_policy = Policy::new();
        see_policy
            .add_access(AccessLevel::See, PolicyNameSelector::Unique)
            .unwrap();
        let mut see_processor = processor_with_policy(see_policy);
        see_processor.client_unique_name = Some(String::from(":1.10"));
        assert!(
            see_processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    callback.clone(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .iter()
                .all(|frame| Frame::parse(frame.bytes().to_vec(), 1024)
                    .unwrap()
                    .header()
                    .kind()
                    == MessageKind::Error)
        );
        assert!(!see_processor.session.knows_peer(":1.42"));
        assert!(
            see_processor
                .process(FrameDirection::BackendToClientAt(0), signal, Vec::new(),)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!see_processor.session.knows_peer(":1.42"));

        let mut talk_policy = Policy::new();
        talk_policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        let mut call_processor = processor_with_policy(talk_policy.clone());
        call_processor.client_unique_name = Some(String::from(":1.10"));
        assert!(!call_processor.session.knows_peer(":1.42"));
        let allowed_call = call_processor
            .process(FrameDirection::BackendToClientAt(0), callback, Vec::new())
            .await
            .unwrap();
        assert_eq!(allowed_call.len(), 1);
        assert_eq!(
            Frame::parse(allowed_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::MethodCall
        );
        assert!(call_processor.session.knows_peer(":1.42"));

        let mut signal_processor = processor_with_policy(talk_policy);
        signal_processor.client_unique_name = Some(String::from(":1.10"));
        assert!(!signal_processor.session.knows_peer(":1.42"));
        let allowed_signal = signal_processor
            .process(
                FrameDirection::BackendToClientAt(0),
                Frame::parse(backend_unicast_signal(52), 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_signal.len(), 1);
        assert_eq!(
            Frame::parse(allowed_signal[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Signal
        );
        assert!(signal_processor.session.knows_peer(":1.42"));
    }

    #[tokio::test]
    async fn inbound_rules_authorize_before_sender_alias_rewrite() {
        let sender_source = "org.internal.Service";
        let sender_visible = "org.public.Service";
        let client_source = "org.internal.Client";
        let client_visible = "org.public.Client";
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("backend", sender_source, sender_visible),
                AliasSpec::new("backend", client_source, client_visible),
            ],
        )
        .unwrap();
        let owners = SharedOwnerTracker::new(32).unwrap();
        let mut policy = Policy::new();
        policy.add_callback_rule(
            InboundRule::new(
                NamePattern::new(NamePatternKind::Exact, sender_visible).unwrap(),
                ClientDestinationSelector::WellKnown(
                    NamePattern::new(NamePatternKind::Exact, client_visible).unwrap(),
                ),
                Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Client").unwrap()),
                "org.example.Client1",
                "Notify",
            )
            .unwrap(),
        );
        policy.add_unicast_signal_rule(
            InboundRule::new(
                NamePattern::new(NamePatternKind::Exact, sender_visible).unwrap(),
                ClientDestinationSelector::Unique,
                None,
                "org.example.Events1",
                "Changed",
            )
            .unwrap(),
        );
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: Some(10),
            client_namespace_process_id: Some(10),
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: owners.clone(),
        })
        .unwrap();
        processor.client_unique_name = Some(String::from(":1.10"));
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (sender_source.to_owned(), String::from(":1.42")),
                (client_source.to_owned(), String::from(":1.10")),
            ])
            .unwrap();
        let callback = MessageBuilder::new(MessageKind::MethodCall, 70, ByteOrder::Little)
            .path("/org/example/Client")
            .interface("org.example.Client1")
            .member("Notify")
            .sender(":1.42")
            .destination(client_source)
            .build()
            .unwrap();
        let signal = MessageBuilder::new(MessageKind::Signal, 71, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events1")
            .member("Changed")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap();
        for (message, kind) in [
            (callback, MessageKind::MethodCall),
            (signal, MessageKind::Signal),
        ] {
            let output = processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(message, 4096).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap();
            assert_eq!(output.len(), 1);
            let forwarded = Frame::parse(output[0].bytes().to_vec(), 4096).unwrap();
            assert_eq!(forwarded.header().kind(), kind);
            assert_eq!(forwarded.header().sender(), Some(sender_visible));
        }

        let callback = MessageBuilder::new(MessageKind::MethodCall, 74, ByteOrder::Little)
            .path("/org/example/Client")
            .interface("org.example.Client1")
            .member("Notify")
            .sender(":1.42")
            .destination(client_source)
            .build()
            .unwrap();
        let forwarded = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                Frame::parse(callback, 4096).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let forwarded = Frame::parse(forwarded[0].bytes().to_vec(), 4096).unwrap();
        let client_reply = MessageBuilder::new(MessageKind::MethodReturn, 75, ByteOrder::Little)
            .destination(sender_visible)
            .reply_serial(forwarded.header().serial())
            .build()
            .unwrap();
        let returned = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(client_reply, 4096).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let returned = Frame::parse(returned[0].bytes().to_vec(), 4096).unwrap();
        assert_eq!(returned.header().destination(), Some(":1.42"));
        assert_eq!(returned.header().reply_serial(), Some(74));

        let denied_callback = MessageBuilder::new(MessageKind::MethodCall, 72, ByteOrder::Little)
            .path("/org/example/Client")
            .interface("org.example.Client1")
            .member("Other")
            .sender(":1.42")
            .destination(client_source)
            .build()
            .unwrap();
        let denied = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                Frame::parse(denied_callback, 4096).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(
            Frame::parse(denied[0].bytes().to_vec(), 4096)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Error
        );
        let denied_signal = MessageBuilder::new(MessageKind::Signal, 73, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events1")
            .member("Other")
            .sender(":1.42")
            .destination(":1.10")
            .build()
            .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(denied_signal, 4096).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn callbacks_to_client_owned_well_known_names_follow_backend_owners() {
        let mut policy = Policy::new();
        policy
            .add_access(AccessLevel::Talk, PolicyNameSelector::Unique)
            .unwrap();
        let mut processor = processor_with_policy(policy);
        processor.client_unique_name = Some(String::from(":1.10"));
        processor.owners.begin_snapshot().unwrap();
        processor
            .owners
            .apply_snapshot([
                (
                    String::from("org.example.ClientService"),
                    String::from(":1.10"),
                ),
                (
                    String::from("org.example.OtherService"),
                    String::from(":1.11"),
                ),
            ])
            .unwrap();

        let callback_for = |serial, destination| {
            Frame::parse(
                MessageBuilder::new(MessageKind::MethodCall, serial, ByteOrder::Little)
                    .path("/org/example/Service")
                    .interface("org.example.Service")
                    .member("Callback")
                    .sender(":1.42")
                    .destination(destination)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let signal_for = |serial, destination| {
            Frame::parse(
                MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
                    .path("/org/example/Events")
                    .interface("org.example.Events")
                    .member("Changed")
                    .sender(":1.42")
                    .destination(destination)
                    .build()
                    .unwrap(),
                1024,
            )
            .unwrap()
        };
        let destination = "org.example.ClientService";
        let allowed_call = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                callback_for(60, destination),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_call.len(), 1);
        assert_eq!(
            Frame::parse(allowed_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::MethodCall
        );
        let allowed_signal = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                signal_for(61, destination),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_signal.len(), 1);
        assert_eq!(
            Frame::parse(allowed_signal[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Signal
        );

        let other_destination = "org.example.OtherService";
        let denied_other_call = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                callback_for(62, other_destination),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(denied_other_call.len(), 1);
        assert_eq!(
            Frame::parse(denied_other_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Error
        );
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    signal_for(63, other_destination),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let unknown_destination = "org.example.UnknownService";
        let denied_unknown_call = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                callback_for(64, unknown_destination),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(denied_unknown_call.len(), 1);
        assert_eq!(
            Frame::parse(denied_unknown_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Error
        );
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    signal_for(65, unknown_destination),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        processor
            .owners
            .observe_change(NameOwnerChange::new(
                destination,
                Some(String::from(":1.10")),
                Some(String::from(":1.11")),
            ))
            .unwrap();
        let transferred_call = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                callback_for(66, destination),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(transferred_call.len(), 1);
        assert_eq!(
            Frame::parse(transferred_call[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .kind(),
            MessageKind::Error
        );
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    signal_for(67, destination),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(backend_callback(68), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(backend_unicast_signal(69), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn unique_broadcast_policy_keeps_match_and_message_constraints() {
        let mut policy = Policy::new();
        policy.add_broadcast_rule(BroadcastRule::new(
            MessageRule::new(
                PolicyNameSelector::Unique,
                Some(PathPattern::new(PathPatternKind::Exact, "/org/example/Events").unwrap()),
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));
        let mut processor = processor_with_policy(policy.clone());
        let matching_rule =
            MatchRule::parse("type='signal',interface='org.example.Events',member='Changed'")
                .unwrap();
        assert!(processor.session.register_subscription(matching_rule));

        let matching = MessageBuilder::new(MessageKind::Signal, 53, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Changed")
            .sender(":1.42")
            .build()
            .unwrap();
        let wrong_member = MessageBuilder::new(MessageKind::Signal, 54, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Other")
            .sender(":1.42")
            .build()
            .unwrap();
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(matching.clone(), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(wrong_member, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let mut unsubscribed = processor_with_policy(policy);
        assert!(
            unsubscribed
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(matching, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn peer_disconnect_releases_session_visibility() {
        let owners = SharedOwnerTracker::new(32).unwrap();
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.freedesktop.DBus").unwrap(),
            )
            .unwrap();
        policy.add_broadcast_rule(BroadcastRule::new(
            MessageRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
                None,
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: owners.clone(),
        })
        .unwrap();
        assert!(owners.claim_snapshot());
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.Service"), String::from(":1.42")),
                (String::from(":1.42"), String::from(":1.42")),
            ])
            .unwrap();
        owners.finish_snapshot(true);
        processor.client_unique_name = Some(String::from(":1.10"));

        let rule = "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'";
        let add_match = MessageBuilder::new(MessageKind::MethodCall, 12, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("AddMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let add_match = Frame::parse(add_match, 1024).unwrap();
        let decision = {
            let owner_view = owners.read();
            processor.policy.authorize_management_call(
                add_match.header(),
                &BusManagementCall::new("AddMatch", "s", Some(rule.to_owned())),
                &mut processor.session,
                PolicyContext {
                    owners: &owner_view,
                    client_unique_name: processor.client_unique_name.as_deref(),
                    client_host_process_id: processor.client_host_process_id,
                    client_namespace_process_id: processor.client_namespace_process_id,
                    router: Some(&processor.router),
                    backend: Some(&processor.backend),
                },
            )
        };
        assert!(matches!(decision, ManagementDecision::Forward { .. }));
        processor
            .session
            .register_subscription(MatchRule::parse(rule).unwrap());
        processor
            .session
            .register_subscription(MatchRule::parse("type='signal'").unwrap());

        let incoming_signal = MessageBuilder::new(MessageKind::Signal, 44, ByteOrder::Little)
            .path("/org/example/Events")
            .interface("org.example.Events")
            .member("Changed")
            .sender(":1.42")
            .build()
            .unwrap();
        let accepted = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                Frame::parse(incoming_signal, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.len(), 1);
        assert!(processor.session.knows_peer(":1.42"));

        let service_release = MessageBuilder::new(MessageKind::Signal, 45, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .sender("org.freedesktop.DBus")
            .signature("sss")
            .body(
                FrameTools::encode_body_strings(
                    &[
                        String::from("org.example.Service"),
                        String::from(":1.42"),
                        String::new(),
                    ],
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClientAt(0),
                    Frame::parse(service_release, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );

        let owner_change = MessageBuilder::new(MessageKind::Signal, 46, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .sender("org.freedesktop.DBus")
            .signature("sss")
            .body(
                FrameTools::encode_body_strings(
                    &[String::from(":1.42"), String::from(":1.42"), String::new()],
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        let visible_change = processor
            .process(
                FrameDirection::BackendToClientAt(0),
                Frame::parse(owner_change, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(visible_change.len(), 1);
        assert_eq!(
            Frame::parse(visible_change[0].bytes().to_vec(), 1024)
                .unwrap()
                .header()
                .member(),
            Some("NameOwnerChanged")
        );
        assert!(!processor.session.knows_peer(":1.42"));
    }

    #[tokio::test]
    async fn add_match_returns_limits_exceeded_at_the_session_rule_limit() {
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy: Policy::new(),
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let rule = MatchRule::parse("type='signal'").unwrap();
        for _ in 0..512 {
            assert!(processor.session.register_subscription(rule.clone()));
        }
        let request = MessageBuilder::new(MessageKind::MethodCall, 12, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("AddMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string("type='signal'", ByteOrder::Little).unwrap())
            .build()
            .unwrap();

        let outputs = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(request, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let reply = Frame::parse(outputs[0].bytes().to_vec(), 1024).unwrap();

        assert_eq!(reply.header().kind(), MessageKind::Error);
        assert_eq!(
            reply.header().error_name(),
            Some("org.freedesktop.DBus.Error.LimitsExceeded")
        );
    }

    #[tokio::test]
    async fn empty_match_rule_add_and_remove_update_session_subscription_state() {
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy: Policy::new(),
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let rule = "";
        let add = MessageBuilder::new(MessageKind::MethodCall, 12, ByteOrder::Little)
            .flags(1)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("AddMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let added = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(add, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(processor.session.subscription_count(), 1);

        let remove = MessageBuilder::new(MessageKind::MethodCall, 13, ByteOrder::Little)
            .flags(1)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("RemoveMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(MessageBuilder::encode_string(rule, ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let removed = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(remove, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(processor.session.subscription_count(), 0);
    }

    #[tokio::test]
    async fn routes_visible_aliases_to_the_backend_name_and_denies_blocked_names() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Visible").unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            vec![NamePattern::new(NamePatternKind::Exact, "org.example.Blocked").unwrap()],
            vec![AliasSpec::new(
                "backend",
                "org.example.Service",
                "org.example.Visible",
            )],
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let visible = Frame::parse(message_call(12, "org.example.Visible", "Ping"), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, visible, Vec::new())
            .await
            .unwrap();
        let bytes = forwarded.into_iter().next().unwrap().into_parts().bytes;
        assert_eq!(
            Frame::parse(bytes, 1024).unwrap().header().destination(),
            Some("org.example.Service")
        );

        let blocked = Frame::parse(message_call(13, "org.example.Blocked", "Ping"), 1024).unwrap();
        let denied = processor
            .process(FrameDirection::ClientToBackend, blocked, Vec::new())
            .await
            .unwrap();
        let bytes = denied.into_iter().next().unwrap().into_parts().bytes;
        assert_eq!(
            Frame::parse(bytes, 1024).unwrap().header().kind(),
            MessageKind::Error
        );

        processor.owners.begin_snapshot().unwrap();
        processor
            .owners
            .apply_snapshot(vec![
                (String::from("org.example.Service"), String::from(":1.10")),
                (String::from(":1.10"), String::from(":1.10")),
            ])
            .unwrap();
        let unique = Frame::parse(message_call(14, ":1.10", "Ping"), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, unique, Vec::new())
            .await
            .unwrap();
        let bytes = forwarded.into_iter().next().unwrap().into_parts().bytes;
        assert_eq!(
            Frame::parse(bytes, 1024).unwrap().header().destination(),
            Some(":1.10")
        );
        let unknown = Frame::parse(message_call(15, ":1.99", "Ping"), 1024).unwrap();
        assert_eq!(
            processor
                .process(FrameDirection::ClientToBackend, unknown, Vec::new())
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn aliased_reply_uses_the_call_owner_and_visible_target_alias() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.public.Second").unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("backend", "org.example.First", "org.public.First"),
                AliasSpec::new("backend", "org.example.Second", "org.public.Second"),
            ],
        )
        .unwrap();
        let owners = SharedOwnerTracker::new(32).unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: owners.clone(),
        })
        .unwrap();
        processor.client_unique_name = Some(String::from(":1.20"));
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot(vec![
                (String::from("org.example.First"), String::from(":1.10")),
                (String::from("org.example.Second"), String::from(":1.10")),
            ])
            .unwrap();

        let call = Frame::parse(message_call(61, "org.public.Second", "Ping"), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, call, Vec::new())
            .await
            .unwrap()
            .pop()
            .unwrap();
        let backend_call = Frame::parse(forwarded.into_parts().bytes, 1024).unwrap();
        let mapped_serial = backend_call.header().serial();
        assert_eq!(
            backend_call.header().destination(),
            Some("org.example.Second")
        );

        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Second",
                Some(String::from(":1.10")),
                Some(String::from(":1.11")),
            ))
            .unwrap();
        let replacement_owner_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 71, ByteOrder::Little)
                .sender(":1.11")
                .destination(":1.20")
                .reply_serial(mapped_serial)
                .build()
                .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(replacement_owner_reply, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let bound_owner_reply =
            MessageBuilder::new(MessageKind::MethodReturn, 72, ByteOrder::Little)
                .sender(":1.10")
                .destination(":1.20")
                .reply_serial(mapped_serial)
                .build()
                .unwrap();
        let returned = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(bound_owner_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(returned.len(), 1);
        let returned = Frame::parse(
            returned.into_iter().next().unwrap().into_parts().bytes,
            1024,
        )
        .unwrap();
        assert_eq!(returned.header().sender(), Some("org.public.Second"));
        assert_eq!(returned.header().reply_serial(), Some(61));
    }

    #[tokio::test]
    async fn alias_management_rewrites_preserve_the_second_uint32_argument() {
        let mut policy = Policy::new();
        policy
            .add_own(NamePattern::new(NamePatternKind::Exact, "org.example.Visible").unwrap())
            .unwrap();
        policy.add_start_service("org.example.Visible").unwrap();
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            vec![AliasSpec::new(
                "backend",
                "org.example.Service",
                "org.example.Visible",
            )],
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();

        for (index, (member, flags)) in [("RequestName", 7), ("StartServiceByName", 3)]
            .into_iter()
            .enumerate()
        {
            let serial = u32::try_from(index + 31).unwrap();
            let request = Frame::parse(
                management_su_call(serial, member, "org.example.Visible", flags),
                1024,
            )
            .unwrap();
            let output = processor
                .process(FrameDirection::ClientToBackend, request, Vec::new())
                .await
                .unwrap();
            assert_eq!(output.len(), 1);
            let bytes = output.into_iter().next().unwrap().into_parts().bytes;
            let rewritten = Frame::parse(bytes, 1024).unwrap();
            assert_eq!(rewritten.header().signature(), "su");
            let values = rewritten
                .header()
                .decode_body_arguments(FrameTools::frame_body(&rewritten), &[0, 1])
                .unwrap();
            assert_eq!(
                values,
                vec![
                    BodyValue::String(String::from("org.example.Service")),
                    BodyValue::Uint32(flags),
                ]
            );
        }

        let source_name_request = Frame::parse(
            management_su_call(40, "StartServiceByName", "org.example.Service", 3),
            1024,
        )
        .unwrap();
        let denied = processor
            .process(
                FrameDirection::ClientToBackend,
                source_name_request,
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].destination(), FrameDestination::Client);
        let denied = Frame::parse(denied[0].bytes().to_vec(), 1024).unwrap();
        assert_eq!(denied.header().kind(), MessageKind::Error);
        assert_eq!(
            denied.header().error_name(),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
    }

    #[tokio::test]
    async fn aliases_rewrite_match_subscriptions_and_backend_signal_senders() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.example.Visible").unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            vec![AliasSpec::new(
                "backend",
                "org.example.Service",
                "org.example.Visible",
            )],
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        processor.owners.begin_snapshot().unwrap();
        processor
            .owners
            .apply_snapshot(vec![(
                String::from("org.example.Service"),
                String::from(":1.10"),
            )])
            .unwrap();
        let add_match = Frame::parse(
            add_match_call(
                20,
                "type='signal',sender='org.example.Visible',interface='org.example.Signal',member='Changed'",
            ),
            1024,
        )
        .unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, add_match, Vec::new())
            .await
            .unwrap();
        let bytes = forwarded.into_iter().next().unwrap().into_parts().bytes;
        let forwarded = Frame::parse(bytes, 1024).unwrap();
        let backend_serial = forwarded.header().serial();
        let rewritten_rule = forwarded
            .header()
            .decode_body_arguments(FrameTools::frame_body(&forwarded), &[0])
            .unwrap();
        assert_eq!(
            rewritten_rule,
            vec![BodyValue::String(
                "type='signal',sender='org.example.Service',interface='org.example.Signal',member='Changed'".to_owned()
            )]
        );
        let add_match_reply = MessageBuilder::new(MessageKind::MethodReturn, 78, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_serial)
            .build()
            .unwrap();
        processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(add_match_reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();

        let signal = MessageBuilder::new(MessageKind::Signal, 77, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Signal")
            .member("Changed")
            .sender(":1.10")
            .build()
            .unwrap();
        let output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(signal, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(output.len(), 1);
        let bytes = output.into_iter().next().unwrap().into_parts().bytes;
        assert_eq!(
            Frame::parse(bytes, 1024).unwrap().header().sender(),
            Some("org.example.Visible")
        );
    }

    #[tokio::test]
    async fn backend_alias_rewrites_use_the_current_backend() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.public.Container").unwrap(),
            )
            .unwrap();
        policy
            .add_access(
                AccessLevel::See,
                NamePattern::new(NamePatternKind::Exact, "org.public.Container").unwrap(),
            )
            .unwrap();
        policy
            .add_access(
                AccessLevel::Talk,
                NamePattern::new(NamePatternKind::Exact, "org.freedesktop.DBus").unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("container")),
            Vec::new(),
            Vec::new(),
            vec![
                AliasSpec::new("host", "org.example.Service", "org.public.Host"),
                AliasSpec::new("container", "org.example.Service", "org.public.Container"),
            ],
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("container"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        processor.client_unique_name = Some(String::from(":1.5"));
        processor
            .owner_tracker()
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.42")),
            ))
            .unwrap();

        let service_signal = MessageBuilder::new(MessageKind::Signal, 31, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Signal")
            .member("Changed")
            .sender("org.example.Service")
            .destination(":1.5")
            .build()
            .unwrap();
        let service_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(service_signal, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(service_output.len(), 1);
        let service_signal = Frame::parse(
            service_output
                .into_iter()
                .next()
                .unwrap()
                .into_parts()
                .bytes,
            1024,
        )
        .unwrap();
        assert_eq!(
            service_signal.header().sender(),
            Some("org.public.Container")
        );
        assert!(processor.session.register_subscription(
            MatchRule::parse(
                "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'"
            )
            .unwrap()
        ));

        let owner_change = MessageBuilder::new(MessageKind::Signal, 32, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .sender("org.freedesktop.DBus")
            .signature("sss")
            .body(
                FrameTools::encode_body_strings(
                    &[
                        String::from("org.example.Service"),
                        String::from(":1.42"),
                        String::from(":1.22"),
                    ],
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        let owner_output = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(owner_change, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(owner_output.len(), 1);
        let owner_change = Frame::parse(
            owner_output.into_iter().next().unwrap().into_parts().bytes,
            1024,
        )
        .unwrap();
        assert_eq!(
            owner_change
                .header()
                .decode_body_arguments(FrameTools::frame_body(&owner_change), &[0])
                .unwrap(),
            vec![BodyValue::String(String::from("org.public.Container"))]
        );
    }

    #[tokio::test]
    async fn list_names_exposes_visible_aliases_instead_of_backend_names() {
        let mut policy = Policy::new();
        policy
            .add_access(
                AccessLevel::See,
                NamePattern::new(NamePatternKind::Exact, "org.example.Visible").unwrap(),
            )
            .unwrap();
        let router = Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            vec![AliasSpec::new(
                "backend",
                "org.example.Service",
                "org.example.Visible",
            )],
        )
        .unwrap();
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy,
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router,
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        let list = MessageBuilder::new(MessageKind::MethodCall, 31, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("ListNames")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        let forwarded = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(list, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let bytes = forwarded.into_iter().next().unwrap().into_parts().bytes;
        let backend_serial = Frame::parse(bytes, 1024).unwrap().header().serial();
        let reply = MessageBuilder::new(MessageKind::MethodReturn, 80, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_serial)
            .signature("as")
            .body(
                MessageBuilder::encode_string_array(
                    &[String::from("org.example.Service")],
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        let returned = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let bytes = returned.into_iter().next().unwrap().into_parts().bytes;
        let returned = Frame::parse(bytes, 1024).unwrap();
        assert_eq!(
            returned
                .header()
                .decode_body_string_array(FrameTools::frame_body(&returned))
                .unwrap(),
            vec![String::from("org.example.Visible")]
        );
    }

    #[tokio::test]
    async fn list_names_includes_session_known_peer_names() {
        let mut processor = FilterProcessor::new(FilterProcessorOptions {
            client_host_process_id: None,
            client_namespace_process_id: None,
            backend: String::from("backend"),
            policy: Policy::new(),
            maximum_pending: 8,
            reply_timeout: Duration::from_secs(30),
            maximum_names: 32,
            router: default_router(),
            dynamic_policy: None,
            session_id: 0,
            logger: LogHandle::disabled("test"),
            owners: SharedOwnerTracker::new(32).unwrap(),
        })
        .unwrap();
        processor.session.observe_peer(":1.42").unwrap();
        let list = MessageBuilder::new(MessageKind::MethodCall, 31, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("ListNames")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        let forwarded = processor
            .process(
                FrameDirection::ClientToBackend,
                Frame::parse(list, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let backend_serial = Frame::parse(
            forwarded.into_iter().next().unwrap().into_parts().bytes,
            1024,
        )
        .unwrap()
        .header()
        .serial();
        let reply = MessageBuilder::new(MessageKind::MethodReturn, 80, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_serial)
            .signature("as")
            .body(
                MessageBuilder::encode_string_array(&[String::from(":1.42")], ByteOrder::Little)
                    .unwrap(),
            )
            .build()
            .unwrap();
        let returned = processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(reply, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        let returned = Frame::parse(
            returned.into_iter().next().unwrap().into_parts().bytes,
            1024,
        )
        .unwrap();

        assert_eq!(
            returned
                .header()
                .decode_body_string_array(FrameTools::frame_body(&returned))
                .unwrap(),
            vec![String::from(":1.42")]
        );
    }

    #[tokio::test]
    async fn match_rule_arguments_filter_broadcast_signals() {
        let mut processor = processor_with_talk();
        let rule = "type='signal',interface='org.example.Signal',arg0='allowed'";
        let add_match = Frame::parse(add_match_call(9, rule), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, add_match, Vec::new())
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(processor.session.subscription_count(), 0);
        let backend_call = Frame::parse(forwarded.into_parts().bytes, 1024).unwrap();
        let allowed = MessageBuilder::new(MessageKind::Signal, 31, ByteOrder::Little)
            .path("/org/example/Signal")
            .interface("org.example.Signal")
            .member("Changed")
            .sender("org.example.Service")
            .signature("s")
            .body(MessageBuilder::encode_string("allowed", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(allowed.clone(), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
        let rejected = MessageBuilder::new(MessageKind::Error, 80, ByteOrder::Little)
            .error_name("org.freedesktop.DBus.Error.OOM")
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_call.header().serial())
            .build()
            .unwrap();
        processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(rejected, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(processor.session.subscription_count(), 0);
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(allowed.clone(), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let add_match = Frame::parse(add_match_call(10, rule), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, add_match, Vec::new())
            .await
            .unwrap()
            .pop()
            .unwrap();
        let backend_call = Frame::parse(forwarded.into_parts().bytes, 1024).unwrap();
        let accepted = MessageBuilder::new(MessageKind::MethodReturn, 81, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_call.header().serial())
            .build()
            .unwrap();
        processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(accepted, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(processor.session.subscription_count(), 1);
        let denied = MessageBuilder::new(MessageKind::Signal, 32, ByteOrder::Little)
            .path("/org/example/Signal")
            .interface("org.example.Signal")
            .member("Changed")
            .sender("org.example.Service")
            .signature("s")
            .body(MessageBuilder::encode_string("blocked", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(allowed.clone(), 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(denied, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );

        let remove_match = Frame::parse(remove_match_call(11, rule), 1024).unwrap();
        let forwarded = processor
            .process(FrameDirection::ClientToBackend, remove_match, Vec::new())
            .await
            .unwrap()
            .pop()
            .unwrap();
        let backend_call = Frame::parse(forwarded.into_parts().bytes, 1024).unwrap();
        assert_eq!(processor.session.subscription_count(), 1);
        assert_eq!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(allowed, 1024).unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .len(),
            1
        );
        let removed = MessageBuilder::new(MessageKind::MethodReturn, 82, ByteOrder::Little)
            .sender("org.freedesktop.DBus")
            .reply_serial(backend_call.header().serial())
            .build()
            .unwrap();
        processor
            .process(
                FrameDirection::BackendToClient,
                Frame::parse(removed, 1024).unwrap(),
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(processor.session.subscription_count(), 0);
        assert!(
            processor
                .process(
                    FrameDirection::BackendToClient,
                    Frame::parse(
                        MessageBuilder::new(MessageKind::Signal, 33, ByteOrder::Little)
                            .path("/org/example/Signal")
                            .interface("org.example.Signal")
                            .member("Changed")
                            .sender("org.example.Service")
                            .signature("s")
                            .body(
                                MessageBuilder::encode_string("allowed", ByteOrder::Little)
                                    .unwrap(),
                            )
                            .build()
                            .unwrap(),
                        1024,
                    )
                    .unwrap(),
                    Vec::new(),
                )
                .await
                .unwrap()
                .is_empty()
        );
    }
}
