use dbus_wire::{Header, MatchMessage, MessageKind};

use super::{
    AccessLevel, BroadcastRule, BusManagementCall, ClientBroadcastSignalRule,
    ClientDestinationSelector, EndpointIdentity, InboundRule, ManagementDecision, MessageRule,
    PeerMessageRule, PolicyContext, PolicyError, SessionPolicyState,
    management_policy::{ManagementCallContext, ManagementPolicy},
    pid_policy::PidPolicyMatcher,
    validation::RuleValidation,
};
use crate::{ActivationRule, NamePattern, PolicyNameSelector, Router};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

#[derive(Clone, Debug, Default)]
pub struct Policy {
    see: Vec<PolicyNameSelector>,
    talk: Vec<PolicyNameSelector>,
    management: ManagementPolicy,
    client_calls: Vec<MessageRule>,
    client_broadcast_signals: Vec<ClientBroadcastSignalRule>,
    backend_broadcast_signals: Vec<BroadcastRule>,
    backend_method_calls: Vec<InboundRule>,
    backend_unicast_signals: Vec<InboundRule>,
    peer_method_calls: Vec<PeerMessageRule>,
    peer_unicast_signals: Vec<PeerMessageRule>,
}

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn see_selectors(&self) -> &[PolicyNameSelector] {
        &self.see
    }

    pub(super) fn talk_selectors(&self) -> &[PolicyNameSelector] {
        &self.talk
    }

    pub(super) fn own_patterns(&self) -> &[NamePattern] {
        self.management.own_patterns()
    }

    pub(super) fn client_call_rules(&self) -> &[MessageRule] {
        &self.client_calls
    }

    pub(super) fn backend_broadcast_signal_rules(&self) -> &[BroadcastRule] {
        &self.backend_broadcast_signals
    }

    pub(super) fn backend_method_call_rules(&self) -> &[InboundRule] {
        &self.backend_method_calls
    }

    pub(super) fn backend_unicast_signal_rules(&self) -> &[InboundRule] {
        &self.backend_unicast_signals
    }

    pub(super) fn peer_method_call_rules(&self) -> &[PeerMessageRule] {
        &self.peer_method_calls
    }

    pub(super) fn peer_unicast_signal_rules(&self) -> &[PeerMessageRule] {
        &self.peer_unicast_signals
    }

    pub fn add_access(
        &mut self,
        level: AccessLevel,
        selector: impl Into<PolicyNameSelector>,
    ) -> Result<(), PolicyError> {
        let selector = selector.into();
        let rules = if level == AccessLevel::See {
            &mut self.see
        } else {
            &mut self.talk
        };
        if !rules.contains(&selector) {
            rules.push(selector);
        }
        Ok(())
    }

    pub fn add_own(&mut self, pattern: NamePattern) -> Result<(), PolicyError> {
        self.management.add_own(pattern)
    }

    pub fn add_activation_start(&mut self, rule: ActivationRule) {
        self.management.add_activation_start(rule);
    }

    pub fn add_activation_list(&mut self, rule: ActivationRule) {
        self.management.add_activation_list(rule);
    }

    pub fn allows_activation_start(&self, name: &str, backend: &str) -> bool {
        self.management.allows_activation_start(name, backend)
    }

    pub fn allows_activation_list(&self, name: &str, backend: &str) -> bool {
        self.management.allows_activation_list(name, backend)
    }

    pub fn validate_activation_backends(&self, router: &Router) -> Result<(), PolicyError> {
        self.management.validate_activation_backends(router)
    }

    pub fn filter_activatable_names<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        backend: &str,
    ) -> Vec<String> {
        self.management.filter_activatable_names(names, backend)
    }

    pub fn add_client_call_rule(&mut self, rule: MessageRule) {
        if !self.client_calls.contains(&rule) {
            self.client_calls.push(rule);
        }
    }

    pub fn add_client_broadcast_signal_rule(&mut self, rule: ClientBroadcastSignalRule) {
        if !self.client_broadcast_signals.contains(&rule) {
            self.client_broadcast_signals.push(rule);
        }
    }

    pub fn add_backend_broadcast_signal_rule(&mut self, rule: BroadcastRule) {
        if !self.backend_broadcast_signals.contains(&rule) {
            self.backend_broadcast_signals.push(rule);
        }
    }

    pub fn add_backend_method_call_rule(&mut self, rule: InboundRule) {
        if !self.backend_method_calls.contains(&rule) {
            self.backend_method_calls.push(rule);
        }
    }

    pub fn add_backend_unicast_signal_rule(&mut self, rule: InboundRule) {
        if !self.backend_unicast_signals.contains(&rule) {
            self.backend_unicast_signals.push(rule);
        }
    }

    pub fn add_peer_method_call_rule(&mut self, rule: PeerMessageRule) {
        if !self.peer_method_calls.contains(&rule) {
            self.peer_method_calls.push(rule);
        }
    }

    pub fn add_peer_unicast_signal_rule(&mut self, rule: PeerMessageRule) {
        if !self.peer_unicast_signals.contains(&rule) {
            self.peer_unicast_signals.push(rule);
        }
    }

    pub fn pid_id_patterns(&self) -> Vec<NamePattern> {
        PidPolicyMatcher::pid_id_patterns(self)
    }

    pub fn requires_pid_id_for_backend_name(
        &self,
        name: &str,
        router: &Router,
        backend: &str,
    ) -> bool {
        PidPolicyMatcher::requires_pid_id_for_backend_name(self, name, router, backend)
    }

    pub fn level_for(&self, name: &str, context: PolicyContext<'_>) -> Option<AccessLevel> {
        RuleValidation::max_level(
            self.access_level_for(name, context),
            self.rule_level_for(name, context),
        )
    }

    pub fn level_for_session(
        &self,
        name: &str,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> Option<AccessLevel> {
        RuleValidation::max_level(
            self.level_for(name, context),
            session.knows_peer(name).then_some(AccessLevel::See),
        )
    }

    pub(super) fn access_level_for_session(
        &self,
        name: &str,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> Option<AccessLevel> {
        RuleValidation::max_level(
            self.access_level_for(name, context),
            session.knows_peer(name).then_some(AccessLevel::See),
        )
    }

    pub fn allows_client_call(
        &self,
        name: &str,
        header: &Header,
        context: PolicyContext<'_>,
    ) -> bool {
        let management_target = name == BUS_NAME
            && header.path() == Some(BUS_PATH)
            && header
                .interface()
                .is_none_or(|interface| interface == BUS_INTERFACE);
        header.kind() == MessageKind::MethodCall
            && !management_target
            && (self.has_broad_talk_access(name, context)
                || self.call_rule_matches(name, header, context))
    }

    pub fn allows_client_call_with_body(
        &self,
        name: &str,
        header: &Header,
        body: &[u8],
        context: PolicyContext<'_>,
    ) -> bool {
        let management_target = name == BUS_NAME
            && header.path() == Some(BUS_PATH)
            && header
                .interface()
                .is_none_or(|interface| interface == BUS_INTERFACE);
        header.kind() == MessageKind::MethodCall
            && !management_target
            && (self.has_broad_talk_access(name, context)
                || !self
                    .matching_client_call_rules_with_body(name, header, body, context)
                    .is_empty())
    }

    pub fn matching_client_call_rules_with_body<'a>(
        &'a self,
        name: &str,
        header: &Header,
        body: &[u8],
        context: PolicyContext<'a>,
    ) -> Vec<&'a MessageRule> {
        PidPolicyMatcher::matching_client_call_rules_with_body(self, name, header, body, context)
    }

    pub fn allows_client_signal(&self, header: &Header, context: PolicyContext<'_>) -> bool {
        if header.kind() != MessageKind::Signal {
            return false;
        }
        match header.destination() {
            Some(destination) => self.allows_client_unicast_signal(destination, context),
            None => {
                self.client_broadcast_signals
                    .iter()
                    .any(|rule| rule.matches(header))
                    || self.direct_talk_access(BUS_NAME, context)
            }
        }
    }

    pub fn allows_client_unicast_signal(
        &self,
        destination: &str,
        context: PolicyContext<'_>,
    ) -> bool {
        if destination == BUS_NAME {
            return self.direct_talk_access(destination, context);
        }
        if !context.owners.snapshot_complete() {
            return false;
        }
        self.access_level_for(destination, context)
            .is_some_and(|level| level >= AccessLevel::Talk)
    }

    pub fn allows_backend_inbound(&self, header: &Header, context: PolicyContext<'_>) -> bool {
        let rules = match header.kind() {
            MessageKind::MethodCall => &self.backend_method_calls,
            MessageKind::Signal if header.destination().is_some() => &self.backend_unicast_signals,
            _ => return false,
        };
        let Some(destination) = header.destination() else {
            return false;
        };
        let Some(destination_identity) = Self::backend_destination_identity(destination, context)
        else {
            return false;
        };
        let Some(sender) = header.sender() else {
            return false;
        };
        if let Some(sender_identity) = self.resolve_peer_endpoint(sender, context)
            && context.endpoint.is_some_and(|destination| {
                destination.physical_unique_name() != sender_identity.physical_unique_name()
            })
        {
            let Some(destination_identity) = context.endpoint else {
                return false;
            };
            let Some(resolved_destination) = self.resolve_peer_endpoint(destination, context)
            else {
                return false;
            };
            if resolved_destination.physical_unique_name()
                != destination_identity.physical_unique_name()
            {
                return false;
            }
            return self.allows_peer_message(
                &sender_identity,
                destination_identity,
                header,
                context,
            );
        }
        self.backend_sender_has_talk(sender, context)
            || Self::inbound_rules_match(rules, sender, &destination_identity, header, context)
    }

    pub fn resolve_peer_endpoint(
        &self,
        name: &str,
        context: PolicyContext<'_>,
    ) -> Option<EndpointIdentity> {
        let backend = context.backend?;
        let peers = context.peers?;
        let physical_unique_name = if Header::is_valid_unique_name(name) {
            if !peers.contains(backend, name)
                || (context.owners.snapshot_complete()
                    && context.owners.owner_of(name) != Some(name))
            {
                return None;
            }
            name
        } else {
            if !context.owners.snapshot_complete() || !Header::is_valid_well_known_name(name) {
                return None;
            }
            let source = if let Some(target) = context
                .router
                .and_then(|router| router.alias_target_for(name))
            {
                if target.backend != backend {
                    return None;
                }
                target.destination.as_str()
            } else {
                name
            };
            context.owners.owner_of(source)?
        };
        if !peers.contains(backend, physical_unique_name) {
            return None;
        }
        EndpointIdentity::resolve(
            backend,
            physical_unique_name,
            None,
            context.owners,
            context.router,
        )
    }

    pub fn allows_peer_message(
        &self,
        sender: &EndpointIdentity,
        destination: &EndpointIdentity,
        header: &Header,
        context: PolicyContext<'_>,
    ) -> bool {
        let Some(peers) = context.peers else {
            return false;
        };
        let Some(endpoint) = context.endpoint else {
            return false;
        };
        if sender.backend() != destination.backend()
            || sender.backend() != context.backend.unwrap_or_default()
            || !sender.owner_snapshot_complete()
            || !destination.owner_snapshot_complete()
            || !peers.contains(sender.backend(), sender.physical_unique_name())
            || !peers.contains(destination.backend(), destination.physical_unique_name())
            || sender.physical_unique_name() == destination.physical_unique_name()
            || (endpoint.physical_unique_name() != sender.physical_unique_name()
                && endpoint.physical_unique_name() != destination.physical_unique_name())
        {
            return false;
        }
        let rules = match header.kind() {
            MessageKind::MethodCall => &self.peer_method_calls,
            MessageKind::Signal if header.destination().is_some() => &self.peer_unicast_signals,
            _ => return false,
        };
        rules.iter().any(|rule| {
            rule.matches(header)
                && Self::peer_sender_matches(rule.sender(), sender, context)
                && Self::peer_destination_matches(rule.destination(), destination, context)
        })
    }

    fn peer_sender_matches(
        selector: &PolicyNameSelector,
        identity: &EndpointIdentity,
        context: PolicyContext<'_>,
    ) -> bool {
        Self::endpoint_names(identity, context)
            .into_iter()
            .any(|(name, source)| {
                selector.matches_identity(
                    name,
                    PidPolicyMatcher::process_id_for_source_name(source, context),
                )
            })
    }

    fn peer_destination_matches(
        selector: &ClientDestinationSelector,
        identity: &EndpointIdentity,
        context: PolicyContext<'_>,
    ) -> bool {
        Self::endpoint_names(identity, context)
            .into_iter()
            .any(|(name, source)| {
                selector.matches_identity(
                    name,
                    PidPolicyMatcher::process_id_for_source_name(source, context),
                )
            })
    }

    fn endpoint_names<'a>(
        identity: &'a EndpointIdentity,
        context: PolicyContext<'a>,
    ) -> Vec<(&'a str, &'a str)> {
        let mut names = vec![
            (
                identity.physical_unique_name(),
                identity.physical_unique_name(),
            ),
            (
                identity.visible_unique_name(),
                identity.physical_unique_name(),
            ),
        ];
        names.extend(identity.visible_well_known_names().iter().map(|name| {
            (
                name.as_str(),
                PidPolicyMatcher::source_name_for_visible(name, context),
            )
        }));
        names
    }

    fn backend_destination_identity(
        destination: &str,
        context: PolicyContext<'_>,
    ) -> Option<(String, Option<u32>)> {
        let client_unique_name = context.client_unique_name?;
        if !Header::is_valid_unique_name(client_unique_name) {
            return None;
        }
        if destination == client_unique_name {
            return Some((destination.to_owned(), context.client_host_process_id));
        }
        if !Header::is_valid_well_known_name(destination) || !context.owners.snapshot_complete() {
            return None;
        }
        let source = if let Some(target) = context
            .router
            .and_then(|router| router.alias_target_for(destination))
        {
            if context.backend != Some(target.backend.as_str()) {
                return None;
            }
            target.destination.as_str()
        } else {
            destination
        };
        if context.owners.owner_of(source) != Some(client_unique_name) {
            return None;
        }
        let visible = context
            .router
            .zip(context.backend)
            .and_then(|(router, backend)| router.visible_alias_for(backend, source))
            .unwrap_or(source);
        Some((
            visible.to_owned(),
            PidPolicyMatcher::namespace_requester_process_id(context),
        ))
    }

    fn backend_sender_has_talk(&self, sender: &str, context: PolicyContext<'_>) -> bool {
        Self::backend_sender_candidates(sender, context).is_some_and(|candidates| {
            candidates.iter().any(|(visible, source)| {
                let process_id = PidPolicyMatcher::process_id_for_source_name(source, context);
                self.talk
                    .iter()
                    .any(|selector| selector.matches_identity(visible, process_id))
            })
        })
    }

    fn inbound_rules_match(
        rules: &[InboundRule],
        sender: &str,
        destination: &(String, Option<u32>),
        header: &Header,
        context: PolicyContext<'_>,
    ) -> bool {
        let Some(candidates) = Self::backend_sender_candidates(sender, context) else {
            return false;
        };
        rules.iter().any(|rule| {
            rule.matches_header_fields(header)
                && rule.destination_matches(&destination.0, destination.1)
                && candidates.iter().any(|(visible, source)| {
                    rule.sender_matches(
                        visible,
                        PidPolicyMatcher::process_id_for_source_name(source, context),
                    )
                })
        })
    }

    fn backend_sender_candidates(
        sender: &str,
        context: PolicyContext<'_>,
    ) -> Option<Vec<(String, String)>> {
        if Header::is_valid_unique_name(sender) {
            let mut candidates = vec![(sender.to_owned(), sender.to_owned())];
            if context.owners.snapshot_complete() {
                for source in context.owners.names_owned_by(sender) {
                    let visible = context
                        .router
                        .zip(context.backend)
                        .and_then(|(router, backend)| router.visible_alias_for(backend, source))
                        .unwrap_or(source);
                    candidates.push((source.to_owned(), source.to_owned()));
                    if visible != source {
                        candidates.push((visible.to_owned(), source.to_owned()));
                    }
                }
            }
            return Some(candidates);
        }
        if !Header::is_valid_well_known_name(sender) || !context.owners.snapshot_complete() {
            return None;
        }
        let source = if let Some(target) = context
            .router
            .and_then(|router| router.alias_target_for(sender))
        {
            if context.backend != Some(target.backend.as_str()) {
                return None;
            }
            target.destination.as_str()
        } else {
            sender
        };
        context.owners.owner_of(source)?;
        let visible = context
            .router
            .zip(context.backend)
            .and_then(|(router, backend)| router.visible_alias_for(backend, source))
            .unwrap_or(source);
        let mut candidates = vec![(source.to_owned(), source.to_owned())];
        if visible != source {
            candidates.push((visible.to_owned(), source.to_owned()));
        }
        Some(candidates)
    }

    pub fn allows_backend_broadcast_signal(
        &self,
        message: MatchMessage<'_>,
        session: &SessionPolicyState,
        context: PolicyContext<'_>,
    ) -> bool {
        self.allows_backend_broadcast_signal_with_virtual_sender(message, session, context, None)
    }

    pub fn allows_backend_broadcast_signal_with_virtual_sender(
        &self,
        message: MatchMessage<'_>,
        session: &SessionPolicyState,
        context: PolicyContext<'_>,
        client_virtual_sender: Option<&str>,
    ) -> bool {
        if message.header.kind() != MessageKind::Signal || message.header.destination().is_some() {
            return false;
        }
        let Some(sender) = message.header.sender() else {
            return false;
        };
        let snapshot_complete = context.owners.snapshot_complete();
        if !snapshot_complete && !Header::is_valid_unique_name(sender) {
            return false;
        }
        let mut sender_names = vec![sender];
        if snapshot_complete {
            for owned_name in context.owners.names_owned_by(sender) {
                sender_names.push(owned_name);
                let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
                if visible_name != owned_name {
                    sender_names.push(visible_name);
                }
            }
        }
        if let Some(client_virtual_sender) = client_virtual_sender {
            sender_names.push(client_virtual_sender);
        }
        if !session.has_matching_subscription_with_sender_names(message, &sender_names) {
            return false;
        }
        let source_name = PidPolicyMatcher::source_name_for_visible(sender, context);
        let process_id = if snapshot_complete {
            PidPolicyMatcher::process_id_for_source_name(source_name, context)
        } else if context.client_unique_name == Some(source_name) {
            PidPolicyMatcher::requester_process_id(context)
        } else {
            None
        };
        let sender_access = if snapshot_complete {
            self.access_level_for(sender, context)
        } else {
            self.direct_level_for_process_id(sender, process_id)
        };
        sender_access.is_some_and(|level| level >= AccessLevel::Talk)
            || self
                .backend_broadcast_signals
                .iter()
                .any(|rule| rule.matches_identity(sender, message.header, process_id))
            || (snapshot_complete
                && context.owners.names_owned_by(sender).any(|owned_name| {
                    let visible_name =
                        PidPolicyMatcher::visible_name_for_source(owned_name, context);
                    self.backend_broadcast_signals.iter().any(|rule| {
                        rule.matches_identity(
                            visible_name,
                            message.header,
                            PidPolicyMatcher::process_id_for_source_name(owned_name, context),
                        )
                    })
                }))
    }

    pub fn filter_names<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        context: PolicyContext<'_>,
    ) -> Vec<String> {
        names
            .into_iter()
            .filter(|name| {
                self.level_for(name, context)
                    .is_some_and(|level| level >= AccessLevel::See)
            })
            .map(str::to_owned)
            .collect()
    }

    pub fn filter_names_for_session<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> Vec<String> {
        names
            .into_iter()
            .filter(|name| {
                self.level_for_session(name, context, session)
                    .is_some_and(|level| level >= AccessLevel::See)
            })
            .map(str::to_owned)
            .collect()
    }

    pub fn authorize_management_call(
        &self,
        header: &Header,
        call: &BusManagementCall,
        session: &mut SessionPolicyState,
        context: PolicyContext<'_>,
    ) -> ManagementDecision {
        self.management.authorize_call(ManagementCallContext {
            policy: self,
            header,
            call,
            session,
            context,
        })
    }

    fn direct_level_for(
        &self,
        name: &str,
        owner_name: &str,
        context: PolicyContext<'_>,
    ) -> Option<AccessLevel> {
        let process_id = PidPolicyMatcher::process_id_for_source_name(owner_name, context);
        self.direct_level_for_process_id(name, process_id)
    }

    fn direct_level_for_process_id(
        &self,
        name: &str,
        process_id: Option<u32>,
    ) -> Option<AccessLevel> {
        let see = self
            .see
            .iter()
            .any(|pattern| pattern.matches_identity(name, process_id));
        let talk = self
            .talk
            .iter()
            .any(|pattern| pattern.matches_identity(name, process_id));
        if talk {
            Some(AccessLevel::Talk)
        } else if see {
            Some(AccessLevel::See)
        } else {
            None
        }
    }

    fn access_level_for(&self, name: &str, context: PolicyContext<'_>) -> Option<AccessLevel> {
        let identity_see = (name == BUS_NAME || context.client_unique_name == Some(name))
            .then_some(AccessLevel::See);
        let direct = self.direct_level_for(
            name,
            PidPolicyMatcher::source_name_for_visible(name, context),
            context,
        );
        let direct = RuleValidation::max_level(identity_see, direct);
        if RuleValidation::is_unique_name(name) {
            let owner_level = context
                .owners
                .names_owned_by(name)
                .filter_map(|owned_name| {
                    self.direct_level_for(
                        PidPolicyMatcher::visible_name_for_source(owned_name, context),
                        owned_name,
                        context,
                    )
                })
                .max();
            return RuleValidation::max_level(direct, owner_level);
        }
        direct
    }

    fn rule_level_for(&self, name: &str, context: PolicyContext<'_>) -> Option<AccessLevel> {
        let direct = self.name_rule_level(
            name,
            PidPolicyMatcher::source_name_for_visible(name, context),
            context,
        );
        if RuleValidation::is_unique_name(name) {
            let owner_level = context
                .owners
                .names_owned_by(name)
                .filter_map(|owned_name| {
                    self.name_rule_level(
                        PidPolicyMatcher::visible_name_for_source(owned_name, context),
                        owned_name,
                        context,
                    )
                })
                .max();
            return RuleValidation::max_level(direct, owner_level);
        }
        direct
    }

    fn name_rule_level(
        &self,
        name: &str,
        owner_name: &str,
        context: PolicyContext<'_>,
    ) -> Option<AccessLevel> {
        let process_id = PidPolicyMatcher::process_id_for_source_name(owner_name, context);
        (self
            .client_calls
            .iter()
            .any(|rule| rule.selector().matches_identity(name, process_id))
            || self
                .backend_broadcast_signals
                .iter()
                .any(|rule| rule.selector().matches_identity(name, process_id)))
        .then_some(AccessLevel::Talk)
    }

    pub fn has_broad_talk_access(&self, name: &str, context: PolicyContext<'_>) -> bool {
        if name == BUS_NAME {
            return self.direct_talk_access(name, context);
        }
        self.access_level_for(name, context)
            .is_some_and(|level| level >= AccessLevel::Talk)
    }

    fn direct_talk_access(&self, name: &str, context: PolicyContext<'_>) -> bool {
        self.direct_level_for(
            name,
            PidPolicyMatcher::source_name_for_visible(name, context),
            context,
        )
        .is_some_and(|level| level >= AccessLevel::Talk)
    }

    fn call_rule_matches(&self, name: &str, header: &Header, context: PolicyContext<'_>) -> bool {
        self.client_calls.iter().any(|rule| {
            rule.matches_identity(
                name,
                header,
                PidPolicyMatcher::process_id_for_source_name(
                    PidPolicyMatcher::source_name_for_visible(name, context),
                    context,
                ),
            )
        }) || context.owners.names_owned_by(name).any(|owned_name| {
            let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
            self.client_calls.iter().any(|rule| {
                rule.matches_identity(
                    visible_name,
                    header,
                    PidPolicyMatcher::process_id_for_source_name(owned_name, context),
                )
            })
        })
    }
}
