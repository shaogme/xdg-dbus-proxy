use dbus_wire::{Header, MatchMessage, MatchRule, MessageKind};

use super::{
    AccessLevel, BroadcastRule, BusManagementCall, ManagementDecision, MessageRule, PolicyContext,
    PolicyError, SessionPolicyState,
    pid_policy::PidPolicyMatcher,
    validation::{NamedAuthorization, RuleValidation},
};
use crate::{NamePattern, PolicyNameSelector, Router};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

#[derive(Clone, Debug, Default)]
pub struct Policy {
    see: Vec<PolicyNameSelector>,
    talk: Vec<PolicyNameSelector>,
    own: Vec<NamePattern>,
    calls: Vec<MessageRule>,
    broadcasts: Vec<BroadcastRule>,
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
        &self.own
    }

    pub(super) fn call_rules(&self) -> &[MessageRule] {
        &self.calls
    }

    pub(super) fn broadcast_rules(&self) -> &[BroadcastRule] {
        &self.broadcasts
    }

    pub fn add_access(
        &mut self,
        level: AccessLevel,
        selector: impl Into<PolicyNameSelector>,
    ) -> Result<(), PolicyError> {
        if level == AccessLevel::Own {
            let PolicyNameSelector::WellKnown(pattern) = selector.into() else {
                return Err(PolicyError::UniqueNameCannotBeOwned);
            };
            if !self.own.contains(&pattern) {
                self.own.push(pattern);
            }
            return Ok(());
        }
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

    pub fn add_call_rule(&mut self, rule: MessageRule) {
        if !self.calls.contains(&rule) {
            self.calls.push(rule);
        }
    }

    pub fn add_broadcast_rule(&mut self, rule: BroadcastRule) {
        if !self.broadcasts.contains(&rule) {
            self.broadcasts.push(rule);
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

    fn access_level_for_session(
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

    pub fn allows_call(&self, name: &str, header: &Header, context: PolicyContext<'_>) -> bool {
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

    pub fn allows_call_with_body(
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
                    .matching_call_rules_with_body(name, header, body, context)
                    .is_empty())
    }

    pub fn matching_call_rules_with_body<'a>(
        &'a self,
        name: &str,
        header: &Header,
        body: &[u8],
        context: PolicyContext<'a>,
    ) -> Vec<&'a MessageRule> {
        PidPolicyMatcher::matching_call_rules_with_body(self, name, header, body, context)
    }

    pub fn allows_client_signal(&self, header: &Header, context: PolicyContext<'_>) -> bool {
        if header.kind() != MessageKind::Signal {
            return false;
        }
        match header.destination() {
            Some(destination) => self.allows_unicast_signal(destination, context),
            None => self.direct_talk_access(BUS_NAME, context),
        }
    }

    pub fn allows_unicast_signal(&self, destination: &str, context: PolicyContext<'_>) -> bool {
        if destination == BUS_NAME {
            return self.direct_talk_access(destination, context);
        }
        self.access_level_for(destination, context)
            .is_some_and(|level| level >= AccessLevel::Talk)
    }

    pub fn allows_backend_method_call(
        &self,
        header: &Header,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> bool {
        header.kind() == MessageKind::MethodCall
            && header.destination().is_some_and(|destination| {
                Self::backend_destination_is_current_client(destination, context)
            })
            && header.sender().is_some_and(|sender| {
                self.access_level_for_session(sender, context, session)
                    .is_some_and(|level| level >= AccessLevel::Talk)
            })
    }

    pub fn allows_backend_unicast_signal(
        &self,
        header: &Header,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> bool {
        header.kind() == MessageKind::Signal
            && header.destination().is_some_and(|destination| {
                Self::backend_destination_is_current_client(destination, context)
            })
            && header.sender().is_some_and(|sender| {
                self.access_level_for_session(sender, context, session)
                    .is_some_and(|level| level >= AccessLevel::Talk)
            })
    }

    fn backend_destination_is_current_client(
        destination: &str,
        context: PolicyContext<'_>,
    ) -> bool {
        let Some(client_unique_name) = context.client_unique_name else {
            return false;
        };
        if !Header::is_valid_unique_name(client_unique_name) {
            return false;
        }
        if destination == client_unique_name {
            return true;
        }
        Header::is_valid_well_known_name(destination)
            && context.owners.owner_of(destination) == Some(client_unique_name)
    }

    pub fn allows_broadcast_signal(
        &self,
        message: MatchMessage<'_>,
        session: &SessionPolicyState,
        context: PolicyContext<'_>,
    ) -> bool {
        if message.header.kind() != MessageKind::Signal || message.header.destination().is_some() {
            return false;
        }
        let Some(sender) = message.header.sender() else {
            return false;
        };
        let mut sender_names = vec![sender];
        for owned_name in context.owners.names_owned_by(sender) {
            sender_names.push(owned_name);
            let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
            if visible_name != owned_name {
                sender_names.push(visible_name);
            }
        }
        if !session.has_matching_subscription_with_sender_names(message, &sender_names) {
            return false;
        }
        self.access_level_for(sender, context)
            .is_some_and(|level| level >= AccessLevel::Talk)
            || self.broadcasts.iter().any(|rule| {
                rule.matches_identity(
                    sender,
                    message.header,
                    PidPolicyMatcher::process_id_for_source_name(
                        PidPolicyMatcher::source_name_for_visible(sender, context),
                        context,
                    ),
                )
            })
            || context.owners.names_owned_by(sender).any(|owned_name| {
                let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
                self.broadcasts.iter().any(|rule| {
                    rule.matches_identity(
                        visible_name,
                        message.header,
                        PidPolicyMatcher::process_id_for_source_name(owned_name, context),
                    )
                })
            })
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
        if header.kind() != MessageKind::MethodCall
            || header
                .interface()
                .is_some_and(|interface| interface != BUS_INTERFACE)
            || header.path() != Some(BUS_PATH)
            || header.member() != Some(call.member())
            || header.signature() != call.input_signature()
            || header
                .destination()
                .is_some_and(|destination| destination != BUS_NAME)
        {
            return ManagementDecision::Deny;
        }
        match call.member() {
            "Hello" => {
                if !RuleValidation::has_signature(call.input_signature(), "")
                    || call.first_string().is_some()
                {
                    return ManagementDecision::InvalidRequest;
                }
                if !session.receive_hello() {
                    return ManagementDecision::Deny;
                }
                RuleValidation::forward("s")
            }
            "AddMatch" => {
                if !RuleValidation::has_signature(call.input_signature(), "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = call.first_string() else {
                    return ManagementDecision::InvalidRequest;
                };
                match MatchRule::parse(source) {
                    Ok(_) => RuleValidation::forward(""),
                    Err(_) => ManagementDecision::InvalidMatchRule,
                }
            }
            "RemoveMatch" => {
                if !RuleValidation::has_signature(call.input_signature(), "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = call.first_string() else {
                    return ManagementDecision::InvalidRequest;
                };
                let Ok(rule) = MatchRule::parse(source) else {
                    return ManagementDecision::InvalidMatchRule;
                };
                if !session.has_subscription(&rule) {
                    return ManagementDecision::Deny;
                }
                RuleValidation::forward("")
            }
            "GetId"
                if RuleValidation::has_signature(call.input_signature(), "")
                    && call.first_string().is_none() =>
            {
                RuleValidation::forward("s")
            }
            "ListNames" | "ListActivatableNames"
                if RuleValidation::has_signature(call.input_signature(), "")
                    && call.first_string().is_none() =>
            {
                RuleValidation::forward("as")
            }
            "GetNameOwner" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "s",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::SyntheticNameNotFound,
                },
            ),
            "NameHasOwner" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "b",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::SyntheticNameHasNoOwner,
                },
            ),
            "RequestName" | "ReleaseName" => RuleValidation::authorize_ownership_request(
                &self.own,
                call,
                PidPolicyMatcher::namespace_requester_process_id(context),
            ),
            "ListQueuedOwners" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "as",
                    required_level: AccessLevel::Own,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "StartServiceByName" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "su",
                    output_signature: "u",
                    required_level: AccessLevel::Talk,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "GetConnectionUnixProcessID" | "GetConnectionUnixUser" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "u",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "GetConnectionCredentials" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "a{sv}",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "GetConnectionSELinuxSecurityContext" | "GetAdtAuditSessionData" => self
                .authorize_named(
                    call,
                    session,
                    context,
                    NamedAuthorization {
                        input_signature: "s",
                        output_signature: "ay",
                        required_level: AccessLevel::See,
                        hidden_decision: ManagementDecision::Deny,
                    },
                ),
            _ => ManagementDecision::Deny,
        }
    }

    fn direct_level_for(
        &self,
        name: &str,
        owner_name: &str,
        context: PolicyContext<'_>,
    ) -> Option<AccessLevel> {
        let process_id = PidPolicyMatcher::process_id_for_source_name(owner_name, context);
        let see = self
            .see
            .iter()
            .any(|pattern| pattern.matches_identity(name, process_id));
        let talk = self
            .talk
            .iter()
            .any(|pattern| pattern.matches_identity(name, process_id));
        let own = self
            .own
            .iter()
            .any(|pattern| pattern.matches_identity(name, process_id));
        if own {
            Some(AccessLevel::Own)
        } else if talk {
            Some(AccessLevel::Talk)
        } else if see {
            Some(AccessLevel::See)
        } else {
            None
        }
    }

    fn access_level_for(&self, name: &str, context: PolicyContext<'_>) -> Option<AccessLevel> {
        if name == BUS_NAME || context.client_unique_name == Some(name) {
            return Some(AccessLevel::Own);
        }
        let direct = self.direct_level_for(
            name,
            PidPolicyMatcher::source_name_for_visible(name, context),
            context,
        );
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
            .calls
            .iter()
            .any(|rule| rule.selector().matches_identity(name, process_id))
            || self
                .broadcasts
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
        self.calls.iter().any(|rule| {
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
            self.calls.iter().any(|rule| {
                rule.matches_identity(
                    visible_name,
                    header,
                    PidPolicyMatcher::process_id_for_source_name(owned_name, context),
                )
            })
        })
    }

    fn authorize_named(
        &self,
        call: &BusManagementCall,
        session: &SessionPolicyState,
        context: PolicyContext<'_>,
        authorization: NamedAuthorization,
    ) -> ManagementDecision {
        if !RuleValidation::has_signature(call.input_signature(), authorization.input_signature) {
            return ManagementDecision::InvalidRequest;
        }
        let Some(name) = call.first_string() else {
            return ManagementDecision::InvalidRequest;
        };
        if !RuleValidation::valid_bus_name(name) {
            return ManagementDecision::InvalidRequest;
        }
        let level = if authorization.required_level == AccessLevel::See {
            self.level_for_session(name, context, session)
        } else {
            self.access_level_for_session(name, context, session)
        };
        if level.is_some_and(|level| level >= authorization.required_level) {
            RuleValidation::forward(authorization.output_signature)
        } else {
            authorization.hidden_decision
        }
    }
}
