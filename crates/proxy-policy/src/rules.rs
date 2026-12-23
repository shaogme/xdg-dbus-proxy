mod pid_policy;
mod session;
mod validation;

pub use session::SessionPolicyState;
pub use validation::{AccessLevel, ManagementDecision};

use std::collections::{BTreeMap, HashSet};

use dbus_wire::{BodyValue, Header, MatchMessage, MatchRule, MessageKind};

use crate::{ArgumentValue, BodyPredicate, NamePattern, OwnerTracker, PathPattern, Router};
use pid_policy::PidPolicyMatcher;
use validation::{NamedAuthorization, RuleValidation};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidInterface,
    InvalidMember,
    InvalidLegacyRule,
    InvalidPeerName,
    DuplicateArgumentIndex,
    InvalidReturnSignature,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageRule {
    name: NamePattern,
    path: Option<PathPattern>,
    interface: Option<String>,
    member: Option<String>,
    arguments: Vec<BodyPredicate>,
    return_signature: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BroadcastRule {
    rule: MessageRule,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BusManagementCall {
    member: String,
    input_signature: String,
    first_string: Option<String>,
}

#[derive(Clone, Copy)]
pub struct PolicyContext<'a> {
    pub owners: &'a OwnerTracker,
    pub client_unique_name: Option<&'a str>,
    pub router: Option<&'a Router>,
    pub backend: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct Policy {
    see: Vec<NamePattern>,
    talk: Vec<NamePattern>,
    own: Vec<NamePattern>,
    calls: Vec<MessageRule>,
    broadcasts: Vec<BroadcastRule>,
    sloppy_names: bool,
}

impl MessageRule {
    pub fn new(
        name: NamePattern,
        path: Option<PathPattern>,
        interface: Option<String>,
        member: Option<String>,
    ) -> Result<Self, PolicyError> {
        if interface
            .as_deref()
            .is_some_and(|value| !RuleValidation::valid_dotted_identifier(value))
        {
            return Err(PolicyError::InvalidInterface);
        }
        if member
            .as_deref()
            .is_some_and(|value| !RuleValidation::valid_identifier(value))
        {
            return Err(PolicyError::InvalidMember);
        }
        Ok(Self {
            name,
            path,
            interface,
            member,
            arguments: Vec::new(),
            return_signature: None,
        })
    }

    pub fn with_arguments(
        mut self,
        arguments: Vec<BodyPredicate>,
        return_signature: Option<String>,
    ) -> Result<Self, PolicyError> {
        let mut indexes = HashSet::new();
        if arguments
            .iter()
            .any(|predicate| !indexes.insert(predicate.index()))
        {
            return Err(PolicyError::DuplicateArgumentIndex);
        }
        if return_signature
            .as_deref()
            .is_some_and(|signature| !Header::is_valid_signature(signature))
        {
            return Err(PolicyError::InvalidReturnSignature);
        }
        self.arguments = arguments;
        self.return_signature = return_signature;
        Ok(self)
    }

    pub fn parse_legacy(name: NamePattern, value: &str) -> Result<Self, PolicyError> {
        let mut parts = value.split('@');
        let method = parts.next().ok_or(PolicyError::InvalidLegacyRule)?;
        let path_text = parts.next();
        if parts.next().is_some() {
            return Err(PolicyError::InvalidLegacyRule);
        }
        let (interface, member) = RuleValidation::parse_legacy_method(method)?;
        let path = path_text
            .filter(|value| !value.is_empty())
            .map(PathPattern::parse_legacy)
            .transpose()
            .map_err(|_| PolicyError::InvalidLegacyRule)?;
        Self::new(name, path, interface, member)
    }

    pub fn matches(&self, name: &str, header: &Header) -> bool {
        self.arguments.is_empty() && self.matches_header(name, header)
    }

    pub fn matches_with_body(&self, name: &str, header: &Header, body: &[u8]) -> bool {
        self.authorized_arguments(name, header, body).is_some()
    }

    pub fn authorized_arguments(
        &self,
        name: &str,
        header: &Header,
        body: &[u8],
    ) -> Option<Vec<ArgumentValue>> {
        if !self.matches_header(name, header) {
            return None;
        }
        if self.arguments.is_empty() {
            return Some(Vec::new());
        }
        let indexes = self
            .arguments
            .iter()
            .map(BodyPredicate::index)
            .collect::<Vec<_>>();
        let values = header.decode_body_arguments(body, &indexes).ok()?;
        if self
            .arguments
            .iter()
            .zip(&values)
            .any(|(predicate, value)| !predicate.matches(value))
        {
            return None;
        }
        Some(
            self.arguments
                .iter()
                .zip(values)
                .map(|(predicate, value)| ArgumentValue {
                    index: predicate.index(),
                    signature: predicate.signature(),
                    value,
                })
                .collect(),
        )
    }

    pub(super) fn matches_body(&self, header: &Header, body: &[u8]) -> bool {
        if self.arguments.is_empty() {
            return true;
        }
        let indexes = self
            .arguments
            .iter()
            .map(BodyPredicate::index)
            .collect::<Vec<_>>();
        let Ok(values) = header.decode_body_arguments(body, &indexes) else {
            return false;
        };
        self.arguments
            .iter()
            .zip(&values)
            .all(|(predicate, value)| predicate.matches(value))
    }

    pub fn return_signature(&self) -> Option<&str> {
        self.return_signature.as_deref()
    }

    fn matches_header(&self, name: &str, header: &Header) -> bool {
        self.name.matches(name)
            && self
                .path
                .as_ref()
                .is_none_or(|pattern| header.path().is_some_and(|path| pattern.matches(path)))
            && RuleValidation::optional_text_matches(self.interface.as_deref(), header.interface())
            && RuleValidation::optional_text_matches(self.member.as_deref(), header.member())
    }

    pub(super) fn matches_identity(
        &self,
        name: &str,
        header: &Header,
        process_id: Option<u32>,
    ) -> bool {
        self.name.matches_identity(name, process_id)
            && self
                .path
                .as_ref()
                .is_none_or(|pattern| header.path().is_some_and(|path| pattern.matches(path)))
            && RuleValidation::optional_text_matches(self.interface.as_deref(), header.interface())
            && RuleValidation::optional_text_matches(self.member.as_deref(), header.member())
    }

    pub(super) fn argument_indexes(&self) -> impl Iterator<Item = u8> + '_ {
        self.arguments.iter().map(BodyPredicate::index)
    }

    pub(super) fn matches_decoded_arguments(&self, values: &BTreeMap<u8, BodyValue>) -> bool {
        self.arguments.iter().all(|predicate| {
            values
                .get(&predicate.index())
                .is_some_and(|value| predicate.matches(value))
        })
    }
}

impl BroadcastRule {
    pub fn new(rule: MessageRule) -> Self {
        Self { rule }
    }

    pub fn matches(&self, sender: &str, header: &Header) -> bool {
        self.rule.matches(sender, header)
    }

    fn matches_identity(&self, sender: &str, header: &Header, process_id: Option<u32>) -> bool {
        self.rule.matches_identity(sender, header, process_id)
    }
}

impl BusManagementCall {
    pub fn new(
        member: impl Into<String>,
        input_signature: impl Into<String>,
        first_string: Option<String>,
    ) -> Self {
        Self {
            member: member.into(),
            input_signature: input_signature.into(),
            first_string,
        }
    }
}

impl Policy {
    pub fn new(sloppy_names: bool) -> Self {
        Self {
            see: Vec::new(),
            talk: Vec::new(),
            own: Vec::new(),
            calls: Vec::new(),
            broadcasts: Vec::new(),
            sloppy_names,
        }
    }

    pub fn add_access(&mut self, level: AccessLevel, pattern: NamePattern) {
        let rules = match level {
            AccessLevel::See => &mut self.see,
            AccessLevel::Talk => &mut self.talk,
            AccessLevel::Own => &mut self.own,
        };
        if !rules.contains(&pattern) {
            rules.push(pattern);
        }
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

    pub fn pid_suffix_patterns(&self) -> Vec<NamePattern> {
        PidPolicyMatcher::pid_suffix_patterns(self)
    }

    pub fn requires_process_id_for_backend_name(
        &self,
        name: &str,
        router: &Router,
        backend: &str,
    ) -> bool {
        PidPolicyMatcher::requires_process_id_for_backend_name(self, name, router, backend)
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
        destination_is_current_client: bool,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> bool {
        header.kind() == MessageKind::MethodCall
            && header.destination().is_some()
            && destination_is_current_client
            && header.sender().is_some_and(|sender| {
                self.access_level_for_session(sender, context, session)
                    .is_some_and(|level| level >= AccessLevel::Talk)
            })
    }

    pub fn allows_backend_unicast_signal(
        &self,
        header: &Header,
        destination_is_current_client: bool,
        context: PolicyContext<'_>,
        session: &SessionPolicyState,
    ) -> bool {
        header.kind() == MessageKind::Signal
            && header.destination().is_some()
            && destination_is_current_client
            && header.sender().is_some_and(|sender| {
                self.access_level_for_session(sender, context, session)
                    .is_some_and(|level| level >= AccessLevel::Talk)
            })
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
                    context
                        .owners
                        .process_id_for_name(PidPolicyMatcher::source_name_for_visible(
                            sender, context,
                        )),
                )
            })
            || context.owners.names_owned_by(sender).any(|owned_name| {
                let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
                self.broadcasts.iter().any(|rule| {
                    rule.matches_identity(
                        visible_name,
                        message.header,
                        context.owners.process_id_for_name(owned_name),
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
            || header.member() != Some(call.member.as_str())
            || header.signature() != call.input_signature
            || header
                .destination()
                .is_some_and(|destination| destination != BUS_NAME)
        {
            return ManagementDecision::Deny;
        }
        match call.member.as_str() {
            "Hello" => {
                if !RuleValidation::has_signature(&call.input_signature, "")
                    || call.first_string.is_some()
                {
                    return ManagementDecision::InvalidRequest;
                }
                if !session.receive_hello() {
                    return ManagementDecision::Deny;
                }
                RuleValidation::forward("s")
            }
            "AddMatch" => {
                if !RuleValidation::has_signature(&call.input_signature, "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = call.first_string.as_deref() else {
                    return ManagementDecision::InvalidRequest;
                };
                match MatchRule::parse(source) {
                    Ok(_) => RuleValidation::forward(""),
                    Err(_) => ManagementDecision::InvalidMatchRule,
                }
            }
            "RemoveMatch" => {
                if !RuleValidation::has_signature(&call.input_signature, "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = call.first_string.as_deref() else {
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
                if RuleValidation::has_signature(&call.input_signature, "")
                    && call.first_string.is_none() =>
            {
                RuleValidation::forward("s")
            }
            "ListNames" | "ListActivatableNames"
                if RuleValidation::has_signature(&call.input_signature, "")
                    && call.first_string.is_none() =>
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
            "RequestName" | "ReleaseName" => self.authorize_named(
                call,
                session,
                context,
                NamedAuthorization {
                    input_signature: "su",
                    output_signature: "u",
                    required_level: AccessLevel::Own,
                    hidden_decision: ManagementDecision::Deny,
                },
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
        let process_id = context.owners.process_id_for_name(owner_name);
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
            let sloppy_level = self.sloppy_names.then_some(AccessLevel::See);
            return RuleValidation::max_level(
                RuleValidation::max_level(direct, owner_level),
                sloppy_level,
            );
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
        let process_id = context.owners.process_id_for_name(owner_name);
        (self
            .calls
            .iter()
            .any(|rule| rule.name.matches_identity(name, process_id))
            || self
                .broadcasts
                .iter()
                .any(|rule| rule.rule.name.matches_identity(name, process_id)))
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
                context
                    .owners
                    .process_id_for_name(PidPolicyMatcher::source_name_for_visible(name, context)),
            )
        }) || context.owners.names_owned_by(name).any(|owned_name| {
            let visible_name = PidPolicyMatcher::visible_name_for_source(owned_name, context);
            self.calls.iter().any(|rule| {
                rule.matches_identity(
                    visible_name,
                    header,
                    context.owners.process_id_for_name(owned_name),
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
        if !RuleValidation::has_signature(&call.input_signature, authorization.input_signature) {
            return ManagementDecision::InvalidRequest;
        }
        let Some(name) = call.first_string.as_deref() else {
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

#[cfg(test)]
mod tests {
    use dbus_wire::{ByteOrder, Frame, MatchMessage, MatchRule, MessageBuilder, MessageKind};

    use crate::{
        AccessLevel, BroadcastRule, MessageRule, NamePattern, NamePatternKind, OwnerTracker,
        Policy, PolicyContext, SessionPolicyState,
    };

    const TEST_BUS_NAME: &str = "org.freedesktop.DBus";

    fn context<'a>(owners: &'a OwnerTracker) -> PolicyContext<'a> {
        PolicyContext {
            owners,
            client_unique_name: None,
            router: None,
            backend: None,
        }
    }

    #[test]
    fn rejects_interface_and_member_names_over_255_bytes() {
        let name = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let maximum_interface = format!("org.{}", "a".repeat(251));
        let maximum_member = "m".repeat(255);
        assert!(
            MessageRule::new(
                name.clone(),
                None,
                Some(maximum_interface),
                Some(maximum_member),
            )
            .is_ok()
        );

        let long_interface = format!("org.{}", "a".repeat(252));
        let long_member = "m".repeat(256);
        assert!(MessageRule::new(name.clone(), None, Some(long_interface.clone()), None).is_err());
        assert!(MessageRule::new(name.clone(), None, None, Some(long_member.clone())).is_err());
        assert!(
            MessageRule::parse_legacy(name.clone(), &format!("{long_interface}.Method")).is_err()
        );
        assert!(MessageRule::parse_legacy(name, &format!("org.example.{long_member}")).is_err());
    }

    #[test]
    fn bus_peer_calls_and_broadcast_signals_need_explicit_talk_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/freedesktop/DBus")
                .interface("org.freedesktop.DBus.Peer")
                .member("Ping")
                .destination(TEST_BUS_NAME)
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Signal")
                .interface("org.example.Signal")
                .member("Changed")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut policy = Policy::new(false);
        assert!(!policy.allows_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(!policy.allows_client_signal(signal.header(), context(&owners)));
        policy.add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::Exact, TEST_BUS_NAME).unwrap(),
        );
        assert!(policy.allows_call(TEST_BUS_NAME, call.header(), context(&owners)));
        assert!(policy.allows_client_signal(signal.header(), context(&owners)));
    }

    #[test]
    fn access_for_one_owned_name_does_not_spread_to_its_siblings() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.A"), String::from(":1.42")),
                (String::from("org.example.B"), String::from(":1.42")),
                (String::from(":1.42"), String::from(":1.42")),
            ])
            .unwrap();
        let mut policy = Policy::new(false);
        policy.add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::Exact, "org.example.A").unwrap(),
        );

        assert_eq!(
            policy.level_for("org.example.A", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(policy.level_for("org.example.B", context(&owners)), None);
        assert_eq!(
            policy.level_for(":1.42", context(&owners)),
            Some(AccessLevel::Talk)
        );
    }

    #[test]
    fn call_and_broadcast_rules_make_names_visible_without_widening_message_access() {
        let owners = OwnerTracker::new(8).unwrap();
        let call_name = NamePattern::new(NamePatternKind::Exact, "org.example.Call").unwrap();
        let broadcast_name =
            NamePattern::new(NamePatternKind::Exact, "org.example.Broadcast").unwrap();
        let mut policy = Policy::new(false);
        policy.add_call_rule(
            MessageRule::new(
                call_name,
                None,
                Some(String::from("org.example.Call")),
                Some(String::from("Allowed")),
            )
            .unwrap(),
        );
        policy.add_broadcast_rule(BroadcastRule::new(
            MessageRule::new(
                broadcast_name,
                None,
                Some(String::from("org.example.Events")),
                Some(String::from("Changed")),
            )
            .unwrap(),
        ));

        assert_eq!(
            policy.level_for("org.example.Call", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.level_for("org.example.Broadcast", context(&owners)),
            Some(AccessLevel::Talk)
        );
        assert_eq!(
            policy.filter_names(
                [
                    "org.example.Call",
                    "org.example.Broadcast",
                    "org.example.Hidden"
                ],
                context(&owners),
            ),
            vec![
                String::from("org.example.Call"),
                String::from("org.example.Broadcast")
            ]
        );

        let unrelated_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Denied")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(!policy.allows_call(
            "org.example.Call",
            unrelated_call.header(),
            context(&owners)
        ));
        let matching_call = Frame::parse(
            MessageBuilder::new(MessageKind::MethodCall, 3, ByteOrder::Little)
                .path("/org/example/Call")
                .interface("org.example.Call")
                .member("Allowed")
                .destination("org.example.Call")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_call("org.example.Call", matching_call.header(), context(&owners)));

        let unrelated_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 2, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.OtherEvents")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let mut session = SessionPolicyState::default();
        assert!(session.register_subscription(MatchRule::parse("").unwrap()));
        assert!(!policy.allows_broadcast_signal(
            MatchMessage {
                header: unrelated_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
        let matching_signal = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 4, ByteOrder::Little)
                .path("/org/example/Events")
                .interface("org.example.Events")
                .member("Changed")
                .sender("org.example.Broadcast")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        assert!(policy.allows_broadcast_signal(
            MatchMessage {
                header: matching_signal.header(),
                arguments: &[],
            },
            &session,
            context(&owners),
        ));
    }

    #[test]
    fn session_match_rule_reservations_are_bounded() {
        let mut session = SessionPolicyState::default();
        let rule = MatchRule::parse("type='signal'").unwrap();

        for _ in 0..512 {
            assert!(session.reserve_subscription());
        }
        assert!(!session.reserve_subscription());

        for _ in 0..512 {
            session.cancel_subscription_reservation();
        }
        for _ in 0..512 {
            assert!(session.register_subscription(rule.clone()));
        }
        assert!(!session.register_subscription(rule.clone()));

        let mut mixed = SessionPolicyState::default();
        for _ in 0..510 {
            assert!(mixed.register_subscription(rule.clone()));
        }
        assert!(mixed.reserve_subscription());
        assert!(mixed.reserve_subscription());
        mixed.cancel_subscription_reservation();
        assert!(mixed.register_subscription(rule.clone()));
        assert!(!mixed.reserve_subscription());
        assert!(mixed.register_reserved_subscription(rule));
        assert_eq!(mixed.subscription_count(), 512);
    }

    #[test]
    fn disconnected_peer_visibility_can_be_forgotten() {
        let mut session = SessionPolicyState::default();
        session.observe_peer(":1.42").unwrap();
        assert!(session.knows_peer(":1.42"));

        session.forget_peer(":1.42");

        assert!(!session.knows_peer(":1.42"));
    }
}
