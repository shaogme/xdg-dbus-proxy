use std::collections::{BTreeMap, HashSet};

use dbus_wire::{BodyValue, Header, MessageKind};

use super::{PolicyError, validation::RuleValidation};
use crate::{
    ArgumentValue, BodyPredicate, NamePattern, OwnerTracker, PathPattern, PolicyNameSelector,
    Router,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageRule {
    name: PolicyNameSelector,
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
pub struct ClientBroadcastSignalRule {
    path: Option<PathPattern>,
    interface: String,
    member: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientDestinationSelector {
    WellKnown(NamePattern),
    Unique,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundRule {
    sender: PolicyNameSelector,
    destination: ClientDestinationSelector,
    path: Option<PathPattern>,
    interface: String,
    member: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerMessageRule {
    sender: PolicyNameSelector,
    destination: ClientDestinationSelector,
    path: Option<PathPattern>,
    interface: String,
    member: String,
    signature: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointIdentity {
    backend: String,
    physical_unique_name: String,
    visible_unique_name: String,
    visible_well_known_names: Vec<String>,
    owner_snapshot_complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BusManagementCall {
    member: String,
    input_signature: String,
    first_string: Option<String>,
}

impl MessageRule {
    pub fn new(
        name: impl Into<PolicyNameSelector>,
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
            name: name.into(),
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

    pub fn parse_legacy(
        name: impl Into<PolicyNameSelector>,
        value: &str,
    ) -> Result<Self, PolicyError> {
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

    pub(super) fn selector(&self) -> &PolicyNameSelector {
        &self.name
    }

    pub(super) fn has_arguments(&self) -> bool {
        !self.arguments.is_empty()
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

    pub(super) fn selector(&self) -> &PolicyNameSelector {
        self.rule.selector()
    }

    pub(super) fn matches_identity(
        &self,
        sender: &str,
        header: &Header,
        process_id: Option<u32>,
    ) -> bool {
        self.rule.matches_identity(sender, header, process_id)
    }
}

impl ClientBroadcastSignalRule {
    pub fn new(
        path: Option<PathPattern>,
        interface: impl Into<String>,
        member: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let interface = interface.into();
        if !RuleValidation::valid_dotted_identifier(&interface) {
            return Err(PolicyError::InvalidInterface);
        }
        let member = member.into();
        if !RuleValidation::valid_identifier(&member) {
            return Err(PolicyError::InvalidMember);
        }
        Ok(Self {
            path,
            interface,
            member,
        })
    }

    pub fn matches(&self, header: &Header) -> bool {
        header.kind() == MessageKind::Signal
            && header.destination().is_none()
            && self
                .path
                .as_ref()
                .is_none_or(|pattern| header.path().is_some_and(|path| pattern.matches(path)))
            && header.interface() == Some(self.interface.as_str())
            && header.member() == Some(self.member.as_str())
    }
}

impl ClientDestinationSelector {
    pub(super) fn matches_identity(&self, name: &str, process_id: Option<u32>) -> bool {
        match self {
            Self::WellKnown(pattern) => pattern.matches_identity(name, process_id),
            Self::Unique => Header::is_valid_unique_name(name),
        }
    }

    pub(super) fn well_known_pattern(&self) -> Option<&NamePattern> {
        match self {
            Self::WellKnown(pattern) => Some(pattern),
            Self::Unique => None,
        }
    }
}

impl InboundRule {
    pub fn new(
        sender: impl Into<PolicyNameSelector>,
        destination: ClientDestinationSelector,
        path: Option<PathPattern>,
        interface: impl Into<String>,
        member: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let interface = interface.into();
        if !RuleValidation::valid_dotted_identifier(&interface) {
            return Err(PolicyError::InvalidInterface);
        }
        let member = member.into();
        if !RuleValidation::valid_identifier(&member) {
            return Err(PolicyError::InvalidMember);
        }
        Ok(Self {
            sender: sender.into(),
            destination,
            path,
            interface,
            member,
        })
    }

    pub(super) fn sender_matches(&self, name: &str, process_id: Option<u32>) -> bool {
        self.sender.matches_identity(name, process_id)
    }

    pub(super) fn destination_matches(&self, name: &str, process_id: Option<u32>) -> bool {
        self.destination.matches_identity(name, process_id)
    }

    pub(super) fn matches_header_fields(&self, header: &Header) -> bool {
        self.path
            .as_ref()
            .is_none_or(|pattern| header.path().is_some_and(|path| pattern.matches(path)))
            && header.interface() == Some(self.interface.as_str())
            && header.member() == Some(self.member.as_str())
    }

    pub(super) fn sender_selector(&self) -> &PolicyNameSelector {
        &self.sender
    }

    pub(super) fn destination_selector(&self) -> &ClientDestinationSelector {
        &self.destination
    }
}

impl PeerMessageRule {
    pub fn new(
        sender: impl Into<PolicyNameSelector>,
        destination: ClientDestinationSelector,
        path: Option<PathPattern>,
        interface: impl Into<String>,
        member: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let interface = interface.into();
        if !RuleValidation::valid_dotted_identifier(&interface) {
            return Err(PolicyError::InvalidInterface);
        }
        let member = member.into();
        if !RuleValidation::valid_identifier(&member) {
            return Err(PolicyError::InvalidMember);
        }
        Ok(Self {
            sender: sender.into(),
            destination,
            path,
            interface,
            member,
            signature: None,
        })
    }

    pub fn with_signature(mut self, signature: Option<String>) -> Result<Self, PolicyError> {
        if signature
            .as_deref()
            .is_some_and(|value| !Header::is_valid_signature(value))
        {
            return Err(PolicyError::InvalidMessageSignature);
        }
        self.signature = signature;
        Ok(self)
    }

    pub(super) fn matches(&self, header: &Header) -> bool {
        self.path
            .as_ref()
            .is_none_or(|pattern| header.path().is_some_and(|path| pattern.matches(path)))
            && header.interface() == Some(self.interface.as_str())
            && header.member() == Some(self.member.as_str())
            && self
                .signature
                .as_deref()
                .is_none_or(|signature| header.signature() == signature)
    }

    pub(super) fn sender(&self) -> &PolicyNameSelector {
        &self.sender
    }

    pub(super) fn destination(&self) -> &ClientDestinationSelector {
        &self.destination
    }
}

impl EndpointIdentity {
    pub fn resolve(
        backend: &str,
        physical_unique_name: &str,
        visible_unique_name: Option<&str>,
        owners: &OwnerTracker,
        router: Option<&Router>,
    ) -> Option<Self> {
        if backend.is_empty() || !Header::is_valid_unique_name(physical_unique_name) {
            return None;
        }
        let visible_unique_name = visible_unique_name.unwrap_or(physical_unique_name);
        if !Header::is_valid_unique_name(visible_unique_name) {
            return None;
        }
        let owner_snapshot_complete = owners.snapshot_complete();
        let mut visible_well_known_names = Vec::new();
        if owner_snapshot_complete {
            for source in owners.names_owned_by(physical_unique_name) {
                if !Header::is_valid_well_known_name(source) {
                    continue;
                }
                let visible = router
                    .and_then(|router| router.visible_alias_for(backend, source))
                    .unwrap_or(source);
                if !visible_well_known_names.iter().any(|name| name == visible) {
                    visible_well_known_names.push(visible.to_owned());
                }
            }
        }
        Some(Self {
            backend: backend.to_owned(),
            physical_unique_name: physical_unique_name.to_owned(),
            visible_unique_name: visible_unique_name.to_owned(),
            visible_well_known_names,
            owner_snapshot_complete,
        })
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn physical_unique_name(&self) -> &str {
        &self.physical_unique_name
    }

    pub fn visible_unique_name(&self) -> &str {
        &self.visible_unique_name
    }

    pub fn visible_well_known_names(&self) -> &[String] {
        &self.visible_well_known_names
    }

    pub fn owner_snapshot_complete(&self) -> bool {
        self.owner_snapshot_complete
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

    pub(super) fn member(&self) -> &str {
        &self.member
    }

    pub(super) fn input_signature(&self) -> &str {
        &self.input_signature
    }

    pub(super) fn first_string(&self) -> Option<&str> {
        self.first_string.as_deref()
    }
}
