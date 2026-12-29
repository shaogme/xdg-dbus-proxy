use proxy_policy::{
    AccessLevel, ActivationRule, BodyPredicate, BroadcastRule, ClientBroadcastSignalRule,
    ClientDestinationSelector, InboundRule, MessageRule, NamePattern, NamePatternKind, PathPattern,
    PathPatternKind, PeerMessageRule, Policy, PolicyNameSelector, PredicateValue,
};
use serde::{Deserialize, Deserializer};
use serde_json::{Number, Value};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NamePatternKindFile {
    Exact,
    Namespace,
    PidId,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PolicyNameSelectorFile {
    Exact { base: String },
    Namespace { base: String },
    PidId { base: String },
    Unique,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ClientDestinationSelectorFile {
    Exact { base: String },
    Namespace { base: String },
    PidId { base: String },
    Unique,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PathPatternKindFile {
    Exact,
    Namespace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamePatternFile {
    kind: NamePatternKindFile,
    base: String,
}

#[derive(Default)]
enum ActivationBackendFile {
    #[default]
    Omitted,
    Null,
    Name(String),
}

impl<'de> Deserialize<'de> for ActivationBackendFile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer).map(|backend| match backend {
            Some(name) => Self::Name(name),
            None => Self::Null,
        })
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActivationSelectorFile {
    Exact {
        base: String,
        #[serde(default)]
        backend: ActivationBackendFile,
    },
    Namespace {
        base: String,
        #[serde(default)]
        backend: ActivationBackendFile,
    },
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationFile {
    #[serde(default)]
    start: Vec<ActivationSelectorFile>,
    #[serde(default)]
    list: Vec<ActivationSelectorFile>,
}

struct ActivationSelectorParts {
    kind: NamePatternKind,
    base: String,
    backend: ActivationBackendFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathPatternFile {
    kind: PathPatternKindFile,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeFile {
    min: i128,
    max: i128,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum BodyPredicateFile {
    Equals {
        index: u16,
        signature: char,
        equals: Value,
    },
    Range {
        index: u16,
        signature: char,
        range: RangeFile,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallRuleFile {
    name: PolicyNameSelectorFile,
    path: Option<PathPatternFile>,
    interface: Option<String>,
    member: Option<String>,
    return_signature: Option<String>,
    #[serde(default)]
    arguments: Vec<BodyPredicateFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BroadcastRuleFile {
    name: PolicyNameSelectorFile,
    path: Option<PathPatternFile>,
    interface: Option<String>,
    member: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientBroadcastSignalRuleFile {
    path: Option<PathPatternFile>,
    interface: String,
    member: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboundRuleFile {
    sender: PolicyNameSelectorFile,
    destination: ClientDestinationSelectorFile,
    path: Option<PathPatternFile>,
    interface: String,
    member: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerMessageRuleFile {
    sender: PolicyNameSelectorFile,
    destination: ClientDestinationSelectorFile,
    path: Option<PathPatternFile>,
    interface: String,
    member: String,
    signature: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendInboundFile {
    #[serde(default)]
    method_calls: Vec<InboundRuleFile>,
    #[serde(default)]
    unicast_signals: Vec<InboundRuleFile>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerInboundFile {
    #[serde(default)]
    method_calls: Vec<PeerMessageRuleFile>,
    #[serde(default)]
    unicast_signals: Vec<PeerMessageRuleFile>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboundFile {
    #[serde(default)]
    backend: BackendInboundFile,
    #[serde(default)]
    peer: PeerInboundFile,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyFile {
    #[serde(default)]
    see: Vec<PolicyNameSelectorFile>,
    #[serde(default)]
    talk: Vec<PolicyNameSelectorFile>,
    #[serde(default)]
    own: Vec<NamePatternFile>,
    activation: Option<ActivationFile>,
    #[serde(default)]
    client_calls: Vec<CallRuleFile>,
    #[serde(default)]
    client_broadcast_signals: Vec<ClientBroadcastSignalRuleFile>,
    #[serde(default)]
    backend_broadcast_signals: Vec<BroadcastRuleFile>,
    #[serde(default)]
    inbound: InboundFile,
}

pub(super) struct PolicyConfig;

impl PolicyConfig {
    pub(super) fn convert(policy: PolicyFile) -> Result<Policy, String> {
        let mut result = Policy::new();
        for selector in policy.see {
            result
                .add_access(AccessLevel::See, convert_policy_name_selector(selector)?)
                .map_err(|error| format!("invalid SEE selector: {error:?}"))?;
        }
        for selector in policy.talk {
            result
                .add_access(AccessLevel::Talk, convert_policy_name_selector(selector)?)
                .map_err(|error| format!("invalid TALK selector: {error:?}"))?;
        }
        for pattern in policy.own {
            result
                .add_own(convert_name_pattern(pattern)?)
                .map_err(|error| format!("invalid OWN selector: {error:?}"))?;
        }
        if let Some(activation) = policy.activation {
            for selector in activation.start {
                result.add_activation_start(convert_activation_selector(selector)?);
            }
            for selector in activation.list {
                result.add_activation_list(convert_activation_selector(selector)?);
            }
        }
        for call in policy.client_calls {
            result.add_client_call_rule(convert_call_rule(call)?);
        }
        for signal in policy.client_broadcast_signals {
            result.add_client_broadcast_signal_rule(convert_client_broadcast_signal_rule(signal)?);
        }
        for broadcast in policy.backend_broadcast_signals {
            let rule = MessageRule::new(
                convert_policy_name_selector(broadcast.name)?,
                broadcast.path.map(convert_path_pattern).transpose()?,
                broadcast.interface,
                broadcast.member,
            )
            .map_err(|error| format!("invalid backend broadcast signal rule: {error:?}"))?;
            result.add_backend_broadcast_signal_rule(BroadcastRule::new(rule));
        }
        for callback in policy.inbound.backend.method_calls {
            result.add_backend_method_call_rule(convert_inbound_rule(callback)?);
        }
        for signal in policy.inbound.backend.unicast_signals {
            result.add_backend_unicast_signal_rule(convert_inbound_rule(signal)?);
        }
        for call in policy.inbound.peer.method_calls {
            result.add_peer_method_call_rule(convert_peer_message_rule(call)?);
        }
        for signal in policy.inbound.peer.unicast_signals {
            result.add_peer_unicast_signal_rule(convert_peer_message_rule(signal)?);
        }
        Ok(result)
    }
}

fn convert_activation_selector(selector: ActivationSelectorFile) -> Result<ActivationRule, String> {
    let parts = match selector {
        ActivationSelectorFile::Exact { base, backend } => ActivationSelectorParts {
            kind: NamePatternKind::Exact,
            base,
            backend,
        },
        ActivationSelectorFile::Namespace { base, backend } => ActivationSelectorParts {
            kind: NamePatternKind::Namespace,
            base,
            backend,
        },
    };
    let backend = match parts.backend {
        ActivationBackendFile::Omitted => None,
        ActivationBackendFile::Null => {
            return Err(String::from(
                "activation selector backend must be omitted or a string; null is not allowed",
            ));
        }
        ActivationBackendFile::Name(name) => Some(name),
    };
    let pattern = NamePattern::new(parts.kind, parts.base)
        .map_err(|error| format!("invalid activation selector: {error:?}"))?;
    ActivationRule::new(pattern, backend)
        .map_err(|error| format!("invalid activation selector: {error:?}"))
}

fn convert_inbound_rule(rule: InboundRuleFile) -> Result<InboundRule, String> {
    let destination = convert_client_destination_selector(rule.destination)?;
    InboundRule::new(
        convert_policy_name_selector(rule.sender)?,
        destination,
        rule.path.map(convert_path_pattern).transpose()?,
        rule.interface,
        rule.member,
    )
    .map_err(|error| format!("invalid inbound rule: {error:?}"))
}

fn convert_peer_message_rule(rule: PeerMessageRuleFile) -> Result<PeerMessageRule, String> {
    let PeerMessageRuleFile {
        sender,
        destination,
        path,
        interface,
        member,
        signature,
    } = rule;
    PeerMessageRule::new(
        convert_policy_name_selector(sender)?,
        convert_client_destination_selector(destination)?,
        path.map(convert_path_pattern).transpose()?,
        interface,
        member,
    )
    .and_then(|rule| rule.with_signature(signature))
    .map_err(|error| format!("invalid peer message rule: {error:?}"))
}

fn convert_client_destination_selector(
    selector: ClientDestinationSelectorFile,
) -> Result<ClientDestinationSelector, String> {
    Ok(match selector {
        ClientDestinationSelectorFile::Exact { base } => {
            convert_client_destination_pattern(NamePatternKind::Exact, base)?
        }
        ClientDestinationSelectorFile::Namespace { base } => {
            convert_client_destination_pattern(NamePatternKind::Namespace, base)?
        }
        ClientDestinationSelectorFile::PidId { base } => {
            convert_client_destination_pattern(NamePatternKind::PidId, base)?
        }
        ClientDestinationSelectorFile::Unique => ClientDestinationSelector::Unique,
    })
}

fn convert_client_broadcast_signal_rule(
    rule: ClientBroadcastSignalRuleFile,
) -> Result<ClientBroadcastSignalRule, String> {
    ClientBroadcastSignalRule::new(
        rule.path.map(convert_path_pattern).transpose()?,
        rule.interface,
        rule.member,
    )
    .map_err(|error| format!("invalid client broadcast signal rule: {error:?}"))
}

fn convert_client_destination_pattern(
    kind: NamePatternKind,
    base: String,
) -> Result<ClientDestinationSelector, String> {
    NamePattern::new(kind, base)
        .map(ClientDestinationSelector::WellKnown)
        .map_err(|error| format!("invalid destination pattern: {error:?}"))
}

fn convert_call_rule(call: CallRuleFile) -> Result<MessageRule, String> {
    let rule = MessageRule::new(
        convert_policy_name_selector(call.name)?,
        call.path.map(convert_path_pattern).transpose()?,
        call.interface,
        call.member,
    )
    .map_err(|error| format!("invalid call rule: {error:?}"))?;
    let arguments = call
        .arguments
        .into_iter()
        .map(convert_body_predicate)
        .collect::<Result<Vec<_>, _>>()?;
    rule.with_arguments(arguments, call.return_signature)
        .map_err(|error| format!("invalid call rule: {error:?}"))
}

fn convert_body_predicate(predicate: BodyPredicateFile) -> Result<BodyPredicate, String> {
    match predicate {
        BodyPredicateFile::Equals {
            index,
            signature,
            equals,
        } => {
            let index = convert_body_predicate_index(index)?;
            let value = match (signature, equals) {
                ('s' | 'o' | 'g', Value::String(value)) => PredicateValue::String(value),
                ('b', Value::Bool(value)) => PredicateValue::Boolean(value),
                ('y' | 'n' | 'q' | 'i' | 'u' | 'x' | 't', Value::Number(value)) => {
                    let integer = number_to_i128(&value)
                        .ok_or_else(|| "body predicate integer is out of range".to_owned())?;
                    PredicateValue::Integer(integer)
                }
                _ => return Err("body predicate value does not match its signature".to_owned()),
            };
            BodyPredicate::equals(index, signature, value)
                .map_err(|error| format!("invalid body predicate: {error:?}"))
        }
        BodyPredicateFile::Range {
            index,
            signature,
            range,
        } => {
            let index = convert_body_predicate_index(index)?;
            BodyPredicate::range(index, signature, range.min, range.max)
                .map_err(|error| format!("invalid body predicate range: {error:?}"))
        }
    }
}

fn convert_body_predicate_index(index: u16) -> Result<u8, String> {
    if index > 254 {
        return Err("body predicate index must be between 0 and 254".to_owned());
    }
    u8::try_from(index).map_err(|_| "body predicate index must be between 0 and 254".to_owned())
}

fn convert_name_pattern(pattern: NamePatternFile) -> Result<NamePattern, String> {
    let kind = match pattern.kind {
        NamePatternKindFile::Exact => NamePatternKind::Exact,
        NamePatternKindFile::Namespace => NamePatternKind::Namespace,
        NamePatternKindFile::PidId => NamePatternKind::PidId,
    };
    NamePattern::new(kind, pattern.base).map_err(|error| format!("invalid name pattern: {error:?}"))
}

fn convert_policy_name_selector(
    selector: PolicyNameSelectorFile,
) -> Result<PolicyNameSelector, String> {
    match selector {
        PolicyNameSelectorFile::Exact { base } => {
            convert_selector_pattern(NamePatternKind::Exact, base)
        }
        PolicyNameSelectorFile::Namespace { base } => {
            convert_selector_pattern(NamePatternKind::Namespace, base)
        }
        PolicyNameSelectorFile::PidId { base } => {
            convert_selector_pattern(NamePatternKind::PidId, base)
        }
        PolicyNameSelectorFile::Unique => Ok(PolicyNameSelector::Unique),
    }
}

fn convert_selector_pattern(
    kind: NamePatternKind,
    base: String,
) -> Result<PolicyNameSelector, String> {
    NamePattern::new(kind, base)
        .map(PolicyNameSelector::WellKnown)
        .map_err(|error| format!("invalid name pattern: {error:?}"))
}

fn convert_path_pattern(pattern: PathPatternFile) -> Result<PathPattern, String> {
    let kind = match pattern.kind {
        PathPatternKindFile::Exact => PathPatternKind::Exact,
        PathPatternKindFile::Namespace => PathPatternKind::Namespace,
    };
    PathPattern::new(kind, pattern.value)
        .map_err(|error| format!("invalid path pattern: {error:?}"))
}

fn number_to_i128(value: &Number) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}
