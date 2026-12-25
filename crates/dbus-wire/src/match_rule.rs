use std::{collections::BTreeMap, str::from_utf8};

use crate::{Header, MessageKind};

pub const MAX_MATCH_RULE_BYTES: usize = 1024;

type ArgumentValues = BTreeMap<u8, String>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MatchRuleError {
    Empty,
    TooLong,
    InvalidSyntax,
    DuplicateKey,
    UnknownKey,
    InvalidValue,
    InvalidArgumentIndex,
    ConflictingPathKeys,
    EavesdropNotAllowed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchArgument<'a> {
    String(&'a str),
    ObjectPath(&'a str),
}

#[derive(Clone, Copy)]
pub struct MatchMessage<'a> {
    pub header: &'a Header,
    pub arguments: &'a [(u8, MatchArgument<'a>)],
}

#[derive(Clone, Debug)]
pub struct MatchRule {
    kind: Option<MessageKind>,
    sender: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    path: Option<String>,
    path_namespace: Option<String>,
    destination: Option<String>,
    arguments: ArgumentValues,
    argument_paths: ArgumentValues,
    arg0_namespace: Option<String>,
    eavesdrop_seen: bool,
}

struct RulePair {
    key: String,
    value: String,
}

struct MatchRuleParser<'a> {
    input: &'a [u8],
    position: usize,
}

impl PartialEq for MatchRule {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.sender == other.sender
            && self.interface == other.interface
            && self.member == other.member
            && self.path == other.path
            && self.path_namespace == other.path_namespace
            && self.destination == other.destination
            && self.arguments == other.arguments
            && self.argument_paths == other.argument_paths
            && self.arg0_namespace == other.arg0_namespace
    }
}

impl Eq for MatchRule {}

impl MatchRule {
    pub fn parse(input: &str) -> Result<Self, MatchRuleError> {
        if input.len() > MAX_MATCH_RULE_BYTES {
            return Err(MatchRuleError::TooLong);
        }
        MatchRuleParser::new(input).parse()
    }

    pub fn matches(&self, message: MatchMessage<'_>) -> bool {
        self.matches_with_sender_names(message, &[])
    }

    pub fn matches_with_sender_names(
        &self,
        message: MatchMessage<'_>,
        sender_names: &[&str],
    ) -> bool {
        let header = message.header;
        self.kind.is_none_or(|kind| kind == header.kind())
            && self.sender.as_deref().is_none_or(|sender| {
                header.sender() == Some(sender)
                    || sender_names.contains(&sender)
            })
            && option_matches(self.interface.as_deref(), header.interface())
            && option_matches(self.member.as_deref(), header.member())
            && option_matches(self.path.as_deref(), header.path())
            && self.path_namespace.as_deref().is_none_or(|namespace| {
                header
                    .path()
                    .is_some_and(|path| path_namespace_matches(namespace, path))
            })
            && option_matches(self.destination.as_deref(), header.destination())
            && self.arguments.iter().all(|(index, value)| {
                argument_at(message.arguments, *index)
                    .is_some_and(|argument| matches!(argument, MatchArgument::String(actual) if actual == value))
            })
            && self.argument_paths.iter().all(|(index, value)| {
                argument_at(message.arguments, *index)
                    .is_some_and(|argument| match argument {
                        MatchArgument::String(actual) | MatchArgument::ObjectPath(actual) => {
                            argument_path_matches(value, actual)
                        }
                    })
            })
            && self.arg0_namespace.as_deref().is_none_or(|namespace| {
                argument_at(message.arguments, 0).is_some_and(|argument| {
                    matches!(argument, MatchArgument::String(actual) if dotted_namespace_matches(namespace, actual))
                })
            })
    }

    pub fn rewrite_alias_names(&mut self, mut rewrite: impl FnMut(&str) -> Option<String>) {
        if let Some(sender) = self.sender.as_deref().and_then(&mut rewrite) {
            self.sender = Some(sender);
        }
        if let Some(destination) = self.destination.as_deref().and_then(&mut rewrite) {
            self.destination = Some(destination);
        }
        if let Some(argument) = self.arguments.get_mut(&0)
            && let Some(rewritten) = rewrite(argument)
        {
            *argument = rewritten;
        }
    }

    pub fn to_wire_string(&self) -> String {
        let mut pairs = Vec::new();
        if let Some(kind) = self.kind {
            let value = match kind {
                MessageKind::MethodCall => "method_call",
                MessageKind::MethodReturn => "method_return",
                MessageKind::Error => "error",
                MessageKind::Signal => "signal",
                MessageKind::Unknown(_) => "unknown",
            };
            pairs.push(("type".to_owned(), value.to_owned()));
        }
        append_optional_pair(&mut pairs, "sender", self.sender.as_deref());
        append_optional_pair(&mut pairs, "interface", self.interface.as_deref());
        append_optional_pair(&mut pairs, "member", self.member.as_deref());
        append_optional_pair(&mut pairs, "path", self.path.as_deref());
        append_optional_pair(&mut pairs, "path_namespace", self.path_namespace.as_deref());
        append_optional_pair(&mut pairs, "destination", self.destination.as_deref());
        for (index, value) in &self.arguments {
            pairs.push((format!("arg{index}"), value.clone()));
        }
        for (index, value) in &self.argument_paths {
            pairs.push((format!("arg{index}path"), value.clone()));
        }
        append_optional_pair(&mut pairs, "arg0namespace", self.arg0_namespace.as_deref());
        pairs
            .into_iter()
            .map(|(key, value)| format!("{key}={}", serialize_value(&value)))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn apply(&mut self, pair: RulePair) -> Result<(), MatchRuleError> {
        match pair.key.as_str() {
            "type" => {
                let kind = match pair.value.as_str() {
                    "method_call" => MessageKind::MethodCall,
                    "method_return" => MessageKind::MethodReturn,
                    "error" => MessageKind::Error,
                    "signal" => MessageKind::Signal,
                    _ => return Err(MatchRuleError::InvalidValue),
                };
                set_once(&mut self.kind, kind)
            }
            "sender" => {
                if !valid_bus_name(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.sender, pair.value)
            }
            "interface" => {
                if !valid_dotted_identifier(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.interface, pair.value)
            }
            "member" => {
                if !valid_identifier(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.member, pair.value)
            }
            "path" => {
                if !valid_object_path(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.path, pair.value)
            }
            "path_namespace" => {
                if !valid_object_path(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.path_namespace, pair.value)
            }
            "destination" => {
                if !valid_bus_name(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.destination, pair.value)
            }
            "arg0namespace" => {
                if !valid_bus_namespace(&pair.value) {
                    return Err(MatchRuleError::InvalidValue);
                }
                set_once(&mut self.arg0_namespace, pair.value)
            }
            "eavesdrop" => self.apply_eavesdrop(&pair.value),
            key => self.apply_argument(key, pair.value),
        }
    }

    fn apply_argument(&mut self, key: &str, value: String) -> Result<(), MatchRuleError> {
        if let Some(index) = key
            .strip_prefix("arg")
            .and_then(|suffix| suffix.strip_suffix("path"))
        {
            let index = parse_argument_index(index)?;
            if self.argument_paths.insert(index, value).is_some() {
                return Err(MatchRuleError::DuplicateKey);
            }
            return Ok(());
        }
        if let Some(index) = key.strip_prefix("arg") {
            let index = parse_argument_index(index)?;
            if self.arguments.insert(index, value).is_some() {
                return Err(MatchRuleError::DuplicateKey);
            }
            return Ok(());
        }
        Err(MatchRuleError::UnknownKey)
    }

    fn apply_eavesdrop(&mut self, value: &str) -> Result<(), MatchRuleError> {
        if self.eavesdrop_seen {
            return Err(MatchRuleError::DuplicateKey);
        }
        self.eavesdrop_seen = true;
        match value {
            "false" => Ok(()),
            "true" => Err(MatchRuleError::EavesdropNotAllowed),
            _ => Err(MatchRuleError::InvalidValue),
        }
    }
}

impl<'a> MatchRuleParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            position: 0,
        }
    }

    fn parse(mut self) -> Result<MatchRule, MatchRuleError> {
        let mut rule = MatchRule {
            kind: None,
            sender: None,
            interface: None,
            member: None,
            path: None,
            path_namespace: None,
            destination: None,
            arguments: ArgumentValues::new(),
            argument_paths: ArgumentValues::new(),
            arg0_namespace: None,
            eavesdrop_seen: false,
        };
        while self.position < self.input.len() {
            let pair = self.parse_pair()?;
            rule.apply(pair)?;
            if self.position == self.input.len() {
                break;
            }
            if self.input[self.position] != b',' {
                return Err(MatchRuleError::InvalidSyntax);
            }
            self.position += 1;
            if self.position == self.input.len() {
                return Err(MatchRuleError::InvalidSyntax);
            }
        }
        if rule.path.is_some() && rule.path_namespace.is_some() {
            return Err(MatchRuleError::ConflictingPathKeys);
        }
        Ok(rule)
    }

    fn parse_pair(&mut self) -> Result<RulePair, MatchRuleError> {
        self.skip_pair_whitespace();
        let key_start = self.position;
        while self
            .input
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.position += 1;
        }
        if self.position == key_start || self.input.get(self.position) != Some(&b'=') {
            return Err(MatchRuleError::InvalidSyntax);
        }
        let key = from_utf8(&self.input[key_start..self.position])
            .map_err(|_| MatchRuleError::InvalidSyntax)?
            .to_owned();
        self.position += 1;
        let value = self.parse_value()?;
        Ok(RulePair { key, value })
    }

    fn parse_value(&mut self) -> Result<String, MatchRuleError> {
        let mut value = Vec::new();
        let mut quoted = false;
        let mut started = false;
        while let Some(byte) = self.input.get(self.position).copied() {
            if quoted {
                if byte == b'\'' {
                    quoted = false;
                } else {
                    value.push(byte);
                }
                self.position += 1;
                continue;
            }
            match byte {
                b',' => break,
                b'\'' => {
                    quoted = true;
                    started = true;
                    self.position += 1;
                }
                b'\\' if self.input.get(self.position + 1) == Some(&b'\'') => {
                    value.push(b'\'');
                    started = true;
                    self.position += 2;
                }
                b'\\' => {
                    value.push(byte);
                    started = true;
                    self.position += 1;
                }
                _ => {
                    value.push(byte);
                    started = true;
                    self.position += 1;
                }
            }
        }
        if quoted || !started {
            return Err(MatchRuleError::InvalidSyntax);
        }
        String::from_utf8(value).map_err(|_| MatchRuleError::InvalidValue)
    }

    fn skip_pair_whitespace(&mut self) {
        while self
            .input
            .get(self.position)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            self.position += 1;
        }
    }
}

fn append_optional_pair(pairs: &mut Vec<(String, String)>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        pairs.push((key.to_owned(), value.to_owned()));
    }
}

fn serialize_value(value: &str) -> String {
    let mut serialized = String::from("'");
    for character in value.chars() {
        if character == '\'' {
            serialized.push_str("'\\''");
        } else {
            serialized.push(character);
        }
    }
    serialized.push('\'');
    serialized
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), MatchRuleError> {
    if slot.replace(value).is_some() {
        Err(MatchRuleError::DuplicateKey)
    } else {
        Ok(())
    }
}

fn parse_argument_index(value: &str) -> Result<u8, MatchRuleError> {
    let index = value
        .parse::<u8>()
        .map_err(|_| MatchRuleError::InvalidArgumentIndex)?;
    if index > 63 {
        return Err(MatchRuleError::InvalidArgumentIndex);
    }
    Ok(index)
}

fn argument_at<'a>(
    arguments: &'a [(u8, MatchArgument<'a>)],
    index: u8,
) -> Option<MatchArgument<'a>> {
    arguments
        .iter()
        .find_map(|(candidate, value)| (*candidate == index).then_some(*value))
}

fn option_matches(expected: Option<&str>, actual: Option<&str>) -> bool {
    expected.is_none_or(|value| actual == Some(value))
}

fn path_namespace_matches(namespace: &str, path: &str) -> bool {
    path == namespace
        || (namespace == "/" && path.starts_with('/'))
        || path
            .strip_prefix(namespace)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn dotted_namespace_matches(namespace: &str, value: &str) -> bool {
    (valid_bus_name(value) || valid_dotted_identifier(value))
        && (value == namespace
            || value
                .strip_prefix(namespace)
                .and_then(|suffix| suffix.strip_prefix('.'))
                .is_some_and(|suffix| {
                    !suffix.is_empty() && !suffix.starts_with('.') && !suffix.ends_with('.')
                }))
}

fn argument_path_matches(pattern: &str, value: &str) -> bool {
    pattern == value
        || (pattern.ends_with('/') && value.starts_with(pattern))
        || (value.ends_with('/') && pattern.starts_with(value))
}

fn valid_object_path(value: &str) -> bool {
    if value == "/" {
        return true;
    }
    value.starts_with('/')
        && !value.ends_with('/')
        && value[1..].split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_dotted_identifier(value: &str) -> bool {
    value.len() <= 255 && value.split('.').count() >= 2 && value.split('.').all(valid_identifier)
}

fn valid_bus_namespace(value: &str) -> bool {
    value.len() <= 255
        && !value.is_empty()
        && value.split('.').all(|part| {
            let mut bytes = part.bytes();
            matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        })
}

fn valid_bus_name(value: &str) -> bool {
    Header::is_valid_bus_name(value)
}

#[cfg(test)]
mod tests {
    use crate::{ByteOrder, Frame, MatchArgument, MatchMessage, MessageBuilder, MessageKind};

    use super::{MAX_MATCH_RULE_BYTES, MatchRule, MatchRuleError};

    fn path_rule_matches(rule: &str, value: &str, is_object_path: bool) -> bool {
        let body = MessageBuilder::encode_string(value, ByteOrder::Little).unwrap();
        let bytes = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/")
            .interface("org.example.Test")
            .member("Changed")
            .signature("s")
            .body(body)
            .build()
            .unwrap();
        let frame = Frame::parse(bytes, 1024).unwrap();
        let argument = if is_object_path {
            MatchArgument::ObjectPath(value)
        } else {
            MatchArgument::String(value)
        };
        MatchRule::parse(rule).unwrap().matches(MatchMessage {
            header: frame.header(),
            arguments: &[(0, argument)],
        })
    }

    fn namespace_rule_matches(value: &str) -> bool {
        let body = MessageBuilder::encode_string(value, ByteOrder::Little).unwrap();
        let bytes = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/")
            .interface("org.example.Test")
            .member("Changed")
            .signature("s")
            .body(body)
            .build()
            .unwrap();
        let frame = Frame::parse(bytes, 1024).unwrap();
        MatchRule::parse("arg0namespace='org.example'")
            .unwrap()
            .matches(MatchMessage {
                header: frame.header(),
                arguments: &[(0, MatchArgument::String(value))],
            })
    }

    #[test]
    fn parses_dbus_quoted_and_unquoted_escapes() {
        assert!(MatchRule::parse("arg0='a\\b'").is_ok());
        assert!(MatchRule::parse("arg0=a\\'b").is_ok());
        assert!(MatchRule::parse("arg0='a',arg1=b").is_ok());
        assert_eq!(
            MatchRule::parse("arg0='a\\'b'"),
            Err(MatchRuleError::InvalidSyntax)
        );
        assert_eq!(
            MatchRule::parse("arg0='unterminated"),
            Err(MatchRuleError::InvalidSyntax)
        );
    }

    #[test]
    fn parses_chromium_style_separator_whitespace_and_normalizes_it() {
        let canonical = "type='signal',sender='org.freedesktop.portal.Desktop',interface='org.freedesktop.portal.Request',path='/org/freedesktop/portal/desktop/request/1_42306/8656E50ACE7460B02AB708F448698F99'";
        let expected = MatchRule::parse(canonical).unwrap();
        let variants = [
            canonical,
            " type='signal', sender='org.freedesktop.portal.Desktop', interface='org.freedesktop.portal.Request', path='/org/freedesktop/portal/desktop/request/1_42306/8656E50ACE7460B02AB708F448698F99'",
            "\ttype='signal',  sender='org.freedesktop.portal.Desktop',\tinterface='org.freedesktop.portal.Request', \tpath='/org/freedesktop/portal/desktop/request/1_42306/8656E50ACE7460B02AB708F448698F99'",
        ];

        for variant in variants {
            let parsed = MatchRule::parse(variant).unwrap();
            assert_eq!(parsed, expected, "{variant:?}");
            assert_eq!(parsed.to_wire_string(), canonical);
        }
    }

    #[test]
    fn preserves_value_whitespace_and_rejects_malformed_separators() {
        let rule = MatchRule::parse("arg0=' before ', \targ1=' after '").unwrap();
        assert_eq!(rule.to_wire_string(), "arg0=' before ',arg1=' after '");
        assert_ne!(
            rule,
            MatchRule::parse("arg0='before',arg1='after'").unwrap()
        );

        for invalid in [
            " ",
            "\t",
            "type='signal',",
            "type='signal', ",
            "type='signal',\t",
            "type='signal',,member='Changed'",
            "type='signal', ,member='Changed'",
        ] {
            assert_eq!(
                MatchRule::parse(invalid),
                Err(MatchRuleError::InvalidSyntax),
                "{invalid:?}"
            );
        }
        assert_eq!(
            MatchRule::parse("type='signal' "),
            Err(MatchRuleError::InvalidValue)
        );
    }

    #[test]
    fn validates_match_rule_keys_eavesdrop_and_duplicates() {
        assert!(MatchRule::parse("eavesdrop='false',type='signal'").is_ok());
        assert_eq!(
            MatchRule::parse("eavesdrop='true'"),
            Err(MatchRuleError::EavesdropNotAllowed)
        );
        assert_eq!(
            MatchRule::parse("member='Changed',member='Other'"),
            Err(MatchRuleError::DuplicateKey)
        );
        assert_eq!(
            MatchRule::parse("path='/a',path_namespace='/a/b'"),
            Err(MatchRuleError::ConflictingPathKeys)
        );
        assert_eq!(
            MatchRule::parse("arg64='value'"),
            Err(MatchRuleError::InvalidArgumentIndex)
        );
    }

    #[test]
    fn empty_match_rule_matches_every_message() {
        let frame = Frame::parse(
            MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
                .path("/")
                .interface("org.example.Test")
                .member("Changed")
                .build()
                .unwrap(),
            1024,
        )
        .unwrap();
        let rule = MatchRule::parse("").unwrap();

        assert!(rule.matches(MatchMessage {
            header: frame.header(),
            arguments: &[],
        }));
        assert_eq!(rule.to_wire_string(), "");
    }

    #[test]
    fn enforces_the_dbus_match_rule_byte_limit_before_parsing() {
        let prefix = "arg0='";
        let suffix = "'";
        let value_bytes = MAX_MATCH_RULE_BYTES - prefix.len() - suffix.len();
        let at_limit = format!("{prefix}{}{suffix}", "a".repeat(value_bytes));
        assert_eq!(at_limit.len(), MAX_MATCH_RULE_BYTES);
        assert!(MatchRule::parse(&at_limit).is_ok());

        let over_limit = format!("{prefix}{}{suffix}", "a".repeat(value_bytes + 1));
        assert_eq!(MatchRule::parse(&over_limit), Err(MatchRuleError::TooLong));

        let over_limit_with_boundary_whitespace = format!(" {at_limit}");
        assert_eq!(
            MatchRule::parse(&over_limit_with_boundary_whitespace),
            Err(MatchRuleError::TooLong)
        );
    }

    #[test]
    fn rewrites_alias_names_and_serializes_the_complete_match_rule() {
        let mut rule = MatchRule::parse(
            "type='signal',sender='org.example.Visible',arg0='can'\\''t',arg2path='/objects'",
        )
        .unwrap();
        rule.rewrite_alias_names(|name| {
            (name == "org.example.Visible").then(|| "org.example.Service".to_owned())
        });
        let serialized = rule.to_wire_string();
        assert_eq!(
            serialized,
            "type='signal',sender='org.example.Service',arg0='can'\\''t',arg2path='/objects'"
        );
        assert_eq!(MatchRule::parse(&serialized).unwrap(), rule);
    }

    #[test]
    fn rewrites_alias_name_in_first_string_argument() {
        let mut rule = MatchRule::parse(
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example.Visible'",
        )
        .unwrap();
        rule.rewrite_alias_names(|name| {
            (name == "org.example.Visible").then(|| "org.example.Source".to_owned())
        });

        assert_eq!(
            rule.to_wire_string(),
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.example.Source'"
        );
    }

    #[test]
    fn parses_and_serializes_commas_backslashes_and_apostrophes_without_changing_values() {
        let rule = MatchRule::parse("arg0='a,b',arg1='a\\b',arg2=\\'").unwrap();
        let serialized = rule.to_wire_string();
        assert_eq!(MatchRule::parse(&serialized).unwrap(), rule);
        assert_eq!(serialized, r"arg0='a,b',arg1='a\b',arg2=''\'''");
    }

    #[test]
    fn argument_path_matching_covers_ancestor_prefixes_and_descendants() {
        for is_object_path in [false, true] {
            for value in ["/", "/aa/", "/aa/bb/", "/aa/bb/cc/", "/aa/bb/cc"] {
                assert!(
                    path_rule_matches("arg0path='/aa/bb/'", value, is_object_path),
                    "{value}"
                );
            }
            for value in ["/aa", "/aa/b", "/aa/bb"] {
                assert!(
                    !path_rule_matches("arg0path='/aa/bb/'", value, is_object_path),
                    "{value}"
                );
            }
        }
    }

    #[test]
    fn argument_path_matching_requires_a_slash_terminated_prefix() {
        for is_object_path in [false, true] {
            assert!(path_rule_matches(
                "arg0path='/aa/bb'",
                "/aa/bb",
                is_object_path
            ));
            assert!(!path_rule_matches(
                "arg0path='/aa/bb'",
                "/aa/bb/cc",
                is_object_path
            ));
            assert!(!path_rule_matches(
                "arg0path='/aa/bb/'",
                "/aa/bb",
                is_object_path
            ));
            assert!(path_rule_matches(
                "arg0path='/aa/bb/cc'",
                "/aa/bb/",
                is_object_path
            ));
        }
    }

    #[test]
    fn arg0namespace_matches_only_valid_bus_or_interface_names() {
        for value in [
            "org.example",
            "org.example.Service",
            "org.example.Interface",
            "org.example.foo-bar",
        ] {
            assert!(namespace_rule_matches(value), "{value}");
        }
        for value in [
            "org.examplex.Service",
            "org.example.foo..bar",
            "org.example.foo.",
            "org.example.foo/bar",
        ] {
            assert!(!namespace_rule_matches(value), "{value}");
        }
        let oversized_interface = format!("org.example.{}", "a".repeat(250));
        assert!(!namespace_rule_matches(&oversized_interface));
        assert_eq!(
            MatchRule::parse(&format!("arg0namespace='{}'", "a".repeat(256))),
            Err(MatchRuleError::InvalidValue)
        );
    }
}
