use dbus_wire::{Header, MatchRule};

use super::PolicyError;

const MAX_IDENTIFIER_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AccessLevel {
    See,
    Talk,
    Own,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementDecision {
    Forward { output_signature: &'static str },
    SyntheticNameNotFound,
    SyntheticNameHasNoOwner,
    Deny,
    InvalidRequest,
    InvalidMatchRule,
}

#[derive(Clone, Debug)]
pub(super) struct RegisteredMatch {
    pub(super) rule: MatchRule,
}

#[derive(Clone, Copy)]
pub(super) struct NamedAuthorization {
    pub(super) input_signature: &'static str,
    pub(super) output_signature: &'static str,
    pub(super) required_level: AccessLevel,
    pub(super) hidden_decision: ManagementDecision,
}

pub(super) struct RuleValidation;

impl RuleValidation {
    pub(super) fn has_signature(input_signature: &str, signature: &str) -> bool {
        input_signature == signature
    }

    pub(super) fn forward(output_signature: &'static str) -> ManagementDecision {
        ManagementDecision::Forward { output_signature }
    }

    pub(super) fn max_level(
        left: Option<AccessLevel>,
        right: Option<AccessLevel>,
    ) -> Option<AccessLevel> {
        left.into_iter().chain(right).max()
    }

    pub(super) fn is_unique_name(name: &str) -> bool {
        Header::is_valid_unique_name(name)
    }

    pub(super) fn valid_unique_name(name: &str) -> bool {
        Header::is_valid_unique_name(name)
    }

    pub(super) fn valid_bus_name(name: &str) -> bool {
        Header::is_valid_bus_name(name)
    }

    pub(super) fn optional_text_matches(expected: Option<&str>, actual: Option<&str>) -> bool {
        expected.is_none_or(|value| actual == Some(value))
    }

    pub(super) fn parse_legacy_method(
        value: &str,
    ) -> Result<(Option<String>, Option<String>), PolicyError> {
        if value.is_empty() || value == "*" {
            return Ok((None, None));
        }
        if let Some(interface) = value.strip_suffix(".*") {
            if Self::valid_dotted_identifier(interface) {
                return Ok((Some(interface.to_owned()), None));
            }
            return Err(PolicyError::InvalidLegacyRule);
        }
        let Some((interface, member)) = value.rsplit_once('.') else {
            return Err(PolicyError::InvalidLegacyRule);
        };
        if Self::valid_dotted_identifier(interface) && Self::valid_identifier(member) {
            Ok((Some(interface.to_owned()), Some(member.to_owned())))
        } else {
            Err(PolicyError::InvalidLegacyRule)
        }
    }

    pub(super) fn valid_identifier(value: &str) -> bool {
        let mut bytes = value.bytes();
        value.len() <= MAX_IDENTIFIER_BYTES
            && matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }

    pub(super) fn valid_dotted_identifier(value: &str) -> bool {
        value.len() <= MAX_IDENTIFIER_BYTES
            && value.split('.').count() >= 2
            && value.split('.').all(Self::valid_identifier)
    }
}
