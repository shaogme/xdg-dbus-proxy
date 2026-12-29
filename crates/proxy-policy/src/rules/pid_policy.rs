use std::collections::BTreeMap;

use dbus_wire::{Header, MessageKind};

use crate::{NamePattern, NamePatternKind, PolicyNameSelector, Router};

use super::{MessageRule, Policy, PolicyContext};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

pub(super) struct PidPolicyMatcher;

impl PidPolicyMatcher {
    pub(super) fn pid_id_patterns(policy: &Policy) -> Vec<NamePattern> {
        let mut patterns = Vec::new();
        for selector in policy.see_selectors().iter().chain(policy.talk_selectors()) {
            Self::add_pid_selector(&mut patterns, selector);
        }
        for pattern in policy.own_patterns() {
            Self::add_pid_pattern(&mut patterns, pattern);
        }
        for rule in policy.client_call_rules() {
            Self::add_pid_selector(&mut patterns, rule.selector());
        }
        for rule in policy.backend_broadcast_signal_rules() {
            Self::add_pid_selector(&mut patterns, rule.selector());
        }
        for rule in policy
            .backend_method_call_rules()
            .iter()
            .chain(policy.backend_unicast_signal_rules())
        {
            Self::add_pid_selector(&mut patterns, rule.sender_selector());
            if let Some(pattern) = rule.destination_selector().well_known_pattern() {
                Self::add_pid_pattern(&mut patterns, pattern);
            }
        }
        for rule in policy
            .peer_method_call_rules()
            .iter()
            .chain(policy.peer_unicast_signal_rules())
        {
            Self::add_pid_selector(&mut patterns, rule.sender());
            if let Some(pattern) = rule.destination().well_known_pattern() {
                Self::add_pid_pattern(&mut patterns, pattern);
            }
        }
        patterns
    }

    pub(super) fn requires_pid_id_for_backend_name(
        policy: &Policy,
        name: &str,
        router: &Router,
        backend: &str,
    ) -> bool {
        Self::pid_id_patterns(policy).iter().any(|pattern| {
            pattern.has_pid_id(name)
                || router
                    .aliases_for_backend(backend)
                    .any(|(visible, source)| source == name && pattern.has_pid_id(visible))
        })
    }

    pub(super) fn requester_process_id(context: PolicyContext<'_>) -> Option<u32> {
        context
            .client_host_process_id
            .filter(|process_id| *process_id > 0)
    }

    pub(super) fn namespace_requester_process_id(context: PolicyContext<'_>) -> Option<u32> {
        context
            .client_namespace_process_id
            .filter(|process_id| *process_id > 0)
    }

    pub(super) fn process_id_for_source_name(
        name: &str,
        context: PolicyContext<'_>,
    ) -> Option<u32> {
        let is_current_client = context.client_unique_name.is_some_and(|unique_name| {
            name == unique_name || context.owners.owner_of(name) == Some(unique_name)
        });
        if is_current_client {
            return Self::requester_process_id(context);
        }
        context
            .owners
            .process_id_for_name(name)
            .filter(|process_id| *process_id > 0)
    }

    pub(super) fn matching_client_call_rules_with_body<'a>(
        policy: &'a Policy,
        name: &str,
        header: &Header,
        body: &[u8],
        context: PolicyContext<'a>,
    ) -> Vec<&'a MessageRule> {
        if header.kind() != MessageKind::MethodCall
            || (name == BUS_NAME
                && header.path() == Some(BUS_PATH)
                && header
                    .interface()
                    .is_none_or(|interface| interface == BUS_INTERFACE))
        {
            return Vec::new();
        }
        let mut candidates = policy
            .client_call_rules()
            .iter()
            .filter(|rule| {
                rule.matches_identity(
                    name,
                    header,
                    Self::process_id_for_source_name(
                        Self::source_name_for_visible(name, context),
                        context,
                    ),
                )
            })
            .collect::<Vec<_>>();
        for owned_name in context.owners.names_owned_by(name) {
            let visible_name = Self::visible_name_for_source(owned_name, context);
            candidates.extend(policy.client_call_rules().iter().filter(|rule| {
                rule.matches_identity(
                    visible_name,
                    header,
                    Self::process_id_for_source_name(owned_name, context),
                )
            }));
        }
        let mut matched = candidates
            .iter()
            .filter(|rule| !rule.has_arguments())
            .copied()
            .collect::<Vec<_>>();
        let candidates = candidates
            .into_iter()
            .filter(|rule| rule.has_arguments())
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return matched;
        }
        let mut indexes = candidates
            .iter()
            .flat_map(|rule| rule.argument_indexes())
            .collect::<Vec<_>>();
        indexes.sort_unstable();
        indexes.dedup();
        match header.decode_body_arguments(body, &indexes) {
            Ok(values) => {
                let decoded = indexes.into_iter().zip(values).collect::<BTreeMap<_, _>>();
                matched.extend(
                    candidates
                        .into_iter()
                        .filter(|rule| rule.matches_decoded_arguments(&decoded)),
                );
            }
            Err(_) => matched.extend(
                candidates
                    .into_iter()
                    .filter(|rule| rule.matches_body(header, body)),
            ),
        }
        matched
    }

    pub(super) fn source_name_for_visible<'a>(
        name: &'a str,
        context: PolicyContext<'a>,
    ) -> &'a str {
        context
            .router
            .and_then(|router| router.alias_target_for(name))
            .filter(|target| context.backend == Some(target.backend.as_str()))
            .map_or(name, |target| target.destination.as_str())
    }

    pub(super) fn visible_name_for_source<'a>(
        name: &'a str,
        context: PolicyContext<'a>,
    ) -> &'a str {
        context
            .router
            .zip(context.backend)
            .and_then(|(router, backend)| router.visible_alias_for(backend, name))
            .unwrap_or(name)
    }

    fn add_pid_pattern(patterns: &mut Vec<NamePattern>, pattern: &NamePattern) {
        if pattern.kind() == NamePatternKind::PidId && !patterns.contains(pattern) {
            patterns.push(pattern.clone());
        }
    }

    fn add_pid_selector(patterns: &mut Vec<NamePattern>, selector: &PolicyNameSelector) {
        if let Some(pattern) = selector.well_known_pattern() {
            Self::add_pid_pattern(patterns, pattern);
        }
    }
}
