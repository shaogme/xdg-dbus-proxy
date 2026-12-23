use std::collections::BTreeMap;

use dbus_wire::{Header, MessageKind};

use crate::{NamePattern, NamePatternKind, Router};

use super::{MessageRule, Policy, PolicyContext};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

pub(super) struct PidPolicyMatcher;

impl PidPolicyMatcher {
    pub(super) fn pid_suffix_patterns(policy: &Policy) -> Vec<NamePattern> {
        let mut patterns = Vec::new();
        for pattern in policy.see.iter().chain(&policy.talk).chain(&policy.own) {
            Self::add_pid_pattern(&mut patterns, pattern);
        }
        for rule in &policy.calls {
            Self::add_pid_pattern(&mut patterns, &rule.name);
        }
        for rule in &policy.broadcasts {
            Self::add_pid_pattern(&mut patterns, &rule.rule.name);
        }
        patterns
    }

    pub(super) fn requires_process_id_for_backend_name(
        policy: &Policy,
        name: &str,
        router: &Router,
        backend: &str,
    ) -> bool {
        Self::pid_suffix_patterns(policy).iter().any(|pattern| {
            pattern.has_canonical_pid_suffix(name)
                || router
                    .aliases_for_backend(backend)
                    .any(|(visible, source)| {
                        source == name && pattern.has_canonical_pid_suffix(visible)
                    })
        })
    }

    pub(super) fn matching_call_rules_with_body<'a>(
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
            .calls
            .iter()
            .filter(|rule| {
                rule.matches_identity(
                    name,
                    header,
                    context
                        .owners
                        .process_id_for_name(Self::source_name_for_visible(name, context)),
                )
            })
            .collect::<Vec<_>>();
        for owned_name in context.owners.names_owned_by(name) {
            let visible_name = Self::visible_name_for_source(owned_name, context);
            candidates.extend(policy.calls.iter().filter(|rule| {
                rule.matches_identity(
                    visible_name,
                    header,
                    context.owners.process_id_for_name(owned_name),
                )
            }));
        }
        let mut matched = candidates
            .iter()
            .filter(|rule| rule.arguments.is_empty())
            .copied()
            .collect::<Vec<_>>();
        let candidates = candidates
            .into_iter()
            .filter(|rule| !rule.arguments.is_empty())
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
        if pattern.kind() == NamePatternKind::PidSuffix && !patterns.contains(pattern) {
            patterns.push(pattern.clone());
        }
    }
}
