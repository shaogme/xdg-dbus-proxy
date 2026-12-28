use std::collections::HashSet;

use dbus_wire::{Header, MatchRule, MessageKind};

use super::{
    AccessLevel, BusManagementCall, ManagementDecision, Policy, PolicyContext, PolicyError,
    SessionPolicyState,
    pid_policy::PidPolicyMatcher,
    validation::{NamedAuthorization, RuleValidation},
};
use crate::{ActivationRule, NamePattern, Router};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_INTERFACE: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

#[derive(Clone, Debug, Default)]
pub(super) struct ManagementPolicy {
    own: Vec<NamePattern>,
    activation_start: Vec<ActivationRule>,
    activation_list: Vec<ActivationRule>,
}

pub(super) struct ManagementCallContext<'a> {
    pub(super) policy: &'a Policy,
    pub(super) header: &'a Header,
    pub(super) call: &'a BusManagementCall,
    pub(super) session: &'a mut SessionPolicyState,
    pub(super) context: PolicyContext<'a>,
}

struct NamedCallContext<'a> {
    policy: &'a Policy,
    call: &'a BusManagementCall,
    session: &'a SessionPolicyState,
    context: PolicyContext<'a>,
}

impl ManagementPolicy {
    pub(super) fn add_own(&mut self, pattern: NamePattern) -> Result<(), PolicyError> {
        if !self.own.contains(&pattern) {
            self.own.push(pattern);
        }
        Ok(())
    }

    pub(super) fn own_patterns(&self) -> &[NamePattern] {
        &self.own
    }

    pub(super) fn add_activation_start(&mut self, rule: ActivationRule) {
        if !self.activation_start.contains(&rule) {
            self.activation_start.push(rule);
        }
    }

    pub(super) fn add_activation_list(&mut self, rule: ActivationRule) {
        if !self.activation_list.contains(&rule) {
            self.activation_list.push(rule);
        }
    }

    pub(super) fn allows_activation_start(&self, name: &str, backend: &str) -> bool {
        Header::is_valid_well_known_name(name)
            && self
                .activation_start
                .iter()
                .any(|rule| rule.matches(name, backend))
    }

    pub(super) fn allows_activation_list(&self, name: &str, backend: &str) -> bool {
        Header::is_valid_well_known_name(name)
            && self
                .activation_list
                .iter()
                .any(|rule| rule.matches(name, backend))
    }

    pub(super) fn validate_activation_backends(&self, router: &Router) -> Result<(), PolicyError> {
        for rule in self.activation_start.iter().chain(&self.activation_list) {
            if let Some(backend) = rule.backend()
                && !router.backend_names().any(|name| name == backend)
            {
                return Err(PolicyError::UnknownBackend(backend.to_owned()));
            }
        }
        Ok(())
    }

    pub(super) fn filter_activatable_names<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        backend: &str,
    ) -> Vec<String> {
        let mut seen = HashSet::new();
        names
            .into_iter()
            .filter(|name| self.allows_activation_list(name, backend))
            .filter(|name| seen.insert((*name).to_owned()))
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn authorize_call(&self, request: ManagementCallContext<'_>) -> ManagementDecision {
        if request.header.kind() != MessageKind::MethodCall
            || request
                .header
                .interface()
                .is_some_and(|interface| interface != BUS_INTERFACE)
            || request.header.path() != Some(BUS_PATH)
            || request.header.member() != Some(request.call.member())
            || request.header.signature() != request.call.input_signature()
            || request
                .header
                .destination()
                .is_some_and(|destination| destination != BUS_NAME)
        {
            return ManagementDecision::Deny;
        }
        match request.call.member() {
            "Hello" => {
                if !RuleValidation::has_signature(request.call.input_signature(), "")
                    || request.call.first_string().is_some()
                {
                    return ManagementDecision::InvalidRequest;
                }
                if !request.session.receive_hello() {
                    return ManagementDecision::Deny;
                }
                RuleValidation::forward("s")
            }
            "AddMatch" => {
                if !RuleValidation::has_signature(request.call.input_signature(), "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = request.call.first_string() else {
                    return ManagementDecision::InvalidRequest;
                };
                match MatchRule::parse(source) {
                    Ok(_) => RuleValidation::forward(""),
                    Err(_) => ManagementDecision::InvalidMatchRule,
                }
            }
            "RemoveMatch" => {
                if !RuleValidation::has_signature(request.call.input_signature(), "s") {
                    return ManagementDecision::InvalidRequest;
                }
                let Some(source) = request.call.first_string() else {
                    return ManagementDecision::InvalidRequest;
                };
                let Ok(rule) = MatchRule::parse(source) else {
                    return ManagementDecision::InvalidMatchRule;
                };
                if !request.session.has_subscription(&rule) {
                    return ManagementDecision::Deny;
                }
                RuleValidation::forward("")
            }
            "GetId"
                if RuleValidation::has_signature(request.call.input_signature(), "")
                    && request.call.first_string().is_none() =>
            {
                RuleValidation::forward("s")
            }
            "ListNames" | "ListActivatableNames"
                if RuleValidation::has_signature(request.call.input_signature(), "")
                    && request.call.first_string().is_none() =>
            {
                RuleValidation::forward("as")
            }
            "GetNameOwner" => self.authorize_named(
                NamedCallContext {
                    policy: request.policy,
                    call: request.call,
                    session: request.session,
                    context: request.context,
                },
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "s",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::SyntheticNameNotFound,
                },
            ),
            "NameHasOwner" => self.authorize_named(
                NamedCallContext {
                    policy: request.policy,
                    call: request.call,
                    session: request.session,
                    context: request.context,
                },
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "b",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::SyntheticNameHasNoOwner,
                },
            ),
            "RequestName" | "ReleaseName" => RuleValidation::authorize_ownership_request(
                &self.own,
                request.call,
                PidPolicyMatcher::namespace_requester_process_id(request.context),
            ),
            "ListQueuedOwners" => self.authorize_named(
                NamedCallContext {
                    policy: request.policy,
                    call: request.call,
                    session: request.session,
                    context: request.context,
                },
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "as",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "StartServiceByName" => self.authorize_start_service(request.call, request.context),
            "GetConnectionUnixProcessID" | "GetConnectionUnixUser" => self.authorize_named(
                NamedCallContext {
                    policy: request.policy,
                    call: request.call,
                    session: request.session,
                    context: request.context,
                },
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "u",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "GetConnectionCredentials" => self.authorize_named(
                NamedCallContext {
                    policy: request.policy,
                    call: request.call,
                    session: request.session,
                    context: request.context,
                },
                NamedAuthorization {
                    input_signature: "s",
                    output_signature: "a{sv}",
                    required_level: AccessLevel::See,
                    hidden_decision: ManagementDecision::Deny,
                },
            ),
            "GetConnectionSELinuxSecurityContext" | "GetAdtAuditSessionData" => self
                .authorize_named(
                    NamedCallContext {
                        policy: request.policy,
                        call: request.call,
                        session: request.session,
                        context: request.context,
                    },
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

    fn authorize_named(
        &self,
        request: NamedCallContext<'_>,
        authorization: NamedAuthorization,
    ) -> ManagementDecision {
        if !RuleValidation::has_signature(
            request.call.input_signature(),
            authorization.input_signature,
        ) {
            return ManagementDecision::InvalidRequest;
        }
        let Some(name) = request.call.first_string() else {
            return ManagementDecision::InvalidRequest;
        };
        if !RuleValidation::valid_bus_name(name) {
            return ManagementDecision::InvalidRequest;
        }
        let level = if authorization.required_level == AccessLevel::See {
            request
                .policy
                .level_for_session(name, request.context, request.session)
        } else {
            request
                .policy
                .access_level_for_session(name, request.context, request.session)
        };
        if level.is_some_and(|level| level >= authorization.required_level) {
            RuleValidation::forward(authorization.output_signature)
        } else {
            authorization.hidden_decision
        }
    }

    fn authorize_start_service(
        &self,
        call: &BusManagementCall,
        context: PolicyContext<'_>,
    ) -> ManagementDecision {
        if !RuleValidation::has_signature(call.input_signature(), "su") {
            return ManagementDecision::InvalidRequest;
        }
        let Some(name) = call.first_string() else {
            return ManagementDecision::InvalidRequest;
        };
        let Some(backend) = context.backend else {
            return ManagementDecision::Deny;
        };
        let routed_backend = context
            .router
            .and_then(|router| router.route(Some(name)).ok())
            .map(|target| target.backend);
        if !Header::is_valid_well_known_name(name)
            || routed_backend.as_deref() != Some(backend)
            || !self.allows_activation_start(name, backend)
        {
            return ManagementDecision::Deny;
        }
        RuleValidation::forward("u")
    }
}

#[cfg(test)]
mod tests {
    use crate::{ActivationRule, NamePattern, NamePatternKind};

    use super::ManagementPolicy;

    #[test]
    fn start_service_patterns_are_deduplicated() {
        let pattern = NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap();
        let mut policy = ManagementPolicy::default();
        let rule = ActivationRule::new(pattern, None).unwrap();
        policy.add_activation_start(rule.clone());
        policy.add_activation_start(rule);

        assert_eq!(policy.activation_start.len(), 1);
    }
}
