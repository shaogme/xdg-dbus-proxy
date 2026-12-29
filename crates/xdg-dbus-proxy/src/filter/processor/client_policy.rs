use std::time::Instant;

use dbus_wire::Header;
use proxy_policy::{
    ManagementDecision, MessageRule, OwnerTracker, Policy, RouteError, RouteTarget, Router,
};
use proxy_runtime::{DynamicCall, DynamicDecision, DynamicPolicyClient, DynamicPolicyError};

use crate::{
    filter::shared::BUS_NAME,
    logging::{LogDecision, LogHandle, PolicyLogData, PolicyLogReason},
};

pub(super) struct CallPolicyContext<'a> {
    pub(super) backend: &'a str,
    pub(super) dynamic_policy: Option<&'a DynamicPolicyClient>,
    pub(super) logger: &'a LogHandle,
    pub(super) session_id: u64,
    pub(super) header: &'a Header,
    pub(super) body: &'a [u8],
    pub(super) route: Result<RouteTarget, RouteError>,
    pub(super) activation_allowed: bool,
    pub(super) broad_access: bool,
    pub(super) matching_rules: Vec<(String, MessageRule)>,
    pub(super) peer_message: Option<bool>,
}

pub(super) struct SyntheticCallReply {
    pub(super) signature: String,
    pub(super) body: Vec<u8>,
}

pub(super) struct CallPolicyDecision {
    pub(super) route: Option<RouteTarget>,
    pub(super) permitted: bool,
    pub(super) synthetic: Option<SyntheticCallReply>,
}

pub(super) struct ClientCallPolicy;

impl ClientCallPolicy {
    pub(super) fn activation_allowed(
        policy: &Policy,
        owners: &OwnerTracker,
        destination: Option<&str>,
        route: &Result<RouteTarget, RouteError>,
    ) -> bool {
        match (destination, route.as_ref()) {
            (Some(name), Ok(target)) => {
                Self::activation_allowed_for_target(policy, owners, Some(name), target)
            }
            _ => true,
        }
    }

    pub(super) fn activation_allowed_for_target(
        policy: &Policy,
        owners: &OwnerTracker,
        destination: Option<&str>,
        target: &RouteTarget,
    ) -> bool {
        let Some(name) = destination.filter(|name| Header::is_valid_well_known_name(name)) else {
            return true;
        };
        if name == BUS_NAME {
            return true;
        }
        let source_name = target.destination.as_deref().unwrap_or(name);
        owners.snapshot_complete()
            && (owners.owner_of(source_name).is_some()
                || policy.allows_activation_start(name, &target.backend))
    }

    pub(super) fn route_destination(
        router: &Router,
        destination: &str,
        owners: &OwnerTracker,
        backend: &str,
    ) -> Result<RouteTarget, RouteError> {
        if Header::is_valid_unique_name(destination) {
            return if owners.snapshot_complete() && owners.owner_of(destination).is_some() {
                Ok(RouteTarget {
                    backend: backend.to_owned(),
                    destination: Some(destination.to_owned()),
                })
            } else {
                Err(RouteError::UniqueNameNotMapped(destination.to_owned()))
            };
        }
        router.route(Some(destination))
    }

    pub(super) fn policy_names_for_destination(
        router: &Router,
        backend: &str,
        destination: &str,
        owners: &OwnerTracker,
    ) -> Vec<String> {
        if !Header::is_valid_unique_name(destination) {
            return vec![destination.to_owned()];
        }
        owners
            .names_owned_by(destination)
            .map(|name| {
                router
                    .visible_alias_for_unique_source(backend, name)
                    .unwrap_or(name)
                    .to_owned()
            })
            .collect()
    }

    pub(super) async fn evaluate(context: CallPolicyContext<'_>) -> CallPolicyDecision {
        let route = match context.route {
            Ok(target) => {
                context.logger.route_selected(
                    context.session_id,
                    &target.backend,
                    if context.header.destination().is_some() {
                        PolicyLogReason::Destination
                    } else {
                        PolicyLogReason::DefaultBackend
                    },
                );
                target
            }
            Err(error) => {
                let reason = Self::route_error_reason(&error);
                context.logger.route_denied(context.session_id, reason);
                context.logger.policy_decision(PolicyLogData {
                    session_id: context.session_id,
                    direction: "client_to_backend",
                    decision: LogDecision::Deny,
                    reason,
                    backend: Some(context.backend),
                });
                return CallPolicyDecision {
                    route: None,
                    permitted: false,
                    synthetic: None,
                };
            }
        };
        let requested_backend = Some(route.backend.as_str());
        if !context.activation_allowed {
            context.logger.policy_decision(PolicyLogData {
                session_id: context.session_id,
                direction: "client_to_backend",
                decision: LogDecision::Deny,
                reason: PolicyLogReason::ActivationPolicy,
                backend: requested_backend,
            });
            return CallPolicyDecision {
                route: Some(route),
                permitted: false,
                synthetic: None,
            };
        }
        let mut reason = if context.peer_message.is_some() {
            PolicyLogReason::PeerMessagePolicy
        } else if context.broad_access {
            PolicyLogReason::BroadTalkAccess
        } else if context.matching_rules.is_empty() {
            PolicyLogReason::NoMatchingCallRule
        } else {
            PolicyLogReason::MatchingCallRule
        };
        let mut synthetic = None;
        let permitted = if let Some(allowed) = context.peer_message {
            allowed
        } else if context.broad_access {
            true
        } else if context.matching_rules.is_empty() {
            false
        } else if let Some(dynamic_policy) = context.dynamic_policy {
            let mut allowed = false;
            for (name, rule) in context.matching_rules {
                let started = Instant::now();
                let decision = dynamic_policy
                    .decide(DynamicCall {
                        name: &name,
                        header: context.header,
                        body: context.body,
                        rule: &rule,
                    })
                    .await;
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let (result, error) = match &decision {
                    Ok(DynamicDecision::Allow) => ("allow", None),
                    Ok(DynamicDecision::Deny) => ("deny", None),
                    Ok(DynamicDecision::Synthetic { .. }) => ("synthetic", None),
                    Err(DynamicPolicyError::Timeout) => ("timeout", Some("timed_out")),
                    Err(error) => ("error", Some(Self::dynamic_policy_error(*error))),
                };
                context.logger.dynamic_policy_result(
                    context.session_id,
                    result,
                    duration_ms,
                    error,
                );
                match decision {
                    Ok(DynamicDecision::Allow) => {
                        reason = PolicyLogReason::DynamicPolicyAllow;
                        allowed = true;
                        break;
                    }
                    Ok(DynamicDecision::Synthetic { signature, body }) => {
                        synthetic = Some(SyntheticCallReply { signature, body });
                        context.logger.policy_decision(PolicyLogData {
                            session_id: context.session_id,
                            direction: "client_to_backend",
                            decision: LogDecision::Synthetic,
                            reason: PolicyLogReason::DynamicPolicySynthetic,
                            backend: requested_backend,
                        });
                        break;
                    }
                    Ok(DynamicDecision::Deny) => {
                        reason = PolicyLogReason::DynamicPolicyDeny;
                    }
                    Err(error) => {
                        reason = if error == DynamicPolicyError::Timeout {
                            PolicyLogReason::DynamicPolicyTimeout
                        } else {
                            PolicyLogReason::DynamicPolicyError
                        };
                    }
                }
            }
            allowed
        } else {
            true
        };
        if synthetic.is_none() {
            context.logger.policy_decision(PolicyLogData {
                session_id: context.session_id,
                direction: "client_to_backend",
                decision: if permitted {
                    LogDecision::Allow
                } else {
                    LogDecision::Deny
                },
                reason,
                backend: requested_backend,
            });
        }
        CallPolicyDecision {
            route: Some(route),
            permitted,
            synthetic,
        }
    }

    pub(super) fn route_error_reason(error: &RouteError) -> PolicyLogReason {
        match error {
            RouteError::Denied(_) => PolicyLogReason::DenyRule,
            RouteError::NoMatchingRoute(_) | RouteError::NoDefaultBackend => {
                PolicyLogReason::NoRoute
            }
            _ => PolicyLogReason::NoRoute,
        }
    }

    pub(super) fn management_log_decision(
        decision: &ManagementDecision,
    ) -> (LogDecision, PolicyLogReason) {
        match decision {
            ManagementDecision::Forward { .. } => {
                (LogDecision::Allow, PolicyLogReason::ManagementAllowlist)
            }
            ManagementDecision::SyntheticNameNotFound
            | ManagementDecision::SyntheticNameHasNoOwner => (
                LogDecision::Synthetic,
                PolicyLogReason::ManagementNameHidden,
            ),
            ManagementDecision::InvalidRequest => {
                (LogDecision::Deny, PolicyLogReason::ManagementInvalidRequest)
            }
            ManagementDecision::InvalidMatchRule => (
                LogDecision::Deny,
                PolicyLogReason::ManagementInvalidMatchRule,
            ),
            ManagementDecision::Deny => (LogDecision::Deny, PolicyLogReason::ManagementAllowlist),
        }
    }

    fn dynamic_policy_error(error: DynamicPolicyError) -> &'static str {
        match error {
            DynamicPolicyError::InvalidConfig => "invalid_config",
            DynamicPolicyError::InvalidSocketPath => "invalid_socket_path",
            DynamicPolicyError::Io => "io_error",
            DynamicPolicyError::Timeout => "timed_out",
            DynamicPolicyError::UnauthorizedPeer => "unauthorized_peer",
            DynamicPolicyError::FrameTooLarge => "frame_too_large",
            DynamicPolicyError::InvalidRequest => "invalid_request",
            DynamicPolicyError::InvalidResponse => "invalid_response",
            DynamicPolicyError::CorrelationMismatch => "correlation_mismatch",
            DynamicPolicyError::InvalidSyntheticReply => "invalid_synthetic_reply",
            DynamicPolicyError::UnsupportedPlatform => "unsupported_platform",
        }
    }
}

#[cfg(test)]
mod tests {
    use proxy_policy::{NameOwnerChange, OwnerTracker, Policy, RouteTarget};

    use super::ClientCallPolicy;
    use crate::filter::shared::BUS_NAME;

    #[test]
    fn running_service_requires_start_if_its_owner_disappears() {
        let visible_name = "org.example.Visible";
        let source_name = "org.example.Source";
        let mut owners = OwnerTracker::new(8).unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                source_name,
                None,
                Some(String::from(":1.10")),
            ))
            .unwrap();
        let policy = Policy::new();
        let route = RouteTarget {
            backend: String::from("backend"),
            destination: Some(String::from(source_name)),
        };

        assert!(ClientCallPolicy::activation_allowed_for_target(
            &policy,
            &owners,
            Some(visible_name),
            &route,
        ));
        owners
            .observe_change(NameOwnerChange::new(
                source_name,
                Some(String::from(":1.10")),
                None,
            ))
            .unwrap();

        assert!(!ClientCallPolicy::activation_allowed_for_target(
            &policy,
            &owners,
            Some(visible_name),
            &route,
        ));
    }

    #[test]
    fn reserved_bus_name_is_running_even_without_snapshot_owner() {
        let mut owners = OwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        let route = RouteTarget {
            backend: String::from("backend"),
            destination: Some(String::from(BUS_NAME)),
        };

        assert!(ClientCallPolicy::activation_allowed_for_target(
            &Policy::new(),
            &owners,
            Some(BUS_NAME),
            &route,
        ));
    }
}
