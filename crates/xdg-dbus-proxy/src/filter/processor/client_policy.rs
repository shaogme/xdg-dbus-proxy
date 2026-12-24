use std::time::Instant;

use dbus_wire::Header;
use proxy_policy::{
    ManagementDecision, MessageRule, OwnerTracker, RouteError, RouteTarget, Router,
};
use proxy_runtime::{DynamicCall, DynamicDecision, DynamicPolicyClient, DynamicPolicyError};

use crate::logging::{LogDecision, LogHandle, PolicyLogData, PolicyLogReason};

pub(super) struct CallPolicyContext<'a> {
    pub(super) backend: &'a str,
    pub(super) dynamic_policy: Option<&'a DynamicPolicyClient>,
    pub(super) logger: &'a LogHandle,
    pub(super) session_id: u64,
    pub(super) header: &'a Header,
    pub(super) body: &'a [u8],
    pub(super) route: Result<RouteTarget, RouteError>,
    pub(super) broad_access: bool,
    pub(super) matching_rules: Vec<(String, MessageRule)>,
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
    pub(super) fn route_destination(
        router: &Router,
        destination: &str,
        owners: &OwnerTracker,
    ) -> Result<RouteTarget, RouteError> {
        match router.route(Some(destination)) {
            Err(RouteError::UniqueNameNotMapped(_)) if owners.owner_of(destination).is_some() => {
                let mut target = router.route(None)?;
                target.destination = Some(destination.to_owned());
                Ok(target)
            }
            result => result,
        }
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
        let mut reason = if context.broad_access {
            PolicyLogReason::BroadTalkAccess
        } else if context.matching_rules.is_empty() {
            PolicyLogReason::NoMatchingCallRule
        } else {
            PolicyLogReason::MatchingCallRule
        };
        let mut synthetic = None;
        let permitted = if context.broad_access {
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
