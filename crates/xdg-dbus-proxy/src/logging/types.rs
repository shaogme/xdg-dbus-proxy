use std::io::{Error, ErrorKind};

pub(crate) struct LogError {
    operation: &'static str,
    error_kind: &'static str,
    os_error_code: Option<u32>,
    retryable: bool,
}

impl LogError {
    pub(crate) fn from_io(operation: &'static str, error: &Error) -> Self {
        Self {
            operation,
            error_kind: Self::error_kind_token(error.kind()),
            os_error_code: error
                .raw_os_error()
                .and_then(|code| u32::try_from(code).ok()),
            retryable: Self::is_retryable(error.kind()),
        }
    }

    pub(crate) fn from_task(operation: &'static str, error_kind: &'static str) -> Self {
        Self {
            operation,
            error_kind,
            os_error_code: None,
            retryable: false,
        }
    }

    pub(crate) fn operation(&self) -> &'static str {
        self.operation
    }

    pub(crate) fn error_kind(&self) -> &'static str {
        self.error_kind
    }

    pub(crate) fn os_error_code(&self) -> Option<u32> {
        self.os_error_code
    }

    pub(crate) fn retryable(&self) -> bool {
        self.retryable
    }

    fn error_kind_token(kind: ErrorKind) -> &'static str {
        match kind {
            ErrorKind::NotFound => "not_found",
            ErrorKind::PermissionDenied => "permission_denied",
            ErrorKind::ConnectionRefused => "connection_refused",
            ErrorKind::ConnectionReset => "connection_reset",
            ErrorKind::ConnectionAborted => "connection_aborted",
            ErrorKind::NotConnected => "not_connected",
            ErrorKind::AddrInUse => "address_in_use",
            ErrorKind::AddrNotAvailable => "address_not_available",
            ErrorKind::BrokenPipe => "broken_pipe",
            ErrorKind::AlreadyExists => "already_exists",
            ErrorKind::WouldBlock => "would_block",
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::InvalidData => "invalid_data",
            ErrorKind::TimedOut => "timed_out",
            ErrorKind::WriteZero => "write_zero",
            ErrorKind::Interrupted => "interrupted",
            ErrorKind::UnexpectedEof => "unexpected_eof",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::OutOfMemory => "out_of_memory",
            _ => "other",
        }
    }

    fn is_retryable(kind: ErrorKind) -> bool {
        matches!(
            kind,
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::NotConnected
                | ErrorKind::BrokenPipe
                | ErrorKind::WouldBlock
                | ErrorKind::TimedOut
                | ErrorKind::Interrupted
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PolicyLogReason {
    Destination,
    DefaultBackend,
    ActivationPolicy,
    DenyRule,
    NoRoute,
    BroadTalkAccess,
    MatchingCallRule,
    NoMatchingCallRule,
    DynamicPolicyAllow,
    DynamicPolicyDeny,
    DynamicPolicySynthetic,
    DynamicPolicyTimeout,
    DynamicPolicyError,
    FanoutBackendFailure,
    ManagementAllowlist,
    ManagementNameHidden,
    ManagementInvalidRequest,
    ManagementInvalidMatchRule,
    ClientUnicastSignalPolicy,
    PeerMessagePolicy,
    ClientBroadcastSignalPolicy,
    BackendMethodPolicy,
    BackendUnicastSignalPolicy,
    BackendBroadcastSignalPolicy,
    VirtualManagementDecision,
}

impl PolicyLogReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Destination => "destination",
            Self::DefaultBackend => "default_backend",
            Self::ActivationPolicy => "activation_policy",
            Self::DenyRule => "deny_rule",
            Self::NoRoute => "no_route",
            Self::BroadTalkAccess => "broad_talk_access",
            Self::MatchingCallRule => "matching_call_rule",
            Self::NoMatchingCallRule => "no_matching_call_rule",
            Self::DynamicPolicyAllow => "dynamic_policy_allow",
            Self::DynamicPolicyDeny => "dynamic_policy_deny",
            Self::DynamicPolicySynthetic => "dynamic_policy_synthetic",
            Self::DynamicPolicyTimeout => "dynamic_policy_timeout",
            Self::DynamicPolicyError => "dynamic_policy_error",
            Self::FanoutBackendFailure => "fanout_backend_failure",
            Self::ManagementAllowlist => "management_allowlist",
            Self::ManagementNameHidden => "management_name_hidden",
            Self::ManagementInvalidRequest => "management_invalid_request",
            Self::ManagementInvalidMatchRule => "management_invalid_match_rule",
            Self::ClientUnicastSignalPolicy => "client_unicast_signal_policy",
            Self::PeerMessagePolicy => "peer_message_policy",
            Self::ClientBroadcastSignalPolicy => "client_broadcast_signal_policy",
            Self::BackendMethodPolicy => "backend_method_policy",
            Self::BackendUnicastSignalPolicy => "backend_unicast_signal_policy",
            Self::BackendBroadcastSignalPolicy => "backend_broadcast_signal_policy",
            Self::VirtualManagementDecision => "virtual_management_decision",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::{LogError, PolicyLogReason};

    #[test]
    fn errors_keep_only_stable_metadata() {
        let error = Error::new(ErrorKind::TimedOut, "private os message");
        let logged = LogError::from_io("connect", &error);
        assert_eq!(logged.operation(), "connect");
        assert_eq!(logged.error_kind(), "timed_out");
        assert_eq!(logged.os_error_code(), None);
        assert!(logged.retryable());
    }

    #[test]
    fn policy_reason_is_a_fixed_schema_token() {
        assert_eq!(
            PolicyLogReason::DynamicPolicyTimeout.as_str(),
            "dynamic_policy_timeout"
        );
    }
}
