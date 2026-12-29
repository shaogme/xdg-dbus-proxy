use std::{result::Result as StdResult, time::Duration};

use crate::logging::LogHandle;
use dbus_wire::MatchRule;
use proxy_policy::{
    MessageRule, PeerRegistry, Policy, RouteError, RouteTarget, Router, SessionPolicyState,
    SharedOwnerTracker,
};
use proxy_runtime::DynamicPolicyConfig;
use proxy_transport::FrameDirection;

pub(super) struct FrameLogDirection;

#[derive(Clone)]
pub(super) enum MatchChange {
    Add(MatchRule),
    Remove(MatchRule),
}

impl MatchChange {
    pub(super) fn apply(self, session: &mut SessionPolicyState) -> bool {
        match self {
            Self::Add(rule) => session.register_reserved_subscription(rule),
            Self::Remove(rule) => {
                session.remove_subscription(&rule);
                true
            }
        }
    }
}

impl FrameLogDirection {
    pub(super) fn label(direction: FrameDirection) -> &'static str {
        match direction {
            FrameDirection::ClientToBackend => "client_to_backend",
            FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                "backend_to_client"
            }
        }
    }
}

#[derive(Clone)]
pub(super) enum ClientCallKind {
    Ordinary,
    Hello,
    AddMatch(MatchRule),
    RemoveMatch(MatchRule),
    ListNames,
    ListActivatableNames,
    InternalOwnerMatch { snapshot_owner: bool },
    InternalOwnerList,
    InternalOwnerQuery(String),
}

impl ClientCallKind {
    pub(super) fn is_owner_snapshot(&self) -> bool {
        match self {
            Self::InternalOwnerMatch { snapshot_owner } => *snapshot_owner,
            Self::InternalOwnerList | Self::InternalOwnerQuery(_) => true,
            _ => false,
        }
    }
}

pub(super) struct PendingClientCall {
    pub(super) kind: ClientCallKind,
    pub(super) backend: String,
    pub(super) request_serial: u32,
}

pub(crate) struct ExpiredReplies {
    pub(crate) client_request_serials: Vec<u32>,
    pub(crate) backend_call_serials: Vec<u32>,
    pub(crate) owner_snapshot_failed: bool,
}

pub(super) struct CallRouteContext {
    pub(super) route: StdResult<RouteTarget, RouteError>,
    pub(super) activation_allowed: bool,
    pub(super) broad_access: bool,
    pub(super) matching_rules: Vec<(String, MessageRule)>,
    pub(super) peer_message: Option<bool>,
}

pub(crate) struct FilterProcessorOptions {
    pub(crate) backend: String,
    pub(crate) client_host_process_id: Option<u32>,
    pub(crate) client_namespace_process_id: Option<u32>,
    pub(crate) policy: Policy,
    pub(crate) maximum_pending: usize,
    pub(crate) reply_timeout: Duration,
    pub(crate) maximum_names: usize,
    pub(crate) router: Router,
    pub(crate) dynamic_policy: Option<DynamicPolicyConfig>,
    pub(crate) session_id: u64,
    pub(crate) logger: LogHandle,
    pub(crate) owners: SharedOwnerTracker,
    pub(crate) peers: PeerRegistry,
    pub(crate) client_virtual_unique_name: Option<String>,
}
