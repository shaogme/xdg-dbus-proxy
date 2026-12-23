mod record;

pub(crate) use record::{LogFormat, LogLevel};

use std::{
    io::{self, ErrorKind, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use dbus_wire::Header;
use proxy_transport::AuthIdentity;

const LOG_QUEUE_CAPACITY: usize = 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum LogCategory {
    Lifecycle,
    Connection,
    Authentication,
    Routing,
    Policy,
    Message,
}

#[derive(Clone)]
pub(crate) struct LoggingConfig {
    level: LogLevel,
    format: LogFormat,
    events: Vec<LogCategory>,
}

#[derive(Clone, Copy)]
pub(crate) enum AuthSide {
    Backend,
    Exchange,
}

pub(crate) struct AuthenticationLogData {
    pub(crate) session_id: u64,
    pub(crate) side: AuthSide,
    pub(crate) succeeded: bool,
    pub(crate) reason: &'static str,
    pub(crate) error_kind: Option<&'static str>,
    pub(crate) identity: AuthIdentity,
}

#[derive(Clone, Copy)]
pub(crate) enum LogDecision {
    Allow,
    Deny,
    Synthetic,
}

#[derive(Clone, Copy)]
pub(crate) enum PolicyLogReason {
    Destination,
    DefaultBackend,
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
    ClientBroadcastSignalPolicy,
    BackendMethodPolicy,
    BackendUnicastSignalPolicy,
    BackendBroadcastSignalPolicy,
    VirtualManagementDecision,
}

pub(crate) struct PolicyLogData<'a> {
    pub(crate) session_id: u64,
    pub(crate) direction: &'static str,
    pub(crate) decision: LogDecision,
    pub(crate) reason: PolicyLogReason,
    pub(crate) backend: Option<&'a str>,
}

pub(crate) struct FrameLogData<'a> {
    pub(crate) session_id: u64,
    pub(crate) direction: &'a str,
    pub(crate) frame_bytes: usize,
    pub(crate) backend: Option<&'a str>,
    pub(crate) header: Option<&'a Header>,
}

#[derive(Clone)]
pub(crate) struct LogHandle {
    proxy: Arc<str>,
    config: Arc<LoggingConfig>,
    sender: Option<SyncSender<record::LogRecord>>,
    dropped: Arc<AtomicU64>,
}

pub(crate) struct LoggerRuntime {
    sender: Option<SyncSender<record::LogRecord>>,
    writer: Option<JoinHandle<()>>,
}

struct DropSummary {
    proxy: String,
    format: LogFormat,
    dropped: Arc<AtomicU64>,
}

impl LoggingConfig {
    pub(crate) fn new(level: LogLevel, format: LogFormat, events: Vec<LogCategory>) -> Self {
        Self {
            level,
            format,
            events,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self::new(LogLevel::Info, LogFormat::Text, Vec::new())
    }

    pub(crate) fn legacy_cli(enabled: bool) -> Self {
        if enabled {
            Self::new(
                LogLevel::Debug,
                LogFormat::Text,
                vec![
                    LogCategory::Lifecycle,
                    LogCategory::Connection,
                    LogCategory::Authentication,
                    LogCategory::Routing,
                    LogCategory::Policy,
                ],
            )
        } else {
            Self::disabled()
        }
    }

    pub(crate) fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn includes(&self, category: LogCategory) -> bool {
        self.events.contains(&category)
    }

    #[cfg(test)]
    pub(crate) fn level(&self) -> LogLevel {
        self.level
    }

    #[cfg(test)]
    pub(crate) fn format(&self) -> LogFormat {
        self.format
    }
}

impl LogCategory {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "lifecycle" => Some(Self::Lifecycle),
            "connection" => Some(Self::Connection),
            "authentication" => Some(Self::Authentication),
            "routing" => Some(Self::Routing),
            "policy" => Some(Self::Policy),
            "message" => Some(Self::Message),
            _ => None,
        }
    }
}

impl LoggerRuntime {
    pub(crate) fn start(configs: &[(String, LoggingConfig)]) -> io::Result<(Self, Vec<LogHandle>)> {
        let enabled = configs.iter().any(|(_, config)| config.has_events());
        if !enabled {
            let handles = configs
                .iter()
                .map(|(proxy, config)| LogHandle::new(proxy, config.clone(), None))
                .collect();
            return Ok((
                Self {
                    sender: None,
                    writer: None,
                },
                handles,
            ));
        }
        let (sender, receiver) = sync_channel(LOG_QUEUE_CAPACITY);
        let mut summaries = Vec::new();
        let handles = configs
            .iter()
            .map(|(proxy, config)| {
                let dropped = Arc::new(AtomicU64::new(0));
                if config.has_events() {
                    summaries.push(DropSummary {
                        proxy: proxy.clone(),
                        format: config.format,
                        dropped: Arc::clone(&dropped),
                    });
                }
                LogHandle::new(
                    proxy,
                    config.clone(),
                    config.has_events().then(|| sender.clone()),
                )
                .with_dropped(dropped)
            })
            .collect();
        let writer = thread::Builder::new()
            .name(String::from("xdg-dbus-log-writer"))
            .spawn(move || writer_loop(receiver, summaries))?;
        Ok((
            Self {
                sender: Some(sender),
                writer: Some(writer),
            },
            handles,
        ))
    }

    pub(crate) fn shutdown(&mut self) {
        self.sender.take();
        let Some(writer) = self.writer.take() else {
            return;
        };
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while !writer.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        if writer.is_finished() {
            let _ = writer.join();
        }
    }
}

impl LogHandle {
    #[cfg(test)]
    pub(crate) fn disabled(proxy: &str) -> Self {
        Self::new(proxy, LoggingConfig::disabled(), None)
    }

    fn new(
        proxy: &str,
        config: LoggingConfig,
        sender: Option<SyncSender<record::LogRecord>>,
    ) -> Self {
        Self {
            proxy: Arc::from(proxy),
            config: Arc::new(config),
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    fn with_dropped(mut self, dropped: Arc<AtomicU64>) -> Self {
        self.dropped = dropped;
        self
    }

    pub(crate) fn message_enabled(&self) -> bool {
        self.sender.is_some()
            && self.config.level == LogLevel::Trace
            && self.config.events.contains(&LogCategory::Message)
    }

    pub(crate) fn listener_ready(&self) {
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Info,
            "listener_ready",
            record::LogFields::new,
        );
    }

    pub(crate) fn listener_shutdown(&self, reason: &'static str) {
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Info,
            "listener_shutdown",
            || record::LogFields::new().string("reason", reason),
        );
    }

    pub(crate) fn listener_stopped(&self, reason: &'static str) {
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Info,
            "listener_stopped",
            || record::LogFields::new().string("reason", reason),
        );
    }

    pub(crate) fn runtime_failed(&self, kind: ErrorKind) {
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Error,
            "runtime_failed",
            || record::LogFields::new().string("error_kind", Self::error_kind_token(kind)),
        );
    }

    pub(crate) fn listener_failed(&self, backend: Option<&str>, kind: ErrorKind) {
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Error,
            "listener_failed",
            || {
                let mut fields = record::LogFields::new()
                    .string("reason", "runtime_error")
                    .string("error_kind", Self::error_kind_token(kind));
                if let Some(backend) = backend {
                    fields = fields.string("backend", backend);
                }
                fields
            },
        );
    }

    pub(crate) fn session_accepted(&self, session_id: u64) {
        self.emit(
            LogCategory::Connection,
            LogLevel::Debug,
            "session_accepted",
            || record::LogFields::new().number("session_id", session_id),
        );
    }

    pub(crate) fn session_rejected(&self, session_id: u64) {
        self.emit(
            LogCategory::Connection,
            LogLevel::Warn,
            "session_rejected",
            || {
                record::LogFields::new()
                    .number("session_id", session_id)
                    .string("reason", "connection_limit")
            },
        );
    }

    pub(crate) fn session_closed(
        &self,
        session_id: u64,
        reason: &'static str,
        error_kind: Option<&'static str>,
    ) {
        self.emit(
            LogCategory::Connection,
            if reason == "eof" {
                LogLevel::Debug
            } else {
                LogLevel::Warn
            },
            "session_closed",
            || {
                let mut fields = record::LogFields::new()
                    .number("session_id", session_id)
                    .string("reason", reason);
                if let Some(error_kind) = error_kind {
                    fields = fields.string("error_kind", error_kind);
                }
                fields
            },
        );
    }

    pub(crate) fn authentication(&self, data: AuthenticationLogData) {
        let event = if data.succeeded {
            "authentication_succeeded"
        } else {
            "authentication_failed"
        };
        self.emit(
            LogCategory::Authentication,
            if data.succeeded {
                LogLevel::Debug
            } else {
                LogLevel::Warn
            },
            event,
            || {
                let side = match data.side {
                    AuthSide::Backend => "backend",
                    AuthSide::Exchange => "exchange",
                };
                let identity = match data.identity {
                    AuthIdentity::Proxy => "proxy",
                    AuthIdentity::Peer => "peer",
                };
                let mut fields = record::LogFields::new()
                    .number("session_id", data.session_id)
                    .string("auth_side", side)
                    .string("auth_identity", identity)
                    .string("reason", data.reason);
                if let Some(error_kind) = data.error_kind {
                    fields = fields.string("error_kind", error_kind);
                }
                fields
            },
        );
    }

    pub(crate) fn backend_connected(&self, session_id: u64, backend: &str, duration_ms: u64) {
        self.emit(
            LogCategory::Routing,
            LogLevel::Debug,
            "backend_connected",
            || {
                record::LogFields::new()
                    .number("session_id", session_id)
                    .string("backend", backend)
                    .number("duration_ms", duration_ms)
            },
        );
    }

    pub(crate) fn backend_connect_failed(
        &self,
        session_id: u64,
        backend: &str,
        duration_ms: u64,
        error_kind: &'static str,
    ) {
        self.emit(
            LogCategory::Routing,
            LogLevel::Warn,
            "backend_connect_failed",
            || {
                record::LogFields::new()
                    .number("session_id", session_id)
                    .string("backend", backend)
                    .number("duration_ms", duration_ms)
                    .string("error_kind", error_kind)
            },
        );
    }

    pub(crate) fn route_selected(&self, session_id: u64, backend: &str, reason: PolicyLogReason) {
        self.emit(
            LogCategory::Routing,
            LogLevel::Debug,
            "route_selected",
            || {
                record::LogFields::new()
                    .number("session_id", session_id)
                    .string("backend", backend)
                    .string("reason", reason.as_str())
            },
        );
    }

    pub(crate) fn route_denied(&self, session_id: u64, reason: PolicyLogReason) {
        self.emit(LogCategory::Routing, LogLevel::Warn, "route_denied", || {
            record::LogFields::new()
                .number("session_id", session_id)
                .string("reason", reason.as_str())
        });
    }

    pub(crate) fn policy_decision(&self, data: PolicyLogData<'_>) {
        let level = match data.decision {
            LogDecision::Allow => LogLevel::Debug,
            LogDecision::Deny | LogDecision::Synthetic => LogLevel::Info,
        };
        self.emit(LogCategory::Policy, level, "policy_decision", || {
            let decision_text = match data.decision {
                LogDecision::Allow => "allow",
                LogDecision::Deny => "deny",
                LogDecision::Synthetic => "synthetic",
            };
            let mut fields = record::LogFields::new()
                .number("session_id", data.session_id)
                .string("direction", data.direction)
                .string("decision", decision_text)
                .string("reason", data.reason.as_str());
            if let Some(backend) = data.backend {
                fields = fields.string("backend", backend);
            }
            fields
        });
    }

    pub(crate) fn forwarded_frame(&self, data: FrameLogData<'_>) {
        self.emit(
            LogCategory::Message,
            LogLevel::Trace,
            "frame_forwarded",
            || {
                let mut fields = record::LogFields::new()
                    .number("session_id", data.session_id)
                    .string("direction", data.direction)
                    .number("frame_bytes", data.frame_bytes as u64);
                if let Some(backend) = data.backend {
                    fields = fields.string("backend", backend);
                }
                if let Some(header) = data.header {
                    fields = fields
                        .string(
                            "message_type",
                            record::LogRecord::message_kind(header.kind()),
                        )
                        .number("serial", u64::from(header.serial()));
                    for (key, value) in [
                        ("sender", header.sender()),
                        ("destination", header.destination()),
                        ("path", header.path()),
                        ("interface", header.interface()),
                        ("member", header.member()),
                    ] {
                        if let Some(value) = value {
                            fields = fields.string(key, value);
                        }
                    }
                }
                fields
            },
        );
    }

    fn emit<F>(&self, category: LogCategory, level: LogLevel, event: &'static str, fields: F)
    where
        F: FnOnce() -> record::LogFields,
    {
        if self.config.level.rank() < level.rank()
            || !self.config.events.contains(&category)
            || self.sender.is_none()
        {
            return;
        }
        let record = record::LogFields::into_record(
            fields(),
            level,
            event,
            self.proxy.to_string(),
            self.config.format,
        );
        if let Some(sender) = self.sender.as_ref()
            && let Err(TrySendError::Full(_)) = sender.try_send(record)
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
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
}

impl PolicyLogReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Destination => "destination",
            Self::DefaultBackend => "default_backend",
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
            Self::ClientBroadcastSignalPolicy => "client_broadcast_signal_policy",
            Self::BackendMethodPolicy => "backend_method_policy",
            Self::BackendUnicastSignalPolicy => "backend_unicast_signal_policy",
            Self::BackendBroadcastSignalPolicy => "backend_broadcast_signal_policy",
            Self::VirtualManagementDecision => "virtual_management_decision",
        }
    }
}

fn writer_loop(receiver: Receiver<record::LogRecord>, summaries: Vec<DropSummary>) {
    let stderr = io::stderr();
    let mut output = stderr.lock();
    let mut output_enabled = true;
    while let Ok(mut record) = receiver.recv() {
        let proxy = record.proxy().to_owned();
        let mut bytes = record.render();
        bytes.push(b'\n');
        if output_enabled {
            if output.write_all(&bytes).is_err() {
                output_enabled = false;
                count_writer_drop(&summaries, &proxy);
            }
        } else {
            count_writer_drop(&summaries, &proxy);
        }
    }
    for summary in summaries {
        let count = summary.dropped.load(Ordering::Relaxed);
        if count == 0 || !output_enabled {
            continue;
        }
        let fields = record::LogFields::new().number("count", count);
        let mut record = record::LogFields::into_record(
            fields,
            LogLevel::Warn,
            "logging_events_dropped",
            summary.proxy,
            summary.format,
        );
        let mut bytes = record.render();
        bytes.push(b'\n');
        if output.write_all(&bytes).is_err() {
            summary.dropped.fetch_add(1, Ordering::Relaxed);
            output_enabled = false;
        }
    }
    if output_enabled {
        let _ = output.flush();
    }
}

fn count_writer_drop(summaries: &[DropSummary], proxy: &str) {
    if let Some(summary) = summaries.iter().find(|summary| summary.proxy == proxy) {
        summary.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::Ordering, mpsc::sync_channel};

    use serde_json::{Value, from_slice};

    use super::{
        LogCategory, LogFormat, LogHandle, LogLevel, LoggerRuntime, LoggingConfig, PolicyLogReason,
        record::{LogFields, MAX_FIELD_BYTES, MAX_RECORD_BYTES},
    };

    #[test]
    fn json_records_are_parseable_and_cap_unicode_fields() {
        let long_value = "é".repeat(200);
        let fields = LogFields::new().string("path", &long_value);
        assert!(fields.was_truncated());
        let mut record = LogFields::into_record(
            fields,
            LogLevel::Info,
            "listener_ready",
            String::from("portal"),
            LogFormat::Json,
        );
        let rendered = record.render();
        let parsed: Value = from_slice(&rendered).unwrap();
        assert_eq!(parsed["truncated"], true);
        assert!(parsed["path"].as_str().unwrap().len() <= 256);
        assert!(rendered.len() <= 4096);
    }

    #[test]
    fn text_records_escape_control_characters_without_extra_lines() {
        let fields = LogFields::new().string("path", "a\"b\\c\nnext\u{0001}");
        let mut record = LogFields::into_record(
            fields,
            LogLevel::Info,
            "listener_ready",
            String::from("portal"),
            LogFormat::Text,
        );
        let rendered = String::from_utf8(record.render()).unwrap();
        assert_eq!(rendered.lines().count(), 1);
        assert!(rendered.contains("path=\"a\\\"b\\\\c\\nnext\\u{1}\""));
    }

    #[test]
    fn policy_reasons_are_fixed_tokens() {
        assert_eq!(
            PolicyLogReason::DynamicPolicyTimeout.as_str(),
            "dynamic_policy_timeout"
        );
        assert_eq!(
            PolicyLogReason::ManagementInvalidMatchRule.as_str(),
            "management_invalid_match_rule"
        );
    }

    #[test]
    fn truncation_keeps_a_valid_utf8_boundary() {
        let mut truncated = false;
        let value = LogFields::truncate_string("aéz", 2, &mut truncated);
        assert_eq!(value, "a");
        assert!(truncated);
    }

    #[test]
    fn disabled_logging_does_not_start_a_writer() {
        let configs = vec![(String::from("portal"), LoggingConfig::disabled())];
        let (runtime, handles) = LoggerRuntime::start(&configs).unwrap();
        assert!(runtime.sender.is_none());
        assert!(runtime.writer.is_none());
        assert!(handles[0].sender.is_none());
    }

    #[test]
    fn rendered_records_stay_within_the_byte_limit() {
        let value = "\0".repeat(MAX_FIELD_BYTES);
        let fields = LogFields::new()
            .string("sender", &value)
            .string("destination", &value)
            .string("path", &value)
            .string("interface", &value)
            .string("member", &value);
        let mut record = LogFields::into_record(
            fields,
            LogLevel::Trace,
            "frame_forwarded",
            String::from("portal"),
            LogFormat::Json,
        );
        let rendered = record.render();
        let parsed: Value = from_slice(&rendered).unwrap();
        assert!(rendered.len() <= MAX_RECORD_BYTES);
        assert_eq!(parsed["truncated"], true);
    }

    #[test]
    fn queue_full_increments_the_proxy_counter_without_waiting() {
        let (sender, _receiver) = sync_channel(0);
        let config = LoggingConfig::new(
            LogLevel::Debug,
            LogFormat::Text,
            vec![LogCategory::Connection],
        );
        let handle = LogHandle::new("portal", config, Some(sender));
        handle.session_accepted(41);
        assert_eq!(handle.dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn message_records_require_trace_and_an_explicit_category() {
        let info = LoggingConfig::new(LogLevel::Info, LogFormat::Json, vec![LogCategory::Message]);
        let trace =
            LoggingConfig::new(LogLevel::Trace, LogFormat::Json, vec![LogCategory::Message]);
        assert!(!LogHandle::new("portal", info, None).message_enabled());
        let (sender, _receiver) = sync_channel(1);
        assert!(LogHandle::new("portal", trace, Some(sender)).message_enabled());
        assert!(!LogHandle::disabled("portal").message_enabled());
    }
}
