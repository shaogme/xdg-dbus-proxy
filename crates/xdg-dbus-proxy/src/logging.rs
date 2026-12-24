mod record;
mod runtime;
mod types;

pub(crate) use record::{LogFields, LogFormat, LogLevel, LogRecord, RecordMetadata};
pub(crate) use runtime::LoggerRuntime;
pub(crate) use types::{LogError, PolicyLogReason};

use std::{
    array::from_fn,
    collections::HashMap,
    io::Error,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, TrySendError},
    },
    time::Instant,
};

use dbus_wire::Header;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum LogCategory {
    Lifecycle,
    Connection,
    Authentication,
    Backend,
    Routing,
    Policy,
    DynamicPolicy,
    Protocol,
    Resource,
    Message,
    Logging,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum MessageHeader {
    Path,
    Interface,
    Member,
    Sender,
    Destination,
}

#[derive(Clone)]
pub(crate) struct LoggingConfig {
    level: LogLevel,
    format: LogFormat,
    categories: Vec<LogCategory>,
    message_headers: Vec<MessageHeader>,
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
    pub(crate) error: Option<LogError>,
}

#[derive(Clone, Copy)]
pub(crate) enum LogDecision {
    Allow,
    Deny,
    Synthetic,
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

#[derive(Default)]
pub(crate) struct ShutdownReport {
    pub(crate) writer_failed: bool,
    pub(crate) writer_panicked: bool,
    pub(crate) timed_out: bool,
    pub(crate) pending_records: u64,
    pub(crate) unwritten_records: u64,
    pub(crate) report_write_failed: bool,
}

pub(super) struct DropCounters {
    by_category: [AtomicU64; 11],
}

struct DirectionStats {
    frames: u64,
    bytes: u64,
}

pub(super) struct SessionStats {
    started: Instant,
    client_to_backend: DirectionStats,
    backend_to_client: DirectionStats,
}

#[derive(Clone)]
pub(super) struct LogChannel {
    pub(super) sender: Option<SyncSender<record::LogRecord>>,
    pub(super) dropped: Arc<DropCounters>,
    pub(super) outstanding: Arc<AtomicU64>,
    pub(super) sessions: Arc<Mutex<HashMap<u64, SessionStats>>>,
}

#[derive(Clone)]
pub(crate) struct LogHandle {
    proxy: Arc<str>,
    config: Arc<LoggingConfig>,
    channel: LogChannel,
}

impl LoggingConfig {
    pub(crate) fn new(level: LogLevel, format: LogFormat, categories: Vec<LogCategory>) -> Self {
        Self::new_with_headers(level, format, categories, Vec::new())
    }

    pub(crate) fn new_with_headers(
        level: LogLevel,
        format: LogFormat,
        categories: Vec<LogCategory>,
        message_headers: Vec<MessageHeader>,
    ) -> Self {
        Self {
            level,
            format,
            categories,
            message_headers,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self::new(LogLevel::Info, LogFormat::Json, Vec::new())
    }

    pub(crate) fn has_events(&self) -> bool {
        !self.categories.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn includes(&self, category: LogCategory) -> bool {
        self.categories.contains(&category)
    }

    #[cfg(test)]
    pub(crate) fn level(&self) -> LogLevel {
        self.level
    }

    #[cfg(test)]
    pub(crate) fn format(&self) -> LogFormat {
        self.format
    }

    #[cfg(test)]
    pub(crate) fn message_headers(&self) -> &[MessageHeader] {
        &self.message_headers
    }
}

impl LogCategory {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "lifecycle" => Some(Self::Lifecycle),
            "connection" => Some(Self::Connection),
            "authentication" => Some(Self::Authentication),
            "backend" => Some(Self::Backend),
            "routing" => Some(Self::Routing),
            "policy" => Some(Self::Policy),
            "dynamic_policy" => Some(Self::DynamicPolicy),
            "protocol" => Some(Self::Protocol),
            "resource" => Some(Self::Resource),
            "message" => Some(Self::Message),
            "logging" => Some(Self::Logging),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Lifecycle => "lifecycle",
            Self::Connection => "connection",
            Self::Authentication => "authentication",
            Self::Backend => "backend",
            Self::Routing => "routing",
            Self::Policy => "policy",
            Self::DynamicPolicy => "dynamic_policy",
            Self::Protocol => "protocol",
            Self::Resource => "resource",
            Self::Message => "message",
            Self::Logging => "logging",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Lifecycle => 0,
            Self::Connection => 1,
            Self::Authentication => 2,
            Self::Backend => 3,
            Self::Routing => 4,
            Self::Policy => 5,
            Self::DynamicPolicy => 6,
            Self::Protocol => 7,
            Self::Resource => 8,
            Self::Message => 9,
            Self::Logging => 10,
        }
    }

    pub(super) fn all() -> [Self; 11] {
        [
            Self::Lifecycle,
            Self::Connection,
            Self::Authentication,
            Self::Backend,
            Self::Routing,
            Self::Policy,
            Self::DynamicPolicy,
            Self::Protocol,
            Self::Resource,
            Self::Message,
            Self::Logging,
        ]
    }
}

impl MessageHeader {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "path" => Some(Self::Path),
            "interface" => Some(Self::Interface),
            "member" => Some(Self::Member),
            "sender" => Some(Self::Sender),
            "destination" => Some(Self::Destination),
            _ => None,
        }
    }

    fn value(self, header: &Header) -> Option<&str> {
        match self {
            Self::Path => header.path(),
            Self::Interface => header.interface(),
            Self::Member => header.member(),
            Self::Sender => header.sender(),
            Self::Destination => header.destination(),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Interface => "interface",
            Self::Member => "member",
            Self::Sender => "sender",
            Self::Destination => "destination",
        }
    }
}

impl DropCounters {
    pub(super) fn new() -> Self {
        Self {
            by_category: from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub(super) fn increment(&self, category: LogCategory) {
        self.by_category[category.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn count(&self, category: LogCategory) -> u64 {
        self.by_category[category.index()].load(Ordering::Relaxed)
    }

    pub(super) fn total(&self) -> u64 {
        LogCategory::all()
            .iter()
            .map(|category| self.count(*category))
            .sum()
    }
}

impl DirectionStats {
    fn new() -> Self {
        Self {
            frames: 0,
            bytes: 0,
        }
    }

    fn record(&mut self, bytes: usize) {
        self.frames = self.frames.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }
}

impl SessionStats {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            client_to_backend: DirectionStats::new(),
            backend_to_client: DirectionStats::new(),
        }
    }
}

impl LogHandle {
    #[cfg(test)]
    pub(crate) fn disabled(proxy: &str) -> Self {
        Self::new(
            proxy,
            LoggingConfig::disabled(),
            LogChannel {
                sender: None,
                dropped: Arc::new(DropCounters::new()),
                outstanding: Arc::new(AtomicU64::new(0)),
                sessions: Arc::new(Mutex::new(HashMap::new())),
            },
        )
    }

    pub(super) fn new(proxy: &str, config: LoggingConfig, channel: LogChannel) -> Self {
        Self {
            proxy: Arc::from(proxy),
            config: Arc::new(config),
            channel,
        }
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

    pub(crate) fn runtime_failed(&self, error: &Error) {
        let log_error = LogError::from_io("runtime", error);
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Error,
            "runtime_failed",
            || Self::error_fields(record::LogFields::new(), &log_error),
        );
    }

    pub(crate) fn listener_failed(&self, backend: Option<&str>, error: &Error) {
        let log_error = LogError::from_io("listener", error);
        self.emit(
            LogCategory::Lifecycle,
            LogLevel::Error,
            "listener_failed",
            || {
                let mut fields = Self::error_fields(record::LogFields::new(), &log_error);
                if let Some(backend) = backend {
                    fields = fields.string("backend", backend);
                }
                fields
            },
        );
    }

    pub(crate) fn session_accepted(&self, session_id: u64) {
        if self.channel.sender.is_some()
            && let Ok(mut sessions) = self.channel.sessions.lock()
        {
            sessions.insert(session_id, SessionStats::new());
        }
        self.emit(
            LogCategory::Connection,
            LogLevel::Debug,
            "session_accepted",
            || record::LogFields::new().number("session_id", session_id),
        );
    }

    pub(crate) fn session_rejected(
        &self,
        session_id: u64,
        configured_limit: usize,
        observed: usize,
    ) {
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
        self.resource_limit_reached(session_id, "max_connections", configured_limit, observed);
    }

    pub(crate) fn resource_limit_reached(
        &self,
        session_id: u64,
        limit: &'static str,
        configured: usize,
        observed: usize,
    ) {
        self.emit(
            LogCategory::Resource,
            LogLevel::Warn,
            "resource_limit_reached",
            || {
                record::LogFields::new()
                    .number("session_id", session_id)
                    .string("reason", "limit_exceeded")
                    .string("limit", limit)
                    .number("configured", u64::try_from(configured).unwrap_or(u64::MAX))
                    .number("observed", u64::try_from(observed).unwrap_or(u64::MAX))
            },
        );
    }

    pub(crate) fn session_closed(
        &self,
        session_id: u64,
        reason: &'static str,
        error: Option<LogError>,
    ) {
        let statistics = self
            .channel
            .sessions
            .lock()
            .ok()
            .and_then(|mut sessions| sessions.remove(&session_id));
        let level = if reason == "eof" {
            LogLevel::Debug
        } else {
            LogLevel::Warn
        };
        self.emit(LogCategory::Connection, level, "session_closed", || {
            let mut fields = record::LogFields::new()
                .number("session_id", session_id)
                .string("reason", reason);
            if let Some(statistics) = statistics {
                fields = fields
                    .number("duration_ms", Self::elapsed_ms(statistics.started))
                    .number(
                        "frames_client_to_backend",
                        statistics.client_to_backend.frames,
                    )
                    .number(
                        "bytes_client_to_backend",
                        statistics.client_to_backend.bytes,
                    )
                    .number(
                        "frames_backend_to_client",
                        statistics.backend_to_client.frames,
                    )
                    .number(
                        "bytes_backend_to_client",
                        statistics.backend_to_client.bytes,
                    );
            }
            if let Some(error) = error.as_ref() {
                fields = Self::error_fields(fields, error);
            }
            fields
        });
        if reason == "protocol_error" {
            self.emit(
                LogCategory::Protocol,
                LogLevel::Warn,
                "protocol_error",
                || {
                    let fields = record::LogFields::new()
                        .number("session_id", session_id)
                        .string("reason", reason);
                    match error.as_ref() {
                        Some(error) => Self::error_fields(fields, error),
                        None => fields
                            .string("operation", "session")
                            .string("error_kind", "task_failed")
                            .boolean("retryable", false),
                    }
                },
            );
        }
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
                let mut fields = record::LogFields::new()
                    .number("session_id", data.session_id)
                    .string("auth_side", side)
                    .string("reason", data.reason);
                if let Some(error) = data.error.as_ref() {
                    fields = Self::error_fields(fields, error);
                }
                fields
            },
        );
    }

    pub(crate) fn backend_connected(&self, session_id: u64, backend: &str, duration_ms: u64) {
        self.emit(
            LogCategory::Backend,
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
        error: &Error,
    ) {
        let log_error = LogError::from_io("connect", error);
        self.emit(
            LogCategory::Backend,
            LogLevel::Warn,
            "backend_connect_failed",
            || {
                let fields = record::LogFields::new()
                    .number("session_id", session_id)
                    .string("backend", backend)
                    .number("duration_ms", duration_ms);
                Self::error_fields(fields, &log_error)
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

    pub(crate) fn dynamic_policy_result(
        &self,
        session_id: u64,
        result: &'static str,
        duration_ms: u64,
        error: Option<&'static str>,
    ) {
        let event = if result == "timeout" {
            "request_timeout"
        } else {
            "request_completed"
        };
        self.emit(
            LogCategory::DynamicPolicy,
            if error.is_some() {
                LogLevel::Warn
            } else {
                LogLevel::Debug
            },
            event,
            || {
                let mut fields = record::LogFields::new()
                    .number("session_id", session_id)
                    .string("result", result)
                    .number("duration_ms", duration_ms);
                if let Some(error) = error {
                    fields = fields
                        .string("operation", "policy_request")
                        .string("error_kind", error)
                        .boolean("retryable", result == "timeout" || error == "io_error");
                }
                fields
            },
        );
    }

    pub(crate) fn forwarded_frame(&self, data: FrameLogData<'_>) {
        if let Ok(mut sessions) = self.channel.sessions.lock()
            && let Some(statistics) = sessions.get_mut(&data.session_id)
        {
            match data.direction {
                "client_to_backend" => statistics.client_to_backend.record(data.frame_bytes),
                "backend_to_client" => statistics.backend_to_client.record(data.frame_bytes),
                _ => {}
            }
        }
        self.emit(
            LogCategory::Message,
            LogLevel::Trace,
            "frame_forwarded",
            || {
                let mut fields = record::LogFields::new()
                    .number("session_id", data.session_id)
                    .string("direction", data.direction)
                    .number(
                        "frame_bytes",
                        u64::try_from(data.frame_bytes).unwrap_or(u64::MAX),
                    );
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
                    for selected in &self.config.message_headers {
                        if let Some(value) = selected.value(header) {
                            fields = fields.string(selected.as_str(), value);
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
            || !self.config.categories.contains(&category)
            || self.channel.sender.is_none()
        {
            return;
        }
        let record = record::LogFields::into_record(
            fields(),
            record::RecordMetadata {
                level,
                category: category.as_str(),
                event,
                proxy: self.proxy.to_string(),
                format: self.config.format,
            },
        );
        let Some(sender) = self.channel.sender.as_ref() else {
            return;
        };
        self.channel.outstanding.fetch_add(1, Ordering::Relaxed);
        match sender.try_send(record) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.channel.outstanding.fetch_sub(1, Ordering::Relaxed);
                self.channel.dropped.increment(category);
            }
        }
    }

    fn error_fields(fields: record::LogFields, error: &LogError) -> record::LogFields {
        let mut fields = fields
            .string("operation", error.operation())
            .string("error_kind", error.error_kind())
            .boolean("retryable", error.retryable());
        if let Some(code) = error.os_error_code() {
            fields = fields.number("os_error_code", u64::from(code));
        }
        fields
    }

    fn elapsed_ms(started: Instant) -> u64 {
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::{Error, ErrorKind, Result as IoResult, Write},
        process,
        sync::{
            Arc, Mutex,
            atomic::{AtomicU64, Ordering},
            mpsc::sync_channel,
        },
        thread,
        time::Duration,
    };

    use dbus_wire::{ByteOrder, Frame, MessageBuilder, MessageKind};
    use serde_json::{Value, from_slice};

    use super::{
        DropCounters, FrameLogData, LogCategory, LogChannel, LogFormat, LogHandle, LogLevel,
        LoggerRuntime, LoggingConfig, MessageHeader, PolicyLogReason,
        record::{LogFields, MAX_FIELD_BYTES, MAX_RECORD_BYTES, RecordMetadata},
        runtime::{DropSummary, Writer, WriterReport},
    };

    use libc::ECONNREFUSED;

    #[test]
    fn json_records_have_the_fixed_schema_fields_and_bounded_values() {
        let long_value = "é".repeat(200);
        let fields = LogFields::new().string("path", &long_value);
        assert!(fields.was_truncated());
        let mut log_record = LogFields::into_record(
            fields,
            RecordMetadata {
                level: LogLevel::Info,
                category: "lifecycle",
                event: "listener_ready",
                proxy: String::from("portal"),
                format: LogFormat::Json,
            },
        );
        let rendered = log_record.render();
        let parsed: Value = from_slice(&rendered).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["category"], "lifecycle");
        assert_eq!(parsed["process_id"], process::id());
        assert_eq!(parsed["truncated"], true);
        assert!(parsed["path"].as_str().unwrap().len() <= MAX_FIELD_BYTES);
        assert!(rendered.len() <= MAX_RECORD_BYTES);
    }

    #[test]
    fn text_records_escape_control_characters_without_extra_lines() {
        let fields = LogFields::new().string("path", "a\"b\\c\nnext\u{0001}");
        let mut log_record = LogFields::into_record(
            fields,
            RecordMetadata {
                level: LogLevel::Info,
                category: "lifecycle",
                event: "listener_ready",
                proxy: String::from("portal"),
                format: LogFormat::Text,
            },
        );
        let rendered = String::from_utf8(log_record.render()).unwrap();
        assert_eq!(rendered.lines().count(), 1);
        assert!(rendered.contains("category=lifecycle"));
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
        assert!(runtime.is_disabled());
        assert!(handles[0].channel.sender.is_none());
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
        let mut log_record = LogFields::into_record(
            fields,
            RecordMetadata {
                level: LogLevel::Trace,
                category: "message",
                event: "frame_forwarded",
                proxy: String::from("portal"),
                format: LogFormat::Json,
            },
        );
        let rendered = log_record.render();
        let parsed: Value = from_slice(&rendered).unwrap();
        assert!(rendered.len() <= MAX_RECORD_BYTES);
        assert_eq!(parsed["truncated"], true);
    }

    #[test]
    fn queue_full_counts_drops_by_proxy_and_category_without_blocking() {
        let (sender, _receiver) = sync_channel(0);
        let config = LoggingConfig::new(
            LogLevel::Debug,
            LogFormat::Text,
            vec![LogCategory::Connection],
        );
        let handle = LogHandle::new(
            "portal",
            config,
            LogChannel {
                sender: Some(sender),
                dropped: Arc::new(DropCounters::new()),
                outstanding: Arc::new(AtomicU64::new(0)),
                sessions: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        handle.session_accepted(41);
        assert_eq!(handle.channel.dropped.count(LogCategory::Connection), 1);
    }

    #[test]
    fn session_close_reports_forwarded_duration_frames_and_bytes() {
        let (sender, receiver) = sync_channel(8);
        let handle = LogHandle::new(
            "portal",
            LoggingConfig::new(
                LogLevel::Trace,
                LogFormat::Json,
                vec![LogCategory::Connection, LogCategory::Message],
            ),
            LogChannel {
                sender: Some(sender),
                dropped: Arc::new(DropCounters::new()),
                outstanding: Arc::new(AtomicU64::new(0)),
                sessions: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        handle.session_accepted(41);
        handle.forwarded_frame(FrameLogData {
            session_id: 41,
            direction: "client_to_backend",
            frame_bytes: 20,
            backend: Some("session"),
            header: None,
        });
        handle.forwarded_frame(FrameLogData {
            session_id: 41,
            direction: "backend_to_client",
            frame_bytes: 10,
            backend: Some("session"),
            header: None,
        });
        handle.session_closed(41, "eof", None);

        let records = receiver
            .try_iter()
            .map(|mut log_record| from_slice::<Value>(&log_record.render()).unwrap())
            .collect::<Vec<_>>();
        let closed = records.last().unwrap();
        assert_eq!(closed["event"], "session_closed");
        assert_eq!(closed["frames_client_to_backend"], 1);
        assert_eq!(closed["bytes_client_to_backend"], 20);
        assert_eq!(closed["frames_backend_to_client"], 1);
        assert_eq!(closed["bytes_backend_to_client"], 10);
        assert!(closed["duration_ms"].is_number());
    }

    #[test]
    fn error_records_use_stable_fields_without_error_display_text() {
        let (sender, receiver) = sync_channel(1);
        let handle = LogHandle::new(
            "portal",
            LoggingConfig::new(LogLevel::Warn, LogFormat::Json, vec![LogCategory::Backend]),
            LogChannel {
                sender: Some(sender),
                dropped: Arc::new(DropCounters::new()),
                outstanding: Arc::new(AtomicU64::new(0)),
                sessions: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        let error = Error::from_raw_os_error(ECONNREFUSED);
        handle.backend_connect_failed(9, "session", 12, &error);
        let mut log_record = receiver.try_recv().unwrap();
        let output = log_record.render();
        let parsed: Value = from_slice(&output).unwrap();
        assert_eq!(parsed["operation"], "connect");
        assert_eq!(parsed["error_kind"], "connection_refused");
        assert_eq!(parsed["os_error_code"], ECONNREFUSED);
        assert_eq!(parsed["retryable"], true);
        assert!(
            !String::from_utf8(output)
                .unwrap()
                .contains("Connection refused")
        );
    }

    #[test]
    fn message_headers_are_only_emitted_when_explicitly_selected() {
        let bytes = MessageBuilder::new(MessageKind::MethodCall, 9, ByteOrder::Little)
            .destination("org.example.Secret")
            .path("/org/example/Secret")
            .interface("org.example.Secret1")
            .member("Reveal")
            .build()
            .unwrap();
        let frame = Frame::parse(bytes, 4096).unwrap();
        let mut records = Vec::new();
        for headers in [
            Vec::new(),
            vec![MessageHeader::Interface, MessageHeader::Member],
        ] {
            let (sender, receiver) = sync_channel(2);
            let config = LoggingConfig::new_with_headers(
                LogLevel::Trace,
                LogFormat::Json,
                vec![LogCategory::Message],
                headers,
            );
            let handle = LogHandle::new(
                "portal",
                config,
                LogChannel {
                    sender: Some(sender),
                    dropped: Arc::new(DropCounters::new()),
                    outstanding: Arc::new(AtomicU64::new(0)),
                    sessions: Arc::new(Mutex::new(HashMap::new())),
                },
            );
            handle.forwarded_frame(FrameLogData {
                session_id: 5,
                direction: "client_to_backend",
                frame_bytes: frame.bytes().len(),
                backend: Some("session"),
                header: Some(frame.header()),
            });
            let mut log_record = receiver.try_recv().unwrap();
            records.push(from_slice::<Value>(&log_record.render()).unwrap());
        }
        assert_eq!(records[0]["message_type"], "method_call");
        assert_eq!(records[0]["serial"], 9);
        assert!(records[0].get("path").is_none());
        assert!(records[0].get("destination").is_none());
        assert_eq!(records[1]["interface"], "org.example.Secret1");
        assert_eq!(records[1]["member"], "Reveal");
        assert!(records[1].get("path").is_none());
        assert!(records[1].get("destination").is_none());
    }

    #[test]
    fn writer_drains_queued_records_and_reports_category_drops() {
        let (sender, receiver) = sync_channel(2);
        let outstanding = Arc::new(AtomicU64::new(1));
        let fields = LogFields::new().number("session_id", 12);
        sender
            .send(LogFields::into_record(
                fields,
                RecordMetadata {
                    level: LogLevel::Info,
                    category: "connection",
                    event: "session_closed",
                    proxy: String::from("portal"),
                    format: LogFormat::Json,
                },
            ))
            .unwrap();
        drop(sender);
        let dropped = Arc::new(DropCounters::new());
        dropped.increment(LogCategory::Message);
        let summary = DropSummary {
            proxy: String::from("portal"),
            format: LogFormat::Json,
            dropped,
        };
        let mut output = Vec::new();
        let report = Writer::run(
            receiver,
            vec![summary],
            Arc::clone(&outstanding),
            &mut output,
        );
        assert!(!report.failed);
        assert_eq!(outstanding.load(Ordering::Relaxed), 0);
        let lines = String::from_utf8(output).unwrap();
        assert!(lines.contains("\"event\":\"session_closed\""));
        assert!(lines.contains("\"event\":\"queue_records_dropped\""));
        assert!(lines.contains("\"dropped_category\":\"message\""));
    }

    #[test]
    fn writer_failure_tracks_records_that_could_not_be_written() {
        struct FailingWriter;

        impl Write for FailingWriter {
            fn write(&mut self, _: &[u8]) -> IoResult<usize> {
                Err(Error::new(ErrorKind::BrokenPipe, "closed"))
            }

            fn flush(&mut self) -> IoResult<()> {
                Ok(())
            }
        }

        let (sender, receiver) = sync_channel(2);
        let outstanding = Arc::new(AtomicU64::new(2));
        for session_id in [1, 2] {
            sender
                .send(LogFields::into_record(
                    LogFields::new().number("session_id", session_id),
                    RecordMetadata {
                        level: LogLevel::Info,
                        category: "connection",
                        event: "session_closed",
                        proxy: String::from("portal"),
                        format: LogFormat::Json,
                    },
                ))
                .unwrap();
        }
        drop(sender);
        let report = Writer::run(
            receiver,
            vec![DropSummary {
                proxy: String::from("portal"),
                format: LogFormat::Json,
                dropped: Arc::new(DropCounters::new()),
            }],
            Arc::clone(&outstanding),
            FailingWriter,
        );
        assert!(report.failed);
        assert_eq!(report.unwritten_records, 2);
        assert_eq!(outstanding.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn shutdown_timeout_exposes_pending_records_and_retains_the_join_handle() {
        let (sender, _receiver) = sync_channel(1);
        let writer = thread::spawn(|| {
            thread::sleep(Duration::from_millis(300));
            WriterReport {
                failed: false,
                unwritten_records: 0,
            }
        });
        let mut runtime =
            LoggerRuntime::with_pending_writer(sender, writer, Arc::new(AtomicU64::new(3)));
        let report = runtime.shutdown();
        assert!(report.timed_out);
        assert_eq!(report.pending_records, 3);
        assert!(runtime.has_writer());
    }
}
