use std::{
    collections::BTreeMap,
    fmt::Write as FmtWrite,
    process,
    time::{SystemTime, UNIX_EPOCH},
};

use dbus_wire::MessageKind;
use serde_json::{Map, Value, to_vec};

pub(crate) const MAX_FIELD_BYTES: usize = 256;
pub(crate) const MAX_RECORD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LogFormat {
    Text,
    Json,
}

enum FieldValue {
    String(String),
    Number(u64),
    Boolean(bool),
}

pub(crate) struct LogRecord {
    schema_version: u64,
    timestamp_unix_ms: u64,
    level: LogLevel,
    category: &'static str,
    event: &'static str,
    process_id: u32,
    proxy: String,
    format: LogFormat,
    fields: BTreeMap<&'static str, FieldValue>,
    truncated: bool,
}

pub(crate) struct LogFields {
    fields: BTreeMap<&'static str, FieldValue>,
    truncated: bool,
}

pub(crate) struct RecordMetadata {
    pub(super) level: LogLevel,
    pub(super) category: &'static str,
    pub(super) event: &'static str,
    pub(super) proxy: String,
    pub(super) format: LogFormat,
}

impl LogLevel {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    pub(super) fn rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warn => 1,
            Self::Info => 2,
            Self::Debug => 3,
            Self::Trace => 4,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl LogFormat {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

impl LogFields {
    pub(super) fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
            truncated: false,
        }
    }

    pub(super) fn string(mut self, key: &'static str, value: &str) -> Self {
        let value = Self::truncate_string(value, MAX_FIELD_BYTES, &mut self.truncated);
        self.fields.insert(key, FieldValue::String(value));
        self
    }

    pub(super) fn number(mut self, key: &'static str, value: u64) -> Self {
        self.fields.insert(key, FieldValue::Number(value));
        self
    }

    pub(super) fn boolean(mut self, key: &'static str, value: bool) -> Self {
        self.fields.insert(key, FieldValue::Boolean(value));
        self
    }

    pub(super) fn into_record(self, metadata: RecordMetadata) -> LogRecord {
        LogRecord {
            schema_version: 1,
            timestamp_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .min(u128::from(u64::MAX)) as u64,
            level: metadata.level,
            category: metadata.category,
            event: metadata.event,
            process_id: process::id(),
            proxy: metadata.proxy,
            format: metadata.format,
            fields: self.fields,
            truncated: self.truncated,
        }
    }

    #[cfg(test)]
    pub(super) fn was_truncated(&self) -> bool {
        self.truncated
    }

    pub(super) fn truncate_string(value: &str, maximum: usize, truncated: &mut bool) -> String {
        if value.len() <= maximum {
            return value.to_owned();
        }
        *truncated = true;
        let mut end = maximum.min(value.len());
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value[..end].to_owned()
    }
}

impl LogRecord {
    pub(super) fn render(&mut self) -> Vec<u8> {
        loop {
            let rendered = match self.format {
                LogFormat::Json => self.render_json(),
                LogFormat::Text => self.render_text(),
            };
            if rendered.len() <= MAX_RECORD_BYTES {
                return rendered;
            }
            let mut changed = false;
            for value in self.fields.values_mut() {
                if let FieldValue::String(value) = value
                    && !value.is_empty()
                {
                    *value = LogFields::truncate_string(value, value.len() / 2, &mut changed);
                    changed = true;
                }
            }
            if !changed {
                return Vec::new();
            }
            self.truncated = true;
        }
    }

    pub(super) fn proxy(&self) -> &str {
        &self.proxy
    }

    pub(super) fn category(&self) -> &'static str {
        self.category
    }

    pub(super) fn message_kind(kind: MessageKind) -> &'static str {
        match kind {
            MessageKind::MethodCall => "method_call",
            MessageKind::MethodReturn => "method_return",
            MessageKind::Error => "error",
            MessageKind::Signal => "signal",
            MessageKind::Unknown(_) => "unknown",
        }
    }

    fn render_json(&self) -> Vec<u8> {
        let mut object = Map::new();
        object.insert(
            String::from("schema_version"),
            Value::from(self.schema_version),
        );
        object.insert(
            String::from("timestamp_unix_ms"),
            Value::from(self.timestamp_unix_ms),
        );
        object.insert(String::from("level"), Value::from(self.level.as_str()));
        object.insert(String::from("category"), Value::from(self.category));
        object.insert(String::from("event"), Value::from(self.event));
        object.insert(String::from("process_id"), Value::from(self.process_id));
        object.insert(String::from("proxy"), Value::from(self.proxy.as_str()));
        for (key, value) in &self.fields {
            object.insert(String::from(*key), value.as_json());
        }
        if self.truncated {
            object.insert(String::from("truncated"), Value::from(true));
        }
        to_vec(&Value::Object(object)).unwrap_or_default()
    }

    fn render_text(&self) -> Vec<u8> {
        let mut output = format!(
            "schema_version={} timestamp_unix_ms={} level={} category={} event={} process_id={} proxy={}",
            self.schema_version,
            self.timestamp_unix_ms,
            self.level.as_str(),
            self.category,
            self.event,
            self.process_id,
            quote(self.proxy.as_str())
        );
        for (key, value) in &self.fields {
            let _ = write!(output, " {key}={}", value.as_text());
        }
        if self.truncated {
            output.push_str(" truncated=true");
        }
        output.into_bytes()
    }
}

impl FieldValue {
    fn as_json(&self) -> Value {
        match self {
            Self::String(value) => Value::from(value.as_str()),
            Self::Number(value) => Value::from(*value),
            Self::Boolean(value) => Value::from(*value),
        }
    }

    fn as_text(&self) -> String {
        match self {
            Self::String(value) => quote(value),
            Self::Number(value) => value.to_string(),
            Self::Boolean(value) => value.to_string(),
        }
    }
}

fn quote(value: &str) -> String {
    let mut output = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(output, "\\u{{{:x}}}", u32::from(character));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}
