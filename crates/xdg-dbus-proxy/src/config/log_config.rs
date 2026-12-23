use std::collections::HashSet;

use serde::{Deserialize, Deserializer};

use crate::logging::{LogCategory, LogFormat, LogLevel, LoggingConfig};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LogFile {
    level: String,
    format: String,
    events: Vec<String>,
}

impl LogFile {
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: Deserializer<'de>,
    {
        <Self as Deserialize>::deserialize(deserializer).map(Some)
    }

    pub(super) fn normalize(proxy_name: &str, log: Option<Self>) -> Result<LoggingConfig, String> {
        let Some(log) = log else {
            return Ok(LoggingConfig::disabled());
        };
        let level = Self::normalize_level(proxy_name, &log.level)?;
        let format = Self::normalize_format(proxy_name, &log.format)?;
        let events = Self::normalize_events(proxy_name, log.events)?;
        Ok(LoggingConfig::new(level, format, events))
    }

    fn normalize_level(proxy_name: &str, value: &str) -> Result<LogLevel, String> {
        LogLevel::parse(value).ok_or_else(|| Self::unknown_value(proxy_name, "level", value))
    }

    fn normalize_format(proxy_name: &str, value: &str) -> Result<LogFormat, String> {
        LogFormat::parse(value).ok_or_else(|| Self::unknown_value(proxy_name, "format", value))
    }

    fn unknown_value(proxy_name: &str, field: &str, value: &str) -> String {
        format!("proxy {proxy_name} log.{field} has unknown value {value}")
    }

    fn normalize_events(
        proxy_name: &str,
        raw_events: Vec<String>,
    ) -> Result<Vec<LogCategory>, String> {
        let mut events = Vec::with_capacity(raw_events.len());
        let mut seen = HashSet::new();
        for event in raw_events {
            events.push(Self::normalize_event(proxy_name, event, &mut seen)?);
        }
        Ok(events)
    }

    fn normalize_event(
        proxy_name: &str,
        event: String,
        seen: &mut HashSet<LogCategory>,
    ) -> Result<LogCategory, String> {
        if event.is_empty() {
            return Err(format!(
                "proxy {proxy_name} log.events contains an empty category"
            ));
        }
        let category = Self::parse_event(proxy_name, &event)?;
        if !seen.insert(category) {
            return Err(format!(
                "proxy {proxy_name} log.events contains duplicate category {event}"
            ));
        }
        Ok(category)
    }

    fn parse_event(proxy_name: &str, event: &str) -> Result<LogCategory, String> {
        LogCategory::parse(event).ok_or_else(|| {
            format!("proxy {proxy_name} log.events contains unknown category {event}")
        })
    }
}
