use std::collections::HashSet;

use serde::{Deserialize, Deserializer};

use crate::logging::{LogCategory, LogFormat, LogLevel, LoggingConfig, MessageHeader};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LogFile {
    level: String,
    format: String,
    categories: Vec<String>,
    #[serde(default)]
    message_headers: Vec<String>,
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
        let categories = Self::normalize_categories(proxy_name, log.categories)?;
        let message_headers = Self::normalize_message_headers(proxy_name, log.message_headers)?;
        Ok(LoggingConfig::new_with_headers(
            level,
            format,
            categories,
            message_headers,
        ))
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

    fn normalize_categories(
        proxy_name: &str,
        raw_categories: Vec<String>,
    ) -> Result<Vec<LogCategory>, String> {
        if raw_categories.is_empty() {
            return Err(format!(
                "proxy {proxy_name} log.categories must contain at least one category"
            ));
        }
        let mut categories = Vec::with_capacity(raw_categories.len());
        let mut seen = HashSet::new();
        for category in raw_categories {
            categories.push(Self::normalize_category(proxy_name, category, &mut seen)?);
        }
        Ok(categories)
    }

    fn normalize_category(
        proxy_name: &str,
        category_name: String,
        seen: &mut HashSet<LogCategory>,
    ) -> Result<LogCategory, String> {
        if category_name.is_empty() {
            return Err(format!(
                "proxy {proxy_name} log.categories contains an empty category"
            ));
        }
        let category = Self::parse_category(proxy_name, &category_name)?;
        if !seen.insert(category) {
            return Err(format!(
                "proxy {proxy_name} log.categories contains duplicate category {category_name}"
            ));
        }
        Ok(category)
    }

    fn parse_category(proxy_name: &str, category: &str) -> Result<LogCategory, String> {
        LogCategory::parse(category).ok_or_else(|| {
            format!("proxy {proxy_name} log.categories contains unknown category {category}")
        })
    }

    fn normalize_message_headers(
        proxy_name: &str,
        raw_headers: Vec<String>,
    ) -> Result<Vec<MessageHeader>, String> {
        let mut headers = Vec::with_capacity(raw_headers.len());
        let mut seen = HashSet::new();
        for header_name in raw_headers {
            let header = MessageHeader::parse(&header_name).ok_or_else(|| {
                format!(
                    "proxy {proxy_name} log.message_headers contains unknown field {header_name}"
                )
            })?;
            if !seen.insert(header) {
                return Err(format!(
                    "proxy {proxy_name} log.message_headers contains duplicate field {header_name}"
                ));
            }
            headers.push(header);
        }
        Ok(headers)
    }
}
