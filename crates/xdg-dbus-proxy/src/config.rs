mod log_config;
mod policy;

use std::{
    collections::{HashMap, HashSet},
    fmt::{Formatter, Result as FmtResult},
    fs,
    io::Error as IoError,
    mem::zeroed,
    os::fd::RawFd,
    path::Path,
    time::Duration,
};

use dbus_wire::MAX_MESSAGE_BYTES;
use libc::{S_IFMT, S_IFSOCK, fstat, stat};
use proxy_policy::{AliasSpec, NamePattern, NamePatternKind, RouteRule, Router};
use proxy_runtime::DynamicPolicyConfig;
use proxy_transport::{MAX_ANCILLARY_READ_BYTES, MAX_QUEUED_FDS};
use serde::{
    Deserialize, Deserializer,
    de::{Error as DeError, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value, from_slice, from_value};

use crate::runtime::{ListenerPlan, ProxyPlan, RunPlan, Runtime, RuntimeLimits};
use log_config::LogFile;
use policy::{PolicyConfig, PolicyFile};

const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendFile {
    name: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum ListenerFile {
    #[serde(rename = "path")]
    Path {
        path: String,
        #[serde(default)]
        remove_stale_socket: bool,
    },
    #[serde(rename = "fd")]
    Fd { fd: u32 },
    #[serde(rename = "systemd")]
    Systemd { fd_name: String },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModeFile {
    Opaque,
    Filter,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NamePatternKindFile {
    Exact,
    Namespace,
    PidId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasFile {
    backend: String,
    source: String,
    visible: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DynamicPolicyFile {
    socket_path: String,
    timeout_ms: u64,
    allowed_uid: Option<u32>,
    max_frame_bytes: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    max_connections: Option<usize>,
    max_names_per_backend: Option<usize>,
    max_message_bytes: Option<usize>,
    max_fds_per_message: Option<usize>,
    max_queued_fds_per_session: Option<usize>,
    max_queued_bytes_per_direction: Option<usize>,
    max_total_queued_bytes: Option<usize>,
    max_pending_replies_per_session: Option<usize>,
    max_args_bytes: Option<usize>,
    max_args_count: Option<usize>,
    max_auth_line_bytes: Option<usize>,
    max_auth_buffer_bytes: Option<usize>,
    auth_timeout_ms: Option<u64>,
    reply_timeout_ms: Option<u64>,
    policy_timeout_ms: Option<u64>,
    drain_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamePatternFile {
    kind: NamePatternKindFile,
    base: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    name: NamePatternFile,
    backend: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyFile {
    name: String,
    listener: ListenerFile,
    mode: ModeFile,
    default_backend: Option<String>,
    #[serde(default)]
    routes: Vec<RouteFile>,
    #[serde(default)]
    deny: Vec<NamePatternFile>,
    #[serde(default)]
    aliases: Vec<AliasFile>,
    policy: Option<PolicyFile>,
    auth_identity: Option<String>,
    #[serde(default, deserialize_with = "log_config::LogFile::deserialize")]
    log: Option<LogFile>,
    dynamic_policy: Option<DynamicPolicyFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    version: u32,
    backends: Vec<BackendFile>,
    proxies: Vec<ProxyFile>,
    limits: Option<LimitsFile>,
}

enum StrictValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<StrictValue>),
    Object(Map<String, Value>),
}

struct StrictValueVisitor;

pub(crate) struct Config;

impl Config {
    pub(crate) fn load(path: &Path) -> Result<RunPlan, String> {
        let bytes = fs::read(path).map_err(|error| format!("cannot read config: {error}"))?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err("configuration exceeds the 4 MiB input limit".to_owned());
        }
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<RunPlan, String> {
        let strict = from_slice::<StrictValue>(bytes)
            .map_err(|error| format!("invalid JSON configuration: {error}"))?;
        let value = strict.into_value();
        reject_removed_sloppy_names(&value)?;
        reject_removed_logging_events(&value)?;
        reject_removed_start_services(&value)?;
        reject_removed_policy_fields(&value)?;
        let config = from_value::<ConfigFile>(value)
            .map_err(|error| format!("invalid configuration shape: {error}"))?;
        validate_config(config)
    }
}

fn reject_removed_logging_events(value: &Value) -> Result<(), String> {
    let Some(proxies) = value.get("proxies").and_then(Value::as_array) else {
        return Ok(());
    };
    if proxies.iter().any(|proxy| {
        proxy
            .as_object()
            .and_then(|fields| fields.get("log"))
            .and_then(Value::as_object)
            .is_some_and(|fields| fields.contains_key("events"))
    }) {
        return Err(
            "log.events was removed; rename it to log.categories (configuration version remains 1)"
                .to_owned(),
        );
    }
    Ok(())
}

fn reject_removed_sloppy_names(value: &Value) -> Result<(), String> {
    let Some(proxies) = value.get("proxies").and_then(Value::as_array) else {
        return Ok(());
    };
    if proxies.iter().any(|proxy| {
        proxy
            .as_object()
            .is_some_and(|fields| fields.contains_key("sloppy_names"))
    }) {
        return Err(
            "sloppy_names was removed; migrate it to policy.see with {\"kind\":\"unique\"}"
                .to_owned(),
        );
    }
    Ok(())
}

fn reject_removed_start_services(value: &Value) -> Result<(), String> {
    let Some(proxies) = value.get("proxies").and_then(Value::as_array) else {
        return Ok(());
    };
    if proxies.iter().any(|proxy| {
        proxy
            .as_object()
            .and_then(|fields| fields.get("policy"))
            .and_then(Value::as_object)
            .is_some_and(|fields| fields.contains_key("start_services"))
    }) {
        return Err(
            "policy.start_services was removed; migrate it to policy.activation.start (configuration version remains 1)"
                .to_owned(),
        );
    }
    Ok(())
}

fn reject_removed_policy_fields(value: &Value) -> Result<(), String> {
    let Some(proxies) = value.get("proxies").and_then(Value::as_array) else {
        return Ok(());
    };
    let replacements = [
        ("calls", "client_calls"),
        ("broadcasts", "backend_broadcast_signals"),
        ("callbacks", "inbound.backend.method_calls"),
        ("unicast_signals", "inbound.backend.unicast_signals"),
        ("backend_callbacks", "inbound.backend.method_calls"),
        ("backend_unicast_signals", "inbound.backend.unicast_signals"),
    ];
    for proxy in proxies {
        let Some(policy) = proxy
            .as_object()
            .and_then(|fields| fields.get("policy"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (removed, replacement) in replacements {
            if policy.contains_key(removed) {
                return Err(format!(
                    "policy.{removed} was removed; use policy.{replacement} (configuration version remains 1)"
                ));
            }
        }
    }
    Ok(())
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

impl StrictValue {
    fn into_value(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(value),
            Self::Number(value) => Value::Number(value),
            Self::String(value) => Value::String(value),
            Self::Array(values) => {
                Value::Array(values.into_iter().map(StrictValue::into_value).collect())
            }
            Self::Object(values) => Value::Object(values),
        }
    }
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("a JSON value with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictValue::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictValue::Number(Number::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictValue::Number(Number::from(value)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Number::from_f64(value)
            .map(StrictValue::Number)
            .ok_or_else(|| E::custom("JSON number is not finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictValue::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<StrictValue>()? {
            values.push(value);
        }
        Ok(StrictValue::Array(values))
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = map;
        let mut values = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(A::Error::custom(format!("duplicate object key: {key}")));
            }
            let value = map.next_value::<StrictValue>()?.into_value();
            values.insert(key, value);
        }
        Ok(StrictValue::Object(values))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictValue::Null)
    }
}

fn validate_config(config: ConfigFile) -> Result<RunPlan, String> {
    if config.version != 1 {
        return Err("configuration version must be 1".to_owned());
    }
    if config.backends.is_empty() || config.proxies.is_empty() {
        return Err("configuration needs at least one backend and one proxy".to_owned());
    }
    let mut backend_addresses = HashMap::new();
    for backend in config.backends {
        validate_identifier(&backend.name, "backend")?;
        Runtime::validate_backend_address(&backend.address)
            .map_err(|error| format!("backend {} has an invalid address: {error}", backend.name))?;
        if backend_addresses
            .insert(backend.name.clone(), backend.address)
            .is_some()
        {
            return Err(format!("duplicate backend name: {}", backend.name));
        }
    }
    let (limits, total_queued_bytes) = parse_limits(config.limits.unwrap_or_default())?;
    let mut proxy_names = HashSet::new();
    let mut listener_paths = HashSet::new();
    let mut listener_fds = HashSet::new();
    let mut listener_sockets = HashSet::new();
    let mut systemd_names = HashSet::new();
    let mut proxies = Vec::with_capacity(config.proxies.len());
    for proxy in config.proxies {
        validate_identifier(&proxy.name, "proxy")?;
        if !proxy_names.insert(proxy.name.clone()) {
            return Err(format!("duplicate proxy name: {}", proxy.name));
        }
        let logging = LogFile::normalize(&proxy.name, proxy.log)?;
        let listener = convert_listener(
            proxy.listener,
            &mut listener_paths,
            &mut listener_fds,
            &mut listener_sockets,
            &mut systemd_names,
        )?;
        let filter = matches!(proxy.mode, ModeFile::Filter);
        if filter && proxy.policy.is_none() {
            return Err(format!("filter proxy {} requires a policy", proxy.name));
        }
        if !filter && (proxy.policy.is_some() || proxy.dynamic_policy.is_some()) {
            return Err(format!("opaque proxy {} cannot define policy", proxy.name));
        }
        let default_backend = proxy.default_backend.clone();
        let has_routing_rules =
            !proxy.routes.is_empty() || !proxy.deny.is_empty() || !proxy.aliases.is_empty();
        if let Some(name) = default_backend.as_ref() {
            if !backend_addresses.contains_key(name) {
                return Err(format!("proxy {} uses unknown backend {name}", proxy.name));
            }
        }
        let routes = proxy
            .routes
            .into_iter()
            .map(|route| {
                Ok(RouteRule::new(
                    convert_name_pattern(route.name)?,
                    route.backend,
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let deny = proxy
            .deny
            .into_iter()
            .map(convert_name_pattern)
            .collect::<Result<Vec<_>, _>>()?;
        let aliases = proxy
            .aliases
            .into_iter()
            .map(|alias| AliasSpec::new(alias.backend, alias.source, alias.visible))
            .collect::<Vec<_>>();
        let router = Router::new(
            backend_addresses.keys().cloned(),
            default_backend.clone(),
            routes,
            deny,
            aliases,
        )
        .map_err(|error| format!("proxy {} has invalid routing: {error:?}", proxy.name))?;
        if matches!(proxy.mode, ModeFile::Opaque) && default_backend.is_none() {
            return Err(format!(
                "opaque proxy {} requires a default backend",
                proxy.name
            ));
        }
        if matches!(proxy.mode, ModeFile::Opaque) && has_routing_rules {
            return Err(format!(
                "opaque proxy {} has routing rules that the current session runtime cannot apply",
                proxy.name
            ));
        }
        if filter && default_backend.is_none() {
            return Err(format!(
                "filter proxy {} requires a default_backend",
                proxy.name
            ));
        }
        let policy = proxy
            .policy
            .map(PolicyConfig::convert)
            .transpose()?
            .unwrap_or_default();
        policy
            .validate_activation_backends(&router)
            .map_err(|error| {
                format!(
                    "proxy {} has invalid activation policy: {error:?}",
                    proxy.name
                )
            })?;
        let dynamic_policy = proxy
            .dynamic_policy
            .map(|dynamic| {
                let timeout = Duration::from_millis(dynamic.timeout_ms);
                let maximum = dynamic.max_frame_bytes.unwrap_or(MAX_MESSAGE_BYTES);
                DynamicPolicyConfig::new(dynamic.socket_path, dynamic.allowed_uid, timeout, maximum)
                    .and_then(|config| config.with_timeout_cap(limits.values().policy_timeout))
                    .map_err(|error| {
                        format!("proxy {} has invalid dynamic policy: {error:?}", proxy.name)
                    })
            })
            .transpose()?;
        let auth_identity = proxy.auth_identity.unwrap_or_else(|| String::from("proxy"));
        if !matches!(auth_identity.as_str(), "proxy" | "peer") {
            return Err(format!("proxy {} has invalid auth_identity", proxy.name));
        }
        if let Some(backend) = default_backend {
            let address = backend_addresses
                .get(&backend)
                .ok_or_else(|| format!("proxy {} uses unknown backend {backend}", proxy.name))?
                .clone();
            proxies.push(ProxyPlan {
                proxy_name: proxy.name,
                address,
                backend_addresses: backend_addresses.clone(),
                listener,
                filter,
                logging,
                auth_identity,
                policy,
                router,
                dynamic_policy,
            });
        } else {
            return Err(format!(
                "proxy {} requires default_backend in this runtime",
                proxy.name
            ));
        }
    }
    let maximum_output_streams = proxies
        .iter()
        .map(|proxy| {
            if proxy.filter {
                proxy
                    .router
                    .backend_names()
                    .count()
                    .checked_add(1)
                    .ok_or_else(|| "proxy output stream count overflows".to_owned())
            } else {
                Ok(2)
            }
        })
        .collect::<Result<Vec<_>, String>>()?
        .into_iter()
        .max()
        .unwrap_or(2);
    let limits = apply_total_queue_budget(limits, total_queued_bytes, maximum_output_streams)?;
    Ok(RunPlan {
        readiness_fd: None,
        proxies,
        limits,
    })
}

fn convert_listener(
    listener: ListenerFile,
    paths: &mut HashSet<String>,
    fds: &mut HashSet<u32>,
    sockets: &mut HashSet<(u64, u64)>,
    systemd_names: &mut HashSet<String>,
) -> Result<ListenerPlan, String> {
    match listener {
        ListenerFile::Path {
            path,
            remove_stale_socket,
        } => {
            if path.is_empty() {
                return Err("listener path must not be empty".to_owned());
            }
            if !paths.insert(path.clone()) {
                return Err(format!("duplicate listener path: {path}"));
            }
            Ok(ListenerPlan::Path {
                path: path.into(),
                remove_stale_socket,
            })
        }
        ListenerFile::Fd { fd } => {
            if !fds.insert(fd) {
                return Err(format!("duplicate listener FD: {fd}"));
            }
            let descriptor = i32::try_from(fd)
                .map_err(|_| "listener FD exceeds the platform descriptor range".to_owned())?;
            if let Some(identity) = listener_socket_identity(descriptor)?
                && !sockets.insert(identity)
            {
                return Err(
                    "duplicate listener socket: multiple FDs refer to the same socket".to_owned(),
                );
            }
            Ok(ListenerPlan::Fd { descriptor })
        }
        ListenerFile::Systemd { fd_name } => {
            if fd_name.is_empty() || !systemd_names.insert(fd_name.clone()) {
                return Err("systemd listener names must be non-empty and unique".to_owned());
            }
            Ok(ListenerPlan::Systemd { fd_name })
        }
    }
}

fn listener_socket_identity(descriptor: RawFd) -> Result<Option<(u64, u64)>, String> {
    let mut status = unsafe { zeroed::<stat>() };
    if unsafe { fstat(descriptor, &mut status) } < 0 {
        return Err(format!(
            "listener FD {descriptor} is invalid: {}",
            IoError::last_os_error()
        ));
    }
    if status.st_mode & S_IFMT != S_IFSOCK {
        return Ok(None);
    }
    Ok(Some((status.st_dev as u64, status.st_ino as u64)))
}

fn convert_name_pattern(pattern: NamePatternFile) -> Result<NamePattern, String> {
    let kind = match pattern.kind {
        NamePatternKindFile::Exact => NamePatternKind::Exact,
        NamePatternKindFile::Namespace => NamePatternKind::Namespace,
        NamePatternKindFile::PidId => NamePatternKind::PidId,
    };
    NamePattern::new(kind, pattern.base).map_err(|error| format!("invalid name pattern: {error:?}"))
}

fn parse_limits(limits: LimitsFile) -> Result<(RuntimeLimits, Option<usize>), String> {
    let mut parsed = RuntimeLimits::default().values();
    if let Some(value) = limits.max_connections {
        parsed.max_connections = positive(value, "max_connections")?;
    }
    if let Some(value) = limits.max_names_per_backend {
        parsed.max_names_per_backend = positive(value, "max_names_per_backend")?;
    }
    if let Some(value) = limits.max_message_bytes {
        parsed.max_message_bytes = positive(value, "max_message_bytes")?;
        if parsed.max_message_bytes > MAX_MESSAGE_BYTES {
            return Err("max_message_bytes exceeds the D-Bus message limit".to_owned());
        }
    }
    if let Some(value) = limits.max_fds_per_message {
        parsed.max_fds_per_message = positive(value, "max_fds_per_message")?;
        if parsed.max_fds_per_message > 253 {
            return Err("max_fds_per_message exceeds the SCM_RIGHTS limit".to_owned());
        }
    }
    if let Some(value) = limits.max_queued_fds_per_session {
        parsed.max_queued_fds_per_session = positive(value, "max_queued_fds_per_session")?;
        if parsed.max_queued_fds_per_session < parsed.max_fds_per_message
            || parsed.max_queued_fds_per_session > MAX_QUEUED_FDS
        {
            return Err(
                "max_queued_fds_per_session must fit one maximum-sized message and stay supported"
                    .to_owned(),
            );
        }
    }
    if let Some(value) = limits.max_pending_replies_per_session {
        parsed.max_pending_replies_per_session =
            positive(value, "max_pending_replies_per_session")?;
    }
    if let Some(value) = limits.max_args_bytes {
        parsed.max_args_bytes = positive(value, "max_args_bytes")?;
    }
    if let Some(value) = limits.max_args_count {
        parsed.max_args_count = positive(value, "max_args_count")?;
    }
    if let Some(value) = limits.max_queued_bytes_per_direction {
        parsed.max_queued_bytes_per_direction = positive(value, "max_queued_bytes_per_direction")?;
        if parsed.max_queued_bytes_per_direction < parsed.max_message_bytes {
            return Err("queued byte limit must fit one maximum-sized message".to_owned());
        }
    }
    if let Some(value) = limits.auth_timeout_ms {
        parsed.auth_timeout = Duration::from_millis(positive_u64(value, "auth_timeout_ms")?);
    }
    if let Some(value) = limits.reply_timeout_ms {
        parsed.reply_timeout = Duration::from_millis(positive_u64(value, "reply_timeout_ms")?);
    }
    if let Some(value) = limits.drain_timeout_ms {
        parsed.drain_timeout = Duration::from_millis(positive_u64(value, "drain_timeout_ms")?);
    }
    if let Some(value) = limits.max_auth_line_bytes {
        parsed.max_auth_line_bytes = positive(value, "max_auth_line_bytes")?;
    }
    if let Some(value) = limits.max_auth_buffer_bytes {
        parsed.max_auth_buffer_bytes = positive(value, "max_auth_buffer_bytes")?;
    }
    let minimum_auth_buffer_bytes = parsed
        .max_auth_line_bytes
        .checked_add(2)
        .ok_or_else(|| "max_auth_line_bytes is too large".to_owned())?;
    if parsed.max_auth_buffer_bytes < minimum_auth_buffer_bytes {
        return Err(
            "max_auth_buffer_bytes must fit max_auth_line_bytes and its CRLF terminator".to_owned(),
        );
    }
    if let Some(value) = limits.policy_timeout_ms {
        parsed.policy_timeout = Duration::from_millis(positive_u64(value, "policy_timeout_ms")?);
    }
    let total_queued_bytes = limits
        .max_total_queued_bytes
        .map(|value| positive(value, "max_total_queued_bytes"))
        .transpose()?;
    Ok((RuntimeLimits::from_values(parsed), total_queued_bytes))
}

fn apply_total_queue_budget(
    limits: RuntimeLimits,
    total_queued_bytes: Option<usize>,
    maximum_output_streams: usize,
) -> Result<RuntimeLimits, String> {
    let Some(total) = total_queued_bytes else {
        return Ok(limits);
    };
    let mut values = limits.values();
    let per_connection = values
        .max_queued_bytes_per_direction
        .checked_mul(maximum_output_streams)
        .ok_or_else(|| "total queued byte limit overflows".to_owned())?;
    let input_bytes_per_stream = values
        .max_message_bytes
        .checked_add(MAX_ANCILLARY_READ_BYTES)
        .ok_or_else(|| "total input buffer limit overflows".to_owned())?;
    let input_budget = input_bytes_per_stream
        .checked_mul(maximum_output_streams)
        .ok_or_else(|| "total input buffer limit overflows".to_owned())?;
    let per_connection = per_connection
        .checked_add(input_budget)
        .ok_or_else(|| "total queued byte limit overflows".to_owned())?;
    values.max_connections = values.max_connections.min(total / per_connection);
    if values.max_connections == 0 {
        return Err(
            "max_total_queued_bytes cannot hold one proxy session's input and output buffers"
                .to_owned(),
        );
    }
    Ok(RuntimeLimits::from_values(values))
}

fn validate_identifier(value: &str, kind: &str) -> Result<(), String> {
    let mut bytes = value.bytes();
    if value.len() > 63
        || !matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(format!("invalid {kind} identifier: {value}"));
    }
    Ok(())
}

fn positive(value: usize, name: &str) -> Result<usize, String> {
    if value == 0 {
        Err(format!("{name} must be positive"))
    } else {
        Ok(value)
    }
}

fn positive_u64(value: u64, name: &str) -> Result<u64, String> {
    if value == 0 {
        Err(format!("{name} must be positive"))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::net::UnixListener,
        },
        path::Path,
        process,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use libc::{F_DUPFD_CLOEXEC, fcntl};

    use super::Config;
    use crate::logging::{LogCategory, LogFormat, LogLevel, MessageHeader};

    const OPAQUE_CONFIG: &str = r#"{
        "version": 1,
        "backends": [{"name": "host", "address": "unix:path=/run/user/1000/bus"}],
        "proxies": [{
            "name": "session",
            "listener": {"kind": "path", "path": "/tmp/session.sock"},
            "mode": "opaque",
            "default_backend": "host"
        }]
    }"#;

    const FILTER_CONFIG: &str = r#"{
        "version": 1,
        "backends": [{"name": "host", "address": "unix:path=/run/user/1000/bus"}],
        "proxies": [{
            "name": "session",
            "listener": {"kind": "path", "path": "/tmp/session.sock"},
            "mode": "filter",
            "default_backend": "host",
            "aliases": [{"backend": "host", "source": "org.example.Service", "visible": "org.example.Visible"}],
            "policy": {"talk": [{"kind": "exact", "base": "org.example.Visible"}]}
        }]
    }"#;

    fn parse_error(config: &str) -> String {
        match Config::parse(config.as_bytes()) {
            Ok(_) => panic!("configuration unexpectedly parsed"),
            Err(error) => error,
        }
    }

    #[test]
    fn validates_minimal_opaque_configuration() {
        let plan = Config::parse(OPAQUE_CONFIG.as_bytes()).unwrap();
        assert_eq!(plan.proxies.len(), 1);
        assert!(!plan.proxies[0].filter);
        assert!(!plan.proxies[0].logging.has_events());
    }

    #[test]
    fn version_one_accepts_pid_id_and_rejects_pid_suffix() {
        let pid_id = FILTER_CONFIG.replace(
            "\"kind\": \"exact\", \"base\": \"org.example.Visible\"",
            "\"kind\": \"pid_id\", \"base\": \"org.example.Visible\"",
        );
        assert!(Config::parse(pid_id.as_bytes()).is_ok());

        let pid_suffix = pid_id.replace("\"pid_id\"", "\"pid_suffix\"");
        assert!(parse_error(&pid_suffix).contains("pid_suffix"));
    }

    #[test]
    fn version_one_accepts_unique_selectors_for_policy_rules() {
        let unique = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            "\"policy\": {\"see\": [{\"kind\": \"unique\"}], \"talk\": [{\"kind\": \"unique\"}], \"client_calls\": [{\"name\": {\"kind\": \"unique\"}, \"member\": \"Ping\"}], \"backend_broadcast_signals\": [{\"name\": {\"kind\": \"unique\"}, \"member\": \"Changed\"}]}",
        );

        assert!(Config::parse(unique.as_bytes()).is_ok());
        assert!(
            parse_error(&unique.replace("\"kind\": \"unique\"", "\"kind\": \"any\""))
                .contains("any")
        );
    }

    #[test]
    fn version_one_accepts_directional_signal_policy_fields() {
        let configured = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            "\"policy\": {\"client_calls\": [{\"name\": {\"kind\": \"exact\", \"base\": \"org.example.Visible\"}, \"member\": \"Identify\"}], \"client_broadcast_signals\": [{\"path\": {\"kind\": \"exact\", \"value\": \"/com/canonical/dbusmenu\"}, \"interface\": \"com.canonical.dbusmenu\", \"member\": \"LayoutUpdated\"}], \"backend_broadcast_signals\": [{\"name\": {\"kind\": \"exact\", \"base\": \"org.example.Service\"}, \"interface\": \"org.example.Events\", \"member\": \"Changed\"}], \"inbound\": {\"backend\": {\"method_calls\": [], \"unicast_signals\": []}}}",
        );

        assert!(Config::parse(configured.as_bytes()).is_ok());
        assert!(configured.contains("\"version\": 1"));
    }

    #[test]
    fn version_one_reports_migration_names_for_removed_policy_fields() {
        let old_policy =
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}";
        for (old, new) in [
            ("calls", "client_calls"),
            ("broadcasts", "backend_broadcast_signals"),
            ("callbacks", "inbound.backend.method_calls"),
            ("unicast_signals", "inbound.backend.unicast_signals"),
            ("backend_callbacks", "inbound.backend.method_calls"),
            ("backend_unicast_signals", "inbound.backend.unicast_signals"),
        ] {
            let legacy =
                FILTER_CONFIG.replace(old_policy, &format!("\"policy\": {{\"{old}\": []}}"));
            let error = parse_error(&legacy);
            assert!(
                error.contains(&format!("policy.{old} was removed")),
                "{error}"
            );
            assert!(error.contains(&format!("policy.{new}")), "{error}");
            assert!(error.contains("version remains 1"), "{error}");
        }
    }

    #[test]
    fn version_one_accepts_independent_backend_scoped_activation_selectors() {
        let configured = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            "\"policy\": {\"activation\": {\"start\": [{\"kind\": \"exact\", \"base\": \"org.freedesktop.portal.Desktop\", \"backend\": \"host\"}, {\"kind\": \"namespace\", \"base\": \"org.example.Helper\"}], \"list\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\", \"backend\": \"host\"}]}}",
        );
        let plan = Config::parse(configured.as_bytes()).unwrap();
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.freedesktop.portal.Desktop", "host")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Helper", "host")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Helper", "other")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Helper.Profile", "host")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Helper2", "host")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Other", "host")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.freedesktop.portal.Desktop", "other")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_list("org.example.Visible", "host")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_list("org.example.Helper", "host")
        );

        let exact_selector =
            r#"{"kind": "exact", "base": "org.freedesktop.portal.Desktop", "backend": "host"}"#;
        let invalid_selectors = [
            r#""org.freedesktop.portal.Desktop""#,
            r#"{"kind":"pid_id","base":"org.example.Helper"}"#,
            r#"{"kind":"unique"}"#,
            r#"{"kind":"exact","base":"org.example.Helper","extra":true}"#,
            r#"{"kind":"exact","base":":1.42"}"#,
        ];
        for invalid_selector in invalid_selectors {
            let invalid_config = configured.replace(exact_selector, invalid_selector);
            assert!(Config::parse(invalid_config.as_bytes()).is_err());
        }
        let unknown_backend =
            configured.replace("\"backend\": \"host\"", "\"backend\": \"missing\"");
        assert!(parse_error(&unknown_backend).contains("UnknownBackend(\"missing\")"));

        let without_start_services = Config::parse(FILTER_CONFIG.as_bytes()).unwrap();
        assert!(
            !without_start_services.proxies[0]
                .policy
                .allows_activation_start("org.example.Visible", "host")
        );
        assert!(
            !without_start_services.proxies[0]
                .policy
                .allows_activation_list("org.example.Visible", "host")
        );
        let legacy = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            "\"policy\": {\"start_services\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
        );
        assert!(parse_error(&legacy).contains("policy.start_services was removed"));
    }

    #[test]
    fn version_one_rejects_null_activation_backends() {
        let policy =
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}";
        let start_null = FILTER_CONFIG.replace(
            policy,
            "\"policy\": {\"activation\": {\"start\": [{\"kind\": \"exact\", \"base\": \"org.example.Service\", \"backend\": null}]}}",
        );
        assert!(parse_error(&start_null).contains("null is not allowed"));

        let list_null = FILTER_CONFIG.replace(
            policy,
            "\"policy\": {\"activation\": {\"list\": [{\"kind\": \"exact\", \"base\": \"org.example.Service\", \"backend\": null}]}}",
        );
        assert!(parse_error(&list_null).contains("null is not allowed"));
    }

    #[test]
    fn version_one_accepts_separate_backend_inbound_rule_groups() {
        let policy = r#""policy": {
            "own": [{"kind": "exact", "base": "org.example.Owner"}],
            "inbound": {"backend": {
            "method_calls": [{
                "sender": {"kind": "exact", "base": "org.example.Service"},
                "destination": {"kind": "exact", "base": "org.example.Client"},
                "path": {"kind": "exact", "value": "/org/example/Client"},
                "interface": "org.example.Client1",
                "member": "Notify"
            }],
            "unicast_signals": [{
                "sender": {"kind": "unique"},
                "destination": {"kind": "unique"},
                "interface": "org.example.Events1",
                "member": "Changed"
            }]}}
        }"#;
        let configured = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            policy,
        );

        assert!(Config::parse(configured.as_bytes()).is_ok());
        assert!(
            parse_error(&configured.replace("\"sender\": {\"kind\": \"unique\"},", ""))
                .contains("sender")
        );
        assert!(
            parse_error(&configured.replace("\"member\": \"Notify\"", "\"unknown\": true"))
                .contains("unknown")
        );
        assert!(
            parse_error(&configured.replace(
                "\"kind\": \"unique\"},\n                \"interface\"",
                "\"kind\": \"any\"},\n                \"interface\""
            ))
            .contains("any")
        );
    }

    #[test]
    fn version_one_accepts_peer_inbound_rules_and_validates_signatures() {
        let policy = r#""policy": {
            "inbound": {"peer": {
                "method_calls": [{
                    "sender": {"kind": "unique"},
                    "destination": {"kind": "exact", "base": "org.example.Launcher"},
                    "path": {"kind": "exact", "value": "/org/example/Launcher"},
                    "interface": "org.example.Launcher1",
                    "member": "Launch",
                    "signature": "s"
                }],
                "unicast_signals": [{
                    "sender": {"kind": "exact", "base": "org.example.Launcher"},
                    "destination": {"kind": "unique"},
                    "interface": "org.example.Launcher1",
                    "member": "ProcessExited",
                    "signature": "uu"
                }]
            }}
        }"#;
        let configured = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            policy,
        );

        assert!(Config::parse(configured.as_bytes()).is_ok());
        assert!(configured.contains("\"version\": 1"));
        assert!(
            parse_error(&configured.replace("\"signature\": \"uu\"", "\"signature\": \"s(\""))
                .contains("InvalidMessageSignature")
        );
    }

    #[test]
    fn rejects_unique_selectors_for_own_routes_and_denies() {
        let own = FILTER_CONFIG.replace(
            "\"policy\": {\"talk\": [{\"kind\": \"exact\", \"base\": \"org.example.Visible\"}]}",
            "\"policy\": {\"own\": [{\"kind\": \"unique\"}]}",
        );
        assert!(parse_error(&own).contains("unique"));

        let route = FILTER_CONFIG.replace(
            "\"default_backend\": \"host\",",
            "\"default_backend\": \"host\", \"routes\": [{\"name\": {\"kind\": \"unique\"}, \"backend\": \"host\"}],",
        );
        assert!(parse_error(&route).contains("unique"));

        let deny = FILTER_CONFIG.replace(
            "\"default_backend\": \"host\",",
            "\"default_backend\": \"host\", \"deny\": [{\"kind\": \"unique\"}],",
        );
        assert!(parse_error(&deny).contains("unique"));
    }

    #[test]
    fn removed_sloppy_names_field_has_a_unique_selector_migration_hint() {
        let config = FILTER_CONFIG.replace(
            "\"default_backend\": \"host\",",
            "\"default_backend\": \"host\", \"sloppy_names\": true,",
        );

        let error = parse_error(&config);
        assert!(error.contains("sloppy_names was removed"));
        assert!(error.contains("policy.see"));
        assert!(error.contains("unique"));
    }

    #[test]
    fn parses_logging_levels_formats_categories_and_header_allowlists() {
        for level in ["error", "warn", "info", "debug", "trace"] {
            for format in ["text", "json"] {
                let config = OPAQUE_CONFIG.replace(
                    "\"mode\": \"opaque\",",
                    &format!(
                        "\"mode\": \"opaque\", \"log\": {{\"level\": \"{level}\", \"format\": \"{format}\", \"categories\": [\"lifecycle\", \"connection\", \"authentication\", \"backend\", \"routing\", \"policy\", \"dynamic_policy\", \"protocol\", \"resource\", \"message\", \"logging\"]}},"
                    ),
                );
                let plan = Config::parse(config.as_bytes()).unwrap();
                let logging = &plan.proxies[0].logging;
                assert_eq!(logging.level(), LogLevel::parse(level).unwrap());
                assert_eq!(logging.format(), LogFormat::parse(format).unwrap());
                for category in [
                    LogCategory::Lifecycle,
                    LogCategory::Connection,
                    LogCategory::Authentication,
                    LogCategory::Backend,
                    LogCategory::Routing,
                    LogCategory::Policy,
                    LogCategory::DynamicPolicy,
                    LogCategory::Protocol,
                    LogCategory::Resource,
                    LogCategory::Message,
                    LogCategory::Logging,
                ] {
                    assert!(logging.includes(category));
                }
            }
        }
        let with_headers = OPAQUE_CONFIG.replace(
            "\"mode\": \"opaque\",",
            "\"mode\": \"opaque\", \"log\": {\"level\": \"trace\", \"format\": \"json\", \"categories\": [\"message\"], \"message_headers\": [\"interface\", \"member\"]},",
        );
        let plan = Config::parse(with_headers.as_bytes()).unwrap();
        assert!(plan.proxies[0].logging.includes(LogCategory::Message));
        assert!(!plan.proxies[0].logging.includes(LogCategory::Policy));
        assert_eq!(
            plan.proxies[0].logging.message_headers(),
            vec![MessageHeader::Interface, MessageHeader::Member]
        );
    }

    #[test]
    fn rejects_invalid_logging_values_and_legacy_booleans() {
        let config_with_log = |log: &str| {
            OPAQUE_CONFIG.replace(
                "\"mode\": \"opaque\",",
                &format!("\"mode\": \"opaque\", \"log\": {log},"),
            )
        };
        for value in ["true", "false", "null"] {
            assert!(Config::parse(config_with_log(value).as_bytes()).is_err());
        }
        assert!(
            Config::parse(config_with_log("{\"level\":\"info\",\"format\":\"text\"}").as_bytes())
                .is_err()
        );
        assert!(
            Config::parse(
                config_with_log(
                    "{\"level\":\"info\",\"format\":\"text\",\"categories\":[\"connection\"],\"extra\":true}"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"quiet\",\"format\":\"text\",\"categories\":[\"connection\"]}"
            ))
            .contains("proxy session log.level")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"yaml\",\"categories\":[\"connection\"]}"
            ))
            .contains("proxy session log.format")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"categories\":[\"\"]}"
            ))
            .contains("empty category")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"categories\":[\"unknown\"]}"
            ))
            .contains("unknown category")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"categories\":[\"message\",\"message\"]}"
            ))
            .contains("proxy session log.categories contains duplicate category message")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"categories\":[]}"
            ))
            .contains("log.categories must contain at least one category")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"categories\":[\"message\"],\"message_headers\":[\"unknown\"]}"
            ))
            .contains("log.message_headers contains unknown field unknown")
        );
        assert!(
            parse_error(&config_with_log(
                "{\"level\":\"info\",\"format\":\"text\",\"events\":[\"message\"]}"
            ))
            .contains("log.events was removed")
        );
    }

    #[test]
    fn rejects_listener_fds_that_are_duplicates_of_the_same_socket() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = Path::new("/tmp").join(format!(
            "xdp-config-duplicate-listener-{}-{unique}.sock",
            process::id()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let duplicate = unsafe { fcntl(listener.as_raw_fd(), F_DUPFD_CLOEXEC, 3) };
        assert!(duplicate >= 0);
        let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let config = format!(
            r#"{{
                "version": 1,
                "backends": [{{"name": "host", "address": "unix:path=/run/user/1000/bus"}}],
                "proxies": [
                    {{"name": "opaque", "listener": {{"kind": "fd", "fd": {}}}, "mode": "opaque", "default_backend": "host"}},
                    {{"name": "filtered", "listener": {{"kind": "fd", "fd": {}}}, "mode": "filter", "default_backend": "host", "policy": {{}}}}
                ]
            }}"#,
            listener.as_raw_fd(),
            duplicate.as_raw_fd()
        );

        assert!(parse_error(&config).contains("same socket"));

        drop(duplicate);
        drop(listener);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn installs_routes_across_distinct_backend_addresses() {
        let plan = Config::parse(FILTER_CONFIG.as_bytes()).unwrap();
        let target = plan.proxies[0]
            .router
            .route(Some("org.example.Visible"))
            .unwrap();
        assert_eq!(target.backend, "host");
        assert_eq!(target.destination.as_deref(), Some("org.example.Service"));

        let multiple_backends = FILTER_CONFIG
            .replace(
                "\"address\": \"unix:path=/run/user/1000/bus\"}],",
                "\"address\": \"unix:path=/run/user/1000/bus\"}, {\"name\": \"container\", \"address\": \"unix:path=/run/container/bus\"}],",
            )
            .replace(
                "\"aliases\": [{\"backend\": \"host\", \"source\": \"org.example.Service\", \"visible\": \"org.example.Visible\"}],",
                "\"routes\": [{\"name\": {\"kind\": \"exact\", \"base\": \"org.example.Service\"}, \"backend\": \"container\"}],\n            \"aliases\": [{\"backend\": \"host\", \"source\": \"org.example.Service\", \"visible\": \"org.example.Visible\"}],",
            );
        let multi_backend = Config::parse(multiple_backends.as_bytes()).unwrap();
        assert_eq!(multi_backend.proxies[0].backend_addresses.len(), 2);
    }

    #[test]
    fn allows_the_same_alias_source_on_distinct_backends() {
        let config = r#"{
            "version": 1,
            "backends": [
                {"name": "host", "address": "unix:path=/run/host/bus"},
                {"name": "container", "address": "unix:path=/run/container/bus"}
            ],
            "proxies": [{
                "name": "session",
                "listener": {"kind": "path", "path": "/tmp/session.sock"},
                "mode": "filter",
                "default_backend": "host",
                "aliases": [
                    {"backend": "host", "source": "org.example.Service", "visible": "org.example.HostService"},
                    {"backend": "container", "source": "org.example.Service", "visible": "org.example.ContainerService"}
                ],
                "policy": {}
            }]
        }"#;

        let plan = Config::parse(config.as_bytes()).unwrap();
        let host = plan.proxies[0]
            .router
            .route(Some("org.example.HostService"))
            .unwrap();
        let container = plan.proxies[0]
            .router
            .route(Some("org.example.ContainerService"))
            .unwrap();
        assert_eq!(host.backend, "host");
        assert_eq!(host.destination.as_deref(), Some("org.example.Service"));
        assert_eq!(container.backend, "container");
        assert_eq!(
            container.destination.as_deref(),
            Some("org.example.Service")
        );
    }

    #[test]
    fn rejects_duplicate_json_keys_at_every_object_depth() {
        let duplicate_top =
            OPAQUE_CONFIG.replacen("\"version\": 1,", "\"version\": 1, \"version\": 1,", 1);
        assert!(parse_error(&duplicate_top).contains("duplicate object key"));
        let duplicate_nested = OPAQUE_CONFIG.replacen(
            "\"name\": \"host\",",
            "\"name\": \"host\", \"name\": \"other\",",
            1,
        );
        assert!(parse_error(&duplicate_nested).contains("duplicate object key"));
    }

    #[test]
    fn rejects_unknown_fields_invalid_modes_and_missing_defaults() {
        let unknown = OPAQUE_CONFIG.replacen(
            "\"mode\": \"opaque\",",
            "\"mode\": \"opaque\", \"unexpected\": true,",
            1,
        );
        assert!(Config::parse(unknown.as_bytes()).is_err());
        let missing_default =
            OPAQUE_CONFIG.replace(",\n            \"default_backend\": \"host\"", "");
        assert!(Config::parse(missing_default.as_bytes()).is_err());
        let invalid_mode = OPAQUE_CONFIG.replace("opaque", "pass-through");
        assert!(Config::parse(invalid_mode.as_bytes()).is_err());
    }

    #[test]
    fn rejects_predicates_whose_value_type_conflicts_with_the_signature() {
        let config = OPAQUE_CONFIG
            .replace("\"mode\": \"opaque\",", "\"mode\": \"filter\",")
            .replace(
                "\"default_backend\": \"host\"",
                "\"default_backend\": \"host\", \"policy\": {\"client_calls\": [{\"name\": {\"kind\": \"exact\", \"base\": \"org.example.Service\"}, \"arguments\": [{\"index\": 0, \"signature\": \"i\", \"equals\": \"1\"}]}]}",
            );
        assert!(Config::parse(config.as_bytes()).is_err());
    }

    #[test]
    fn body_predicate_indexes_match_the_schema_range() {
        let config_for_index = |index: usize| {
            OPAQUE_CONFIG
                .replace("\"mode\": \"opaque\",", "\"mode\": \"filter\",")
                .replace(
                    "\"default_backend\": \"host\"",
                    &format!(
                        "\"default_backend\": \"host\", \"policy\": {{\"client_calls\": [{{\"name\": {{\"kind\": \"exact\", \"base\": \"org.example.Service\"}}, \"arguments\": [{{\"index\": {index}, \"signature\": \"s\", \"equals\": \"value\"}}]}}]}}"
                    ),
                )
        };

        assert!(Config::parse(config_for_index(254).as_bytes()).is_ok());
        assert!(parse_error(&config_for_index(255)).contains("between 0 and 254"));
    }

    #[test]
    fn rejects_unknown_fields_in_each_body_predicate_variant() {
        let base = OPAQUE_CONFIG
            .replace("\"mode\": \"opaque\",", "\"mode\": \"filter\",")
            .replace(
                "\"default_backend\": \"host\"",
                "\"default_backend\": \"host\", \"policy\": {\"client_calls\": [{\"name\": {\"kind\": \"exact\", \"base\": \"org.example.Service\"}, \"arguments\": [{\"index\": 0, \"signature\": \"s\", \"equals\": \"value\", \"range\": {\"min\": 0, \"max\": 1}}]}]}",
            );
        assert!(Config::parse(base.as_bytes()).is_err());

        let unknown_equals = base.replace(
            "\"signature\": \"s\", \"equals\": \"value\", \"range\": {\"min\": 0, \"max\": 1}",
            "\"signature\": \"i\", \"range\": {\"min\": 0, \"max\": 1}, \"equals\": 1",
        );
        assert!(Config::parse(unknown_equals.as_bytes()).is_err());
    }

    #[test]
    fn applies_runtime_resource_limits_instead_of_ignoring_them() {
        let config = OPAQUE_CONFIG.replace(
            "\"version\": 1,",
            "\"version\": 1, \"limits\": {\"max_connections\": 3, \"max_names_per_backend\": 10, \"max_fds_per_message\": 1, \"max_queued_fds_per_session\": 64, \"max_pending_replies_per_session\": 12, \"max_args_bytes\": 1024, \"max_args_count\": 32, \"max_auth_line_bytes\": 4096, \"max_auth_buffer_bytes\": 8192, \"reply_timeout_ms\": 250, \"policy_timeout_ms\": 300},",
        );
        let plan = Config::parse(config.as_bytes()).unwrap();
        let limits = plan.limits.values();
        assert_eq!(limits.max_connections, 3);
        assert_eq!(limits.max_names_per_backend, 10);
        assert_eq!(limits.max_queued_fds_per_session, 64);
        assert_eq!(limits.max_pending_replies_per_session, 12);
        assert_eq!(limits.max_args_bytes, 1024);
        assert_eq!(limits.max_args_count, 32);
        assert_eq!(limits.max_auth_line_bytes, 4096);
        assert_eq!(limits.max_auth_buffer_bytes, 8192);
        assert_eq!(limits.reply_timeout, Duration::from_millis(250));
        assert_eq!(limits.policy_timeout, Duration::from_millis(300));
    }

    #[test]
    fn total_queue_budget_accounts_for_multi_backend_output_streams() {
        let single_backend = FILTER_CONFIG.replace(
            "\"version\": 1,",
            "\"version\": 1, \"limits\": {\"max_connections\": 10, \"max_message_bytes\": 16, \"max_queued_bytes_per_direction\": 16, \"max_total_queued_bytes\": 100000},",
        );
        let single_plan = Config::parse(single_backend.as_bytes()).unwrap();
        assert_eq!(single_plan.limits.values().max_connections, 3);

        let multi_backend = single_backend.replace(
            "\"address\": \"unix:path=/run/user/1000/bus\"}],",
            "\"address\": \"unix:path=/run/user/1000/bus\"}, {\"name\": \"container\", \"address\": \"unix:path=/run/container/bus\"}],",
        );
        let multi_plan = Config::parse(multi_backend.as_bytes()).unwrap();
        assert_eq!(multi_plan.limits.values().max_connections, 2);
    }

    #[test]
    fn rejects_an_authentication_buffer_smaller_than_its_line_limit() {
        let config = OPAQUE_CONFIG.replace(
            "\"version\": 1,",
            "\"version\": 1, \"limits\": {\"max_auth_line_bytes\": 8192, \"max_auth_buffer_bytes\": 4096},",
        );
        assert!(parse_error(&config).contains("max_auth_buffer_bytes"));
    }

    #[test]
    fn rejects_an_authentication_line_limit_that_cannot_fit_its_terminator() {
        let maximum = usize::MAX;
        let limits = format!(
            "\"version\": 1, \"limits\": {{\"max_auth_line_bytes\": {maximum}, \"max_auth_buffer_bytes\": {maximum}}},"
        );
        let config = OPAQUE_CONFIG.replace("\"version\": 1,", &limits);

        assert!(parse_error(&config).contains("max_auth_line_bytes is too large"));
    }
}
