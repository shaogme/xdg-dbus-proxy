use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStringExt,
    },
    path::PathBuf,
};

use libc::{F_DUPFD_CLOEXEC, fcntl};
use proxy_policy::{
    AccessLevel, ActivationRule, BroadcastRule, ClientBroadcastSignalRule, MessageRule,
    NamePattern, NamePatternKind, PathPattern, Policy, PolicyNameSelector, Router,
};

use crate::{
    config::Config,
    logging::{LogCategory, LogFormat, LogLevel, LoggingConfig, MessageHeader},
    runtime::{ListenerPlan, ProxyPlan, RunPlan, Runtime, RuntimeLimits},
};
use tokio::runtime::Builder;

pub(super) const MAX_ARGUMENT_FD_BYTES: usize = 1_048_576;
pub(super) const MAX_ARGUMENT_FD_COUNT: usize = 16_384;
const HELP: &str = "Usage: xdg-dbus-proxy [GLOBAL-OPTION ...] ADDRESS PATH [PROXY-OPTION ...] ...
       xdg-dbus-proxy [GLOBAL-OPTION ...] --config=FILE

Global options:
  --help                         Show this help and exit
  --version                      Show the program version and exit
  --config=FILE                  Read a versioned JSON configuration
  --fd=FD                        Write one ready byte; stop when its peer closes
  --args=FD                      Read NUL-separated arguments from a descriptor

Proxy options (apply to the preceding ADDRESS PATH pair):
  --filter                       Enable policy filtering
  --log-level=LEVEL              Set error, warn, info, debug, or trace logging
  --log-format=FORMAT            Set text or json logging output
  --log-category=CATEGORY        Enable a logging category; repeatable and required with --log-*
  --log-message-header=FIELD     Allow one D-Bus header field in message logs; repeatable
  --see=NAME                     Grant SEE access; use :* for unique names; repeatable
  --talk=NAME                    Grant TALK access; use :* for all unique names; repeatable
  --activation-start=NAME        Allow explicit and implicit activation for NAME or NAME.*; repeatable
  --activation-list=NAME         Show NAME or NAME.* in ListActivatableNames; repeatable
  --own=NAME                     Grant OWN access; repeatable
  --client-call=NAME=RULE        Add a client-to-backend method-call rule; repeatable
  --client-broadcast-signal=INTERFACE.MEMBER[@PATH]
                                  Add a client-to-backend broadcast-signal rule; repeatable
  --backend-broadcast-signal=NAME=RULE
                                  Add a backend-to-client broadcast-signal rule; repeatable
  --auth-identity=proxy|peer     Select the backend authentication identity
  --remove-stale-socket          Remove a verified stale listener path

SEE and TALK rules accumulate independently; --own controls name ownership. --fd uses the last value.
Each --args descriptor is read through EOF; a trailing NUL adds no extra argument.
Filtered routes may use distinct backend addresses. Bus name views are merged;
match subscriptions and destination-less signals are sent to every backend.
";

pub struct Application;

#[derive(Debug)]
struct ProxyOptions {
    address: OsString,
    path: PathBuf,
    filter: bool,
    log_level: Option<LogLevel>,
    log_format: Option<LogFormat>,
    log_categories: Vec<LogCategory>,
    log_message_headers: Vec<MessageHeader>,
    remove_stale_socket: bool,
    auth_identity: String,
    see: Vec<PolicyNameSelector>,
    talk: Vec<PolicyNameSelector>,
    activation_start: Vec<ActivationRule>,
    activation_list: Vec<ActivationRule>,
    own: Vec<NamePattern>,
    client_calls: Vec<MessageRule>,
    client_broadcast_signals: Vec<ClientBroadcastSignalRule>,
    backend_broadcast_signals: Vec<BroadcastRule>,
}

#[derive(Debug)]
pub(super) struct Options {
    config: Option<PathBuf>,
    readiness_fd: Option<RawFd>,
    proxies: Vec<ProxyOptions>,
    pending_address: Option<OsString>,
}

struct ParseState {
    options: Options,
    global_options_open: bool,
}

#[derive(Debug)]
pub(super) enum Request {
    Help,
    Version,
    Start(Options),
}

impl Application {
    pub fn run() -> i32 {
        let raw_arguments = env::args_os().skip(1).collect::<Vec<_>>();
        if let Some(request) = Self::early_request(&raw_arguments) {
            return Self::write_request(request);
        }
        let argument_limits = match Self::config_argument_limits(&raw_arguments) {
            Ok(limits) => limits,
            Err(error) => return write_error(&format!("xdg-dbus-proxy: {error}")),
        };
        let arguments =
            match Self::expand_argument_fds(raw_arguments, argument_limits.0, argument_limits.1) {
                Ok(arguments) => arguments,
                Err(error) => return write_error(&format!("xdg-dbus-proxy: {error}")),
            };
        match Options::parse(arguments) {
            Ok(request) => Self::write_request(request),
            Err(error) => write_error(&format!("xdg-dbus-proxy: {error}")),
        }
    }

    fn early_request(arguments: &[OsString]) -> Option<Request> {
        for argument in arguments {
            let Some(text) = argument.to_str() else {
                break;
            };
            match text {
                "--help" => return Some(Request::Help),
                "--version" => return Some(Request::Version),
                _ if is_global_option(text) => {}
                _ => break,
            }
        }
        None
    }

    fn write_request(request: Request) -> i32 {
        match request {
            Request::Help => write_output(io::stdout().lock(), HELP),
            Request::Version => write_output(
                io::stdout().lock(),
                &format!("xdg-dbus-proxy {}\n", env!("CARGO_PKG_VERSION")),
            ),
            Request::Start(options) => run_options(options),
        }
    }
}

impl Options {
    fn parse(arguments: Vec<OsString>) -> Result<Request, String> {
        let mut state = ParseState {
            options: Self {
                config: None,
                readiness_fd: None,
                proxies: Vec::new(),
                pending_address: None,
            },
            global_options_open: true,
        };
        let mut arguments = arguments.into_iter().peekable();
        while let Some(argument) = arguments.next() {
            if state.options.pending_address.is_some() {
                state.push_operand(argument)?;
                continue;
            }
            if let Some(text) = argument.to_str() {
                if text == "--start-service" || text.starts_with("--start-service=") {
                    return Err(legacy_start_service_error());
                }
                if state.global_options_open && text == "--help" {
                    return Ok(Request::Help);
                }
                if state.global_options_open && text == "--version" {
                    return Ok(Request::Version);
                }
                if let Some(value) = text.strip_prefix("--config=") {
                    state.set_config(value)?;
                    continue;
                }
                if let Some(value) = text.strip_prefix("--fd=") {
                    state.set_readiness_fd(value)?;
                    continue;
                }
                if state.options.proxies.last().is_some() && is_proxy_option(text) {
                    state.apply_proxy_option(text)?;
                    continue;
                }
                if text == "--log" {
                    return Err(legacy_log_error());
                }
                if text.starts_with("--log") {
                    return Err(format!("unknown or malformed logging option: {text}"));
                }
                if state.options.proxies.is_empty() && state.global_options_open {
                    state.push_operand(argument)?;
                    continue;
                }
                if state.options.proxies.last().is_some()
                    && text.starts_with("--")
                    && !is_global_option(text)
                    && arguments.peek().is_some()
                {
                    state.push_operand(argument)?;
                    continue;
                }
            }
            if argument.to_string_lossy().starts_with("--") {
                return Err(format!(
                    "unknown or misplaced option: {}",
                    argument.to_string_lossy()
                ));
            }
            state.push_operand(argument)?;
        }
        state.finish()
    }

    fn into_plan(self) -> Result<RunPlan, String> {
        if let Some(config) = self.config.as_ref() {
            let mut plan = Config::load(config)?;
            if self.readiness_fd.is_some() {
                plan.readiness_fd = self.readiness_fd;
            }
            return Ok(plan);
        }
        let proxies = self
            .proxies
            .into_iter()
            .enumerate()
            .map(|(index, proxy)| proxy.into_plan(index + 1))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(RunPlan {
            readiness_fd: self.readiness_fd,
            proxies,
            limits: RuntimeLimits::default(),
        })
    }
}

impl ParseState {
    fn set_config(&mut self, value: &str) -> Result<(), String> {
        self.ensure_global_option()?;
        if value.is_empty() {
            return Err("--config requires a file name".to_owned());
        }
        if self.options.config.replace(PathBuf::from(value)).is_some() {
            return Err("--config may appear only once".to_owned());
        }
        Ok(())
    }

    fn set_readiness_fd(&mut self, value: &str) -> Result<(), String> {
        self.ensure_global_option()?;
        self.options.readiness_fd = Some(Application::parse_descriptor(value, "--fd")?);
        Ok(())
    }

    fn ensure_global_option(&self) -> Result<(), String> {
        if self.global_options_open && self.options.pending_address.is_none() {
            Ok(())
        } else {
            Err("global options must precede proxy address pairs".to_owned())
        }
    }

    fn push_operand(&mut self, operand: OsString) -> Result<(), String> {
        self.global_options_open = false;
        if let Some(address) = self.options.pending_address.take() {
            if address.is_empty() || operand.is_empty() {
                return Err("ADDRESS and PATH must not be empty".to_owned());
            }
            self.options.proxies.push(ProxyOptions {
                address,
                path: PathBuf::from(operand),
                filter: false,
                log_level: None,
                log_format: None,
                log_categories: Vec::new(),
                log_message_headers: Vec::new(),
                remove_stale_socket: false,
                auth_identity: String::from("proxy"),
                see: Vec::new(),
                talk: Vec::new(),
                activation_start: Vec::new(),
                activation_list: Vec::new(),
                own: Vec::new(),
                client_calls: Vec::new(),
                client_broadcast_signals: Vec::new(),
                backend_broadcast_signals: Vec::new(),
            });
        } else {
            self.options.pending_address = Some(operand);
        }
        Ok(())
    }

    fn apply_proxy_option(&mut self, text: &str) -> Result<(), String> {
        let proxy = self
            .options
            .proxies
            .last_mut()
            .ok_or_else(|| "proxy option must follow an ADDRESS PATH pair".to_owned())?;
        match text {
            "--filter" => proxy.filter = true,
            "--log" => return Err(legacy_log_error()),
            value if value.starts_with("--log-level=") => {
                let level = &value[12..];
                proxy.log_level = Some(
                    LogLevel::parse(level)
                        .ok_or_else(|| format!("--log-level has unknown value {level}"))?,
                );
            }
            value if value.starts_with("--log-format=") => {
                let format = &value[13..];
                proxy.log_format = Some(
                    LogFormat::parse(format)
                        .ok_or_else(|| format!("--log-format has unknown value {format}"))?,
                );
            }
            value if value.starts_with("--log-category=") => {
                let name = &value[15..];
                let category = LogCategory::parse(name)
                    .ok_or_else(|| format!("--log-category has unknown category {name}"))?;
                if proxy.log_categories.contains(&category) {
                    return Err(format!("--log-category repeats category {name}"));
                }
                proxy.log_categories.push(category);
            }
            value if value.starts_with("--log-message-header=") => {
                let name = &value[21..];
                let header = MessageHeader::parse(name)
                    .ok_or_else(|| format!("--log-message-header has unknown field {name}"))?;
                if proxy.log_message_headers.contains(&header) {
                    return Err(format!("--log-message-header repeats field {name}"));
                }
                proxy.log_message_headers.push(header);
            }
            "--sloppy-names" => {
                return Err(
                    "--sloppy-names was removed; use --see=:* to grant SEE to unique names"
                        .to_owned(),
                );
            }
            value if value.starts_with("--start-service=") => {
                return Err(legacy_start_service_error());
            }
            "--remove-stale-socket" => proxy.remove_stale_socket = true,
            value if value.starts_with("--see=") => {
                proxy.see.push(parse_policy_selector(&value[6..], "--see")?)
            }
            value if value.starts_with("--talk=") => proxy
                .talk
                .push(parse_policy_selector(&value[7..], "--talk")?),
            value if value.starts_with("--activation-start=") => proxy
                .activation_start
                .push(parse_activation_rule(&value[19..], "--activation-start")?),
            value if value.starts_with("--activation-list=") => proxy
                .activation_list
                .push(parse_activation_rule(&value[18..], "--activation-list")?),
            value if value.starts_with("--own=") => {
                proxy.own.push(parse_name(&value[6..], "--own")?)
            }
            "--call" => return Err("--call was removed; use --client-call".to_owned()),
            value if value.starts_with("--call=") => {
                return Err("--call was removed; use --client-call".to_owned());
            }
            "--broadcast" => {
                return Err("--broadcast was removed; use --backend-broadcast-signal".to_owned());
            }
            value if value.starts_with("--broadcast=") => {
                return Err("--broadcast was removed; use --backend-broadcast-signal".to_owned());
            }
            value if value.starts_with("--client-call=") => proxy
                .client_calls
                .push(parse_call_rule(&value[14..], "--client-call")?),
            value if value.starts_with("--client-broadcast-signal=") => proxy
                .client_broadcast_signals
                .push(parse_client_broadcast_signal_rule(
                    &value[26..],
                    "--client-broadcast-signal",
                )?),
            value if value.starts_with("--backend-broadcast-signal=") => {
                let rule = parse_call_rule(&value[27..], "--backend-broadcast-signal")?;
                proxy
                    .backend_broadcast_signals
                    .push(BroadcastRule::new(rule));
            }
            value if value.starts_with("--auth-identity=") => {
                let identity = &value[16..];
                if !matches!(identity, "proxy" | "peer") {
                    return Err("--auth-identity must be proxy or peer".to_owned());
                }
                proxy.auth_identity = identity.to_owned();
            }
            _ => return Err(format!("unknown proxy option: {text}")),
        }
        Ok(())
    }

    fn finish(self) -> Result<Request, String> {
        if self.options.pending_address.is_some() {
            return Err("positional form requires an ADDRESS PATH pair".to_owned());
        }
        if let Some(config) = self.options.config.as_ref() {
            if !self.options.proxies.is_empty() {
                return Err("--config cannot be combined with positional proxy pairs".to_owned());
            }
            if config.as_os_str().is_empty() {
                return Err("--config requires a file name".to_owned());
            }
            return Ok(Request::Start(self.options));
        }
        if self.options.proxies.is_empty() {
            return Err("provide ADDRESS PATH pairs or --config=FILE".to_owned());
        }
        Ok(Request::Start(self.options))
    }
}

impl ProxyOptions {
    fn into_plan(self, index: usize) -> Result<ProxyPlan, String> {
        let address = self
            .address
            .into_string()
            .map_err(|_| "D-Bus address must be valid UTF-8".to_owned())?;
        let mut policy = Policy::new();
        for pattern in self.see {
            policy
                .add_access(AccessLevel::See, pattern)
                .map_err(|error| format!("invalid SEE selector: {error:?}"))?;
        }
        for pattern in self.talk {
            policy
                .add_access(AccessLevel::Talk, pattern)
                .map_err(|error| format!("invalid TALK selector: {error:?}"))?;
        }
        for rule in self.activation_start {
            policy.add_activation_start(rule);
        }
        for rule in self.activation_list {
            policy.add_activation_list(rule);
        }
        for pattern in self.own {
            policy
                .add_own(pattern)
                .map_err(|error| format!("invalid OWN selector: {error:?}"))?;
        }
        for rule in self.client_calls {
            policy.add_client_call_rule(rule);
        }
        for rule in self.client_broadcast_signals {
            policy.add_client_broadcast_signal_rule(rule);
        }
        for rule in self.backend_broadcast_signals {
            policy.add_backend_broadcast_signal_rule(rule);
        }
        let router = Router::new(
            [String::from("default")],
            Some(String::from("default")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .map_err(|error| format!("cannot build default route: {error:?}"))?;
        let logging = if self.log_categories.is_empty() {
            if self.log_level.is_some()
                || self.log_format.is_some()
                || !self.log_message_headers.is_empty()
            {
                return Err(
                    "using any --log-* option requires at least one --log-category".to_owned(),
                );
            }
            LoggingConfig::disabled()
        } else {
            let mut seen_categories = HashSet::new();
            if self
                .log_categories
                .iter()
                .any(|category| !seen_categories.insert(*category))
            {
                return Err("--log-category values must not repeat".to_owned());
            }
            LoggingConfig::new_with_headers(
                self.log_level.unwrap_or(LogLevel::Info),
                self.log_format.unwrap_or(LogFormat::Json),
                self.log_categories,
                self.log_message_headers,
            )
        };
        Ok(ProxyPlan {
            proxy_name: format!("proxy-{index}"),
            backend_addresses: HashMap::from([(String::from("default"), address.clone())]),
            address,
            listener: ListenerPlan::Path {
                path: self.path,
                remove_stale_socket: self.remove_stale_socket,
            },
            filter: self.filter,
            logging,
            auth_identity: self.auth_identity,
            policy,
            router,
            dynamic_policy: None,
        })
    }
}

fn run_options(options: Options) -> i32 {
    let plan = match options.into_plan() {
        Ok(plan) => plan,
        Err(error) => return write_error(&format!("xdg-dbus-proxy: {error}")),
    };
    let runtime = match Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            return write_error(&format!("xdg-dbus-proxy: cannot start runtime: {error}"));
        }
    };
    match runtime.block_on(Runtime::run(plan)) {
        Ok(()) => 0,
        Err(error) => write_error(&format!("xdg-dbus-proxy: {error}")),
    }
}

impl Application {
    pub(super) fn config_argument_limits(arguments: &[OsString]) -> Result<(usize, usize), String> {
        let mut path = None;
        for argument in arguments {
            let Some(text) = argument.to_str() else {
                break;
            };
            if let Some(value) = text.strip_prefix("--config=") {
                path = Some(value);
                break;
            }
            if !is_global_option(text) {
                break;
            }
        }
        let Some(path) = path else {
            return Ok((MAX_ARGUMENT_FD_BYTES, MAX_ARGUMENT_FD_COUNT));
        };
        let plan = Config::load(&PathBuf::from(path))?;
        let limits = plan.limits.values();
        Ok((limits.max_args_bytes, limits.max_args_count))
    }

    pub(super) fn expand_argument_fds(
        arguments: Vec<OsString>,
        maximum_bytes: usize,
        maximum_count: usize,
    ) -> Result<Vec<OsString>, String> {
        let mut expanded = Vec::new();
        let mut global_options_open = true;
        let mut expecting_path = false;
        let mut total_argument_bytes = 0usize;
        for argument in arguments {
            let argument_text = argument.to_str();
            let argument_descriptor = if global_options_open
                && !expecting_path
                && let Some(text) = argument_text
            {
                text.strip_prefix("--args=")
            } else {
                None
            };
            if let Some(descriptor) = argument_descriptor {
                let descriptor = Application::parse_descriptor(descriptor, "--args")?;
                let raw = unsafe { fcntl(descriptor, F_DUPFD_CLOEXEC, 3) };
                if raw < 0 {
                    return Err(format!(
                        "--args could not duplicate FD {descriptor}: {}",
                        io::Error::last_os_error()
                    ));
                }
                let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                let mut file = File::from(owned);
                let mut bytes = Vec::new();
                let remaining_bytes = maximum_bytes.saturating_sub(total_argument_bytes);
                Read::take(&mut file, remaining_bytes.saturating_add(1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|error| format!("--args could not read FD {descriptor}: {error}"))?;
                if bytes.len() > remaining_bytes {
                    return Err("--args input exceeds the byte limit".to_owned());
                }
                total_argument_bytes = total_argument_bytes
                    .checked_add(bytes.len())
                    .ok_or_else(|| "--args input exceeds the byte limit".to_owned())?;
                let mut inserted = Vec::new();
                Application::append_nul_arguments(&mut inserted, &bytes, maximum_count)?;
                for inserted_argument in inserted {
                    update_argument_position(
                        &inserted_argument,
                        &mut expanded,
                        &mut global_options_open,
                        &mut expecting_path,
                    );
                }
            } else {
                update_argument_position(
                    &argument,
                    &mut expanded,
                    &mut global_options_open,
                    &mut expecting_path,
                );
            }
            if expanded.len() > maximum_count {
                return Err("expanded argument count exceeds the limit".to_owned());
            }
        }
        Ok(expanded)
    }
}

fn is_global_option(text: &str) -> bool {
    matches!(text, "--help" | "--version")
        || text.starts_with("--config=")
        || text.starts_with("--fd=")
        || text.starts_with("--args=")
}

fn is_proxy_option(text: &str) -> bool {
    matches!(
        text,
        "--filter"
            | "--log"
            | "--sloppy-names"
            | "--remove-stale-socket"
            | "--call"
            | "--broadcast"
    ) || [
        "--log-level=",
        "--log-format=",
        "--log-category=",
        "--log-message-header=",
        "--see=",
        "--talk=",
        "--activation-start=",
        "--activation-list=",
        "--start-service=",
        "--own=",
        "--call=",
        "--broadcast=",
        "--client-call=",
        "--client-broadcast-signal=",
        "--backend-broadcast-signal=",
        "--auth-identity=",
    ]
    .iter()
    .any(|option| text.starts_with(option))
}

fn legacy_log_error() -> String {
    "--log was removed; use --log-level, --log-format, and one or more --log-category options"
        .to_owned()
}

fn legacy_start_service_error() -> String {
    "--start-service was removed; use --activation-start (and --activation-list for enumeration)"
        .to_owned()
}

fn update_argument_position(
    argument: &OsString,
    expanded: &mut Vec<OsString>,
    global_options_open: &mut bool,
    expecting_path: &mut bool,
) {
    if *expecting_path {
        expanded.push(argument.clone());
        *expecting_path = false;
    } else if *global_options_open && argument.to_str().is_some_and(is_global_option) {
        expanded.push(argument.clone());
    } else if *global_options_open {
        expanded.push(argument.clone());
        *global_options_open = false;
        *expecting_path = true;
    } else {
        expanded.push(argument.clone());
    }
}

impl Application {
    pub(super) fn append_nul_arguments(
        arguments: &mut Vec<OsString>,
        bytes: &[u8],
        maximum_count: usize,
    ) -> Result<(), String> {
        let mut start = 0;
        for (index, byte) in bytes.iter().enumerate() {
            if *byte == 0 {
                arguments.push(OsString::from_vec(bytes[start..index].to_vec()));
                start = index + 1;
            }
        }
        if start < bytes.len() {
            arguments.push(OsString::from_vec(bytes[start..].to_vec()));
        }
        if arguments.len() > maximum_count {
            return Err("expanded argument count exceeds the limit".to_owned());
        }
        Ok(())
    }

    pub(super) fn parse_descriptor(value: &str, option: &str) -> Result<RawFd, String> {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!(
                "{option} requires a non-negative descriptor number"
            ));
        }
        let descriptor = value
            .parse::<RawFd>()
            .map_err(|_| format!("{option} requires a valid descriptor number"))?;
        if descriptor < 0 {
            return Err(format!(
                "{option} requires a non-negative descriptor number"
            ));
        }
        Ok(descriptor)
    }
}

fn parse_name(value: &str, option: &str) -> Result<NamePattern, String> {
    NamePattern::parse_cli(value)
        .map_err(|_| format!("{option} requires a valid D-Bus name pattern"))
}

fn parse_policy_selector(value: &str, option: &str) -> Result<PolicyNameSelector, String> {
    if value == ":*" {
        return Ok(PolicyNameSelector::Unique);
    }
    NamePattern::parse_cli(value)
        .map(PolicyNameSelector::WellKnown)
        .map_err(|_| format!("{option} requires a valid D-Bus name pattern or :*"))
}

fn parse_activation_rule(value: &str, option: &str) -> Result<ActivationRule, String> {
    let pattern = NamePattern::parse_cli(value)
        .map_err(|_| format!("{option} requires a well-known D-Bus name or NAME.* namespace"))?;
    if pattern.kind() == NamePatternKind::PidId {
        return Err(format!(
            "{option} requires a well-known D-Bus name or NAME.* namespace"
        ));
    }
    ActivationRule::new(pattern, None)
        .map_err(|_| format!("{option} requires a well-known D-Bus name or NAME.* namespace"))
}

fn parse_call_rule(value: &str, option: &str) -> Result<MessageRule, String> {
    let (name, rule) = value
        .split_once('=')
        .ok_or_else(|| format!("{option} requires NAME=RULE"))?;
    MessageRule::parse_legacy(parse_policy_selector(name, option)?, rule)
        .map_err(|_| format!("{option} contains an invalid method or path rule"))
}

fn parse_client_broadcast_signal_rule(
    value: &str,
    option: &str,
) -> Result<ClientBroadcastSignalRule, String> {
    let (method, path) = match value.split_once('@') {
        Some((method, path)) if !path.is_empty() && !path.contains('@') => {
            let path = PathPattern::parse_legacy(path)
                .map_err(|_| format!("{option} requires INTERFACE.MEMBER[@PATH]"))?;
            (method, Some(path))
        }
        Some(_) => return Err(format!("{option} requires INTERFACE.MEMBER[@PATH]")),
        None => (value, None),
    };
    let (interface, member) = method
        .rsplit_once('.')
        .ok_or_else(|| format!("{option} requires INTERFACE.MEMBER[@PATH]"))?;
    ClientBroadcastSignalRule::new(path, interface, member)
        .map_err(|_| format!("{option} requires INTERFACE.MEMBER[@PATH]"))
}

fn write_output(mut output: impl Write, text: &str) -> i32 {
    match output.write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn write_error(text: &str) -> i32 {
    let _ = writeln!(io::stderr().lock(), "{text}");
    2
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsString, io::Write, os::fd::AsRawFd, os::unix::net::UnixStream, path::PathBuf,
    };

    use super::{Application, MAX_ARGUMENT_FD_BYTES, MAX_ARGUMENT_FD_COUNT, Options, Request};
    use crate::logging::{LogCategory, LogFormat, LogLevel, MessageHeader};
    use proxy_policy::NamePatternKind;

    fn argument_reader(contents: &[u8]) -> UnixStream {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(contents).unwrap();
        drop(writer);
        reader
    }

    #[test]
    fn accepts_pid_id_cli_patterns_and_rejects_pid_suffix_patterns() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--filter",
                "--talk=org.example.Worker-*-*",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(
            options.proxies[0].talk[0]
                .well_known_pattern()
                .unwrap()
                .kind(),
            NamePatternKind::PidId
        );

        assert!(
            Options::parse(
                [
                    "unix:path=/run/a",
                    "/tmp/a.sock",
                    "--filter",
                    "--talk=org.example.Worker-*",
                ]
                .map(OsString::from)
                .to_vec(),
            )
            .is_err()
        );
    }

    #[test]
    fn activation_options_accept_exact_and_namespace_patterns_separately() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--filter",
                "--activation-start=org.freedesktop.portal.Desktop",
                "--activation-start=org.example.Helper",
                "--activation-start=org.example.Firefox.*",
                "--activation-list=org.example.Visible",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(options.proxies[0].activation_start.len(), 3);
        assert_eq!(options.proxies[0].activation_list.len(), 1);
        assert_eq!(
            options.proxies[0].activation_start[0].pattern().kind(),
            NamePatternKind::Exact
        );
        assert_eq!(
            options.proxies[0].activation_start[2].pattern().kind(),
            NamePatternKind::Namespace
        );
        assert_eq!(
            options.proxies[0].activation_start[2].pattern().base(),
            "org.example.Firefox"
        );
        let plan = options.into_plan().unwrap();
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.freedesktop.portal.Desktop", "default")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Helper", "default")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Other", "default")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Firefox.profile_1", "default")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Firefox2", "default")
        );
        assert!(
            plan.proxies[0]
                .policy
                .allows_activation_list("org.example.Visible", "default")
        );
        assert!(
            !plan.proxies[0]
                .policy
                .allows_activation_start("org.example.Visible", "default")
        );

        for name in ["", ":1.42", "org", "org.example.Helper-*-*"] {
            assert!(
                Options::parse(vec![
                    OsString::from("unix:path=/run/a"),
                    OsString::from("/tmp/a.sock"),
                    OsString::from(format!("--activation-start={name}")),
                ],)
                .is_err()
            );
        }
        let legacy = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--start-service=org.example.Service",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap_err();
        assert!(legacy.contains("use --activation-start"));
        let legacy_without_value = Options::parse(
            ["--start-service", "unix:path=/run/a", "/tmp/a.sock"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap_err();
        assert!(legacy_without_value.contains("use --activation-start"));
    }

    #[test]
    fn unique_selectors_are_accepted_for_policy_rules_only() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--filter",
                "--see=:*",
                "--talk=:*",
                "--client-call=:*=org.example.Service.Ping",
                "--backend-broadcast-signal=:*=org.example.Events.Changed",
                "--client-broadcast-signal=com.canonical.dbusmenu.LayoutUpdated@/com/canonical/dbusmenu",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert!(options.proxies[0].see[0].matches(":1.42"));
        assert!(options.proxies[0].talk[0].matches(":1.42"));
        assert_eq!(options.proxies[0].client_calls.len(), 1);
        assert_eq!(options.proxies[0].backend_broadcast_signals.len(), 1);
        assert_eq!(options.proxies[0].client_broadcast_signals.len(), 1);

        let own = Options::parse(
            ["unix:path=/run/a", "/tmp/a.sock", "--own=:*"]
                .map(OsString::from)
                .to_vec(),
        );
        assert!(own.is_err());
    }

    #[test]
    fn removed_direction_ambiguous_cli_options_suggest_replacements() {
        for (option, replacement) in [
            (
                "--call=org.example.Service=org.example.Service.Ping",
                "--client-call",
            ),
            (
                "--broadcast=org.example.Service=org.example.Events.Changed",
                "--backend-broadcast-signal",
            ),
        ] {
            let error = Options::parse(
                ["unix:path=/run/a", "/tmp/a.sock", option]
                    .map(OsString::from)
                    .to_vec(),
            )
            .unwrap_err();
            assert!(error.contains("was removed"), "{error}");
            assert!(error.contains(replacement), "{error}");
        }

        for rule in [
            "com.canonical.dbusmenu.LayoutUpdated@",
            "com.canonical.dbusmenu.*",
            "com.canonical.dbusmenu.LayoutUpdated@not/a/path",
        ] {
            let error = Options::parse(
                [
                    "unix:path=/run/a",
                    "/tmp/a.sock",
                    &format!("--client-broadcast-signal={rule}"),
                ]
                .map(OsString::from)
                .to_vec(),
            )
            .unwrap_err();
            assert!(error.contains("INTERFACE.MEMBER[@PATH]"), "{error}");
        }
    }

    #[test]
    fn removed_sloppy_names_option_suggests_the_see_selector() {
        let error = Options::parse(
            ["unix:path=/run/a", "/tmp/a.sock", "--sloppy-names"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap_err();

        assert!(error.contains("--sloppy-names was removed"));
        assert!(error.contains("--see=:*"));
    }

    #[test]
    fn proxy_options_apply_to_the_pair_that_precedes_them() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--filter",
                "--talk=org.example.Service",
                "--talk=org.example.Other",
                "unix:path=/run/b",
                "/tmp/b.sock",
                "--log-category=connection",
                "--log-format=text",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(options.proxies.len(), 2);
        assert!(options.proxies[0].filter);
        assert_eq!(options.proxies[0].talk.len(), 2);
        assert!(!options.proxies[1].filter);
        assert_eq!(
            options.proxies[1].log_categories,
            vec![LogCategory::Connection]
        );
    }

    #[test]
    fn cli_logging_uses_shared_defaults_and_proxy_names_are_deterministic() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--log-category=message",
                "--log-message-header=interface",
                "--log-message-header=member",
                "unix:path=/run/b",
                "/tmp/b.sock",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        let plan = options.into_plan().unwrap();
        assert_eq!(plan.proxies[0].proxy_name, "proxy-1");
        assert_eq!(plan.proxies[1].proxy_name, "proxy-2");
        let logging = &plan.proxies[0].logging;
        assert_eq!(logging.level(), LogLevel::Info);
        assert_eq!(logging.format(), LogFormat::Json);
        assert!(logging.includes(LogCategory::Message));
        assert_eq!(
            logging.message_headers(),
            &[MessageHeader::Interface, MessageHeader::Member]
        );
        assert!(!plan.proxies[1].logging.has_events());
    }

    #[test]
    fn removed_log_option_and_missing_categories_have_migration_errors() {
        let removed = Options::parse(
            ["unix:path=/run/a", "/tmp/a.sock", "--log"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap_err();
        assert!(removed.contains("--log was removed"));
        assert!(removed.contains("--log-category"));

        let request = Options::parse(
            ["unix:path=/run/a", "/tmp/a.sock", "--log-level=debug"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        let error = match options.into_plan() {
            Ok(_) => panic!("logging without a category unexpectedly parsed"),
            Err(error) => error,
        };
        assert!(error.contains("requires at least one --log-category"));
    }

    #[test]
    fn rejects_incomplete_pairs_and_global_options_after_a_pair() {
        assert!(Options::parse(vec![OsString::from("unix:path=/run/a")]).is_err());
        assert!(
            Options::parse(
                ["unix:path=/run/a", "/tmp/a.sock", "--fd=4"]
                    .map(OsString::from)
                    .to_vec()
            )
            .is_err()
        );
        assert!(
            Options::parse(
                ["--config=file.json", "unix:path=/run/a", "/tmp/a.sock"]
                    .map(OsString::from)
                    .to_vec()
            )
            .is_err()
        );
    }

    #[test]
    fn accepts_double_dash_operands_in_address_and_path_positions() {
        let request = Options::parse(
            ["--custom-address", "--custom-path"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(
            options.proxies[0].address,
            OsString::from("--custom-address")
        );
        assert_eq!(options.proxies[0].path, PathBuf::from("--custom-path"));
    }

    #[test]
    fn accepts_a_double_dash_address_after_proxy_options() {
        let request = Options::parse(
            [
                "unix:path=/run/a",
                "/tmp/a.sock",
                "--filter",
                "--custom-address",
                "--custom-path",
            ]
            .map(OsString::from)
            .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(options.proxies.len(), 2);
        assert!(options.proxies[0].filter);
        assert_eq!(
            options.proxies[1].address,
            OsString::from("--custom-address")
        );
        assert_eq!(options.proxies[1].path, PathBuf::from("--custom-path"));
    }

    #[test]
    fn rejects_unknown_option_without_a_following_address_path() {
        assert!(
            Options::parse(
                ["unix:path=/run/a", "/tmp/a.sock", "--unknown"]
                    .map(OsString::from)
                    .to_vec()
            )
            .is_err()
        );
    }

    #[test]
    fn path_position_takes_precedence_over_proxy_option_names() {
        let request = Options::parse(
            ["unix:path=/run/a", "--filter"]
                .map(OsString::from)
                .to_vec(),
        )
        .unwrap();
        let Request::Start(options) = request else {
            panic!("expected proxy start request");
        };
        assert_eq!(options.proxies[0].path, PathBuf::from("--filter"));
        assert!(!options.proxies[0].filter);
    }

    #[test]
    fn argument_expansion_does_not_consume_a_double_dash_path() {
        let arguments = ["unix:path=/run/a", "--args=not-a-descriptor"]
            .map(OsString::from)
            .to_vec();
        assert_eq!(
            Application::expand_argument_fds(arguments.clone(), 32, 8).unwrap(),
            arguments
        );
        assert_eq!(
            Application::config_argument_limits(&[
                OsString::from("unix:path=/run/a"),
                OsString::from("--config=/missing/file"),
            ])
            .unwrap(),
            (MAX_ARGUMENT_FD_BYTES, MAX_ARGUMENT_FD_COUNT)
        );
    }

    #[test]
    fn nul_argument_expansion_preserves_empty_fields_without_a_trailing_extra() {
        let mut arguments = Vec::new();
        Application::append_nul_arguments(&mut arguments, b"one\0\0three\0", 8).unwrap();
        assert_eq!(
            arguments,
            vec![
                OsString::from("one"),
                OsString::new(),
                OsString::from("three")
            ]
        );
        let mut empty = Vec::new();
        Application::append_nul_arguments(&mut empty, b"", 8).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn argument_fd_byte_limit_is_total_across_repeated_options() {
        let reader_a = argument_reader(b"--fd=3");
        let reader_b = argument_reader(b"--fd=4");
        let exact_limit_arguments = vec![
            OsString::from(format!("--args={}", reader_a.as_raw_fd())),
            OsString::from(format!("--args={}", reader_b.as_raw_fd())),
        ];
        assert_eq!(
            Application::expand_argument_fds(exact_limit_arguments, 12, 8).unwrap(),
            vec![OsString::from("--fd=3"), OsString::from("--fd=4")]
        );

        let reader_a = argument_reader(b"--fd=3");
        let reader_b = argument_reader(b"--fd=4");
        let over_limit_arguments = vec![
            OsString::from(format!("--args={}", reader_a.as_raw_fd())),
            OsString::from(format!("--args={}", reader_b.as_raw_fd())),
        ];
        let error = Application::expand_argument_fds(over_limit_arguments, 10, 8).unwrap_err();
        assert!(error.contains("byte limit"));
    }

    #[test]
    fn descriptor_numbers_are_unsigned_decimal() {
        assert_eq!(Application::parse_descriptor("0", "--fd"), Ok(0));
        assert!(Application::parse_descriptor("+1", "--fd").is_err());
        assert!(Application::parse_descriptor("-1", "--fd").is_err());
        assert!(Application::parse_descriptor("2147483648", "--fd").is_err());
    }
}
