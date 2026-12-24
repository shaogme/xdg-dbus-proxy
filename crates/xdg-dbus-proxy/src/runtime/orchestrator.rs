use std::{
    collections::{HashMap, HashSet},
    io::{Error, ErrorKind, Result, Write, stderr},
    path::PathBuf,
    sync::Arc,
};

use crate::{
    filter::{OwnerMonitor, OwnerMonitorOptions, OwnerPidPolicy},
    logging::{LogHandle, LoggerRuntime},
};
use dbus_wire::MAX_MESSAGE_BYTES;
use proxy_policy::SharedOwnerTracker;
use proxy_transport::{ActivatedListeners, AuthIdentity, Listener, MAX_QUEUED_FDS, ReadinessFd};
use tokio::{
    select,
    sync::{Semaphore, watch},
    task::{JoinSet, yield_now},
};

use super::{
    DEFAULT_MAX_FDS, InitializedOwnerMonitor, ListenerPlan, PendingProxy, PreparedProxy, ProxyPlan,
    RunPlan, Runtime,
    serve::{ListenerService, TerminationSignals},
};

pub(super) struct RuntimeOrchestrator;

impl RuntimeOrchestrator {
    fn register_inherited_listener_socket(
        listener: &Listener,
        sockets: &mut HashSet<(u64, u64)>,
    ) -> Result<()> {
        if let Some(identity) = listener.socket_identity()?
            && !sockets.insert(identity)
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "duplicate listener socket: multiple FDs refer to the same socket",
            ));
        }
        Ok(())
    }

    pub(super) async fn run(plan: RunPlan) -> Result<()> {
        let configurations = plan
            .proxies
            .iter()
            .map(|proxy| (proxy.proxy_name.clone(), proxy.logging.clone()))
            .collect::<Vec<_>>();
        let (mut logger, loggers) = LoggerRuntime::start(&configurations)?;
        let result = Self::run_inner(plan, loggers.clone()).await;
        if let Err(error) = &result {
            for proxy_logger in &loggers {
                proxy_logger.runtime_failed(error);
            }
        }
        drop(loggers);
        let shutdown = logger.shutdown();
        if shutdown.report_write_failed {
            let _ = writeln!(
                stderr().lock(),
                "xdg-dbus-proxy: logger shutdown state could not be written to stderr"
            );
        }
        result
    }

    async fn run_inner(plan: RunPlan, proxy_loggers: Vec<LogHandle>) -> Result<()> {
        let mut termination_signals = TerminationSignals::new()?;
        if plan.proxies.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "at least one proxy listener is required",
            ));
        }
        let mut readiness = plan.readiness_fd.map(ReadinessFd::duplicate).transpose()?;
        if plan.limits.max_connections == 0
            || plan.limits.max_fds_per_message == 0
            || plan.limits.max_fds_per_message > DEFAULT_MAX_FDS
            || plan.limits.max_queued_fds_per_session < plan.limits.max_fds_per_message
            || plan.limits.max_queued_fds_per_session > MAX_QUEUED_FDS
            || plan.limits.max_names_per_backend == 0
            || plan.limits.max_pending_replies_per_session == 0
            || plan.limits.max_args_bytes == 0
            || plan.limits.max_args_count == 0
            || plan.limits.max_auth_line_bytes == 0
            || plan
                .limits
                .max_auth_line_bytes
                .checked_add(2)
                .is_none_or(|minimum| plan.limits.max_auth_buffer_bytes < minimum)
            || plan.limits.max_message_bytes == 0
            || plan.limits.max_message_bytes > MAX_MESSAGE_BYTES
            || plan.limits.max_queued_bytes_per_direction < plan.limits.max_message_bytes
            || plan.limits.auth_timeout.is_zero()
            || plan.limits.policy_timeout.is_zero()
            || plan.limits.reply_timeout.is_zero()
            || plan.limits.drain_timeout.is_zero()
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid runtime resource limits",
            ));
        }
        let activation_requested = plan
            .proxies
            .iter()
            .any(|proxy| matches!(proxy.listener, ListenerPlan::Systemd { .. }));
        let mut activated = HashMap::new();
        if activation_requested {
            // SAFETY: the current-thread runtime has not spawned tasks that access the process environment.
            let listeners = unsafe { ActivatedListeners::from_environment()? };
            for (name, listener) in listeners.into_listeners()? {
                let name = name.ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "activated listener is missing LISTEN_FDNAMES",
                    )
                })?;
                if activated.insert(name.clone(), listener).is_some() {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!("duplicate activated listener name: {name}"),
                    ));
                }
            }
        }
        let mut prepared = Vec::with_capacity(plan.proxies.len());
        let mut pending_paths = Vec::<PendingProxy>::new();
        let mut inherited_listener_sockets = HashSet::new();
        let mut shared_owners = HashMap::<String, SharedOwnerTracker>::new();
        let mut monitored_trackers = HashSet::new();
        let mut owner_monitors = Vec::new();
        let peer_backend_addresses = BackendRequirements::peer_addresses(&plan.proxies);
        let pid_requirements = BackendRequirements::pid_policies(&plan.proxies);
        let shutdown_loggers = proxy_loggers.clone();
        for (proxy, logger) in plan.proxies.into_iter().zip(proxy_loggers) {
            let backend_paths = BackendRequirements::backend_paths(&proxy)?;
            let auth_identity = Runtime::parse_auth_identity(&proxy.auth_identity)?;
            Runtime::validate_auth_identity(auth_identity)?;
            let mut backend_owners = HashMap::new();
            for backend in proxy.router.backend_names() {
                let address =
                    BackendRequirements::backend_address(&proxy, backend).ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidInput,
                            format!("backend address is unavailable for {backend}"),
                        )
                    })?;
                if !shared_owners.contains_key(address) {
                    let tracker = SharedOwnerTracker::new(plan.limits.max_names_per_backend)
                        .map_err(|_| {
                            Error::new(ErrorKind::InvalidInput, "invalid shared owner limit")
                        })?;
                    shared_owners.insert(address.clone(), tracker);
                }
                let tracker = shared_owners
                    .get(address)
                    .ok_or_else(|| Error::other("shared owner tracker was not registered"))?;
                let requires_pid_monitor =
                    pid_requirements.get(address).is_some_and(|requirements| {
                        requirements.iter().any(OwnerPidPolicy::has_pid_patterns)
                    });
                let should_monitor = requires_pid_monitor
                    || (auth_identity == AuthIdentity::Proxy
                        && !peer_backend_addresses.contains(address));
                if proxy.filter && should_monitor && monitored_trackers.insert(address.clone()) {
                    let paths = backend_paths.get(backend).cloned().ok_or_else(|| {
                        Error::new(ErrorKind::InvalidInput, "backend paths are unavailable")
                    })?;
                    owner_monitors.push(OwnerMonitor::new(OwnerMonitorOptions {
                        backend: backend.to_owned(),
                        paths,
                        owners: tracker.clone(),
                        pid_policies: pid_requirements.get(address).cloned().unwrap_or_default(),
                        limits: plan.limits.values(),
                        logger: logger.clone(),
                    })?);
                }
                backend_owners.insert(backend.to_owned(), tracker.clone());
            }
            match proxy.listener {
                ListenerPlan::Path {
                    path,
                    remove_stale_socket,
                } => pending_paths.push(PendingProxy {
                    path,
                    remove_stale_socket,
                    backend_paths,
                    backend_owners,
                    auth_identity,
                    logger,
                    filter: proxy.filter,
                    policy: proxy.policy,
                    router: proxy.router,
                    dynamic_policy: proxy.dynamic_policy,
                }),
                ListenerPlan::Fd { descriptor } => {
                    let listener = Listener::from_fd(descriptor)?;
                    Self::register_inherited_listener_socket(
                        &listener,
                        &mut inherited_listener_sockets,
                    )?;
                    prepared.push(PreparedProxy {
                        listener,
                        backend_paths,
                        backend_owners,
                        auth_identity,
                        logger,
                        filter: proxy.filter,
                        policy: proxy.policy,
                        router: proxy.router,
                        dynamic_policy: proxy.dynamic_policy,
                    });
                }
                ListenerPlan::Systemd { fd_name } => {
                    let listener = activated.remove(&fd_name).ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidInput,
                            format!("no activated listener is named {fd_name}"),
                        )
                    })?;
                    let listener = Listener::from_named_socket(Some(fd_name), listener);
                    Self::register_inherited_listener_socket(
                        &listener,
                        &mut inherited_listener_sockets,
                    )?;
                    prepared.push(PreparedProxy {
                        listener,
                        backend_paths,
                        backend_owners,
                        auth_identity,
                        logger,
                        filter: proxy.filter,
                        policy: proxy.policy,
                        router: proxy.router,
                        dynamic_policy: proxy.dynamic_policy,
                    });
                }
            }
        }
        if !activated.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "systemd provided listeners that are not named by the configuration",
            ));
        }
        for proxy in pending_paths {
            prepared.push(PreparedProxy {
                listener: Listener::bind_path(proxy.path, proxy.remove_stale_socket)?,
                backend_paths: proxy.backend_paths,
                backend_owners: proxy.backend_owners,
                auth_identity: proxy.auth_identity,
                logger: proxy.logger,
                filter: proxy.filter,
                policy: proxy.policy,
                router: proxy.router,
                dynamic_policy: proxy.dynamic_policy,
            });
        }
        let mut initialized_monitors = Vec::with_capacity(owner_monitors.len());
        for mut monitor in owner_monitors {
            let (stream, decoder) = select! {
                biased;
                result = termination_signals.wait() => {
                    return ListenerService::finish_pre_ready_shutdown(&shutdown_loggers, result);
                }
                result = monitor.initialize() => result?,
            };
            initialized_monitors.push(InitializedOwnerMonitor {
                monitor,
                stream,
                decoder,
            });
        }
        select! {
            biased;
            result = termination_signals.wait() => {
                return ListenerService::finish_pre_ready_shutdown(&shutdown_loggers, result);
            },
            _ = yield_now() => (),
        };
        if let Some(descriptor) = readiness.as_mut() {
            descriptor.signal_ready()?;
        }
        for logger in &shutdown_loggers {
            logger.listener_ready();
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sessions = Arc::new(Semaphore::new(plan.limits.max_connections));
        let mut listeners = JoinSet::new();
        for monitor in initialized_monitors {
            listeners.spawn(monitor.monitor.run(
                monitor.stream,
                monitor.decoder,
                shutdown_rx.clone(),
            ));
        }
        for proxy in prepared {
            listeners.spawn(ListenerService::run(
                proxy,
                shutdown_rx.clone(),
                Arc::clone(&sessions),
                plan.limits,
            ));
        }
        let (stop_reason, stop_reason_label) = ListenerService::wait_for_stop(
            readiness.as_ref(),
            &mut listeners,
            &mut termination_signals,
        )
        .await;
        for logger in &shutdown_loggers {
            logger.listener_shutdown(stop_reason_label);
        }
        let _ = shutdown_tx.send(true);
        let mut listener_error = None;
        while let Some(result) = listeners.join_next().await {
            let error = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error),
                Err(error) => Some(Error::other(format!("listener task failed: {error}"))),
            };
            if listener_error.is_none() {
                listener_error = error;
            }
        }
        let mut completion_reason = stop_reason_label;
        if listener_error.is_some() {
            completion_reason = "runtime_error";
        }
        for logger in &shutdown_loggers {
            logger.listener_stopped(completion_reason);
        }
        match (stop_reason, listener_error) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(error)) | (Err(error), None) => Err(error),
            (Err(stop_error), Some(listener_error)) => Err(Error::other(format!(
                "shutdown failed: {stop_error}; listener cleanup failed: {listener_error}"
            ))),
        }
    }
}

struct BackendRequirements;

impl BackendRequirements {
    fn pid_policies(proxies: &[ProxyPlan]) -> HashMap<String, Vec<OwnerPidPolicy>> {
        let mut requirements = HashMap::new();
        for proxy in proxies.iter().filter(|proxy| proxy.filter) {
            for backend in proxy.router.backend_names() {
                let Some(address) = Self::backend_address(proxy, backend) else {
                    continue;
                };
                requirements
                    .entry(address.clone())
                    .or_insert_with(Vec::new)
                    .push(OwnerPidPolicy::new(
                        proxy.policy.clone(),
                        proxy.router.clone(),
                        backend.to_owned(),
                    ));
            }
        }
        requirements
    }

    fn peer_addresses(proxies: &[ProxyPlan]) -> HashSet<String> {
        let mut addresses = HashSet::new();
        for proxy in proxies
            .iter()
            .filter(|proxy| proxy.filter && proxy.auth_identity == "peer")
        {
            if proxy.backend_addresses.is_empty() {
                addresses.insert(proxy.address.clone());
            } else {
                addresses.extend(proxy.backend_addresses.values().cloned());
            }
        }
        addresses
    }

    fn backend_paths(proxy: &ProxyPlan) -> Result<HashMap<String, Vec<PathBuf>>> {
        for backend in proxy.router.backend_names() {
            if Self::backend_address(proxy, backend).is_none() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("backend address is unavailable for {backend}"),
                ));
            }
        }
        if proxy.backend_addresses.is_empty() {
            let backend = proxy
                .router
                .default_backend()
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing default backend"))?;
            let paths = Runtime::parse_backend_addresses(&proxy.address)?;
            Ok(HashMap::from([(backend.to_owned(), paths)]))
        } else {
            proxy
                .backend_addresses
                .iter()
                .map(|(name, address)| {
                    Ok((name.clone(), Runtime::parse_backend_addresses(address)?))
                })
                .collect()
        }
    }

    fn backend_address<'a>(proxy: &'a ProxyPlan, backend: &str) -> Option<&'a String> {
        proxy
            .backend_addresses
            .get(backend)
            .or_else(|| (proxy.router.default_backend() == Some(backend)).then_some(&proxy.address))
    }
}
