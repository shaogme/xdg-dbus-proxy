use std::{
    collections::HashMap,
    future::pending,
    io::{Error, ErrorKind, Result},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{
    logging::{LogError, LogHandle},
    runtime::session::{SessionConfig, SessionRunner},
};
use proxy_policy::PeerRegistry;
use proxy_transport::ReadinessFd;
use tokio::{
    pin, select,
    sync::{Semaphore, watch},
    task::{Id, JoinError, JoinSet},
    time::timeout,
};

use super::{PreparedProxy, RuntimeLimits};

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};

#[cfg(not(unix))]
use tokio::signal::ctrl_c;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

pub(super) struct TerminationSignals {
    #[cfg(unix)]
    terminate: Signal,
    #[cfg(unix)]
    interrupt: Signal,
}

impl TerminationSignals {
    pub(super) fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                terminate: signal(SignalKind::terminate())?,
                interrupt: signal(SignalKind::interrupt())?,
            })
        }

        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    pub(super) async fn wait(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            let received = select! {
                signal = self.terminate.recv() => signal,
                signal = self.interrupt.recv() => signal,
            };
            received.ok_or_else(|| Error::other("termination signal listener stopped"))
        }

        #[cfg(not(unix))]
        {
            ctrl_c().await
        }
    }
}

pub(super) struct ListenerService;

impl ListenerService {
    pub(super) async fn run(
        proxy: PreparedProxy,
        mut shutdown: watch::Receiver<bool>,
        sessions: Arc<Semaphore>,
        limits: RuntimeLimits,
    ) -> Result<()> {
        let PreparedProxy {
            listener,
            backend_paths,
            backend_owners,
            auth_identity,
            logger,
            filter,
            policy,
            router,
            dynamic_policy,
        } = proxy;
        let peers = PeerRegistry::new();
        let listener_result = async {
            let mut session_tasks = JoinSet::new();
            let mut session_ids = HashMap::new();
            loop {
                select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            drain_sessions(
                                &mut session_tasks,
                                &mut session_ids,
                                &logger,
                                limits.drain_timeout,
                            )
                            .await;
                            break Ok(());
                        }
                    }
                    accepted = listener.accept() => {
                        let client = match accepted {
                            Ok(client) => client,
                            Err(error) => break Err(error),
                        };
                        let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                        let Ok(permit) = Arc::clone(&sessions).try_acquire_owned() else {
                            logger.session_rejected(
                                session_id,
                                limits.max_connections,
                                limits.max_connections.saturating_add(1),
                            );
                            drop(client);
                            continue;
                        };
                        logger.session_accepted(session_id);
                        let backend_paths = backend_paths.clone();
                        let backend_owners = backend_owners.clone();
                        let session_peers = peers.clone();
                        let identity = auth_identity;
                        let session_logger = logger.clone();
                        let session_filter = filter;
                        let session_policy = policy.clone();
                        let session_router = router.clone();
                        let session_dynamic_policy = dynamic_policy.clone();
                        let task = session_tasks.spawn(async move {
                            let _permit = permit;
                            let result = SessionRunner::run(
                                client,
                                SessionConfig {
                                    session_id,
                                    logger: session_logger.clone(),
                                    backend_paths,
                                    backend_owners,
                                    peers: session_peers,
                                    identity,
                                    filter: session_filter,
                                    policy: session_policy,
                                    router: session_router,
                                    dynamic_policy: session_dynamic_policy,
                                    limits: limits.values(),
                                },
                            )
                            .await;
                            let reason = session_end(&result);
                            let error = result
                                .as_ref()
                                .err()
                                .map(|error| LogError::from_io("session", error));
                            session_logger.session_closed(session_id, reason, error);
                            session_id
                        });
                        session_ids.insert(task.id(), session_id);
                    }
                    Some(result) = session_tasks.join_next_with_id(), if !session_tasks.is_empty() => {
                        match result {
                            Ok((task_id, _)) => { session_ids.remove(&task_id); }
                            Err(error) => {
                                if let Some(session_id) = session_ids.remove(&error.id()) {
                                    logger.session_closed(
                                        session_id,
                                        "protocol_error",
                                        Some(LogError::from_task("session_task", "task_failed")),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        .await;
        let cleanup_result = listener.close();
        if let Err(error) = &listener_result {
            logger.listener_failed(None, error);
        }
        if let Err(error) = &cleanup_result {
            logger.listener_failed(None, error);
        }
        match (listener_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(listener_error), Err(cleanup_error)) => Err(Error::other(format!(
                "listener task failed: {listener_error}; listener cleanup failed: {cleanup_error}"
            ))),
        }
    }

    pub(super) async fn wait_for_stop(
        readiness: Option<&ReadinessFd>,
        listeners: &mut JoinSet<Result<()>>,
        termination_signals: &mut TerminationSignals,
    ) -> (Result<()>, &'static str) {
        let readiness_closed = async {
            match readiness {
                Some(descriptor) => descriptor.wait_for_peer_close().await,
                None => pending().await,
            }
        };
        pin!(readiness_closed);
        select! {
            result = termination_signals.wait() => {
                let reason = if result.is_ok() { "signal" } else { "runtime_error" };
                (result, reason)
            },
            result = &mut readiness_closed => {
                let reason = if result.is_ok() { "readiness_peer_closed" } else { "runtime_error" };
                (result, reason)
            },
            result = listeners.join_next() => {
                let result = match result {
                    Some(Ok(Ok(()))) => Err(Error::other("listener stopped unexpectedly")),
                    Some(Ok(Err(error))) => Err(error),
                    Some(Err(error)) => Err(Error::other(format!("listener task failed: {error}"))),
                    None => Err(Error::other("all proxy listeners stopped")),
                };
                (result, "runtime_error")
            }
        }
    }

    pub(super) fn finish_pre_ready_shutdown(
        loggers: &[LogHandle],
        result: Result<()>,
    ) -> Result<()> {
        let reason = if result.is_ok() {
            "signal"
        } else {
            "runtime_error"
        };
        for logger in loggers {
            logger.listener_shutdown(reason);
            logger.listener_stopped(reason);
        }
        result
    }
}

fn session_end(result: &Result<()>) -> &'static str {
    let Err(error) = result else {
        return "eof";
    };
    match error.kind() {
        ErrorKind::TimedOut => "timeout",
        ErrorKind::Interrupted => "cancelled",
        ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::PermissionDenied => {
            "protocol_error"
        }
        ErrorKind::UnexpectedEof => "eof",
        _ => "io_error",
    }
}

async fn drain_sessions(
    tasks: &mut JoinSet<u64>,
    session_ids: &mut HashMap<Id, u64>,
    logger: &LogHandle,
    timeout_limit: Duration,
) {
    let drained = timeout(timeout_limit, async {
        while let Some(result) = tasks.join_next_with_id().await {
            match result {
                Ok((task_id, _)) => {
                    session_ids.remove(&task_id);
                }
                Err(error) => {
                    log_join_error(session_ids, logger, error);
                }
            }
        }
    })
    .await;
    if drained.is_err() {
        tasks.abort_all();
        while let Some(result) = tasks.join_next_with_id().await {
            match result {
                Ok((task_id, _)) => {
                    session_ids.remove(&task_id);
                }
                Err(error) => {
                    log_join_error(session_ids, logger, error);
                }
            }
        }
    }
}

fn log_join_error(session_ids: &mut HashMap<Id, u64>, logger: &LogHandle, error: JoinError) {
    if let Some(session_id) = session_ids.remove(&error.id()) {
        let (reason, error_kind) = if error.is_cancelled() {
            ("cancelled", "cancelled")
        } else {
            ("protocol_error", "task_failed")
        };
        logger.session_closed(
            session_id,
            reason,
            Some(LogError::from_task("session_task", error_kind)),
        );
    }
}
