use std::{
    collections::HashMap,
    future::Future,
    io::{Error, ErrorKind, Result},
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
    pin::Pin,
    time::{Duration, Instant},
};

use crate::{
    filter::{FilterProcessor, FilterProcessorOptions, MultiFilterProcessor},
    logging::{AuthSide, AuthenticationLogData, FrameLogData, LogHandle},
    runtime::{Runtime, RuntimeLimitValues},
};
use dbus_wire::Frame;
use proxy_policy::{Policy, Router, SharedOwnerTracker};
use proxy_runtime::DynamicPolicyConfig;
use proxy_transport::{
    AuthIdentity, AuthenticatedPump, FilteredPump, FrameDestination, FrameDirection,
    FrameProcessor, OpaquePump, OutboundFrame, PeerCredentials, PumpLimits,
};
use tokio::{net::UnixStream, time::timeout};

pub(super) struct SessionConfig {
    pub(super) session_id: u64,
    pub(super) logger: LogHandle,
    pub(super) backend_paths: HashMap<String, Vec<PathBuf>>,
    pub(super) backend_owners: HashMap<String, SharedOwnerTracker>,
    pub(super) identity: AuthIdentity,
    pub(super) filter: bool,
    pub(super) policy: Policy,
    pub(super) router: Router,
    pub(super) dynamic_policy: Option<DynamicPolicyConfig>,
    pub(super) limits: RuntimeLimitValues,
}

pub(super) struct SessionRunner;

struct OpaqueLoggingProcessor {
    logger: LogHandle,
    session_id: u64,
}

impl SessionRunner {
    pub(super) async fn run(client: UnixStream, config: SessionConfig) -> Result<()> {
        let session_id = config.session_id;
        let logger = config.logger.clone();
        let backend_name = config
            .router
            .default_backend()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing default backend"))?;
        let paths = config.backend_paths.get(backend_name).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "default backend address is unavailable",
            )
        })?;
        let mut last_error = None;
        let mut primary_backend = None;
        for path in paths {
            let started = Instant::now();
            match timeout(Duration::from_secs(30), UnixStream::connect(path)).await {
                Ok(Ok(backend)) => {
                    logger.backend_connected(session_id, backend_name, Self::elapsed_ms(started));
                    primary_backend = Some(backend);
                    break;
                }
                Ok(Err(error)) => {
                    logger.backend_connect_failed(
                        session_id,
                        backend_name,
                        Self::elapsed_ms(started),
                        Runtime::stable_error_kind(error.kind()),
                    );
                    last_error = Some(error);
                }
                Err(_) => {
                    logger.backend_connect_failed(
                        session_id,
                        backend_name,
                        Self::elapsed_ms(started),
                        "timed_out",
                    );
                    last_error = Some(Error::new(
                        ErrorKind::TimedOut,
                        "backend connection timed out",
                    ));
                }
            }
        }
        let Some(primary_backend) = primary_backend else {
            return Err(last_error.unwrap_or_else(|| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "D-Bus address has no supported Unix endpoint",
                )
            }));
        };
        let pump_limits = PumpLimits::new(
            config.limits.max_message_bytes,
            config.limits.max_fds_per_message,
            config.limits.max_queued_bytes_per_direction,
            true,
        )?
        .with_max_queued_fds(config.limits.max_queued_fds_per_session)?
        .with_authentication_timeout(config.limits.auth_timeout)?
        .with_authentication_buffer_limits(
            config.limits.max_auth_line_bytes,
            config.limits.max_auth_buffer_bytes,
        )?;
        let (peer_credentials, client_process_id) =
            Self::client_credentials(&client, config.identity, config.filter)?;
        let authenticated = match AuthenticatedPump::authenticate(
            client,
            primary_backend,
            pump_limits,
            config.identity,
        )
        .await
        {
            Ok(authenticated) => {
                logger.authentication(AuthenticationLogData {
                    session_id,
                    side: AuthSide::Exchange,
                    succeeded: true,
                    reason: "authentication_exchange",
                    error_kind: None,
                    identity: config.identity,
                });
                authenticated
            }
            Err(error) => {
                logger.authentication(AuthenticationLogData {
                    session_id,
                    side: AuthSide::Exchange,
                    succeeded: false,
                    reason: "authentication_exchange",
                    error_kind: Some(Runtime::stable_error_kind(error.kind())),
                    identity: config.identity,
                });
                return Err(error);
            }
        };
        let parts = authenticated.into_parts();
        if !config.filter {
            return if logger.message_enabled() {
                FilteredPump::run(
                    parts.client,
                    parts.backend,
                    parts.limits,
                    OpaqueLoggingProcessor { logger, session_id },
                )
                .await
            } else {
                OpaquePump::run(parts.client, parts.backend, parts.limits).await
            };
        }
        let mut backend_names = config
            .router
            .backend_names()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        backend_names.sort();
        let mut backend_streams = Vec::with_capacity(backend_names.len());
        let mut backend_fd_negotiated = Vec::with_capacity(backend_names.len());
        let mut primary_backend = Some(parts.backend);
        for name in &backend_names {
            if name == backend_name {
                backend_streams.push(primary_backend.take().ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "default backend was repeated")
                })?);
                backend_fd_negotiated.push(parts.limits.unix_fds_negotiated());
                continue;
            }
            let paths = config.backend_paths.get(name).ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "routed backend address is unavailable",
                )
            })?;
            let mut connected = None;
            for path in paths {
                let started = Instant::now();
                match timeout(Duration::from_secs(30), UnixStream::connect(path)).await {
                    Ok(Ok(stream)) => {
                        logger.backend_connected(session_id, name, Self::elapsed_ms(started));
                        connected = Some(stream);
                        break;
                    }
                    Ok(Err(error)) => {
                        logger.backend_connect_failed(
                            session_id,
                            name,
                            Self::elapsed_ms(started),
                            Runtime::stable_error_kind(error.kind()),
                        );
                        last_error = Some(error);
                    }
                    Err(_) => {
                        logger.backend_connect_failed(
                            session_id,
                            name,
                            Self::elapsed_ms(started),
                            "timed_out",
                        );
                        last_error = Some(Error::new(
                            ErrorKind::TimedOut,
                            "backend connection timed out",
                        ));
                    }
                }
            }
            let Some(stream) = connected else {
                return Err(last_error.take().unwrap_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        "backend has no supported Unix endpoint",
                    )
                }));
            };
            let backend_auth = AuthenticatedPump::authenticate_backend(
                stream,
                parts.limits.clone(),
                config.identity,
                peer_credentials,
            )
            .await;
            let (stream, negotiated_limits) = match backend_auth {
                Ok(authenticated) => {
                    logger.authentication(AuthenticationLogData {
                        session_id,
                        side: AuthSide::Backend,
                        succeeded: true,
                        reason: "backend_authentication",
                        error_kind: None,
                        identity: config.identity,
                    });
                    authenticated
                }
                Err(error) => {
                    logger.authentication(AuthenticationLogData {
                        session_id,
                        side: AuthSide::Backend,
                        succeeded: false,
                        reason: "backend_authentication",
                        error_kind: Some(Runtime::stable_error_kind(error.kind())),
                        identity: config.identity,
                    });
                    return Err(error);
                }
            };
            backend_streams.push(stream);
            backend_fd_negotiated.push(negotiated_limits.unix_fds_negotiated());
        }
        let processors = backend_names
            .into_iter()
            .map(|backend| {
                let processor = FilterProcessor::new(FilterProcessorOptions {
                    backend: backend.clone(),
                    client_process_id,
                    policy: config.policy.clone(),
                    maximum_pending: config.limits.max_pending_replies_per_session,
                    reply_timeout: config.limits.reply_timeout,
                    maximum_names: config.limits.max_names_per_backend,
                    router: config.router.clone(),
                    dynamic_policy: config.dynamic_policy.clone(),
                    session_id,
                    logger: logger.clone(),
                    owners: config
                        .backend_owners
                        .get(&backend)
                        .cloned()
                        .ok_or_else(|| {
                            Error::new(
                                ErrorKind::InvalidInput,
                                "shared backend owner state is missing",
                            )
                        })?,
                })?;
                Ok((backend, processor))
            })
            .collect::<Result<Vec<_>>>()?;
        let processor = MultiFilterProcessor::new(
            config.router,
            processors,
            config.limits.max_names_per_backend,
            config.limits.max_message_bytes,
        )?;
        FilteredPump::run_multi(
            parts.client,
            backend_streams,
            parts.limits,
            backend_fd_negotiated,
            processor,
        )
        .await
    }

    fn client_credentials(
        client: &UnixStream,
        identity: AuthIdentity,
        filter: bool,
    ) -> Result<(Option<PeerCredentials>, Option<u32>)> {
        let credentials = match (identity, filter) {
            (AuthIdentity::Peer, _) => Some(PeerCredentials::read(client.as_fd())?),
            (AuthIdentity::Proxy, true) => PeerCredentials::read(client.as_fd()).ok(),
            (AuthIdentity::Proxy, false) => None,
        };
        let process_id = if filter {
            credentials.map(PeerCredentials::pid).filter(|pid| *pid > 0)
        } else {
            None
        };
        Ok((credentials, process_id))
    }

    fn elapsed_ms(started: Instant) -> u64 {
        started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }
}

impl FrameProcessor for OpaqueLoggingProcessor {
    fn process<'a>(
        &'a mut self,
        direction: FrameDirection,
        frame: Frame,
        descriptors: Vec<OwnedFd>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OutboundFrame>>> + Send + 'a>> {
        Box::pin(async move {
            let destination = match direction {
                FrameDirection::ClientToBackend => FrameDestination::Backend,
                FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                    FrameDestination::Client
                }
            };
            let direction_label = match direction {
                FrameDirection::ClientToBackend => "client_to_backend",
                FrameDirection::BackendToClient | FrameDirection::BackendToClientAt(_) => {
                    "backend_to_client"
                }
            };
            self.logger.forwarded_frame(FrameLogData {
                session_id: self.session_id,
                direction: direction_label,
                frame_bytes: frame.bytes().len(),
                backend: None,
                header: None,
            });
            Ok(vec![OutboundFrame::new(
                destination,
                frame.into_bytes(),
                descriptors,
            )])
        })
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use std::process::id;

    use proxy_transport::AuthIdentity;
    use tokio::net::UnixStream;

    use super::SessionRunner;

    #[tokio::test]
    async fn captures_proxy_identity_pid_for_filtered_sessions() {
        let (client, _peer) = UnixStream::pair().unwrap();

        let (credentials, process_id) =
            SessionRunner::client_credentials(&client, AuthIdentity::Proxy, true).unwrap();

        assert!(credentials.is_some());
        assert_eq!(process_id, Some(id()));
    }

    #[tokio::test]
    async fn peer_identity_keeps_credentials_and_filtered_pid() {
        let (client, _peer) = UnixStream::pair().unwrap();

        let (credentials, process_id) =
            SessionRunner::client_credentials(&client, AuthIdentity::Peer, true).unwrap();

        assert!(credentials.is_some());
        assert_eq!(process_id, Some(id()));
    }

    #[tokio::test]
    async fn opaque_proxy_sessions_do_not_read_policy_credentials() {
        let (client, _peer) = UnixStream::pair().unwrap();

        let (credentials, process_id) =
            SessionRunner::client_credentials(&client, AuthIdentity::Proxy, false).unwrap();

        assert!(credentials.is_none());
        assert_eq!(process_id, None);
    }
}
