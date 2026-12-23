mod address;
mod orchestrator;
mod serve;
mod session;

use std::{
    collections::HashMap,
    io::{ErrorKind, Result},
    path::PathBuf,
    time::Duration,
};

use crate::{
    filter::OwnerMonitor,
    logging::{LogHandle, LoggingConfig},
};
use address::AddressParser;
use dbus_wire::FrameDecoder;
use proxy_policy::{Policy, Router, SharedOwnerTracker};
use proxy_runtime::DynamicPolicyConfig;
use proxy_transport::{AuthIdentity, Listener};
use tokio::net::UnixStream;

pub(super) const DEFAULT_MAX_CONNECTIONS: usize = 8;
pub(super) const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub(super) const DEFAULT_MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;
pub(super) const DEFAULT_MAX_FDS: usize = 253;
pub(super) const DEFAULT_MAX_QUEUED_FDS: usize = 4096;
pub(super) const DEFAULT_MAX_NAMES: usize = 65_536;
pub(super) const DEFAULT_MAX_PENDING_REPLIES: usize = 4096;
pub(super) const DEFAULT_MAX_ARGUMENT_BYTES: usize = 1_048_576;
pub(super) const DEFAULT_MAX_ARGUMENT_COUNT: usize = 16_384;
pub(super) const DEFAULT_MAX_AUTH_LINE_BYTES: usize = 4096;
pub(super) const DEFAULT_MAX_AUTH_BUFFER_BYTES: usize = 8192;

pub(crate) enum ListenerPlan {
    Path {
        path: PathBuf,
        remove_stale_socket: bool,
    },
    Fd {
        descriptor: i32,
    },
    Systemd {
        fd_name: String,
    },
}

pub(crate) struct ProxyPlan {
    pub(crate) proxy_name: String,
    pub(crate) address: String,
    pub(crate) backend_addresses: HashMap<String, String>,
    pub(crate) listener: ListenerPlan,
    pub(crate) filter: bool,
    pub(crate) logging: LoggingConfig,
    pub(crate) auth_identity: String,
    pub(crate) policy: Policy,
    pub(crate) router: Router,
    pub(crate) dynamic_policy: Option<DynamicPolicyConfig>,
}

#[derive(Clone, Copy)]
pub(crate) struct RuntimeLimits {
    max_connections: usize,
    max_message_bytes: usize,
    max_fds_per_message: usize,
    max_queued_fds_per_session: usize,
    max_names_per_backend: usize,
    max_pending_replies_per_session: usize,
    max_args_bytes: usize,
    max_args_count: usize,
    max_queued_bytes_per_direction: usize,
    auth_timeout: Duration,
    max_auth_line_bytes: usize,
    max_auth_buffer_bytes: usize,
    policy_timeout: Duration,
    reply_timeout: Duration,
    drain_timeout: Duration,
}

#[derive(Clone, Copy)]
pub(crate) struct RuntimeLimitValues {
    pub(crate) max_connections: usize,
    pub(crate) max_message_bytes: usize,
    pub(crate) max_fds_per_message: usize,
    pub(crate) max_queued_fds_per_session: usize,
    pub(crate) max_names_per_backend: usize,
    pub(crate) max_pending_replies_per_session: usize,
    pub(crate) max_args_bytes: usize,
    pub(crate) max_args_count: usize,
    pub(crate) max_queued_bytes_per_direction: usize,
    pub(crate) auth_timeout: Duration,
    pub(crate) max_auth_line_bytes: usize,
    pub(crate) max_auth_buffer_bytes: usize,
    pub(crate) policy_timeout: Duration,
    pub(crate) reply_timeout: Duration,
    pub(crate) drain_timeout: Duration,
}

impl RuntimeLimits {
    pub(crate) fn values(&self) -> RuntimeLimitValues {
        RuntimeLimitValues {
            max_connections: self.max_connections,
            max_message_bytes: self.max_message_bytes,
            max_fds_per_message: self.max_fds_per_message,
            max_queued_fds_per_session: self.max_queued_fds_per_session,
            max_names_per_backend: self.max_names_per_backend,
            max_pending_replies_per_session: self.max_pending_replies_per_session,
            max_args_bytes: self.max_args_bytes,
            max_args_count: self.max_args_count,
            max_queued_bytes_per_direction: self.max_queued_bytes_per_direction,
            auth_timeout: self.auth_timeout,
            max_auth_line_bytes: self.max_auth_line_bytes,
            max_auth_buffer_bytes: self.max_auth_buffer_bytes,
            policy_timeout: self.policy_timeout,
            reply_timeout: self.reply_timeout,
            drain_timeout: self.drain_timeout,
        }
    }

    pub(crate) fn from_values(values: RuntimeLimitValues) -> Self {
        Self {
            max_connections: values.max_connections,
            max_message_bytes: values.max_message_bytes,
            max_fds_per_message: values.max_fds_per_message,
            max_queued_fds_per_session: values.max_queued_fds_per_session,
            max_names_per_backend: values.max_names_per_backend,
            max_pending_replies_per_session: values.max_pending_replies_per_session,
            max_args_bytes: values.max_args_bytes,
            max_args_count: values.max_args_count,
            max_queued_bytes_per_direction: values.max_queued_bytes_per_direction,
            auth_timeout: values.auth_timeout,
            max_auth_line_bytes: values.max_auth_line_bytes,
            max_auth_buffer_bytes: values.max_auth_buffer_bytes,
            policy_timeout: values.policy_timeout,
            reply_timeout: values.reply_timeout,
            drain_timeout: values.drain_timeout,
        }
    }
}

pub(crate) struct RunPlan {
    pub(crate) readiness_fd: Option<i32>,
    pub(crate) proxies: Vec<ProxyPlan>,
    pub(crate) limits: RuntimeLimits,
}

pub(crate) struct Runtime;

pub(super) struct PendingProxy {
    path: PathBuf,
    remove_stale_socket: bool,
    backend_paths: HashMap<String, Vec<PathBuf>>,
    backend_owners: HashMap<String, SharedOwnerTracker>,
    auth_identity: AuthIdentity,
    logger: LogHandle,
    filter: bool,
    policy: Policy,
    router: Router,
    dynamic_policy: Option<DynamicPolicyConfig>,
}

pub(super) struct PreparedProxy {
    listener: Listener,
    backend_paths: HashMap<String, Vec<PathBuf>>,
    backend_owners: HashMap<String, SharedOwnerTracker>,
    auth_identity: AuthIdentity,
    logger: LogHandle,
    filter: bool,
    policy: Policy,
    router: Router,
    dynamic_policy: Option<DynamicPolicyConfig>,
}

pub(super) struct InitializedOwnerMonitor {
    monitor: OwnerMonitor,
    stream: UnixStream,
    decoder: FrameDecoder,
}

impl Runtime {
    pub(crate) async fn run(plan: RunPlan) -> Result<()> {
        orchestrator::RuntimeOrchestrator::run(plan).await
    }

    pub(crate) fn validate_backend_address(address: &str) -> Result<()> {
        Self::parse_backend_addresses(address).map(|_| ())
    }

    pub(super) fn parse_auth_identity(value: &str) -> Result<AuthIdentity> {
        AddressParser::parse_auth_identity(value)
    }

    pub(super) fn validate_auth_identity(identity: AuthIdentity) -> Result<()> {
        AddressParser::validate_auth_identity(identity)
    }

    pub(super) fn parse_backend_addresses(address: &str) -> Result<Vec<PathBuf>> {
        AddressParser::parse_backend_addresses(address)
    }

    pub(super) fn stable_error_kind(kind: ErrorKind) -> &'static str {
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

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_fds_per_message: DEFAULT_MAX_FDS,
            max_queued_fds_per_session: DEFAULT_MAX_QUEUED_FDS,
            max_names_per_backend: DEFAULT_MAX_NAMES,
            max_pending_replies_per_session: DEFAULT_MAX_PENDING_REPLIES,
            max_args_bytes: DEFAULT_MAX_ARGUMENT_BYTES,
            max_args_count: DEFAULT_MAX_ARGUMENT_COUNT,
            max_queued_bytes_per_direction: DEFAULT_MAX_QUEUED_BYTES,
            auth_timeout: Duration::from_secs(30),
            max_auth_line_bytes: DEFAULT_MAX_AUTH_LINE_BYTES,
            max_auth_buffer_bytes: DEFAULT_MAX_AUTH_BUFFER_BYTES,
            policy_timeout: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(300),
            drain_timeout: Duration::from_secs(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        env::{current_exe, set_var, temp_dir, var},
        ffi::OsString,
        fs,
        future::pending,
        io::ErrorKind,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStringExt,
            unix::net::UnixListener as StdUnixListener,
        },
        path::PathBuf,
        process::{Command, id},
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use crate::{
        logging::LoggingConfig,
        runtime::{ListenerPlan, ProxyPlan, RunPlan, Runtime, RuntimeLimits},
    };
    use dbus_wire::{
        BodyValue, ByteOrder, Frame, Header, MAX_MESSAGE_BYTES, MessageBuilder, MessageKind,
    };
    use libc::{F_DUPFD_CLOEXEC, SIGTERM, dup2, fcntl, geteuid, kill};
    use proxy_policy::{AccessLevel, NamePattern, NamePatternKind, Policy, RouteRule, Router};
    use proxy_transport::AuthIdentity;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        runtime::Builder,
        spawn,
        sync::oneshot,
        time::{sleep, timeout},
    };

    fn test_router() -> Router {
        Router::new(
            [String::from("backend")],
            Some(String::from("backend")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    fn inherited_proxy_plan(descriptor: i32, address: String) -> ProxyPlan {
        ProxyPlan {
            proxy_name: String::from("test"),
            address,
            backend_addresses: HashMap::new(),
            listener: ListenerPlan::Fd { descriptor },
            filter: false,
            logging: LoggingConfig::disabled(),
            auth_identity: String::from("proxy"),
            policy: Policy::new(false),
            router: test_router(),
            dynamic_policy: None,
        }
    }

    fn external_auth_line() -> String {
        let decimal = unsafe { geteuid() }.to_string();
        let encoded = decimal
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat();
        format!("AUTH EXTERNAL {encoded}\r\n")
    }

    #[test]
    fn parses_unix_backend_addresses_and_percent_escapes() {
        assert_eq!(
            Runtime::parse_backend_addresses(
                "unix:path=/run/user/1000/bus,guid=00112233445566778899aabbccddeeff"
            )
            .unwrap(),
            vec![PathBuf::from("/run/user/1000/bus")]
        );
        assert_eq!(
            Runtime::parse_backend_addresses("tcp:host=localhost,port=1;unix:path=/run/a%20b")
                .unwrap(),
            vec![PathBuf::from("/run/a b")]
        );
        assert!(Runtime::parse_backend_addresses("unix:path=/run/%Q0").is_err());
        assert!(Runtime::parse_backend_addresses("unix:path=/run/a,abstract=/run/b").is_err());
        assert!(Runtime::parse_backend_addresses("unix:path=/run/a;unix:path=/run/b").is_ok());
        assert!(Runtime::parse_backend_addresses("unix:path=/run/a,guid=abcd").is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_abstract_backend_address_connects_to_abstract_socket() {
        let name = format!(
            "xdp-abstract-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut socket_name = vec![0];
        socket_name.extend_from_slice(name.as_bytes());
        let listener =
            UnixListener::bind(PathBuf::from(OsString::from_vec(socket_name.clone()))).unwrap();
        let address = format!("unix:abstract={name}");
        let paths = Runtime::parse_backend_addresses(&address).unwrap();
        assert_eq!(paths, vec![PathBuf::from(OsString::from_vec(socket_name))]);

        let client = timeout(Duration::from_secs(2), UnixStream::connect(&paths[0]))
            .await
            .unwrap()
            .unwrap();
        let (backend, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(client);
        drop(backend);
    }

    #[test]
    fn authentication_identity_is_checked_before_listener_startup() {
        assert_eq!(
            Runtime::parse_auth_identity("proxy").unwrap(),
            AuthIdentity::Proxy
        );
        assert_eq!(
            Runtime::parse_auth_identity("peer").unwrap(),
            AuthIdentity::Peer
        );
        #[cfg(target_os = "linux")]
        assert!(Runtime::validate_auth_identity(AuthIdentity::Peer).is_ok());
        #[cfg(not(target_os = "linux"))]
        assert!(Runtime::validate_auth_identity(AuthIdentity::Peer).is_err());
        assert!(Runtime::parse_auth_identity("external").is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn duplicate_inherited_listener_sockets_are_rejected() {
        let base = temp_dir().join(format!(
            "xdp-listener-identity-test-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let path = base.join("listener.sock");
        let socket = StdUnixListener::bind(&path).unwrap();
        let duplicate = unsafe { fcntl(socket.as_raw_fd(), F_DUPFD_CLOEXEC, 4) };
        assert!(duplicate >= 4);
        let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let backend_address = format!("unix:path={}", base.join("backend.sock").display());
        let error = Runtime::run(RunPlan {
            readiness_fd: None,
            proxies: vec![
                inherited_proxy_plan(socket.as_raw_fd(), backend_address.clone()),
                inherited_proxy_plan(duplicate.as_raw_fd(), backend_address),
            ],
            limits: RuntimeLimits::default(),
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        drop(duplicate);
        drop(socket);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_activation_child_process() {
        let Ok(activation_case) = var("XDP_SYSTEMD_ACTIVATION_CHILD") else {
            return;
        };
        let base = temp_dir().join(format!(
            "xdp-activation-test-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let backend_path = base.join("backend.sock");
        let listener_path = base.join("proxy.sock");
        let activation_listener = StdUnixListener::bind(&listener_path).unwrap();
        let duplicated = unsafe { fcntl(activation_listener.as_raw_fd(), F_DUPFD_CLOEXEC, 4) };
        assert!(duplicated >= 4);
        let activation_fd = unsafe { OwnedFd::from_raw_fd(duplicated) };
        drop(activation_listener);
        assert_eq!(unsafe { dup2(activation_fd.as_raw_fd(), 3) }, 3);
        drop(activation_fd);
        // This subprocess runs one test on one thread before constructing its Tokio runtime.
        unsafe {
            set_var("LISTEN_PID", id().to_string());
            set_var("LISTEN_FDS", "1");
            set_var("LISTEN_FDNAMES", "proxy");
        }
        let tokio_runtime = Builder::new_current_thread().enable_all().build().unwrap();
        tokio_runtime.block_on(async {
            let backend_listener = UnixListener::bind(&backend_path).unwrap();
            let backend_task = spawn(async move {
                let (mut backend, _) = backend_listener.accept().await.unwrap();
                let expected_auth = external_auth_line();
                read_auth_marker_and_line(&mut backend, expected_auth.as_bytes()).await;
                backend
                    .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    .await
                    .unwrap();
                let mut begin = [0; 7];
                backend.read_exact(&mut begin).await.unwrap();
                assert_eq!(&begin, b"BEGIN\r\n");
                let frame = read_frame(&mut backend).await;
                assert_eq!(frame.header().kind(), MessageKind::Signal);
                assert_eq!(frame.header().member(), Some("ActivationProbe"));
            });
            let (mut ready_reader, ready_writer) = UnixStream::pair().unwrap();
            let plan = RunPlan {
                readiness_fd: Some(ready_writer.as_raw_fd()),
                proxies: vec![ProxyPlan {
                    proxy_name: String::from("test"),
                    address: format!("unix:path={}", backend_path.display()),
                    backend_addresses: HashMap::from([(
                        String::from("backend"),
                        format!("unix:path={}", backend_path.display()),
                    )]),
                    listener: ListenerPlan::Systemd {
                        fd_name: if activation_case == "wrong-name" {
                            String::from("missing")
                        } else {
                            String::from("proxy")
                        },
                    },
                    filter: false,
                    logging: LoggingConfig::disabled(),
                    auth_identity: String::from("proxy"),
                    policy: Policy::new(false),
                    router: test_router(),
                    dynamic_policy: None,
                }],
                limits: RuntimeLimits::default(),
            };
            if activation_case == "wrong-name" {
                assert!(Runtime::run(plan).await.is_err());
                backend_task.abort();
                return;
            }
            let runtime_task = spawn(Runtime::run(plan));
            let mut ready = [0; 1];
            timeout(Duration::from_secs(2), ready_reader.read_exact(&mut ready))
                .await
                .unwrap()
                .unwrap();
            let mut client = timeout(Duration::from_secs(2), UnixStream::connect(&listener_path))
                .await
                .unwrap()
                .unwrap();
            let client_auth = format!("\0{}", external_auth_line());
            client.write_all(client_auth.as_bytes()).await.unwrap();
            let mut auth_reply = [0; 37];
            client.read_exact(&mut auth_reply).await.unwrap();
            client.write_all(b"BEGIN\r\n").await.unwrap();
            let probe = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
                .path("/org/example/Activation")
                .interface("org.example.Activation")
                .member("ActivationProbe")
                .build()
                .unwrap();
            client.write_all(&probe).await.unwrap();
            backend_task.await.unwrap();
            drop(client);
            drop(ready_reader);
            drop(ready_writer);
            timeout(Duration::from_secs(2), runtime_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        });
        assert!(listener_path.exists());
        fs::remove_file(listener_path).unwrap();
        fs::remove_file(backend_path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_activation_runs_using_named_listener_fd_in_child_process() {
        for activation_case in ["valid", "wrong-name"] {
            let output = Command::new(current_exe().unwrap())
                .arg("--exact")
                .arg("runtime::tests::systemd_activation_child_process")
                .arg("--nocapture")
                .env("XDP_SYSTEMD_ACTIVATION_CHILD", activation_case)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child status: {}; stdout: {}; stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_monitor_termination_child_process() {
        if var("XDP_OWNER_MONITOR_TERMINATION_CHILD").is_err() {
            let output = Command::new(current_exe().unwrap())
                .arg("--exact")
                .arg("runtime::tests::owner_monitor_termination_child_process")
                .arg("--nocapture")
                .env("XDP_OWNER_MONITOR_TERMINATION_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child status: {}; stdout: {}; stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let base = temp_dir().join(format!(
            "xdp-term-owner-monitor-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let backend_path = base.join("backend.sock");
        let listener_path = base.join("proxy.sock");
        let tokio_runtime = Builder::new_current_thread().enable_all().build().unwrap();
        tokio_runtime.block_on(async {
            let backend_listener = UnixListener::bind(&backend_path).unwrap();
            let backend_task = spawn(async move {
                let (mut backend, _) = backend_listener.accept().await.unwrap();
                let expected_auth = external_auth_line();
                read_auth_marker_and_line(&mut backend, expected_auth.as_bytes()).await;
                backend
                    .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    .await
                    .unwrap();
                let mut begin = [0; 7];
                backend.read_exact(&mut begin).await.unwrap();
                assert_eq!(&begin, b"BEGIN\r\n");
                let hello = read_frame(&mut backend).await;
                assert_eq!(hello.header().member(), Some("Hello"));
                assert_eq!(unsafe { kill(id() as i32, SIGTERM) }, 0);
                pending::<()>().await;
            });
            let plan = RunPlan {
                readiness_fd: None,
                proxies: vec![ProxyPlan {
                    proxy_name: String::from("test"),
                    address: format!("unix:path={}", backend_path.display()),
                    backend_addresses: HashMap::new(),
                    listener: ListenerPlan::Path {
                        path: listener_path.clone(),
                        remove_stale_socket: false,
                    },
                    filter: true,
                    logging: LoggingConfig::disabled(),
                    auth_identity: String::from("proxy"),
                    policy: Policy::new(false),
                    router: test_router(),
                    dynamic_policy: None,
                }],
                limits: RuntimeLimits::default(),
            };
            timeout(Duration::from_secs(3), Runtime::run(plan))
                .await
                .unwrap()
                .unwrap();
            backend_task.abort();
            let _ = backend_task.await;
            assert!(!listener_path.exists());
        });
        fs::remove_file(backend_path).unwrap();
        fs::remove_file(base.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn legacy_opaque_proxy_starts_forwards_and_cleans_its_socket() {
        let base = temp_dir().join(format!(
            "xdp-runtime-test-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let backend_path = base.join("backend.sock");
        let listener_path = base.join("proxy.sock");
        let backend_listener = UnixListener::bind(&backend_path).unwrap();
        let backend_task = spawn(async move {
            let (mut backend, _) = backend_listener.accept().await.unwrap();
            let expected_auth = external_auth_line();
            read_auth_marker_and_line(&mut backend, expected_auth.as_bytes()).await;
            backend
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            timeout(Duration::from_secs(2), backend.read_exact(&mut begin))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let expected = [b'l', 9, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
            let mut frame = [0; 16];
            timeout(Duration::from_secs(2), backend.read_exact(&mut frame))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame, expected);
        });
        let (mut ready_reader, ready_writer) = UnixStream::pair().unwrap();
        let plan = RunPlan {
            readiness_fd: Some(ready_writer.as_raw_fd()),
            proxies: vec![ProxyPlan {
                proxy_name: String::from("test"),
                address: format!("unix:path={}", backend_path.display()),
                backend_addresses: HashMap::from([(
                    String::from("backend"),
                    format!("unix:path={}", backend_path.display()),
                )]),
                listener: ListenerPlan::Path {
                    path: listener_path.clone(),
                    remove_stale_socket: false,
                },
                filter: false,
                logging: LoggingConfig::disabled(),
                auth_identity: String::from("peer"),
                policy: Policy::new(false),
                router: test_router(),
                dynamic_policy: None,
            }],
            limits: RuntimeLimits::default(),
        };
        let runtime = spawn(Runtime::run(plan));
        let mut ready = [0; 1];
        timeout(Duration::from_secs(2), ready_reader.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready, [b'x']);
        drop(ready_writer);

        let mut client = timeout(Duration::from_secs(2), UnixStream::connect(&listener_path))
            .await
            .unwrap()
            .unwrap();
        let client_auth = format!("\0{}", external_auth_line());
        client.write_all(client_auth.as_bytes()).await.unwrap();
        let mut auth_reply = [0; 37];
        timeout(Duration::from_secs(2), client.read_exact(&mut auth_reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&auth_reply, b"OK 0123456789abcdef0123456789abcdef\r\n");
        client.write_all(b"BEGIN\r\n").await.unwrap();
        client
            .write_all(&[b'l', 9, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        backend_task.await.unwrap();
        drop(client);
        drop(ready_reader);
        timeout(Duration::from_secs(2), runtime)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!listener_path.exists());
        fs::remove_file(backend_path).unwrap();
        fs::remove_file(base.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn filtered_runtime_authenticates_hello_and_synthesizes_denials() {
        let base = temp_dir().join(format!(
            "xdp-filter-test-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let backend_path = base.join("backend.sock");
        let listener_path = base.join("proxy.sock");
        let backend_listener = UnixListener::bind(&backend_path).unwrap();
        let backend_task = spawn(async move {
            let (mut backend, _) = backend_listener.accept().await.unwrap();
            let expected_auth = external_auth_line();
            read_auth_marker_and_line(&mut backend, expected_auth.as_bytes()).await;
            backend
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut begin = [0; 7];
            timeout(Duration::from_secs(2), backend.read_exact(&mut begin))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let hello = read_frame(&mut backend).await;
            assert_eq!(hello.header().member(), Some("Hello"));
            let hello_reply = MessageBuilder::new(MessageKind::MethodReturn, 52, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.42")
                .reply_serial(hello.header().serial())
                .signature("s")
                .body(MessageBuilder::encode_string(":1.42", ByteOrder::Little).unwrap())
                .build()
                .unwrap();
            backend.write_all(&hello_reply).await.unwrap();
            let owner_match = read_frame(&mut backend).await;
            assert_eq!(owner_match.header().member(), Some("AddMatch"));
            let owner_match_reply =
                MessageBuilder::new(MessageKind::MethodReturn, 53, ByteOrder::Little)
                    .sender("org.freedesktop.DBus")
                    .destination(":1.42")
                    .reply_serial(owner_match.header().serial())
                    .build()
                    .unwrap();
            backend.write_all(&owner_match_reply).await.unwrap();
            let owner_list = read_frame(&mut backend).await;
            assert_eq!(owner_list.header().member(), Some("ListNames"));
            let owner_list_reply =
                MessageBuilder::new(MessageKind::MethodReturn, 54, ByteOrder::Little)
                    .sender("org.freedesktop.DBus")
                    .destination(":1.42")
                    .reply_serial(owner_list.header().serial())
                    .signature("as")
                    .body(
                        MessageBuilder::encode_string_array(
                            &[String::from("org.freedesktop.DBus"), String::from(":1.42")],
                            ByteOrder::Little,
                        )
                        .unwrap(),
                    )
                    .build()
                    .unwrap();
            backend.write_all(&owner_list_reply).await.unwrap();
            let owner_query = read_frame(&mut backend).await;
            assert_eq!(owner_query.header().member(), Some("GetNameOwner"));
            let owner_query_reply =
                MessageBuilder::new(MessageKind::MethodReturn, 55, ByteOrder::Little)
                    .sender("org.freedesktop.DBus")
                    .destination(":1.42")
                    .reply_serial(owner_query.header().serial())
                    .signature("s")
                    .body(MessageBuilder::encode_string(":1.1", ByteOrder::Little).unwrap())
                    .build()
                    .unwrap();
            backend.write_all(&owner_query_reply).await.unwrap();
            let mut unexpected = [0; 16];
            assert!(
                timeout(
                    Duration::from_millis(150),
                    backend.read_exact(&mut unexpected)
                )
                .await
                .is_err()
            );
        });
        let (mut ready_reader, ready_writer) = UnixStream::pair().unwrap();
        let plan = RunPlan {
            readiness_fd: Some(ready_writer.as_raw_fd()),
            proxies: vec![ProxyPlan {
                proxy_name: String::from("test"),
                address: format!("unix:path={}", backend_path.display()),
                backend_addresses: HashMap::from([(
                    String::from("backend"),
                    format!("unix:path={}", backend_path.display()),
                )]),
                listener: ListenerPlan::Path {
                    path: listener_path.clone(),
                    remove_stale_socket: false,
                },
                filter: true,
                logging: LoggingConfig::disabled(),
                auth_identity: String::from("peer"),
                policy: Policy::new(false),
                router: test_router(),
                dynamic_policy: None,
            }],
            limits: RuntimeLimits::default(),
        };
        let runtime = spawn(Runtime::run(plan));
        let mut ready = [0; 1];
        timeout(Duration::from_secs(2), ready_reader.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        let mut client = timeout(Duration::from_secs(2), UnixStream::connect(&listener_path))
            .await
            .unwrap()
            .unwrap();
        let client_auth = format!("\0{}", external_auth_line());
        client.write_all(client_auth.as_bytes()).await.unwrap();
        let mut auth_reply = [0; 37];
        timeout(Duration::from_secs(2), client.read_exact(&mut auth_reply))
            .await
            .unwrap()
            .unwrap();
        client.write_all(b"BEGIN\r\n").await.unwrap();
        let hello = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("Hello")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        client.write_all(&hello).await.unwrap();
        let hello_reply = read_frame(&mut client).await;
        assert_eq!(hello_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(hello_reply.header().signature(), "s");

        let denied = MessageBuilder::new(MessageKind::MethodCall, 2, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Ping")
            .destination("org.example.Service")
            .build()
            .unwrap();
        client.write_all(&denied).await.unwrap();
        let denied = read_frame(&mut client).await;
        assert_eq!(denied.header().kind(), MessageKind::Error);
        assert_eq!(denied.header().reply_serial(), Some(2));

        backend_task.await.unwrap();
        drop(client);
        drop(ready_writer);
        drop(ready_reader);
        timeout(Duration::from_secs(2), runtime)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!listener_path.exists());
        fs::remove_file(backend_path).unwrap();
        fs::remove_file(base.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn filter_runtime_routes_calls_between_distinct_backends_and_merges_hello() {
        let base = temp_dir().join(format!(
            "xdp-multi-test-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let host_path = base.join("host.sock");
        let container_path = base.join("container.sock");
        let proxy_path = base.join("proxy.sock");
        let host_listener = Arc::new(UnixListener::bind(&host_path).unwrap());
        let container_listener = Arc::new(UnixListener::bind(&container_path).unwrap());
        let (host_broadcast_sender, host_broadcast_receiver) = oneshot::channel();
        let (container_broadcast_sender, container_broadcast_receiver) = oneshot::channel();
        let (container_unicast_sender, container_unicast_receiver) = oneshot::channel();
        let (host_monitor_accepted, host_monitor_ready) = oneshot::channel();
        let host_monitor_task = spawn(serve_owner_monitor(
            Arc::clone(&host_listener),
            ":1.60",
            vec![
                String::from("org.freedesktop.DBus"),
                String::from(":1.40"),
                String::from(":1.41"),
            ],
            host_monitor_accepted,
        ));
        let (container_monitor_accepted, container_monitor_ready) = oneshot::channel();
        let container_monitor_task = spawn(serve_owner_monitor(
            Arc::clone(&container_listener),
            ":1.61",
            vec![
                String::from("org.freedesktop.DBus"),
                String::from("org.container.Service"),
                String::from(":1.50"),
                String::from(":1.51"),
            ],
            container_monitor_accepted,
        ));
        let (host_session_start, host_session_started) = oneshot::channel();
        let (container_session_start, container_session_started) = oneshot::channel();
        let host_session_listener = Arc::clone(&host_listener);
        let host_task = spawn(async move {
            let _ = host_session_started.await;
            let (mut bus, _) = host_session_listener.accept().await.unwrap();
            let expected_auth = external_auth_line();
            read_auth_marker_and_line(&mut bus, expected_auth.as_bytes()).await;
            bus.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut negotiation = [0; b"NEGOTIATE_UNIX_FD\r\n".len()];
            bus.read_exact(&mut negotiation).await.unwrap();
            assert_eq!(&negotiation, b"NEGOTIATE_UNIX_FD\r\n");
            bus.write_all(b"AGREE_UNIX_FD\r\n").await.unwrap();
            let mut begin = [0; 7];
            bus.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let hello = read_frame(&mut bus).await;
            assert_eq!(hello.header().member(), Some("Hello"));
            let hello_reply = MessageBuilder::new(MessageKind::MethodReturn, 41, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.41")
                .reply_serial(hello.header().serial())
                .signature("s")
                .body(MessageBuilder::encode_string(":1.41", ByteOrder::Little).unwrap())
                .build()
                .unwrap();
            bus.write_all(&hello_reply).await.unwrap();
            let mut owner_query_count = 0;
            let mut list_names_count = 0;
            let mut activatable_names_count = 0;
            let mut add_match_count = 0;
            let mut broadcast_sender = Some(host_broadcast_sender);
            loop {
                let call = timeout(Duration::from_secs(4), read_frame(&mut bus))
                    .await
                    .unwrap();
                let reply = match call.header().member() {
                    Some("ListNames") => {
                        list_names_count += 1;
                        Some(
                            MessageBuilder::new(
                                MessageKind::MethodReturn,
                                43 + list_names_count,
                                ByteOrder::Little,
                            )
                            .sender("org.freedesktop.DBus")
                            .destination(":1.41")
                            .reply_serial(call.header().serial())
                            .signature("as")
                            .body(
                                MessageBuilder::encode_string_array(
                                    &[
                                        String::from("org.freedesktop.DBus"),
                                        String::from(":1.40"),
                                        String::from(":1.41"),
                                    ],
                                    ByteOrder::Little,
                                )
                                .unwrap(),
                            )
                            .build()
                            .unwrap(),
                        )
                    }
                    Some("GetNameOwner") => {
                        owner_query_count += 1;
                        Some(
                            MessageBuilder::new(
                                MessageKind::MethodReturn,
                                45 + owner_query_count,
                                ByteOrder::Little,
                            )
                            .sender("org.freedesktop.DBus")
                            .destination(":1.41")
                            .reply_serial(call.header().serial())
                            .signature("s")
                            .body(
                                MessageBuilder::encode_string(":1.40", ByteOrder::Little).unwrap(),
                            )
                            .build()
                            .unwrap(),
                        )
                    }
                    Some("AddMatch" | "RemoveMatch") => {
                        if call.header().member() == Some("AddMatch") {
                            add_match_count += 1;
                        }
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 60, ByteOrder::Little)
                                .sender("org.freedesktop.DBus")
                                .destination(":1.41")
                                .reply_serial(call.header().serial())
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("ListActivatableNames") => {
                        activatable_names_count += 1;
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 61, ByteOrder::Little)
                                .sender("org.freedesktop.DBus")
                                .destination(":1.41")
                                .reply_serial(call.header().serial())
                                .signature("as")
                                .body(
                                    MessageBuilder::encode_string_array(
                                        &[String::from("org.host.Activator")],
                                        ByteOrder::Little,
                                    )
                                    .unwrap(),
                                )
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("ClientBroadcast") if call.header().kind() == MessageKind::Signal => {
                        if let Some(sender) = broadcast_sender.take() {
                            let _ = sender.send(());
                        }
                        None
                    }
                    member => panic!("unexpected host backend call: {member:?}"),
                };
                if let Some(reply) = reply {
                    bus.write_all(&reply).await.unwrap();
                }
                if list_names_count == 1
                    && activatable_names_count == 1
                    && broadcast_sender.is_none()
                {
                    assert_eq!(add_match_count, 2);
                    sleep(Duration::from_secs(4)).await;
                    break;
                }
            }
        });
        let container_session_listener = Arc::clone(&container_listener);
        let container_task = spawn(async move {
            let _ = container_session_started.await;
            let (mut bus, _) = container_session_listener.accept().await.unwrap();
            let expected_auth = external_auth_line();
            read_auth_marker_and_line(&mut bus, expected_auth.as_bytes()).await;
            bus.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();
            let mut negotiation = [0; b"NEGOTIATE_UNIX_FD\r\n".len()];
            bus.read_exact(&mut negotiation).await.unwrap();
            assert_eq!(&negotiation, b"NEGOTIATE_UNIX_FD\r\n");
            bus.write_all(b"ERROR unsupported\r\n").await.unwrap();
            let mut begin = [0; 7];
            bus.read_exact(&mut begin).await.unwrap();
            assert_eq!(&begin, b"BEGIN\r\n");
            let hello = read_frame(&mut bus).await;
            assert_eq!(hello.header().member(), Some("Hello"));
            let hello_reply = MessageBuilder::new(MessageKind::MethodReturn, 51, ByteOrder::Little)
                .sender("org.freedesktop.DBus")
                .destination(":1.51")
                .reply_serial(hello.header().serial())
                .signature("s")
                .body(MessageBuilder::encode_string(":1.51", ByteOrder::Little).unwrap())
                .build()
                .unwrap();
            bus.write_all(&hello_reply).await.unwrap();
            let mut owner_query_count = 0;
            let mut list_names_count = 0;
            let mut activatable_names_count = 0;
            let mut ping_seen = false;
            let mut unique_ping_seen = false;
            let mut queued_owners_seen = false;
            let mut add_match_count = 0;
            let mut broadcast_sender = Some(container_broadcast_sender);
            let mut unicast_sender = Some(container_unicast_sender);
            loop {
                let call = timeout(Duration::from_secs(4), read_frame(&mut bus))
                    .await
                    .unwrap();
                let reply = match call.header().member() {
                    Some("ListNames") => {
                        list_names_count += 1;
                        Some(
                            MessageBuilder::new(
                                MessageKind::MethodReturn,
                                53 + list_names_count,
                                ByteOrder::Little,
                            )
                            .sender("org.freedesktop.DBus")
                            .destination(":1.51")
                            .reply_serial(call.header().serial())
                            .signature("as")
                            .body(
                                MessageBuilder::encode_string_array(
                                    &[
                                        String::from("org.freedesktop.DBus"),
                                        String::from("org.container.Service"),
                                        String::from(":1.51"),
                                    ],
                                    ByteOrder::Little,
                                )
                                .unwrap(),
                            )
                            .build()
                            .unwrap(),
                        )
                    }
                    Some("GetNameOwner") => {
                        owner_query_count += 1;
                        Some(
                            MessageBuilder::new(
                                MessageKind::MethodReturn,
                                56 + owner_query_count,
                                ByteOrder::Little,
                            )
                            .sender("org.freedesktop.DBus")
                            .destination(":1.51")
                            .reply_serial(call.header().serial())
                            .signature("s")
                            .body(
                                MessageBuilder::encode_string(":1.51", ByteOrder::Little).unwrap(),
                            )
                            .build()
                            .unwrap(),
                        )
                    }
                    Some("Ping") => {
                        if call.header().destination() == Some("org.container.Service") {
                            ping_seen = true;
                        } else {
                            assert_eq!(call.header().destination(), Some(":1.52"));
                            unique_ping_seen = true;
                        }
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 59, ByteOrder::Little)
                                .sender(
                                    if call.header().destination() == Some("org.container.Service")
                                    {
                                        ":1.51"
                                    } else {
                                        ":1.52"
                                    },
                                )
                                .destination(":1.51")
                                .reply_serial(call.header().serial())
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("AddMatch" | "RemoveMatch") => {
                        if call.header().member() == Some("AddMatch") {
                            add_match_count += 1;
                        }
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 62, ByteOrder::Little)
                                .sender("org.freedesktop.DBus")
                                .destination(":1.51")
                                .reply_serial(call.header().serial())
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("ListActivatableNames") => {
                        activatable_names_count += 1;
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 63, ByteOrder::Little)
                                .sender("org.freedesktop.DBus")
                                .destination(":1.51")
                                .reply_serial(call.header().serial())
                                .signature("as")
                                .body(
                                    MessageBuilder::encode_string_array(
                                        &[
                                            String::from("org.container.Activator"),
                                            String::from("org.hidden.ContainerActivator"),
                                        ],
                                        ByteOrder::Little,
                                    )
                                    .unwrap(),
                                )
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("ListQueuedOwners") => {
                        queued_owners_seen = true;
                        Some(
                            MessageBuilder::new(MessageKind::MethodReturn, 64, ByteOrder::Little)
                                .sender("org.freedesktop.DBus")
                                .destination(":1.51")
                                .reply_serial(call.header().serial())
                                .signature("as")
                                .body(
                                    MessageBuilder::encode_string_array(
                                        &[String::from(":1.51")],
                                        ByteOrder::Little,
                                    )
                                    .unwrap(),
                                )
                                .build()
                                .unwrap(),
                        )
                    }
                    Some("ClientBroadcast") if call.header().kind() == MessageKind::Signal => {
                        if let Some(sender) = broadcast_sender.take() {
                            let _ = sender.send(());
                        }
                        None
                    }
                    Some("UnicastProbe") if call.header().kind() == MessageKind::Signal => {
                        assert_eq!(call.header().destination(), Some(":1.52"));
                        if let Some(sender) = unicast_sender.take() {
                            let _ = sender.send(());
                        }
                        None
                    }
                    member => panic!("unexpected container backend call: {member:?}"),
                };
                if let Some(reply) = reply {
                    bus.write_all(&reply).await.unwrap();
                }
                if call.header().member() == Some("Ping")
                    && call.header().destination() == Some("org.container.Service")
                {
                    let signal = MessageBuilder::new(MessageKind::Signal, 65, ByteOrder::Little)
                        .path("/org/container/Service")
                        .interface("org.container.Service")
                        .member("Notify")
                        .sender("org.container.Service")
                        .build()
                        .unwrap();
                    bus.write_all(&signal).await.unwrap();
                    let unique_owner =
                        MessageBuilder::new(MessageKind::Signal, 66, ByteOrder::Little)
                            .path("/org/freedesktop/DBus")
                            .interface("org.freedesktop.DBus")
                            .member("NameOwnerChanged")
                            .sender("org.freedesktop.DBus")
                            .signature("sss")
                            .body(encode_strings(&[":1.52", "", ":1.52"]))
                            .build()
                            .unwrap();
                    bus.write_all(&unique_owner).await.unwrap();
                    let service_owner =
                        MessageBuilder::new(MessageKind::Signal, 67, ByteOrder::Little)
                            .path("/org/freedesktop/DBus")
                            .interface("org.freedesktop.DBus")
                            .member("NameOwnerChanged")
                            .sender("org.freedesktop.DBus")
                            .signature("sss")
                            .body(encode_strings(&["org.container.Service", ":1.51", ":1.52"]))
                            .build()
                            .unwrap();
                    bus.write_all(&service_owner).await.unwrap();
                }
                if call.header().member() == Some("Ping")
                    && call.header().destination() == Some(":1.52")
                {
                    let callback =
                        MessageBuilder::new(MessageKind::MethodCall, 68, ByteOrder::Little)
                            .path("/org/container/Service")
                            .interface("org.container.Service")
                            .member("BackendCallback")
                            .sender(":1.52")
                            .destination(":1.51")
                            .build()
                            .unwrap();
                    bus.write_all(&callback).await.unwrap();
                    let callback_reply = read_frame(&mut bus).await;
                    assert_eq!(callback_reply.header().kind(), MessageKind::MethodReturn);
                    assert_eq!(callback_reply.header().destination(), Some(":1.52"));
                }
                if ping_seen
                    && unique_ping_seen
                    && activatable_names_count == 1
                    && queued_owners_seen
                    && broadcast_sender.is_none()
                    && unicast_sender.is_none()
                {
                    assert_eq!(add_match_count, 2);
                    sleep(Duration::from_secs(4)).await;
                    break;
                }
            }
        });
        let (mut ready_reader, ready_writer) = UnixStream::pair().unwrap();
        let mut policy = Policy::new(false);
        policy.add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::Exact, "org.container.Service").unwrap(),
        );
        policy.add_access(
            AccessLevel::See,
            NamePattern::new(NamePatternKind::Exact, "org.container.Service").unwrap(),
        );
        policy.add_access(
            AccessLevel::Own,
            NamePattern::new(NamePatternKind::Exact, "org.container.Service").unwrap(),
        );
        policy.add_access(
            AccessLevel::Talk,
            NamePattern::new(NamePatternKind::Exact, "org.freedesktop.DBus").unwrap(),
        );
        policy.add_access(
            AccessLevel::See,
            NamePattern::new(NamePatternKind::Exact, "org.host.Activator").unwrap(),
        );
        policy.add_access(
            AccessLevel::See,
            NamePattern::new(NamePatternKind::Exact, "org.container.Activator").unwrap(),
        );
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            vec![RouteRule::new(
                NamePattern::new(NamePatternKind::Exact, "org.container.Service").unwrap(),
                "container",
            )],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let plan = RunPlan {
            readiness_fd: Some(ready_writer.as_raw_fd()),
            proxies: vec![ProxyPlan {
                proxy_name: String::from("test"),
                address: format!("unix:path={}", host_path.display()),
                backend_addresses: HashMap::from([
                    (
                        String::from("host"),
                        format!("unix:path={}", host_path.display()),
                    ),
                    (
                        String::from("container"),
                        format!("unix:path={}", container_path.display()),
                    ),
                ]),
                listener: ListenerPlan::Path {
                    path: proxy_path.clone(),
                    remove_stale_socket: false,
                },
                filter: true,
                logging: LoggingConfig::disabled(),
                auth_identity: String::from("proxy"),
                policy,
                router,
                dynamic_policy: None,
            }],
            limits: RuntimeLimits::default(),
        };
        let runtime = spawn(Runtime::run(plan));
        let mut ready = [0; 1];
        timeout(Duration::from_secs(2), ready_reader.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        host_monitor_ready.await.unwrap();
        container_monitor_ready.await.unwrap();
        let _ = host_session_start.send(());
        let _ = container_session_start.send(());
        let mut client = timeout(Duration::from_secs(2), UnixStream::connect(&proxy_path))
            .await
            .unwrap()
            .unwrap();
        let client_auth = format!("\0{}", external_auth_line());
        client.write_all(client_auth.as_bytes()).await.unwrap();
        let mut auth_reply = [0; 37];
        timeout(Duration::from_secs(2), client.read_exact(&mut auth_reply))
            .await
            .unwrap()
            .unwrap();
        client.write_all(b"NEGOTIATE_UNIX_FD\r\n").await.unwrap();
        let mut negotiation_reply = [0; b"AGREE_UNIX_FD\r\n".len()];
        timeout(
            Duration::from_secs(2),
            client.read_exact(&mut negotiation_reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&negotiation_reply, b"AGREE_UNIX_FD\r\n");
        client.write_all(b"BEGIN\r\n").await.unwrap();
        let hello = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("Hello")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        client.write_all(&hello).await.unwrap();
        let hello_reply = read_frame(&mut client).await;
        assert_eq!(hello_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(
            hello_reply
                .header()
                .decode_body_arguments(
                    &hello_reply.bytes()[hello_reply.header().header_len()..],
                    &[0]
                )
                .unwrap(),
            vec![BodyValue::String(String::from(":1.41"))]
        );

        let add_match = MessageBuilder::new(MessageKind::MethodCall, 2, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("AddMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(
                MessageBuilder::encode_string(
                    "type='signal',sender='org.container.Service',interface='org.container.Service',member='Notify'",
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        client.write_all(&add_match).await.unwrap();
        let add_match_reply = read_frame(&mut client).await;
        assert_eq!(add_match_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(add_match_reply.header().reply_serial(), Some(2));

        let owner_match = MessageBuilder::new(MessageKind::MethodCall, 3, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("AddMatch")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(
                MessageBuilder::encode_string(
                    "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.container.Service'",
                    ByteOrder::Little,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        client.write_all(&owner_match).await.unwrap();
        let owner_match_reply = read_frame(&mut client).await;
        assert_eq!(owner_match_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(owner_match_reply.header().reply_serial(), Some(3));

        let call = MessageBuilder::new(MessageKind::MethodCall, 4, ByteOrder::Little)
            .path("/org/container/Service")
            .interface("org.container.Service")
            .member("Ping")
            .destination("org.container.Service")
            .build()
            .unwrap();
        client.write_all(&call).await.unwrap();
        let reply = read_frame(&mut client).await;
        assert_eq!(reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(reply.header().reply_serial(), Some(4));
        let signal = read_frame(&mut client).await;
        assert_eq!(signal.header().kind(), MessageKind::Signal);
        assert_eq!(signal.header().sender(), Some("org.container.Service"));
        assert_eq!(signal.header().member(), Some("Notify"));
        let owner_change = read_frame(&mut client).await;
        assert_eq!(owner_change.header().kind(), MessageKind::Signal);
        assert_eq!(owner_change.header().member(), Some("NameOwnerChanged"));
        let owner_change_body = owner_change
            .header()
            .decode_body_arguments(
                &owner_change.bytes()[owner_change.header().header_len()..],
                &[0, 1, 2],
            )
            .unwrap();
        assert_eq!(
            owner_change_body[0],
            BodyValue::String(String::from("org.container.Service"))
        );
        assert!(matches!(
            &owner_change_body[1],
            BodyValue::String(name) if name.starts_with(":xdp_")
        ));
        assert!(matches!(
            &owner_change_body[2],
            BodyValue::String(name) if name.starts_with(":xdp_")
        ));
        let unique_destination = match &owner_change_body[2] {
            BodyValue::String(name) => name.clone(),
            _ => panic!("owner change did not contain a unique name"),
        };
        let unique_call = MessageBuilder::new(MessageKind::MethodCall, 9, ByteOrder::Little)
            .path("/org/container/Service")
            .interface("org.container.Service")
            .member("Ping")
            .destination(&unique_destination)
            .build()
            .unwrap();
        client.write_all(&unique_call).await.unwrap();
        let unique_reply = read_frame(&mut client).await;
        assert_eq!(unique_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(unique_reply.header().reply_serial(), Some(9));

        let callback = read_frame(&mut client).await;
        assert_eq!(callback.header().kind(), MessageKind::MethodCall);
        assert_eq!(callback.header().member(), Some("BackendCallback"));
        let client_unique_destination = match &owner_change_body[1] {
            BodyValue::String(name) => name.clone(),
            _ => panic!("owner change did not contain the client unique name"),
        };
        assert_eq!(
            callback.header().destination(),
            Some(client_unique_destination.as_str())
        );
        let callback_reply = MessageBuilder::new(MessageKind::MethodReturn, 11, ByteOrder::Little)
            .reply_serial(callback.header().serial())
            .destination(":1.52")
            .build()
            .unwrap();
        client.write_all(&callback_reply).await.unwrap();

        let unicast_signal = MessageBuilder::new(MessageKind::Signal, 10, ByteOrder::Little)
            .path("/org/container/Service")
            .interface("org.container.Service")
            .member("UnicastProbe")
            .destination(&unique_destination)
            .build()
            .unwrap();
        client.write_all(&unicast_signal).await.unwrap();
        timeout(Duration::from_secs(2), container_unicast_receiver)
            .await
            .unwrap()
            .unwrap();

        let list_names = MessageBuilder::new(MessageKind::MethodCall, 5, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("ListNames")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        client.write_all(&list_names).await.unwrap();
        let list_names_reply = read_frame(&mut client).await;
        assert_eq!(list_names_reply.header().kind(), MessageKind::MethodReturn);
        assert_eq!(list_names_reply.header().signature(), "as");
        let names = list_names_reply
            .header()
            .decode_body_string_array(
                &list_names_reply.bytes()[list_names_reply.header().header_len()..],
            )
            .unwrap();
        assert!(names.iter().any(|name| name == "org.container.Service"));

        let activatable = MessageBuilder::new(MessageKind::MethodCall, 6, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("ListActivatableNames")
            .destination("org.freedesktop.DBus")
            .build()
            .unwrap();
        client.write_all(&activatable).await.unwrap();
        let activatable_reply = read_frame(&mut client).await;
        assert_eq!(activatable_reply.header().kind(), MessageKind::MethodReturn);
        let activatable_names = activatable_reply
            .header()
            .decode_body_string_array(
                &activatable_reply.bytes()[activatable_reply.header().header_len()..],
            )
            .unwrap();
        assert_eq!(
            activatable_names.join(","),
            "org.container.Activator,org.host.Activator"
        );

        let queued_owners = MessageBuilder::new(MessageKind::MethodCall, 7, ByteOrder::Little)
            .path("/org/freedesktop/DBus")
            .interface("org.freedesktop.DBus")
            .member("ListQueuedOwners")
            .destination("org.freedesktop.DBus")
            .signature("s")
            .body(
                MessageBuilder::encode_string("org.container.Service", ByteOrder::Little).unwrap(),
            )
            .build()
            .unwrap();
        client.write_all(&queued_owners).await.unwrap();
        let queued_reply = read_frame(&mut client).await;
        assert_eq!(queued_reply.header().kind(), MessageKind::MethodReturn);
        let queued_names = queued_reply
            .header()
            .decode_body_string_array(&queued_reply.bytes()[queued_reply.header().header_len()..])
            .unwrap();
        assert_eq!(queued_names.len(), 1);
        assert!(queued_names[0].starts_with(":xdp_"));

        let client_broadcast = MessageBuilder::new(MessageKind::Signal, 8, ByteOrder::Little)
            .path("/org/example/Client")
            .interface("org.example.Client")
            .member("ClientBroadcast")
            .build()
            .unwrap();
        client.write_all(&client_broadcast).await.unwrap();
        timeout(Duration::from_secs(2), host_broadcast_receiver)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(2), container_broadcast_receiver)
            .await
            .unwrap()
            .unwrap();

        drop(client);
        drop(ready_writer);
        drop(ready_reader);
        timeout(Duration::from_secs(2), runtime)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        host_task.abort();
        container_task.abort();
        host_monitor_task.abort();
        container_monitor_task.abort();
        fs::remove_file(base.join(".proxy.sock.proxy-lock")).unwrap();
        assert!(!proxy_path.exists());
        fs::remove_file(host_path).unwrap();
        fs::remove_file(container_path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[tokio::test]
    async fn runtime_reports_listener_cleanup_error_on_shutdown() {
        let base = temp_dir().join(format!(
            "xdp-runtime-cleanup-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let proxy_path = base.join("proxy.sock");
        let backend_path = base.join("backend.sock");
        let (mut ready_reader, ready_writer) = UnixStream::pair().unwrap();
        let plan = RunPlan {
            readiness_fd: Some(ready_writer.as_raw_fd()),
            proxies: vec![ProxyPlan {
                proxy_name: String::from("test"),
                address: format!("unix:path={}", backend_path.display()),
                backend_addresses: HashMap::from([(
                    String::from("backend"),
                    format!("unix:path={}", backend_path.display()),
                )]),
                listener: ListenerPlan::Path {
                    path: proxy_path.clone(),
                    remove_stale_socket: false,
                },
                filter: false,
                logging: LoggingConfig::disabled(),
                auth_identity: String::from("proxy"),
                policy: Policy::new(false),
                router: test_router(),
                dynamic_policy: None,
            }],
            limits: RuntimeLimits::default(),
        };
        let runtime = spawn(Runtime::run(plan));
        let mut ready = [0; 1];
        timeout(Duration::from_secs(2), ready_reader.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        fs::remove_file(&proxy_path).unwrap();
        let replacement = StdUnixListener::bind(&proxy_path).unwrap();
        drop(ready_reader);
        let error = timeout(Duration::from_secs(2), runtime)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("socket path was replaced"));
        assert!(proxy_path.exists());
        UnixStream::connect(&proxy_path).await.unwrap();
        let private_cleanup_directory = fs::read_dir(&base).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".xdp-cleanup-")
        });
        assert!(!private_cleanup_directory);
        drop(replacement);
        fs::remove_file(&proxy_path).unwrap();
        fs::remove_file(base.join(".proxy.sock.proxy-lock")).unwrap();
        fs::remove_dir(base).unwrap();
    }

    fn encode_strings(values: &[&str]) -> Vec<u8> {
        let mut body = Vec::new();
        for value in values {
            while body.len() % 4 != 0 {
                body.push(0);
            }
            body.extend(MessageBuilder::encode_string(value, ByteOrder::Little).unwrap());
        }
        body
    }

    async fn read_auth_marker_and_line(stream: &mut UnixStream, expected_line: &[u8]) {
        let mut marker = [0; 1];
        timeout(Duration::from_secs(2), stream.read_exact(&mut marker))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marker, [0]);
        let mut line = Vec::new();
        loop {
            let mut byte = [0; 1];
            timeout(Duration::from_secs(2), stream.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        assert_eq!(line, expected_line);
    }

    async fn serve_owner_monitor(
        listener: Arc<UnixListener>,
        monitor_name: &'static str,
        names: Vec<String>,
        accepted: oneshot::Sender<()>,
    ) {
        let (mut bus, _) = listener.accept().await.unwrap();
        let _ = accepted.send(());
        let expected_auth = external_auth_line();
        read_auth_marker_and_line(&mut bus, expected_auth.as_bytes()).await;
        bus.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .await
            .unwrap();
        let mut begin = [0; 7];
        bus.read_exact(&mut begin).await.unwrap();
        assert_eq!(&begin, b"BEGIN\r\n");
        let expected_owner_queries = names.iter().filter(|name| !name.starts_with(':')).count();
        let mut owner_query_count = 0;
        let mut add_match_count = 0;
        loop {
            let request = read_frame(&mut bus).await;
            let member = request.header().member().unwrap();
            let reply = match member {
                "Hello" => MessageBuilder::new(MessageKind::MethodReturn, 90, ByteOrder::Little)
                    .sender("org.freedesktop.DBus")
                    .destination(monitor_name)
                    .reply_serial(request.header().serial())
                    .signature("s")
                    .body(MessageBuilder::encode_string(monitor_name, ByteOrder::Little).unwrap())
                    .build()
                    .unwrap(),
                "AddMatch" => {
                    add_match_count += 1;
                    MessageBuilder::new(MessageKind::MethodReturn, 91, ByteOrder::Little)
                        .sender("org.freedesktop.DBus")
                        .destination(monitor_name)
                        .reply_serial(request.header().serial())
                        .build()
                        .unwrap()
                }
                "ListNames" => {
                    MessageBuilder::new(MessageKind::MethodReturn, 92, ByteOrder::Little)
                        .sender("org.freedesktop.DBus")
                        .destination(monitor_name)
                        .reply_serial(request.header().serial())
                        .signature("as")
                        .body(
                            MessageBuilder::encode_string_array(&names, ByteOrder::Little).unwrap(),
                        )
                        .build()
                        .unwrap()
                }
                "GetNameOwner" => {
                    let name = request
                        .header()
                        .decode_body_arguments(
                            &request.bytes()[request.header().header_len()..],
                            &[0],
                        )
                        .unwrap();
                    let owner = match name.first() {
                        Some(BodyValue::String(name)) if name == "org.container.Service" => ":1.51",
                        Some(BodyValue::String(name)) if name == "org.freedesktop.DBus" => {
                            "org.freedesktop.DBus"
                        }
                        _ => ":1.40",
                    };
                    MessageBuilder::new(MessageKind::MethodReturn, 93, ByteOrder::Little)
                        .sender("org.freedesktop.DBus")
                        .destination(monitor_name)
                        .reply_serial(request.header().serial())
                        .signature("s")
                        .body(MessageBuilder::encode_string(owner, ByteOrder::Little).unwrap())
                        .build()
                        .unwrap()
                }
                other => panic!("unexpected owner monitor request: {other}"),
            };
            bus.write_all(&reply).await.unwrap();
            if member == "GetNameOwner" {
                owner_query_count += 1;
            }
            if owner_query_count == expected_owner_queries {
                assert_eq!(add_match_count, 1);
                sleep(Duration::from_secs(4)).await;
                return;
            }
        }
    }

    async fn read_frame(stream: &mut UnixStream) -> Frame {
        let mut fixed_header = [0; 16];
        timeout(Duration::from_secs(2), stream.read_exact(&mut fixed_header))
            .await
            .unwrap()
            .unwrap();
        let total = Header::expected_total_len(&fixed_header, MAX_MESSAGE_BYTES).unwrap();
        let mut bytes = fixed_header.to_vec();
        bytes.resize(total, 0);
        timeout(Duration::from_secs(2), stream.read_exact(&mut bytes[16..]))
            .await
            .unwrap()
            .unwrap();
        Frame::parse(bytes, MAX_MESSAGE_BYTES).unwrap()
    }
}
