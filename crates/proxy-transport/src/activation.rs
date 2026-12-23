use std::{
    env,
    io::{Error, ErrorKind, Result},
    mem::{size_of, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixListener as StdUnixListener,
    },
    process,
};

use libc::{
    AF_UNIX, F_DUPFD_CLOEXEC, SO_ACCEPTCONN, SO_TYPE, SOCK_STREAM, SOL_SOCKET, c_int, fcntl,
    getsockname, getsockopt, sockaddr_storage, socklen_t,
};
use tokio::net::UnixListener;

pub struct ListenerFd {
    descriptor: OwnedFd,
    name: Option<String>,
}

impl ListenerFd {
    pub fn duplicate(raw_fd: RawFd) -> Result<Self> {
        if raw_fd < 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "listener FD must be non-negative",
            ));
        }
        let duplicated = unsafe { fcntl(raw_fd, F_DUPFD_CLOEXEC, 3) };
        if duplicated < 0 {
            return Err(Error::last_os_error());
        }
        Self::from_owned(unsafe { OwnedFd::from_raw_fd(duplicated) }, None)
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn into_listener(self) -> Result<UnixListener> {
        validate_listener_fd(self.descriptor.as_raw_fd())?;
        let standard = StdUnixListener::from(self.descriptor);
        standard.set_nonblocking(true)?;
        UnixListener::from_std(standard)
    }

    fn from_owned(descriptor: OwnedFd, name: Option<String>) -> Result<Self> {
        validate_listener_fd(descriptor.as_raw_fd())?;
        Ok(Self { descriptor, name })
    }
}

pub struct ActivatedListeners {
    listeners: Vec<ListenerFd>,
}

impl ActivatedListeners {
    /// Reads and clears the systemd listener variables before runtime startup.
    ///
    /// # Safety
    ///
    /// Call this before creating threads or libraries that may access the process environment.
    pub unsafe fn from_environment() -> Result<Self> {
        let count_text = match env::var("LISTEN_FDS") {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => {
                return Ok(Self {
                    listeners: Vec::new(),
                });
            }
            Err(error) => return Err(Error::new(ErrorKind::InvalidData, error.to_string())),
        };
        let count = count_text
            .parse::<usize>()
            .ok()
            .filter(|value| *value <= 256)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidData,
                    "LISTEN_FDS must be an integer from 0 through 256",
                )
            })?;
        if count == 0 {
            clear_activation_environment();
            return Ok(Self {
                listeners: Vec::new(),
            });
        }
        let pid = env::var("LISTEN_PID")
            .map_err(|_| {
                Error::new(
                    ErrorKind::InvalidData,
                    "LISTEN_PID is required when LISTEN_FDS is nonzero",
                )
            })?
            .parse::<u32>()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "LISTEN_PID is invalid"))?;
        if pid != process::id() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "LISTEN_PID does not match the current process",
            ));
        }
        let names = env::var("LISTEN_FDNAMES")
            .ok()
            .map(|value| value.split(':').map(str::to_owned).collect::<Vec<_>>())
            .unwrap_or_default();
        if !names.is_empty() && names.len() != count {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "LISTEN_FDNAMES count does not match LISTEN_FDS",
            ));
        }
        let mut listeners = Vec::with_capacity(count);
        for index in 0..count {
            let raw_fd = 3i32
                .checked_add(
                    i32::try_from(index).map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "too many activation FDs")
                    })?,
                )
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "activation FD number overflow")
                })?;
            let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let name = names.get(index).filter(|value| !value.is_empty()).cloned();
            listeners.push(ListenerFd::from_owned(descriptor, name)?);
        }
        clear_activation_environment();
        Ok(Self { listeners })
    }

    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }

    pub fn into_listeners(self) -> Result<Vec<(Option<String>, UnixListener)>> {
        self.listeners
            .into_iter()
            .map(|listener| {
                let name = listener.name.clone();
                listener.into_listener().map(|socket| (name, socket))
            })
            .collect()
    }
}

fn validate_listener_fd(raw_fd: RawFd) -> Result<()> {
    let mut socket_type = 0i32;
    let mut type_len = size_of::<i32>() as socklen_t;
    let type_result = unsafe {
        getsockopt(
            raw_fd,
            SOL_SOCKET,
            SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut type_len,
        )
    };
    if type_result < 0 {
        return Err(Error::last_os_error());
    }
    if socket_type != SOCK_STREAM {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "listener FD is not a stream socket",
        ));
    }
    let mut accepting = 0i32;
    let mut accepting_len = size_of::<i32>() as socklen_t;
    if unsafe {
        getsockopt(
            raw_fd,
            SOL_SOCKET,
            SO_ACCEPTCONN,
            (&mut accepting as *mut i32).cast(),
            &mut accepting_len,
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    if accepting == 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "socket FD is not listening",
        ));
    }
    let mut address = unsafe { zeroed::<sockaddr_storage>() };
    let mut address_len = size_of::<sockaddr_storage>() as socklen_t;
    if unsafe {
        getsockname(
            raw_fd,
            (&mut address as *mut sockaddr_storage).cast(),
            &mut address_len,
        )
    } < 0
    {
        return Err(Error::last_os_error());
    }
    if address.ss_family as c_int != AF_UNIX {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "listener FD is not an AF_UNIX socket",
        ));
    }
    Ok(())
}

fn clear_activation_environment() {
    unsafe {
        env::remove_var("LISTEN_PID");
        env::remove_var("LISTEN_FDS");
        env::remove_var("LISTEN_FDNAMES");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        env, fs,
        os::fd::AsRawFd,
        os::unix::net::{UnixDatagram, UnixListener as StdUnixListener, UnixStream},
        path::Path,
        process::{Command, id},
        time::{SystemTime, UNIX_EPOCH},
    };

    use libc::{F_DUPFD_CLOEXEC, close, dup2, fcntl};

    use super::ActivatedListeners;

    struct ActivationCase {
        pid: Option<String>,
        count: &'static str,
        names: Option<&'static str>,
        expect_success: bool,
    }

    #[test]
    fn activation_child_process_checks_matrix_case() {
        let Ok(case) = env::var("XDP_ACTIVATION_MATRIX_CASE") else {
            return;
        };
        let directory = Path::new("/tmp").join(format!(
            "xdp-activation-{}-{}",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let listener_paths = [directory.join("first.sock"), directory.join("second.sock")];
        let first_listener = StdUnixListener::bind(&listener_paths[0]).unwrap();
        let second_listener = StdUnixListener::bind(&listener_paths[1]).unwrap();
        let mut source_fds = [first_listener.as_raw_fd(), second_listener.as_raw_fd()];
        let stream_pair = UnixStream::pair().unwrap();
        let datagram_pair = UnixDatagram::pair().unwrap();
        if case == "not-listening" {
            source_fds[0] = stream_pair.0.as_raw_fd();
        }
        if case == "wrong-socket-type" {
            source_fds[0] = datagram_pair.0.as_raw_fd();
        }
        let descriptor_count = if case == "two-named-listeners" { 2 } else { 1 };
        let activation_fds = source_fds
            .iter()
            .take(descriptor_count)
            .map(|source_fd| unsafe { fcntl(*source_fd, F_DUPFD_CLOEXEC, 10) })
            .collect::<Vec<_>>();
        assert!(activation_fds.iter().all(|descriptor| *descriptor >= 10));
        drop(first_listener);
        drop(second_listener);
        drop(stream_pair);
        drop(datagram_pair);
        for (index, descriptor) in activation_fds.iter().enumerate() {
            assert_eq!(
                unsafe { dup2(*descriptor, 3 + index as i32) },
                3 + index as i32
            );
            unsafe { close(*descriptor) };
        }
        let current_pid = id().to_string();
        let ActivationCase {
            pid,
            count,
            names,
            expect_success,
        } = match case.as_str() {
            "missing-pid" => ActivationCase {
                pid: None,
                count: "1",
                names: Some("proxy"),
                expect_success: false,
            },
            "wrong-pid" => ActivationCase {
                pid: Some(String::from("1")),
                count: "1",
                names: Some("proxy"),
                expect_success: false,
            },
            "invalid-count" => ActivationCase {
                pid: Some(current_pid.clone()),
                count: "257",
                names: None,
                expect_success: false,
            },
            "name-count-mismatch" => ActivationCase {
                pid: Some(current_pid.clone()),
                count: "1",
                names: Some("first:second"),
                expect_success: false,
            },
            "not-listening" | "wrong-socket-type" => ActivationCase {
                pid: Some(current_pid.clone()),
                count: "1",
                names: Some("proxy"),
                expect_success: false,
            },
            "one-named-listener" => ActivationCase {
                pid: Some(current_pid.clone()),
                count: "1",
                names: Some("proxy"),
                expect_success: true,
            },
            "two-named-listeners" => ActivationCase {
                pid: Some(current_pid),
                count: "2",
                names: Some("host:proxy"),
                expect_success: true,
            },
            _ => panic!("unknown activation matrix case"),
        };
        unsafe {
            match pid {
                Some(value) => env::set_var("LISTEN_PID", value),
                None => env::remove_var("LISTEN_PID"),
            }
            env::set_var("LISTEN_FDS", count);
            match names {
                Some(value) => env::set_var("LISTEN_FDNAMES", value),
                None => env::remove_var("LISTEN_FDNAMES"),
            }
        }
        let result = unsafe { ActivatedListeners::from_environment() };
        assert_eq!(result.is_ok(), expect_success);
        if let Ok(listeners) = result {
            assert_eq!(listeners.len(), descriptor_count);
            let actual_names = listeners
                .listeners
                .iter()
                .map(|listener| listener.name())
                .collect::<Vec<_>>();
            if case == "two-named-listeners" {
                assert_eq!(actual_names, vec![Some("host"), Some("proxy")]);
            } else {
                assert_eq!(actual_names, vec![Some("proxy")]);
            }
        }
        let _ = fs::remove_file(listener_paths[0].as_path());
        let _ = fs::remove_file(listener_paths[1].as_path());
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn activated_listener_environment_and_fd_validation_matrix() {
        for case in [
            "missing-pid",
            "wrong-pid",
            "invalid-count",
            "name-count-mismatch",
            "not-listening",
            "wrong-socket-type",
            "one-named-listener",
            "two-named-listeners",
        ] {
            let output = Command::new(env::current_exe().unwrap())
                .arg("--exact")
                .arg("activation::tests::activation_child_process_checks_matrix_case")
                .arg("--test-threads=1")
                .env("XDP_ACTIVATION_MATRIX_CASE", case)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "activation case {case} failed: {}; stdout: {}; stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
