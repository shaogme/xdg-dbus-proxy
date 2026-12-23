use std::{
    io::{Error, ErrorKind, Result},
    mem::zeroed,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    ptr::null_mut,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use libc::{
    F_DUPFD_CLOEXEC, F_GETFL, O_ACCMODE, O_RDONLY, POLLERR, POLLHUP, POLLNVAL, POLLOUT, S_IFIFO,
    S_IFMT, S_IFSOCK, SIG_BLOCK, SIG_SETMASK, SIGPIPE, fcntl, fstat, poll, pollfd, pthread_sigmask,
    sigaddset, sigemptyset, sigismember, sigpending, sigset_t, sigtimedwait, stat, timespec, write,
};
use tokio::task::spawn_blocking;

#[cfg(any(target_os = "linux", target_os = "android"))]
use libc::POLLRDHUP;

const MONITOR_POLL_TIMEOUT_MS: i32 = 250;

pub struct ReadinessFd {
    descriptor: OwnedFd,
    ready_sent: bool,
}

struct MonitorCancellation(Arc<AtomicBool>);

impl Drop for MonitorCancellation {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl ReadinessFd {
    pub fn duplicate(raw_fd: RawFd) -> Result<Self> {
        if raw_fd < 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "readiness descriptor must be non-negative",
            ));
        }
        let duplicate = unsafe { fcntl(raw_fd, F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(Error::last_os_error());
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(duplicate) };
        Self::validate_descriptor(descriptor.as_raw_fd())?;
        Ok(Self {
            descriptor,
            ready_sent: false,
        })
    }

    pub fn signal_ready(&mut self) -> Result<()> {
        if self.ready_sent {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "readiness byte was already sent",
            ));
        }
        let byte = b'x';
        let written = write_without_sigpipe(self.descriptor.as_raw_fd(), &byte)?;
        if written == 1 {
            self.ready_sent = true;
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::WriteZero,
            "readiness descriptor accepted no byte",
        ))
    }

    pub async fn wait_for_peer_close(&self) -> Result<()> {
        if !self.ready_sent {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "cannot monitor readiness before reporting ready",
            ));
        }
        let descriptor = self.descriptor.try_clone()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancellation = MonitorCancellation(Arc::clone(&cancelled));
        let result = spawn_blocking(move || wait_for_close(descriptor, cancelled))
            .await
            .map_err(|error| Error::other(format!("readiness monitor failed: {error}")))?;
        drop(cancellation);
        result
    }

    fn validate_descriptor(raw_fd: RawFd) -> Result<()> {
        let flags = unsafe { fcntl(raw_fd, F_GETFL) };
        if flags < 0 {
            return Err(Error::last_os_error());
        }
        if flags & O_ACCMODE == O_RDONLY {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "readiness descriptor is not writable",
            ));
        }
        let mut status = unsafe { zeroed::<stat>() };
        if unsafe { fstat(raw_fd, &mut status) } < 0 {
            return Err(Error::last_os_error());
        }
        let kind = status.st_mode & S_IFMT;
        if kind != S_IFIFO && kind != S_IFSOCK {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "readiness descriptor must be a pipe or socket",
            ));
        }
        let mut state = pollfd {
            fd: raw_fd,
            events: POLLOUT,
            revents: 0,
        };
        let result = unsafe { poll(&mut state, 1, 0) };
        if result < 0 {
            return Err(Error::last_os_error());
        }
        if state.revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                "readiness descriptor peer is already closed",
            ));
        }
        if result == 0 || state.revents & POLLOUT == 0 {
            return Err(Error::new(
                ErrorKind::WouldBlock,
                "readiness descriptor is not currently writable",
            ));
        }
        Ok(())
    }
}

fn write_without_sigpipe(descriptor: RawFd, byte: &u8) -> Result<usize> {
    let mut signals = unsafe { zeroed::<sigset_t>() };
    let mut previous = unsafe { zeroed::<sigset_t>() };
    if unsafe { sigemptyset(&mut signals) } < 0 || unsafe { sigaddset(&mut signals, SIGPIPE) } < 0 {
        return Err(Error::last_os_error());
    }
    let mask_error = unsafe { pthread_sigmask(SIG_BLOCK, &signals, &mut previous) };
    if mask_error != 0 {
        return Err(Error::from_raw_os_error(mask_error));
    }

    let mut pending = unsafe { zeroed::<sigset_t>() };
    let result = if unsafe { sigpending(&mut pending) } < 0 {
        Err(Error::last_os_error())
    } else {
        let was_pending = unsafe { sigismember(&pending, SIGPIPE) };
        if was_pending < 0 {
            Err(Error::last_os_error())
        } else {
            loop {
                let written = unsafe { write(descriptor, (byte as *const u8).cast(), 1) };
                if written >= 0 {
                    break usize::try_from(written).map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "invalid readiness write length")
                    });
                }
                let error = Error::last_os_error();
                if error.kind() == ErrorKind::Interrupted {
                    continue;
                }
                if error.kind() == ErrorKind::BrokenPipe && was_pending == 0 {
                    consume_pending_sigpipe(&signals);
                }
                break Err(error);
            }
        }
    };

    let restore_error = unsafe { pthread_sigmask(SIG_SETMASK, &previous, null_mut()) };
    if restore_error != 0 {
        return Err(Error::from_raw_os_error(restore_error));
    }
    result
}

fn consume_pending_sigpipe(signals: &sigset_t) {
    let timeout = timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        let result = unsafe { sigtimedwait(signals, null_mut(), &timeout) };
        if result >= 0 || Error::last_os_error().kind() != ErrorKind::Interrupted {
            return;
        }
    }
}

fn wait_for_close(descriptor: OwnedFd, cancelled: Arc<AtomicBool>) -> Result<()> {
    let mut state = pollfd {
        fd: descriptor.as_raw_fd(),
        events: peer_close_events(),
        revents: 0,
    };
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::new(
                ErrorKind::Interrupted,
                "readiness monitor was cancelled",
            ));
        }
        state.revents = 0;
        let result = unsafe { poll(&mut state, 1, MONITOR_POLL_TIMEOUT_MS) };
        if result < 0 {
            let error = Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if state.revents & POLLNVAL != 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "readiness descriptor became invalid",
            ));
        }
        if peer_closed(state.revents) {
            return Ok(());
        }
    }
}

fn peer_close_events() -> i16 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        POLLRDHUP
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0
    }
}

fn peer_closed(events: i16) -> bool {
    let hangup = events & (POLLERR | POLLHUP) != 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        hangup || events & POLLRDHUP != 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        hangup
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::ErrorKind,
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    };

    use libc::{AF_UNIX, F_GETFD, F_SETFD, FD_CLOEXEC, SOCK_STREAM, fcntl, pipe, socketpair};

    use super::ReadinessFd;

    fn pipe_pair() -> (OwnedFd, OwnedFd) {
        let mut descriptors = [-1; 2];
        assert_eq!(unsafe { pipe(descriptors.as_mut_ptr()) }, 0);
        for descriptor in descriptors {
            set_close_on_exec(descriptor);
        }
        unsafe {
            (
                OwnedFd::from_raw_fd(descriptors[0]),
                OwnedFd::from_raw_fd(descriptors[1]),
            )
        }
    }

    fn socket_pair() -> (OwnedFd, OwnedFd) {
        let mut descriptors = [-1; 2];
        assert_eq!(
            unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors.as_mut_ptr(),) },
            0
        );
        for descriptor in descriptors {
            set_close_on_exec(descriptor);
        }
        unsafe {
            (
                OwnedFd::from_raw_fd(descriptors[0]),
                OwnedFd::from_raw_fd(descriptors[1]),
            )
        }
    }

    fn set_close_on_exec(descriptor: RawFd) {
        let flags = unsafe { fcntl(descriptor, F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(unsafe { fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) }, 0);
    }

    #[test]
    fn closed_pipe_returns_broken_pipe_without_raising_sigpipe() {
        let (reader, writer) = pipe_pair();
        let mut readiness = ReadinessFd::duplicate(writer.as_raw_fd()).expect("readiness fd");
        drop(reader);

        assert_eq!(
            readiness.signal_ready().unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn closed_socket_returns_broken_pipe_without_raising_sigpipe() {
        let (peer, writer) = socket_pair();
        let mut readiness = ReadinessFd::duplicate(writer.as_raw_fd()).expect("readiness fd");
        drop(peer);

        assert_eq!(
            readiness.signal_ready().unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }
}
