use std::{
    io::{Error, ErrorKind, Result},
    mem::{size_of, size_of_val, zeroed},
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
    ptr,
};

use libc::{
    CMSG_DATA, CMSG_FIRSTHDR, CMSG_LEN, CMSG_NXTHDR, CMSG_SPACE, F_GETFD, F_SETFD, FD_CLOEXEC,
    MSG_CTRUNC, MSG_DONTWAIT, MSG_NOSIGNAL, SCM_RIGHTS, SOL_SOCKET, fcntl, iovec, msghdr, recvmsg,
    sendmsg, socklen_t,
};

use dbus_wire::FdBundle;

#[cfg(target_os = "linux")]
use libc::{
    MSG_CMSG_CLOEXEC, POLLIN, SCM_CREDENTIALS, SO_PEERCRED, getpid, getsockopt, poll, pollfd, ucred,
};

pub const MAX_ANCILLARY_READ_BYTES: usize = 16 * 1024;
const MAX_RIGHTS_PER_MESSAGE: usize = 253;

#[derive(Debug)]
pub struct ReceivedChunk {
    bytes: Vec<u8>,
}

impl ReceivedChunk {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

pub struct AncillaryReader {
    maximum_descriptors: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    pid: u32,
    uid: u32,
    gid: u32,
}

pub struct PeerPidFd {
    descriptor: OwnedFd,
}

impl PeerCredentials {
    pub fn read(socket: BorrowedFd<'_>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let mut credentials = unsafe { zeroed::<ucred>() };
            let mut length = size_of_val(&credentials) as socklen_t;
            let result = unsafe {
                getsockopt(
                    socket.as_raw_fd(),
                    SOL_SOCKET,
                    SO_PEERCRED,
                    (&mut credentials as *mut ucred).cast(),
                    &mut length,
                )
            };
            if result < 0 {
                return Err(Error::last_os_error());
            }
            if length as usize != size_of::<ucred>() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "kernel returned incomplete peer credentials",
                ));
            }
            Ok(Self {
                pid: u32::try_from(credentials.pid)
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid peer pid"))?,
                uid: credentials.uid,
                gid: credentials.gid,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            Err(Error::new(
                ErrorKind::Unsupported,
                "peer credential lookup is unavailable on this platform",
            ))
        }
    }

    pub fn pid(self) -> u32 {
        self.pid
    }

    pub fn uid(self) -> u32 {
        self.uid
    }

    pub fn gid(self) -> u32 {
        self.gid
    }

    #[cfg(test)]
    pub(crate) fn for_test(pid: u32, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }
}

impl PeerPidFd {
    pub fn read(socket: BorrowedFd<'_>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            const SO_PEERPIDFD: i32 = 77;

            let mut descriptor = -1;
            let mut length = size_of::<RawFd>() as socklen_t;
            let result = unsafe {
                getsockopt(
                    socket.as_raw_fd(),
                    SOL_SOCKET,
                    SO_PEERPIDFD,
                    (&mut descriptor as *mut RawFd).cast(),
                    &mut length,
                )
            };
            if result < 0 {
                return Err(Error::last_os_error());
            }
            Self::from_getsockopt(descriptor, length as usize)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            Err(Error::new(
                ErrorKind::Unsupported,
                "peer PID descriptor lookup is unavailable on this platform",
            ))
        }
    }

    #[cfg(target_os = "linux")]
    fn from_getsockopt(descriptor: RawFd, length: usize) -> Result<Self> {
        if descriptor < 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "kernel returned an invalid peer PID descriptor",
            ));
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        if length != size_of::<RawFd>() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "kernel returned an invalid peer PID descriptor length",
            ));
        }
        set_close_on_exec(descriptor.as_raw_fd())?;
        Ok(Self { descriptor })
    }

    pub fn is_alive(&self) -> Result<bool> {
        #[cfg(target_os = "linux")]
        {
            let mut descriptor = pollfd {
                fd: self.descriptor.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            loop {
                let result = unsafe { poll(&mut descriptor, 1, 0) };
                if result >= 0 {
                    return Ok(result == 0);
                }
                let error = Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(Error::new(
                ErrorKind::Unsupported,
                "peer PID descriptor checks are unavailable on this platform",
            ))
        }
    }
}

impl AncillaryReader {
    pub fn new(maximum_descriptors: usize) -> Self {
        Self {
            maximum_descriptors,
        }
    }

    /// Reads data and positions any descriptor bundle at the ancillary stream barrier.
    ///
    /// When a receive includes ordinary bytes before `SCM_RIGHTS` data, the bundle's
    /// byte offset points to the final byte returned with that ancillary data.
    pub fn receive(
        &self,
        socket: BorrowedFd<'_>,
        byte_offset: u64,
    ) -> Result<(ReceivedChunk, Option<FdBundle>)> {
        self.receive_limited(socket, byte_offset, MAX_ANCILLARY_READ_BYTES)
    }

    pub fn receive_limited(
        &self,
        socket: BorrowedFd<'_>,
        byte_offset: u64,
        maximum_bytes: usize,
    ) -> Result<(ReceivedChunk, Option<FdBundle>)> {
        self.receive_limited_with_max_descriptors(
            socket,
            byte_offset,
            maximum_bytes,
            self.maximum_descriptors,
        )
    }

    pub fn receive_limited_with_max_descriptors(
        &self,
        socket: BorrowedFd<'_>,
        byte_offset: u64,
        maximum_bytes: usize,
        maximum_descriptors: usize,
    ) -> Result<(ReceivedChunk, Option<FdBundle>)> {
        if maximum_bytes == 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "receive byte limit must be positive",
            ));
        }
        if maximum_descriptors > self.maximum_descriptors {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "receive FD limit exceeds the configured maximum",
            ));
        }
        let read_size = maximum_bytes.min(MAX_ANCILLARY_READ_BYTES);
        let mut bytes = vec![0; read_size];
        let control_bytes = control_space(maximum_descriptors)?;
        let words = control_bytes.div_ceil(size_of::<usize>());
        let mut control = vec![0usize; words];
        let mut vector = iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut message = unsafe { zeroed::<msghdr>() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control_bytes;
        let received = loop {
            let result = unsafe { recvmsg(socket.as_raw_fd(), &mut message, receive_flags()) };
            if result >= 0 {
                break result as usize;
            }
            let error = Error::last_os_error();
            if error.kind() != ErrorKind::Interrupted {
                return Err(error);
            }
        };
        bytes.truncate(received);
        let descriptors = collect_rights(&message)?;
        #[cfg(not(target_os = "linux"))]
        for descriptor in &descriptors {
            set_close_on_exec(descriptor.as_raw_fd())?;
        }
        if message.msg_flags & MSG_CTRUNC != 0 {
            drop(descriptors);
            return Err(Error::new(
                ErrorKind::InvalidData,
                "truncated ancillary data",
            ));
        }
        if descriptors.len() > maximum_descriptors {
            drop(descriptors);
            return Err(Error::new(
                ErrorKind::InvalidData,
                "too many received descriptors",
            ));
        }
        let bundle = if descriptors.is_empty() {
            None
        } else {
            let associated_byte_offset = byte_offset
                .checked_add(
                    u64::try_from(received.checked_sub(1).ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "received descriptors without stream bytes",
                        )
                    })?)
                    .map_err(|_| {
                        Error::new(ErrorKind::InvalidData, "stream byte offset overflow")
                    })?,
                )
                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "stream byte offset overflow"))?;
            Some(FdBundle::new(associated_byte_offset, descriptors))
        };
        Ok((ReceivedChunk { bytes }, bundle))
    }
}

pub struct AncillaryWriter {
    bytes: Vec<u8>,
    offset: usize,
    descriptors: Vec<OwnedFd>,
    descriptors_sent: bool,
    credentials: Option<PeerCredentials>,
    credentials_sent: bool,
}

impl AncillaryWriter {
    pub fn new(bytes: Vec<u8>, descriptors: Vec<OwnedFd>) -> Self {
        Self {
            bytes,
            offset: 0,
            descriptors,
            descriptors_sent: false,
            credentials: None,
            credentials_sent: false,
        }
    }

    pub fn with_peer_credentials(
        bytes: Vec<u8>,
        descriptors: Vec<OwnedFd>,
        credentials: PeerCredentials,
    ) -> Self {
        Self {
            bytes,
            offset: 0,
            descriptors,
            descriptors_sent: false,
            credentials: Some(credentials),
            credentials_sent: false,
        }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    pub fn try_send(&mut self, socket: BorrowedFd<'_>) -> Result<usize> {
        if self.offset >= self.bytes.len() {
            return Ok(0);
        }
        let attach_rights = !self.descriptors_sent && !self.descriptors.is_empty();
        let attach_credentials = !self.credentials_sent && self.credentials.is_some();
        #[cfg(not(target_os = "linux"))]
        if attach_credentials {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "SCM_CREDENTIALS is unavailable on this platform",
            ));
        }
        let mut vector = iovec {
            iov_base: self.bytes[self.offset..].as_ptr().cast_mut().cast(),
            iov_len: self.bytes.len() - self.offset,
        };
        let rights_space = if attach_rights {
            control_space(self.descriptors.len())?
        } else {
            0
        };
        #[cfg(target_os = "linux")]
        let credentials_space = if attach_credentials {
            credential_space()
        } else {
            0
        };
        #[cfg(not(target_os = "linux"))]
        let credentials_space = 0;
        let control_bytes = rights_space
            .checked_add(credentials_space)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "ancillary data size overflow"))?;
        let mut control = vec![0usize; control_bytes.div_ceil(size_of::<usize>())];
        let mut message = unsafe { zeroed::<msghdr>() };
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        if control_bytes > 0 {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = control_bytes;
        }
        if attach_rights {
            let header = unsafe { CMSG_FIRSTHDR(&message) };
            if header.is_null() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "cannot allocate descriptor control message",
                ));
            }
            unsafe {
                (*header).cmsg_level = SOL_SOCKET;
                (*header).cmsg_type = SCM_RIGHTS;
                (*header).cmsg_len =
                    CMSG_LEN((self.descriptors.len() * size_of::<RawFd>()) as u32) as usize;
                let data = CMSG_DATA(header).cast::<RawFd>();
                for (index, descriptor) in self.descriptors.iter().enumerate() {
                    ptr::write(data.add(index), descriptor.as_raw_fd());
                }
            }
        }
        #[cfg(target_os = "linux")]
        if attach_credentials {
            let first = unsafe { CMSG_FIRSTHDR(&message) };
            let header = if attach_rights {
                unsafe { CMSG_NXTHDR(&message, first) }
            } else {
                first
            };
            if header.is_null() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "cannot allocate credentials control message",
                ));
            }
            let peer = self.credentials.ok_or_else(|| {
                Error::new(ErrorKind::InvalidData, "peer credentials disappeared")
            })?;
            let credential = ucred {
                // SCM_CREDENTIALS must identify the process sending this message.
                pid: unsafe { getpid() },
                uid: peer.uid,
                gid: peer.gid,
            };
            unsafe {
                (*header).cmsg_level = SOL_SOCKET;
                (*header).cmsg_type = SCM_CREDENTIALS;
                (*header).cmsg_len = CMSG_LEN(size_of::<ucred>() as u32) as usize;
                ptr::write(CMSG_DATA(header).cast::<ucred>(), credential);
            }
        }
        let flags = send_flags()?;
        let sent = loop {
            let result = unsafe { sendmsg(socket.as_raw_fd(), &message, flags) };
            if result >= 0 {
                break result as usize;
            }
            let error = Error::last_os_error();
            if error.kind() != ErrorKind::Interrupted {
                return Err(error);
            }
        };
        if sent == 0 {
            return Err(Error::new(
                ErrorKind::WriteZero,
                "socket accepted no frame bytes",
            ));
        }
        self.offset += sent;
        if attach_rights {
            self.descriptors_sent = true;
            self.descriptors.clear();
        }
        if attach_credentials {
            self.credentials_sent = true;
            self.credentials = None;
        }
        Ok(sent)
    }

    pub fn is_complete(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn collect_rights(message: &msghdr) -> Result<Vec<OwnedFd>> {
    let mut descriptors = Vec::new();
    let mut header = unsafe { CMSG_FIRSTHDR(message) };
    while !header.is_null() {
        let control = unsafe { &*header };
        if control.cmsg_level == SOL_SOCKET && control.cmsg_type == SCM_RIGHTS {
            let base_len = unsafe { CMSG_LEN(0) as usize };
            if control.cmsg_len < base_len {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid descriptor control message",
                ));
            }
            let payload_len = control.cmsg_len - base_len;
            if payload_len % size_of::<RawFd>() != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "misaligned descriptor control message",
                ));
            }
            let count = payload_len / size_of::<RawFd>();
            let data = unsafe { CMSG_DATA(header).cast::<RawFd>() };
            for index in 0..count {
                let descriptor = unsafe { ptr::read(data.add(index)) };
                if descriptor < 0 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "kernel returned a negative descriptor",
                    ));
                }
                descriptors.push(unsafe { OwnedFd::from_raw_fd(descriptor) });
            }
        }
        header = unsafe { CMSG_NXTHDR(message, header) };
    }
    Ok(descriptors)
}

fn control_space(descriptor_count: usize) -> Result<usize> {
    if descriptor_count > MAX_RIGHTS_PER_MESSAGE {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Unix FD count exceeds the platform SCM_RIGHTS limit",
        ));
    }
    let data_len = descriptor_count
        .checked_mul(size_of::<RawFd>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "descriptor count is too large"))?;
    Ok(unsafe { CMSG_SPACE(data_len) as usize })
}

#[cfg(target_os = "linux")]
fn credential_space() -> usize {
    unsafe { CMSG_SPACE(size_of::<ucred>() as u32) as usize }
}

#[cfg(target_os = "linux")]
fn receive_flags() -> i32 {
    MSG_CMSG_CLOEXEC | MSG_DONTWAIT
}

#[cfg(not(target_os = "linux"))]
fn receive_flags() -> i32 {
    MSG_DONTWAIT
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "macos",
    target_os = "ios"
))]
fn send_flags() -> Result<i32> {
    Ok(MSG_DONTWAIT | MSG_NOSIGNAL)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "macos",
    target_os = "ios"
)))]
fn send_flags() -> Result<i32> {
    Err(Error::new(
        ErrorKind::Unsupported,
        "SIGPIPE-safe Unix socket writes are unavailable on this platform",
    ))
}

fn set_close_on_exec(descriptor: RawFd) -> Result<()> {
    let flags = unsafe { fcntl(descriptor, F_GETFD) };
    if flags < 0 {
        return Err(Error::last_os_error());
    }
    if unsafe { fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) } < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{ErrorKind, Write},
        os::fd::AsFd,
        os::unix::net::UnixStream,
    };

    use super::{AncillaryReader, PeerPidFd};

    #[cfg(target_os = "linux")]
    use super::AncillaryWriter;
    #[cfg(target_os = "linux")]
    use libc::{F_DUPFD, F_GETFD, FD_CLOEXEC, O_CLOEXEC, fcntl, pipe2};
    #[cfg(target_os = "linux")]
    use std::{
        mem::size_of,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    #[test]
    fn receive_limited_does_not_read_past_the_available_queue_budget() {
        let (receiver, mut sender) = UnixStream::pair().unwrap();
        sender.write_all(b"abcdef").unwrap();

        let (chunk, bundle) = AncillaryReader::new(1)
            .receive_limited(receiver.as_fd(), 0, 2)
            .unwrap();

        assert_eq!(chunk.bytes(), b"ab");
        assert!(bundle.is_none());
    }

    #[test]
    fn receive_reads_ordinary_negotiated_traffic_in_bulk() {
        let (receiver, mut sender) = UnixStream::pair().unwrap();
        let bytes = vec![b'x'; 1024];
        sender.write_all(&bytes).unwrap();

        let (chunk, bundle) = AncillaryReader::new(1)
            .receive(receiver.as_fd(), 0)
            .unwrap();

        assert_eq!(chunk.bytes(), bytes);
        assert!(bundle.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_pidfd_is_live_for_a_live_socket_peer_or_reports_unsupported() {
        let (receiver, _sender) = UnixStream::pair().unwrap();

        match PeerPidFd::read(receiver.as_fd()) {
            Ok(descriptor) => assert!(descriptor.is_alive().unwrap()),
            Err(error) => assert_eq!(error.kind(), ErrorKind::Unsupported),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_pidfd_owns_and_closes_a_malformed_returned_descriptor() {
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), 0) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        drop(unsafe { OwnedFd::from_raw_fd(pipe[1]) });
        let raw_descriptor = unsafe { fcntl(descriptor.as_raw_fd(), F_DUPFD, 10_000) };
        assert!(raw_descriptor >= 0);
        drop(descriptor);

        assert!(PeerPidFd::from_getsockopt(raw_descriptor, size_of::<i32>() + 1).is_err());
        assert_eq!(unsafe { fcntl(raw_descriptor, F_GETFD) }, -1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_pidfd_is_close_on_exec_and_closes_when_dropped() {
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), 0) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        drop(unsafe { OwnedFd::from_raw_fd(pipe[1]) });
        let raw_descriptor = unsafe { fcntl(descriptor.as_raw_fd(), F_DUPFD, 10_000) };
        assert!(raw_descriptor >= 0);
        drop(descriptor);
        let peer_pidfd = PeerPidFd::from_getsockopt(raw_descriptor, size_of::<i32>()).unwrap();

        let flags = unsafe { fcntl(peer_pidfd.descriptor.as_raw_fd(), F_GETFD) };
        assert_ne!(flags & FD_CLOEXEC, 0);
        drop(peer_pidfd);
        assert_eq!(unsafe { fcntl(raw_descriptor, F_GETFD) }, -1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receive_places_rights_after_preceding_bytes_in_the_correct_frame() {
        let (receiver, mut sender) = UnixStream::pair().unwrap();
        let preceding_frame = b"plain-frame";
        let descriptor_frame = b"fd-frame";
        sender.write_all(preceding_frame).unwrap();
        let mut pipe = [-1; 2];
        assert_eq!(unsafe { pipe2(pipe.as_mut_ptr(), O_CLOEXEC) }, 0);
        let descriptor = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        drop(unsafe { OwnedFd::from_raw_fd(pipe[1]) });
        let mut writer = AncillaryWriter::new(descriptor_frame.to_vec(), vec![descriptor]);
        while !writer.is_complete() {
            assert!(writer.try_send(sender.as_fd()).unwrap() > 0);
        }

        let (chunk, bundle) = AncillaryReader::new(1)
            .receive(receiver.as_fd(), 0)
            .unwrap();
        let expected = [preceding_frame.as_slice(), descriptor_frame.as_slice()].concat();
        assert_eq!(chunk.bytes(), expected);
        let bundle = bundle.expect("descriptor frame ancillary data");
        let descriptor_offset = bundle.byte_offset();
        assert!(!bundle.belongs_to(0, preceding_frame.len()));
        assert!(bundle.belongs_to(preceding_frame.len() as u64, descriptor_frame.len()));
        assert_eq!(
            descriptor_offset,
            (preceding_frame.len() + descriptor_frame.len() - 1) as u64
        );
        assert_eq!(bundle.into_descriptors().len(), 1);
    }
}
