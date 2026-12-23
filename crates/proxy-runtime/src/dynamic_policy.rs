use std::{
    ffi::CString,
    io::Error,
    mem::{size_of, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use dbus_wire::{BodyValue, ByteOrder, Header, MAX_MESSAGE_BYTES, MessageKind};
use libc::{
    AF_UNIX, CMSG_DATA, CMSG_FIRSTHDR, CMSG_LEN, CMSG_NXTHDR, CMSG_SPACE, EAGAIN, EINPROGRESS,
    EINTR, MSG_CTRUNC, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, SCM_RIGHTS, SO_ERROR, SO_PEERCRED,
    SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_SEQPACKET, SOL_SOCKET, c_char, connect, geteuid, getsockopt,
    iovec, msghdr, recv, recvmsg, sa_family_t, send, sockaddr_un, socket, socklen_t,
};
use proxy_policy::{ArgumentValue, MessageRule};
use tokio::{io::unix::AsyncFd, time::timeout};

#[cfg(target_os = "linux")]
use libc::ucred;

const PROTOCOL_MAGIC: &[u8; 4] = b"XDP1";
const PROTOCOL_VERSION: u8 = 1;
const REQUEST_KIND: u8 = 1;
const RESPONSE_KIND: u8 = 2;
const DIRECTION_CLIENT_TO_BACKEND: u8 = 1;
const BYTE_ORDER_LITTLE: u8 = 0;
const BYTE_ORDER_BIG: u8 = 1;
const DECISION_DENY: u8 = 0;
const DECISION_ALLOW: u8 = 1;
const DECISION_SYNTHETIC: u8 = 2;

#[derive(Clone)]
pub struct DynamicPolicyConfig {
    socket_path: PathBuf,
    allowed_uid: u32,
    timeout: Duration,
    max_frame_bytes: usize,
}

pub struct DynamicPolicyClient {
    config: DynamicPolicyConfig,
    next_request_id: AtomicU64,
}

#[derive(Clone, Copy)]
pub struct DynamicCall<'a> {
    pub name: &'a str,
    pub header: &'a Header,
    pub body: &'a [u8],
    pub rule: &'a MessageRule,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DynamicDecision {
    Allow,
    Deny,
    Synthetic { signature: String, body: Vec<u8> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DynamicPolicyError {
    InvalidConfig,
    InvalidSocketPath,
    Io,
    Timeout,
    UnauthorizedPeer,
    FrameTooLarge,
    InvalidRequest,
    InvalidResponse,
    CorrelationMismatch,
    InvalidSyntheticReply,
    UnsupportedPlatform,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Response {
    pub(super) request_id: u64,
    pub(super) serial: u32,
    pub(super) destination: Option<String>,
    pub(super) decision: u8,
    pub(super) signature: Option<String>,
    pub(super) body: Vec<u8>,
}

pub(super) struct PacketReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl DynamicPolicyConfig {
    pub fn new(
        socket_path: impl Into<PathBuf>,
        allowed_uid: Option<u32>,
        timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<Self, DynamicPolicyError> {
        if timeout.is_zero() || !(1..=MAX_MESSAGE_BYTES).contains(&max_frame_bytes) {
            return Err(DynamicPolicyError::InvalidConfig);
        }
        let path = socket_path.into();
        if path.as_os_str().is_empty() {
            return Err(DynamicPolicyError::InvalidSocketPath);
        }
        #[cfg(unix)]
        {
            let path_bytes = path.as_os_str().as_bytes();
            let maximum = size_of::<sockaddr_un>()
                .saturating_sub(size_of::<sa_family_t>())
                .saturating_sub(1);
            if path_bytes.contains(&0) || path_bytes.len() > maximum {
                return Err(DynamicPolicyError::InvalidSocketPath);
            }
        }
        #[cfg(not(unix))]
        return Err(DynamicPolicyError::UnsupportedPlatform);
        #[cfg(unix)]
        let uid = allowed_uid.unwrap_or_else(effective_uid);
        #[cfg(unix)]
        Ok(Self {
            socket_path: path,
            allowed_uid: uid,
            timeout,
            max_frame_bytes,
        })
    }

    pub fn with_timeout_cap(mut self, maximum: Duration) -> Result<Self, DynamicPolicyError> {
        if maximum.is_zero() {
            return Err(DynamicPolicyError::InvalidConfig);
        }
        self.timeout = self.timeout.min(maximum);
        Ok(self)
    }
}

impl DynamicPolicyClient {
    pub fn new(config: DynamicPolicyConfig) -> Self {
        Self {
            config,
            next_request_id: AtomicU64::new(1),
        }
    }

    /// Transport, deadline, and protocol errors must be treated as a denied call.
    pub async fn decide(
        &self,
        call: DynamicCall<'_>,
    ) -> Result<DynamicDecision, DynamicPolicyError> {
        if call.header.kind() != MessageKind::MethodCall {
            return Err(DynamicPolicyError::InvalidRequest);
        }
        let authorized_arguments = call
            .rule
            .authorized_arguments(call.name, call.header, call.body)
            .ok_or(DynamicPolicyError::InvalidRequest)?;
        let return_signature = call.rule.return_signature();
        let request_id = self.request_id();
        let request = Self::encode_request(
            request_id,
            call.header,
            &authorized_arguments,
            return_signature,
            self.config.max_frame_bytes,
        )?;
        let operation = self.exchange(&request, request_id, call.header, return_signature);
        timeout(self.config.timeout, operation)
            .await
            .map_err(|_| DynamicPolicyError::Timeout)?
    }

    fn request_id(&self) -> u64 {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        if request_id == 0 {
            self.next_request_id.fetch_add(1, Ordering::Relaxed)
        } else {
            request_id
        }
    }

    async fn exchange(
        &self,
        request: &[u8],
        request_id: u64,
        header: &Header,
        return_signature: Option<&str>,
    ) -> Result<DynamicDecision, DynamicPolicyError> {
        let socket = connect_seqpacket(&self.config.socket_path).await?;
        verify_peer_uid(socket.get_ref().as_raw_fd(), self.config.allowed_uid)?;
        send_packet(&socket, request).await?;
        let packet = Self::receive_packet(&socket, self.config.max_frame_bytes).await?;
        let response = Self::decode_response(&packet)?;
        Self::validate_response(response, request_id, header, return_signature)
    }

    pub(super) fn encode_request(
        request_id: u64,
        header: &Header,
        authorized_arguments: &[ArgumentValue],
        return_signature: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<u8>, DynamicPolicyError> {
        encode_request_inner(
            request_id,
            header,
            authorized_arguments,
            return_signature,
            maximum,
        )
    }

    pub(super) fn decode_response(packet: &[u8]) -> Result<Response, DynamicPolicyError> {
        decode_response_inner(packet)
    }

    pub(super) fn validate_response(
        response: Response,
        request_id: u64,
        header: &Header,
        return_signature: Option<&str>,
    ) -> Result<DynamicDecision, DynamicPolicyError> {
        validate_response_inner(response, request_id, header, return_signature)
    }

    pub(super) fn register_socket(
        descriptor: OwnedFd,
    ) -> Result<AsyncFd<OwnedFd>, DynamicPolicyError> {
        // SAFETY: the descriptor is owned and remains unchanged after registration.
        unsafe { AsyncFd::register(descriptor) }.map_err(|_| DynamicPolicyError::Io)
    }

    pub(super) async fn receive_packet(
        socket: &AsyncFd<OwnedFd>,
        maximum: usize,
    ) -> Result<Vec<u8>, DynamicPolicyError> {
        loop {
            let mut readiness = socket
                .readable()
                .await
                .map_err(|_| DynamicPolicyError::Io)?;
            let result = readiness.try_io(|inner| {
                let descriptor = inner.get_ref().as_raw_fd();
                let length = unsafe { recv(descriptor, null_mut(), 0, MSG_PEEK | MSG_TRUNC) };
                if length < 0 {
                    return Err(Error::last_os_error());
                }
                let length = length as usize;
                if length > maximum {
                    return Ok(Err(DynamicPolicyError::FrameTooLarge));
                }
                let mut packet = Vec::new();
                packet
                    .try_reserve_exact(length)
                    .map_err(|_| Error::other("cannot allocate dynamic policy response"))?;
                packet.resize(length, 0);
                let mut data = iovec {
                    iov_base: packet.as_mut_ptr().cast(),
                    iov_len: packet.len(),
                };
                let control_length =
                    unsafe { CMSG_SPACE((253 * size_of::<RawFd>()) as u32) as usize };
                let mut control = vec![0u8; control_length];
                let mut message = unsafe { zeroed::<msghdr>() };
                message.msg_iov = &mut data;
                message.msg_iovlen = 1;
                message.msg_control = control.as_mut_ptr().cast();
                message.msg_controllen = control.len();
                let received = unsafe { recvmsg(descriptor, &mut message, MSG_TRUNC) };
                if received < 0 {
                    return Err(Error::last_os_error());
                }
                let ancillary_data = discard_ancillary_data(&message);
                if ancillary_data || message.msg_flags & MSG_CTRUNC != 0 {
                    return Ok(Err(DynamicPolicyError::InvalidResponse));
                }
                if received as usize != length {
                    return Ok(Err(DynamicPolicyError::FrameTooLarge));
                }
                Ok(Ok(packet))
            });
            match result {
                Ok(Ok(Ok(packet))) => return Ok(packet),
                Ok(Ok(Err(error))) => return Err(error),
                Ok(Err(_)) => return Err(DynamicPolicyError::Io),
                Err(_) => continue,
            }
        }
    }
}

fn discard_ancillary_data(message: &msghdr) -> bool {
    let mut found_ancillary = message.msg_controllen != 0;
    let mut header = unsafe { CMSG_FIRSTHDR(message) };
    while !header.is_null() {
        found_ancillary = true;
        let current = unsafe { &*header };
        if current.cmsg_level == SOL_SOCKET
            && current.cmsg_type == SCM_RIGHTS
            && current.cmsg_len >= unsafe { CMSG_LEN(0) as usize }
        {
            let descriptor_bytes = current.cmsg_len - unsafe { CMSG_LEN(0) as usize };
            let descriptor_count = descriptor_bytes / size_of::<RawFd>();
            let descriptors = unsafe { CMSG_DATA(header).cast::<RawFd>() };
            for index in 0..descriptor_count {
                let descriptor = unsafe { descriptors.add(index).read() };
                drop(unsafe { OwnedFd::from_raw_fd(descriptor) });
            }
        }
        header = unsafe { CMSG_NXTHDR(message, header) };
    }
    found_ancillary
}

fn validate_response_inner(
    response: Response,
    request_id: u64,
    header: &Header,
    return_signature: Option<&str>,
) -> Result<DynamicDecision, DynamicPolicyError> {
    let request_destination = header.destination();
    if response.request_id != request_id
        || response.serial != header.serial()
        || response.destination.as_deref() != request_destination
    {
        return Err(DynamicPolicyError::CorrelationMismatch);
    }
    match response.decision {
        DECISION_DENY if response.signature.is_none() && response.body.is_empty() => {
            Ok(DynamicDecision::Deny)
        }
        DECISION_ALLOW if response.signature.is_none() && response.body.is_empty() => {
            Ok(DynamicDecision::Allow)
        }
        DECISION_SYNTHETIC => {
            let declared = return_signature.ok_or(DynamicPolicyError::InvalidSyntheticReply)?;
            let signature = response
                .signature
                .as_deref()
                .ok_or(DynamicPolicyError::InvalidSyntheticReply)?;
            if signature != declared
                || Header::validate_body(signature, &response.body, header.byte_order()).is_err()
            {
                return Err(DynamicPolicyError::InvalidSyntheticReply);
            }
            Ok(DynamicDecision::Synthetic {
                signature: signature.to_owned(),
                body: response.body,
            })
        }
        _ => Err(DynamicPolicyError::InvalidResponse),
    }
}

fn encode_request_inner(
    request_id: u64,
    header: &Header,
    authorized_arguments: &[ArgumentValue],
    return_signature: Option<&str>,
    maximum: usize,
) -> Result<Vec<u8>, DynamicPolicyError> {
    if authorized_arguments.len() > usize::from(u8::MAX) {
        return Err(DynamicPolicyError::InvalidRequest);
    }
    let mut packet = Vec::with_capacity(maximum.min(512));
    append(&mut packet, PROTOCOL_MAGIC, maximum)?;
    append(&mut packet, &[PROTOCOL_VERSION, REQUEST_KIND], maximum)?;
    append(&mut packet, &request_id.to_le_bytes(), maximum)?;
    append(&mut packet, &[DIRECTION_CLIENT_TO_BACKEND], maximum)?;
    let byte_order = match header.byte_order() {
        ByteOrder::Little => BYTE_ORDER_LITTLE,
        ByteOrder::Big => BYTE_ORDER_BIG,
    };
    append(&mut packet, &[byte_order], maximum)?;
    append(&mut packet, &header.serial().to_le_bytes(), maximum)?;
    append_optional_text(&mut packet, header.destination(), maximum)?;
    append_optional_text(&mut packet, header.sender(), maximum)?;
    append_optional_text(&mut packet, header.path(), maximum)?;
    append_optional_text(&mut packet, header.interface(), maximum)?;
    append_optional_text(&mut packet, header.member(), maximum)?;
    append_signature(&mut packet, header.signature(), maximum)?;
    append_optional_signature(&mut packet, return_signature, maximum)?;
    append(&mut packet, &[authorized_arguments.len() as u8], maximum)?;
    for argument in authorized_arguments {
        append(
            &mut packet,
            &[argument.index, argument.signature as u8],
            maximum,
        )?;
        append_argument_value(&mut packet, argument, maximum)?;
    }
    Ok(packet)
}

fn append_argument_value(
    packet: &mut Vec<u8>,
    argument: &ArgumentValue,
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    match (&argument.value, argument.signature) {
        (BodyValue::String(value), 's')
        | (BodyValue::ObjectPath(value), 'o')
        | (BodyValue::Signature(value), 'g') => append_bytes(packet, value.as_bytes(), maximum),
        (BodyValue::Boolean(value), 'b') => append(packet, &[u8::from(*value)], maximum),
        (BodyValue::Byte(value), 'y') => append(packet, &[*value], maximum),
        (BodyValue::Int16(value), 'n') => append(packet, &value.to_le_bytes(), maximum),
        (BodyValue::Uint16(value), 'q') => append(packet, &value.to_le_bytes(), maximum),
        (BodyValue::Int32(value), 'i') => append(packet, &value.to_le_bytes(), maximum),
        (BodyValue::Uint32(value), 'u') => append(packet, &value.to_le_bytes(), maximum),
        (BodyValue::Int64(value), 'x') => append(packet, &value.to_le_bytes(), maximum),
        (BodyValue::Uint64(value), 't') => append(packet, &value.to_le_bytes(), maximum),
        _ => Err(DynamicPolicyError::InvalidRequest),
    }
}

fn append_optional_text(
    packet: &mut Vec<u8>,
    value: Option<&str>,
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    match value {
        Some(value) => append_text(packet, value, maximum),
        None => append(packet, &u16::MAX.to_le_bytes(), maximum),
    }
}

fn append_optional_signature(
    packet: &mut Vec<u8>,
    value: Option<&str>,
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    match value {
        Some(value) => {
            let length =
                u16::try_from(value.len()).map_err(|_| DynamicPolicyError::InvalidRequest)?;
            append(packet, &length.to_le_bytes(), maximum)?;
            append(packet, value.as_bytes(), maximum)
        }
        None => append(packet, &u16::MAX.to_le_bytes(), maximum),
    }
}

fn append_signature(
    packet: &mut Vec<u8>,
    value: &str,
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    let length = u8::try_from(value.len()).map_err(|_| DynamicPolicyError::InvalidRequest)?;
    append(packet, &[length], maximum)?;
    append(packet, value.as_bytes(), maximum)
}

fn append_text(
    packet: &mut Vec<u8>,
    value: &str,
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    let length = u16::try_from(value.len()).map_err(|_| DynamicPolicyError::InvalidRequest)?;
    append(packet, &length.to_le_bytes(), maximum)?;
    append(packet, value.as_bytes(), maximum)
}

fn append_bytes(
    packet: &mut Vec<u8>,
    value: &[u8],
    maximum: usize,
) -> Result<(), DynamicPolicyError> {
    let length = u32::try_from(value.len()).map_err(|_| DynamicPolicyError::FrameTooLarge)?;
    append(packet, &length.to_le_bytes(), maximum)?;
    append(packet, value, maximum)
}

fn append(packet: &mut Vec<u8>, value: &[u8], maximum: usize) -> Result<(), DynamicPolicyError> {
    if packet
        .len()
        .checked_add(value.len())
        .is_none_or(|length| length > maximum)
    {
        return Err(DynamicPolicyError::FrameTooLarge);
    }
    packet.extend_from_slice(value);
    Ok(())
}

fn decode_response_inner(packet: &[u8]) -> Result<Response, DynamicPolicyError> {
    let mut reader = PacketReader::new(packet, 0);
    if reader.take(4)? != PROTOCOL_MAGIC
        || reader.byte()? != PROTOCOL_VERSION
        || reader.byte()? != RESPONSE_KIND
    {
        return Err(DynamicPolicyError::InvalidResponse);
    }
    let request_id = reader.u64()?;
    let serial = reader.u32()?;
    let destination = reader.optional_text()?;
    let decision = reader.byte()?;
    let (signature, body) = if decision == DECISION_SYNTHETIC {
        let signature = reader.signature()?;
        let length =
            usize::try_from(reader.u32()?).map_err(|_| DynamicPolicyError::InvalidResponse)?;
        let body = reader.take(length)?.to_vec();
        (Some(signature), body)
    } else {
        (None, Vec::new())
    };
    if !reader.is_done() {
        return Err(DynamicPolicyError::InvalidResponse);
    }
    Ok(Response {
        request_id,
        serial,
        destination,
        decision,
        signature,
        body,
    })
}

impl<'a> PacketReader<'a> {
    pub(super) fn new(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], DynamicPolicyError> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(DynamicPolicyError::InvalidResponse)?;
        let value = &self.bytes[self.position..end];
        self.position = end;
        Ok(value)
    }

    pub(super) fn byte(&mut self) -> Result<u8, DynamicPolicyError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DynamicPolicyError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub(super) fn u32(&mut self) -> Result<u32, DynamicPolicyError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn u64(&mut self) -> Result<u64, DynamicPolicyError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub(super) fn optional_text(&mut self) -> Result<Option<String>, DynamicPolicyError> {
        let length = self.u16()?;
        if length == u16::MAX {
            return Ok(None);
        }
        self.text(usize::from(length)).map(Some)
    }

    fn text(&mut self, length: usize) -> Result<String, DynamicPolicyError> {
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| DynamicPolicyError::InvalidResponse)
    }

    fn signature(&mut self) -> Result<String, DynamicPolicyError> {
        let length = self.byte()?;
        self.text(usize::from(length))
    }

    fn is_done(&self) -> bool {
        self.position == self.bytes.len()
    }
}

async fn connect_seqpacket(path: &Path) -> Result<AsyncFd<OwnedFd>, DynamicPolicyError> {
    let path_bytes = path.as_os_str().as_bytes();
    let path_name = CString::new(path_bytes).map_err(|_| DynamicPolicyError::InvalidSocketPath)?;
    let raw_fd = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(DynamicPolicyError::Io);
    }
    let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut address = unsafe { zeroed::<sockaddr_un>() };
    address.sun_family = AF_UNIX as sa_family_t;
    let address_bytes = path_name.as_bytes_with_nul();
    for (target, source) in address.sun_path.iter_mut().zip(address_bytes) {
        *target = *source as c_char;
    }
    let address_len = (size_of::<sa_family_t>() + address_bytes.len()) as socklen_t;
    let result = unsafe {
        connect(
            descriptor.as_raw_fd(),
            (&address as *const sockaddr_un).cast(),
            address_len,
        )
    };
    if result < 0 {
        let error = Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(EINPROGRESS) | Some(EAGAIN) | Some(EINTR)
        ) {
            return Err(DynamicPolicyError::Io);
        }
        let socket = DynamicPolicyClient::register_socket(descriptor)?;
        complete_connect(&socket).await?;
        return Ok(socket);
    }
    DynamicPolicyClient::register_socket(descriptor)
}

async fn complete_connect(socket: &AsyncFd<OwnedFd>) -> Result<(), DynamicPolicyError> {
    loop {
        let mut readiness = socket
            .writable()
            .await
            .map_err(|_| DynamicPolicyError::Io)?;
        let result = readiness.try_io(|inner| {
            let mut pending_error = 0i32;
            let mut length = size_of::<i32>() as socklen_t;
            let status = unsafe {
                getsockopt(
                    inner.get_ref().as_raw_fd(),
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut pending_error as *mut i32).cast(),
                    &mut length,
                )
            };
            if status < 0 {
                Err(Error::last_os_error())
            } else if pending_error == 0 {
                Ok(())
            } else {
                Err(Error::from_raw_os_error(pending_error))
            }
        });
        match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) if error.raw_os_error() == Some(EINPROGRESS) => {
                readiness.clear_ready();
            }
            Ok(Err(_)) => return Err(DynamicPolicyError::Io),
            Err(_) => continue,
        }
    }
}

async fn send_packet(socket: &AsyncFd<OwnedFd>, packet: &[u8]) -> Result<(), DynamicPolicyError> {
    loop {
        let mut readiness = socket
            .writable()
            .await
            .map_err(|_| DynamicPolicyError::Io)?;
        let result = readiness.try_io(|inner| {
            let sent = unsafe {
                send(
                    inner.get_ref().as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                    MSG_NOSIGNAL,
                )
            };
            if sent < 0 {
                Err(Error::last_os_error())
            } else {
                Ok(sent as usize)
            }
        });
        match result {
            Ok(Ok(sent)) if sent == packet.len() => return Ok(()),
            Ok(Ok(_)) => return Err(DynamicPolicyError::Io),
            Ok(Err(_)) => return Err(DynamicPolicyError::Io),
            Err(_) => continue,
        }
    }
}

#[cfg(target_os = "linux")]
fn verify_peer_uid(fd: i32, allowed_uid: u32) -> Result<(), DynamicPolicyError> {
    let mut credentials = unsafe { zeroed::<ucred>() };
    let mut length = size_of::<ucred>() as socklen_t;
    let result = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut credentials as *mut ucred).cast(),
            &mut length,
        )
    };
    if result < 0 {
        return Err(DynamicPolicyError::Io);
    }
    if length as usize != size_of::<ucred>() {
        return Err(DynamicPolicyError::Io);
    }
    if credentials.uid != allowed_uid {
        return Err(DynamicPolicyError::UnauthorizedPeer);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_peer_uid(_fd: i32, _allowed_uid: u32) -> Result<(), DynamicPolicyError> {
    Err(DynamicPolicyError::UnsupportedPlatform)
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(test)]
mod tests {
    use std::{
        env::temp_dir,
        fs::{File, remove_file},
        mem::{size_of, zeroed},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
            unix::ffi::OsStrExt,
        },
        path::Path,
        process::id,
        ptr::null_mut,
        thread,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use dbus_wire::{ByteOrder, Frame, Header, MAX_MESSAGE_BYTES, MessageBuilder, MessageKind};
    use libc::{
        AF_UNIX, CMSG_DATA, CMSG_FIRSTHDR, CMSG_LEN, CMSG_SPACE, SCM_RIGHTS, SOCK_CLOEXEC,
        SOCK_NONBLOCK, SOCK_SEQPACKET, SOL_SOCKET, accept, bind, c_char, geteuid, iovec, listen,
        msghdr, recv, sa_family_t, send, sendmsg, sockaddr_un, socket, socketpair, socklen_t,
    };
    use proxy_policy::{BodyPredicate, MessageRule, NamePattern, NamePatternKind, PredicateValue};

    use super::{
        DynamicCall, DynamicDecision, DynamicPolicyClient, DynamicPolicyConfig, DynamicPolicyError,
        PacketReader, Response,
    };

    const TEST_DECISION_ALLOW: u8 = 1;
    const TEST_DECISION_SYNTHETIC: u8 = 2;

    fn method_frame() -> Frame {
        let mut body = MessageBuilder::encode_string("approved", ByteOrder::Little).unwrap();
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend(MessageBuilder::encode_string("sensitive", ByteOrder::Little).unwrap());
        let bytes = MessageBuilder::new(MessageKind::MethodCall, 23, ByteOrder::Little)
            .path("/org/example/Service")
            .interface("org.example.Service")
            .member("Call")
            .destination("org.example.Service")
            .signature("ss")
            .body(body)
            .build()
            .unwrap();
        Frame::parse(bytes, 1024).unwrap()
    }

    fn allowed_response(header: &Header) -> Response {
        Response {
            request_id: 71,
            serial: header.serial(),
            destination: header.destination().map(str::to_owned),
            decision: TEST_DECISION_ALLOW,
            signature: None,
            body: Vec::new(),
        }
    }

    #[test]
    fn dynamic_request_contains_only_rule_authorized_arguments() {
        let frame = method_frame();
        let header = frame.header();
        let body = &frame.bytes()[header.header_len()..];
        let rule = MessageRule::new(
            NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            None,
            Some(String::from("org.example.Service")),
            Some(String::from("Call")),
        )
        .unwrap()
        .with_arguments(
            vec![
                BodyPredicate::equals(0, 's', PredicateValue::String(String::from("approved")))
                    .unwrap(),
            ],
            Some(String::from("s")),
        )
        .unwrap();
        let arguments = rule
            .authorized_arguments("org.example.Service", header, body)
            .unwrap();
        let packet =
            DynamicPolicyClient::encode_request(71, header, &arguments, Some("s"), 1024).unwrap();
        assert!(
            packet
                .windows(b"approved".len())
                .any(|window| window == b"approved")
        );
        assert!(
            !packet
                .windows(b"sensitive".len())
                .any(|window| window == b"sensitive")
        );
    }

    #[test]
    fn response_correlation_and_synthetic_signature_are_checked() {
        let header = method_frame().header().clone();
        let response = allowed_response(&header);
        assert_eq!(
            DynamicPolicyClient::validate_response(response, 71, &header, Some("s")),
            Ok(DynamicDecision::Allow)
        );
        assert_eq!(
            DynamicPolicyClient::validate_response(
                allowed_response(&header),
                72,
                &header,
                Some("s"),
            ),
            Err(DynamicPolicyError::CorrelationMismatch)
        );
        let synthetic = Response {
            request_id: 71,
            serial: header.serial(),
            destination: header.destination().map(str::to_owned),
            decision: TEST_DECISION_SYNTHETIC,
            signature: Some(String::from("s")),
            body: MessageBuilder::encode_string("reply", header.byte_order()).unwrap(),
        };
        assert!(matches!(
            DynamicPolicyClient::validate_response(synthetic, 71, &header, Some("s")),
            Ok(DynamicDecision::Synthetic { signature, .. }) if signature == "s"
        ));
        let invalid = Response {
            signature: Some(String::from("u")),
            ..Response {
                request_id: 71,
                serial: header.serial(),
                destination: header.destination().map(str::to_owned),
                decision: TEST_DECISION_SYNTHETIC,
                signature: None,
                body: Vec::new(),
            }
        };
        assert_eq!(
            DynamicPolicyClient::validate_response(invalid, 71, &header, Some("s")),
            Err(DynamicPolicyError::InvalidSyntheticReply)
        );
    }

    #[test]
    fn response_decoder_rejects_trailing_bytes_and_accepts_exact_packets() {
        let header = method_frame().header().clone();
        let destination = header.destination().unwrap().as_bytes();
        let mut packet = Vec::new();
        packet.extend_from_slice(b"XDP1");
        packet.extend_from_slice(&[1, 2]);
        packet.extend_from_slice(&71u64.to_le_bytes());
        packet.extend_from_slice(&header.serial().to_le_bytes());
        packet.extend_from_slice(&(destination.len() as u16).to_le_bytes());
        packet.extend_from_slice(destination);
        packet.push(TEST_DECISION_ALLOW);
        assert_eq!(
            DynamicPolicyClient::decode_response(&packet)
                .unwrap()
                .decision,
            TEST_DECISION_ALLOW
        );
        packet.push(0);
        assert_eq!(
            DynamicPolicyClient::decode_response(&packet),
            Err(DynamicPolicyError::InvalidResponse)
        );
    }

    #[tokio::test]
    async fn response_buffer_uses_datagram_size_with_the_maximum_frame_limit() {
        let mut descriptors = [-1; 2];
        let created = unsafe {
            socketpair(
                AF_UNIX,
                SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
                0,
                descriptors.as_mut_ptr(),
            )
        };
        assert_eq!(created, 0);
        let receiver = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        let sender = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let socket = DynamicPolicyClient::register_socket(receiver).unwrap();
        let response = b"small response";
        let sent = unsafe {
            send(
                sender.as_raw_fd(),
                response.as_ptr().cast(),
                response.len(),
                0,
            )
        };
        assert_eq!(sent as usize, response.len());

        let packet = DynamicPolicyClient::receive_packet(&socket, MAX_MESSAGE_BYTES)
            .await
            .unwrap();
        assert_eq!(packet, response);
        assert!(packet.capacity() < MAX_MESSAGE_BYTES);
    }

    #[tokio::test]
    async fn response_with_ancillary_file_descriptors_is_rejected_and_closed() {
        let mut descriptors = [-1; 2];
        let created = unsafe {
            socketpair(
                AF_UNIX,
                SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
                0,
                descriptors.as_mut_ptr(),
            )
        };
        assert_eq!(created, 0);
        let receiver = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        let sender = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let socket = DynamicPolicyClient::register_socket(receiver).unwrap();
        let source = File::open("/dev/null").unwrap();
        let mut bytes = *b"response";
        let mut data = iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut control = vec![0u8; unsafe { CMSG_SPACE(size_of::<RawFd>() as u32) as usize }];
        let mut message = unsafe { zeroed::<msghdr>() };
        message.msg_iov = &mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control.len();
        let control_header = unsafe { CMSG_FIRSTHDR(&message) };
        assert!(!control_header.is_null());
        unsafe {
            (*control_header).cmsg_level = SOL_SOCKET;
            (*control_header).cmsg_type = SCM_RIGHTS;
            (*control_header).cmsg_len = CMSG_LEN(size_of::<RawFd>() as u32) as usize;
            CMSG_DATA(control_header)
                .cast::<RawFd>()
                .write(source.as_raw_fd());
        }
        let sent = unsafe { sendmsg(sender.as_raw_fd(), &message, 0) };
        assert_eq!(sent as usize, bytes.len());

        assert_eq!(
            DynamicPolicyClient::receive_packet(&socket, 4096).await,
            Err(DynamicPolicyError::InvalidResponse)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dynamic_policy_exchange_uses_seqpacket_and_checks_peer_credentials() {
        let path = temp_dir().join(format!(
            "xdp-policy-{}-{}.sock",
            id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = bind_seqpacket_listener(&path);
        let server = thread::spawn(move || {
            let connection = unsafe { accept(listener.as_raw_fd(), null_mut(), null_mut()) };
            assert!(connection >= 0);
            let connection = unsafe { OwnedFd::from_raw_fd(connection) };
            let mut request = vec![0; 4096];
            let length = unsafe {
                recv(
                    connection.as_raw_fd(),
                    request.as_mut_ptr().cast(),
                    request.len(),
                    0,
                )
            };
            assert!(length > 0);
            request.truncate(length as usize);
            let mut reader = PacketReader::new(&request, 6);
            let request_id = reader.u64().unwrap();
            let _direction = reader.byte().unwrap();
            let _byte_order = reader.byte().unwrap();
            let serial = reader.u32().unwrap();
            let destination = reader.optional_text().unwrap();
            let mut response = Vec::new();
            response.extend_from_slice(b"XDP1");
            response.extend_from_slice(&[1, 2]);
            response.extend_from_slice(&request_id.to_le_bytes());
            response.extend_from_slice(&serial.to_le_bytes());
            append_test_optional_text(&mut response, destination.as_deref());
            response.push(TEST_DECISION_ALLOW);
            let sent = unsafe {
                send(
                    connection.as_raw_fd(),
                    response.as_ptr().cast(),
                    response.len(),
                    0,
                )
            };
            assert_eq!(sent as usize, response.len());
        });
        let config = DynamicPolicyConfig::new(
            path.clone(),
            Some(unsafe { geteuid() }),
            Duration::from_secs(1),
            4096,
        )
        .unwrap();
        let client = DynamicPolicyClient::new(config);
        let frame = method_frame();
        let header = frame.header();
        let body = &frame.bytes()[header.header_len()..];
        let rule = MessageRule::new(
            NamePattern::new(NamePatternKind::Exact, "org.example.Service").unwrap(),
            None,
            Some(String::from("org.example.Service")),
            Some(String::from("Call")),
        )
        .unwrap()
        .with_arguments(
            vec![
                BodyPredicate::equals(0, 's', PredicateValue::String(String::from("approved")))
                    .unwrap(),
            ],
            Some(String::from("s")),
        )
        .unwrap();
        let result = client
            .decide(DynamicCall {
                name: "org.example.Service",
                header,
                body,
                rule: &rule,
            })
            .await
            .unwrap();
        assert_eq!(result, DynamicDecision::Allow);
        server.join().unwrap();
        remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn bind_seqpacket_listener(path: &Path) -> OwnedFd {
        let descriptor = unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) };
        assert!(descriptor >= 0);
        let listener = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let path_bytes = path.as_os_str().as_bytes();
        let mut address = unsafe { zeroed::<sockaddr_un>() };
        address.sun_family = AF_UNIX as sa_family_t;
        for (target, byte) in address.sun_path.iter_mut().zip(path_bytes.iter().copied()) {
            *target = byte as c_char;
        }
        let length = (size_of::<sa_family_t>() + path_bytes.len() + 1) as socklen_t;
        let bound = unsafe {
            bind(
                listener.as_raw_fd(),
                (&address as *const sockaddr_un).cast(),
                length,
            )
        };
        assert_eq!(bound, 0);
        assert_eq!(unsafe { listen(listener.as_raw_fd(), 1) }, 0);
        listener
    }

    fn append_test_optional_text(packet: &mut Vec<u8>, value: Option<&str>) {
        if let Some(value) = value {
            packet.extend_from_slice(&(value.len() as u16).to_le_bytes());
            packet.extend_from_slice(value.as_bytes());
        } else {
            packet.extend_from_slice(&u16::MAX.to_le_bytes());
        }
    }
}
