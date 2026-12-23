mod value;

pub use value::{BodyError, BodyValue};

use std::collections::HashSet;

use value::{Cursor, ValueCodec, ValueError, WireType};

pub const MAX_MESSAGE_BYTES: usize = 134_217_728;
const FIXED_HEADER_LEN: usize = 16;
const MAX_ARRAY_BYTES: usize = 67_108_864;
const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ByteOrder {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    MethodCall,
    MethodReturn,
    Error,
    Signal,
    Unknown(u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    byte_order: ByteOrder,
    kind: MessageKind,
    flags: u8,
    serial: u32,
    body_len: usize,
    header_len: usize,
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    error_name: Option<String>,
    reply_serial: Option<u32>,
    destination: Option<String>,
    sender: Option<String>,
    signature: String,
    unix_fds: u32,
    unknown_fields: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderError {
    NeedMore,
    InvalidEndian,
    InvalidMessageType,
    InvalidVersion,
    ZeroSerial,
    ZeroReplySerial,
    LengthOverflow,
    MessageTooLarge,
    FieldArrayTooLarge,
    ArrayTooLarge,
    InvalidPadding,
    InvalidFieldCode,
    DuplicateField,
    InvalidFieldType,
    InvalidFieldValue,
    MissingRequiredField,
    NonEmptyBodyWithoutSignature,
    InvalidWireType,
}

struct RequiredFields<'a> {
    kind: MessageKind,
    path: Option<&'a String>,
    interface: Option<&'a String>,
    member: Option<&'a String>,
    error_name: Option<&'a String>,
    reply_serial: Option<u32>,
}

impl Header {
    pub fn parse(bytes: &[u8], maximum: usize) -> Result<Self, HeaderError> {
        let total_len = Self::expected_total_len(bytes, maximum)?;
        if bytes.len() < total_len {
            return Err(HeaderError::NeedMore);
        }
        let byte_order = match bytes[0] {
            b'l' => ByteOrder::Little,
            b'B' => ByteOrder::Big,
            _ => return Err(HeaderError::InvalidEndian),
        };
        let kind = match bytes[1] {
            0 => return Err(HeaderError::InvalidMessageType),
            1 => MessageKind::MethodCall,
            2 => MessageKind::MethodReturn,
            3 => MessageKind::Error,
            4 => MessageKind::Signal,
            other => MessageKind::Unknown(other),
        };
        let flags = bytes[2];
        let serial = read_u32(&bytes[8..12], byte_order);
        let body_len = read_u32(&bytes[4..8], byte_order) as usize;
        let fields_len = read_u32(&bytes[12..16], byte_order) as usize;
        let array_end = FIXED_HEADER_LEN
            .checked_add(fields_len)
            .ok_or(HeaderError::LengthOverflow)?;
        let header_len = align_to_eight(array_end)?;
        if bytes[array_end..header_len].iter().any(|byte| *byte != 0) {
            return Err(HeaderError::InvalidPadding);
        }

        let mut cursor = Cursor::new(bytes, FIXED_HEADER_LEN, array_end, byte_order);
        let mut seen = HashSet::new();
        let mut path = None;
        let mut interface = None;
        let mut member = None;
        let mut error_name = None;
        let mut reply_serial = None;
        let mut destination = None;
        let mut sender = None;
        let mut signature = None;
        let mut unix_fds = None;
        let mut unknown_fields = Vec::new();
        let mut highest_unknown_fd = None;
        while cursor.position() < array_end {
            cursor.align(8).map_err(map_value_error)?;
            let field_start = cursor.position();
            let code = cursor.read_u8().map_err(map_value_error)?;
            if code == 0 {
                return Err(HeaderError::InvalidFieldCode);
            }
            let expected = match code {
                1 => Some(WireType::ObjectPath),
                2 | 3 | 4 | 6 | 7 => Some(WireType::String),
                5 | 9 => Some(WireType::Uint32),
                8 => Some(WireType::Signature),
                _ => None,
            };
            if expected.is_some() && !seen.insert(code) {
                return Err(HeaderError::DuplicateField);
            }
            let variant_type = cursor.read_variant_type().map_err(map_value_error)?;
            if expected
                .as_ref()
                .is_some_and(|wanted| wanted != &variant_type)
            {
                return Err(HeaderError::InvalidFieldType);
            }
            match code {
                1 => path = Some(cursor.read_string(true, None).map_err(map_value_error)?),
                2 => {
                    interface = Some(
                        cursor
                            .read_string(false, Some(MAX_NAME_BYTES))
                            .map_err(map_value_error)?,
                    )
                }
                3 => {
                    member = Some(
                        cursor
                            .read_string(false, Some(MAX_NAME_BYTES))
                            .map_err(map_value_error)?,
                    )
                }
                4 => {
                    error_name = Some(
                        cursor
                            .read_string(false, Some(MAX_NAME_BYTES))
                            .map_err(map_value_error)?,
                    )
                }
                5 => reply_serial = Some(cursor.read_u32_aligned().map_err(map_value_error)?),
                6 => {
                    destination = Some(
                        cursor
                            .read_string(false, Some(MAX_NAME_BYTES))
                            .map_err(map_value_error)?,
                    )
                }
                7 => {
                    sender = Some(
                        cursor
                            .read_string(false, Some(MAX_NAME_BYTES))
                            .map_err(map_value_error)?,
                    )
                }
                8 => signature = Some(cursor.read_signature().map_err(map_value_error)?),
                9 => unix_fds = Some(cursor.read_u32_aligned().map_err(map_value_error)?),
                _ => {
                    if let Some(index) =
                        cursor.skip_value(&variant_type).map_err(map_value_error)?
                    {
                        highest_unknown_fd = Some(
                            highest_unknown_fd.map_or(index, |highest: u32| highest.max(index)),
                        );
                    }
                    unknown_fields.push(bytes[field_start..cursor.position()].to_vec());
                }
            }
        }
        if cursor.position() != array_end {
            return Err(HeaderError::InvalidFieldValue);
        }
        if serial == 0 {
            return Err(HeaderError::ZeroSerial);
        }
        if reply_serial == Some(0) {
            return Err(HeaderError::ZeroReplySerial);
        }
        let signature = signature.unwrap_or_default();
        let unix_fds = unix_fds.unwrap_or(0);
        if highest_unknown_fd.is_some_and(|index| index >= unix_fds) {
            return Err(HeaderError::InvalidFieldValue);
        }
        if signature.is_empty() && body_len != 0 {
            return Err(HeaderError::NonEmptyBodyWithoutSignature);
        }
        if path
            .as_deref()
            .is_some_and(|value| !valid_object_path(value))
            || interface
                .as_deref()
                .is_some_and(|value| !valid_dotted_identifier(value))
            || member
                .as_deref()
                .is_some_and(|value| !valid_identifier(value))
            || error_name
                .as_deref()
                .is_some_and(|value| !valid_dotted_identifier(value))
            || destination
                .as_deref()
                .is_some_and(|value| !valid_bus_name(value))
            || sender
                .as_deref()
                .is_some_and(|value| !valid_bus_name(value))
        {
            return Err(HeaderError::InvalidFieldValue);
        }
        check_required(RequiredFields {
            kind,
            path: path.as_ref(),
            interface: interface.as_ref(),
            member: member.as_ref(),
            error_name: error_name.as_ref(),
            reply_serial,
        })?;

        let header = Self {
            byte_order,
            kind,
            flags,
            serial,
            body_len,
            header_len,
            path,
            interface,
            member,
            error_name,
            reply_serial,
            destination,
            sender,
            signature,
            unix_fds,
            unknown_fields,
        };
        header.validate_body_constraints(&bytes[header_len..total_len])?;
        Ok(header)
    }

    pub fn expected_total_len(fixed_header: &[u8], maximum: usize) -> Result<usize, HeaderError> {
        if fixed_header.len() < FIXED_HEADER_LEN {
            return Err(HeaderError::NeedMore);
        }
        let order = match fixed_header[0] {
            b'l' => ByteOrder::Little,
            b'B' => ByteOrder::Big,
            _ => return Err(HeaderError::InvalidEndian),
        };
        if fixed_header[1] == 0 {
            return Err(HeaderError::InvalidMessageType);
        }
        if fixed_header[3] != 1 {
            return Err(HeaderError::InvalidVersion);
        }
        if read_u32(&fixed_header[8..12], order) == 0 {
            return Err(HeaderError::ZeroSerial);
        }
        let body_len = read_u32(&fixed_header[4..8], order) as usize;
        let fields_len = read_u32(&fixed_header[12..16], order) as usize;
        if fields_len > MAX_ARRAY_BYTES {
            return Err(HeaderError::FieldArrayTooLarge);
        }
        let header_end = FIXED_HEADER_LEN
            .checked_add(fields_len)
            .ok_or(HeaderError::LengthOverflow)?;
        let header_len = align_to_eight(header_end)?;
        let total_len = header_len
            .checked_add(body_len)
            .ok_or(HeaderError::LengthOverflow)?;
        let allowed = maximum.min(MAX_MESSAGE_BYTES);
        if total_len > allowed {
            return Err(HeaderError::MessageTooLarge);
        }
        Ok(total_len)
    }

    pub fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    pub fn kind(&self) -> MessageKind {
        self.kind
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn serial(&self) -> u32 {
        self.serial
    }

    pub fn body_len(&self) -> usize {
        self.body_len
    }

    pub fn header_len(&self) -> usize {
        self.header_len
    }

    pub fn total_len(&self) -> usize {
        self.header_len + self.body_len
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    pub fn member(&self) -> Option<&str> {
        self.member.as_deref()
    }

    pub fn error_name(&self) -> Option<&str> {
        self.error_name.as_deref()
    }

    pub fn reply_serial(&self) -> Option<u32> {
        self.reply_serial
    }

    pub fn destination(&self) -> Option<&str> {
        self.destination.as_deref()
    }

    pub fn sender(&self) -> Option<&str> {
        self.sender.as_deref()
    }

    pub fn signature(&self) -> &str {
        &self.signature
    }

    pub fn unix_fds(&self) -> u32 {
        self.unix_fds
    }

    pub(crate) fn unknown_fields(&self) -> &[Vec<u8>] {
        &self.unknown_fields
    }

    pub(crate) fn reply_serial_offset(&self, bytes: &[u8]) -> Result<Option<usize>, HeaderError> {
        let fields_len = read_u32(&bytes[12..16], self.byte_order) as usize;
        ValueCodec::uint32_field_offset(bytes, fields_len, 5, self.byte_order)
            .map_err(map_value_error)
    }

    pub fn decode_body_arguments(
        &self,
        body: &[u8],
        indexes: &[u8],
    ) -> Result<Vec<BodyValue>, BodyError> {
        if body.len() != self.body_len {
            return Err(BodyError::LengthMismatch);
        }
        ValueCodec::decode_body_arguments(
            &self.signature,
            body,
            self.byte_order,
            indexes,
            self.unix_fds,
        )
    }

    pub fn decode_body_string_array(&self, body: &[u8]) -> Result<Vec<String>, BodyError> {
        self.decode_body_string_array_limited(body, usize::MAX)
    }

    pub fn decode_body_string_array_limited(
        &self,
        body: &[u8],
        maximum_items: usize,
    ) -> Result<Vec<String>, BodyError> {
        if body.len() != self.body_len || self.signature != "as" {
            return Err(BodyError::LengthMismatch);
        }
        ValueCodec::decode_body_string_array(body, self.byte_order, maximum_items)
    }

    pub fn decode_body_match_arguments(
        &self,
        body: &[u8],
    ) -> Result<Vec<(u8, BodyValue)>, BodyError> {
        if body.len() != self.body_len {
            return Err(BodyError::LengthMismatch);
        }
        ValueCodec::decode_body_match_arguments(
            &self.signature,
            body,
            self.byte_order,
            self.unix_fds,
        )
    }

    pub fn validate_body(
        signature: &str,
        body: &[u8],
        byte_order: ByteOrder,
    ) -> Result<(), BodyError> {
        ValueCodec::validate_body(signature, body, byte_order, 0)
    }

    pub fn validate_body_with_unix_fds(
        signature: &str,
        body: &[u8],
        byte_order: ByteOrder,
        unix_fds: u32,
    ) -> Result<(), BodyError> {
        ValueCodec::validate_body(signature, body, byte_order, unix_fds)
    }

    fn validate_body_constraints(&self, body: &[u8]) -> Result<(), HeaderError> {
        if body.len() != self.body_len {
            return Err(HeaderError::NeedMore);
        }
        ValueCodec::validate_body_constraints(&self.signature, body, self.byte_order, self.unix_fds)
            .map_err(map_value_error)
    }

    pub fn is_valid_signature(signature: &str) -> bool {
        ValueCodec::signature_is_valid(signature)
    }

    pub fn is_valid_object_path(path: &str) -> bool {
        valid_object_path(path)
    }

    pub fn is_valid_bus_name(name: &str) -> bool {
        if let Some(unique_name) = name.strip_prefix(':') {
            return valid_unique_name(unique_name);
        }
        valid_well_known_name(name)
    }

    pub fn is_valid_well_known_name(name: &str) -> bool {
        valid_well_known_name(name)
    }

    pub fn is_valid_unique_name(name: &str) -> bool {
        name.strip_prefix(':').is_some_and(valid_unique_name)
    }
}

fn check_required(fields: RequiredFields<'_>) -> Result<(), HeaderError> {
    let valid = match fields.kind {
        MessageKind::MethodCall => fields.path.is_some() && fields.member.is_some(),
        MessageKind::Signal => {
            fields.path.is_some() && fields.interface.is_some() && fields.member.is_some()
        }
        MessageKind::MethodReturn => fields.reply_serial.is_some(),
        MessageKind::Error => fields.error_name.is_some() && fields.reply_serial.is_some(),
        MessageKind::Unknown(_) => true,
    };
    if valid {
        Ok(())
    } else {
        Err(HeaderError::MissingRequiredField)
    }
}

fn align_to_eight(value: usize) -> Result<usize, HeaderError> {
    value
        .checked_add(7)
        .map(|aligned| aligned & !7)
        .ok_or(HeaderError::LengthOverflow)
}

fn read_u32(bytes: &[u8], order: ByteOrder) -> u32 {
    let array = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match order {
        ByteOrder::Little => u32::from_le_bytes(array),
        ByteOrder::Big => u32::from_be_bytes(array),
    }
}

fn valid_object_path(value: &str) -> bool {
    if value == "/" {
        return true;
    }
    value.starts_with('/')
        && !value.ends_with('/')
        && value[1..].split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_dotted_identifier(value: &str) -> bool {
    value.split('.').count() >= 2 && value.split('.').all(valid_identifier)
}

fn valid_bus_name(value: &str) -> bool {
    Header::is_valid_bus_name(value)
}

fn valid_well_known_name(value: &str) -> bool {
    value.len() <= 255
        && value.split('.').count() >= 2
        && value.split('.').all(|component| {
            let mut bytes = component.bytes();
            matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        })
}

fn valid_unique_name(value: &str) -> bool {
    value.len() <= 254
        && value.split('.').count() >= 2
        && value.split('.').all(|component| {
            !component.is_empty()
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        })
}

fn map_value_error(error: ValueError) -> HeaderError {
    match error {
        ValueError::NeedMore => HeaderError::NeedMore,
        ValueError::InvalidType => HeaderError::InvalidWireType,
        ValueError::InvalidValue | ValueError::InvalidUtf8 | ValueError::InvalidPadding => {
            HeaderError::InvalidFieldValue
        }
        ValueError::ArrayTooLarge => HeaderError::ArrayTooLarge,
        ValueError::Overflow => HeaderError::LengthOverflow,
    }
}

#[cfg(test)]
mod tests {
    use crate::MessageBuilder;

    use super::{ByteOrder, Header, HeaderError, MessageKind, ValueCodec};

    fn frame_with_unix_fd(signature: &str, body: Vec<u8>) -> Vec<u8> {
        MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/example")
            .member("Call")
            .signature(signature)
            .unix_fds(1)
            .body(body)
            .build()
            .unwrap()
    }

    fn set_unix_fd_count(bytes: &mut [u8], count: u32) {
        let fields_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let offset = ValueCodec::uint32_field_offset(bytes, fields_len, 9, ByteOrder::Little)
            .unwrap()
            .unwrap();
        bytes[offset..offset + 4].copy_from_slice(&count.to_le_bytes());
    }

    #[test]
    fn accepts_hyphens_in_unique_connection_names() {
        assert!(Header::is_valid_unique_name(":34-907.1"));
        assert!(Header::is_valid_bus_name(":34-907.1"));
        assert!(Header::is_valid_unique_name(":34.1-907"));
        assert!(!Header::is_valid_unique_name(":34..907"));
    }

    #[test]
    fn well_known_name_components_cannot_start_with_hyphens() {
        assert!(Header::is_valid_well_known_name("org.example.Service"));
        assert!(Header::is_valid_well_known_name("_private.Service"));
        assert!(!Header::is_valid_well_known_name("-foo.bar"));
        assert!(!Header::is_valid_well_known_name("foo.-bar"));
    }

    #[test]
    fn rejects_unix_fd_body_indexes_outside_the_header_count() {
        let body_cases = [
            ("h", vec![0, 0, 0, 0]),
            ("ah", vec![4, 0, 0, 0, 0, 0, 0, 0]),
            ("v", vec![1, b'h', 0, 0, 0, 0, 0, 0]),
        ];

        for (signature, body) in body_cases {
            let mut bytes = frame_with_unix_fd(signature, body);
            set_unix_fd_count(&mut bytes, 0);

            assert_eq!(
                Header::parse(&bytes, 1024),
                Err(HeaderError::InvalidFieldValue),
                "signature {signature}"
            );
        }
    }

    #[test]
    fn rejects_body_bytes_not_described_by_the_signature() {
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/example")
            .member("Call")
            .signature("u")
            .body(7u32.to_le_bytes().to_vec())
            .build()
            .unwrap();
        bytes[4..8].copy_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0]);

        assert_eq!(
            Header::parse(&bytes, 1024),
            Err(HeaderError::InvalidFieldValue)
        );
    }
}
