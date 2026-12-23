use crate::{ByteOrder, Header, MAX_MESSAGE_BYTES, MessageKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageBuildError {
    InvalidHeader,
    InvalidBody,
    MessageTooLarge,
    LengthOverflow,
}

pub struct MessageBuilder {
    order: ByteOrder,
    kind: MessageKind,
    flags: u8,
    serial: u32,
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
    body: Vec<u8>,
    body_is_opaque: bool,
}

impl MessageBuilder {
    pub fn encode_string(value: &str, order: ByteOrder) -> Result<Vec<u8>, MessageBuildError> {
        let length = u32::try_from(value.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
        let mut body = Vec::with_capacity(value.len().saturating_add(5));
        append_u32(&mut body, length, order);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
        Ok(body)
    }

    pub fn encode_boolean(value: bool, order: ByteOrder) -> Vec<u8> {
        let mut body = Vec::with_capacity(4);
        append_u32(&mut body, u32::from(value), order);
        body
    }

    pub fn encode_string_array(
        values: &[String],
        order: ByteOrder,
    ) -> Result<Vec<u8>, MessageBuildError> {
        let mut elements = Vec::new();
        for value in values {
            align(&mut elements, 4);
            let length =
                u32::try_from(value.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
            append_u32(&mut elements, length, order);
            elements.extend_from_slice(value.as_bytes());
            elements.push(0);
        }
        let array_len =
            u32::try_from(elements.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
        let mut body = Vec::with_capacity(elements.len().saturating_add(4));
        append_u32(&mut body, array_len, order);
        body.extend_from_slice(&elements);
        Ok(body)
    }

    pub fn from_header(header: &Header, body: &[u8]) -> Result<Self, MessageBuildError> {
        if body.len() != header.body_len() {
            return Err(MessageBuildError::InvalidBody);
        }
        Ok(Self {
            order: header.byte_order(),
            kind: header.kind(),
            flags: header.flags(),
            serial: header.serial(),
            path: header.path().map(str::to_owned),
            interface: header.interface().map(str::to_owned),
            member: header.member().map(str::to_owned),
            error_name: header.error_name().map(str::to_owned),
            reply_serial: header.reply_serial(),
            destination: header.destination().map(str::to_owned),
            sender: header.sender().map(str::to_owned),
            signature: header.signature().to_owned(),
            unix_fds: header.unix_fds(),
            unknown_fields: header.unknown_fields().to_vec(),
            body: body.to_vec(),
            body_is_opaque: true,
        })
    }

    pub fn new(kind: MessageKind, serial: u32, order: ByteOrder) -> Self {
        Self {
            order,
            kind,
            flags: 0,
            serial,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: String::new(),
            unix_fds: 0,
            unknown_fields: Vec::new(),
            body: Vec::new(),
            body_is_opaque: false,
        }
    }

    pub fn flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    pub fn serial(mut self, serial: u32) -> Self {
        self.serial = serial;
        self
    }

    pub fn path(mut self, value: impl Into<String>) -> Self {
        self.path = Some(value.into());
        self
    }

    pub fn interface(mut self, value: impl Into<String>) -> Self {
        self.interface = Some(value.into());
        self
    }

    pub fn member(mut self, value: impl Into<String>) -> Self {
        self.member = Some(value.into());
        self
    }

    pub fn error_name(mut self, value: impl Into<String>) -> Self {
        self.error_name = Some(value.into());
        self
    }

    pub fn reply_serial(mut self, value: u32) -> Self {
        self.reply_serial = Some(value);
        self
    }

    pub fn replace_reply_serial(mut self, value: Option<u32>) -> Self {
        self.reply_serial = value;
        self
    }

    pub fn destination(mut self, value: impl Into<String>) -> Self {
        self.destination = Some(value.into());
        self
    }

    pub fn replace_destination(mut self, value: Option<String>) -> Self {
        self.destination = value;
        self
    }

    pub fn sender(mut self, value: impl Into<String>) -> Self {
        self.sender = Some(value.into());
        self
    }

    pub fn replace_sender(mut self, value: Option<String>) -> Self {
        self.sender = value;
        self
    }

    pub fn signature(mut self, value: impl Into<String>) -> Self {
        self.signature = value.into();
        self.body_is_opaque = false;
        self
    }

    pub fn unix_fds(mut self, count: u32) -> Self {
        self.unix_fds = count;
        self.body_is_opaque = false;
        self
    }

    pub fn body(mut self, value: Vec<u8>) -> Self {
        self.body = value;
        self.body_is_opaque = false;
        self
    }

    pub fn build(self) -> Result<Vec<u8>, MessageBuildError> {
        self.build_with_maximum(MAX_MESSAGE_BYTES)
    }

    pub(crate) fn build_with_maximum(self, maximum: usize) -> Result<Vec<u8>, MessageBuildError> {
        self.validate()?;
        let mut fields = Vec::new();
        if let Some(value) = self.path.as_deref() {
            append_string_field(&mut fields, 1, "o", value, self.order)?;
        }
        if let Some(value) = self.interface.as_deref() {
            append_string_field(&mut fields, 2, "s", value, self.order)?;
        }
        if let Some(value) = self.member.as_deref() {
            append_string_field(&mut fields, 3, "s", value, self.order)?;
        }
        if let Some(value) = self.error_name.as_deref() {
            append_string_field(&mut fields, 4, "s", value, self.order)?;
        }
        if let Some(value) = self.reply_serial {
            append_uint32_field(&mut fields, 5, value, self.order);
        }
        if let Some(value) = self.destination.as_deref() {
            append_string_field(&mut fields, 6, "s", value, self.order)?;
        }
        if let Some(value) = self.sender.as_deref() {
            append_string_field(&mut fields, 7, "s", value, self.order)?;
        }
        if !self.signature.is_empty() {
            append_signature_field(&mut fields, &self.signature);
        }
        if self.unix_fds != 0 {
            append_uint32_field(&mut fields, 9, self.unix_fds, self.order);
        }
        for field in &self.unknown_fields {
            align(&mut fields, 8);
            fields.extend_from_slice(field);
        }
        let fields_len =
            u32::try_from(fields.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
        let body_len =
            u32::try_from(self.body.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
        let fixed_header_and_fields = 16usize
            .checked_add(fields.len())
            .ok_or(MessageBuildError::LengthOverflow)?;
        let body_start = align_to_eight(fixed_header_and_fields)?;
        let total_len = body_start
            .checked_add(self.body.len())
            .ok_or(MessageBuildError::LengthOverflow)?;
        let maximum = maximum.min(MAX_MESSAGE_BYTES);
        if total_len > maximum {
            return Err(MessageBuildError::MessageTooLarge);
        }
        let mut frame = Vec::with_capacity(total_len);
        frame.push(match self.order {
            ByteOrder::Little => b'l',
            ByteOrder::Big => b'B',
        });
        frame.push(kind_code(self.kind)?);
        frame.push(self.flags);
        frame.push(1);
        append_u32(&mut frame, body_len, self.order);
        append_u32(&mut frame, self.serial, self.order);
        append_u32(&mut frame, fields_len, self.order);
        frame.extend_from_slice(&fields);
        frame.resize(body_start, 0);
        frame.extend_from_slice(&self.body);
        Header::parse(&frame, maximum).map_err(|_| MessageBuildError::InvalidHeader)?;
        Ok(frame)
    }

    fn validate(&self) -> Result<(), MessageBuildError> {
        if self.serial == 0
            || self.reply_serial == Some(0)
            || !Header::is_valid_signature(&self.signature)
            || (!self.body_is_opaque
                && Header::validate_body_with_unix_fds(
                    &self.signature,
                    &self.body,
                    self.order,
                    self.unix_fds,
                )
                .is_err())
            || self
                .path
                .as_deref()
                .is_some_and(|value| !Header::is_valid_object_path(value))
            || self
                .interface
                .as_deref()
                .is_some_and(|value| !valid_dotted_identifier(value))
            || self
                .member
                .as_deref()
                .is_some_and(|value| !valid_identifier(value))
            || self
                .error_name
                .as_deref()
                .is_some_and(|value| !valid_dotted_identifier(value))
            || self
                .destination
                .as_deref()
                .is_some_and(|value| !Header::is_valid_bus_name(value))
            || self
                .sender
                .as_deref()
                .is_some_and(|value| !Header::is_valid_bus_name(value))
        {
            return Err(MessageBuildError::InvalidHeader);
        }
        Ok(())
    }
}

fn append_string_field(
    fields: &mut Vec<u8>,
    code: u8,
    signature: &str,
    value: &str,
    order: ByteOrder,
) -> Result<(), MessageBuildError> {
    align(fields, 8);
    fields.push(code);
    append_signature(fields, signature)?;
    align(fields, 4);
    let length = u32::try_from(value.len()).map_err(|_| MessageBuildError::LengthOverflow)?;
    append_u32(fields, length, order);
    fields.extend_from_slice(value.as_bytes());
    fields.push(0);
    Ok(())
}

fn append_uint32_field(fields: &mut Vec<u8>, code: u8, value: u32, order: ByteOrder) {
    align(fields, 8);
    fields.push(code);
    fields.push(1);
    fields.push(b'u');
    fields.push(0);
    align(fields, 4);
    append_u32(fields, value, order);
}

fn append_signature_field(fields: &mut Vec<u8>, value: &str) {
    align(fields, 8);
    fields.push(8);
    fields.push(1);
    fields.push(b'g');
    fields.push(0);
    fields.push(value.len() as u8);
    fields.extend_from_slice(value.as_bytes());
    fields.push(0);
}

fn append_signature(fields: &mut Vec<u8>, value: &str) -> Result<(), MessageBuildError> {
    let length = u8::try_from(value.len()).map_err(|_| MessageBuildError::InvalidHeader)?;
    fields.push(length);
    fields.extend_from_slice(value.as_bytes());
    fields.push(0);
    Ok(())
}

fn append_u32(bytes: &mut Vec<u8>, value: u32, order: ByteOrder) {
    match order {
        ByteOrder::Little => bytes.extend_from_slice(&value.to_le_bytes()),
        ByteOrder::Big => bytes.extend_from_slice(&value.to_be_bytes()),
    }
}

fn align(bytes: &mut Vec<u8>, boundary: usize) {
    let aligned = (bytes.len() + boundary - 1) & !(boundary - 1);
    bytes.resize(aligned, 0);
}

fn align_to_eight(value: usize) -> Result<usize, MessageBuildError> {
    value
        .checked_add(7)
        .map(|aligned| aligned & !7)
        .ok_or(MessageBuildError::LengthOverflow)
}

fn kind_code(kind: MessageKind) -> Result<u8, MessageBuildError> {
    match kind {
        MessageKind::MethodCall => Ok(1),
        MessageKind::MethodReturn => Ok(2),
        MessageKind::Error => Ok(3),
        MessageKind::Signal => Ok(4),
        MessageKind::Unknown(_) => Err(MessageBuildError::InvalidHeader),
    }
}

fn valid_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_dotted_identifier(value: &str) -> bool {
    value.split('.').count() >= 2 && value.split('.').all(valid_identifier)
}

#[cfg(test)]
mod tests {
    use super::MessageBuilder;
    use crate::{ByteOrder, Frame, MessageKind};

    #[test]
    fn builds_and_rebuilds_valid_method_frames_in_both_byte_orders() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let bytes = MessageBuilder::new(MessageKind::MethodCall, 11, order)
                .path("/org/example/Service")
                .interface("org.example.Service")
                .member("Ping")
                .destination("org.example.Service")
                .build()
                .unwrap();
            let frame = Frame::parse(bytes, 1024).unwrap();
            assert_eq!(frame.header().serial(), 11);
            assert_eq!(frame.header().destination(), Some("org.example.Service"));
            assert_eq!(frame.header().member(), Some("Ping"));
        }
    }

    #[test]
    fn rejects_invalid_required_fields_and_body_signatures() {
        assert!(
            MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
                .member("Call")
                .build()
                .is_err()
        );
        assert!(
            MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
                .path("/")
                .interface("org.example.Signal")
                .member("Changed")
                .signature("s")
                .body(vec![b'x'])
                .build()
                .is_err()
        );
    }

    #[test]
    fn string_array_body_round_trips_in_both_byte_orders() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let names = vec![String::from("org.example.One"), String::from(":1.22")];
            let body = MessageBuilder::encode_string_array(&names, order).unwrap();
            let frame = MessageBuilder::new(MessageKind::MethodReturn, 2, order)
                .reply_serial(1)
                .signature("as")
                .body(body)
                .build()
                .unwrap();
            let parsed = Frame::parse(frame, 1024).unwrap();
            assert_eq!(
                parsed
                    .header()
                    .decode_body_string_array(&parsed.bytes()[parsed.header().header_len()..])
                    .unwrap(),
                names
            );
        }
        let names = vec![String::from("org.freedesktop.DBus"), String::from(":1.42")];
        let bytes = MessageBuilder::new(MessageKind::MethodReturn, 54, ByteOrder::Little)
            .reply_serial(3)
            .signature("as")
            .body(MessageBuilder::encode_string_array(&names, ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        Frame::parse(bytes, 1024).unwrap();
    }

    #[test]
    fn header_rewrites_preserve_unknown_header_fields() {
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 4, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Interface")
            .member("Call")
            .destination("org.example.Old")
            .build()
            .unwrap();
        let original_fields_len =
            u32::from_le_bytes(bytes[12..16].try_into().expect("field length")) as usize;
        let mut fields = bytes[16..16 + original_fields_len].to_vec();
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        fields.extend_from_slice(&[42, 1, b's', 0]);
        fields.extend_from_slice(&5u32.to_le_bytes());
        fields.extend_from_slice(b"extra\0");
        let fields_len = u32::try_from(fields.len()).unwrap();
        bytes.truncate(16);
        bytes[12..16].copy_from_slice(&fields_len.to_le_bytes());
        bytes.extend_from_slice(&fields);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        let frame = Frame::parse(bytes, 1024).unwrap();
        assert_eq!(frame.header().unknown_fields().len(), 1);
        let rewritten = frame
            .rewrite_destination(Some("org.example.New".to_owned()))
            .unwrap();
        assert_eq!(rewritten.header().destination(), Some("org.example.New"));
        assert_eq!(rewritten.header().unknown_fields().len(), 1);
    }

    #[test]
    fn header_rewrite_preserves_opaque_body_bytes() {
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 9, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Interface")
            .member("Call")
            .destination("org.example.Old")
            .signature("s")
            .body(MessageBuilder::encode_string("value", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let body_start = Frame::parse(bytes.clone(), 1024)
            .unwrap()
            .header()
            .header_len();
        let body_end = bytes.len() - 1;
        bytes[body_end] = 1;
        let frame = Frame::parse(bytes, 1024).unwrap();
        let original_body = frame.bytes()[body_start..].to_vec();

        let rewritten = frame
            .rewrite_destination(Some("org.example.New".to_owned()))
            .unwrap();

        assert_eq!(rewritten.header().destination(), Some("org.example.New"));
        assert_eq!(
            &rewritten.bytes()[rewritten.header().header_len()..],
            original_body
        );
    }

    #[test]
    fn header_and_body_rewrites_enforce_the_parse_message_limit() {
        let header_frame = MessageBuilder::new(MessageKind::MethodCall, 4, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Interface")
            .member("Call")
            .destination("org.example.X")
            .build()
            .unwrap();
        let frame = Frame::parse(header_frame, 160).unwrap();
        assert!(frame.bytes().len() <= 160);
        assert!(
            frame
                .rewrite_destination(Some(format!("org.{}", "x".repeat(120))))
                .is_err()
        );

        let body_frame = MessageBuilder::new(MessageKind::MethodCall, 5, ByteOrder::Little)
            .path("/org/example/Object")
            .interface("org.example.Interface")
            .member("Call")
            .destination("org.example.X")
            .signature("s")
            .body(MessageBuilder::encode_string("x", ByteOrder::Little).unwrap())
            .build()
            .unwrap();
        let frame = Frame::parse(body_frame, 160).unwrap();
        assert!(
            frame
                .rewrite_body(
                    MessageBuilder::encode_string(&"x".repeat(100), ByteOrder::Little).unwrap()
                )
                .is_err()
        );
    }
}
