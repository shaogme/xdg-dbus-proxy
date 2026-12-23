mod signature;

pub(super) use signature::WireType;

use super::ByteOrder;

use std::str::from_utf8;

use signature::{SignatureParser, SignatureTools};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ValueError {
    NeedMore,
    InvalidType,
    InvalidValue,
    InvalidUtf8,
    InvalidPadding,
    ArrayTooLarge,
    Overflow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BodyValue {
    Boolean(bool),
    Byte(u8),
    Int16(i16),
    Uint16(u16),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    String(String),
    ObjectPath(String),
    Signature(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyError {
    InvalidSignature,
    InvalidBody,
    MissingArgument,
    UnsupportedType,
    LengthMismatch,
    LimitExceeded,
}

const MAX_ARRAY_BYTES: usize = 67_108_864;

pub(super) struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
    end: usize,
    order: ByteOrder,
}

pub(super) struct ValueCodec;

fn type_contains_array_or_variant(value_type: &WireType) -> bool {
    match value_type {
        WireType::Array(_) | WireType::Variant => true,
        WireType::Struct(fields) => fields.iter().any(type_contains_array_or_variant),
        WireType::DictEntry(key, value) => {
            type_contains_array_or_variant(key) || type_contains_array_or_variant(value)
        }
        _ => false,
    }
}

fn type_contains_unix_fd(value_type: &WireType) -> bool {
    match value_type {
        WireType::UnixFd => true,
        WireType::Array(element) => type_contains_unix_fd(element),
        WireType::Struct(fields) => fields.iter().any(type_contains_unix_fd),
        WireType::DictEntry(key, value) => {
            type_contains_unix_fd(key) || type_contains_unix_fd(value)
        }
        _ => false,
    }
}

fn uint32_field_offset(
    bytes: &[u8],
    fields_len: usize,
    wanted_code: u8,
    order: ByteOrder,
) -> Result<Option<usize>, ValueError> {
    let end = 16usize
        .checked_add(fields_len)
        .filter(|end| *end <= bytes.len())
        .ok_or(ValueError::NeedMore)?;
    let mut cursor = Cursor::new(bytes, 16, end, order);
    while cursor.position() < end {
        cursor.align(8)?;
        let code = cursor.read_u8()?;
        let value_type = cursor.read_variant_type()?;
        if code == wanted_code && value_type == WireType::Uint32 {
            cursor.align(4)?;
            let offset = cursor.position();
            cursor.read_u32_aligned()?;
            return Ok(Some(offset));
        }
        cursor.skip_value(&value_type)?;
    }
    Ok(None)
}

impl<'a> Cursor<'a> {
    pub(super) fn new(bytes: &'a [u8], position: usize, end: usize, order: ByteOrder) -> Self {
        Self {
            bytes,
            position,
            end,
            order,
        }
    }

    pub(super) fn position(&self) -> usize {
        self.position
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, ValueError> {
        let value = *self
            .bytes
            .get(self.position)
            .filter(|_| self.position < self.end)
            .ok_or(ValueError::NeedMore)?;
        self.position = self.position.checked_add(1).ok_or(ValueError::Overflow)?;
        Ok(value)
    }

    pub(super) fn read_u32_aligned(&mut self) -> Result<u32, ValueError> {
        self.align(4)?;
        let bytes = self.take(4)?;
        let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
        Ok(match self.order {
            ByteOrder::Little => u32::from_le_bytes(raw),
            ByteOrder::Big => u32::from_be_bytes(raw),
        })
    }

    fn read_body_value(&mut self, value_type: &WireType) -> Result<BodyValue, BodyError> {
        self.align(type_alignment(value_type))
            .map_err(map_body_error)?;
        match value_type {
            WireType::Byte => Ok(BodyValue::Byte(self.read_u8().map_err(map_body_error)?)),
            WireType::Boolean => match self.read_u32_aligned().map_err(map_body_error)? {
                0 => Ok(BodyValue::Boolean(false)),
                1 => Ok(BodyValue::Boolean(true)),
                _ => Err(BodyError::InvalidBody),
            },
            WireType::Int16 => {
                let bytes = self.take(2).map_err(map_body_error)?;
                let raw = [bytes[0], bytes[1]];
                let value = match self.order {
                    ByteOrder::Little => i16::from_le_bytes(raw),
                    ByteOrder::Big => i16::from_be_bytes(raw),
                };
                Ok(BodyValue::Int16(value))
            }
            WireType::Uint16 => {
                let bytes = self.take(2).map_err(map_body_error)?;
                let raw = [bytes[0], bytes[1]];
                let value = match self.order {
                    ByteOrder::Little => u16::from_le_bytes(raw),
                    ByteOrder::Big => u16::from_be_bytes(raw),
                };
                Ok(BodyValue::Uint16(value))
            }
            WireType::Int32 => {
                let bytes = self.take(4).map_err(map_body_error)?;
                let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
                let value = match self.order {
                    ByteOrder::Little => i32::from_le_bytes(raw),
                    ByteOrder::Big => i32::from_be_bytes(raw),
                };
                Ok(BodyValue::Int32(value))
            }
            WireType::Uint32 => Ok(BodyValue::Uint32(
                self.read_u32_aligned().map_err(map_body_error)?,
            )),
            WireType::Int64 => {
                let bytes = self.take(8).map_err(map_body_error)?;
                let raw = [
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ];
                let value = match self.order {
                    ByteOrder::Little => i64::from_le_bytes(raw),
                    ByteOrder::Big => i64::from_be_bytes(raw),
                };
                Ok(BodyValue::Int64(value))
            }
            WireType::Uint64 => {
                let bytes = self.take(8).map_err(map_body_error)?;
                let raw = [
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ];
                let value = match self.order {
                    ByteOrder::Little => u64::from_le_bytes(raw),
                    ByteOrder::Big => u64::from_be_bytes(raw),
                };
                Ok(BodyValue::Uint64(value))
            }
            WireType::String => Ok(BodyValue::String(
                self.read_string(false, None).map_err(map_body_error)?,
            )),
            WireType::ObjectPath => Ok(BodyValue::ObjectPath(
                self.read_string(true, None).map_err(map_body_error)?,
            )),
            WireType::Signature => Ok(BodyValue::Signature(
                self.read_signature().map_err(map_body_error)?,
            )),
            _ => Err(BodyError::UnsupportedType),
        }
    }

    pub(super) fn read_string(
        &mut self,
        path: bool,
        maximum_length: Option<usize>,
    ) -> Result<String, ValueError> {
        self.align(4)?;
        let length = self.read_u32_aligned()? as usize;
        if maximum_length.is_some_and(|maximum| length > maximum) {
            return Err(ValueError::InvalidValue);
        }
        let data = self.take(length)?;
        if self.read_u8()? != 0 {
            return Err(ValueError::InvalidValue);
        }
        let value = from_utf8(data).map_err(|_| ValueError::InvalidUtf8)?;
        if value.as_bytes().contains(&0) || (path && !valid_object_path(value)) {
            return Err(ValueError::InvalidValue);
        }
        Ok(value.to_owned())
    }

    pub(super) fn read_signature(&mut self) -> Result<String, ValueError> {
        let length = usize::from(self.read_u8()?);
        let data = self.take(length)?;
        if self.read_u8()? != 0 {
            return Err(ValueError::InvalidValue);
        }
        let signature = from_utf8(data).map_err(|_| ValueError::InvalidUtf8)?;
        if !valid_signature(signature) {
            return Err(ValueError::InvalidType);
        }
        Ok(signature.to_owned())
    }

    pub(super) fn read_variant_type(&mut self) -> Result<WireType, ValueError> {
        let signature = self.read_signature()?;
        let mut parser = SignatureParser::new(signature.as_bytes());
        let value_type = parser.parse_type(0, 0, 0, false)?;
        if !parser.is_done() {
            return Err(ValueError::InvalidType);
        }
        Ok(value_type)
    }

    pub(super) fn skip_value(&mut self, value_type: &WireType) -> Result<Option<u32>, ValueError> {
        let mut highest_fd = None;
        self.skip_value_at(value_type, 0, &mut highest_fd)?;
        Ok(highest_fd)
    }

    fn skip_value_at(
        &mut self,
        value_type: &WireType,
        depth: usize,
        highest_fd: &mut Option<u32>,
    ) -> Result<(), ValueError> {
        if depth > 64 {
            return Err(ValueError::InvalidType);
        }
        self.align(type_alignment(value_type))?;
        match value_type {
            WireType::Byte => {
                self.take(1)?;
            }
            WireType::Boolean => {
                let value = self.read_u32_aligned()?;
                if value > 1 {
                    return Err(ValueError::InvalidValue);
                }
            }
            WireType::Int32 | WireType::Uint32 => {
                self.take(4)?;
            }
            WireType::UnixFd => {
                let index = self.read_u32_aligned()?;
                *highest_fd = Some(highest_fd.map_or(index, |highest| highest.max(index)));
            }
            WireType::Int16 | WireType::Uint16 => {
                self.take(2)?;
            }
            WireType::Int64 | WireType::Uint64 | WireType::Double => {
                self.take(8)?;
            }
            WireType::String | WireType::ObjectPath => {
                self.skip_string(*value_type == WireType::ObjectPath)?;
            }
            WireType::Signature => {
                self.read_signature()?;
            }
            WireType::Variant => {
                let inner = self.read_variant_type()?;
                self.skip_value_at(&inner, depth + 1, highest_fd)?;
            }
            WireType::Array(element_type) => {
                self.align(4)?;
                let byte_len = self.read_u32_aligned()? as usize;
                if byte_len > MAX_ARRAY_BYTES {
                    return Err(ValueError::ArrayTooLarge);
                }
                self.align(type_alignment(element_type))?;
                let start = self.position;
                let end = start.checked_add(byte_len).ok_or(ValueError::Overflow)?;
                if end > self.end {
                    return Err(ValueError::NeedMore);
                }
                while self.position < end {
                    self.skip_value_at(element_type, depth + 1, highest_fd)?;
                    if self.position > end {
                        return Err(ValueError::InvalidValue);
                    }
                }
                if self.position != end {
                    return Err(ValueError::InvalidValue);
                }
            }
            WireType::Struct(fields) => {
                self.align(8)?;
                for field in fields {
                    self.skip_value_at(field, depth + 1, highest_fd)?;
                }
            }
            WireType::DictEntry(key, value) => {
                self.align(8)?;
                self.skip_value_at(key, depth + 1, highest_fd)?;
                self.skip_value_at(value, depth + 1, highest_fd)?;
            }
        }
        Ok(())
    }

    fn skip_value_for_array_limits(
        &mut self,
        value_type: &WireType,
        depth: usize,
        unix_fds: u32,
    ) -> Result<(), ValueError> {
        if depth > 64 {
            return Err(ValueError::InvalidType);
        }
        self.align_for_array_limits(type_alignment(value_type))?;
        match value_type {
            WireType::Byte => {
                self.take(1)?;
            }
            WireType::Boolean | WireType::Int32 | WireType::Uint32 => {
                self.take(4)?;
            }
            WireType::UnixFd => {
                if self.read_u32_aligned_for_array_limits()? >= unix_fds {
                    return Err(ValueError::InvalidValue);
                }
            }
            WireType::Int16 | WireType::Uint16 => {
                self.take(2)?;
            }
            WireType::Int64 | WireType::Uint64 | WireType::Double => {
                self.take(8)?;
            }
            WireType::String | WireType::ObjectPath => self.skip_string_bytes()?,
            WireType::Signature => self.skip_signature_bytes()?,
            WireType::Variant => {
                let inner = self.read_variant_type()?;
                self.skip_value_for_array_limits(&inner, depth + 1, unix_fds)?;
            }
            WireType::Array(element_type) => {
                self.align_for_array_limits(4)?;
                let byte_len = self.read_u32_aligned_for_array_limits()? as usize;
                if byte_len > MAX_ARRAY_BYTES {
                    return Err(ValueError::ArrayTooLarge);
                }
                self.align_for_array_limits(type_alignment(element_type))?;
                let start = self.position;
                let end = start.checked_add(byte_len).ok_or(ValueError::Overflow)?;
                if end > self.end {
                    return Err(ValueError::NeedMore);
                }
                if type_contains_array_or_variant(element_type)
                    || type_contains_unix_fd(element_type)
                {
                    while self.position < end {
                        self.skip_value_for_array_limits(element_type, depth + 1, unix_fds)?;
                        if self.position > end {
                            return Err(ValueError::InvalidValue);
                        }
                    }
                    if self.position != end {
                        return Err(ValueError::InvalidValue);
                    }
                } else {
                    self.position = end;
                }
            }
            WireType::Struct(fields) => {
                self.align_for_array_limits(8)?;
                for field in fields {
                    self.skip_value_for_array_limits(field, depth + 1, unix_fds)?;
                }
            }
            WireType::DictEntry(key, value) => {
                self.align_for_array_limits(8)?;
                self.skip_value_for_array_limits(key, depth + 1, unix_fds)?;
                self.skip_value_for_array_limits(value, depth + 1, unix_fds)?;
            }
        }
        Ok(())
    }

    fn skip_string_bytes(&mut self) -> Result<(), ValueError> {
        self.align_for_array_limits(4)?;
        let length = self.read_u32_aligned_for_array_limits()? as usize;
        self.take(length)?;
        self.take(1)?;
        Ok(())
    }

    fn skip_signature_bytes(&mut self) -> Result<(), ValueError> {
        let length = usize::from(self.read_u8()?);
        self.take(length)?;
        self.take(1)?;
        Ok(())
    }

    fn read_u32_aligned_for_array_limits(&mut self) -> Result<u32, ValueError> {
        self.align_for_array_limits(4)?;
        let bytes = self.take(4)?;
        let raw = [bytes[0], bytes[1], bytes[2], bytes[3]];
        Ok(match self.order {
            ByteOrder::Little => u32::from_le_bytes(raw),
            ByteOrder::Big => u32::from_be_bytes(raw),
        })
    }

    fn align_for_array_limits(&mut self, alignment: usize) -> Result<(), ValueError> {
        let adjusted = self
            .position
            .checked_add(alignment - 1)
            .ok_or(ValueError::Overflow)?
            & !(alignment - 1);
        if adjusted > self.end {
            return Err(ValueError::NeedMore);
        }
        self.position = adjusted;
        Ok(())
    }

    pub(super) fn align(&mut self, alignment: usize) -> Result<(), ValueError> {
        let adjusted = self
            .position
            .checked_add(alignment - 1)
            .ok_or(ValueError::Overflow)?
            & !(alignment - 1);
        if adjusted > self.end {
            return Err(ValueError::NeedMore);
        }
        if self.bytes[self.position..adjusted]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ValueError::InvalidPadding);
        }
        self.position = adjusted;
        Ok(())
    }

    fn skip_string(&mut self, path: bool) -> Result<(), ValueError> {
        self.align(4)?;
        let length = self.read_u32_aligned()? as usize;
        let data = self.take(length)?;
        if self.read_u8()? != 0 {
            return Err(ValueError::InvalidValue);
        }
        let value = from_utf8(data).map_err(|_| ValueError::InvalidUtf8)?;
        if value.as_bytes().contains(&0) || (path && !valid_object_path(value)) {
            return Err(ValueError::InvalidValue);
        }
        Ok(())
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ValueError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ValueError::Overflow)?;
        if end > self.end {
            return Err(ValueError::NeedMore);
        }
        let data = &self.bytes[self.position..end];
        self.position = end;
        Ok(data)
    }
}

fn decode_body_arguments(
    signature: &str,
    body: &[u8],
    order: ByteOrder,
    indexes: &[u8],
    unix_fds: u32,
) -> Result<Vec<BodyValue>, BodyError> {
    if !signature_is_valid(signature) {
        return Err(BodyError::InvalidSignature);
    }
    let mut parser = SignatureParser::new(signature.as_bytes());
    let mut cursor = Cursor::new(body, 0, body.len(), order);
    let mut values = vec![None; indexes.len()];
    let mut argument_index = 0usize;
    let mut highest_fd = None;
    while !parser.is_done() {
        let value_type = parser
            .parse_type(0, 0, 0, false)
            .map_err(|_| BodyError::InvalidSignature)?;
        if indexes
            .iter()
            .any(|index| usize::from(*index) == argument_index)
        {
            let value = cursor.read_body_value(&value_type)?;
            for (slot, index) in values.iter_mut().zip(indexes) {
                if usize::from(*index) == argument_index {
                    *slot = Some(value.clone());
                }
            }
        } else {
            if let Some(index) = cursor.skip_value(&value_type).map_err(map_body_error)? {
                highest_fd = Some(highest_fd.map_or(index, |highest: u32| highest.max(index)));
            }
        }
        argument_index += 1;
    }
    if cursor.position() != body.len() {
        return Err(BodyError::InvalidBody);
    }
    if highest_fd.is_some_and(|index| index >= unix_fds) {
        return Err(BodyError::InvalidBody);
    }
    values
        .into_iter()
        .map(|value| value.ok_or(BodyError::MissingArgument))
        .collect()
}

fn decode_body_string_array(
    body: &[u8],
    order: ByteOrder,
    maximum_items: usize,
) -> Result<Vec<String>, BodyError> {
    let mut cursor = Cursor::new(body, 0, body.len(), order);
    cursor.align(4).map_err(map_body_error)?;
    let array_len = usize::try_from(cursor.read_u32_aligned().map_err(map_body_error)?)
        .map_err(|_| BodyError::InvalidBody)?;
    if array_len > MAX_ARRAY_BYTES {
        return Err(BodyError::InvalidBody);
    }
    cursor.align(4).map_err(map_body_error)?;
    let array_end = cursor
        .position
        .checked_add(array_len)
        .filter(|end| *end <= body.len())
        .ok_or(BodyError::InvalidBody)?;
    let mut values = Vec::new();
    while cursor.position < array_end {
        if values.len() >= maximum_items {
            return Err(BodyError::LimitExceeded);
        }
        let value = cursor.read_string(false, None).map_err(map_body_error)?;
        if cursor.position > array_end {
            return Err(BodyError::InvalidBody);
        }
        values.push(value);
    }
    if cursor.position != array_end || cursor.position != body.len() {
        return Err(BodyError::InvalidBody);
    }
    Ok(values)
}

fn decode_body_match_arguments(
    signature: &str,
    body: &[u8],
    order: ByteOrder,
    unix_fds: u32,
) -> Result<Vec<(u8, BodyValue)>, BodyError> {
    if !signature_is_valid(signature) {
        return Err(BodyError::InvalidSignature);
    }
    let mut parser = SignatureParser::new(signature.as_bytes());
    let mut cursor = Cursor::new(body, 0, body.len(), order);
    let mut arguments = Vec::new();
    let mut index = 0usize;
    while !parser.is_done() {
        let value_type = parser
            .parse_type(0, 0, 0, false)
            .map_err(|_| BodyError::InvalidSignature)?;
        match value_type {
            WireType::String | WireType::ObjectPath if index < 64 => {
                let value = cursor.read_body_value(&value_type)?;
                arguments.push((index as u8, value));
            }
            _ => {
                let highest_fd = cursor.skip_value(&value_type).map_err(map_body_error)?;
                if highest_fd.is_some_and(|fd| fd >= unix_fds) {
                    return Err(BodyError::InvalidBody);
                }
            }
        }
        index += 1;
    }
    if cursor.position != body.len() {
        return Err(BodyError::InvalidBody);
    }
    Ok(arguments)
}

fn validate_body(
    signature: &str,
    body: &[u8],
    order: ByteOrder,
    unix_fds: u32,
) -> Result<(), BodyError> {
    decode_body_arguments(signature, body, order, &[], unix_fds).map(|_| ())
}

fn validate_body_constraints(
    signature: &str,
    body: &[u8],
    order: ByteOrder,
    unix_fds: u32,
) -> Result<(), ValueError> {
    if !signature_is_valid(signature) {
        return Err(ValueError::InvalidType);
    }
    let mut parser = SignatureParser::new(signature.as_bytes());
    let mut cursor = Cursor::new(body, 0, body.len(), order);
    while !parser.is_done() {
        let value_type = parser.parse_type(0, 0, 0, false)?;
        cursor.skip_value_for_array_limits(&value_type, 0, unix_fds)?;
    }
    if cursor.position != body.len() {
        return Err(ValueError::InvalidValue);
    }
    Ok(())
}

fn signature_is_valid(signature: &str) -> bool {
    valid_signature(signature)
}

impl ValueCodec {
    pub(super) fn uint32_field_offset(
        bytes: &[u8],
        fields_len: usize,
        wanted_code: u8,
        order: ByteOrder,
    ) -> Result<Option<usize>, ValueError> {
        uint32_field_offset(bytes, fields_len, wanted_code, order)
    }

    pub(super) fn decode_body_arguments(
        signature: &str,
        body: &[u8],
        order: ByteOrder,
        indexes: &[u8],
        unix_fds: u32,
    ) -> Result<Vec<BodyValue>, BodyError> {
        decode_body_arguments(signature, body, order, indexes, unix_fds)
    }

    pub(super) fn decode_body_string_array(
        body: &[u8],
        order: ByteOrder,
        maximum_items: usize,
    ) -> Result<Vec<String>, BodyError> {
        decode_body_string_array(body, order, maximum_items)
    }

    pub(super) fn decode_body_match_arguments(
        signature: &str,
        body: &[u8],
        order: ByteOrder,
        unix_fds: u32,
    ) -> Result<Vec<(u8, BodyValue)>, BodyError> {
        decode_body_match_arguments(signature, body, order, unix_fds)
    }

    pub(super) fn validate_body(
        signature: &str,
        body: &[u8],
        order: ByteOrder,
        unix_fds: u32,
    ) -> Result<(), BodyError> {
        validate_body(signature, body, order, unix_fds)
    }

    pub(super) fn validate_body_constraints(
        signature: &str,
        body: &[u8],
        order: ByteOrder,
        unix_fds: u32,
    ) -> Result<(), ValueError> {
        validate_body_constraints(signature, body, order, unix_fds)
    }

    pub(super) fn signature_is_valid(signature: &str) -> bool {
        signature_is_valid(signature)
    }
}

fn map_body_error(error: ValueError) -> BodyError {
    match error {
        ValueError::NeedMore
        | ValueError::InvalidType
        | ValueError::InvalidValue
        | ValueError::InvalidUtf8
        | ValueError::InvalidPadding
        | ValueError::ArrayTooLarge
        | ValueError::Overflow => BodyError::InvalidBody,
    }
}

fn valid_signature(bytes: &str) -> bool {
    SignatureTools::valid_signature(bytes)
}

fn type_alignment(value_type: &WireType) -> usize {
    SignatureTools::type_alignment(value_type)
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

#[cfg(test)]
mod tests {
    use crate::{ByteOrder, MessageBuilder};

    use super::{BodyError, ValueCodec};

    const MAX_ARRAY_BYTES: usize = 67_108_864;

    #[test]
    fn string_array_decoder_rejects_arrays_over_the_dbus_limit() {
        let array_len = u32::try_from(MAX_ARRAY_BYTES + 1).unwrap().to_le_bytes();
        let body = [array_len.as_slice(), &[0, 0, 0, 0]].concat();

        assert_eq!(
            ValueCodec::decode_body_string_array(&body, ByteOrder::Little, usize::MAX),
            Err(BodyError::InvalidBody)
        );
    }

    #[test]
    fn string_array_decoder_checks_item_limit_before_decoding_extra_items() {
        let body = MessageBuilder::encode_string_array(
            &[String::from("one"), String::from("two")],
            ByteOrder::Little,
        )
        .unwrap();

        assert_eq!(
            ValueCodec::decode_body_string_array(&body, ByteOrder::Little, 1),
            Err(BodyError::LimitExceeded)
        );
    }
}
