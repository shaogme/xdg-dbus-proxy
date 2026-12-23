use super::ValueError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireType {
    Byte,
    Boolean,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Int64,
    Uint64,
    Double,
    String,
    ObjectPath,
    Signature,
    UnixFd,
    Array(Box<WireType>),
    Struct(Vec<WireType>),
    DictEntry(Box<WireType>, Box<WireType>),
    Variant,
}

pub(super) struct SignatureParser<'a> {
    bytes: &'a [u8],
    position: usize,
}

pub(super) struct SignatureTools;

impl<'a> SignatureParser<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(super) fn is_done(&self) -> bool {
        self.position == self.bytes.len()
    }

    pub(super) fn parse_type(
        &mut self,
        array_depth: usize,
        struct_depth: usize,
        container_depth: usize,
        dictionary_allowed: bool,
    ) -> Result<WireType, ValueError> {
        if container_depth > 64 {
            return Err(ValueError::InvalidType);
        }
        let byte = *self
            .bytes
            .get(self.position)
            .ok_or(ValueError::InvalidType)?;
        self.position += 1;
        match byte {
            b'y' => Ok(WireType::Byte),
            b'b' => Ok(WireType::Boolean),
            b'n' => Ok(WireType::Int16),
            b'q' => Ok(WireType::Uint16),
            b'i' => Ok(WireType::Int32),
            b'u' => Ok(WireType::Uint32),
            b'x' => Ok(WireType::Int64),
            b't' => Ok(WireType::Uint64),
            b'd' => Ok(WireType::Double),
            b's' => Ok(WireType::String),
            b'o' => Ok(WireType::ObjectPath),
            b'g' => Ok(WireType::Signature),
            b'h' => Ok(WireType::UnixFd),
            b'v' => Ok(WireType::Variant),
            b'a' => {
                if array_depth == 32 {
                    return Err(ValueError::InvalidType);
                }
                let element =
                    self.parse_type(array_depth + 1, struct_depth, container_depth + 1, true)?;
                Ok(WireType::Array(Box::new(element)))
            }
            b'(' => {
                if struct_depth == 32 {
                    return Err(ValueError::InvalidType);
                }
                let mut fields = Vec::new();
                while self.bytes.get(self.position) != Some(&b')') {
                    if self.position >= self.bytes.len() {
                        return Err(ValueError::InvalidType);
                    }
                    fields.push(self.parse_type(
                        array_depth,
                        struct_depth + 1,
                        container_depth + 1,
                        false,
                    )?);
                }
                self.position += 1;
                if fields.is_empty() {
                    return Err(ValueError::InvalidType);
                }
                Ok(WireType::Struct(fields))
            }
            b'{' if dictionary_allowed => {
                let key = self.parse_type(array_depth, struct_depth, container_depth + 1, false)?;
                if !matches!(
                    key,
                    WireType::Byte
                        | WireType::Boolean
                        | WireType::Int16
                        | WireType::Uint16
                        | WireType::Int32
                        | WireType::Uint32
                        | WireType::Int64
                        | WireType::Uint64
                        | WireType::String
                        | WireType::ObjectPath
                        | WireType::Signature
                        | WireType::UnixFd
                ) {
                    return Err(ValueError::InvalidType);
                }
                let value =
                    self.parse_type(array_depth, struct_depth, container_depth + 1, false)?;
                if self.bytes.get(self.position) != Some(&b'}') {
                    return Err(ValueError::InvalidType);
                }
                self.position += 1;
                Ok(WireType::DictEntry(Box::new(key), Box::new(value)))
            }
            _ => Err(ValueError::InvalidType),
        }
    }
}

impl SignatureTools {
    pub(super) fn valid_signature(bytes: &str) -> bool {
        if bytes.len() > 255 {
            return false;
        }
        let mut parser = SignatureParser::new(bytes.as_bytes());
        while !parser.is_done() {
            if parser.parse_type(0, 0, 0, false).is_err() {
                return false;
            }
        }
        true
    }

    pub(super) fn type_alignment(value_type: &WireType) -> usize {
        match value_type {
            WireType::Byte | WireType::Signature | WireType::Variant => 1,
            WireType::Int16 | WireType::Uint16 => 2,
            WireType::Boolean
            | WireType::Int32
            | WireType::Uint32
            | WireType::String
            | WireType::ObjectPath
            | WireType::UnixFd
            | WireType::Array(_) => 4,
            WireType::Int64
            | WireType::Uint64
            | WireType::Double
            | WireType::Struct(_)
            | WireType::DictEntry(_, _) => 8,
        }
    }
}
