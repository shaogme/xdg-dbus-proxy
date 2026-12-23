use crate::{
    ByteOrder, MessageBuildError, MessageBuilder,
    header::{Header, HeaderError, MAX_MESSAGE_BYTES},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrameError {
    Header(HeaderError),
    Build(MessageBuildError),
    LengthMismatch { expected: usize, actual: usize },
    BufferLimit,
}

const MAX_FRAME_INPUT_BATCH_BYTES: usize = 16 * 1024;

impl From<MessageBuildError> for FrameError {
    fn from(error: MessageBuildError) -> Self {
        Self::Build(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    bytes: Vec<u8>,
    header: Header,
    maximum: usize,
}

impl Frame {
    pub fn parse(bytes: Vec<u8>, maximum: usize) -> Result<Self, FrameError> {
        let maximum = maximum.min(MAX_MESSAGE_BYTES);
        let header = Header::parse(&bytes, maximum).map_err(FrameError::Header)?;
        let expected = header.total_len();
        if bytes.len() != expected {
            return Err(FrameError::LengthMismatch {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            bytes,
            header,
            maximum,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn rewrite_serial(&self, serial: u32) -> Result<Self, FrameError> {
        let mut bytes = self.bytes.clone();
        write_u32(&mut bytes[8..12], serial, self.header.byte_order());
        Self::parse(bytes, self.maximum)
    }

    pub fn rewrite_reply_serial(&self, serial: u32) -> Result<Self, FrameError> {
        let offset = self
            .header
            .reply_serial_offset(&self.bytes)
            .map_err(FrameError::Header)?
            .ok_or(FrameError::Header(HeaderError::MissingRequiredField))?;
        let mut bytes = self.bytes.clone();
        write_u32(
            &mut bytes[offset..offset + 4],
            serial,
            self.header.byte_order(),
        );
        Self::parse(bytes, self.maximum)
    }

    pub fn rewrite_destination(&self, destination: Option<String>) -> Result<Self, FrameError> {
        self.rebuild(
            MessageBuilder::from_header(&self.header, &self.bytes[self.header.header_len()..])?
                .replace_destination(destination),
        )
    }

    pub fn rewrite_sender(&self, sender: Option<String>) -> Result<Self, FrameError> {
        self.rebuild(
            MessageBuilder::from_header(&self.header, &self.bytes[self.header.header_len()..])?
                .replace_sender(sender),
        )
    }

    pub fn rewrite_body(&self, body: Vec<u8>) -> Result<Self, FrameError> {
        self.rebuild(
            MessageBuilder::from_header(&self.header, &self.bytes[self.header.header_len()..])?
                .body(body),
        )
    }

    fn rebuild(&self, builder: MessageBuilder) -> Result<Self, FrameError> {
        let bytes = builder
            .build_with_maximum(self.maximum)
            .map_err(FrameError::Build)?;
        Self::parse(bytes, self.maximum)
    }
}

fn write_u32(bytes: &mut [u8], value: u32, order: ByteOrder) {
    let encoded = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    bytes.copy_from_slice(&encoded);
}

pub struct FrameDecoder {
    buffer: Vec<u8>,
    maximum: usize,
}

impl FrameDecoder {
    pub fn new(maximum: usize) -> Result<Self, FrameError> {
        if maximum == 0 || maximum > MAX_MESSAGE_BYTES {
            return Err(FrameError::BufferLimit);
        }
        Ok(Self {
            buffer: Vec::new(),
            maximum,
        })
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        let limit = self
            .maximum
            .checked_add(MAX_FRAME_INPUT_BATCH_BYTES)
            .ok_or(FrameError::BufferLimit)?;
        if self
            .buffer
            .len()
            .checked_add(bytes.len())
            .filter(|size| *size <= limit)
            .is_none()
        {
            return Err(FrameError::BufferLimit);
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        if self.buffer.len() < 16 {
            return Ok(None);
        }
        let total = Header::expected_total_len(&self.buffer[..16], self.maximum)
            .map_err(FrameError::Header)?;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let bytes = self.buffer.drain(..total).collect();
        Frame::parse(bytes, self.maximum).map(Some)
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    pub fn bytes_until_frame_complete(&self) -> Result<usize, FrameError> {
        if self.buffer.len() < 16 {
            return Ok(16 - self.buffer.len());
        }
        let total = Header::expected_total_len(&self.buffer[..16], self.maximum)
            .map_err(FrameError::Header)?;
        Ok(total.saturating_sub(self.buffer.len()))
    }
}

#[cfg(test)]
mod tests {
    use crate::{ByteOrder, FrameError, HeaderError, MessageBuilder, MessageKind};

    use super::{Frame, FrameDecoder};

    const MAX_ARRAY_BYTES: usize = 67_108_864;

    #[test]
    fn decoder_reports_read_sizes_that_stop_at_the_current_frame_boundary() {
        let frame = MessageBuilder::new(MessageKind::Signal, 1, ByteOrder::Little)
            .path("/org/example/Test")
            .interface("org.example.Test")
            .member("Frame")
            .build()
            .unwrap();
        let mut decoder = FrameDecoder::new(1024).unwrap();

        assert_eq!(decoder.bytes_until_frame_complete().unwrap(), 16);
        decoder.push(&frame[..16]).unwrap();
        assert_eq!(
            decoder.bytes_until_frame_complete().unwrap(),
            frame.len() - 16
        );
        decoder.push(&frame[16..]).unwrap();
        assert_eq!(decoder.bytes_until_frame_complete().unwrap(), 0);
        assert!(decoder.next_frame().unwrap().is_some());
    }

    #[test]
    fn frame_parse_rejects_an_oversized_array_without_decoding_its_elements() {
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/example")
            .member("Call")
            .signature("ay")
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();
        let frame = Frame::parse(bytes.clone(), 134_217_728).unwrap();
        let body_start = frame.header().header_len();
        let body_len = MAX_ARRAY_BYTES + 5;
        bytes.resize(body_start + body_len, 0);
        bytes[4..8].copy_from_slice(&u32::try_from(body_len).unwrap().to_le_bytes());
        bytes[body_start..body_start + 4]
            .copy_from_slice(&u32::try_from(MAX_ARRAY_BYTES + 1).unwrap().to_le_bytes());

        assert_eq!(
            Frame::parse(bytes, 134_217_728),
            Err(FrameError::Header(HeaderError::ArrayTooLarge))
        );
    }

    #[test]
    fn frame_parse_checks_arrays_inside_variants() {
        let mut bytes = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/example")
            .member("Call")
            .signature("v")
            .body(vec![2, b'a', b'y', 0, 0, 0, 0, 0])
            .build()
            .unwrap();
        let frame = Frame::parse(bytes.clone(), 1024).unwrap();
        let body_start = frame.header().header_len();
        bytes[body_start + 4..body_start + 8]
            .copy_from_slice(&u32::try_from(MAX_ARRAY_BYTES + 1).unwrap().to_le_bytes());

        assert_eq!(
            Frame::parse(bytes, 1024),
            Err(FrameError::Header(HeaderError::ArrayTooLarge))
        );
    }

    #[test]
    fn frame_parse_rejects_array_values_without_a_complete_length_prefix() {
        let valid_frame = MessageBuilder::new(MessageKind::MethodCall, 1, ByteOrder::Little)
            .path("/org/example")
            .member("Call")
            .signature("ay")
            .body(vec![0, 0, 0, 0])
            .build()
            .unwrap();
        let body_start = Frame::parse(valid_frame.clone(), 1024)
            .unwrap()
            .header()
            .header_len();

        for body_len in 0..4 {
            let mut bytes = valid_frame.clone();
            bytes.truncate(body_start + body_len);
            bytes[4..8].copy_from_slice(&(body_len as u32).to_le_bytes());

            assert_eq!(
                Frame::parse(bytes, 1024),
                Err(FrameError::Header(HeaderError::NeedMore)),
                "body length {body_len}"
            );
        }
    }

    #[test]
    fn decoder_accepts_a_read_batch_with_many_small_frames() {
        let mut batch = Vec::new();
        for serial in 1..=200 {
            batch.extend(
                MessageBuilder::new(MessageKind::Signal, serial, ByteOrder::Little)
                    .path("/org/example")
                    .interface("org.example.Signal")
                    .member("Changed")
                    .build()
                    .unwrap(),
            );
        }
        assert!(batch.len() > 8 * 1024);

        let mut decoder = FrameDecoder::new(4096).unwrap();
        decoder.push(&batch).unwrap();
        let mut decoded = 0;
        while decoder.next_frame().unwrap().is_some() {
            decoded += 1;
        }

        assert_eq!(decoded, 200);
        assert_eq!(decoder.buffered_len(), 0);
    }
}
