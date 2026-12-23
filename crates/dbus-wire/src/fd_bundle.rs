use std::os::fd::OwnedFd;

#[derive(Debug)]
pub struct FdBundle {
    byte_offset: u64,
    descriptors: Vec<OwnedFd>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FdAssociationError {
    OutsideFrame,
    TooManyDescriptors,
    CountMismatch { expected: u32, received: usize },
}

impl FdBundle {
    pub fn new(byte_offset: u64, descriptors: Vec<OwnedFd>) -> Self {
        Self {
            byte_offset,
            descriptors,
        }
    }

    pub fn byte_offset(&self) -> u64 {
        self.byte_offset
    }

    pub fn len(&self) -> usize {
        self.descriptors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.descriptors.is_empty()
    }

    pub fn belongs_to(&self, frame_start: u64, frame_len: usize) -> bool {
        let Some(frame_end) = frame_start.checked_add(frame_len as u64) else {
            return false;
        };
        self.byte_offset >= frame_start && self.byte_offset < frame_end
    }

    pub fn into_descriptors(self) -> Vec<OwnedFd> {
        self.descriptors
    }
}

#[derive(Debug)]
pub struct FrameFdSet {
    frame_start: u64,
    frame_len: usize,
    maximum: usize,
    descriptors: Vec<OwnedFd>,
}

impl FrameFdSet {
    pub fn new(frame_start: u64, frame_len: usize, maximum: usize) -> Self {
        Self {
            frame_start,
            frame_len,
            maximum,
            descriptors: Vec::new(),
        }
    }

    pub fn attach(&mut self, bundle: FdBundle) -> Result<(), FdAssociationError> {
        if !bundle.belongs_to(self.frame_start, self.frame_len) {
            return Err(FdAssociationError::OutsideFrame);
        }
        let new_len = self
            .descriptors
            .len()
            .checked_add(bundle.len())
            .ok_or(FdAssociationError::TooManyDescriptors)?;
        if new_len > self.maximum {
            return Err(FdAssociationError::TooManyDescriptors);
        }
        self.descriptors.extend(bundle.into_descriptors());
        Ok(())
    }

    pub fn validate_count(self, expected: u32) -> Result<Vec<OwnedFd>, FdAssociationError> {
        if self.descriptors.len() != expected as usize {
            return Err(FdAssociationError::CountMismatch {
                expected,
                received: self.descriptors.len(),
            });
        }
        Ok(self.descriptors)
    }
}
