use std::collections::HashMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SerialMapError {
    InvalidLimit,
    ZeroClientSerial,
    DuplicateClientSerial,
    AtCapacity,
    Exhausted,
    UnknownBackendSerial,
}

#[derive(Clone, Debug)]
pub struct SerialMap {
    client_to_backend: HashMap<u32, u32>,
    backend_to_client: HashMap<u32, u32>,
    next_backend_serial: u32,
    maximum_pending: usize,
}

impl SerialMap {
    pub fn new(maximum_pending: usize) -> Result<Self, SerialMapError> {
        if maximum_pending == 0 {
            return Err(SerialMapError::InvalidLimit);
        }
        Ok(Self {
            client_to_backend: HashMap::new(),
            backend_to_client: HashMap::new(),
            next_backend_serial: 1,
            maximum_pending,
        })
    }

    pub fn allocate(&mut self, client_serial: u32) -> Result<u32, SerialMapError> {
        if client_serial == 0 {
            return Err(SerialMapError::ZeroClientSerial);
        }
        if self.client_to_backend.contains_key(&client_serial) {
            return Err(SerialMapError::DuplicateClientSerial);
        }
        if self.client_to_backend.len() >= self.maximum_pending {
            return Err(SerialMapError::AtCapacity);
        }
        let backend_serial = self.next_unused_serial()?;
        self.client_to_backend.insert(client_serial, backend_serial);
        self.backend_to_client.insert(backend_serial, client_serial);
        self.next_backend_serial = next_serial(backend_serial);
        Ok(backend_serial)
    }

    pub fn allocate_transient_serial(&mut self) -> Result<u32, SerialMapError> {
        let serial = self.next_unused_serial()?;
        self.next_backend_serial = next_serial(serial);
        Ok(serial)
    }

    pub fn client_serial(&self, backend_serial: u32) -> Option<u32> {
        self.backend_to_client.get(&backend_serial).copied()
    }

    pub fn backend_serial(&self, client_serial: u32) -> Option<u32> {
        self.client_to_backend.get(&client_serial).copied()
    }

    pub fn complete(&mut self, backend_serial: u32) -> Result<u32, SerialMapError> {
        let client_serial = self
            .backend_to_client
            .remove(&backend_serial)
            .ok_or(SerialMapError::UnknownBackendSerial)?;
        self.client_to_backend.remove(&client_serial);
        Ok(client_serial)
    }

    pub fn abandon(&mut self, backend_serial: u32) -> Option<u32> {
        let client_serial = self.backend_to_client.remove(&backend_serial)?;
        self.client_to_backend.remove(&client_serial);
        Some(client_serial)
    }

    pub fn pending_len(&self) -> usize {
        self.backend_to_client.len()
    }

    fn next_unused_serial(&self) -> Result<u32, SerialMapError> {
        let mut candidate = self.next_backend_serial.max(1);
        for _ in 0..=self.backend_to_client.len() {
            if !self.backend_to_client.contains_key(&candidate) {
                return Ok(candidate);
            }
            candidate = next_serial(candidate);
        }
        Err(SerialMapError::Exhausted)
    }
}

fn next_serial(serial: u32) -> u32 {
    if serial == u32::MAX { 1 } else { serial + 1 }
}
