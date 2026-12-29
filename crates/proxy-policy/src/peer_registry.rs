use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};

use dbus_wire::Header;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PeerKey {
    backend: String,
    unique_name: String,
}

#[derive(Default)]
struct PeerRegistryState {
    next_token: u64,
    peers: HashMap<PeerKey, u64>,
}

#[derive(Clone, Default)]
pub struct PeerRegistry {
    inner: Arc<Mutex<PeerRegistryState>>,
}

pub struct PeerLease {
    inner: Weak<Mutex<PeerRegistryState>>,
    key: PeerKey,
    token: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerRegistryError {
    InvalidBackend,
    InvalidUniqueName,
    DuplicateRegistration,
    TokenExhausted,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        backend: impl Into<String>,
        unique_name: impl Into<String>,
    ) -> Result<PeerLease, PeerRegistryError> {
        let backend = backend.into();
        let unique_name = unique_name.into();
        if backend.is_empty() {
            return Err(PeerRegistryError::InvalidBackend);
        }
        if !Header::is_valid_unique_name(&unique_name) {
            return Err(PeerRegistryError::InvalidUniqueName);
        }
        let key = PeerKey {
            backend,
            unique_name,
        };
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if state.peers.contains_key(&key) {
            return Err(PeerRegistryError::DuplicateRegistration);
        }
        let token = state
            .next_token
            .checked_add(1)
            .ok_or(PeerRegistryError::TokenExhausted)?;
        state.next_token = token;
        state.peers.insert(key.clone(), token);
        Ok(PeerLease {
            inner: Arc::downgrade(&self.inner),
            key,
            token,
        })
    }

    pub fn contains(&self, backend: &str, unique_name: &str) -> bool {
        let key = PeerKey {
            backend: backend.to_owned(),
            unique_name: unique_name.to_owned(),
        };
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .peers
            .contains_key(&key)
    }

    pub fn remove_disconnected(&self, backend: &str, unique_name: &str) -> bool {
        let key = PeerKey {
            backend: backend.to_owned(),
            unique_name: unique_name.to_owned(),
        };
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .peers
            .remove(&key)
            .is_some()
    }
}

impl Drop for PeerLease {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut state = inner.lock().unwrap_or_else(|error| error.into_inner());
        if state.peers.get(&self.key) == Some(&self.token) {
            state.peers.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerRegistry, PeerRegistryError};

    #[test]
    fn registration_is_scoped_to_backend_and_removed_by_lease() {
        let registry = PeerRegistry::new();
        let lease = registry.register("host", ":1.7").unwrap();
        assert!(registry.contains("host", ":1.7"));
        assert!(!registry.contains("container", ":1.7"));
        drop(lease);
        assert!(!registry.contains("host", ":1.7"));
    }

    #[test]
    fn old_lease_does_not_remove_a_later_registration() {
        let registry = PeerRegistry::new();
        let old_lease = registry.register("host", ":1.7").unwrap();
        assert!(registry.remove_disconnected("host", ":1.7"));
        let new_lease = registry.register("host", ":1.7").unwrap();
        drop(old_lease);
        assert!(registry.contains("host", ":1.7"));
        drop(new_lease);
        assert!(!registry.contains("host", ":1.7"));
    }

    #[test]
    fn registration_requires_unique_name_and_rejects_duplicates() {
        let registry = PeerRegistry::new();
        assert_eq!(
            registry.register("host", "org.example.Service").err(),
            Some(PeerRegistryError::InvalidUniqueName)
        );
        let _lease = registry.register("host", ":1.7").unwrap();
        assert_eq!(
            registry.register("host", ":1.7").err(),
            Some(PeerRegistryError::DuplicateRegistration)
        );
    }
}
