use std::{
    collections::{BTreeMap, HashMap, HashSet},
    mem::take,
    sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard},
};

use dbus_wire::Header;

const MAX_PENDING_PROCESS_ID_QUERIES: usize = 64;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NameOwnerChange {
    name: String,
    old_owner: Option<String>,
    new_owner: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerTrackerError {
    InvalidLimit,
    InvalidName,
    TooManyNames,
    TooManyPendingChanges,
    SnapshotAlreadyPending,
    NoSnapshotPending,
    InconsistentChange,
}

#[derive(Clone, Debug)]
pub struct OwnerTracker {
    owners: BTreeMap<String, String>,
    process_ids: HashMap<String, u32>,
    pending_process_id_queries: HashSet<String>,
    pending_changes: Vec<NameOwnerChange>,
    pending_change_index: HashSet<NameOwnerChange>,
    pending_owner_states: HashMap<String, Option<String>>,
    maximum_names: usize,
    maximum_pending_changes: usize,
    snapshot_pending: bool,
    snapshot_complete: bool,
}

#[derive(Default)]
struct SharedOwnerLifecycle {
    active_sessions: usize,
    initialized: bool,
    snapshot_claimed: bool,
    external_monitor: bool,
}

struct SharedOwnerTrackerInner {
    tracker: RwLock<OwnerTracker>,
    lifecycle: Mutex<SharedOwnerLifecycle>,
}

#[derive(Clone)]
pub struct SharedOwnerTracker {
    inner: Arc<SharedOwnerTrackerInner>,
}

pub struct SharedOwnerLease {
    inner: Arc<SharedOwnerTrackerInner>,
}

impl NameOwnerChange {
    pub fn new(
        name: impl Into<String>,
        old_owner: Option<String>,
        new_owner: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            old_owner: old_owner.filter(|owner| !owner.is_empty()),
            new_owner: new_owner.filter(|owner| !owner.is_empty()),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn old_owner(&self) -> Option<&str> {
        self.old_owner.as_deref()
    }

    pub fn new_owner(&self) -> Option<&str> {
        self.new_owner.as_deref()
    }
}

impl OwnerTracker {
    pub fn new(maximum_names: usize) -> Result<Self, OwnerTrackerError> {
        if maximum_names == 0 {
            return Err(OwnerTrackerError::InvalidLimit);
        }
        Ok(Self {
            owners: BTreeMap::new(),
            process_ids: HashMap::new(),
            pending_process_id_queries: HashSet::new(),
            pending_changes: Vec::new(),
            pending_change_index: HashSet::new(),
            pending_owner_states: HashMap::new(),
            maximum_names,
            maximum_pending_changes: maximum_names.saturating_mul(4).max(maximum_names),
            snapshot_pending: false,
            snapshot_complete: true,
        })
    }

    pub fn begin_snapshot(&mut self) -> Result<(), OwnerTrackerError> {
        if self.snapshot_pending {
            return Err(OwnerTrackerError::SnapshotAlreadyPending);
        }
        self.pending_changes.clear();
        self.pending_change_index.clear();
        self.pending_owner_states.clear();
        self.pending_process_id_queries.clear();
        self.snapshot_pending = true;
        self.snapshot_complete = false;
        Ok(())
    }

    pub fn apply_snapshot(
        &mut self,
        snapshot: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), OwnerTrackerError> {
        if !self.snapshot_pending {
            return Err(OwnerTrackerError::NoSnapshotPending);
        }
        let mut owners = BTreeMap::new();
        for (name, owner) in snapshot {
            if !valid_bus_name(&name) || (!owner.is_empty() && !valid_unique_name(&owner)) {
                self.pending_changes.clear();
                self.pending_change_index.clear();
                self.pending_owner_states.clear();
                self.snapshot_pending = false;
                return Err(OwnerTrackerError::InvalidName);
            }
            if !owner.is_empty() {
                owners.insert(name, owner);
                if owners.len() > self.maximum_names {
                    self.pending_changes.clear();
                    self.pending_change_index.clear();
                    self.pending_owner_states.clear();
                    self.snapshot_pending = false;
                    return Err(OwnerTrackerError::TooManyNames);
                }
            }
        }
        let mut changes_by_name = BTreeMap::<String, Vec<NameOwnerChange>>::new();
        self.pending_change_index.clear();
        self.pending_owner_states.clear();
        for change in take(&mut self.pending_changes) {
            changes_by_name
                .entry(change.name.clone())
                .or_default()
                .push(change);
        }
        for (name, changes) in changes_by_name {
            let mut states = Vec::with_capacity(changes.len() + 1);
            states.push(changes[0].old_owner.clone());
            for change in &changes {
                if states.last() != Some(&change.old_owner) {
                    self.snapshot_pending = false;
                    return Err(OwnerTrackerError::InconsistentChange);
                }
                states.push(change.new_owner.clone());
            }
            let snapshot_owner = owners.get(&name).cloned();
            let Some(snapshot_state) = states.iter().rposition(|state| *state == snapshot_owner)
            else {
                self.snapshot_pending = false;
                return Err(OwnerTrackerError::InconsistentChange);
            };
            for change in changes.into_iter().skip(snapshot_state) {
                if owners.get(&name) != change.old_owner.as_ref() {
                    self.snapshot_pending = false;
                    return Err(OwnerTrackerError::InconsistentChange);
                }
                apply_change_to(&mut owners, change);
                if owners.len() > self.maximum_names {
                    self.snapshot_pending = false;
                    return Err(OwnerTrackerError::TooManyNames);
                }
            }
        }
        self.owners = owners;
        self.process_ids
            .retain(|owner, _| self.owners.values().any(|current| current == owner));
        self.pending_process_id_queries.clear();
        self.snapshot_pending = false;
        self.snapshot_complete = true;
        Ok(())
    }

    pub fn apply_snapshot_with_process_ids(
        &mut self,
        snapshot: impl IntoIterator<Item = (String, String)>,
        process_ids: impl IntoIterator<Item = (String, u32)>,
    ) -> Result<(), OwnerTrackerError> {
        self.apply_snapshot(snapshot)?;
        for (owner, process_id) in process_ids {
            self.record_process_id(owner, process_id);
        }
        Ok(())
    }

    pub fn apply_change(&mut self, change: NameOwnerChange) -> Result<(), OwnerTrackerError> {
        if !is_valid_change(&change) {
            return Err(OwnerTrackerError::InvalidName);
        }
        if self.snapshot_pending {
            if let Some(current_owner) = self.pending_owner_states.get(&change.name)
                && current_owner != &change.old_owner
                && (current_owner == &change.new_owner
                    || self.pending_change_index.contains(&change))
            {
                return Ok(());
            }
            if self.pending_changes.len() >= self.maximum_pending_changes {
                self.pending_changes.clear();
                self.pending_change_index.clear();
                self.pending_owner_states.clear();
                self.snapshot_pending = false;
                return Err(OwnerTrackerError::TooManyPendingChanges);
            }
            self.pending_change_index.insert(change.clone());
            self.pending_owner_states
                .insert(change.name.clone(), change.new_owner.clone());
            self.pending_changes.push(change);
            return Ok(());
        }
        let current_owner = self.owners.get(&change.name);
        if current_owner != change.old_owner.as_ref() {
            if current_owner == change.new_owner.as_ref() {
                return Ok(());
            }
            return Err(OwnerTrackerError::InconsistentChange);
        }
        let adds_name = change
            .new_owner
            .as_ref()
            .is_some_and(|owner| !owner.is_empty())
            && !self.owners.contains_key(&change.name);
        if adds_name && self.owners.len() >= self.maximum_names {
            return Err(OwnerTrackerError::TooManyNames);
        }
        apply_change_to(&mut self.owners, change);
        self.process_ids
            .retain(|owner, _| self.owners.values().any(|current| current == owner));
        self.pending_process_id_queries
            .retain(|owner| self.owners.values().any(|current| current == owner));
        Ok(())
    }

    pub fn observe_change(&mut self, change: NameOwnerChange) -> Result<(), OwnerTrackerError> {
        self.apply_change(change)
    }

    pub fn owner_of(&self, name: &str) -> Option<&str> {
        self.owners.get(name).map(String::as_str)
    }

    pub fn snapshot_complete(&self) -> bool {
        self.snapshot_complete && !self.snapshot_pending
    }

    pub fn process_id_for_name(&self, name: &str) -> Option<u32> {
        if self.snapshot_pending {
            return None;
        }
        self.owner_of(name)
            .and_then(|owner| self.process_ids.get(owner).copied())
    }

    pub fn process_id_of_owner(&self, owner: &str) -> Option<u32> {
        if self.snapshot_pending {
            return None;
        }
        self.process_ids.get(owner).copied()
    }

    pub fn begin_process_id_query(&mut self, owner: impl Into<String>) -> bool {
        let owner = owner.into();
        if self.snapshot_pending
            || !valid_unique_name(&owner)
            || !self.owners.values().any(|current| current == &owner)
            || self.process_ids.contains_key(&owner)
            || self.pending_process_id_queries.len() >= MAX_PENDING_PROCESS_ID_QUERIES
        {
            return false;
        }
        self.pending_process_id_queries.insert(owner)
    }

    pub fn process_id_query_pending(&self, owner: &str) -> bool {
        self.pending_process_id_queries.contains(owner)
    }

    pub fn finish_process_id_query(&mut self, owner: &str, process_id: Option<u32>) -> bool {
        let was_pending = self.pending_process_id_queries.remove(owner);
        if !was_pending {
            return false;
        }
        if self.snapshot_pending
            || process_id.is_none_or(|process_id| process_id == 0)
            || !self.owners.values().any(|current| current == owner)
        {
            return false;
        }
        let Some(process_id) = process_id else {
            return false;
        };
        self.process_ids.insert(owner.to_owned(), process_id);
        true
    }

    pub fn record_process_id(&mut self, owner: impl Into<String>, process_id: u32) -> bool {
        let owner = owner.into();
        if self.snapshot_pending
            || process_id == 0
            || !valid_unique_name(&owner)
            || !self.owners.values().any(|current| current == &owner)
        {
            return false;
        }
        self.process_ids.insert(owner, process_id);
        true
    }

    pub fn names_owned_by(&self, owner: &str) -> impl Iterator<Item = &str> {
        self.owners.iter().filter_map(move |(name, current_owner)| {
            (current_owner == owner).then_some(name.as_str())
        })
    }

    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.owners
            .iter()
            .map(|(name, owner)| (name.as_str(), owner.as_str()))
    }

    pub fn reset(&mut self) {
        self.owners.clear();
        self.process_ids.clear();
        self.pending_process_id_queries.clear();
        self.pending_changes.clear();
        self.pending_change_index.clear();
        self.pending_owner_states.clear();
        self.pending_process_id_queries.clear();
        self.snapshot_pending = false;
        self.snapshot_complete = true;
    }

    pub fn abort_snapshot(&mut self) {
        self.owners.clear();
        self.process_ids.clear();
        self.pending_changes.clear();
        self.pending_change_index.clear();
        self.pending_owner_states.clear();
        self.snapshot_pending = false;
        self.snapshot_complete = false;
    }
}

impl SharedOwnerTracker {
    pub fn new(maximum_names: usize) -> Result<Self, OwnerTrackerError> {
        Ok(Self {
            inner: Arc::new(SharedOwnerTrackerInner {
                tracker: RwLock::new(OwnerTracker::new(maximum_names)?),
                lifecycle: Mutex::new(SharedOwnerLifecycle::default()),
            }),
        })
    }

    pub fn attach_session(&self) -> SharedOwnerLease {
        let mut lifecycle = self
            .inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if lifecycle.active_sessions == 0 {
            self.inner
                .tracker
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .reset();
            lifecycle.initialized = false;
            lifecycle.snapshot_claimed = false;
            lifecycle.external_monitor = false;
        }
        lifecycle.active_sessions = lifecycle.active_sessions.saturating_add(1);
        SharedOwnerLease {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn attach_monitor(&self) -> SharedOwnerLease {
        let mut lifecycle = self
            .inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if lifecycle.active_sessions == 0 {
            self.inner
                .tracker
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .reset();
            lifecycle.initialized = false;
            lifecycle.snapshot_claimed = false;
        }
        lifecycle.active_sessions = lifecycle.active_sessions.saturating_add(1);
        lifecycle.external_monitor = true;
        SharedOwnerLease {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn read(&self) -> RwLockReadGuard<'_, OwnerTracker> {
        self.inner
            .tracker
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn claim_snapshot(&self) -> bool {
        let mut lifecycle = self
            .inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if lifecycle.initialized || lifecycle.snapshot_claimed {
            false
        } else {
            lifecycle.snapshot_claimed = true;
            true
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .initialized
    }

    pub fn is_externally_monitored(&self) -> bool {
        self.inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .external_monitor
    }

    pub fn begin_snapshot(&self) -> Result<(), OwnerTrackerError> {
        self.inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_snapshot()
    }

    pub fn apply_snapshot(
        &self,
        snapshot: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), OwnerTrackerError> {
        self.inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .apply_snapshot(snapshot)
    }

    pub fn apply_snapshot_with_process_ids(
        &self,
        snapshot: impl IntoIterator<Item = (String, String)>,
        process_ids: impl IntoIterator<Item = (String, u32)>,
    ) -> Result<(), OwnerTrackerError> {
        self.inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .apply_snapshot_with_process_ids(snapshot, process_ids)
    }

    pub fn observe_change(&self, change: NameOwnerChange) -> Result<(), OwnerTrackerError> {
        self.observe_change_status(change).map(|_| ())
    }

    /// Returns whether this change advanced a complete owner state.
    pub fn observe_change_status(
        &self,
        change: NameOwnerChange,
    ) -> Result<bool, OwnerTrackerError> {
        let mut tracker = self
            .inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let snapshot_pending = tracker.snapshot_pending;
        let is_current_transition = !snapshot_pending
            && tracker.owners.get(&change.name) == change.old_owner.as_ref()
            && change.old_owner != change.new_owner;
        match tracker.observe_change(change) {
            // Separate subscriptions can deliver an older transition after another session advanced the shared state.
            Err(OwnerTrackerError::InconsistentChange) if !tracker.snapshot_pending => Ok(false),
            Ok(()) => Ok(is_current_transition),
            Err(error) => Err(error),
        }
    }

    pub fn begin_process_id_query(&self, owner: impl Into<String>) -> bool {
        self.inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_process_id_query(owner)
    }

    pub fn finish_process_id_query(&self, owner: &str, process_id: Option<u32>) -> bool {
        self.inner
            .tracker
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .finish_process_id_query(owner, process_id)
    }

    pub fn finish_snapshot(&self, successful: bool) {
        let mut lifecycle = self
            .inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        lifecycle.snapshot_claimed = false;
        lifecycle.initialized = successful;
        if !successful {
            self.inner
                .tracker
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .abort_snapshot();
        }
    }
}

impl Drop for SharedOwnerLease {
    fn drop(&mut self) {
        let mut lifecycle = self
            .inner
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        lifecycle.active_sessions = lifecycle.active_sessions.saturating_sub(1);
        if lifecycle.active_sessions == 0 {
            self.inner
                .tracker
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .reset();
            lifecycle.initialized = false;
            lifecycle.snapshot_claimed = false;
            lifecycle.external_monitor = false;
        }
    }
}

fn apply_change_to(owners: &mut BTreeMap<String, String>, change: NameOwnerChange) {
    if owners.get(&change.name) == change.old_owner.as_ref() {
        if let Some(new_owner) = change.new_owner.filter(|owner| !owner.is_empty()) {
            owners.insert(change.name, new_owner);
        } else {
            owners.remove(&change.name);
        }
    }
}

fn is_valid_change(change: &NameOwnerChange) -> bool {
    valid_bus_name(&change.name)
        && change.old_owner.as_deref().is_none_or(valid_unique_name)
        && change.new_owner.as_deref().is_none_or(valid_unique_name)
}

fn valid_bus_name(name: &str) -> bool {
    Header::is_valid_bus_name(name)
}

fn valid_unique_name(name: &str) -> bool {
    Header::is_valid_unique_name(name)
}

#[cfg(test)]
mod tests {
    use super::{NameOwnerChange, OwnerTracker, SharedOwnerTracker};

    #[test]
    fn snapshot_completeness_clears_during_pending_and_failed_snapshots() {
        let mut owners = OwnerTracker::new(8).unwrap();
        assert!(owners.snapshot_complete());
        owners.begin_snapshot().unwrap();
        assert!(!owners.snapshot_complete());
        owners
            .apply_snapshot([(String::from("org.example.Service"), String::from(":1.8"))])
            .unwrap();
        assert!(owners.snapshot_complete());

        owners.begin_snapshot().unwrap();
        owners.abort_snapshot();
        assert!(!owners.snapshot_complete());
        assert_eq!(owners.owner_of("org.example.Service"), None);
    }

    #[test]
    fn shared_owner_changes_report_only_current_state_transitions() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners.apply_snapshot([]).unwrap();
        owners.finish_snapshot(true);

        assert!(
            !owners
                .observe_change_status(NameOwnerChange::new(
                    ":1.8",
                    Some(String::from(":1.8")),
                    None,
                ))
                .unwrap()
        );
        assert!(
            owners
                .observe_change_status(NameOwnerChange::new(
                    ":1.8",
                    None,
                    Some(String::from(":1.8")),
                ))
                .unwrap()
        );
        assert!(
            !owners
                .observe_change_status(NameOwnerChange::new(
                    ":1.8",
                    None,
                    Some(String::from(":1.8")),
                ))
                .unwrap()
        );
        assert!(
            owners
                .observe_change_status(NameOwnerChange::new(
                    ":1.8",
                    Some(String::from(":1.8")),
                    None,
                ))
                .unwrap()
        );
    }

    #[test]
    fn sessions_share_one_snapshot_and_owner_state_until_the_last_session_closes() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        let first = owners.attach_session();
        let second = owners.attach_session();
        assert!(owners.claim_snapshot());
        assert!(!owners.claim_snapshot());
        owners.begin_snapshot().unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                None,
                Some(String::from(":1.8")),
            ))
            .unwrap();
        owners
            .apply_snapshot([
                (String::from(":1.8"), String::from(":1.8")),
                (String::from("org.example.Service"), String::from(":1.8")),
            ])
            .unwrap();
        owners.finish_snapshot(true);
        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.8"));
        assert!(!owners.claim_snapshot());

        drop(first);
        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.8"));
        drop(second);
        assert_eq!(owners.read().owner_of("org.example.Service"), None);
    }

    #[test]
    fn external_monitor_keeps_shared_owner_state_alive_for_all_sessions() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        let monitor = owners.attach_monitor();
        let session = owners.attach_session();
        assert!(owners.is_externally_monitored());
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([(String::from("org.example.Service"), String::from(":1.8"))])
            .unwrap();
        owners.finish_snapshot(true);

        drop(session);
        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.8"));
        assert!(owners.is_externally_monitored());
        drop(monitor);
        assert_eq!(owners.read().owner_of("org.example.Service"), None);
        assert!(!owners.is_externally_monitored());
    }

    #[test]
    fn snapshot_merges_owner_changes_without_requiring_a_preloaded_owner() {
        for snapshot_owner in [":1.8", ":1.9"] {
            let owners = SharedOwnerTracker::new(8).unwrap();
            let _lease = owners.attach_session();
            owners.begin_snapshot().unwrap();
            owners
                .observe_change(NameOwnerChange::new(
                    "org.example.Service",
                    Some(String::from(":1.8")),
                    Some(String::from(":1.9")),
                ))
                .unwrap();
            owners
                .apply_snapshot([
                    (
                        String::from("org.example.Service"),
                        String::from(snapshot_owner),
                    ),
                    (String::from(snapshot_owner), String::from(snapshot_owner)),
                ])
                .unwrap();

            assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.9"));
        }
    }

    #[test]
    fn snapshot_replays_owner_changes_after_an_intermediate_snapshot_state() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.8")),
                Some(String::from(":1.9")),
            ))
            .unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.9")),
                Some(String::from(":1.10")),
            ))
            .unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.Service"), String::from(":1.9")),
                (String::from(":1.9"), String::from(":1.9")),
                (String::from(":1.10"), String::from(":1.10")),
            ])
            .unwrap();

        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.10"));
    }

    #[test]
    fn snapshot_ignores_duplicate_owner_events_from_shared_connections() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        let first = NameOwnerChange::new(
            "org.example.Service",
            Some(String::from(":1.8")),
            Some(String::from(":1.9")),
        );
        owners.observe_change(first.clone()).unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.9")),
                Some(String::from(":1.10")),
            ))
            .unwrap();
        owners.observe_change(first).unwrap();
        owners
            .apply_snapshot([
                (String::from(":1.9"), String::from(":1.9")),
                (String::from(":1.10"), String::from(":1.10")),
                (String::from("org.example.Service"), String::from(":1.9")),
            ])
            .unwrap();

        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.10"));
    }

    #[test]
    fn snapshot_keeps_a_real_owner_transition_after_an_owner_cycle() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        owners.begin_snapshot().unwrap();
        for (old_owner, new_owner) in [
            (None, Some(":1.8")),
            (Some(":1.8"), None),
            (None, Some(":1.8")),
        ] {
            owners
                .observe_change(NameOwnerChange::new(
                    "org.example.Service",
                    old_owner.map(String::from),
                    new_owner.map(String::from),
                ))
                .unwrap();
        }
        owners
            .apply_snapshot([
                (String::from(":1.8"), String::from(":1.8")),
                (String::from("org.example.Service"), String::from(":1.8")),
            ])
            .unwrap();

        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.8"));
    }

    #[test]
    fn shared_tracker_ignores_delayed_changes_after_a_newer_connection_event() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        let _lease = owners.attach_session();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from("org.example.Service"), String::from(":1.8")),
                (String::from(":1.8"), String::from(":1.8")),
                (String::from(":1.9"), String::from(":1.9")),
                (String::from(":1.10"), String::from(":1.10")),
            ])
            .unwrap();
        owners.finish_snapshot(true);

        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.8")),
                Some(String::from(":1.9")),
            ))
            .unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.9")),
                Some(String::from(":1.10")),
            ))
            .unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.8")),
                Some(String::from(":1.9")),
            ))
            .unwrap();

        assert_eq!(owners.read().owner_of("org.example.Service"), Some(":1.10"));
    }

    #[test]
    fn process_id_lookup_uses_the_current_owner_and_fails_closed_during_snapshot() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        let _lease = owners.attach_session();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot_with_process_ids(
                [
                    (String::from(":1.8"), String::from(":1.8")),
                    (String::from("org.example.Service"), String::from(":1.8")),
                ],
                [(String::from(":1.8"), 42)],
            )
            .unwrap();
        owners.finish_snapshot(true);
        assert_eq!(
            owners.read().process_id_for_name("org.example.Service"),
            Some(42)
        );

        owners.begin_snapshot().unwrap();
        assert_eq!(
            owners.read().process_id_for_name("org.example.Service"),
            None
        );
        owners.finish_snapshot(false);
        assert_eq!(owners.read().owner_of("org.example.Service"), None);
        assert_eq!(owners.read().process_id_of_owner(":1.8"), None);
    }

    #[test]
    fn pending_pid_reply_is_discarded_after_its_owner_disconnects() {
        let owners = SharedOwnerTracker::new(8).unwrap();
        let _lease = owners.attach_session();
        owners.begin_snapshot().unwrap();
        owners
            .apply_snapshot([
                (String::from(":1.8"), String::from(":1.8")),
                (String::from(":1.9"), String::from(":1.9")),
                (String::from("org.example.Service"), String::from(":1.8")),
            ])
            .unwrap();
        owners.finish_snapshot(true);
        assert!(owners.begin_process_id_query(String::from(":1.8")));

        owners
            .observe_change(NameOwnerChange::new(
                "org.example.Service",
                Some(String::from(":1.8")),
                Some(String::from(":1.9")),
            ))
            .unwrap();
        owners
            .observe_change(NameOwnerChange::new(
                ":1.8",
                Some(String::from(":1.8")),
                None,
            ))
            .unwrap();

        assert!(!owners.finish_process_id_query(":1.8", Some(42)));
        assert_eq!(
            owners.read().process_id_for_name("org.example.Service"),
            None
        );
        assert!(owners.begin_process_id_query(String::from(":1.9")));
        assert!(owners.finish_process_id_query(":1.9", Some(43)));
        assert_eq!(
            owners.read().process_id_for_name("org.example.Service"),
            Some(43)
        );
    }

    #[test]
    fn pid_query_cache_is_deduplicated_and_bounded() {
        let mut tracker = OwnerTracker::new(130).unwrap();
        tracker.begin_snapshot().unwrap();
        let snapshot = (1..=65).map(|id| {
            let owner = format!(":1.{id}");
            (owner.clone(), owner)
        });
        tracker.apply_snapshot(snapshot).unwrap();

        for id in 1..=64 {
            assert!(tracker.begin_process_id_query(format!(":1.{id}")));
        }
        assert!(!tracker.begin_process_id_query(String::from(":1.1")));
        assert!(!tracker.begin_process_id_query(String::from(":1.65")));
        assert!(!tracker.finish_process_id_query(":1.65", Some(65)));
        assert!(!tracker.finish_process_id_query(":1.1", None));
        assert!(tracker.begin_process_id_query(String::from(":1.1")));
        assert!(!tracker.finish_process_id_query(":1.1", None));
        assert!(tracker.begin_process_id_query(String::from(":1.1")));
    }
}
