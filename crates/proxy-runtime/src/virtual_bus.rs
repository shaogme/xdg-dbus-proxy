use std::collections::{BTreeSet, HashMap};

use proxy_policy::{AliasError, NameOwnerChange, OwnerTracker, RouteError, Router, UniqueNameMap};

pub(super) const BUS_NAME: &str = "org.freedesktop.DBus";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleNameOwnerChange {
    pub name: String,
    pub old_owner: Option<String>,
    pub new_owner: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VirtualBusError {
    UnknownBackend(String),
    DuplicateBackend(String),
    MissingBackend(String),
    Route(RouteError),
    Alias(AliasError),
    OwnerState,
    UnmappedUniqueName { backend: String, name: String },
}

#[derive(Clone, Debug)]
pub struct VirtualBusView {
    router: Router,
    owners: HashMap<String, OwnerTracker>,
    unique_names: UniqueNameMap,
}

impl VirtualBusView {
    pub fn new(
        router: Router,
        backend_owners: impl IntoIterator<Item = (String, OwnerTracker)>,
        unique_names: UniqueNameMap,
    ) -> Result<Self, VirtualBusError> {
        let mut owners = HashMap::new();
        for (backend, tracker) in backend_owners {
            if !router.backend_names().any(|known| known == backend) {
                return Err(VirtualBusError::UnknownBackend(backend));
            }
            if owners.insert(backend.clone(), tracker).is_some() {
                return Err(VirtualBusError::DuplicateBackend(backend));
            }
        }
        for backend in router.backend_names() {
            if !owners.contains_key(backend) {
                return Err(VirtualBusError::MissingBackend(backend.to_owned()));
            }
        }
        Ok(Self {
            router,
            owners,
            unique_names,
        })
    }

    pub fn owner_tracker(&self, backend: &str) -> Option<&OwnerTracker> {
        self.owners.get(backend)
    }

    pub fn owner_tracker_mut(&mut self, backend: &str) -> Option<&mut OwnerTracker> {
        self.owners.get_mut(backend)
    }

    pub fn bind_unique_name(
        &mut self,
        backend: impl Into<String>,
        backend_name: impl Into<String>,
        client_name: impl Into<String>,
    ) -> Result<(), VirtualBusError> {
        let backend = backend.into();
        if !self.owners.contains_key(&backend) {
            return Err(VirtualBusError::UnknownBackend(backend));
        }
        self.unique_names
            .bind(backend, backend_name, client_name)
            .map_err(VirtualBusError::Alias)
    }

    pub fn unbind_unique_name(&mut self, backend: &str, backend_name: &str) -> Option<String> {
        self.unique_names.unbind_backend(backend, backend_name)
    }

    pub fn list_names(&self) -> Vec<String> {
        let mut visible_names = BTreeSet::new();
        if self.router.default_backend().is_some() {
            visible_names.insert(BUS_NAME.to_owned());
        }
        for (backend, tracker) in &self.owners {
            for (name, _) in tracker.names() {
                if name.starts_with(':') {
                    if let Some(client_name) = self.unique_names.client_name(backend, name) {
                        visible_names.insert(client_name.to_owned());
                    }
                } else if let Some(visible) = self.visible_name_for(backend, name) {
                    visible_names.insert(visible);
                }
            }
        }
        visible_names.into_iter().collect()
    }

    pub fn merged_owner_tracker(&self) -> Result<OwnerTracker, VirtualBusError> {
        let entries = self
            .owners
            .values()
            .map(|tracker| tracker.names().count())
            .sum::<usize>()
            .max(1);
        let mut merged = OwnerTracker::new(entries).map_err(|_| VirtualBusError::OwnerState)?;
        let mut snapshot = Vec::with_capacity(entries);
        let mut process_ids = Vec::with_capacity(self.owners.len());
        for (backend, tracker) in &self.owners {
            for (name, owner) in tracker.names() {
                let Some(visible_name) = self.visible_name_for(backend, name) else {
                    continue;
                };
                let visible_owner =
                    self.unique_names
                        .client_name(backend, owner)
                        .ok_or_else(|| VirtualBusError::UnmappedUniqueName {
                            backend: backend.clone(),
                            name: owner.to_owned(),
                        })?;
                if let Some(process_id) = tracker.process_id_of_owner(owner) {
                    process_ids.push((visible_owner.to_owned(), process_id));
                }
                snapshot.push((visible_name, visible_owner.to_owned()));
            }
        }
        merged
            .begin_snapshot()
            .and_then(|()| merged.apply_snapshot_with_process_ids(snapshot, process_ids))
            .map_err(|_| VirtualBusError::OwnerState)?;
        Ok(merged)
    }

    pub fn name_has_owner(&self, visible_name: &str) -> Result<bool, VirtualBusError> {
        if visible_name == BUS_NAME {
            return Ok(true);
        }
        if visible_name.starts_with(':') {
            let Some((backend, backend_name)) = self.unique_names.backend_name(visible_name) else {
                return Ok(false);
            };
            let tracker = self.tracker(backend)?;
            return Ok(tracker.owner_of(backend_name).is_some());
        }
        let target = self
            .router
            .route(Some(visible_name))
            .map_err(VirtualBusError::Route)?;
        let destination = target.destination.as_deref().ok_or(VirtualBusError::Route(
            RouteError::NoMatchingRoute(visible_name.to_owned()),
        ))?;
        Ok(self
            .tracker(&target.backend)?
            .owner_of(destination)
            .is_some())
    }

    pub fn name_owner(&self, visible_name: &str) -> Result<Option<String>, VirtualBusError> {
        if visible_name == BUS_NAME {
            return Ok(Some(BUS_NAME.to_owned()));
        }
        if visible_name.starts_with(':') {
            let Some((backend, backend_name)) = self.unique_names.backend_name(visible_name) else {
                return Ok(None);
            };
            return Ok(self
                .tracker(backend)?
                .owner_of(backend_name)
                .map(|_| visible_name.to_owned()));
        }
        let target = self
            .router
            .route(Some(visible_name))
            .map_err(VirtualBusError::Route)?;
        let destination = target.destination.as_deref().ok_or(VirtualBusError::Route(
            RouteError::NoMatchingRoute(visible_name.to_owned()),
        ))?;
        let Some(owner) = self.tracker(&target.backend)?.owner_of(destination) else {
            return Ok(None);
        };
        self.unique_names
            .client_name(&target.backend, owner)
            .map(str::to_owned)
            .map(Some)
            .ok_or_else(|| VirtualBusError::UnmappedUniqueName {
                backend: target.backend,
                name: owner.to_owned(),
            })
    }

    pub fn map_queued_owners(
        &self,
        visible_name: &str,
        backend_owners: impl IntoIterator<Item = String>,
    ) -> Result<Vec<String>, VirtualBusError> {
        let target = self
            .router
            .route(Some(visible_name))
            .map_err(VirtualBusError::Route)?;
        let backend = target.backend;
        self.tracker(&backend)?;
        backend_owners
            .into_iter()
            .map(|name| {
                self.unique_names
                    .client_name(&backend, &name)
                    .map(str::to_owned)
                    .ok_or_else(|| VirtualBusError::UnmappedUniqueName {
                        backend: backend.clone(),
                        name,
                    })
            })
            .collect()
    }

    pub fn translate_name_owner_change(
        &self,
        backend: &str,
        change: &NameOwnerChange,
    ) -> Result<Option<VisibleNameOwnerChange>, VirtualBusError> {
        self.tracker(backend)?;
        let Some(name) = self.visible_name_for(backend, change.name()) else {
            return Ok(None);
        };
        let old_owner = self.translate_owner(backend, change.old_owner())?;
        let new_owner = self.translate_owner(backend, change.new_owner())?;
        Ok(Some(VisibleNameOwnerChange {
            name,
            old_owner,
            new_owner,
        }))
    }

    fn tracker(&self, backend: &str) -> Result<&OwnerTracker, VirtualBusError> {
        self.owners
            .get(backend)
            .ok_or_else(|| VirtualBusError::UnknownBackend(backend.to_owned()))
    }

    fn visible_name_for(&self, backend: &str, name: &str) -> Option<String> {
        if name.starts_with(':') {
            return self
                .unique_names
                .client_name(backend, name)
                .map(str::to_owned);
        }
        if let Some(visible) = self.router.visible_alias_for(backend, name) {
            return Some(visible.to_owned());
        }
        let target = self.router.route(Some(name)).ok()?;
        (target.backend == backend && target.destination.as_deref() == Some(name))
            .then(|| name.to_owned())
    }

    fn translate_owner(
        &self,
        backend: &str,
        owner: Option<&str>,
    ) -> Result<Option<String>, VirtualBusError> {
        owner
            .map(|name| {
                self.unique_names
                    .client_name(backend, name)
                    .map(str::to_owned)
                    .ok_or_else(|| VirtualBusError::UnmappedUniqueName {
                        backend: backend.to_owned(),
                        name: name.to_owned(),
                    })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use proxy_policy::{
        AliasSpec, NameOwnerChange, NamePattern, NamePatternKind, OwnerTracker, RouteRule, Router,
        UniqueNameMap,
    };

    use super::{BUS_NAME, VirtualBusError, VirtualBusView};

    fn tracker(names: Vec<(String, String)>) -> OwnerTracker {
        let mut tracker = OwnerTracker::new(16).expect("positive tracker limit");
        tracker.begin_snapshot().expect("snapshot begins");
        tracker.apply_snapshot(names).expect("valid owner snapshot");
        tracker
    }

    fn view() -> VirtualBusView {
        let router = Router::new(
            [String::from("host"), String::from("container")],
            Some(String::from("host")),
            vec![
                RouteRule::new(
                    NamePattern::new(NamePatternKind::Namespace, "org.container")
                        .expect("valid route pattern"),
                    "container",
                ),
                RouteRule::new(
                    NamePattern::new(NamePatternKind::Namespace, "org.hidden")
                        .expect("valid route pattern"),
                    "container",
                ),
            ],
            Vec::new(),
            vec![AliasSpec::new(
                "host",
                "org.real.Service",
                "org.public.Service",
            )],
        )
        .expect("valid router");
        let mut host = tracker(vec![
            (String::from("org.real.Service"), String::from(":1.9")),
            (String::from(":1.9"), String::from(":1.9")),
            (String::from("org.hidden.Service"), String::from(":1.8")),
        ]);
        let mut container = tracker(vec![
            (String::from("org.container.Service"), String::from(":1.9")),
            (String::from(":1.9"), String::from(":1.9")),
        ]);
        assert!(host.record_process_id(String::from(":1.9"), 1001));
        assert!(container.record_process_id(String::from(":1.9"), 2002));
        let mut unique_names = UniqueNameMap::new(8).expect("positive map limit");
        unique_names
            .bind("host", ":1.9", ":1.1")
            .expect("host name binding");
        unique_names
            .bind("container", ":1.9", ":1.2")
            .expect("container name binding");
        VirtualBusView::new(
            router,
            [
                (String::from("host"), host),
                (String::from("container"), container),
            ],
            unique_names,
        )
        .expect("complete backend view")
    }

    #[test]
    fn virtual_names_merge_routes_aliases_and_unique_names() {
        let view = view();
        assert_eq!(
            view.list_names(),
            vec![
                String::from(":1.1"),
                String::from(":1.2"),
                String::from("org.container.Service"),
                String::from("org.freedesktop.DBus"),
                String::from("org.public.Service"),
            ]
        );
        assert_eq!(view.name_has_owner("org.public.Service"), Ok(true));
        assert_eq!(view.name_has_owner(BUS_NAME), Ok(true));
        assert_eq!(
            view.name_owner("org.public.Service"),
            Ok(Some(String::from(":1.1")))
        );
        assert_eq!(view.name_owner(BUS_NAME), Ok(Some(BUS_NAME.to_owned())));
        assert_eq!(view.name_owner(":1.2"), Ok(Some(String::from(":1.2"))));
        let owners = view.merged_owner_tracker().expect("owner metadata merges");
        assert_eq!(owners.process_id_for_name("org.public.Service"), Some(1001));
        assert_eq!(
            owners.process_id_for_name("org.container.Service"),
            Some(2002)
        );
        assert_eq!(owners.process_id_for_name(":1.1"), Some(1001));
        assert_eq!(owners.process_id_for_name(":1.2"), Some(2002));
    }

    #[test]
    fn unique_owner_translation_fails_closed_and_owner_events_use_visible_names() {
        let view = view();
        assert_eq!(
            view.map_queued_owners("org.public.Service", [String::from(":1.404")]),
            Err(VirtualBusError::UnmappedUniqueName {
                backend: String::from("host"),
                name: String::from(":1.404"),
            })
        );
        let change = NameOwnerChange::new("org.real.Service", Some(String::from(":1.9")), None);
        let visible = view
            .translate_name_owner_change("host", &change)
            .expect("mapped owner event")
            .expect("routed event");
        assert_eq!(visible.name, "org.public.Service");
        assert_eq!(visible.old_owner.as_deref(), Some(":1.1"));
        assert_eq!(visible.new_owner, None);

        let unique_change = NameOwnerChange::new(":1.9", None, Some(String::from(":1.9")));
        let visible_unique = view
            .translate_name_owner_change("host", &unique_change)
            .expect("mapped unique owner event")
            .expect("mapped unique name");
        assert_eq!(visible_unique.name, ":1.1");
        assert_eq!(visible_unique.new_owner.as_deref(), Some(":1.1"));
    }
}
