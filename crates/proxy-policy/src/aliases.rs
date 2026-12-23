use std::collections::{HashMap, HashSet, VecDeque};

use dbus_wire::Header;

use crate::name_pattern::{NamePattern, NamePatternKind};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AliasSpec {
    backend: String,
    source: String,
    visible: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AliasTarget {
    pub backend: String,
    pub destination: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AliasError {
    InvalidName,
    UnknownBackend(String),
    DuplicateSource { backend: String, source: String },
    DuplicateVisible(String),
    Cycle,
    InvalidLimit,
    AtCapacity,
    DuplicateUniqueName,
}

#[derive(Clone, Debug)]
pub struct AliasTable {
    by_visible: HashMap<String, AliasTarget>,
    by_source: HashMap<(String, String), String>,
}

/// Keep one mapping table per client session so virtual names stay session scoped.
#[derive(Clone, Debug)]
pub struct UniqueNameMap {
    by_client: HashMap<String, (String, String)>,
    by_backend: HashMap<(String, String), String>,
    maximum_entries: usize,
}

impl AliasSpec {
    pub fn new(
        backend: impl Into<String>,
        source: impl Into<String>,
        visible: impl Into<String>,
    ) -> Self {
        Self {
            backend: backend.into(),
            source: source.into(),
            visible: visible.into(),
        }
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn visible(&self) -> &str {
        &self.visible
    }
}

impl AliasTable {
    pub fn new(
        aliases: impl IntoIterator<Item = AliasSpec>,
        backends: impl IntoIterator<Item = String>,
    ) -> Result<Self, AliasError> {
        let known_backends = backends.into_iter().collect::<HashSet<_>>();
        let mut by_visible = HashMap::new();
        let mut by_source = HashMap::new();
        let mut edges = Vec::new();
        let mut visible_names = HashSet::new();
        let mut source_names = HashSet::new();

        for alias in aliases {
            if !known_backends.contains(&alias.backend) {
                return Err(AliasError::UnknownBackend(alias.backend));
            }
            if !is_well_known_name(&alias.source) || !is_well_known_name(&alias.visible) {
                return Err(AliasError::InvalidName);
            }
            let source_key = (alias.backend.clone(), alias.source.clone());
            if !source_names.insert(source_key.clone()) {
                return Err(AliasError::DuplicateSource {
                    backend: alias.backend,
                    source: alias.source,
                });
            }
            if !visible_names.insert(alias.visible.clone()) {
                return Err(AliasError::DuplicateVisible(alias.visible));
            }
            let target = AliasTarget {
                backend: alias.backend,
                destination: alias.source.clone(),
            };
            by_visible.insert(alias.visible.clone(), target);
            by_source.insert(source_key, alias.visible.clone());
            edges.push((alias.source, alias.visible));
        }

        if has_cycle(&edges) {
            return Err(AliasError::Cycle);
        }
        Ok(Self {
            by_visible,
            by_source,
        })
    }

    pub fn target_for_visible(&self, visible: &str) -> Option<&AliasTarget> {
        self.by_visible.get(visible)
    }

    pub fn visible_for_source(&self, backend: &str, source: &str) -> Option<&str> {
        self.by_source
            .get(&(backend.to_owned(), source.to_owned()))
            .map(String::as_str)
    }

    pub fn visible_for_unique_source(&self, backend: &str, source: &str) -> Option<&str> {
        self.visible_for_source(backend, source)
    }

    pub fn aliases_for_backend<'a>(
        &'a self,
        backend: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.by_visible.iter().filter_map(move |(visible, target)| {
            (target.backend == backend).then_some((visible.as_str(), target.destination.as_str()))
        })
    }
}

impl UniqueNameMap {
    pub fn new(maximum_entries: usize) -> Result<Self, AliasError> {
        if maximum_entries == 0 {
            return Err(AliasError::InvalidLimit);
        }
        Ok(Self {
            by_client: HashMap::new(),
            by_backend: HashMap::new(),
            maximum_entries,
        })
    }

    pub fn bind(
        &mut self,
        backend: impl Into<String>,
        backend_name: impl Into<String>,
        client_name: impl Into<String>,
    ) -> Result<(), AliasError> {
        let backend = backend.into();
        let backend_name = backend_name.into();
        let client_name = client_name.into();
        if backend.is_empty() || !is_unique_name(&backend_name) || !is_unique_name(&client_name) {
            return Err(AliasError::InvalidName);
        }
        let backend_key = (backend.clone(), backend_name.clone());
        if self.by_client.get(&client_name) == Some(&backend_key)
            && self.by_backend.get(&backend_key) == Some(&client_name)
        {
            return Ok(());
        }
        if self.by_client.contains_key(&client_name) || self.by_backend.contains_key(&backend_key) {
            return Err(AliasError::DuplicateUniqueName);
        }
        if self.by_client.len() >= self.maximum_entries {
            return Err(AliasError::AtCapacity);
        }
        self.by_client
            .insert(client_name.clone(), backend_key.clone());
        self.by_backend.insert(backend_key, client_name);
        Ok(())
    }

    pub fn backend_name(&self, client_name: &str) -> Option<(&str, &str)> {
        self.by_client
            .get(client_name)
            .map(|(backend, name)| (backend.as_str(), name.as_str()))
    }

    pub fn client_name(&self, backend: &str, backend_name: &str) -> Option<&str> {
        self.by_backend
            .get(&(backend.to_owned(), backend_name.to_owned()))
            .map(String::as_str)
    }

    pub fn unbind_backend(&mut self, backend: &str, backend_name: &str) -> Option<String> {
        let key = (backend.to_owned(), backend_name.to_owned());
        let client_name = self.by_backend.remove(&key)?;
        self.by_client.remove(&client_name);
        Some(client_name)
    }

    pub fn unbind_client(&mut self, client_name: &str) -> Option<(String, String)> {
        let backend_key = self.by_client.remove(client_name)?;
        self.by_backend.remove(&backend_key);
        Some(backend_key)
    }

    pub fn len(&self) -> usize {
        self.by_client.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_client.is_empty()
    }
}

fn has_cycle(edges: &[(String, String)]) -> bool {
    let mut adjacency: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut indegree: HashMap<&str, usize> = HashMap::new();
    for (source, visible) in edges {
        adjacency
            .entry(source.as_str())
            .or_default()
            .push(visible.as_str());
        indegree.entry(source.as_str()).or_default();
        *indegree.entry(visible.as_str()).or_default() += 1;
    }
    let mut ready = indegree
        .iter()
        .filter_map(|(name, count)| (*count == 0).then_some(*name))
        .collect::<VecDeque<_>>();
    let mut visited = 0;
    while let Some(name) = ready.pop_front() {
        visited += 1;
        if let Some(targets) = adjacency.get(name) {
            for target in targets {
                let count = indegree.get_mut(target).expect("edge target has indegree");
                *count -= 1;
                if *count == 0 {
                    ready.push_back(target);
                }
            }
        }
    }
    visited != indegree.len()
}

fn is_well_known_name(name: &str) -> bool {
    NamePattern::new(NamePatternKind::Exact, name).is_ok()
}

fn is_unique_name(name: &str) -> bool {
    Header::is_valid_unique_name(name)
}

#[cfg(test)]
mod tests {
    use super::{AliasError, AliasSpec, AliasTable, UniqueNameMap};

    fn backend_names() -> Vec<String> {
        vec![String::from("host"), String::from("container")]
    }

    #[test]
    fn aliases_map_both_directions_and_keep_backend_identity() {
        let table = AliasTable::new(
            [AliasSpec::new(
                "host",
                "org.example.Real",
                "org.example.Public",
            )],
            backend_names(),
        )
        .expect("valid alias");
        let target = table
            .target_for_visible("org.example.Public")
            .expect("visible alias");
        assert_eq!(target.backend, "host");
        assert_eq!(target.destination, "org.example.Real");
        assert_eq!(
            table.visible_for_source("host", "org.example.Real"),
            Some("org.example.Public")
        );
        assert_eq!(
            table.visible_for_source("container", "org.example.Real"),
            None
        );
    }

    #[test]
    fn aliases_reject_ambiguous_and_cyclic_names() {
        let duplicate_source = AliasTable::new(
            [
                AliasSpec::new("host", "org.example.One", "org.public.One"),
                AliasSpec::new("host", "org.example.One", "org.public.Two"),
            ],
            backend_names(),
        );
        assert!(matches!(
            duplicate_source,
            Err(AliasError::DuplicateSource { backend, source })
                if backend == "host" && source == "org.example.One"
        ));

        let duplicate = AliasTable::new(
            [
                AliasSpec::new("host", "org.example.One", "org.example.Public"),
                AliasSpec::new("container", "org.example.Two", "org.example.Public"),
            ],
            backend_names(),
        );
        assert!(matches!(
            duplicate,
            Err(AliasError::DuplicateVisible(visible)) if visible == "org.example.Public"
        ));

        let cycle = AliasTable::new(
            [
                AliasSpec::new("host", "org.example.One", "org.example.Two"),
                AliasSpec::new("container", "org.example.Two", "org.example.One"),
            ],
            backend_names(),
        );
        assert!(matches!(cycle, Err(AliasError::Cycle)));
    }

    #[test]
    fn aliases_resolve_shared_sources_within_the_requested_backend() {
        let table = AliasTable::new(
            [
                AliasSpec::new("host", "org.example.Service", "org.public.Host"),
                AliasSpec::new("container", "org.example.Service", "org.public.Container"),
            ],
            backend_names(),
        )
        .expect("shared source names are valid across backends");

        assert_eq!(
            table.visible_for_unique_source("host", "org.example.Service"),
            Some("org.public.Host")
        );
        assert_eq!(
            table.visible_for_unique_source("container", "org.example.Service"),
            Some("org.public.Container")
        );
    }

    #[test]
    fn unique_names_are_bijective_and_backend_scoped() {
        let mut names = UniqueNameMap::new(2).expect("positive limit");
        names.bind("host", ":1.7", ":1.1").expect("first mapping");
        names
            .bind("container", ":1.7", ":1.2")
            .expect("same backend name on another bus");
        assert_eq!(names.backend_name(":1.2"), Some(("container", ":1.7")));
        assert_eq!(names.client_name("host", ":1.7"), Some(":1.1"));
        assert_eq!(names.client_name("container", ":1.7"), Some(":1.2"));
        assert_eq!(
            names.bind("host", ":1.8", ":1.1"),
            Err(AliasError::DuplicateUniqueName)
        );
        assert_eq!(
            names.unbind_backend("host", ":1.7"),
            Some(String::from(":1.1"))
        );
        assert_eq!(names.len(), 1);
    }
}
