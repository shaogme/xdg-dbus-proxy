use std::collections::HashSet;

use dbus_wire::Header;

use crate::{
    aliases::{AliasError, AliasSpec, AliasTable, AliasTarget, UniqueNameMap},
    name_pattern::NamePattern,
};

const BUS_NAME: &str = "org.freedesktop.DBus";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteRule {
    name: NamePattern,
    backend: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteTarget {
    pub backend: String,
    pub destination: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteError {
    NoBackends,
    DuplicateBackend(String),
    UnknownBackend(String),
    DuplicateDenyPattern,
    AmbiguousRoutes,
    Alias(AliasError),
    InvalidDestination,
    Denied(String),
    NoDefaultBackend,
    NoMatchingRoute(String),
    UniqueNameNotMapped(String),
}

#[derive(Clone, Debug)]
pub struct Router {
    backends: HashSet<String>,
    default_backend: Option<String>,
    routes: Vec<RouteRule>,
    deny: Vec<NamePattern>,
    aliases: AliasTable,
}

impl RouteRule {
    pub fn new(name: NamePattern, backend: impl Into<String>) -> Self {
        Self {
            name,
            backend: backend.into(),
        }
    }

    pub fn name(&self) -> &NamePattern {
        &self.name
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }
}

impl Router {
    pub fn new(
        backends: impl IntoIterator<Item = String>,
        default_backend: Option<String>,
        routes: Vec<RouteRule>,
        deny: Vec<NamePattern>,
        aliases: Vec<AliasSpec>,
    ) -> Result<Self, RouteError> {
        let mut known_backends = HashSet::new();
        for backend in backends {
            if backend.is_empty() {
                return Err(RouteError::UnknownBackend(backend));
            }
            if !known_backends.insert(backend.clone()) {
                return Err(RouteError::DuplicateBackend(backend));
            }
        }
        if known_backends.is_empty() {
            return Err(RouteError::NoBackends);
        }
        if let Some(backend) = default_backend.as_ref() {
            if !known_backends.contains(backend) {
                return Err(RouteError::UnknownBackend(backend.clone()));
            }
        }
        for route in &routes {
            if !known_backends.contains(&route.backend) {
                return Err(RouteError::UnknownBackend(route.backend.clone()));
            }
        }
        validate_deny_patterns(&deny)?;
        validate_route_overlaps(&routes)?;
        for alias in &aliases {
            if deny.iter().any(|pattern| pattern.matches(alias.visible())) {
                return Err(RouteError::Denied(alias.visible().to_owned()));
            }
        }
        let alias_table =
            AliasTable::new(aliases, known_backends.iter().cloned()).map_err(RouteError::Alias)?;
        Ok(Self {
            backends: known_backends,
            default_backend,
            routes,
            deny,
            aliases: alias_table,
        })
    }

    pub fn route(&self, destination: Option<&str>) -> Result<RouteTarget, RouteError> {
        let Some(destination) = destination else {
            return self.default_target(None);
        };
        if !is_valid_bus_name(destination) {
            return Err(RouteError::InvalidDestination);
        }
        if self.deny.iter().any(|pattern| pattern.matches(destination)) {
            return Err(RouteError::Denied(destination.to_owned()));
        }
        if destination == BUS_NAME {
            return self.default_target(Some(destination));
        }
        if destination.starts_with(':') {
            return Err(RouteError::UniqueNameNotMapped(destination.to_owned()));
        }
        if let Some(target) = self.aliases.target_for_visible(destination) {
            return Ok(RouteTarget {
                backend: target.backend.clone(),
                destination: Some(target.destination.clone()),
            });
        }
        let mut best = None;
        for route in &self.routes {
            if route.name.matches(destination)
                && best.is_none_or(|selected: &RouteRule| {
                    route.name.specificity() > selected.name.specificity()
                })
            {
                best = Some(route);
            }
        }
        if let Some(route) = best {
            return Ok(RouteTarget {
                backend: route.backend.clone(),
                destination: Some(destination.to_owned()),
            });
        }
        self.default_target(Some(destination))
    }

    pub fn route_with_unique_names(
        &self,
        destination: Option<&str>,
        unique_names: &UniqueNameMap,
    ) -> Result<RouteTarget, RouteError> {
        let Some(destination) = destination else {
            return self.route(None);
        };
        if !destination.starts_with(':') {
            return self.route(Some(destination));
        }
        if !is_valid_unique_name(destination) {
            return Err(RouteError::InvalidDestination);
        }
        let (backend, backend_name) = unique_names
            .backend_name(destination)
            .ok_or_else(|| RouteError::UniqueNameNotMapped(destination.to_owned()))?;
        if !self.backends.contains(backend) {
            return Err(RouteError::UnknownBackend(backend.to_owned()));
        }
        Ok(RouteTarget {
            backend: backend.to_owned(),
            destination: Some(backend_name.to_owned()),
        })
    }

    pub fn visible_alias_for(&self, backend: &str, source: &str) -> Option<&str> {
        self.aliases.visible_for_source(backend, source)
    }

    pub fn visible_alias_for_unique_source(&self, backend: &str, source: &str) -> Option<&str> {
        self.aliases.visible_for_unique_source(backend, source)
    }

    pub fn alias_target_for(&self, visible: &str) -> Option<&AliasTarget> {
        self.aliases.target_for_visible(visible)
    }

    pub fn aliases_for_backend<'a>(
        &'a self,
        backend: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.aliases.aliases_for_backend(backend)
    }

    pub fn backend_names(&self) -> impl Iterator<Item = &str> {
        self.backends.iter().map(String::as_str)
    }

    pub fn default_backend(&self) -> Option<&str> {
        self.default_backend.as_deref()
    }

    fn default_target(&self, destination: Option<&str>) -> Result<RouteTarget, RouteError> {
        let backend = self
            .default_backend
            .as_ref()
            .ok_or(RouteError::NoDefaultBackend)?;
        Ok(RouteTarget {
            backend: backend.clone(),
            destination: destination.map(str::to_owned),
        })
    }
}

fn validate_deny_patterns(patterns: &[NamePattern]) -> Result<(), RouteError> {
    for (index, pattern) in patterns.iter().enumerate() {
        if patterns[..index].contains(pattern) {
            return Err(RouteError::DuplicateDenyPattern);
        }
    }
    Ok(())
}

fn validate_route_overlaps(routes: &[RouteRule]) -> Result<(), RouteError> {
    for (index, left) in routes.iter().enumerate() {
        if routes[index + 1..].iter().any(|right| {
            left.name.specificity() == right.name.specificity() && left.name.overlaps(&right.name)
        }) {
            return Err(RouteError::AmbiguousRoutes);
        }
    }
    Ok(())
}

fn is_valid_bus_name(name: &str) -> bool {
    Header::is_valid_bus_name(name)
}

fn is_valid_unique_name(name: &str) -> bool {
    Header::is_valid_unique_name(name)
}

#[cfg(test)]
mod tests {
    use crate::{AliasSpec, NamePattern, NamePatternKind, UniqueNameMap};

    use super::{RouteError, RouteRule, Router};

    fn pattern(kind: NamePatternKind, base: &str) -> NamePattern {
        NamePattern::new(kind, base).expect("valid name pattern")
    }

    fn router(
        default_backend: Option<&str>,
        routes: Vec<RouteRule>,
        deny: Vec<NamePattern>,
        aliases: Vec<AliasSpec>,
    ) -> Result<Router, RouteError> {
        Router::new(
            [String::from("host"), String::from("container")],
            default_backend.map(str::to_owned),
            routes,
            deny,
            aliases,
        )
    }

    #[test]
    fn route_specificity_and_default_selection_are_deterministic() {
        let configured = router(
            Some("host"),
            vec![
                RouteRule::new(pattern(NamePatternKind::Namespace, "org.example"), "host"),
                RouteRule::new(
                    pattern(NamePatternKind::PidSuffix, "org.example.Worker"),
                    "container",
                ),
                RouteRule::new(
                    pattern(NamePatternKind::Exact, "org.example.Worker-9"),
                    "host",
                ),
            ],
            Vec::new(),
            Vec::new(),
        )
        .expect("valid routes");
        assert_eq!(
            configured
                .route(Some("org.example.Worker-9"))
                .unwrap()
                .backend,
            "host"
        );
        assert_eq!(
            configured
                .route(Some("org.example.Worker-10"))
                .unwrap()
                .backend,
            "container"
        );
        assert_eq!(
            configured.route(Some("org.example.Other")).unwrap().backend,
            "host"
        );
        assert_eq!(
            configured
                .route(Some("org.outside.Service"))
                .unwrap()
                .backend,
            "host"
        );
        assert_eq!(configured.route(None).unwrap().destination, None);
        assert_eq!(
            configured
                .route(Some("org.freedesktop.DBus"))
                .unwrap()
                .backend,
            "host"
        );
    }

    #[test]
    fn route_validation_rejects_overlaps_defaults_and_denied_aliases() {
        let overlap = router(
            None,
            vec![
                RouteRule::new(pattern(NamePatternKind::Namespace, "org.example"), "host"),
                RouteRule::new(
                    pattern(NamePatternKind::Namespace, "org.example.Service"),
                    "container",
                ),
            ],
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(overlap.err(), Some(RouteError::AmbiguousRoutes));

        let duplicate_deny = router(
            Some("host"),
            Vec::new(),
            vec![
                pattern(NamePatternKind::Exact, "org.example.Denied"),
                pattern(NamePatternKind::Exact, "org.example.Denied"),
            ],
            Vec::new(),
        );
        assert_eq!(duplicate_deny.err(), Some(RouteError::DuplicateDenyPattern));

        let no_default =
            router(None, Vec::new(), Vec::new(), Vec::new()).expect("routes may omit default");
        assert_eq!(no_default.route(None), Err(RouteError::NoDefaultBackend));
        assert_eq!(
            no_default.route(Some("org.example.Unmatched")),
            Err(RouteError::NoDefaultBackend)
        );

        let denied = router(
            Some("host"),
            Vec::new(),
            vec![pattern(NamePatternKind::Namespace, "org.example")],
            vec![AliasSpec::new(
                "host",
                "org.private.Service",
                "org.example.Public",
            )],
        );
        assert_eq!(
            denied.err(),
            Some(RouteError::Denied(String::from("org.example.Public")))
        );
    }

    #[test]
    fn route_validation_accepts_disjoint_nested_pid_suffix_patterns() {
        let configured = router(
            None,
            vec![
                RouteRule::new(
                    pattern(NamePatternKind::PidSuffix, "org.example.Worker"),
                    "host",
                ),
                RouteRule::new(
                    pattern(NamePatternKind::PidSuffix, "org.example.Worker-1"),
                    "container",
                ),
            ],
            Vec::new(),
            Vec::new(),
        );

        let configured = configured.expect("disjoint routes are valid");
        assert_eq!(
            configured
                .route(Some("org.example.Worker-2"))
                .unwrap()
                .backend,
            "host"
        );
        assert_eq!(
            configured
                .route(Some("org.example.Worker-1-2"))
                .unwrap()
                .backend,
            "container"
        );
    }

    #[test]
    fn aliases_override_routes_and_unique_names_require_backend_mapping() {
        let configured = router(
            Some("host"),
            vec![RouteRule::new(
                pattern(NamePatternKind::Namespace, "org.example"),
                "container",
            )],
            Vec::new(),
            vec![AliasSpec::new(
                "host",
                "org.real.Service",
                "org.example.Service",
            )],
        )
        .expect("valid alias route");
        let alias_target = configured
            .route(Some("org.example.Service"))
            .expect("alias route");
        assert_eq!(alias_target.backend, "host");
        assert_eq!(
            alias_target.destination.as_deref(),
            Some("org.real.Service")
        );

        let mut unique_names = UniqueNameMap::new(4).expect("positive limit");
        unique_names
            .bind("container", ":1.10", ":1.4")
            .expect("backend unique name");
        let unique_target = configured
            .route_with_unique_names(Some(":1.4"), &unique_names)
            .expect("mapped unique name");
        assert_eq!(unique_target.backend, "container");
        assert_eq!(unique_target.destination.as_deref(), Some(":1.10"));
        assert_eq!(
            configured.route(Some(":1.4")),
            Err(RouteError::UniqueNameNotMapped(String::from(":1.4")))
        );
    }
}
