use dbus_wire::Header;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamePatternKind {
    Exact,
    Namespace,
    PidId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NamePatternError {
    Empty,
    InvalidName,
    InvalidPattern,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamePattern {
    base: String,
    kind: NamePatternKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivationRule {
    pattern: NamePattern,
    backend: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyNameSelector {
    WellKnown(NamePattern),
    Unique,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathPatternKind {
    Exact,
    Namespace,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathPattern {
    value: String,
    kind: PathPatternKind,
}

impl NamePattern {
    pub fn new(kind: NamePatternKind, base: impl Into<String>) -> Result<Self, NamePatternError> {
        let base = base.into();
        if !valid_well_known_name(&base) {
            return Err(NamePatternError::InvalidName);
        }
        Ok(Self { base, kind })
    }

    pub fn parse_cli(value: &str) -> Result<Self, NamePatternError> {
        if value.is_empty() {
            return Err(NamePatternError::Empty);
        }
        let (kind, base) = if let Some(base) = value.strip_suffix(".*") {
            (NamePatternKind::Namespace, base)
        } else if let Some(base) = value.strip_suffix("-*-*") {
            (NamePatternKind::PidId, base)
        } else {
            (NamePatternKind::Exact, value)
        };
        Self::new(kind, base)
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn kind(&self) -> NamePatternKind {
        self.kind
    }

    pub fn matches(&self, name: &str) -> bool {
        if !valid_well_known_name(name) {
            return false;
        }
        match self.kind {
            NamePatternKind::Exact => name == self.base,
            NamePatternKind::Namespace => {
                name == self.base
                    || name
                        .strip_prefix(&self.base)
                        .is_some_and(|suffix| suffix.starts_with('.') && suffix.len() > 1)
            }
            NamePatternKind::PidId => self.parse_pid_id(name).is_some(),
        }
    }

    pub fn matches_identity(&self, name: &str, owner_pid: Option<u32>) -> bool {
        if self.kind != NamePatternKind::PidId {
            return self.matches(name);
        }
        let Some(owner_pid) = owner_pid.filter(|pid| *pid > 0) else {
            return false;
        };
        self.parse_pid_id(name)
            .is_some_and(|(name_pid, _)| name_pid == owner_pid)
    }

    pub fn has_pid_id(&self, name: &str) -> bool {
        self.parse_pid_id(name).is_some()
    }

    fn parse_pid_id<'a>(&self, name: &'a str) -> Option<(u32, &'a str)> {
        if self.kind != NamePatternKind::PidId || !valid_well_known_name(name) {
            return None;
        }
        let suffix = name.strip_prefix(&self.base)?.strip_prefix('-')?;
        let (pid, id) = suffix.split_once('-')?;
        if pid.is_empty()
            || pid.starts_with('0')
            || !pid.bytes().all(|byte| byte.is_ascii_digit())
            || id.is_empty()
            || !id.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        if id.contains('-') {
            return None;
        }
        let pid = pid.parse::<u32>().ok().filter(|pid| *pid > 0)?;
        Some((pid, id))
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        match (self.kind, other.kind) {
            (NamePatternKind::Exact, _) => other.matches(&self.base),
            (_, NamePatternKind::Exact) => self.matches(&other.base),
            (NamePatternKind::Namespace, NamePatternKind::Namespace) => {
                self.matches(&other.base) || other.matches(&self.base)
            }
            (NamePatternKind::PidId, NamePatternKind::PidId) => self.base == other.base,
            (NamePatternKind::Namespace, NamePatternKind::PidId)
            | (NamePatternKind::PidId, NamePatternKind::Namespace) => {
                let (namespace, pid_id) = if self.kind == NamePatternKind::Namespace {
                    (self, other)
                } else {
                    (other, self)
                };
                (namespace.base != pid_id.base && namespace.matches(&pid_id.base))
                    || pid_id.matches(&namespace.base)
            }
        }
    }

    pub fn specificity(&self) -> u8 {
        match self.kind {
            NamePatternKind::Exact => 3,
            NamePatternKind::PidId => 2,
            NamePatternKind::Namespace => 1,
        }
    }
}

impl ActivationRule {
    pub fn new(pattern: NamePattern, backend: Option<String>) -> Result<Self, NamePatternError> {
        if pattern.kind() == NamePatternKind::PidId || backend.as_deref().is_some_and(str::is_empty)
        {
            return Err(NamePatternError::InvalidPattern);
        }
        Ok(Self { pattern, backend })
    }

    pub fn pattern(&self) -> &NamePattern {
        &self.pattern
    }

    pub fn backend(&self) -> Option<&str> {
        self.backend.as_deref()
    }

    pub fn matches(&self, name: &str, backend: &str) -> bool {
        self.backend
            .as_deref()
            .is_none_or(|selector| selector == backend)
            && self.pattern.matches(name)
    }
}

impl From<NamePattern> for PolicyNameSelector {
    fn from(pattern: NamePattern) -> Self {
        Self::WellKnown(pattern)
    }
}

impl PolicyNameSelector {
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Self::WellKnown(pattern) => pattern.matches(name),
            Self::Unique => Header::is_valid_unique_name(name),
        }
    }

    pub fn matches_identity(&self, name: &str, owner_pid: Option<u32>) -> bool {
        match self {
            Self::WellKnown(pattern) => pattern.matches_identity(name, owner_pid),
            Self::Unique => Header::is_valid_unique_name(name),
        }
    }

    pub fn well_known_pattern(&self) -> Option<&NamePattern> {
        match self {
            Self::WellKnown(pattern) => Some(pattern),
            Self::Unique => None,
        }
    }
}

impl PathPattern {
    pub fn new(kind: PathPatternKind, value: impl Into<String>) -> Result<Self, NamePatternError> {
        let value = value.into();
        if !valid_object_path(&value) {
            return Err(NamePatternError::InvalidPattern);
        }
        Ok(Self { value, kind })
    }

    pub fn parse_legacy(value: &str) -> Result<Self, NamePatternError> {
        if let Some(base) = value.strip_suffix("/*") {
            Self::new(PathPatternKind::Namespace, base)
        } else {
            Self::new(PathPatternKind::Exact, value)
        }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn matches(&self, path: &str) -> bool {
        match self.kind {
            PathPatternKind::Exact => path == self.value,
            PathPatternKind::Namespace => {
                path == self.value
                    || (self.value == "/" && path.starts_with('/'))
                    || path
                        .strip_prefix(&self.value)
                        .is_some_and(|suffix| suffix.starts_with('/'))
            }
        }
    }
}

fn valid_well_known_name(value: &str) -> bool {
    Header::is_valid_well_known_name(value)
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
    use super::{
        NamePattern, NamePatternError, NamePatternKind, PathPattern, PathPatternKind,
        PolicyNameSelector,
    };

    #[test]
    fn name_patterns_respect_component_boundaries_and_ascii_pid_ids() {
        let namespace = NamePattern::new(NamePatternKind::Namespace, "org.example").unwrap();
        assert!(namespace.matches("org.example"));
        assert!(namespace.matches("org.example.Service"));
        assert!(!namespace.matches("org.examples.Service"));
        assert!(!namespace.matches("org.example-1"));

        let pid = NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap();
        assert!(pid.matches("org.example.Worker-4312-7"));
        assert!(!pid.matches("org.example.Worker-4312"));
        assert!(!pid.matches("org.example.Worker-4312-7x"));
        assert!(!pid.matches("org.example.Worker-4312-7.extra"));
        assert!(!pid.matches("org.example.Worker-٤٣١٢-7"));
        assert_eq!(
            NamePattern::parse_cli("org.example.Worker-*-*")
                .unwrap()
                .kind(),
            NamePatternKind::PidId
        );
        assert!(NamePattern::parse_cli("org.example.Worker-*").is_err());
    }

    #[test]
    fn invalid_well_known_names_and_path_prefixes_are_rejected() {
        assert_eq!(
            NamePattern::new(NamePatternKind::Exact, "org.-invalid"),
            Err(NamePatternError::InvalidName)
        );
        assert_eq!(
            NamePattern::new(NamePatternKind::Exact, "org.example.-invalid"),
            Err(NamePatternError::InvalidName)
        );
        let path = PathPattern::new(PathPatternKind::Namespace, "/a/b").unwrap();
        assert!(path.matches("/a/b"));
        assert!(path.matches("/a/b/c"));
        assert!(!path.matches("/a/bb"));
    }

    #[test]
    fn pid_id_patterns_with_nested_decimal_bases_are_disjoint() {
        let broad = NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap();
        let nested = NamePattern::new(NamePatternKind::PidId, "org.example.Worker-1").unwrap();

        assert!(broad.matches("org.example.Worker-1-2"));
        assert!(nested.matches("org.example.Worker-1-2-3"));
        assert!(!broad.matches("org.example.Worker-1-2-3"));
        assert!(!broad.overlaps(&nested));
        assert!(!nested.overlaps(&broad));
    }

    #[test]
    fn pid_id_identity_uses_a_canonical_pid_and_opaque_decimal_id() {
        let pattern = NamePattern::new(NamePatternKind::PidId, "org.example.Worker").unwrap();
        assert!(pattern.matches_identity("org.example.Worker-42-1", Some(42)));
        assert!(pattern.matches_identity("org.example.Worker-42-0", Some(42)));
        assert!(pattern.matches_identity("org.example.Worker-42-0007", Some(42)));
        assert!(pattern.matches_identity("org.example.Worker-42-4294967296", Some(42)));
        assert!(pattern.has_pid_id("org.example.Worker-42-4294967296"));
        assert!(!pattern.matches_identity("org.example.Worker-42-1", Some(41)));
        assert!(!pattern.matches_identity("org.example.Worker-42-1", None));
        assert!(!pattern.matches_identity("org.example.Worker-0-1", Some(0)));
        assert!(!pattern.matches_identity("org.example.Worker-042-1", Some(42)));
        assert!(!pattern.has_pid_id("org.example.Worker-042-1"));
        assert!(!pattern.matches_identity("org.example.Worker-4294967296-1", Some(42)));
        assert!(!pattern.matches_identity("org.example.Worker-٤٢-1", Some(42)));
        assert!(!pattern.matches("org.example.Worker-42-٤٢"));
        assert!(!pattern.matches("org.example.Worker-42"));
        assert!(!pattern.matches("org.example.Worker-42-"));
        assert!(!pattern.matches("org.example.Worker-42-one"));
        assert!(!pattern.matches("org.example.Worker-42-1-extra"));
    }

    #[test]
    fn unique_policy_selector_matches_only_valid_unique_names() {
        let selector = PolicyNameSelector::Unique;

        assert!(selector.matches(":1.42"));
        assert!(selector.matches_identity(":1.42", None));
        assert!(!selector.matches("org.example.Service"));
        assert!(!selector.matches(":1."));
        assert!(!selector.matches(":1..42"));
        assert!(!selector.matches(""));
    }
}
