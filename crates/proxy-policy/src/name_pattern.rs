use dbus_wire::Header;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamePatternKind {
    Exact,
    Namespace,
    PidSuffix,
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
        } else if let Some(base) = value.strip_suffix("-*") {
            (NamePatternKind::PidSuffix, base)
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
            NamePatternKind::PidSuffix => name
                .strip_prefix(&self.base)
                .and_then(|suffix| suffix.strip_prefix('-'))
                .is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
                }),
        }
    }

    pub fn matches_identity(&self, name: &str, owner_pid: Option<u32>) -> bool {
        if self.kind != NamePatternKind::PidSuffix {
            return self.matches(name);
        }
        let Some(owner_pid) = owner_pid.filter(|pid| *pid > 0) else {
            return false;
        };
        self.canonical_pid_suffix(name) == Some(owner_pid)
    }

    pub fn has_canonical_pid_suffix(&self, name: &str) -> bool {
        self.kind == NamePatternKind::PidSuffix && self.canonical_pid_suffix(name).is_some()
    }

    fn canonical_pid_suffix(&self, name: &str) -> Option<u32> {
        let suffix = name
            .strip_prefix(&self.base)
            .and_then(|suffix| suffix.strip_prefix('-'))?;
        if suffix.is_empty()
            || suffix.starts_with('0')
            || !suffix.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        suffix.parse::<u32>().ok()
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        match (self.kind, other.kind) {
            (NamePatternKind::Exact, _) => other.matches(&self.base),
            (_, NamePatternKind::Exact) => self.matches(&other.base),
            (NamePatternKind::Namespace, NamePatternKind::Namespace) => {
                self.matches(&other.base) || other.matches(&self.base)
            }
            (NamePatternKind::PidSuffix, NamePatternKind::PidSuffix) => self.base == other.base,
            (NamePatternKind::Namespace, NamePatternKind::PidSuffix)
            | (NamePatternKind::PidSuffix, NamePatternKind::Namespace) => {
                let (namespace, pid_suffix) = if self.kind == NamePatternKind::Namespace {
                    (self, other)
                } else {
                    (other, self)
                };
                (namespace.base != pid_suffix.base && namespace.matches(&pid_suffix.base))
                    || pid_suffix.matches(&namespace.base)
            }
        }
    }

    pub fn specificity(&self) -> u8 {
        match self.kind {
            NamePatternKind::Exact => 3,
            NamePatternKind::PidSuffix => 2,
            NamePatternKind::Namespace => 1,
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
    use super::{NamePattern, NamePatternError, NamePatternKind, PathPattern, PathPatternKind};

    #[test]
    fn name_patterns_respect_component_boundaries_and_ascii_pid_suffixes() {
        let namespace = NamePattern::new(NamePatternKind::Namespace, "org.example").unwrap();
        assert!(namespace.matches("org.example"));
        assert!(namespace.matches("org.example.Service"));
        assert!(!namespace.matches("org.examples.Service"));
        assert!(!namespace.matches("org.example-1"));

        let pid = NamePattern::new(NamePatternKind::PidSuffix, "org.example.Worker").unwrap();
        assert!(pid.matches("org.example.Worker-4312"));
        assert!(!pid.matches("org.example.Worker-4312x"));
        assert!(!pid.matches("org.example.Worker-4312.extra"));
        assert!(!pid.matches("org.example.Worker-٤٣١٢"));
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
    fn pid_suffix_patterns_with_nested_decimal_bases_are_disjoint() {
        let broad = NamePattern::new(NamePatternKind::PidSuffix, "org.example.Worker").unwrap();
        let nested = NamePattern::new(NamePatternKind::PidSuffix, "org.example.Worker-1").unwrap();

        assert!(broad.matches("org.example.Worker-1"));
        assert!(nested.matches("org.example.Worker-1-2"));
        assert!(!broad.matches("org.example.Worker-1-2"));
        assert!(!broad.overlaps(&nested));
        assert!(!nested.overlaps(&broad));
    }

    #[test]
    fn pid_suffix_identity_requires_canonical_positive_matching_pid() {
        let pattern = NamePattern::new(NamePatternKind::PidSuffix, "org.example.Worker").unwrap();
        assert!(pattern.matches_identity("org.example.Worker-42", Some(42)));
        assert!(pattern.has_canonical_pid_suffix("org.example.Worker-42"));
        assert!(!pattern.matches_identity("org.example.Worker-42", Some(41)));
        assert!(!pattern.matches_identity("org.example.Worker-42", None));
        assert!(!pattern.matches_identity("org.example.Worker-0", Some(0)));
        assert!(!pattern.matches_identity("org.example.Worker-042", Some(42)));
        assert!(!pattern.has_canonical_pid_suffix("org.example.Worker-042"));
        assert!(!pattern.matches_identity("org.example.Worker-4294967296", Some(42)));
        assert!(!pattern.matches_identity("org.example.Worker-٤٢", Some(42)));
    }
}
