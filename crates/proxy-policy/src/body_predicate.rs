use dbus_wire::{BodyValue, Header};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PredicateValue {
    Boolean(bool),
    Integer(i128),
    String(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PredicateCondition {
    Equals(PredicateValue),
    IntegerRange { minimum: i128, maximum: i128 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BodyPredicate {
    index: u8,
    signature: char,
    condition: PredicateCondition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArgumentValue {
    pub index: u8,
    pub signature: char,
    pub value: BodyValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyPredicateError {
    UnsupportedSignature,
    ValueTypeMismatch,
    ValueOutOfRange,
    InvalidRange,
    InvalidIndex,
    InvalidString,
}

impl BodyPredicate {
    pub fn equals(
        index: u8,
        signature: char,
        value: PredicateValue,
    ) -> Result<Self, BodyPredicateError> {
        if index == u8::MAX {
            return Err(BodyPredicateError::InvalidIndex);
        }
        validate_value(signature, &value)?;
        Ok(Self {
            index,
            signature,
            condition: PredicateCondition::Equals(value),
        })
    }

    pub fn range(
        index: u8,
        signature: char,
        minimum: i128,
        maximum: i128,
    ) -> Result<Self, BodyPredicateError> {
        if index == u8::MAX {
            return Err(BodyPredicateError::InvalidIndex);
        }
        validate_integer(signature, minimum)?;
        validate_integer(signature, maximum)?;
        if minimum > maximum {
            return Err(BodyPredicateError::InvalidRange);
        }
        Ok(Self {
            index,
            signature,
            condition: PredicateCondition::IntegerRange { minimum, maximum },
        })
    }

    pub fn index(&self) -> u8 {
        self.index
    }

    pub fn signature(&self) -> char {
        self.signature
    }

    pub fn matches(&self, actual: &BodyValue) -> bool {
        if !value_has_signature(actual, self.signature) {
            return false;
        }
        match &self.condition {
            PredicateCondition::Equals(expected) => value_matches(actual, expected),
            PredicateCondition::IntegerRange { minimum, maximum } => {
                integer_value(actual).is_some_and(|value| value >= *minimum && value <= *maximum)
            }
        }
    }
}

fn validate_value(signature: char, value: &PredicateValue) -> Result<(), BodyPredicateError> {
    match (signature, value) {
        ('s', PredicateValue::String(value)) if !value.as_bytes().contains(&0) => Ok(()),
        ('o', PredicateValue::String(value)) if Header::is_valid_object_path(value) => Ok(()),
        ('g', PredicateValue::String(value)) if Header::is_valid_signature(value) => Ok(()),
        ('b', PredicateValue::Boolean(_)) => Ok(()),
        ('y' | 'n' | 'q' | 'i' | 'u' | 'x' | 't', PredicateValue::Integer(value)) => {
            validate_integer(signature, *value)
        }
        ('s' | 'o' | 'g', PredicateValue::String(_)) => Err(BodyPredicateError::InvalidString),
        ('s' | 'o' | 'g' | 'b' | 'y' | 'n' | 'q' | 'i' | 'u' | 'x' | 't', _) => {
            Err(BodyPredicateError::ValueTypeMismatch)
        }
        _ => Err(BodyPredicateError::UnsupportedSignature),
    }
}

fn validate_integer(signature: char, value: i128) -> Result<(), BodyPredicateError> {
    let (minimum, maximum) = match signature {
        'y' => (0, i128::from(u8::MAX)),
        'n' => (i128::from(i16::MIN), i128::from(i16::MAX)),
        'q' => (0, i128::from(u16::MAX)),
        'i' => (i128::from(i32::MIN), i128::from(i32::MAX)),
        'u' => (0, i128::from(u32::MAX)),
        'x' => (i128::from(i64::MIN), i128::from(i64::MAX)),
        't' => (0, i128::from(u64::MAX)),
        _ => return Err(BodyPredicateError::UnsupportedSignature),
    };
    if (minimum..=maximum).contains(&value) {
        Ok(())
    } else {
        Err(BodyPredicateError::ValueOutOfRange)
    }
}

fn value_has_signature(value: &BodyValue, signature: char) -> bool {
    matches!(
        (value, signature),
        (BodyValue::String(_), 's')
            | (BodyValue::ObjectPath(_), 'o')
            | (BodyValue::Signature(_), 'g')
            | (BodyValue::Boolean(_), 'b')
            | (BodyValue::Byte(_), 'y')
            | (BodyValue::Int16(_), 'n')
            | (BodyValue::Uint16(_), 'q')
            | (BodyValue::Int32(_), 'i')
            | (BodyValue::Uint32(_), 'u')
            | (BodyValue::Int64(_), 'x')
            | (BodyValue::Uint64(_), 't')
    )
}

fn value_matches(actual: &BodyValue, expected: &PredicateValue) -> bool {
    match (actual, expected) {
        (BodyValue::String(actual), PredicateValue::String(expected)) => actual == expected,
        (BodyValue::ObjectPath(actual), PredicateValue::String(expected)) => actual == expected,
        (BodyValue::Signature(actual), PredicateValue::String(expected)) => actual == expected,
        (BodyValue::Boolean(actual), PredicateValue::Boolean(expected)) => actual == expected,
        (actual, PredicateValue::Integer(expected)) => integer_value(actual) == Some(*expected),
        _ => false,
    }
}

fn integer_value(value: &BodyValue) -> Option<i128> {
    match value {
        BodyValue::Byte(value) => Some(i128::from(*value)),
        BodyValue::Int16(value) => Some(i128::from(*value)),
        BodyValue::Uint16(value) => Some(i128::from(*value)),
        BodyValue::Int32(value) => Some(i128::from(*value)),
        BodyValue::Uint32(value) => Some(i128::from(*value)),
        BodyValue::Int64(value) => Some(i128::from(*value)),
        BodyValue::Uint64(value) => Some(i128::from(*value)),
        _ => None,
    }
}
