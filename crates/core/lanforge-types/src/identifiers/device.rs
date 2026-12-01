use crate::identifiers::MacAddr;
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt::{self, Display};
use std::str::FromStr;
use ts_rs::TS;

/// Represents a device target identifier, which can be either a hardware MAC address
/// or a lowercase alphanumeric/hyphenated device name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, TS)]
#[ts(type = "string")]
pub enum DeviceIdentifier {
    Mac(MacAddr),
    Name(String),
}

impl Serialize for DeviceIdentifier {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            #[derive(Serialize)]
            enum RawDeviceIdentifier {
                Mac(MacAddr),
                Name(String),
            }
            let raw = match self {
                Self::Mac(mac) => RawDeviceIdentifier::Mac(*mac),
                Self::Name(name) => RawDeviceIdentifier::Name(name.clone()),
            };
            raw.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for DeviceIdentifier {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_str(&s).map_err(DeError::custom)
        } else {
            #[derive(Deserialize)]
            enum RawDeviceIdentifier {
                Mac(MacAddr),
                Name(String),
            }
            let raw = RawDeviceIdentifier::deserialize(deserializer)?;
            match raw {
                RawDeviceIdentifier::Mac(mac) => Ok(Self::Mac(mac)),
                RawDeviceIdentifier::Name(name) => Ok(Self::Name(name)),
            }
        }
    }
}

impl DeviceIdentifier {
    /// Points a reference by name at a renamed device: `Name(old)` becomes `new`. Returns
    /// whether it changed; a MAC reference never does (the MAC did not change).
    pub fn rename_device(&mut self, old: &str, new: &Self) -> bool {
        match self {
            Self::Name(name) if name.eq_ignore_ascii_case(old) => {
                *self = new.clone();
                true
            }
            _ => false,
        }
    }

    /// Returns the string representation of the identifier.
    #[must_use]
    pub fn as_str(&self) -> Cow<'_, str> {
        match self {
            Self::Mac(mac) => Cow::Owned(mac.to_string()),
            Self::Name(name) => Cow::Borrowed(name.as_str()),
        }
    }
}

impl FromStr for DeviceIdentifier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("device identifier cannot be empty".to_string());
        }
        if let Some(mac) = MacAddr::parse(trimmed) {
            Ok(Self::Mac(mac))
        } else {
            let lower = trimmed.to_ascii_lowercase();
            if lower.len() > 63 {
                return Err("device name too long (max 63 characters)".to_string());
            }
            if !lower.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err("device name contains invalid characters (only alphanumeric and hyphens allowed)".to_string());
            }
            if lower.starts_with('-') || lower.ends_with('-') {
                return Err("device name cannot start or end with a hyphen".to_string());
            }
            Ok(Self::Name(lower))
        }
    }
}

impl Display for DeviceIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mac(mac) => write!(f, "{mac}"),
            Self::Name(name) => write!(f, "{name}"),
        }
    }
}
