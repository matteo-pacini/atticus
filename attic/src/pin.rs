//! Pins: named roots that keep store paths in a cache.
//!
//! ## Pin Naming
//!
//! Pin names can be up to 50 characters long and can only consist of
//! ASCII alphanumeric characters (A-Za-z0-9), dashes ('-'), and
//! underscores ('_'). They must also start with an alphanumeric character
//! (e.g., "_pin" is _not_ a valid pin name).

use std::fmt;
use std::str::FromStr;

use lazy_static::lazy_static;
use regex::Regex;
use serde::{Deserialize, Serialize, de};

use crate::error::{AtticError, AtticResult};

#[cfg(test)]
mod tests;

/// The maximum allowable length of a pin name.
pub const MAX_NAME_LENGTH: usize = 50;

lazy_static! {
    static ref PIN_NAME_REGEX: Regex = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-_]{0,49}$").unwrap();
}

/// The name of a pin in a binary cache.
///
/// Names can only consist of ASCII alphanumeric characters (A-Za-z0-9),
/// dashes ('-'), and underscores ('_').
#[derive(Serialize, Deserialize, Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[serde(transparent)]
pub struct PinName(#[serde(deserialize_with = "PinName::deserialize")] String);

impl PinName {
    /// Creates a pin name from a String.
    pub fn new(name: String) -> AtticResult<Self> {
        validate_pin_name(&name)?;
        Ok(Self(name))
    }

    /// Returns the string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Deserializes a potentially-invalid pin name.
    fn deserialize<'de, D>(deserializer: D) -> Result<String, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer).and_then(|s| {
            validate_pin_name(&s).map_err(|e| Error::custom(e.to_string()))?;
            Ok(s)
        })
    }
}

impl fmt::Display for PinName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PinName {
    type Err = AtticError;

    fn from_str(name: &str) -> AtticResult<Self> {
        Self::new(name.to_owned())
    }
}

fn validate_pin_name(name: &str) -> AtticResult<()> {
    if PIN_NAME_REGEX.is_match(name) {
        Ok(())
    } else {
        Err(AtticError::InvalidPinName {
            name: name.to_owned(),
        })
    }
}
