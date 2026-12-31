//! Strict ACP session identity validation.
//!
//! Antigravity ACP identifies every session by a lowercase, non-nil canonical 36-character
//! UUID (`8-4-4-4-12`). Persona names, relative selectors, uppercase UUIDs, whitespace,
//! control characters, and the nil UUID are refused at the protocol boundary.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::error::AcpProtocolError;

/// Validated lowercase non-nil canonical 36-character UUID identifying an Antigravity ACP
/// session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AcpSessionId(String);

impl AcpSessionId {
    /// Strictly parse a lowercase, non-nil 36-character canonical UUID (`8-4-4-4-12`).
    pub fn parse(raw: &str) -> Result<Self, AcpProtocolError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 36 {
            return Err(AcpProtocolError::InvalidSessionId(
                "ACP session id must be a 36-character canonical lowercase UUID".to_owned(),
            ));
        }

        let mut has_nonzero = false;
        for (index, &byte) in bytes.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(AcpProtocolError::InvalidSessionId(
                        "ACP session id must use canonical 8-4-4-4-12 hyphen positions".to_owned(),
                    ));
                }
            } else {
                match byte {
                    b'0' => {}
                    b'1'..=b'9' | b'a'..=b'f' => has_nonzero = true,
                    _ => {
                        return Err(AcpProtocolError::InvalidSessionId(
                            "ACP session id must contain only lowercase ASCII hex digits"
                                .to_owned(),
                        ));
                    }
                }
            }
        }

        if !has_nonzero {
            return Err(AcpProtocolError::InvalidSessionId(
                "ACP session id must not be the nil UUID".to_owned(),
            ));
        }

        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated canonical UUID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for AcpSessionId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for AcpSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AcpSessionId {
    type Err = AcpProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for AcpSessionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_lowercase_non_nil_uuids() {
        for valid in [
            "550e8400-e29b-41d4-a716-446655440000",
            "01950123-4567-789a-bcde-0123456789ab",
            "00000000-0000-0000-0000-000000000001",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ] {
            let parsed = AcpSessionId::parse(valid).unwrap();
            assert_eq!(parsed.as_str(), valid);
            assert_eq!(parsed.to_string(), valid);
            let roundtrip: AcpSessionId =
                serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
            assert_eq!(roundtrip, parsed);
        }
    }

    #[test]
    fn rejects_empty_whitespace_uppercase_nil_personas_selectors_and_control_chars() {
        for invalid in [
            "",
            "   ",
            "00000000-0000-0000-0000-000000000000",
            "550E8400-e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-44665544000A",
            " 550e8400-e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-446655440000 ",
            "550e8400-e29b-41d4-a716-446655440000\n",
            "550e8400e29b41d4a716446655440000",
            "550e8400-e29b-41d4-a716-44665544000g",
            "550e8400-e29b-41d4-a716-44665544000\x00",
            "550e8400-e29b-41d4-a716-44665544000",
            "550e8400-e29b-41d4-a716-4466554400000",
            "550e8400_e29b-41d4-a716-446655440000",
            "550e8400-e29b4-1d4-a716-446655440000",
            "ferris",
            "antigravity:ferris",
            "latest",
            "current",
            "../550e8400-e29b-41d4-a716-446655440000",
        ] {
            assert!(
                matches!(
                    AcpSessionId::parse(invalid),
                    Err(AcpProtocolError::InvalidSessionId(_))
                ),
                "expected InvalidSessionId for {invalid:?}"
            );
            let quoted = serde_json::to_string(invalid).unwrap();
            assert!(
                serde_json::from_str::<AcpSessionId>(&quoted).is_err(),
                "expected serde rejection for {invalid:?}"
            );
        }
    }
}
