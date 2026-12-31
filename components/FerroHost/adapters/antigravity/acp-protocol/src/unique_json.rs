//! Bounded NDJSON frame validation and strict unique-key JSON deserialization.
//!
//! Rejects oversize frames, empty frames, NUL bytes, embedded newlines, and duplicate JSON
//! object keys at every nesting level (matching the security discipline of the Codex
//! app-server client).

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::{AcpProtocolError, sanitize_error_message};

/// Hard cap on a single NDJSON ACP frame in bytes (2 MiB).
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Validate NDJSON frame invariants before running the JSON parser.
///
/// Rejects oversize lines (`> MAX_FRAME_BYTES`), raw NUL bytes, raw CR/LF newlines, raw C0/DEL/C1
/// control characters (except horizontal tab `\t`), and empty or whitespace-only frames.
pub fn validate_frame(raw: &str) -> Result<&str, AcpProtocolError> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(AcpProtocolError::FrameTooLarge {
            bytes: raw.len(),
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    let bytes = raw.as_bytes();
    if bytes.contains(&b'\0') {
        return Err(AcpProtocolError::InvalidFrame(
            "ACP frame contains a NUL byte".to_owned(),
        ));
    }
    if bytes.iter().any(|&b| b == b'\n' || b == b'\r') {
        return Err(AcpProtocolError::InvalidFrame(
            "ACP frame contains an embedded newline".to_owned(),
        ));
    }
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return Err(AcpProtocolError::InvalidFrame(
            "ACP frame contains a raw control character".to_owned(),
        ));
    }
    if raw.trim().is_empty() {
        return Err(AcpProtocolError::InvalidFrame(
            "ACP frame is empty".to_owned(),
        ));
    }
    Ok(raw)
}

/// Validate one NDJSON frame and deserialize it while rejecting duplicate object keys at
/// every nesting level.
pub fn parse_unique_json_frame(raw: &str) -> Result<Value, AcpProtocolError> {
    let checked = validate_frame(raw)?;
    serde_json::from_str::<UniqueJson>(checked)
        .map(|value| value.0)
        .map_err(|err| AcpProtocolError::InvalidJson(sanitize_error_message(&err.to_string())))
}

/// Look up a field that may use either camelCase or snake_case, allowing identical values when
/// both aliases are present (as emitted by `agy acp 1.6.5`), and rejecting conflicting values.
pub(crate) fn get_field_alias<'a>(
    obj: &'a Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<&'a Value>, AcpProtocolError> {
    match (obj.get(camel), obj.get(snake)) {
        (Some(a), Some(b)) if camel != snake => {
            if a == b {
                Ok(Some(a))
            } else {
                Err(AcpProtocolError::InvalidJsonRpc(format!(
                    "conflicting duplicate alias fields `{camel}` and `{snake}`"
                )))
            }
        }
        (Some(value), _) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

/// Validate a correlation identifier (`request_id`, `messageId`, `clientRequestId`,
/// `optionId`, string JSON-RPC `id`): non-empty, no surrounding whitespace, and no control
/// characters.
pub(crate) fn is_valid_correlation_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
}

/// Look up an optional string field under a camelCase/snake_case alias pair.
///
/// Treats missing or `null` as `Ok(None)`, rejects non-string types, and treats empty or
/// whitespace-only strings as `Ok(None)` when `allow_blank_as_none` is set.
pub(crate) fn get_optional_str_alias(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
    allow_blank_as_none: bool,
) -> Result<Option<String>, AcpProtocolError> {
    match get_field_alias(obj, camel, snake)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if allow_blank_as_none && s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "field `{camel}` must be a string"
        ))),
    }
}

/// Look up a required non-empty string field under a camelCase/snake_case alias pair.
pub(crate) fn get_required_nonempty_str_alias(
    obj: &Map<String, Value>,
    context: &'static str,
    camel: &'static str,
    snake: &'static str,
) -> Result<String, AcpProtocolError> {
    match get_field_alias(obj, camel, snake)? {
        None | Some(Value::Null) => Err(AcpProtocolError::MissingField {
            context,
            field: camel,
        }),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.clone()),
        Some(Value::String(_)) => Err(AcpProtocolError::MissingField {
            context,
            field: camel,
        }),
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "field `{camel}` in {context} must be a string"
        ))),
    }
}

// Unlike `serde_json::Value`'s default deserializer, reject duplicate object keys at *every*
// nesting level so protocol envelopes cannot smuggle shadowed fields.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Bool(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Number(v.into())))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Number::from_f64(v)
                    .map(|number| UniqueJson(Value::Number(number)))
                    .ok_or_else(|| E::custom("invalid number"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::String(v.into())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::String(v)))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }

            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                UniqueJson::deserialize(d)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJson(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(UniqueJson(Value::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, UniqueJson(value))) = map.next_entry::<String, UniqueJson>()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueJson(Value::Object(values)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn accepts_valid_nested_json_with_escaped_newlines() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"result":{"text":"line1\nline2","items":[{"a":1},{"a":2}]}}"#;
        let parsed = parse_unique_json_frame(raw).unwrap();
        assert_eq!(parsed["result"]["text"], json!("line1\nline2"));
        assert_eq!(parsed["result"]["items"][1]["a"], json!(2));
    }

    #[test]
    fn rejects_empty_nul_embedded_newline_and_oversize_frames_before_parsing() {
        for empty in ["", " ", "   \t  "] {
            assert!(
                matches!(
                    parse_unique_json_frame(empty),
                    Err(AcpProtocolError::InvalidFrame(_))
                ),
                "expected InvalidFrame for {empty:?}"
            );
        }

        for bad in [
            "{\"a\":1}\0",
            "{\"a\":\"\0\"}",
            "{\"a\":1}\n",
            "{\"a\":1}\r\n",
            "{\"a\":1}\n{\"b\":2}",
            "{\"a\":\n1}",
            "{\"a\":\"raw\rbreak\"}",
        ] {
            assert!(
                matches!(
                    parse_unique_json_frame(bad),
                    Err(AcpProtocolError::InvalidFrame(_))
                ),
                "expected InvalidFrame for {bad:?}"
            );
        }

        let oversize = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_FRAME_BYTES));
        assert!(oversize.len() > MAX_FRAME_BYTES);
        assert_eq!(
            parse_unique_json_frame(&oversize),
            Err(AcpProtocolError::FrameTooLarge {
                bytes: oversize.len(),
                max_bytes: MAX_FRAME_BYTES,
            })
        );
    }

    #[test]
    fn accepts_exact_max_frame_bytes_boundary() {
        let prefix = "{\"a\":\"";
        let suffix = "\"}";
        let payload_len = MAX_FRAME_BYTES - prefix.len() - suffix.len();
        let exact = format!("{prefix}{}{suffix}", "x".repeat(payload_len));
        assert_eq!(exact.len(), MAX_FRAME_BYTES);
        let parsed = parse_unique_json_frame(&exact).unwrap();
        assert_eq!(parsed["a"].as_str().unwrap().len(), payload_len);
    }

    #[test]
    fn rejects_duplicate_keys_at_top_level_nested_objects_and_arrays() {
        for dup in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"outer":{"k":1,"k":2}}"#,
            r#"{"items":[{"x":1},{"y":2,"y":3}]}"#,
            r#"{"a":{"b":{"c":true,"c":false}}}"#,
            r#"{"a":1,"b":2,"a":1}"#,
        ] {
            assert!(
                matches!(
                    parse_unique_json_frame(dup),
                    Err(AcpProtocolError::InvalidJson(_))
                ),
                "expected duplicate key rejection for {dup}"
            );
        }
    }

    #[test]
    fn rejects_raw_c0_del_and_c1_control_chars_while_allowing_tab_and_escaped_json() {
        for bad in [
            "{\"a\":\"\x1b[31m\"}",
            "{\"a\":1}\x1b",
            "{\"a\":\"\x7f\"}",
            "{\"a\":1}\x7f",
            "{\"a\":\"\u{009b}31m\"}",
            "{\"a\":1}\u{009b}",
            "{\"a\":\"\x07\"}",
            "{\"a\":\"\u{0085}\"}",
        ] {
            assert!(
                matches!(validate_frame(bad), Err(AcpProtocolError::InvalidFrame(_))),
                "expected InvalidFrame for raw control char in {bad:?}"
            );
            assert!(
                matches!(
                    parse_unique_json_frame(bad),
                    Err(AcpProtocolError::InvalidFrame(_))
                ),
                "expected InvalidFrame from parse_unique_json_frame for {bad:?}"
            );
        }

        // Horizontal tab as JSON whitespace and escaped control sequences in JSON strings remain valid.
        let valid = "{\t\"a\":\t\"line1\\nline2\\t\\u001b\"\t}";
        assert_eq!(validate_frame(valid), Ok(valid));
        let parsed = parse_unique_json_frame(valid).unwrap();
        assert_eq!(parsed["a"], json!("line1\nline2\t\x1b"));
    }

    #[test]
    fn get_field_alias_allows_identical_duplicates_and_rejects_conflicting_duplicates() {
        let identical = json!({
            "loadSession": true,
            "load_session": true,
            "mcpCapabilities": { "http": true },
            "mcp_capabilities": { "http": true }
        });
        let obj = identical.as_object().unwrap();
        assert_eq!(
            get_field_alias(obj, "loadSession", "load_session").unwrap(),
            Some(&json!(true))
        );
        assert_eq!(
            get_field_alias(obj, "mcpCapabilities", "mcp_capabilities").unwrap(),
            Some(&json!({ "http": true }))
        );

        let conflicting = json!({
            "loadSession": true,
            "load_session": false,
            "mcpCapabilities": { "http": true },
            "mcp_capabilities": { "http": false }
        });
        let c_obj = conflicting.as_object().unwrap();
        assert!(matches!(
            get_field_alias(c_obj, "loadSession", "load_session"),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
        assert!(matches!(
            get_field_alias(c_obj, "mcpCapabilities", "mcp_capabilities"),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
    }

    #[test]
    fn rejects_trailing_garbage_and_syntax_errors() {
        for bad in [r#"{"a":1}{"b":2}"#, r#"{"a":}"#, "not json"] {
            assert!(
                matches!(
                    parse_unique_json_frame(bad),
                    Err(AcpProtocolError::InvalidJson(_))
                ),
                "expected InvalidJson for {bad}"
            );
        }
    }
}
