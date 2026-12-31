//! Typed errors and JSON-RPC 2.0 error classification for the Antigravity ACP protocol.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC application error code indicating ACP authentication is required.
pub const ERR_AUTH_REQUIRED: i64 = -32000;
/// JSON-RPC application error code indicating the requested ACP session does not exist.
pub const ERR_SESSION_NOT_FOUND: i64 = -32002;
/// Standard JSON-RPC 2.0 method-not-found error code.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// Standard JSON-RPC 2.0 invalid-params error code.
pub const ERR_INVALID_PARAMS: i64 = -32602;
/// Maximum number of Unicode scalar values retained in any classified RPC error message.
pub const MAX_RPC_ERROR_MESSAGE_CHARS: usize = 300;

/// Pure protocol error returned by Antigravity ACP frame decoding, validation, and state checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcpProtocolError {
    #[error("ACP frame of {bytes} bytes exceeds maximum {max_bytes} bytes")]
    FrameTooLarge { bytes: usize, max_bytes: usize },
    #[error("invalid ACP frame: {0}")]
    InvalidFrame(String),
    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),
    #[error("invalid JSON-RPC 2.0 message: {0}")]
    InvalidJsonRpc(String),
    #[error("missing required field `{field}` in {context}")]
    MissingField {
        context: &'static str,
        field: &'static str,
    },
    #[error("invalid ACP session id: {0}")]
    InvalidSessionId(String),
    #[error("unsupported ACP protocol version {observed}; expected {expected}")]
    UnsupportedProtocolVersion { expected: u32, observed: u32 },
    #[error("ACP server missing required capability `{0}`")]
    MissingCapability(&'static str),
    #[error("unqualified Antigravity ACP agent version `{0}`")]
    UnqualifiedVersion(String),
    #[error("ACP authentication required: {0}")]
    AuthRequired(String),
    #[error("ACP session not found: {0}")]
    SessionNotFound(String),
    #[error("ACP invalid params: {0}")]
    InvalidParams(String),
    #[error("ACP JSON-RPC error (code {code}): {message}")]
    RpcError { code: i64, message: String },
    #[error("unsupported ACP config value for `{axis}`: `{value}`")]
    UnsupportedConfigValue { axis: &'static str, value: String },
    #[error(
        "privilege escalation refused: cannot move mode from `{from}` to `{to}` without explicit escalation"
    )]
    PrivilegeEscalationRefused { from: String, to: String },
}

/// Decoded JSON-RPC 2.0 error object (`code` + sanitized, bounded `message`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorObject {
    pub code: i64,
    pub message: String,
}

impl RpcErrorObject {
    /// Validate and decode a JSON-RPC 2.0 `error` object.
    pub fn from_value(value: &Value) -> Result<Self, AcpProtocolError> {
        let obj = value.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("JSON-RPC `error` must be a JSON object".to_owned())
        })?;
        let code = obj.get("code").and_then(Value::as_i64).ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC `error.code` must be a signed 64-bit integer".to_owned(),
            )
        })?;
        let message = obj.get("message").and_then(Value::as_str).ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("JSON-RPC `error.message` must be a string".to_owned())
        })?;
        Ok(Self {
            code,
            message: sanitize_error_message(message),
        })
    }

    /// Classify this error object into a typed [`AcpProtocolError`].
    pub fn into_protocol_error(&self) -> AcpProtocolError {
        classify_rpc_error(self.code, &self.message)
    }
}

/// Strip control characters and truncate an untrusted RPC error message safely at
/// [`MAX_RPC_ERROR_MESSAGE_CHARS`] Unicode scalar values.
pub fn sanitize_error_message(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    if cleaned.chars().count() <= MAX_RPC_ERROR_MESSAGE_CHARS {
        return cleaned;
    }
    let mut truncated: String = cleaned
        .chars()
        .take(MAX_RPC_ERROR_MESSAGE_CHARS.saturating_sub(3))
        .collect();
    truncated.push_str("...");
    truncated
}

/// Classify a JSON-RPC error code and message into a typed [`AcpProtocolError`].
pub fn classify_rpc_error(code: i64, message: &str) -> AcpProtocolError {
    let sanitized = sanitize_error_message(message);
    match code {
        ERR_AUTH_REQUIRED => AcpProtocolError::AuthRequired(sanitized),
        ERR_SESSION_NOT_FOUND => AcpProtocolError::SessionNotFound(sanitized),
        ERR_INVALID_PARAMS => AcpProtocolError::InvalidParams(sanitized),
        _ => AcpProtocolError::RpcError {
            code,
            message: sanitized,
        },
    }
}

/// Validate a JSON-RPC `error` object and classify it into a typed [`AcpProtocolError`].
pub fn classify_rpc_error_value(error: &Value) -> Result<AcpProtocolError, AcpProtocolError> {
    Ok(RpcErrorObject::from_value(error)?.into_protocol_error())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn classifies_well_known_acp_and_jsonrpc_error_codes() {
        assert_eq!(
            classify_rpc_error(ERR_AUTH_REQUIRED, "sign in required"),
            AcpProtocolError::AuthRequired("sign in required".to_owned())
        );
        assert_eq!(
            classify_rpc_error(ERR_SESSION_NOT_FOUND, "missing session"),
            AcpProtocolError::SessionNotFound("missing session".to_owned())
        );
        assert_eq!(
            classify_rpc_error(ERR_INVALID_PARAMS, "bad param"),
            AcpProtocolError::InvalidParams("bad param".to_owned())
        );
        assert_eq!(
            classify_rpc_error(ERR_METHOD_NOT_FOUND, "method not found"),
            AcpProtocolError::RpcError {
                code: ERR_METHOD_NOT_FOUND,
                message: "method not found".to_owned(),
            }
        );
        assert_eq!(
            classify_rpc_error(-32603, "internal error"),
            AcpProtocolError::RpcError {
                code: -32603,
                message: "internal error".to_owned(),
            }
        );
    }

    #[test]
    fn truncates_long_and_multibyte_error_messages_safely_at_300_chars() {
        let exact = "a".repeat(MAX_RPC_ERROR_MESSAGE_CHARS);
        assert_eq!(sanitize_error_message(&exact), exact);

        let long_ascii = "x".repeat(500);
        let err = classify_rpc_error(-32099, &long_ascii);
        match err {
            AcpProtocolError::RpcError { code, message } => {
                assert_eq!(code, -32099);
                assert_eq!(message.chars().count(), MAX_RPC_ERROR_MESSAGE_CHARS);
                assert!(message.ends_with("..."));
            }
            other => panic!("expected RpcError, got {other:?}"),
        }

        // Multi-byte UTF-8 characters must not split code points or panic.
        let long_unicode = "🦀".repeat(350);
        let sanitized = sanitize_error_message(&long_unicode);
        assert_eq!(sanitized.chars().count(), MAX_RPC_ERROR_MESSAGE_CHARS);
        assert!(sanitized.ends_with("..."));
        assert!(sanitized.starts_with('🦀'));
    }

    #[test]
    fn strips_control_characters_from_error_messages() {
        let raw = "bad\x1b[31m\n\r\tinput\0here";
        assert_eq!(sanitize_error_message(raw), "bad[31minputhere");
    }

    #[test]
    fn classifies_json_error_values_and_rejects_malformed_shapes() {
        assert_eq!(
            classify_rpc_error_value(&json!({
                "code": ERR_AUTH_REQUIRED,
                "message": "login expired",
                "data": {"secret": "ignored"}
            })),
            Ok(AcpProtocolError::AuthRequired("login expired".to_owned()))
        );
        for malformed in [
            json!(null),
            json!("error"),
            json!({}),
            json!({"code": "not-int", "message": "x"}),
            json!({"code": -32000.5, "message": "x"}),
            json!({"code": -32000}),
            json!({"code": -32000, "message": 123}),
        ] {
            assert!(
                matches!(
                    classify_rpc_error_value(&malformed),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for {malformed}"
            );
        }
    }
}
