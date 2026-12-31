//! Typed client errors for the supervised Antigravity ACP controller and clean conversion to
//! [`VendorAdapterError`].

use ferrohost_antigravity_acp_protocol::{
    AcpProtocolError, ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS, ERR_SESSION_NOT_FOUND, RpcErrorObject,
};
use ferrohost_contracts::VendorAdapterError;
use ferrohost_contracts::interactive::InteractiveHold;

use crate::session::VENDOR_ID;

/// Typed error returned by Antigravity ACP client lifecycle, transport, configuration, and
/// RPC operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcpClientError {
    #[error("ACP authentication required (code -32000): {0}")]
    AuthRequired(String),
    #[error("ACP session not found (code -32002): {0}")]
    SessionNotFound(String),
    #[error("invalid ACP client configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid ACP client argument: {0}")]
    InvalidArgument(String),
    #[error(
        "privilege escalation refused: cannot move mode from `{from}` to `{to}` without explicit escalation"
    )]
    PrivilegeEscalationRefused { from: String, to: String },
    #[error("missing or invalid ACP session identity: {0}")]
    MissingIdentity(String),
    #[error("ACP session identity mismatch: {0}")]
    IdentityMismatch(String),
    #[error("ACP operation `{operation}` is unsupported: {reason}")]
    Unsupported { operation: String, reason: String },
    #[error("ACP operation timed out after {timeout_ms}ms during `{stage}`")]
    Timeout { stage: String, timeout_ms: u64 },
    #[error("ACP server process has exited: {0}")]
    Exited(String),
    #[error("ACP session is busy: {0}")]
    Busy(String),
    #[error("ACP transport error: {0}")]
    Transport(String),
    #[error("ACP protocol error: {0}")]
    Protocol(AcpProtocolError),
}

impl AcpClientError {
    /// Classify a server-returned JSON-RPC error object into a typed [`AcpClientError`],
    /// preserving `-32602` as [`AcpProtocolError::InvalidParams`] distinct from local
    /// [`Self::InvalidArgument`] errors.
    pub fn from_rpc_error(err: &RpcErrorObject) -> Self {
        match err.into_protocol_error() {
            AcpProtocolError::AuthRequired(msg) => Self::AuthRequired(msg),
            AcpProtocolError::SessionNotFound(msg) => Self::SessionNotFound(msg),
            AcpProtocolError::InvalidParams(msg) => {
                Self::Protocol(AcpProtocolError::InvalidParams(msg))
            }
            other => Self::Protocol(other),
        }
    }

    /// Return the JSON-RPC error code when this error originated from a server JSON-RPC error.
    pub fn rpc_error_code(&self) -> Option<i64> {
        match self {
            Self::AuthRequired(_) => Some(ERR_AUTH_REQUIRED),
            Self::SessionNotFound(_) => Some(ERR_SESSION_NOT_FOUND),
            Self::Protocol(AcpProtocolError::InvalidParams(_)) => Some(ERR_INVALID_PARAMS),
            Self::Protocol(AcpProtocolError::RpcError { code, .. }) => Some(*code),
            _ => None,
        }
    }

    /// Convert this client error into the shared [`VendorAdapterError`] contract type while
    /// preserving exact error semantics and JSON-RPC error codes.
    pub fn to_vendor_adapter_error(&self) -> VendorAdapterError {
        let vendor = VENDOR_ID.to_owned();
        match self {
            Self::AuthRequired(reason) => VendorAdapterError::PermissionRefused {
                vendor,
                reason: format!("ACP authentication required (code {ERR_AUTH_REQUIRED}): {reason}"),
            },
            Self::PrivilegeEscalationRefused { from, to } => {
                VendorAdapterError::PermissionRefused {
                    vendor,
                    reason: format!(
                        "privilege escalation refused: cannot move mode from `{from}` to `{to}` without explicit escalation"
                    ),
                }
            }
            Self::SessionNotFound(reason) => VendorAdapterError::MissingSessionIdentity {
                vendor,
                reason: format!("ACP session not found (code {ERR_SESSION_NOT_FOUND}): {reason}"),
            },
            Self::MissingIdentity(reason) => VendorAdapterError::MissingSessionIdentity {
                vendor,
                reason: reason.clone(),
            },
            Self::IdentityMismatch(reason) => VendorAdapterError::MissingSessionIdentity {
                vendor,
                reason: format!("session identity mismatch: {reason}"),
            },
            Self::InvalidConfig(reason) | Self::InvalidArgument(reason) => {
                VendorAdapterError::InvalidConfig {
                    vendor,
                    reason: reason.clone(),
                }
            }
            Self::Unsupported { operation, reason } => VendorAdapterError::Unsupported {
                vendor,
                operation: operation.clone(),
                reason: reason.clone(),
            },
            Self::Timeout { stage, timeout_ms } => VendorAdapterError::Transport {
                vendor,
                reason: format!("timed out after {timeout_ms}ms during `{stage}`"),
            },
            Self::Exited(reason) => VendorAdapterError::Transport {
                vendor,
                reason: format!("ACP server process exited: {reason}"),
            },
            Self::Transport(reason) => VendorAdapterError::Transport {
                vendor,
                reason: reason.clone(),
            },
            Self::Busy(reason) => VendorAdapterError::Protocol {
                vendor,
                reason: format!("ACP session is busy: {reason}"),
            },
            Self::Protocol(err) => VendorAdapterError::Protocol {
                vendor,
                reason: err.to_string(),
            },
        }
    }
}

impl From<AcpClientError> for VendorAdapterError {
    fn from(value: AcpClientError) -> Self {
        value.to_vendor_adapter_error()
    }
}

impl From<AcpProtocolError> for AcpClientError {
    fn from(value: AcpProtocolError) -> Self {
        match value {
            AcpProtocolError::AuthRequired(msg) => Self::AuthRequired(msg),
            AcpProtocolError::SessionNotFound(msg) => Self::SessionNotFound(msg),
            AcpProtocolError::PrivilegeEscalationRefused { from, to } => {
                Self::PrivilegeEscalationRefused { from, to }
            }
            AcpProtocolError::UnsupportedConfigValue { axis, value } => Self::InvalidConfig(
                format!("unsupported ACP config value for `{axis}`: `{value}`"),
            ),
            AcpProtocolError::InvalidParams(msg) => Self::InvalidArgument(msg),
            AcpProtocolError::InvalidSessionId(msg) => Self::MissingIdentity(msg),
            AcpProtocolError::UnsupportedProtocolVersion { expected, observed } => {
                Self::Unsupported {
                    operation: "initialize".to_owned(),
                    reason: format!(
                        "unsupported ACP protocol version {observed}; expected {expected}"
                    ),
                }
            }
            AcpProtocolError::MissingCapability(cap) => Self::Unsupported {
                operation: cap.to_owned(),
                reason: format!("ACP server missing required capability `{cap}`"),
            },
            AcpProtocolError::UnqualifiedVersion(ver) => Self::Unsupported {
                operation: "initialize".to_owned(),
                reason: format!("unqualified Antigravity ACP agent version `{ver}`"),
            },
            other => Self::Protocol(other),
        }
    }
}

impl From<InteractiveHold> for AcpClientError {
    fn from(value: InteractiveHold) -> Self {
        match value {
            InteractiveHold::Unsupported(op) => Self::Unsupported {
                operation: format!("{op:?}"),
                reason: value.to_string(),
            },
            InteractiveHold::UnqualifiedVersion(op) => Self::Unsupported {
                operation: format!("{op:?}"),
                reason: value.to_string(),
            },
            InteractiveHold::MissingIdentity => Self::MissingIdentity(value.to_string()),
            InteractiveHold::IdentityMismatch => Self::IdentityMismatch(value.to_string()),
            InteractiveHold::StalePermission => Self::InvalidConfig(value.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_all_error_semantics_across_protocol_and_vendor_adapter_mappings() {
        let auth = AcpClientError::from(AcpProtocolError::AuthRequired("sign in".into()));
        assert_eq!(auth.rpc_error_code(), Some(ERR_AUTH_REQUIRED));
        assert!(matches!(
            VendorAdapterError::from(auth),
            VendorAdapterError::PermissionRefused { ref vendor, ref reason }
                if vendor == "antigravity" && reason.contains("-32000")
        ));

        let missing_sess =
            AcpClientError::from(AcpProtocolError::SessionNotFound("not found".into()));
        assert_eq!(missing_sess.rpc_error_code(), Some(ERR_SESSION_NOT_FOUND));
        assert!(matches!(
            VendorAdapterError::from(missing_sess),
            VendorAdapterError::MissingSessionIdentity { ref vendor, ref reason }
                if vendor == "antigravity" && reason.contains("-32002")
        ));

        let escalation = AcpClientError::from(AcpProtocolError::PrivilegeEscalationRefused {
            from: "default".into(),
            to: "auto".into(),
        });
        assert!(matches!(
            VendorAdapterError::from(escalation),
            VendorAdapterError::PermissionRefused { ref reason, .. }
                if reason.contains("privilege escalation refused")
        ));

        let invalid_cfg = AcpClientError::from(AcpProtocolError::UnsupportedConfigValue {
            axis: "thought_level",
            value: "xhigh".into(),
        });
        assert!(matches!(
            VendorAdapterError::from(invalid_cfg),
            VendorAdapterError::InvalidConfig { .. }
        ));

        let missing_id = AcpClientError::from(AcpProtocolError::InvalidSessionId("bad".into()));
        assert!(matches!(
            VendorAdapterError::from(missing_id),
            VendorAdapterError::MissingSessionIdentity { .. }
        ));

        let timeout = AcpClientError::Timeout {
            stage: "initialize".into(),
            timeout_ms: 500,
        };
        assert!(matches!(
            VendorAdapterError::from(timeout),
            VendorAdapterError::Transport { ref reason, .. } if reason.contains("500ms")
        ));

        let exited = AcpClientError::Exited("SIGKILL".into());
        assert!(matches!(
            VendorAdapterError::from(exited),
            VendorAdapterError::Transport { ref reason, .. } if reason.contains("SIGKILL")
        ));

        let busy = AcpClientError::Busy("turn active".into());
        assert!(matches!(
            VendorAdapterError::from(busy),
            VendorAdapterError::Protocol { ref reason, .. } if reason.contains("busy")
        ));

        let unsupported = AcpClientError::from(AcpProtocolError::MissingCapability("loadSession"));
        assert!(matches!(
            VendorAdapterError::from(unsupported),
            VendorAdapterError::Unsupported { ref operation, .. } if operation == "loadSession"
        ));

        // Local validation/encoding InvalidParams maps to InvalidArgument (no server RPC code),
        // distinct from server JSON-RPC -32602.
        let local_invalid = AcpClientError::from(AcpProtocolError::InvalidParams(
            "cwd must not be empty".into(),
        ));
        assert!(matches!(local_invalid, AcpClientError::InvalidArgument(_)));
        assert_eq!(local_invalid.rpc_error_code(), None);
        assert!(matches!(
            VendorAdapterError::from(local_invalid),
            VendorAdapterError::InvalidConfig { .. }
        ));

        let server_invalid = AcpClientError::from_rpc_error(&RpcErrorObject {
            code: ERR_INVALID_PARAMS,
            message: "server rejected params".into(),
        });
        assert!(matches!(
            server_invalid,
            AcpClientError::Protocol(AcpProtocolError::InvalidParams(_))
        ));
        assert_eq!(server_invalid.rpc_error_code(), Some(ERR_INVALID_PARAMS));
        assert!(matches!(
            VendorAdapterError::from(server_invalid),
            VendorAdapterError::Protocol { .. }
        ));
    }
}
