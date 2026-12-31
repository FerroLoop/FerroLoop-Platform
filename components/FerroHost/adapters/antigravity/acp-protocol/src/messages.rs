//! Pure JSON-RPC 2.0 ACP request encoders, strict incoming frame decoder, and typed decoders
//! for `session/*` methods, permission requests, and streaming session updates.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::{Map, Value, json};

use crate::capabilities::ACP_PROTOCOL_VERSION;
use crate::config::AcpSessionConfig;
use crate::error::{AcpProtocolError, RpcErrorObject};
use crate::identity::AcpSessionId;
use crate::unique_json::{
    MAX_FRAME_BYTES, get_field_alias, get_optional_str_alias, get_required_nonempty_str_alias,
    is_valid_correlation_id, parse_unique_json_frame,
};

/// JSON-RPC 2.0 request/response identifier.
///
/// `agy acp 1.6.5` sends string IDs (such as `"1"`) on server-initiated
/// `session/request_permission` requests; callers MUST echo back the exact wire type.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RpcId {
    Number(i64),
    String(String),
}

impl RpcId {
    /// Parse a JSON-RPC `id` field, rejecting `null`, floats, booleans, arrays, objects,
    /// empty strings, and control characters.
    pub fn from_value(value: &Value) -> Result<Self, AcpProtocolError> {
        match value {
            Value::Number(n) => n.as_i64().map(Self::Number).ok_or_else(|| {
                AcpProtocolError::InvalidJsonRpc(
                    "JSON-RPC numeric `id` must be a signed 64-bit integer".to_owned(),
                )
            }),
            Value::String(s) => {
                if s.is_empty() || s.chars().any(char::is_control) {
                    return Err(AcpProtocolError::InvalidJsonRpc(
                        "JSON-RPC string `id` must be non-empty without control characters"
                            .to_owned(),
                    ));
                }
                Ok(Self::String(s.clone()))
            }
            _ => Err(AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC `id` must be an integer or string".to_owned(),
            )),
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::Number(n) => Value::Number((*n).into()),
            Self::String(s) => Value::String(s.clone()),
        }
    }
}

impl From<i64> for RpcId {
    fn from(value: i64) -> Self {
        Self::Number(value)
    }
}

impl From<String> for RpcId {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for RpcId {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl fmt::Display for RpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

impl Serialize for RpcId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Number(n) => serializer.serialize_i64(*n),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

impl<'de> Deserialize<'de> for RpcId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Self::from_value(&value).map_err(de::Error::custom)
    }
}

/// Decoded top-level JSON-RPC 2.0 ACP wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingMessage {
    Response {
        id: RpcId,
        result: Value,
    },
    ErrorResponse {
        id: RpcId,
        error: RpcErrorObject,
    },
    ServerRequest {
        id: RpcId,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
}

/// Decode one NDJSON ACP wire line into a validated [`IncomingMessage`].
///
/// Enforces [`MAX_FRAME_BYTES`], strict unique JSON object keys at every nesting level,
/// `"jsonrpc": "2.0"`, and rejects responses carrying both `result` and `error` (including
/// `"error": null` alongside `result`).
pub fn decode_incoming_line(line: &str) -> Result<IncomingMessage, AcpProtocolError> {
    let value = parse_unique_json_frame(line)?;
    let Value::Object(mut obj) = value else {
        return Err(AcpProtocolError::InvalidJsonRpc(
            "JSON-RPC message must be a JSON object".to_owned(),
        ));
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(AcpProtocolError::InvalidJsonRpc(
            "JSON-RPC envelope must specify `\"jsonrpc\": \"2.0\"`".to_owned(),
        ));
    }

    let has_method = obj.contains_key("method");
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    let has_id = obj.contains_key("id");

    if has_method {
        if has_result || has_error {
            return Err(AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC request/notification must not contain `result` or `error`".to_owned(),
            ));
        }
        let method = match obj.remove("method") {
            Some(Value::String(m)) if !m.trim().is_empty() && !m.chars().any(char::is_control) => m,
            _ => {
                return Err(AcpProtocolError::InvalidJsonRpc(
                    "JSON-RPC `method` must be a non-empty string without control characters"
                        .to_owned(),
                ));
            }
        };
        let params = match obj.remove("params") {
            None => Value::Null,
            Some(v @ (Value::Object(_) | Value::Array(_) | Value::Null)) => v,
            Some(_) => {
                return Err(AcpProtocolError::InvalidJsonRpc(
                    "JSON-RPC `params` must be an object, array, or null".to_owned(),
                ));
            }
        };
        if has_id {
            let id_val = obj.remove("id").unwrap_or(Value::Null);
            let id = RpcId::from_value(&id_val)?;
            Ok(IncomingMessage::ServerRequest { id, method, params })
        } else {
            Ok(IncomingMessage::Notification { method, params })
        }
    } else {
        if !has_id {
            return Err(AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC response must include `id`".to_owned(),
            ));
        }
        let id_val = obj.remove("id").unwrap_or(Value::Null);
        let id = RpcId::from_value(&id_val)?;
        match (has_result, has_error) {
            (true, true) => Err(AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC response must not contain both `result` and `error`".to_owned(),
            )),
            (false, false) => Err(AcpProtocolError::InvalidJsonRpc(
                "JSON-RPC response must contain either `result` or `error`".to_owned(),
            )),
            (true, false) => {
                let result = obj.remove("result").unwrap_or(Value::Null);
                Ok(IncomingMessage::Response { id, result })
            }
            (false, true) => {
                let err_val = obj.remove("error").unwrap_or(Value::Null);
                let error = RpcErrorObject::from_value(&err_val)?;
                Ok(IncomingMessage::ErrorResponse { id, error })
            }
        }
    }
}

/// Build an optional `_meta` object carrying a caller correlation `clientRequestId`.
pub fn prompt_meta_with_request_id(client_request_id: &str) -> Value {
    json!({ "clientRequestId": client_request_id })
}

/// Encode an ACP `initialize` request frame.
pub fn encode_initialize(
    id: RpcId,
    client_name: &str,
    client_version: &str,
) -> Result<String, AcpProtocolError> {
    validate_nonempty_param("client_name", client_name)?;
    validate_nonempty_param("client_version", client_version)?;
    validate_rpc_id(&id)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "initialize",
        "params": {
            "protocolVersion": ACP_PROTOCOL_VERSION,
            "clientCapabilities": {},
            "clientInfo": {
                "name": client_name,
                "version": client_version,
            },
        },
    }))
}

/// Encode an ACP `session/new` request frame.
pub fn encode_session_new(
    id: RpcId,
    cwd: &str,
    mcp_servers: &[Value],
    system_prompt_append: Option<&str>,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    validate_nonempty_param("cwd", cwd)?;
    validate_mcp_servers(mcp_servers)?;

    let mut params = Map::new();
    params.insert("cwd".to_owned(), Value::String(cwd.to_owned()));
    params.insert("mcpServers".to_owned(), Value::Array(mcp_servers.to_vec()));
    if let Some(append) = system_prompt_append {
        params.insert(
            "_meta".to_owned(),
            json!({
                "antigravity": {
                    "systemPrompt": {
                        "append": append,
                    },
                },
            }),
        );
    }

    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/new",
        "params": Value::Object(params),
    }))
}

/// Encode an ACP `session/list` request frame.
pub fn encode_session_list(id: RpcId, cwd: Option<&str>) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    let mut params = Map::new();
    if let Some(dir) = cwd {
        validate_nonempty_param("cwd", dir)?;
        params.insert("cwd".to_owned(), Value::String(dir.to_owned()));
    }
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/list",
        "params": Value::Object(params),
    }))
}

/// Encode an ACP `session/load` request frame.
pub fn encode_session_load(
    id: RpcId,
    session_id: &AcpSessionId,
    cwd: &str,
    mcp_servers: &[Value],
) -> Result<String, AcpProtocolError> {
    encode_session_scoped_open("session/load", id, session_id, cwd, mcp_servers)
}

/// Encode an ACP `session/resume` request frame.
pub fn encode_session_resume(
    id: RpcId,
    session_id: &AcpSessionId,
    cwd: &str,
    mcp_servers: &[Value],
) -> Result<String, AcpProtocolError> {
    encode_session_scoped_open("session/resume", id, session_id, cwd, mcp_servers)
}

/// Encode an ACP `session/fork` request frame.
pub fn encode_session_fork(
    id: RpcId,
    session_id: &AcpSessionId,
    cwd: &str,
    mcp_servers: &[Value],
) -> Result<String, AcpProtocolError> {
    encode_session_scoped_open("session/fork", id, session_id, cwd, mcp_servers)
}

fn encode_session_scoped_open(
    method: &'static str,
    id: RpcId,
    session_id: &AcpSessionId,
    cwd: &str,
    mcp_servers: &[Value],
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    validate_nonempty_param("cwd", cwd)?;
    validate_mcp_servers(mcp_servers)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": method,
        "params": {
            "sessionId": session_id.as_str(),
            "cwd": cwd,
            "mcpServers": mcp_servers,
        },
    }))
}

/// Encode an ACP `session/close` request frame.
pub fn encode_session_close(
    id: RpcId,
    session_id: &AcpSessionId,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/close",
        "params": {
            "sessionId": session_id.as_str(),
        },
    }))
}

/// Encode an ACP `session/set_config_option` request frame.
pub fn encode_set_config_option(
    id: RpcId,
    session_id: &AcpSessionId,
    config_id: &str,
    value: &str,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    validate_nonempty_param("config_id", config_id)?;
    validate_nonempty_param("value", value)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/set_config_option",
        "params": {
            "sessionId": session_id.as_str(),
            "configId": config_id,
            "value": value,
        },
    }))
}

/// Encode an ACP `session/set_mode` request frame.
pub fn encode_set_mode(
    id: RpcId,
    session_id: &AcpSessionId,
    mode_id: &str,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    validate_nonempty_param("mode_id", mode_id)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/set_mode",
        "params": {
            "sessionId": session_id.as_str(),
            "modeId": mode_id,
        },
    }))
}

/// Encode an ACP `session/prompt` request frame.
///
/// Operator prompt `text` is encoded verbatim with ZERO marker injection or mutation. Any
/// correlation metadata MUST be passed separately in `meta` (`_meta`).
pub fn encode_session_prompt(
    id: RpcId,
    session_id: &AcpSessionId,
    text: &str,
    meta: Option<&Value>,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&id)?;
    let mut params = Map::new();
    params.insert(
        "sessionId".to_owned(),
        Value::String(session_id.as_str().to_owned()),
    );
    params.insert(
        "prompt".to_owned(),
        json!([
            {
                "type": "text",
                "text": text,
            }
        ]),
    );
    if let Some(meta_val) = meta {
        if !meta_val.is_object() {
            return Err(AcpProtocolError::InvalidParams(
                "`_meta` on `session/prompt` must be a JSON object".to_owned(),
            ));
        }
        params.insert("_meta".to_owned(), meta_val.clone());
    }
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": id.to_json_value(),
        "method": "session/prompt",
        "params": Value::Object(params),
    }))
}

/// Encode an ACP `session/cancel` JSON-RPC 2.0 notification (no `id` field).
pub fn encode_session_cancel(session_id: &AcpSessionId) -> Result<String, AcpProtocolError> {
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "method": "session/cancel",
        "params": {
            "sessionId": session_id.as_str(),
        },
    }))
}

/// Encode a JSON-RPC 2.0 response selecting `option_id` for a server `session/request_permission`
/// request. Echoes `rpc_id` with its exact wire type (`Number` or `String`).
pub fn encode_permission_selected(
    rpc_id: RpcId,
    option_id: &str,
) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&rpc_id)?;
    if !is_valid_correlation_id(option_id) {
        return Err(AcpProtocolError::InvalidParams(
            "`option_id` must be non-empty without surrounding whitespace or control characters"
                .to_owned(),
        ));
    }
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": rpc_id.to_json_value(),
        "result": {
            "outcome": {
                "outcome": "selected",
                "optionId": option_id,
            },
        },
    }))
}

/// Encode a JSON-RPC 2.0 response cancelling a server `session/request_permission` request.
pub fn encode_permission_cancelled(rpc_id: RpcId) -> Result<String, AcpProtocolError> {
    validate_rpc_id(&rpc_id)?;
    serialize_frame(&json!({
        "jsonrpc": "2.0",
        "id": rpc_id.to_json_value(),
        "result": {
            "outcome": {
                "outcome": "cancelled",
            },
        },
    }))
}

// ---------------------------------------------------------------------------
// Typed response, server-request, and notification decoders
// ---------------------------------------------------------------------------

/// Decoded result of `session/new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNewResult {
    pub session_id: AcpSessionId,
    pub config: AcpSessionConfig,
}

/// Decoded result of `session/load`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLoadResult {
    pub session_id: Option<AcpSessionId>,
    pub config: AcpSessionConfig,
}

/// Decoded result of `session/resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResumeResult {
    pub session_id: Option<AcpSessionId>,
    pub config: AcpSessionConfig,
}

/// Decoded result of `session/fork`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkResult {
    pub session_id: AcpSessionId,
    pub config: AcpSessionConfig,
}

/// One session entry returned by `session/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpSessionInfo {
    pub session_id: AcpSessionId,
    pub cwd: Option<String>,
    pub title: Option<String>,
    pub updated_at: Option<String>,
}

/// Decoded result of `session/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListResult {
    pub sessions: Vec<AcpSessionInfo>,
    pub next_cursor: Option<String>,
}

/// Decoded result of `session/set_config_option`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetConfigOptionResult {
    pub config: AcpSessionConfig,
}

/// ACP prompt completion stop reason.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpStopReason {
    EndTurn,
    MaxTokens,
    MaxTurnRequests,
    Refusal,
    Cancelled,
    Other(String),
}

impl AcpStopReason {
    fn from_wire(raw: &str) -> Self {
        match raw {
            "end_turn" => Self::EndTurn,
            "max_tokens" => Self::MaxTokens,
            "max_turn_requests" => Self::MaxTurnRequests,
            "refusal" => Self::Refusal,
            "cancelled" => Self::Cancelled,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Per-turn token usage decoded from a `session/prompt` result (`usage` or
/// `_meta.antigravity.turnUsage`) or a `usage_update` notification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpTurnUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub thought_tokens: Option<u64>,
    pub cached_read_tokens: Option<u64>,
    pub cached_write_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

/// Decoded result of `session/prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptResult {
    pub stop_reason: AcpStopReason,
    pub usage: Option<AcpTurnUsage>,
}

/// Lifecycle state of an ACP tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpToolCallStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

impl AcpToolCallStatus {
    /// Returns `true` when the tool call has reached a terminal state.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Returns `true` when the tool call is still active (`Pending` or `InProgress`).
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::InProgress)
    }

    fn from_wire(raw: &str) -> Result<Self, AcpProtocolError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "in_progress" => Ok(Self::InProgress),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(AcpProtocolError::InvalidJsonRpc(format!(
                "unknown ACP tool call status `{other}`"
            ))),
        }
    }
}

/// Kind of option offered on `session/request_permission`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpPermissionOptionKind {
    AllowOnce,
    AllowAlways,
    RejectOnce,
    RejectAlways,
    Other(String),
}

impl AcpPermissionOptionKind {
    fn from_wire(raw: &str) -> Self {
        match raw {
            "allow_once" => Self::AllowOnce,
            "allow_always" => Self::AllowAlways,
            "reject_once" => Self::RejectOnce,
            "reject_always" => Self::RejectAlways,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// One selectable option in a `session/request_permission` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionOption {
    pub option_id: String,
    pub name: String,
    pub kind: AcpPermissionOptionKind,
}

/// Tool call metadata carried inside `session/request_permission`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionToolCall {
    pub tool_call_id: String,
    pub title: Option<String>,
    pub kind: Option<String>,
    pub status: Option<AcpToolCallStatus>,
    pub raw_input: Option<Value>,
}

/// Decoded server-initiated `session/request_permission` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionRequest {
    pub session_id: AcpSessionId,
    pub tool_call: AcpPermissionToolCall,
    pub options: Vec<AcpPermissionOption>,
}

impl AcpPermissionRequest {
    /// Return the unique option ID with `kind == "allow_once"`.
    ///
    /// NEVER selects `"allow_always"` or any other kind, and returns `None` if zero or
    /// multiple `"allow_once"` options exist.
    pub fn select_allow_once_option_id(&self) -> Option<&str> {
        select_unique_option_id(&self.options, &AcpPermissionOptionKind::AllowOnce)
    }

    /// Return the unique option ID with `kind == "reject_once"`.
    ///
    /// NEVER selects `"reject_always"` or any other kind, and returns `None` if zero or
    /// multiple `"reject_once"` options exist.
    pub fn select_deny_option_id(&self) -> Option<&str> {
        select_unique_option_id(&self.options, &AcpPermissionOptionKind::RejectOnce)
    }
}

fn select_unique_option_id<'a>(
    options: &'a [AcpPermissionOption],
    target: &AcpPermissionOptionKind,
) -> Option<&'a str> {
    let mut matches = options
        .iter()
        .filter(|opt| &opt.kind == target)
        .map(|opt| opt.option_id.as_str());
    let first = matches.next()?;
    if matches.next().is_some() {
        // Ambiguous duplicate options of the same kind: fail closed.
        return None;
    }
    Some(first)
}

/// Tool call notification payload (`sessionUpdate == "tool_call"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpToolCall {
    pub tool_call_id: String,
    pub title: Option<String>,
    pub kind: Option<String>,
    pub status: AcpToolCallStatus,
    pub raw_input: Option<Value>,
    pub raw_output: Option<Value>,
}

/// Tool call update notification payload (`sessionUpdate == "tool_call_update"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpToolCallUpdate {
    pub tool_call_id: String,
    pub title: Option<String>,
    pub kind: Option<String>,
    pub status: Option<AcpToolCallStatus>,
    pub raw_output: Option<Value>,
}

/// Streaming context/token usage update (`sessionUpdate == "usage_update"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpUsageUpdate {
    pub used: Option<u64>,
    pub size: Option<u64>,
    pub cost_amount: Option<String>,
    pub cost_currency: Option<String>,
    pub turn_usage: Option<AcpTurnUsage>,
}

/// Slash command advertised in `available_commands_update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpAvailableCommand {
    pub name: String,
    pub description: Option<String>,
}

/// Typed `session/update` payload variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcpSessionUpdateKind {
    UserMessageChunk {
        text: Option<String>,
        content_type: Option<String>,
    },
    AgentMessageChunk {
        text: Option<String>,
        content_type: Option<String>,
    },
    AgentThoughtChunk {
        text: Option<String>,
        content_type: Option<String>,
    },
    ToolCall(AcpToolCall),
    ToolCallUpdate(AcpToolCallUpdate),
    ConfigOptionUpdate {
        config: AcpSessionConfig,
    },
    CurrentModeUpdate {
        mode_id: String,
    },
    UsageUpdate(AcpUsageUpdate),
    AvailableCommandsUpdate {
        commands: Vec<AcpAvailableCommand>,
    },
    SessionInfoUpdate {
        title: Option<String>,
        updated_at: Option<String>,
    },
    Other(String),
}

/// Decoded `session/update` notification bound to its validated [`AcpSessionId`] and optional
/// causal correlation identifiers (`message_id`, `client_request_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpSessionUpdate {
    pub session_id: AcpSessionId,
    pub kind: AcpSessionUpdateKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_request_id: Option<String>,
}

/// Decode a `session/new` JSON-RPC `result` object.
pub fn decode_session_new_result(result: &Value) -> Result<SessionNewResult, AcpProtocolError> {
    let obj = expect_object(result, "session/new")?;
    let raw_id = get_required_nonempty_str_alias(obj, "session/new", "sessionId", "session_id")?;
    let session_id = AcpSessionId::parse(&raw_id)?;
    let config = AcpSessionConfig::from_value(result)?;
    Ok(SessionNewResult { session_id, config })
}

/// Decode a `session/load` JSON-RPC `result` object.
pub fn decode_session_load_result(result: &Value) -> Result<SessionLoadResult, AcpProtocolError> {
    let obj = expect_object(result, "session/load")?;
    let session_id = get_optional_str_alias(obj, "sessionId", "session_id", false)?
        .map(|raw| AcpSessionId::parse(&raw))
        .transpose()?;
    let config = AcpSessionConfig::from_value(result)?;
    Ok(SessionLoadResult { session_id, config })
}

/// Decode a `session/resume` JSON-RPC `result` object.
pub fn decode_session_resume_result(
    result: &Value,
) -> Result<SessionResumeResult, AcpProtocolError> {
    let obj = expect_object(result, "session/resume")?;
    let session_id = get_optional_str_alias(obj, "sessionId", "session_id", false)?
        .map(|raw| AcpSessionId::parse(&raw))
        .transpose()?;
    let config = AcpSessionConfig::from_value(result)?;
    Ok(SessionResumeResult { session_id, config })
}

/// Decode a `session/fork` JSON-RPC `result` object.
pub fn decode_session_fork_result(result: &Value) -> Result<SessionForkResult, AcpProtocolError> {
    let obj = expect_object(result, "session/fork")?;
    let raw_id = get_required_nonempty_str_alias(obj, "session/fork", "sessionId", "session_id")?;
    let session_id = AcpSessionId::parse(&raw_id)?;
    let config = AcpSessionConfig::from_value(result)?;
    Ok(SessionForkResult { session_id, config })
}

/// Decode a `session/list` JSON-RPC `result` object.
pub fn decode_session_list_result(result: &Value) -> Result<SessionListResult, AcpProtocolError> {
    let obj = expect_object(result, "session/list")?;
    let sessions_arr = obj
        .get("sessions")
        .ok_or(AcpProtocolError::MissingField {
            context: "session/list",
            field: "sessions",
        })?
        .as_array()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("`session/list.sessions` must be a JSON array".into())
        })?;
    let mut sessions = Vec::with_capacity(sessions_arr.len());
    for entry in sessions_arr {
        let e = expect_object(entry, "session/list.sessions[]")?;
        let raw_id = get_required_nonempty_str_alias(
            e,
            "session/list.sessions[]",
            "sessionId",
            "session_id",
        )?;
        let session_id = AcpSessionId::parse(&raw_id)?;
        let cwd = get_optional_str_alias(e, "cwd", "cwd", true)?;
        let title = get_optional_str_alias(e, "title", "title", true)?;
        let updated_at = get_optional_str_alias(e, "updatedAt", "updated_at", true)?;
        sessions.push(AcpSessionInfo {
            session_id,
            cwd,
            title,
            updated_at,
        });
    }
    let next_cursor = get_optional_str_alias(obj, "nextCursor", "next_cursor", true)?;
    Ok(SessionListResult {
        sessions,
        next_cursor,
    })
}

/// Decode a `session/set_config_option` JSON-RPC `result` object.
pub fn decode_set_config_option_result(
    result: &Value,
) -> Result<SetConfigOptionResult, AcpProtocolError> {
    let obj = expect_object(result, "session/set_config_option")?;
    let raw_opts = get_field_alias(obj, "configOptions", "config_options")?
        .ok_or(AcpProtocolError::MissingField {
            context: "session/set_config_option",
            field: "configOptions",
        })?
        .as_array()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "`session/set_config_option.configOptions` must be a JSON array".into(),
            )
        })?;
    let mut config = AcpSessionConfig::from_config_options(raw_opts)?;
    // Preserve optional `_meta.antigravity.tier` if attached.
    let full = AcpSessionConfig::from_value(result)?;
    config.tier = full.tier;
    Ok(SetConfigOptionResult { config })
}

/// Decode a `session/prompt` JSON-RPC `result` object.
pub fn decode_prompt_result(result: &Value) -> Result<PromptResult, AcpProtocolError> {
    let obj = expect_object(result, "session/prompt")?;
    let stop_raw =
        get_required_nonempty_str_alias(obj, "session/prompt", "stopReason", "stop_reason")?;
    let stop_reason = AcpStopReason::from_wire(&stop_raw);

    let usage_val = match obj.get("usage") {
        Some(v) if !v.is_null() => Some(v),
        _ => obj
            .get("_meta")
            .and_then(Value::as_object)
            .and_then(|meta| meta.get("antigravity"))
            .and_then(Value::as_object)
            .map(|agy| get_field_alias(agy, "turnUsage", "turn_usage"))
            .transpose()?
            .flatten()
            .filter(|v| !v.is_null()),
    };
    let usage = usage_val.map(parse_turn_usage).transpose()?;

    Ok(PromptResult { stop_reason, usage })
}

/// Decode server-initiated `session/request_permission` parameters.
pub fn decode_permission_request(params: &Value) -> Result<AcpPermissionRequest, AcpProtocolError> {
    let obj = expect_object(params, "session/request_permission")?;
    let raw_session_id = get_required_nonempty_str_alias(
        obj,
        "session/request_permission",
        "sessionId",
        "session_id",
    )?;
    let session_id = AcpSessionId::parse(&raw_session_id)?;

    let tool_call_obj = get_field_alias(obj, "toolCall", "tool_call")?
        .ok_or(AcpProtocolError::MissingField {
            context: "session/request_permission",
            field: "toolCall",
        })?
        .as_object()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "`session/request_permission.toolCall` must be a JSON object".into(),
            )
        })?;
    let tool_call_id = get_required_nonempty_str_alias(
        tool_call_obj,
        "session/request_permission.toolCall",
        "toolCallId",
        "tool_call_id",
    )?;
    let title = get_optional_str_alias(tool_call_obj, "title", "title", true)?;
    let kind = get_optional_str_alias(tool_call_obj, "kind", "kind", true)?;
    let status = get_optional_str_alias(tool_call_obj, "status", "status", true)?
        .map(|s| AcpToolCallStatus::from_wire(&s))
        .transpose()?;
    let raw_input = get_field_alias(tool_call_obj, "rawInput", "raw_input")?.cloned();

    let options_arr = obj
        .get("options")
        .ok_or(AcpProtocolError::MissingField {
            context: "session/request_permission",
            field: "options",
        })?
        .as_array()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "`session/request_permission.options` must be a JSON array".into(),
            )
        })?;
    let mut options = Vec::with_capacity(options_arr.len());
    let mut seen_option_ids = BTreeSet::new();
    for entry in options_arr {
        let opt_obj = expect_object(entry, "session/request_permission.options[]")?;
        let option_id = get_required_nonempty_str_alias(
            opt_obj,
            "session/request_permission.options[]",
            "optionId",
            "option_id",
        )?;
        if !is_valid_correlation_id(&option_id) {
            return Err(AcpProtocolError::InvalidJsonRpc(
                "permission `optionId` must be non-empty without surrounding whitespace or control characters"
                    .to_owned(),
            ));
        }
        if !seen_option_ids.insert(option_id.clone()) {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "duplicate permission optionId `{option_id}`"
            )));
        }
        let name = get_required_nonempty_str_alias(
            opt_obj,
            "session/request_permission.options[]",
            "name",
            "name",
        )?;
        let kind_str = get_required_nonempty_str_alias(
            opt_obj,
            "session/request_permission.options[]",
            "kind",
            "kind",
        )?;
        options.push(AcpPermissionOption {
            option_id,
            name,
            kind: AcpPermissionOptionKind::from_wire(&kind_str),
        });
    }

    Ok(AcpPermissionRequest {
        session_id,
        tool_call: AcpPermissionToolCall {
            tool_call_id,
            title,
            kind,
            status,
            raw_input,
        },
        options,
    })
}

/// Decode a `session/update` notification's `params` object.
pub fn decode_session_update(params: &Value) -> Result<AcpSessionUpdate, AcpProtocolError> {
    let obj = expect_object(params, "session/update")?;
    let raw_session_id =
        get_required_nonempty_str_alias(obj, "session/update", "sessionId", "session_id")?;
    let session_id = AcpSessionId::parse(&raw_session_id)?;

    let update_val = obj.get("update").ok_or(AcpProtocolError::MissingField {
        context: "session/update",
        field: "update",
    })?;
    let update_obj = expect_object(update_val, "session/update.update")?;
    let update_kind = get_required_nonempty_str_alias(
        update_obj,
        "session/update.update",
        "sessionUpdate",
        "session_update",
    )?;

    let message_id = get_optional_correlation_id_alias(update_obj, "messageId", "message_id")?;
    let top_req_id = extract_meta_client_request_id(obj)?;
    let nested_req_id = extract_meta_client_request_id(update_obj)?;
    let client_request_id = match (top_req_id, nested_req_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(AcpProtocolError::InvalidJsonRpc(
                "conflicting `_meta.clientRequestId` values on `session/update`".to_owned(),
            ));
        }
        (Some(a), _) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    let kind = match update_kind.as_str() {
        "user_message_chunk" => {
            let (text, content_type) = extract_content_chunk(update_obj)?;
            AcpSessionUpdateKind::UserMessageChunk { text, content_type }
        }
        "agent_message_chunk" => {
            let (text, content_type) = extract_content_chunk(update_obj)?;
            AcpSessionUpdateKind::AgentMessageChunk { text, content_type }
        }
        "agent_thought_chunk" => {
            let (text, content_type) = extract_content_chunk(update_obj)?;
            AcpSessionUpdateKind::AgentThoughtChunk { text, content_type }
        }
        "tool_call" => {
            let tool_call_id = get_required_nonempty_str_alias(
                update_obj,
                "session/update.tool_call",
                "toolCallId",
                "tool_call_id",
            )?;
            let title = get_optional_str_alias(update_obj, "title", "title", true)?;
            let kind = get_optional_str_alias(update_obj, "kind", "kind", true)?;
            let status = match get_optional_str_alias(update_obj, "status", "status", true)? {
                Some(raw) => AcpToolCallStatus::from_wire(&raw)?,
                None => AcpToolCallStatus::Pending,
            };
            let raw_input = get_field_alias(update_obj, "rawInput", "raw_input")?.cloned();
            let raw_output = get_field_alias(update_obj, "rawOutput", "raw_output")?.cloned();
            AcpSessionUpdateKind::ToolCall(AcpToolCall {
                tool_call_id,
                title,
                kind,
                status,
                raw_input,
                raw_output,
            })
        }
        "tool_call_update" => {
            let tool_call_id = get_required_nonempty_str_alias(
                update_obj,
                "session/update.tool_call_update",
                "toolCallId",
                "tool_call_id",
            )?;
            let title = get_optional_str_alias(update_obj, "title", "title", true)?;
            let kind = get_optional_str_alias(update_obj, "kind", "kind", true)?;
            let status = get_optional_str_alias(update_obj, "status", "status", true)?
                .map(|raw| AcpToolCallStatus::from_wire(&raw))
                .transpose()?;
            let raw_output = get_field_alias(update_obj, "rawOutput", "raw_output")?.cloned();
            AcpSessionUpdateKind::ToolCallUpdate(AcpToolCallUpdate {
                tool_call_id,
                title,
                kind,
                status,
                raw_output,
            })
        }
        "config_option_update" => {
            let raw_opts = get_field_alias(update_obj, "configOptions", "config_options")?
                .ok_or(AcpProtocolError::MissingField {
                    context: "session/update.config_option_update",
                    field: "configOptions",
                })?
                .as_array()
                .ok_or_else(|| {
                    AcpProtocolError::InvalidJsonRpc(
                        "`config_option_update.configOptions` must be a JSON array".into(),
                    )
                })?;
            let config = AcpSessionConfig::from_config_options(raw_opts)?;
            AcpSessionUpdateKind::ConfigOptionUpdate { config }
        }
        "current_mode_update" => {
            let mode_id = get_required_nonempty_str_alias(
                update_obj,
                "session/update.current_mode_update",
                "currentModeId",
                "current_mode_id",
            )?;
            AcpSessionUpdateKind::CurrentModeUpdate { mode_id }
        }
        "usage_update" => AcpSessionUpdateKind::UsageUpdate(parse_usage_update(update_obj)?),
        "available_commands_update" => {
            let arr = get_field_alias(update_obj, "availableCommands", "available_commands")?
                .ok_or(AcpProtocolError::MissingField {
                    context: "session/update.available_commands_update",
                    field: "availableCommands",
                })?
                .as_array()
                .ok_or_else(|| {
                    AcpProtocolError::InvalidJsonRpc(
                        "`available_commands_update.availableCommands` must be a JSON array".into(),
                    )
                })?;
            let mut commands = Vec::with_capacity(arr.len());
            for entry in arr {
                let cmd_obj = expect_object(entry, "availableCommands[]")?;
                let name = get_required_nonempty_str_alias(
                    cmd_obj,
                    "availableCommands[]",
                    "name",
                    "name",
                )?;
                let description =
                    get_optional_str_alias(cmd_obj, "description", "description", true)?;
                commands.push(AcpAvailableCommand { name, description });
            }
            AcpSessionUpdateKind::AvailableCommandsUpdate { commands }
        }
        "session_info_update" => {
            let title = get_optional_str_alias(update_obj, "title", "title", true)?;
            let updated_at = get_optional_str_alias(update_obj, "updatedAt", "updated_at", true)?;
            AcpSessionUpdateKind::SessionInfoUpdate { title, updated_at }
        }
        other => AcpSessionUpdateKind::Other(other.to_owned()),
    };

    Ok(AcpSessionUpdate {
        session_id,
        kind,
        message_id,
        client_request_id,
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn serialize_frame(value: &Value) -> Result<String, AcpProtocolError> {
    let raw = serde_json::to_string(value)
        .map_err(|err| AcpProtocolError::InvalidJson(err.to_string()))?;
    let encoded = escape_del_and_c1_controls(raw)?;
    debug_assert!(!encoded.chars().any(|c| c.is_control() && c != '\t'));
    Ok(encoded)
}

fn escape_del_and_c1_controls(raw: String) -> Result<String, AcpProtocolError> {
    let mut needs_escape = false;
    let mut final_bytes = 0usize;
    for ch in raw.chars() {
        if matches!(ch, '\u{007f}'..='\u{009f}') {
            needs_escape = true;
            final_bytes = final_bytes.saturating_add(6);
        } else {
            final_bytes = final_bytes.saturating_add(ch.len_utf8());
        }
    }
    if final_bytes > MAX_FRAME_BYTES {
        return Err(AcpProtocolError::FrameTooLarge {
            bytes: final_bytes,
            max_bytes: MAX_FRAME_BYTES,
        });
    }
    if !needs_escape {
        return Ok(raw);
    }

    let mut out = String::with_capacity(final_bytes);
    for ch in raw.chars() {
        if matches!(ch, '\u{007f}'..='\u{009f}') {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "\\u{:04x}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    debug_assert_eq!(out.len(), final_bytes);
    Ok(out)
}

fn validate_rpc_id(id: &RpcId) -> Result<(), AcpProtocolError> {
    if let RpcId::String(s) = id
        && (s.is_empty() || s.chars().any(char::is_control))
    {
        return Err(AcpProtocolError::InvalidJsonRpc(
            "JSON-RPC string `id` must be non-empty without control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_nonempty_param(field: &'static str, value: &str) -> Result<(), AcpProtocolError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(AcpProtocolError::InvalidParams(format!(
            "`{field}` must be non-empty without control characters"
        )));
    }
    Ok(())
}

fn validate_mcp_servers(servers: &[Value]) -> Result<(), AcpProtocolError> {
    if !servers.iter().all(Value::is_object) {
        return Err(AcpProtocolError::InvalidParams(
            "`mcpServers` entries must be JSON objects".to_owned(),
        ));
    }
    Ok(())
}

fn expect_object<'a>(
    value: &'a Value,
    context: &'static str,
) -> Result<&'a Map<String, Value>, AcpProtocolError> {
    value.as_object().ok_or_else(|| {
        AcpProtocolError::InvalidJsonRpc(format!("`{context}` must be a JSON object"))
    })
}

fn get_optional_correlation_id_alias(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<String>, AcpProtocolError> {
    match get_optional_str_alias(obj, camel, snake, false)? {
        None => Ok(None),
        Some(id) if is_valid_correlation_id(&id) => Ok(Some(id)),
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "field `{camel}` must be non-empty without surrounding whitespace or control characters"
        ))),
    }
}

fn extract_meta_client_request_id(
    obj: &Map<String, Value>,
) -> Result<Option<String>, AcpProtocolError> {
    let Some(meta) = obj.get("_meta") else {
        return Ok(None);
    };
    if meta.is_null() {
        return Ok(None);
    }
    let meta_obj = expect_object(meta, "_meta")?;
    get_optional_correlation_id_alias(meta_obj, "clientRequestId", "client_request_id")
}

fn extract_content_chunk(
    update_obj: &Map<String, Value>,
) -> Result<(Option<String>, Option<String>), AcpProtocolError> {
    let Some(content) = update_obj.get("content") else {
        return Ok((None, None));
    };
    if content.is_null() {
        return Ok((None, None));
    }
    let content_obj = expect_object(content, "session/update.content")?;
    let content_type = get_optional_str_alias(content_obj, "type", "type", true)?;
    let text = get_optional_str_alias(content_obj, "text", "text", false)?;
    Ok((text, content_type))
}

fn parse_optional_u64_alias(
    obj: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<u64>, AcpProtocolError> {
    match get_field_alias(obj, camel, snake)? {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(format!("`{camel}` must be an unsigned integer"))
        }),
    }
}

fn parse_turn_usage(value: &Value) -> Result<AcpTurnUsage, AcpProtocolError> {
    let obj = expect_object(value, "usage")?;
    Ok(AcpTurnUsage {
        input_tokens: parse_optional_u64_alias(obj, "inputTokens", "input_tokens")?,
        output_tokens: parse_optional_u64_alias(obj, "outputTokens", "output_tokens")?,
        thought_tokens: parse_optional_u64_alias(obj, "thoughtTokens", "thought_tokens")?,
        cached_read_tokens: parse_optional_u64_alias(
            obj,
            "cachedReadTokens",
            "cached_read_tokens",
        )?,
        cached_write_tokens: parse_optional_u64_alias(
            obj,
            "cachedWriteTokens",
            "cached_write_tokens",
        )?,
        total_tokens: parse_optional_u64_alias(obj, "totalTokens", "total_tokens")?,
    })
}

fn parse_usage_update(obj: &Map<String, Value>) -> Result<AcpUsageUpdate, AcpProtocolError> {
    let used = parse_optional_u64_alias(obj, "used", "used")?;
    let size = parse_optional_u64_alias(obj, "size", "size")?;
    let (cost_amount, cost_currency) = match obj.get("cost") {
        None | Some(Value::Null) => (None, None),
        Some(cost_val) => {
            let cost_obj = expect_object(cost_val, "usage_update.cost")?;
            let amount = match cost_obj.get("amount") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => Some(n.to_string()),
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                Some(_) => {
                    return Err(AcpProtocolError::InvalidJsonRpc(
                        "`usage_update.cost.amount` must be a number or string".into(),
                    ));
                }
            };
            let currency = get_optional_str_alias(cost_obj, "currency", "currency", true)?;
            (amount, currency)
        }
    };

    let has_token_fields = [
        "inputTokens",
        "input_tokens",
        "outputTokens",
        "output_tokens",
        "thoughtTokens",
        "thought_tokens",
        "cachedReadTokens",
        "cached_read_tokens",
        "cachedWriteTokens",
        "cached_write_tokens",
        "totalTokens",
        "total_tokens",
    ]
    .iter()
    .any(|key| obj.contains_key(*key));

    let turn_usage = if let Some(u) = obj.get("usage").filter(|v| !v.is_null()) {
        Some(parse_turn_usage(u)?)
    } else if has_token_fields {
        Some(parse_turn_usage(&Value::Object(obj.clone()))?)
    } else {
        None
    };

    Ok(AcpUsageUpdate {
        used,
        size,
        cost_amount,
        cost_currency,
        turn_usage,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SID: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn sid() -> AcpSessionId {
        AcpSessionId::parse(SID).unwrap()
    }

    #[test]
    fn encodes_all_requests_newline_free_and_preserves_prompt_text_verbatim() {
        let init = encode_initialize(RpcId::Number(1), "ferroloop", "0.1.0").unwrap();
        assert!(!init.contains('\n') && !init.contains('\r'));
        let init_v = parse_unique_json_frame(&init).unwrap();
        assert_eq!(init_v["jsonrpc"], "2.0");
        assert_eq!(init_v["id"], 1);
        assert_eq!(init_v["method"], "initialize");
        assert_eq!(init_v["params"]["protocolVersion"], 1);

        let new_sess = encode_session_new(
            RpcId::Number(2),
            "/work/repo",
            &[json!({"name": "mcp", "url": "http://127.0.0.1:8080"})],
            Some("Stay focused."),
        )
        .unwrap();
        let new_v = parse_unique_json_frame(&new_sess).unwrap();
        assert_eq!(new_v["method"], "session/new");
        assert_eq!(new_v["params"]["cwd"], "/work/repo");
        assert_eq!(
            new_v["params"]["_meta"]["antigravity"]["systemPrompt"]["append"],
            "Stay focused."
        );

        let list = encode_session_list(RpcId::Number(3), Some("/work/repo")).unwrap();
        assert_eq!(
            parse_unique_json_frame(&list).unwrap()["params"]["cwd"],
            "/work/repo"
        );
        let list_all = encode_session_list(RpcId::Number(4), None).unwrap();
        assert_eq!(
            parse_unique_json_frame(&list_all).unwrap()["params"],
            json!({})
        );

        for (encoded, expected_method) in [
            (
                encode_session_load(RpcId::Number(5), &sid(), "/work/repo", &[]).unwrap(),
                "session/load",
            ),
            (
                encode_session_resume(RpcId::Number(6), &sid(), "/work/repo", &[]).unwrap(),
                "session/resume",
            ),
            (
                encode_session_fork(RpcId::Number(7), &sid(), "/work/repo", &[]).unwrap(),
                "session/fork",
            ),
        ] {
            let v = parse_unique_json_frame(&encoded).unwrap();
            assert_eq!(v["method"], expected_method);
            assert_eq!(v["params"]["sessionId"], SID);
            assert_eq!(v["params"]["mcpServers"], json!([]));
        }

        let close = encode_session_close(RpcId::Number(8), &sid()).unwrap();
        assert_eq!(
            parse_unique_json_frame(&close).unwrap()["method"],
            "session/close"
        );

        let set_cfg =
            encode_set_config_option(RpcId::Number(9), &sid(), "thought_level", "high").unwrap();
        let set_cfg_v = parse_unique_json_frame(&set_cfg).unwrap();
        assert_eq!(set_cfg_v["params"]["configId"], "thought_level");
        assert_eq!(set_cfg_v["params"]["value"], "high");

        let set_mode = encode_set_mode(RpcId::Number(10), &sid(), "plan").unwrap();
        assert_eq!(
            parse_unique_json_frame(&set_mode).unwrap()["params"]["modeId"],
            "plan"
        );

        // Zero marker injection: prompt text is encoded verbatim byte-for-byte.
        let raw_text = "  --version\nline2\r\n<USER_REQUEST>verbatim</USER_REQUEST>  ";
        let meta = prompt_meta_with_request_id("req-42");
        let prompt =
            encode_session_prompt(RpcId::Number(11), &sid(), raw_text, Some(&meta)).unwrap();
        assert!(!prompt.contains('\n') && !prompt.contains('\r'));
        let prompt_v = parse_unique_json_frame(&prompt).unwrap();
        assert_eq!(prompt_v["params"]["prompt"].as_array().unwrap().len(), 1);
        assert_eq!(prompt_v["params"]["prompt"][0]["type"], "text");
        assert_eq!(prompt_v["params"]["prompt"][0]["text"], raw_text);
        assert_eq!(prompt_v["params"]["_meta"]["clientRequestId"], "req-42");

        // Cancel is a notification with NO `id`.
        let cancel = encode_session_cancel(&sid()).unwrap();
        let cancel_v = parse_unique_json_frame(&cancel).unwrap();
        assert_eq!(cancel_v["method"], "session/cancel");
        assert!(cancel_v.get("id").is_none());

        // Permission responses echo back the exact string or numeric RpcId.
        let perm_sel = encode_permission_selected(RpcId::String("1".into()), "allow-once").unwrap();
        let perm_sel_v = parse_unique_json_frame(&perm_sel).unwrap();
        assert_eq!(perm_sel_v["id"], json!("1"));
        assert_eq!(perm_sel_v["result"]["outcome"]["outcome"], "selected");
        assert_eq!(perm_sel_v["result"]["outcome"]["optionId"], "allow-once");

        let perm_cancel = encode_permission_cancelled(RpcId::Number(77)).unwrap();
        let perm_cancel_v = parse_unique_json_frame(&perm_cancel).unwrap();
        assert_eq!(perm_cancel_v["id"], json!(77));
        assert_eq!(perm_cancel_v["result"]["outcome"]["outcome"], "cancelled");
    }

    #[test]
    fn decodes_all_four_incoming_jsonrpc_message_kinds() {
        let resp =
            decode_incoming_line(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).unwrap();
        assert_eq!(
            resp,
            IncomingMessage::Response {
                id: RpcId::Number(1),
                result: json!({"ok": true}),
            }
        );

        let err = decode_incoming_line(
            r#"{"jsonrpc":"2.0","id":"req-2","error":{"code":-32000,"message":"auth required"}}"#,
        )
        .unwrap();
        assert_eq!(
            err,
            IncomingMessage::ErrorResponse {
                id: RpcId::String("req-2".into()),
                error: RpcErrorObject {
                    code: -32000,
                    message: "auth required".to_owned(),
                },
            }
        );

        let srv_req = decode_incoming_line(
            r#"{"jsonrpc":"2.0","id":"1","method":"session/request_permission","params":{}}"#,
        )
        .unwrap();
        assert_eq!(
            srv_req,
            IncomingMessage::ServerRequest {
                id: RpcId::String("1".into()),
                method: "session/request_permission".to_owned(),
                params: json!({}),
            }
        );

        let notif = decode_incoming_line(
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"550e8400-e29b-41d4-a716-446655440000"}}"#,
        )
        .unwrap();
        assert!(matches!(notif, IncomingMessage::Notification { .. }));
    }

    #[test]
    fn rejects_malformed_jsonrpc_envelopes_including_result_with_null_error() {
        for bad in [
            // Missing or wrong jsonrpc version
            r#"{"id":1,"result":{}}"#,
            r#"{"jsonrpc":"1.0","id":1,"result":{}}"#,
            // Both result and error (including null error or null result!)
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32000,"message":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32000,"message":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null,"error":null}"#,
            // Neither result nor error
            r#"{"jsonrpc":"2.0","id":1}"#,
            // Method mixed with result/error
            r#"{"jsonrpc":"2.0","id":1,"method":"session/update","result":{}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","error":{"code":-1,"message":"x"}}"#,
            // Null/float/missing id on response or request
            r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"result":{}}"#,
            r#"{"jsonrpc":"2.0","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"session/update","params":{}}"#,
            // Duplicate keys
            r#"{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}"#,
            // Non-object top-level
            r#"[]"#,
        ] {
            assert!(
                decode_incoming_line(bad).is_err(),
                "expected decode_incoming_line to reject: {bad}"
            );
        }
    }

    #[test]
    fn permission_request_selects_only_allow_once_and_reject_once() {
        let req = decode_permission_request(&json!({
            "sessionId": SID,
            "toolCall": {
                "toolCallId": "call_1",
                "title": "Run cargo test",
                "kind": "execute",
                "status": "pending",
                "rawInput": { "cmd": "cargo test" }
            },
            "options": [
                { "optionId": "opt-always", "name": "Allow always", "kind": "allow_always" },
                { "optionId": "opt-once", "name": "Allow once", "kind": "allow_once" },
                { "optionId": "opt-deny-once", "name": "Reject once", "kind": "reject_once" },
                { "optionId": "opt-deny-always", "name": "Reject always", "kind": "reject_always" }
            ]
        }))
        .unwrap();

        assert_eq!(req.select_allow_once_option_id(), Some("opt-once"));
        assert_eq!(req.select_deny_option_id(), Some("opt-deny-once"));

        // If server ONLY offers `allow_always` and `reject_always`, BOTH selectors return None!
        let always_only = decode_permission_request(&json!({
            "sessionId": SID,
            "toolCall": { "toolCallId": "call_2" },
            "options": [
                { "optionId": "opt-always", "name": "Allow always", "kind": "allow_always" },
                { "optionId": "opt-deny-always", "name": "Reject always", "kind": "reject_always" }
            ]
        }))
        .unwrap();
        assert_eq!(always_only.select_allow_once_option_id(), None);
        assert_eq!(always_only.select_deny_option_id(), None);

        // Ambiguous duplicate `allow_once` options fail closed to None.
        let ambiguous = decode_permission_request(&json!({
            "sessionId": SID,
            "toolCall": { "toolCallId": "call_3" },
            "options": [
                { "optionId": "opt-a", "name": "Allow once A", "kind": "allow_once" },
                { "optionId": "opt-b", "name": "Allow once B", "kind": "allow_once" }
            ]
        }))
        .unwrap();
        assert_eq!(ambiguous.select_allow_once_option_id(), None);
    }

    #[test]
    fn decodes_session_lifecycle_prompt_result_and_all_session_update_variants() {
        let new_res = decode_session_new_result(&json!({
            "sessionId": SID,
            "configOptions": []
        }))
        .unwrap();
        assert_eq!(new_res.session_id, sid());

        let load_res = decode_session_load_result(&json!({ "configOptions": [] })).unwrap();
        assert_eq!(load_res.session_id, None);

        let resume_res = decode_session_resume_result(&json!({
            "sessionId": SID,
            "configOptions": []
        }))
        .unwrap();
        assert_eq!(resume_res.session_id, Some(sid()));

        let fork_res = decode_session_fork_result(&json!({
            "sessionId": SID,
            "configOptions": []
        }))
        .unwrap();
        assert_eq!(fork_res.session_id, sid());

        let list_res = decode_session_list_result(&json!({
            "sessions": [
                { "sessionId": SID, "cwd": "/repo", "title": "Main", "updatedAt": "2026-01-01T00:00:00Z" }
            ],
            "nextCursor": "c2"
        }))
        .unwrap();
        assert_eq!(list_res.sessions.len(), 1);
        assert_eq!(list_res.next_cursor.as_deref(), Some("c2"));

        let set_cfg = decode_set_config_option_result(&json!({
            "configOptions": [
                {
                    "id": "mode",
                    "currentValue": "plan",
                    "options": [{ "value": "plan", "name": "Plan" }]
                }
            ]
        }))
        .unwrap();
        assert_eq!(set_cfg.config.mode.unwrap().current_value, "plan");

        let prompt_res = decode_prompt_result(&json!({
            "stopReason": "end_turn",
            "_meta": {
                "antigravity": {
                    "turnUsage": {
                        "inputTokens": 120,
                        "outputTokens": 45,
                        "thoughtTokens": 10,
                        "totalTokens": 175
                    }
                }
            }
        }))
        .unwrap();
        assert_eq!(prompt_res.stop_reason, AcpStopReason::EndTurn);
        assert_eq!(prompt_res.usage.unwrap().total_tokens, Some(175));

        // Decode every AcpSessionUpdateKind variant.
        let updates = [
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "messageId": "msg-1",
                    "content": { "type": "text", "text": "hello" },
                    "_meta": { "clientRequestId": "req-1" }
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-2",
                    "content": { "type": "text", "text": "hi" }
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "agent_thought_chunk",
                    "content": { "type": "text", "text": "thinking" }
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "tc-1",
                    "title": "Read file",
                    "status": "in_progress"
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tc-1",
                    "status": "completed"
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "config_option_update",
                    "configOptions": []
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "current_mode_update",
                    "currentModeId": "plan"
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "usage_update",
                    "used": 1000,
                    "size": 200000,
                    "cost": { "amount": 0.02, "currency": "USD" }
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "available_commands_update",
                    "availableCommands": [{ "name": "plan", "description": "Enter plan mode" }]
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "session_info_update",
                    "title": "Refactored",
                    "updatedAt": "2026-01-02T00:00:00Z"
                }
            }),
            json!({
                "sessionId": SID,
                "update": {
                    "sessionUpdate": "future_vendor_event"
                }
            }),
        ];

        let decoded: Vec<AcpSessionUpdate> = updates
            .iter()
            .map(|u| decode_session_update(u).unwrap())
            .collect();
        assert_eq!(decoded[0].message_id.as_deref(), Some("msg-1"));
        assert_eq!(decoded[0].client_request_id.as_deref(), Some("req-1"));
        assert!(matches!(
            decoded[0].kind,
            AcpSessionUpdateKind::UserMessageChunk { .. }
        ));
        assert!(matches!(
            decoded[1].kind,
            AcpSessionUpdateKind::AgentMessageChunk { .. }
        ));
        assert!(matches!(
            decoded[2].kind,
            AcpSessionUpdateKind::AgentThoughtChunk { .. }
        ));
        assert!(matches!(decoded[3].kind, AcpSessionUpdateKind::ToolCall(_)));
        assert!(matches!(
            decoded[4].kind,
            AcpSessionUpdateKind::ToolCallUpdate(_)
        ));
        assert!(matches!(
            decoded[5].kind,
            AcpSessionUpdateKind::ConfigOptionUpdate { .. }
        ));
        assert!(matches!(
            decoded[6].kind,
            AcpSessionUpdateKind::CurrentModeUpdate { .. }
        ));
        assert!(matches!(
            decoded[7].kind,
            AcpSessionUpdateKind::UsageUpdate(_)
        ));
        assert!(matches!(
            decoded[8].kind,
            AcpSessionUpdateKind::AvailableCommandsUpdate { .. }
        ));
        assert!(matches!(
            decoded[9].kind,
            AcpSessionUpdateKind::SessionInfoUpdate { .. }
        ));
        assert_eq!(
            decoded[10].kind,
            AcpSessionUpdateKind::Other("future_vendor_event".to_owned())
        );
    }

    #[test]
    fn rejects_invalid_session_ids_oversize_prompts_and_conflicting_update_meta() {
        for bad_sid in [
            "00000000-0000-0000-0000-000000000000",
            "550E8400-e29b-41d4-a716-446655440000",
            "ferris",
        ] {
            assert!(matches!(
                decode_session_new_result(&json!({ "sessionId": bad_sid })),
                Err(AcpProtocolError::InvalidSessionId(_))
            ));
            assert!(matches!(
                decode_session_fork_result(&json!({ "sessionId": bad_sid })),
                Err(AcpProtocolError::InvalidSessionId(_))
            ));
            assert!(matches!(
                decode_session_list_result(&json!({ "sessions": [{ "sessionId": bad_sid }] })),
                Err(AcpProtocolError::InvalidSessionId(_))
            ));
            assert!(matches!(
                decode_permission_request(&json!({
                    "sessionId": bad_sid,
                    "toolCall": { "toolCallId": "tc-1" },
                    "options": []
                })),
                Err(AcpProtocolError::InvalidSessionId(_))
            ));
            assert!(matches!(
                decode_session_update(&json!({
                    "sessionId": bad_sid,
                    "update": { "sessionUpdate": "agent_message_chunk" }
                })),
                Err(AcpProtocolError::InvalidSessionId(_))
            ));
        }

        // Oversize outbound prompt is rejected before emission.
        let huge = "x".repeat(MAX_FRAME_BYTES);
        assert!(matches!(
            encode_session_prompt(RpcId::Number(1), &sid(), &huge, None),
            Err(AcpProtocolError::FrameTooLarge { .. })
        ));

        // Conflicting top-level and nested `_meta.clientRequestId` is rejected.
        assert!(matches!(
            decode_session_update(&json!({
                "sessionId": SID,
                "_meta": { "clientRequestId": "req-a" },
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "_meta": { "clientRequestId": "req-b" }
                }
            })),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        // Top-level `_meta.clientRequestId` alone is accepted.
        let top_meta = decode_session_update(&json!({
            "sessionId": SID,
            "_meta": { "clientRequestId": "req-top" },
            "update": { "sessionUpdate": "user_message_chunk" }
        }))
        .unwrap();
        assert_eq!(top_meta.client_request_id.as_deref(), Some("req-top"));

        // Duplicate optionId on permission request is rejected.
        assert!(matches!(
            decode_permission_request(&json!({
                "sessionId": SID,
                "toolCall": { "toolCallId": "tc-1" },
                "options": [
                    { "optionId": "dup", "name": "A", "kind": "allow_once" },
                    { "optionId": "dup", "name": "B", "kind": "reject_once" }
                ]
            })),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        // Malformed optionId rejected consistently by both decode_permission_request and
        // encode_permission_selected.
        for bad_opt_id in [
            "",
            "   ",
            " allow",
            "allow ",
            "allow\n",
            "allow\x7f",
            "allow\u{0085}",
        ] {
            assert!(
                decode_permission_request(&json!({
                    "sessionId": SID,
                    "toolCall": { "toolCallId": "tc-1" },
                    "options": [
                        { "optionId": bad_opt_id, "name": "Allow", "kind": "allow_once" }
                    ]
                }))
                .is_err(),
                "expected decode_permission_request error for optionId {bad_opt_id:?}"
            );
            assert!(
                matches!(
                    encode_permission_selected(RpcId::String("1".into()), bad_opt_id),
                    Err(AcpProtocolError::InvalidParams(_))
                ),
                "expected InvalidParams for encode_permission_selected option_id {bad_opt_id:?}"
            );
        }

        // Malformed correlation IDs on session/update must fail decoding instead of silently
        // becoming None, while explicit null remains None.
        for bad_corr in [
            "",
            " ",
            " M ",
            " M",
            "M ",
            "M\n",
            "M\x1b",
            "M\x7f",
            "M\u{0085}",
        ] {
            assert!(
                matches!(
                    decode_session_update(&json!({
                        "sessionId": SID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": bad_corr
                        }
                    })),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for messageId {bad_corr:?}"
            );
            assert!(
                matches!(
                    decode_session_update(&json!({
                        "sessionId": SID,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "M",
                            "_meta": { "clientRequestId": bad_corr }
                        }
                    })),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for clientRequestId {bad_corr:?}"
            );
        }
        let null_corr = decode_session_update(&json!({
            "sessionId": SID,
            "_meta": { "clientRequestId": null },
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "messageId": null,
                "_meta": { "clientRequestId": null }
            }
        }))
        .unwrap();
        assert_eq!(null_corr.message_id, None);
        assert_eq!(null_corr.client_request_id, None);

        // DEL and C1 control characters escape to \u00XX on outbound framing and round-trip
        // through parse_unique_json_frame; MAX_FRAME_BYTES is enforced on the final escaped size.
        let mut all_del_and_c1 = String::new();
        for code in 0x7fu32..=0x9fu32 {
            all_del_and_c1.push(char::from_u32(code).unwrap());
        }
        let encoded_ctrl =
            encode_session_prompt(RpcId::Number(1), &sid(), &all_del_and_c1, None).unwrap();
        assert!(encoded_ctrl.contains("\\u007f"));
        assert!(encoded_ctrl.contains("\\u0085"));
        assert!(encoded_ctrl.contains("\\u009f"));
        let decoded_ctrl = parse_unique_json_frame(&encoded_ctrl).unwrap();
        assert_eq!(decoded_ctrl["params"]["prompt"][0]["text"], all_del_and_c1);

        // A payload whose raw JSON length fits within MAX_FRAME_BYTES but whose escaped DEL/C1
        // serialization exceeds MAX_FRAME_BYTES MUST return FrameTooLarge.
        let del_payload = "\u{007f}".repeat((MAX_FRAME_BYTES / 6) + 1);
        assert!(del_payload.len() < MAX_FRAME_BYTES);
        assert!(matches!(
            encode_session_prompt(RpcId::Number(1), &sid(), &del_payload, None),
            Err(AcpProtocolError::FrameTooLarge { bytes, max_bytes })
                if bytes > MAX_FRAME_BYTES && max_bytes == MAX_FRAME_BYTES
        ));
    }
}
