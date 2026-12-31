//! ACP `initialize` capability decoding, strict version/capability qualification, and explicit
//! operation support reporting.

use ferrohost_contracts::valid_release_version;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AcpProtocolError;
use crate::unique_json::{
    get_field_alias, get_optional_str_alias, get_required_nonempty_str_alias,
};

/// ACP JSON-RPC protocol version required by FerroHost.
pub const ACP_PROTOCOL_VERSION: u32 = 1;

/// Authentication method advertised by the ACP server during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpAuthMethod {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Capabilities decoded from an ACP `initialize` response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpAgentCapabilities {
    pub load_session: bool,
    pub session_list: bool,
    pub session_load: bool,
    pub session_resume: bool,
    pub session_close: bool,
    pub session_fork: bool,
    pub session_additional_directories: bool,
    pub prompt_image: bool,
    pub prompt_audio: bool,
    pub prompt_embedded_context: bool,
    pub mcp_http: bool,
    pub antigravity_tier: bool,
    pub antigravity_system_prompt_append: bool,
    pub antigravity_auto_review: bool,
    pub antigravity_turn_usage: bool,
}

/// Decoded result of the ACP `initialize` RPC handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializeResult {
    pub protocol_version: u32,
    pub agent_name: String,
    pub agent_version: String,
    pub capabilities: AcpAgentCapabilities,
    pub auth_methods: Vec<AcpAuthMethod>,
}

/// High-level hosted operations tracked against ACP protocol proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpOperation {
    Approvals,
    Interrupt,
    Reset,
    Compact,
    ThreadIdentity,
    Usage,
}

/// Support classification for an [`AcpOperation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpOperationStatus {
    /// Supported by ACP protocol and advertised by the server's capabilities.
    Supported,
    /// Not exposed by ACP or not advertised by this server.
    Unsupported,
    /// Not runtime-proven by ACP capability flags alone.
    Unproven,
}

impl AcpOperationStatus {
    /// Returns `true` only when the operation is explicitly [`Self::Supported`].
    pub fn is_supported(self) -> bool {
        self == Self::Supported
    }
}

/// Explicit operation-support matrix derived from an ACP `initialize` handshake.
///
/// `reset` and `compact` are NEVER reported as [`AcpOperationStatus::Supported`]: ACP does not
/// provide a runtime-proven in-place reset or compaction RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpOperationSupport {
    pub approvals: AcpOperationStatus,
    pub interrupt: AcpOperationStatus,
    pub reset: AcpOperationStatus,
    pub compact: AcpOperationStatus,
    pub thread_identity: AcpOperationStatus,
    pub usage: AcpOperationStatus,
}

impl AcpOperationSupport {
    /// Derive explicit operation support from a decoded [`InitializeResult`].
    ///
    /// Always reports `reset` and `compact` as [`AcpOperationStatus::Unsupported`] so callers
    /// never claim unproven reset or compaction support over ACP.
    pub fn from_initialize(init: &InitializeResult) -> Self {
        let valid_version = init.protocol_version == ACP_PROTOCOL_VERSION
            && valid_release_version(&init.agent_version).is_some();
        let identity_ready = verify_required_capabilities(init).is_ok();
        Self {
            approvals: if valid_version {
                AcpOperationStatus::Supported
            } else {
                AcpOperationStatus::Unsupported
            },
            interrupt: if valid_version {
                AcpOperationStatus::Supported
            } else {
                AcpOperationStatus::Unsupported
            },
            reset: AcpOperationStatus::Unsupported,
            compact: AcpOperationStatus::Unsupported,
            thread_identity: if identity_ready {
                AcpOperationStatus::Supported
            } else {
                AcpOperationStatus::Unsupported
            },
            usage: if valid_version && init.capabilities.antigravity_turn_usage {
                AcpOperationStatus::Supported
            } else {
                AcpOperationStatus::Unproven
            },
        }
    }

    /// Look up the status for a specific [`AcpOperation`].
    pub fn status(&self, operation: AcpOperation) -> AcpOperationStatus {
        match operation {
            AcpOperation::Approvals => self.approvals,
            AcpOperation::Interrupt => self.interrupt,
            AcpOperation::Reset => self.reset,
            AcpOperation::Compact => self.compact,
            AcpOperation::ThreadIdentity => self.thread_identity,
            AcpOperation::Usage => self.usage,
        }
    }

    /// Returns `true` only when `operation` is [`AcpOperationStatus::Supported`].
    pub fn is_supported(&self, operation: AcpOperation) -> bool {
        self.status(operation).is_supported()
    }
}

impl InitializeResult {
    /// Decode an ACP `initialize` JSON-RPC `result` object.
    pub fn from_value(value: &Value) -> Result<Self, AcpProtocolError> {
        let obj = value.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("`initialize` result must be a JSON object".to_owned())
        })?;

        let protocol_version_val = get_field_alias(obj, "protocolVersion", "protocol_version")?
            .ok_or(AcpProtocolError::MissingField {
                context: "initialize",
                field: "protocolVersion",
            })?;
        let protocol_version = protocol_version_val
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                AcpProtocolError::InvalidJsonRpc(
                    "`initialize.protocolVersion` must be an unsigned 32-bit integer".to_owned(),
                )
            })?;

        let agent_info = get_field_alias(obj, "agentInfo", "agent_info")?
            .ok_or(AcpProtocolError::MissingField {
                context: "initialize",
                field: "agentInfo",
            })?
            .as_object()
            .ok_or_else(|| {
                AcpProtocolError::InvalidJsonRpc(
                    "`initialize.agentInfo` must be a JSON object".to_owned(),
                )
            })?;
        let agent_name =
            get_required_nonempty_str_alias(agent_info, "initialize.agentInfo", "name", "name")?;
        let agent_version = get_required_nonempty_str_alias(
            agent_info,
            "initialize.agentInfo",
            "version",
            "version",
        )?;

        let capabilities = parse_capabilities_from_init(obj)?;
        let auth_methods = parse_auth_methods(obj)?;

        Ok(Self {
            protocol_version,
            agent_name,
            agent_version,
            capabilities,
            auth_methods,
        })
    }
}

/// Verify that an ACP server meets the minimum protocol version, SemVer agent version, and
/// required session-management capability floor.
pub fn verify_required_capabilities(init: &InitializeResult) -> Result<(), AcpProtocolError> {
    if init.protocol_version != ACP_PROTOCOL_VERSION {
        return Err(AcpProtocolError::UnsupportedProtocolVersion {
            expected: ACP_PROTOCOL_VERSION,
            observed: init.protocol_version,
        });
    }
    if valid_release_version(&init.agent_version).is_none() {
        return Err(AcpProtocolError::UnqualifiedVersion(
            init.agent_version.clone(),
        ));
    }
    let caps = &init.capabilities;
    if !caps.load_session {
        return Err(AcpProtocolError::MissingCapability("loadSession"));
    }
    if !caps.session_list {
        return Err(AcpProtocolError::MissingCapability(
            "sessionCapabilities.list",
        ));
    }
    if !caps.session_load {
        return Err(AcpProtocolError::MissingCapability(
            "sessionCapabilities.load",
        ));
    }
    if !caps.session_resume {
        return Err(AcpProtocolError::MissingCapability(
            "sessionCapabilities.resume",
        ));
    }
    if !caps.session_close {
        return Err(AcpProtocolError::MissingCapability(
            "sessionCapabilities.close",
        ));
    }
    Ok(())
}

fn parse_capabilities_from_init(
    init_obj: &Map<String, Value>,
) -> Result<AcpAgentCapabilities, AcpProtocolError> {
    let caps_obj = match get_field_alias(init_obj, "agentCapabilities", "agent_capabilities")? {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            return Err(AcpProtocolError::InvalidJsonRpc(
                "`initialize.agentCapabilities` must be a JSON object".to_owned(),
            ));
        }
    };

    let mut caps = AcpAgentCapabilities::default();
    if let Some(c) = caps_obj {
        caps.load_session = parse_bool_cap(
            get_field_alias(c, "loadSession", "load_session")?,
            "agentCapabilities.loadSession",
        )?;

        if let Some(session_caps) = optional_object(
            get_field_alias(c, "sessionCapabilities", "session_capabilities")?,
            "agentCapabilities.sessionCapabilities",
        )? {
            caps.session_list =
                parse_presence_or_bool_cap(session_caps.get("list"), "sessionCapabilities.list")?;
            caps.session_load =
                parse_presence_or_bool_cap(session_caps.get("load"), "sessionCapabilities.load")?;
            caps.session_resume = parse_presence_or_bool_cap(
                session_caps.get("resume"),
                "sessionCapabilities.resume",
            )?;
            caps.session_close =
                parse_presence_or_bool_cap(session_caps.get("close"), "sessionCapabilities.close")?;
            caps.session_fork =
                parse_presence_or_bool_cap(session_caps.get("fork"), "sessionCapabilities.fork")?;
            caps.session_additional_directories = parse_presence_or_bool_cap(
                get_field_alias(
                    session_caps,
                    "additionalDirectories",
                    "additional_directories",
                )?,
                "sessionCapabilities.additionalDirectories",
            )?;
        }

        if let Some(prompt_caps) = optional_object(
            get_field_alias(c, "promptCapabilities", "prompt_capabilities")?,
            "agentCapabilities.promptCapabilities",
        )? {
            caps.prompt_image =
                parse_bool_cap(prompt_caps.get("image"), "promptCapabilities.image")?;
            caps.prompt_audio =
                parse_bool_cap(prompt_caps.get("audio"), "promptCapabilities.audio")?;
            caps.prompt_embedded_context = parse_bool_cap(
                get_field_alias(prompt_caps, "embeddedContext", "embedded_context")?,
                "promptCapabilities.embeddedContext",
            )?;
        }

        if let Some(mcp_caps) = optional_object(
            get_field_alias(c, "mcpCapabilities", "mcp_capabilities")?,
            "agentCapabilities.mcpCapabilities",
        )? {
            caps.mcp_http = parse_bool_cap(mcp_caps.get("http"), "mcpCapabilities.http")?;
        }
    }

    // `_meta.antigravity` may be carried under `agentCapabilities._meta`, at the top level of
    // the `initialize` result, or split across both. Inspect both objects and merge/fallback per
    // field while rejecting conflicting values if both specify the same field differently.
    let caps_agy = optional_object(
        match caps_obj.and_then(|c| c.get("_meta")) {
            Some(meta) => optional_object(Some(meta), "agentCapabilities._meta")?
                .and_then(|m| m.get("antigravity")),
            None => None,
        },
        "agentCapabilities._meta.antigravity",
    )?;
    let top_agy = optional_object(
        match init_obj.get("_meta") {
            Some(meta) => optional_object(Some(meta), "_meta")?.and_then(|m| m.get("antigravity")),
            None => None,
        },
        "_meta.antigravity",
    )?;

    if caps_agy.is_some() || top_agy.is_some() {
        let caps_tier = caps_agy
            .map(|a| parse_optional_presence_or_bool_cap(a.get("tier"), "_meta.antigravity.tier"))
            .transpose()?
            .flatten();
        let top_tier = top_agy
            .map(|a| parse_optional_presence_or_bool_cap(a.get("tier"), "_meta.antigravity.tier"))
            .transpose()?
            .flatten();
        caps.antigravity_tier =
            merge_antigravity_cap(caps_tier, top_tier, "_meta.antigravity.tier")?;

        let caps_auto_review = caps_agy
            .map(|a| {
                let val = get_field_alias(a, "autoReview", "auto_review")?;
                parse_optional_presence_or_bool_cap(val, "_meta.antigravity.autoReview")
            })
            .transpose()?
            .flatten();
        let top_auto_review = top_agy
            .map(|a| {
                let val = get_field_alias(a, "autoReview", "auto_review")?;
                parse_optional_presence_or_bool_cap(val, "_meta.antigravity.autoReview")
            })
            .transpose()?
            .flatten();
        caps.antigravity_auto_review = merge_antigravity_cap(
            caps_auto_review,
            top_auto_review,
            "_meta.antigravity.autoReview",
        )?;

        let caps_turn_usage = caps_agy
            .map(|a| {
                let val = get_field_alias(a, "turnUsage", "turn_usage")?;
                parse_optional_presence_or_bool_cap(val, "_meta.antigravity.turnUsage")
            })
            .transpose()?
            .flatten();
        let top_turn_usage = top_agy
            .map(|a| {
                let val = get_field_alias(a, "turnUsage", "turn_usage")?;
                parse_optional_presence_or_bool_cap(val, "_meta.antigravity.turnUsage")
            })
            .transpose()?
            .flatten();
        caps.antigravity_turn_usage = merge_antigravity_cap(
            caps_turn_usage,
            top_turn_usage,
            "_meta.antigravity.turnUsage",
        )?;

        let caps_sp = caps_agy
            .map(|a| {
                let val = get_field_alias(a, "systemPrompt", "system_prompt")?;
                optional_object(val, "_meta.antigravity.systemPrompt")
            })
            .transpose()?
            .flatten();
        let top_sp = top_agy
            .map(|a| {
                let val = get_field_alias(a, "systemPrompt", "system_prompt")?;
                optional_object(val, "_meta.antigravity.systemPrompt")
            })
            .transpose()?
            .flatten();
        let caps_sp_append = caps_sp
            .map(|sp| {
                parse_optional_presence_or_bool_cap(
                    sp.get("append"),
                    "_meta.antigravity.systemPrompt.append",
                )
            })
            .transpose()?
            .flatten();
        let top_sp_append = top_sp
            .map(|sp| {
                parse_optional_presence_or_bool_cap(
                    sp.get("append"),
                    "_meta.antigravity.systemPrompt.append",
                )
            })
            .transpose()?
            .flatten();
        caps.antigravity_system_prompt_append = merge_antigravity_cap(
            caps_sp_append,
            top_sp_append,
            "_meta.antigravity.systemPrompt.append",
        )?;
    }

    Ok(caps)
}

fn parse_auth_methods(
    init_obj: &Map<String, Value>,
) -> Result<Vec<AcpAuthMethod>, AcpProtocolError> {
    let Some(val) = get_field_alias(init_obj, "authMethods", "auth_methods")? else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        AcpProtocolError::InvalidJsonRpc("`initialize.authMethods` must be a JSON array".to_owned())
    })?;
    let mut methods = Vec::with_capacity(arr.len());
    for entry in arr {
        let obj = entry.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "each `initialize.authMethods` entry must be a JSON object".to_owned(),
            )
        })?;
        let id = get_required_nonempty_str_alias(obj, "initialize.authMethods", "id", "id")?;
        let name = get_required_nonempty_str_alias(obj, "initialize.authMethods", "name", "name")?;
        let description = get_optional_str_alias(obj, "description", "description", true)?;
        methods.push(AcpAuthMethod {
            id,
            name,
            description,
        });
    }
    Ok(methods)
}

fn optional_object<'a>(
    val: Option<&'a Value>,
    field: &'static str,
) -> Result<Option<&'a Map<String, Value>>, AcpProtocolError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "`{field}` must be a JSON object"
        ))),
    }
}

fn parse_bool_cap(val: Option<&Value>, field: &'static str) -> Result<bool, AcpProtocolError> {
    match val {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "`{field}` must be a boolean"
        ))),
    }
}

fn parse_presence_or_bool_cap(
    val: Option<&Value>,
    field: &'static str,
) -> Result<bool, AcpProtocolError> {
    Ok(parse_optional_presence_or_bool_cap(val, field)?.unwrap_or(false))
}

fn parse_optional_presence_or_bool_cap(
    val: Option<&Value>,
    field: &'static str,
) -> Result<Option<bool>, AcpProtocolError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::Object(_)) => Ok(Some(true)),
        Some(_) => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "`{field}` must be a boolean or capability object"
        ))),
    }
}

fn merge_antigravity_cap(
    caps_val: Option<bool>,
    top_val: Option<bool>,
    field: &'static str,
) -> Result<bool, AcpProtocolError> {
    match (caps_val, top_val) {
        (Some(a), Some(b)) if a != b => Err(AcpProtocolError::InvalidJsonRpc(format!(
            "conflicting `{field}` values between `agentCapabilities._meta.antigravity` and `_meta.antigravity`"
        ))),
        (Some(a), _) | (None, Some(a)) => Ok(a),
        (None, None) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn valid_init_json() -> Value {
        json!({
            "protocolVersion": 1,
            "agentInfo": {
                "name": "antigravity",
                "version": "1.6.5"
            },
            "agentCapabilities": {
                "loadSession": true,
                "sessionCapabilities": {
                    "list": {},
                    "load": {},
                    "resume": {},
                    "close": {},
                    "fork": {},
                    "additionalDirectories": {}
                },
                "promptCapabilities": {
                    "image": true,
                    "audio": false,
                    "embeddedContext": true
                },
                "mcpCapabilities": {
                    "http": true
                },
                "_meta": {
                    "antigravity": {
                        "tier": true,
                        "systemPrompt": { "append": true },
                        "autoReview": true,
                        "turnUsage": true
                    }
                }
            },
            "authMethods": [
                {
                    "id": "google",
                    "name": "Google",
                    "description": "Sign in with Google"
                }
            ]
        })
    }

    #[test]
    fn decodes_and_verifies_full_agy_initialize_result() {
        let init = InitializeResult::from_value(&valid_init_json()).unwrap();
        assert_eq!(init.protocol_version, 1);
        assert_eq!(init.agent_name, "antigravity");
        assert_eq!(init.agent_version, "1.6.5");
        assert!(init.capabilities.load_session);
        assert!(init.capabilities.session_list);
        assert!(init.capabilities.session_load);
        assert!(init.capabilities.session_resume);
        assert!(init.capabilities.session_close);
        assert!(init.capabilities.session_fork);
        assert!(init.capabilities.session_additional_directories);
        assert!(init.capabilities.prompt_image);
        assert!(!init.capabilities.prompt_audio);
        assert!(init.capabilities.prompt_embedded_context);
        assert!(init.capabilities.mcp_http);
        assert!(init.capabilities.antigravity_tier);
        assert!(init.capabilities.antigravity_system_prompt_append);
        assert!(init.capabilities.antigravity_auto_review);
        assert!(init.capabilities.antigravity_turn_usage);
        assert_eq!(init.auth_methods.len(), 1);
        assert_eq!(init.auth_methods[0].id, "google");

        verify_required_capabilities(&init).unwrap();

        let support = AcpOperationSupport::from_initialize(&init);
        assert_eq!(
            support.status(AcpOperation::Approvals),
            AcpOperationStatus::Supported
        );
        assert_eq!(
            support.status(AcpOperation::Interrupt),
            AcpOperationStatus::Supported
        );
        assert_eq!(
            support.status(AcpOperation::ThreadIdentity),
            AcpOperationStatus::Supported
        );
        assert_eq!(
            support.status(AcpOperation::Usage),
            AcpOperationStatus::Supported
        );
        // Reset and Compact MUST never claim ACP support.
        assert_eq!(
            support.status(AcpOperation::Reset),
            AcpOperationStatus::Unsupported
        );
        assert_eq!(
            support.status(AcpOperation::Compact),
            AcpOperationStatus::Unsupported
        );
        assert!(!support.is_supported(AcpOperation::Reset));
        assert!(!support.is_supported(AcpOperation::Compact));
    }

    #[test]
    fn decodes_snake_case_capabilities_and_top_level_meta() {
        let init = InitializeResult::from_value(&json!({
            "protocol_version": 1,
            "agent_info": {
                "name": "antigravity",
                "version": "1.6.5-rc.1"
            },
            "agent_capabilities": {
                "load_session": true,
                "session_capabilities": {
                    "list": true,
                    "load": true,
                    "resume": true,
                    "close": true
                },
                "mcp_capabilities": {
                    "http": false
                }
            },
            "_meta": {
                "antigravity": {
                    "tier": { "id": "pro", "name": "Pro" },
                    "system_prompt": { "append": true },
                    "auto_review": false,
                    "turn_usage": false
                }
            }
        }))
        .unwrap();

        verify_required_capabilities(&init).unwrap();
        assert!(init.capabilities.antigravity_tier);
        assert!(init.capabilities.antigravity_system_prompt_append);
        assert!(!init.capabilities.antigravity_auto_review);
        assert!(!init.capabilities.antigravity_turn_usage);

        let support = AcpOperationSupport::from_initialize(&init);
        assert_eq!(
            support.status(AcpOperation::Usage),
            AcpOperationStatus::Unproven
        );
        assert!(!support.is_supported(AcpOperation::Reset));
        assert!(!support.is_supported(AcpOperation::Compact));
    }

    #[test]
    fn rejects_wrong_protocol_version_and_unqualified_semver() {
        let mut wrong_proto = valid_init_json();
        wrong_proto["protocolVersion"] = json!(2);
        let init = InitializeResult::from_value(&wrong_proto).unwrap();
        assert_eq!(
            verify_required_capabilities(&init),
            Err(AcpProtocolError::UnsupportedProtocolVersion {
                expected: 1,
                observed: 2,
            })
        );

        for bad_ver in ["dev", "1.6", "v1.6.5", "not-a-semver"] {
            let mut bad = valid_init_json();
            bad["agentInfo"]["version"] = json!(bad_ver);
            let init = InitializeResult::from_value(&bad).unwrap();
            assert_eq!(
                verify_required_capabilities(&init),
                Err(AcpProtocolError::UnqualifiedVersion(bad_ver.to_owned())),
                "expected UnqualifiedVersion for {bad_ver}"
            );
        }
    }

    #[test]
    fn rejects_each_missing_required_capability() {
        type CapClearFn = fn(&mut AcpAgentCapabilities);

        let base = InitializeResult::from_value(&valid_init_json()).unwrap();

        let cases: [(&str, CapClearFn); 5] = [
            ("loadSession", |c| c.load_session = false),
            ("sessionCapabilities.list", |c| c.session_list = false),
            ("sessionCapabilities.load", |c| c.session_load = false),
            ("sessionCapabilities.resume", |c| c.session_resume = false),
            ("sessionCapabilities.close", |c| c.session_close = false),
        ];

        for (expected_cap, clear_fn) in cases {
            let mut init = base.clone();
            clear_fn(&mut init.capabilities);
            assert_eq!(
                verify_required_capabilities(&init),
                Err(AcpProtocolError::MissingCapability(expected_cap))
            );
            let support = AcpOperationSupport::from_initialize(&init);
            assert_eq!(
                support.status(AcpOperation::ThreadIdentity),
                AcpOperationStatus::Unsupported
            );
        }
    }

    #[test]
    fn rejects_conflicting_camel_and_snake_case_aliases() {
        let mut conflicting = valid_init_json();
        conflicting["agentCapabilities"]["load_session"] = json!(false);
        assert!(matches!(
            InitializeResult::from_value(&conflicting),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        let mut conflicting_nested = valid_init_json();
        conflicting_nested["agentCapabilities"]["mcp_capabilities"] = json!({ "http": false });
        assert!(matches!(
            InitializeResult::from_value(&conflicting_nested),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));
    }

    #[test]
    fn decodes_and_verifies_verbatim_agy_1_6_5_initialize_response() {
        // Exact wire response emitted by live `agy acp 1.6.5` for `initialize`, including
        // identical camelCase + snake_case alias pairs (`loadSession`/`load_session`,
        // `sessionCapabilities`/`session_capabilities`, `mcpCapabilities`/`mcp_capabilities`).
        let raw_line = r#"{"jsonrpc":"2.0","result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true,"load_session":true,"promptCapabilities":{"image":true,"audio":true,"embeddedContext":true},"sessionCapabilities":{"resume":{},"close":{},"load":{},"list":{},"additionalDirectories":{},"fork":{}},"session_capabilities":{"resume":{},"close":{},"load":{},"list":{},"additionalDirectories":{},"fork":{}},"mcpCapabilities":{"http":true},"mcp_capabilities":{"http":true},"auth":{"logout":{}},"_meta":{"antigravity":{"tier":true,"systemPrompt":{"append":true},"autoReview":true,"turnUsage":true}}},"agentInfo":{"name":"Antigravity ACP Server","version":"1.6.5"},"authMethods":[{"id":"oauth-personal","name":"Continue with Google","description":"Log in with your Google account"},{"id":"gemini-api-key","name":"Gemini API key","description":"Use an API key with Gemini Developer API"},{"id":"agent-platform","name":"Gemini Enterprise Agent Platform","description":"Use Gemini Enterprise Agent Platform (formerly Vertex AI) with Application Default Credentials"}]},"id":1}"#;

        let msg = crate::messages::decode_incoming_line(raw_line).unwrap();
        let result = match msg {
            crate::messages::IncomingMessage::Response {
                id: crate::messages::RpcId::Number(1),
                result,
            } => result,
            other => panic!("expected Response id=1, got {other:?}"),
        };

        let init = InitializeResult::from_value(&result).unwrap();
        verify_required_capabilities(&init).unwrap();

        assert_eq!(init.protocol_version, 1);
        assert_eq!(init.agent_name, "Antigravity ACP Server");
        assert_eq!(init.agent_version, "1.6.5");
        assert!(init.capabilities.load_session);
        assert!(init.capabilities.session_list);
        assert!(init.capabilities.session_load);
        assert!(init.capabilities.session_resume);
        assert!(init.capabilities.session_close);
        assert!(init.capabilities.session_fork);
        assert!(init.capabilities.session_additional_directories);
        assert!(init.capabilities.prompt_image);
        assert!(init.capabilities.prompt_audio);
        assert!(init.capabilities.prompt_embedded_context);
        assert!(init.capabilities.mcp_http);
        assert!(init.capabilities.antigravity_tier);
        assert!(init.capabilities.antigravity_system_prompt_append);
        assert!(init.capabilities.antigravity_auto_review);
        assert!(init.capabilities.antigravity_turn_usage);
        assert_eq!(init.auth_methods.len(), 3);
        assert_eq!(init.auth_methods[0].id, "oauth-personal");
        assert_eq!(init.auth_methods[1].id, "gemini-api-key");
        assert_eq!(init.auth_methods[2].id, "agent-platform");

        let support = AcpOperationSupport::from_initialize(&init);
        assert_eq!(
            support.status(AcpOperation::ThreadIdentity),
            AcpOperationStatus::Supported
        );
        assert_eq!(
            support.status(AcpOperation::Usage),
            AcpOperationStatus::Supported
        );
        assert_eq!(
            support.status(AcpOperation::Reset),
            AcpOperationStatus::Unsupported
        );
        assert_eq!(
            support.status(AcpOperation::Compact),
            AcpOperationStatus::Unsupported
        );
    }

    #[test]
    fn null_agent_capabilities_meta_antigravity_does_not_mask_top_level_meta() {
        let mut payload = valid_init_json();
        payload["agentCapabilities"]["_meta"] = json!({ "antigravity": null });
        payload["_meta"] = json!({
            "antigravity": {
                "tier": true,
                "systemPrompt": { "append": true },
                "autoReview": true,
                "turnUsage": true
            }
        });

        let init = InitializeResult::from_value(&payload).unwrap();
        verify_required_capabilities(&init).unwrap();
        assert!(init.capabilities.antigravity_tier);
        assert!(init.capabilities.antigravity_system_prompt_append);
        assert!(init.capabilities.antigravity_auto_review);
        assert!(init.capabilities.antigravity_turn_usage);
        assert_eq!(
            AcpOperationSupport::from_initialize(&init).status(AcpOperation::Usage),
            AcpOperationStatus::Supported
        );
    }

    #[test]
    fn empty_or_partial_nested_antigravity_meta_merges_with_top_level_and_rejects_conflicts() {
        // Empty nested `agentCapabilities._meta.antigravity` must not mask top-level fields.
        let mut empty_nested = valid_init_json();
        empty_nested["agentCapabilities"]["_meta"] = json!({ "antigravity": {} });
        empty_nested["_meta"] = json!({
            "antigravity": {
                "tier": true,
                "systemPrompt": { "append": true },
                "autoReview": true,
                "turnUsage": true
            }
        });
        let init = InitializeResult::from_value(&empty_nested).unwrap();
        assert!(init.capabilities.antigravity_tier);
        assert!(init.capabilities.antigravity_system_prompt_append);
        assert!(init.capabilities.antigravity_auto_review);
        assert!(init.capabilities.antigravity_turn_usage);

        // Partial nested + partial top-level merge cleanly per field (including nested
        // `systemPrompt: {}` falling back to top-level `systemPrompt.append`).
        let mut split = valid_init_json();
        split["agentCapabilities"]["_meta"] = json!({
            "antigravity": {
                "tier": true,
                "systemPrompt": {}
            }
        });
        split["_meta"] = json!({
            "antigravity": {
                "autoReview": true,
                "turnUsage": true,
                "systemPrompt": { "append": true }
            }
        });
        let split_init = InitializeResult::from_value(&split).unwrap();
        assert!(split_init.capabilities.antigravity_tier);
        assert!(split_init.capabilities.antigravity_system_prompt_append);
        assert!(split_init.capabilities.antigravity_auto_review);
        assert!(split_init.capabilities.antigravity_turn_usage);

        // Conflicting values across nested and top-level `_meta.antigravity` must fail closed.
        for (nested_agy, top_agy) in [
            (json!({ "turnUsage": false }), json!({ "turnUsage": true })),
            (json!({ "tier": true }), json!({ "tier": false })),
            (
                json!({ "autoReview": true }),
                json!({ "auto_review": false }),
            ),
            (
                json!({ "systemPrompt": { "append": true } }),
                json!({ "system_prompt": { "append": false } }),
            ),
        ] {
            let mut conflict = valid_init_json();
            conflict["agentCapabilities"]["_meta"] = json!({ "antigravity": nested_agy });
            conflict["_meta"] = json!({ "antigravity": top_agy });
            assert!(
                matches!(
                    InitializeResult::from_value(&conflict),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for conflicting _meta.antigravity"
            );
        }
    }
}
