//! Dynamic ACP session configuration decoding, strict model/effort/mode validation, and
//! non-escalating CLI launch posture mapping.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AcpProtocolError;
use crate::unique_json::{
    get_field_alias, get_optional_str_alias, get_required_nonempty_str_alias,
};

/// One selectable option advertised by the ACP server on a configuration axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpConfigOptionValue {
    pub value: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// One server-advertised configuration axis (`model`, `thought_level`, or `mode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpConfigAxis {
    pub id: String,
    pub current_value: String,
    pub options: Vec<AcpConfigOptionValue>,
}

impl AcpConfigAxis {
    /// Returns `true` only when `value` exactly matches one of the server-advertised options.
    pub fn contains_option(&self, value: &str) -> bool {
        self.options.iter().any(|opt| opt.value == value)
    }
}

/// Antigravity subscription/account tier advertised in `_meta.antigravity.tier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpTierInfo {
    pub id: String,
    pub name: String,
}

/// Dynamic session configuration decoded from ACP session open/load/resume/fork/update payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpSessionConfig {
    pub model: Option<AcpConfigAxis>,
    pub thought_level: Option<AcpConfigAxis>,
    pub mode: Option<AcpConfigAxis>,
    pub tier: Option<AcpTierInfo>,
}

impl AcpSessionConfig {
    /// Decode session configuration from an ACP response or update object containing any
    /// combination of `configOptions`, `models`, `modes`, and `_meta.antigravity.tier`.
    pub fn from_value(value: &Value) -> Result<Self, AcpProtocolError> {
        let obj = value.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("ACP session config payload must be an object".into())
        })?;

        let mut config = if let Some(opts_val) =
            get_field_alias(obj, "configOptions", "config_options")?
        {
            if opts_val.is_null() {
                Self::default()
            } else {
                let arr = opts_val.as_array().ok_or_else(|| {
                    AcpProtocolError::InvalidJsonRpc("`configOptions` must be a JSON array".into())
                })?;
                Self::from_config_options(arr)?
            }
        } else {
            Self::default()
        };

        if config.model.is_none()
            && let Some(models_val) = obj.get("models")
            && !models_val.is_null()
        {
            config.model = Some(parse_legacy_models(models_val)?);
        }

        if config.mode.is_none()
            && let Some(modes_val) = obj.get("modes")
            && !modes_val.is_null()
        {
            config.mode = Some(parse_legacy_modes(modes_val)?);
        }

        config.tier = parse_tier_meta(obj)?;
        Ok(config)
    }

    /// Decode `model`, `thought_level`, and `mode` axes from an ACP `configOptions` array.
    ///
    /// Rejects duplicate wire `id`s, entries whose recognized `id` and recognized `category`
    /// disagree (e.g. `id = "mode"` with `category = "model"`), and multiple entries mapping to
    /// the same recognized axis. Axes omitted by the server (for example `thought_level` on an
    /// unsuffixed orchestrator model) remain `None`.
    pub fn from_config_options(options: &[Value]) -> Result<Self, AcpProtocolError> {
        let mut config = Self::default();
        let mut seen_ids = BTreeSet::new();
        for entry in options {
            let obj = entry.as_object().ok_or_else(|| {
                AcpProtocolError::InvalidJsonRpc(
                    "each `configOptions` entry must be a JSON object".into(),
                )
            })?;
            let id = get_required_nonempty_str_alias(obj, "configOptions", "id", "id")?;
            if !seen_ids.insert(id.clone()) {
                return Err(AcpProtocolError::InvalidJsonRpc(format!(
                    "duplicate `{id}` id in `configOptions`"
                )));
            }
            let category = get_optional_str_alias(obj, "category", "category", true)?;

            let id_axis = RecognizedConfigAxis::from_wire(&id);
            let category_axis = category
                .as_deref()
                .and_then(RecognizedConfigAxis::from_wire);
            let resolved_axis = match (id_axis, category_axis) {
                (Some(a), Some(b)) if a != b => {
                    return Err(AcpProtocolError::InvalidJsonRpc(format!(
                        "conflicting `configOptions` id `{id}` and category `{}`",
                        category.as_deref().unwrap_or_default()
                    )));
                }
                (Some(axis), _) | (None, Some(axis)) => Some(axis),
                (None, None) => None,
            };

            let Some(axis) = resolved_axis else {
                // Unknown future config options are tolerated without failing decoding.
                continue;
            };
            let target = match axis {
                RecognizedConfigAxis::Model => &mut config.model,
                RecognizedConfigAxis::ThoughtLevel => &mut config.thought_level,
                RecognizedConfigAxis::Mode => &mut config.mode,
            };
            if target.is_some() {
                return Err(AcpProtocolError::InvalidJsonRpc(format!(
                    "duplicate `{}` axis in `configOptions`",
                    axis.as_str()
                )));
            }

            let current_value = get_required_nonempty_str_alias(
                obj,
                "configOptions",
                "currentValue",
                "current_value",
            )?;
            let raw_options = obj
                .get("options")
                .ok_or(AcpProtocolError::MissingField {
                    context: "configOptions",
                    field: "options",
                })?
                .as_array()
                .ok_or_else(|| {
                    AcpProtocolError::InvalidJsonRpc(
                        "`configOptions[].options` must be a JSON array".into(),
                    )
                })?;

            let parsed_options = parse_select_options(raw_options)?;
            *target = Some(AcpConfigAxis {
                id,
                current_value,
                options: parsed_options,
            });
        }
        Ok(config)
    }

    /// Replace the dynamic axes (`model`, `thought_level`, `mode`) from a fresh `configOptions`
    /// snapshot while preserving `tier`.
    ///
    /// Critically clears `thought_level` to `None` if the new model no longer advertises it.
    pub fn apply_config_options(&mut self, options: &[Value]) -> Result<(), AcpProtocolError> {
        let updated = Self::from_config_options(options)?;
        self.model = updated.model;
        self.thought_level = updated.thought_level;
        self.mode = updated.mode;
        Ok(())
    }

    /// Update `mode.current_value` after a `current_mode_update` notification.
    pub fn apply_current_mode(&mut self, mode_id: &str) -> Result<(), AcpProtocolError> {
        let Some(axis) = self.mode.as_mut() else {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "mode",
                value: mode_id.to_owned(),
            });
        };
        if !axis.contains_option(mode_id) {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "mode",
                value: mode_id.to_owned(),
            });
        }
        axis.current_value = mode_id.to_owned();
        Ok(())
    }

    /// Validate that `model` is explicitly advertised in the server's `model.options`.
    ///
    /// Never fabricates effort suffixes and never hardcodes model names.
    pub fn validate_model(&self, model: &str) -> Result<(), AcpProtocolError> {
        let Some(axis) = &self.model else {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "model",
                value: model.to_owned(),
            });
        };
        if !axis.contains_option(model) {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "model",
                value: model.to_owned(),
            });
        }
        Ok(())
    }

    /// Validate that `level` is supported by the currently active model's `thought_level` axis.
    ///
    /// Refuses ANY level when `thought_level` is `None` (for example on orchestrator models).
    pub fn validate_thought_level(&self, level: &str) -> Result<(), AcpProtocolError> {
        let Some(axis) = &self.thought_level else {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "thought_level",
                value: level.to_owned(),
            });
        };
        if !axis.contains_option(level) {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "thought_level",
                value: level.to_owned(),
            });
        }
        Ok(())
    }

    /// Validate a mode change against both the server's advertised `mode.options` and the
    /// strict non-escalation order `plan < default < accept-edits < auto`.
    ///
    /// - Any mode absent from `mode.options` is refused with `UnsupportedConfigValue`.
    /// - Moving to a more permissive mode (or an unrecognized mode rank different from the
    ///   current mode) is refused with `PrivilegeEscalationRefused` unless `allow_escalation`
    ///   is explicitly `true`.
    pub fn validate_mode_transition(
        &self,
        requested_mode: &str,
        allow_escalation: bool,
    ) -> Result<(), AcpProtocolError> {
        let Some(axis) = &self.mode else {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "mode",
                value: requested_mode.to_owned(),
            });
        };
        if !axis.contains_option(requested_mode) {
            return Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "mode",
                value: requested_mode.to_owned(),
            });
        }
        if requested_mode == axis.current_value {
            return Ok(());
        }

        let current_rank = mode_permissiveness_rank(&axis.current_value);
        let requested_rank = mode_permissiveness_rank(requested_mode);
        let escalates = match (current_rank, requested_rank) {
            (Some(cur), Some(req)) => req > cur,
            // Fail closed: an unranked mode transition cannot be proven non-escalating.
            _ => true,
        };
        if escalates && !allow_escalation {
            return Err(AcpProtocolError::PrivilegeEscalationRefused {
                from: axis.current_value.clone(),
                to: requested_mode.to_owned(),
            });
        }
        Ok(())
    }
}

/// Launch posture for spawning `agy acp`.
///
/// `--dangerously-skip-permissions` is emitted ONLY for explicit [`Self::Bypass`]; other
/// postures start without privilege escalation and select their ACP mode after session open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcpLaunchPosture {
    Plan,
    Default,
    AcceptEdits,
    Bypass,
}

impl AcpLaunchPosture {
    /// Render the `agy` CLI arguments for launching the ACP stdio server.
    ///
    /// - Emits `--sandbox` ONLY when `sandbox == true`.
    /// - Emits `--dangerously-skip-permissions` ONLY for explicit [`Self::Bypass`].
    /// - Never silently escalates privilege for `Plan`, `Default`, or `AcceptEdits`.
    pub fn acp_cli_args(&self, sandbox: bool) -> Vec<String> {
        let mut args = vec!["acp".to_owned(), "--stdio".to_owned()];
        if sandbox {
            args.push("--sandbox".to_owned());
        }
        if matches!(self, Self::Bypass) {
            args.push("--dangerously-skip-permissions".to_owned());
        }
        args
    }

    /// Target ACP session mode to request via `session/set_mode` or `session/set_config_option`
    /// for non-bypass postures.
    pub fn target_session_mode(&self) -> Option<&'static str> {
        match self {
            Self::Plan => Some("plan"),
            Self::Default => Some("default"),
            Self::AcceptEdits => Some("accept-edits"),
            Self::Bypass => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecognizedConfigAxis {
    Model,
    ThoughtLevel,
    Mode,
}

impl RecognizedConfigAxis {
    fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "model" => Some(Self::Model),
            "thought_level" => Some(Self::ThoughtLevel),
            "mode" => Some(Self::Mode),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::ThoughtLevel => "thought_level",
            Self::Mode => "mode",
        }
    }
}

fn mode_permissiveness_rank(mode: &str) -> Option<u8> {
    match mode {
        "plan" => Some(0),
        "default" => Some(1),
        "accept-edits" => Some(2),
        "auto" => Some(3),
        _ => None,
    }
}

fn parse_select_options(raw: &[Value]) -> Result<Vec<AcpConfigOptionValue>, AcpProtocolError> {
    let mut out = Vec::new();
    let mut seen_values = BTreeSet::new();
    for item in raw {
        let obj = item.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "each `configOptions[].options` item must be a JSON object".into(),
            )
        })?;
        // ACP select options may be grouped (`{ "group": ..., "options": [...] }`).
        if let Some(group_options) = obj.get("options") {
            let arr = group_options.as_array().ok_or_else(|| {
                AcpProtocolError::InvalidJsonRpc(
                    "grouped `configOptions[].options[].options` must be a JSON array".into(),
                )
            })?;
            for grouped in arr {
                let g_obj = grouped.as_object().ok_or_else(|| {
                    AcpProtocolError::InvalidJsonRpc(
                        "grouped option entry must be a JSON object".into(),
                    )
                })?;
                let opt = parse_single_select_option(g_obj)?;
                if !seen_values.insert(opt.value.clone()) {
                    return Err(AcpProtocolError::InvalidJsonRpc(format!(
                        "duplicate config option value `{}`",
                        opt.value
                    )));
                }
                out.push(opt);
            }
        } else {
            let opt = parse_single_select_option(obj)?;
            if !seen_values.insert(opt.value.clone()) {
                return Err(AcpProtocolError::InvalidJsonRpc(format!(
                    "duplicate config option value `{}`",
                    opt.value
                )));
            }
            out.push(opt);
        }
    }
    Ok(out)
}

fn parse_single_select_option(
    obj: &Map<String, Value>,
) -> Result<AcpConfigOptionValue, AcpProtocolError> {
    let value = get_required_nonempty_str_alias(obj, "configOptions.options", "value", "value")?;
    let name = get_required_nonempty_str_alias(obj, "configOptions.options", "name", "name")?;
    let description = get_optional_str_alias(obj, "description", "description", true)?;
    Ok(AcpConfigOptionValue {
        value,
        name,
        description,
    })
}

fn parse_legacy_models(value: &Value) -> Result<AcpConfigAxis, AcpProtocolError> {
    let obj = value
        .as_object()
        .ok_or_else(|| AcpProtocolError::InvalidJsonRpc("`models` must be a JSON object".into()))?;
    let current_value =
        get_required_nonempty_str_alias(obj, "models", "currentModelId", "current_model_id")?;
    let avail = get_field_alias(obj, "availableModels", "available_models")?
        .ok_or(AcpProtocolError::MissingField {
            context: "models",
            field: "availableModels",
        })?
        .as_array()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("`models.availableModels` must be a JSON array".into())
        })?;
    let mut options = Vec::with_capacity(avail.len());
    let mut seen = BTreeSet::new();
    for entry in avail {
        let e = entry.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "each `models.availableModels` entry must be a JSON object".into(),
            )
        })?;
        let id =
            get_required_nonempty_str_alias(e, "models.availableModels", "modelId", "model_id")?;
        let name = get_required_nonempty_str_alias(e, "models.availableModels", "name", "name")?;
        let description = get_optional_str_alias(e, "description", "description", true)?;
        if !seen.insert(id.clone()) {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "duplicate model id `{id}` in `models.availableModels`"
            )));
        }
        options.push(AcpConfigOptionValue {
            value: id,
            name,
            description,
        });
    }
    Ok(AcpConfigAxis {
        id: "model".to_owned(),
        current_value,
        options,
    })
}

fn parse_legacy_modes(value: &Value) -> Result<AcpConfigAxis, AcpProtocolError> {
    let obj = value
        .as_object()
        .ok_or_else(|| AcpProtocolError::InvalidJsonRpc("`modes` must be a JSON object".into()))?;
    let current_value =
        get_required_nonempty_str_alias(obj, "modes", "currentModeId", "current_mode_id")?;
    let avail = get_field_alias(obj, "availableModes", "available_modes")?
        .ok_or(AcpProtocolError::MissingField {
            context: "modes",
            field: "availableModes",
        })?
        .as_array()
        .ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc("`modes.availableModes` must be a JSON array".into())
        })?;
    let mut options = Vec::with_capacity(avail.len());
    let mut seen = BTreeSet::new();
    for entry in avail {
        let e = entry.as_object().ok_or_else(|| {
            AcpProtocolError::InvalidJsonRpc(
                "each `modes.availableModes` entry must be a JSON object".into(),
            )
        })?;
        let id = get_required_nonempty_str_alias(e, "modes.availableModes", "id", "id")?;
        let name = get_required_nonempty_str_alias(e, "modes.availableModes", "name", "name")?;
        let description = get_optional_str_alias(e, "description", "description", true)?;
        if !seen.insert(id.clone()) {
            return Err(AcpProtocolError::InvalidJsonRpc(format!(
                "duplicate mode id `{id}` in `modes.availableModes`"
            )));
        }
        options.push(AcpConfigOptionValue {
            value: id,
            name,
            description,
        });
    }
    Ok(AcpConfigAxis {
        id: "mode".to_owned(),
        current_value,
        options,
    })
}

fn parse_tier_meta(obj: &Map<String, Value>) -> Result<Option<AcpTierInfo>, AcpProtocolError> {
    let Some(meta) = obj.get("_meta") else {
        return Ok(None);
    };
    if meta.is_null() {
        return Ok(None);
    }
    let meta_obj = meta
        .as_object()
        .ok_or_else(|| AcpProtocolError::InvalidJsonRpc("`_meta` must be a JSON object".into()))?;
    let Some(agy) = meta_obj.get("antigravity") else {
        return Ok(None);
    };
    if agy.is_null() {
        return Ok(None);
    }
    let agy_obj = agy.as_object().ok_or_else(|| {
        AcpProtocolError::InvalidJsonRpc("`_meta.antigravity` must be a JSON object".into())
    })?;
    let Some(tier) = agy_obj.get("tier") else {
        return Ok(None);
    };
    if tier.is_null() {
        return Ok(None);
    }
    let tier_obj = tier.as_object().ok_or_else(|| {
        AcpProtocolError::InvalidJsonRpc("`_meta.antigravity.tier` must be a JSON object".into())
    })?;
    let id = get_required_nonempty_str_alias(tier_obj, "_meta.antigravity.tier", "id", "id")?;
    let name = get_required_nonempty_str_alias(tier_obj, "_meta.antigravity.tier", "name", "name")?;
    Ok(Some(AcpTierInfo { id, name }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_carbon_config() -> AcpSessionConfig {
        AcpSessionConfig::from_value(&json!({
            "configOptions": [
                {
                    "id": "model",
                    "name": "Model",
                    "category": "model",
                    "type": "select",
                    "currentValue": "gemini-4-carbon",
                    "options": [
                        { "value": "gemini-4-carbon", "name": "Gemini 4 Carbon" },
                        { "value": "gemini-pro-orchestrator-neon", "name": "Orchestrator (Neon)" }
                    ]
                },
                {
                    "id": "thought_level",
                    "name": "Thought Level",
                    "category": "thought_level",
                    "type": "select",
                    "currentValue": "medium",
                    "options": [
                        { "value": "low", "name": "Low" },
                        { "value": "medium", "name": "Medium" },
                        { "value": "high", "name": "High" }
                    ]
                },
                {
                    "id": "mode",
                    "name": "Mode",
                    "category": "mode",
                    "type": "select",
                    "currentValue": "default",
                    "options": [
                        { "value": "plan", "name": "Plan" },
                        { "value": "default", "name": "Default" },
                        { "value": "accept-edits", "name": "Accept Edits" },
                        { "value": "auto", "name": "Auto" }
                    ]
                }
            ],
            "_meta": {
                "antigravity": {
                    "tier": {
                        "id": "g1-ultra-tier",
                        "name": "Google AI Ultra"
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn decodes_config_options_and_tier_and_validates_models_and_thought_levels() {
        let cfg = sample_carbon_config();
        assert_eq!(
            cfg.tier,
            Some(AcpTierInfo {
                id: "g1-ultra-tier".to_owned(),
                name: "Google AI Ultra".to_owned(),
            })
        );

        // Model validation only accepts exact server-advertised values; never hardcodes
        // `gemini-4-argon` or fabricates effort suffixes.
        cfg.validate_model("gemini-4-carbon").unwrap();
        cfg.validate_model("gemini-pro-orchestrator-neon").unwrap();
        for rejected_model in [
            "gemini-4-argon",
            "gemini-4-carbon-high",
            "GEMINI-4-CARBON",
            "",
        ] {
            assert_eq!(
                cfg.validate_model(rejected_model),
                Err(AcpProtocolError::UnsupportedConfigValue {
                    axis: "model",
                    value: rejected_model.to_owned(),
                })
            );
        }

        // Carbon only advertises low/medium/high — xhigh must be refused.
        cfg.validate_thought_level("low").unwrap();
        cfg.validate_thought_level("medium").unwrap();
        cfg.validate_thought_level("high").unwrap();
        assert_eq!(
            cfg.validate_thought_level("xhigh"),
            Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "thought_level",
                value: "xhigh".to_owned(),
            })
        );
    }

    #[test]
    fn orchestrator_model_without_thought_level_axis_refuses_any_level() {
        let mut cfg = sample_carbon_config();
        cfg.apply_config_options(
            json!([
                {
                    "id": "model",
                    "name": "Model",
                    "currentValue": "gemini-pro-orchestrator-neon",
                    "options": [
                        { "value": "gemini-pro-orchestrator-neon", "name": "Orchestrator (Neon)" }
                    ]
                },
                {
                    "id": "mode",
                    "name": "Mode",
                    "currentValue": "plan",
                    "options": [
                        { "value": "plan", "name": "Plan" },
                        { "value": "default", "name": "Default" }
                    ]
                }
            ])
            .as_array()
            .unwrap(),
        )
        .unwrap();

        // Model axis is replaced with the new model snapshot.
        assert_eq!(
            cfg.model.as_ref().unwrap().current_value,
            "gemini-pro-orchestrator-neon"
        );
        cfg.validate_model("gemini-pro-orchestrator-neon").unwrap();
        assert_eq!(
            cfg.validate_model("gemini-4-carbon"),
            Err(AcpProtocolError::UnsupportedConfigValue {
                axis: "model",
                value: "gemini-4-carbon".to_owned(),
            })
        );

        // Mode axis is replaced with the new mode snapshot.
        assert_eq!(cfg.mode.as_ref().unwrap().current_value, "plan");
        cfg.validate_mode_transition("plan", false).unwrap();
        cfg.validate_mode_transition("default", true).unwrap();
        for removed_mode in ["accept-edits", "auto"] {
            assert_eq!(
                cfg.validate_mode_transition(removed_mode, true),
                Err(AcpProtocolError::UnsupportedConfigValue {
                    axis: "mode",
                    value: removed_mode.to_owned(),
                })
            );
        }

        // Thought level is cleared while tier metadata is preserved.
        assert!(cfg.thought_level.is_none());
        assert_eq!(
            cfg.tier,
            Some(AcpTierInfo {
                id: "g1-ultra-tier".to_owned(),
                name: "Google AI Ultra".to_owned(),
            })
        );
        for level in ["low", "medium", "high", "xhigh", ""] {
            assert_eq!(
                cfg.validate_thought_level(level),
                Err(AcpProtocolError::UnsupportedConfigValue {
                    axis: "thought_level",
                    value: level.to_owned(),
                })
            );
        }
    }

    #[test]
    fn enforces_strict_mode_non_escalation_and_rejects_unknown_modes() {
        let mut cfg = sample_carbon_config(); // current mode = default

        // Same mode or more restrictive transitions are always allowed without escalation.
        cfg.validate_mode_transition("default", false).unwrap();
        cfg.validate_mode_transition("plan", false).unwrap();

        // More permissive transitions are refused unless allow_escalation == true.
        for higher in ["accept-edits", "auto"] {
            assert_eq!(
                cfg.validate_mode_transition(higher, false),
                Err(AcpProtocolError::PrivilegeEscalationRefused {
                    from: "default".to_owned(),
                    to: higher.to_owned(),
                })
            );
            cfg.validate_mode_transition(higher, true).unwrap();
        }

        // Unknown mode not in server options is refused as UnsupportedConfigValue even with escalation.
        for unknown in ["yolo", "bypass", ""] {
            assert_eq!(
                cfg.validate_mode_transition(unknown, true),
                Err(AcpProtocolError::UnsupportedConfigValue {
                    axis: "mode",
                    value: unknown.to_owned(),
                })
            );
        }

        // De-escalating from auto -> accept-edits -> default -> plan succeeds without escalation.
        cfg.apply_current_mode("auto").unwrap();
        cfg.validate_mode_transition("accept-edits", false).unwrap();
        cfg.validate_mode_transition("default", false).unwrap();
        cfg.validate_mode_transition("plan", false).unwrap();

        // Escalating from plan -> default requires allow_escalation == true.
        cfg.apply_current_mode("plan").unwrap();
        assert_eq!(
            cfg.validate_mode_transition("default", false),
            Err(AcpProtocolError::PrivilegeEscalationRefused {
                from: "plan".to_owned(),
                to: "default".to_owned(),
            })
        );
        cfg.validate_mode_transition("default", true).unwrap();

        // Fail-closed: an advertised mode outside the known rank table still requires
        // explicit escalation when moving away from the current mode.
        let unranked = AcpSessionConfig::from_value(&json!({
            "configOptions": [
                {
                    "id": "mode",
                    "currentValue": "default",
                    "options": [
                        { "value": "default", "name": "Default" },
                        { "value": "experimental-autonomous", "name": "Experimental" }
                    ]
                }
            ]
        }))
        .unwrap();
        assert_eq!(
            unranked.validate_mode_transition("experimental-autonomous", false),
            Err(AcpProtocolError::PrivilegeEscalationRefused {
                from: "default".to_owned(),
                to: "experimental-autonomous".to_owned(),
            })
        );
        unranked
            .validate_mode_transition("experimental-autonomous", true)
            .unwrap();
    }

    #[test]
    fn rejects_duplicate_axes_and_duplicate_option_values() {
        let dup_axis = json!({
            "configOptions": [
                { "id": "model", "currentValue": "a", "options": [{ "value": "a", "name": "A" }] },
                { "id": "model", "currentValue": "b", "options": [{ "value": "b", "name": "B" }] }
            ]
        });
        assert!(matches!(
            AcpSessionConfig::from_value(&dup_axis),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        let dup_opt = json!({
            "configOptions": [
                {
                    "id": "model",
                    "currentValue": "a",
                    "options": [
                        { "value": "a", "name": "A1" },
                        { "value": "a", "name": "A2" }
                    ]
                }
            ]
        });
        assert!(matches!(
            AcpSessionConfig::from_value(&dup_opt),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        // Conflicting recognized id vs recognized category must be rejected.
        for (id, category) in [
            ("mode", "model"),
            ("model", "mode"),
            ("model", "thought_level"),
            ("thought_level", "mode"),
        ] {
            let mixed = json!({
                "configOptions": [
                    {
                        "id": id,
                        "category": category,
                        "currentValue": "default",
                        "options": [{ "value": "default", "name": "Default" }]
                    }
                ]
            });
            assert!(
                matches!(
                    AcpSessionConfig::from_value(&mixed),
                    Err(AcpProtocolError::InvalidJsonRpc(_))
                ),
                "expected InvalidJsonRpc for conflicting id={id} category={category}"
            );
        }

        // Duplicate wire id across unknown extra options or distinct ids mapping to the same axis.
        let dup_extra_id = json!({
            "configOptions": [
                { "id": "custom_flag", "currentValue": "a", "options": [] },
                { "id": "custom_flag", "currentValue": "b", "options": [] }
            ]
        });
        assert!(matches!(
            AcpSessionConfig::from_value(&dup_extra_id),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        let dup_mapped_axis = json!({
            "configOptions": [
                { "id": "model", "currentValue": "a", "options": [{ "value": "a", "name": "A" }] },
                {
                    "id": "vendor_model",
                    "category": "model",
                    "currentValue": "b",
                    "options": [{ "value": "b", "name": "B" }]
                }
            ]
        });
        assert!(matches!(
            AcpSessionConfig::from_value(&dup_mapped_axis),
            Err(AcpProtocolError::InvalidJsonRpc(_))
        ));

        // Legitimate vendor-specific id with a unique recognized category + extra options still works.
        let vendor_axis = AcpSessionConfig::from_value(&json!({
            "configOptions": [
                {
                    "id": "agy_model",
                    "category": "model",
                    "currentValue": "m1",
                    "options": [{ "value": "m1", "name": "M1" }]
                },
                {
                    "id": "vendor_extra",
                    "category": "vendor_custom",
                    "currentValue": "on",
                    "options": [{ "value": "on", "name": "On" }]
                }
            ]
        }))
        .unwrap();
        assert_eq!(vendor_axis.model.as_ref().unwrap().id, "agy_model");
        vendor_axis.validate_model("m1").unwrap();
    }

    #[test]
    fn decodes_legacy_models_and_modes_and_grouped_select_options() {
        let cfg = AcpSessionConfig::from_value(&json!({
            "models": {
                "currentModelId": "gemini-4-neon",
                "availableModels": [
                    { "modelId": "gemini-4-neon", "name": "Gemini 4 Neon" }
                ]
            },
            "modes": {
                "currentModeId": "plan",
                "availableModes": [
                    { "id": "plan", "name": "Plan" },
                    { "id": "default", "name": "Default" }
                ]
            }
        }))
        .unwrap();
        cfg.validate_model("gemini-4-neon").unwrap();
        cfg.validate_mode_transition("plan", false).unwrap();
        assert!(cfg.thought_level.is_none());

        let grouped = AcpSessionConfig::from_value(&json!({
            "configOptions": [
                {
                    "id": "model",
                    "currentValue": "m-b",
                    "options": [
                        {
                            "group": "Gemini",
                            "name": "Gemini",
                            "options": [
                                { "value": "m-a", "name": "Model A" },
                                { "value": "m-b", "name": "Model B" }
                            ]
                        }
                    ]
                }
            ]
        }))
        .unwrap();
        grouped.validate_model("m-a").unwrap();
        grouped.validate_model("m-b").unwrap();
    }

    #[test]
    fn launch_posture_never_silently_escalates_and_scopes_sandbox() {
        for posture in [
            AcpLaunchPosture::Plan,
            AcpLaunchPosture::Default,
            AcpLaunchPosture::AcceptEdits,
        ] {
            let plain = posture.acp_cli_args(false);
            assert_eq!(plain, vec!["acp", "--stdio"]);
            assert!(!plain.iter().any(|a| a == "--dangerously-skip-permissions"));
            assert!(!plain.iter().any(|a| a == "--sandbox"));

            let sandboxed = posture.acp_cli_args(true);
            assert_eq!(sandboxed, vec!["acp", "--stdio", "--sandbox"]);
            assert!(
                !sandboxed
                    .iter()
                    .any(|a| a == "--dangerously-skip-permissions")
            );
        }

        assert_eq!(
            AcpLaunchPosture::Bypass.acp_cli_args(false),
            vec!["acp", "--stdio", "--dangerously-skip-permissions"]
        );
        assert_eq!(
            AcpLaunchPosture::Bypass.acp_cli_args(true),
            vec![
                "acp",
                "--stdio",
                "--sandbox",
                "--dangerously-skip-permissions"
            ]
        );
        assert_eq!(AcpLaunchPosture::Plan.target_session_mode(), Some("plan"));
        assert_eq!(
            AcpLaunchPosture::Default.target_session_mode(),
            Some("default")
        );
        assert_eq!(
            AcpLaunchPosture::AcceptEdits.target_session_mode(),
            Some("accept-edits")
        );
        assert_eq!(AcpLaunchPosture::Bypass.target_session_mode(), None);
    }
}
