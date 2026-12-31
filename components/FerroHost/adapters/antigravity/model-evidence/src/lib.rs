//! Read-only native Antigravity model and quota evidence and model-ID grammar.

use serde_json::Value;

mod model;
pub mod quota;

pub use model::{
    DEFAULT_EFFORT, EFFORTS, MEDIUM_ONLY_MODEL, UNSUFFIXED_MODELS, agy_cli_model_id,
    has_double_thinking_suffix, is_effort, is_unsuffixed_model, split_agy_thinking_suffix,
};

/// The caller's installed catalog, consulted when normalizing native model labels.
pub type CatalogIds<'a> = &'a dyn Fn() -> Vec<String>;

/// The native source that supplied a successfully resolved model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelSource {
    Observed,
    ConfigDefault,
}

/// A resolved native model and the base IDs exposed by the language server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModel {
    pub model: Option<String>,
    pub thinking_level: Option<String>,
    pub available_models: Vec<String>,
    pub source: Option<ModelSource>,
}

fn non_empty_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// One `clientModelConfigs[]` entry: the full model id (with thinking suffix), the
/// `MODEL_PLACEHOLDER_*` name that trajectory steps use for it, and its display `label`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AgyConfiguredModel {
    model_id: String,
    placeholder: Option<String>,
    label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelConfig {
    models: Vec<AgyConfiguredModel>,
    default_placeholder: Option<String>,
}

impl ModelConfig {
    /// Base model IDs exposed by the language server, deduplicated in config order.
    pub fn base_model_ids(&self) -> Vec<String> {
        let mut base_ids = Vec::new();
        for entry in &self.models {
            let (base, _) = split_agy_thinking_suffix(&entry.model_id);
            if !base_ids.contains(&base) {
                base_ids.push(base);
            }
        }
        base_ids
    }
}

fn default_model_placeholder(config: &Value) -> Option<String> {
    non_empty_str(config.pointer("/defaultOverrideModelConfig/modelOrAlias/model"))
}

/// Parse the default model placeholder, even when the response lists no selectable models.
pub fn parse_default_plan_model(body: &str) -> Option<String> {
    default_model_placeholder(&serde_json::from_str(body).ok()?)
}

/// Parse a `GetCascadeModelConfigData` response. `None` when it is not JSON or lists no model.
pub fn parse_model_config(body: &str) -> Option<ModelConfig> {
    let val: Value = serde_json::from_str(body).ok()?;
    let models: Vec<AgyConfiguredModel> = val
        .get("clientModelConfigs")?
        .as_array()?
        .iter()
        .filter_map(|entry| {
            Some(AgyConfiguredModel {
                model_id: non_empty_str(entry.get("modelId"))?,
                placeholder: non_empty_str(entry.pointer("/modelOrAlias/model")),
                label: non_empty_str(entry.get("label")),
            })
        })
        .collect();
    if models.is_empty() {
        return None;
    }
    Some(ModelConfig {
        models,
        default_placeholder: default_model_placeholder(&val),
    })
}

/// A body cut off by the size cap is invalid JSON. Read its last complete
/// `"generatorModel"` string when the caller allows truncated evidence.
fn truncated_generator_model(body: &str) -> Option<String> {
    const KEY: &str = "\"generatorModel\"";
    let mut latest = None;
    let mut rest = body;
    while let Some(at) = rest.find(KEY) {
        rest = &rest[at + KEY.len()..];
        let after = rest.trim_start().strip_prefix(':').map(str::trim_start);
        if let Some(value) = after.and_then(|a| a.strip_prefix('"'))
            && let Some(end) = value.find('"')
            && !value[..end].trim().is_empty()
        {
            latest = Some(value[..end].trim().to_string());
        }
    }
    latest
}

/// The steps of a trajectory body: `steps` (a `GetCascadeTrajectorySteps` response), else
/// `trajectory.steps` (a `GetCascadeTrajectory` response).
fn agy_steps(val: &Value) -> Option<&Vec<Value>> {
    val.pointer("/steps")
        .or_else(|| val.pointer("/trajectory/steps"))
        .and_then(Value::as_array)
}

/// Where a step says which model RAN it, in order of precedence on one step: the
/// `generatorModel` of any planner or tool step, then the `modelUsage.model` that only a
/// `PLANNER_RESPONSE` step carries (same placeholder form).
const AGY_RUNNING_MODEL_POINTERS: [&str; 2] =
    ["/metadata/generatorModel", "/metadata/modelUsage/model"];

/// Where a `CORTEX_STEP_TYPE_USER_INPUT` step says which model the user REQUESTED for the turn
/// it starts: `userConfig`, else `lastUserConfig`. An input sent while a tool step runs
/// (`metadata.isInterruptingStep`) is not applied to that turn.
const AGY_REQUESTED_MODEL_POINTERS: [&str; 2] = [
    "/userInput/userConfig/plannerConfig/planModel",
    "/userInput/lastUserConfig/plannerConfig/planModel",
];

/// Normalize an Antigravity display base name (e.g. `"Gemini 4 Argon"`, `"Claude Sonnet 5.5"`)
/// to its canonical base model id (`"gemini-4-argon"`, `"claude-sonnet-5-5"`).
fn normalize_agy_base_model_name(raw: &str, catalog_ids: CatalogIds<'_>) -> String {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if tokens.is_empty() {
        return String::new();
    }
    for default_id in catalog_ids() {
        let default_tokens: Vec<String> = default_id
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if tokens == default_tokens {
            return default_id;
        }
    }
    let slug = raw
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-");
    let (base, _) = split_agy_thinking_suffix(&agy_cli_model_id(&slug, None));
    base
}

/// Normalize the target of a `Model Selection` `<USER_SETTINGS_CHANGE>` notice (for example
/// `"Gemini 4 Argon (Low)"` or `"claude-sonnet-5-5-high"`) into a placeholder or
/// effort-suffixed model id (`"gemini-4-argon-low"`). Rejects truncated or unbalanced
/// parentheticals (such as `"Gemini 4 Argon (Hi"`).
fn normalize_agy_settings_model_target(raw: &str, catalog_ids: CatalogIds<'_>) -> Option<String> {
    let target = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '`' | '\'' | '"'))
        .trim();
    if target.is_empty() {
        return None;
    }
    if target.contains('(') || target.contains(')') {
        if target.eq_ignore_ascii_case("Orchestrator (Neon)") {
            return Some("gemini-pro-orchestrator-neon".to_owned());
        }
        if target.eq_ignore_ascii_case("Orchestrator (Carbon)") {
            return Some("gemini-pro-orchestrator".to_owned());
        }
        let (prefix, paren) = target.split_once('(')?;
        let prefix = prefix.trim();
        if prefix.is_empty() || prefix.contains('(') || prefix.contains(')') {
            return None;
        }
        let level_raw = paren.trim().strip_suffix(')')?;
        if level_raw.contains('(') || level_raw.contains(')') {
            return None;
        }
        let level = level_raw.trim().to_ascii_lowercase();
        if !is_effort(&level) {
            return None;
        }
        let base = normalize_agy_base_model_name(prefix, catalog_ids);
        return (!base.is_empty()).then(|| format!("{base}-{level}"));
    }
    if target.starts_with("MODEL_") {
        return Some(target.to_string());
    }
    let lowered = target.to_ascii_lowercase();
    let (base_raw, suffix) = split_agy_thinking_suffix(&lowered);
    let base = normalize_agy_base_model_name(&base_raw, catalog_ids);
    if base.is_empty() {
        return None;
    }
    Some(match suffix {
        Some(level) => format!("{base}-{level}"),
        None => base,
    })
}

/// Strip all case-insensitive `open_tag ... close_tag` blocks from `text` (and any unclosed
/// trailing `open_tag` block) so embedded user or system blocks cannot spoof top-level tags.
fn strip_case_insensitive_tag_blocks(text: &str, open_tag: &str, close_tag: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel_open) = lower[cursor..].find(open_tag) {
        let open_pos = cursor + rel_open;
        out.push_str(&text[cursor..open_pos]);
        let after_open = open_pos + open_tag.len();
        if let Some(rel_close) = lower[after_open..].find(close_tag) {
            cursor = after_open + rel_close + close_tag.len();
        } else {
            return out;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

/// Extract the target model from the latest `<USER_SETTINGS_CHANGE>` block in `text` that
/// records a `Model Selection` change. Ignores `<USER_SETTINGS_CHANGE>` text quoted inside
/// `<SYSTEM_MESSAGE>` or `<USER_REQUEST>` blocks, and requires a closing tag.
fn parse_agy_user_settings_change_model(text: &str, catalog_ids: CatalogIds<'_>) -> Option<String> {
    const OPEN: &str = "<user_settings_change>";
    const CLOSE: &str = "</user_settings_change>";
    let without_sys =
        strip_case_insensitive_tag_blocks(text, "<system_message>", "</system_message>");
    let cleaned =
        strip_case_insensitive_tag_blocks(&without_sys, "<user_request>", "</user_request>");
    let lower = cleaned.to_ascii_lowercase();
    let mut search_end = lower.len();
    while let Some(open_pos) = lower[..search_end].rfind(OPEN) {
        let content_start = open_pos + OPEN.len();
        let Some(rel_close) = lower[content_start..].find(CLOSE) else {
            search_end = open_pos;
            continue;
        };
        let block_end = content_start + rel_close;
        let block = &cleaned[content_start..block_end];
        let block_lower = &lower[content_start..block_end];
        if let Some(sel_pos) = block_lower.find("model selection") {
            let after_sel = &block[sel_pos + "model selection".len()..];
            let after_sel_lower = &block_lower[sel_pos + "model selection".len()..];
            if let Some(to_pos) = after_sel_lower.find(" to ") {
                let rest = after_sel[to_pos + 4..].trim_start();
                let mut end = rest.len();
                for (idx, ch) in rest.char_indices() {
                    if ch == '\n' || ch == '\r' || rest[idx..].starts_with("</") {
                        end = idx;
                        break;
                    }
                    if ch == '.' {
                        let after_dot = &rest[idx + 1..];
                        if after_dot.is_empty()
                            || after_dot.starts_with(char::is_whitespace)
                            || after_dot.starts_with('<')
                        {
                            end = idx;
                            break;
                        }
                    }
                }
                if let Some(model) = normalize_agy_settings_model_target(&rest[..end], catalog_ids)
                {
                    return Some(model);
                }
            }
        }
        search_end = open_pos;
    }
    None
}

/// True only when `step` is an explicit `USER_INPUT` step (`type` is `USER_INPUT` or
/// `CORTEX_STEP_TYPE_USER_INPUT`, and any `source` field is `USER_EXPLICIT`).
fn is_agy_explicit_user_input_step(step: &Value) -> bool {
    let Some(step_type) = step.get("type").and_then(Value::as_str) else {
        return false;
    };
    if !step_type.eq_ignore_ascii_case("USER_INPUT")
        && !step_type.eq_ignore_ascii_case("CORTEX_STEP_TYPE_USER_INPUT")
    {
        return false;
    }
    if let Some(source) = step.get("source").and_then(Value::as_str)
        && !source.eq_ignore_ascii_case("USER_EXPLICIT")
    {
        return false;
    }
    true
}

/// Check an explicit `USER_INPUT` step or transcript line JSON object for a
/// `<USER_SETTINGS_CHANGE>` model selection. Tool-output (`GENERIC`/`MODEL`) and
/// `SYSTEM_MESSAGE` steps are ignored.
fn step_user_settings_change_model(step: &Value, catalog_ids: CatalogIds<'_>) -> Option<String> {
    if !is_agy_explicit_user_input_step(step) {
        return None;
    }
    for pointer in [
        "/content",
        "/userInput/userResponse",
        "/userInput/query",
        "/userInput/text",
    ] {
        if let Some(text) = step.pointer(pointer).and_then(Value::as_str)
            && let Some(model) = parse_agy_user_settings_change_model(text, catalog_ids)
        {
            return Some(model);
        }
    }
    if let Some(items) = step.pointer("/userInput/items").and_then(Value::as_array) {
        for item in items.iter().rev() {
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .or_else(|| item.as_str());
            if let Some(text) = text
                && let Some(model) = parse_agy_user_settings_change_model(text, catalog_ids)
            {
                return Some(model);
            }
        }
    }
    None
}

/// Model attested by a single trajectory step: its running model (`generatorModel`, else
/// `modelUsage.model`), or on a non-interrupting user-input step its `<USER_SETTINGS_CHANGE>`
/// selection or `planModel`.
fn step_model(step: &Value, catalog_ids: CatalogIds<'_>) -> Option<String> {
    if let Some(running) = AGY_RUNNING_MODEL_POINTERS
        .iter()
        .find_map(|pointer| non_empty_str(step.pointer(pointer)))
    {
        return Some(running);
    }
    if step
        .pointer("/metadata/isInterruptingStep")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return None;
    }
    step_user_settings_change_model(step, catalog_ids).or_else(|| {
        AGY_REQUESTED_MODEL_POINTERS
            .iter()
            .find_map(|pointer| non_empty_str(step.pointer(pointer)))
    })
}

/// Newest evidence wins by step order: a non-interrupting `USER_INPUT` `planModel` or
/// `<USER_SETTINGS_CHANGE>` newer than the last generator step reflects the selection;
/// otherwise the generator step's model is the attested value.
fn trajectory_model_from_json(val: &Value, catalog_ids: CatalogIds<'_>) -> Option<String> {
    agy_steps(val)?
        .iter()
        .rev()
        .find_map(|step| step_model(step, catalog_ids))
}

/// Step index of the newest generator step (`generatorModel` or `modelUsage.model`) in a
/// trajectory JSON response whose first step is at `step_offset`.
fn last_generator_step_index_from_json(val: &Value, step_offset: u64) -> Option<u64> {
    let steps = agy_steps(val)?;
    steps.iter().enumerate().rev().find_map(|(index, step)| {
        AGY_RUNNING_MODEL_POINTERS
            .iter()
            .any(|pointer| non_empty_str(step.pointer(pointer)).is_some())
            .then_some(step_offset + index as u64)
    })
}

/// Match `wanted` against `config.models` by `modelId`, `placeholder`, or `label`. When
/// multiple configured entries with different thinking suffixes share one `MODEL_PLACEHOLDER_*`
/// or base label without an explicit level in `wanted`, return `(base, None)` rather than
/// guessing effort from config order.
fn match_agy_config_model(
    config: &ModelConfig,
    wanted: &str,
    catalog_ids: CatalogIds<'_>,
) -> Option<(String, Option<String>)> {
    if let Some(entry) = config
        .models
        .iter()
        .find(|entry| entry.model_id.eq_ignore_ascii_case(wanted))
    {
        return Some(split_agy_thinking_suffix(&entry.model_id));
    }
    let placeholder_matches: Vec<(String, Option<String>)> = config
        .models
        .iter()
        .filter(|entry| entry.placeholder.as_deref() == Some(wanted))
        .map(|entry| split_agy_thinking_suffix(&entry.model_id))
        .collect();
    if let Some((first_base, first_level)) = placeholder_matches.first() {
        let unambiguous_level = placeholder_matches
            .iter()
            .all(|(base, level)| base == first_base && level == first_level)
            .then(|| first_level.clone())
            .flatten();
        return Some((first_base.clone(), unambiguous_level));
    }
    if !wanted.starts_with("MODEL_") {
        let direct_label_matches: Vec<(String, Option<String>)> = config
            .models
            .iter()
            .filter(|entry| {
                entry
                    .label
                    .as_deref()
                    .is_some_and(|label| label.eq_ignore_ascii_case(wanted))
            })
            .map(|entry| split_agy_thinking_suffix(&entry.model_id))
            .collect();
        if let Some((first_base, first_level)) = direct_label_matches.first() {
            let unambiguous_level = direct_label_matches
                .iter()
                .all(|(base, level)| base == first_base && level == first_level)
                .then(|| first_level.clone())
                .flatten();
            return Some((first_base.clone(), unambiguous_level));
        }
    }
    if !wanted.starts_with("MODEL_")
        && let Some(wanted_norm) = normalize_agy_settings_model_target(wanted, catalog_ids)
    {
        let (wanted_base, wanted_level) = split_agy_thinking_suffix(&wanted_norm);
        let label_matches: Vec<(String, Option<String>)> = config
            .models
            .iter()
            .filter_map(|entry| {
                let label = entry.label.as_deref()?;
                let label_norm = normalize_agy_settings_model_target(label, catalog_ids)?;
                let (label_base, _) = split_agy_thinking_suffix(&label_norm);
                let (entry_base, entry_level) = split_agy_thinking_suffix(&entry.model_id);
                if label.eq_ignore_ascii_case(wanted) || label_norm == wanted_norm {
                    return Some((entry_base, wanted_level.clone().or(entry_level)));
                }
                if label_base == wanted_base
                    && (wanted_level.is_none() || entry_level == wanted_level)
                {
                    return Some((entry_base, wanted_level.clone().or(entry_level)));
                }
                None
            })
            .collect();
        if let Some((first_base, first_level)) = label_matches.first() {
            let unambiguous_level = label_matches
                .iter()
                .all(|(base, level)| base == first_base && level == first_level)
                .then(|| first_level.clone())
                .flatten();
            return Some((first_base.clone(), unambiguous_level));
        }
    }
    None
}

/// Match the trajectory's model (then the config's default placeholder) against the
/// configured models. The trajectory value is a placeholder, or an effort-suffixed model id
/// (`claude-sonnet-5-5-high`) as the user's pending choice can be; an id the config does not
/// list still keeps its base model and effort. A `MODEL_` value the config does not know is
/// skipped. `available_models` lists each base id once, in config order.
pub fn resolve_model(
    config: &ModelConfig,
    placeholder: Option<&str>,
    catalog_ids: CatalogIds<'_>,
) -> ResolvedModel {
    let available_models = config.base_model_ids();
    let merged_catalog_ids_cache = std::cell::OnceCell::new();
    let merged_catalog_ids = || {
        merged_catalog_ids_cache
            .get_or_init(|| {
                let mut ids = available_models.clone();
                for id in catalog_ids() {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
                ids
            })
            .clone()
    };
    let matched = [
        (ModelSource::Observed, placeholder),
        (
            ModelSource::ConfigDefault,
            config.default_placeholder.as_deref(),
        ),
    ]
    .into_iter()
    .find_map(|(source, wanted)| {
        let wanted = wanted?;
        let found = match match_agy_config_model(config, wanted, &merged_catalog_ids) {
            Some(found) => Some(found),
            None if !wanted.starts_with("MODEL_") => {
                normalize_agy_settings_model_target(wanted, &merged_catalog_ids)
                    .map(|normalized| split_agy_thinking_suffix(&normalized))
            }
            None => None,
        };
        found.map(|(base, level)| (base, level, source))
    });
    let (model, thinking_level, source) = match matched {
        Some((base, level, source)) => (Some(base), level, Some(source)),
        None => (None, None, None),
    };
    ResolvedModel {
        model,
        thinking_level,
        available_models,
        source,
    }
}

/// `step_index` of the newest complete JSON line in an Antigravity transcript tail.
/// A cut-off first line or a half-written last line is not valid JSON and is skipped.
pub fn last_step_index(tail: &str) -> Option<u64> {
    tail.lines().rev().find_map(|line| {
        let val: Value = serde_json::from_str(line.trim()).ok()?;
        val.get("step_index").and_then(Value::as_u64)
    })
}

/// Model from a `<USER_SETTINGS_CHANGE>` in the transcript tail when that line is newer
/// than the last generator (`PLANNER_RESPONSE`) line in the transcript tail, along with
/// its `step_index`.
pub fn transcript_settings_model(
    tail: &str,
    catalog_ids: CatalogIds<'_>,
) -> Option<(Option<u64>, String)> {
    for line in tail.lines().rev() {
        let Ok(val) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let step_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        if step_type.eq_ignore_ascii_case("PLANNER_RESPONSE")
            || step_type.eq_ignore_ascii_case("CORTEX_STEP_TYPE_PLANNER_RESPONSE")
            || AGY_RUNNING_MODEL_POINTERS
                .iter()
                .any(|pointer| non_empty_str(val.pointer(pointer)).is_some())
        {
            return None;
        }
        if val
            .pointer("/metadata/isInterruptingStep")
            .and_then(Value::as_bool)
            == Some(true)
        {
            continue;
        }
        if let Some(model) = step_user_settings_change_model(&val, catalog_ids) {
            return Some((val.get("step_index").and_then(Value::as_u64), model));
        }
    }
    None
}

/// Resolve a trajectory RPC response body against an optional newer `<USER_SETTINGS_CHANGE>`
/// from the transcript tail.
pub fn trajectory_model(
    body: &str,
    step_offset: u64,
    tx_settings: Option<&(Option<u64>, String)>,
    allow_truncated_scan: bool,
    catalog_ids: CatalogIds<'_>,
) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some((tx_idx, tx_model)) = tx_settings {
            let last_gen = last_generator_step_index_from_json(&val, step_offset);
            if last_gen.is_none_or(|gen_idx| tx_idx.is_none_or(|idx| idx >= gen_idx)) {
                return Some(tx_model.clone());
            }
        }
        return trajectory_model_from_json(&val, catalog_ids);
    }
    allow_truncated_scan
        .then(|| truncated_generator_model(body))
        .flatten()
}

/// Native trajectory reads needed to observe a conversation's generator model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrajectoryQuery {
    Tail { step_offset: u64 },
    Full,
}

/// Observe the latest generator model, using two independent transcript tail reads.
///
/// A newer settings change can supersede a trajectory model. The second read gives the
/// freshest step offset for the cheaper tail query. Ask for the full trajectory only when
/// the tail provides no model, then fall back to the settings change.
pub fn observe_generator_model(
    mut read_tail: impl FnMut() -> Option<String>,
    mut query: impl FnMut(TrajectoryQuery) -> Option<String>,
    catalog_ids: CatalogIds<'_>,
) -> Option<String> {
    const STEPS_TAIL_MARGIN: u64 = 10;

    let settings = read_tail().and_then(|tail| transcript_settings_model(&tail, catalog_ids));
    let step_offset = read_tail()
        .and_then(|tail| last_step_index(&tail))
        .map_or(0, |index| index.saturating_sub(STEPS_TAIL_MARGIN));

    let from_tail = if step_offset > 0 {
        query(TrajectoryQuery::Tail { step_offset }).and_then(|body| {
            trajectory_model(&body, step_offset, settings.as_ref(), true, catalog_ids)
        })
    } else {
        None
    };
    from_tail
        .or_else(|| {
            query(TrajectoryQuery::Full)
                .and_then(|body| trajectory_model(&body, 0, settings.as_ref(), false, catalog_ids))
        })
        .or_else(|| settings.map(|(_, model)| model))
}

#[cfg(test)]
mod tests;
