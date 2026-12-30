pub const MEDIUM_ONLY_MODEL: &str = "gpt-oss-120b";
pub const DEFAULT_EFFORT: &str = "medium";
pub const EFFORTS: [(&str, &str); 4] = [
    ("low", "Low"),
    (DEFAULT_EFFORT, "Medium"),
    ("high", "High"),
    ("xhigh", "Extra high"),
];

/// Native Antigravity model IDs that do not carry a trailing thinking-level suffix.
pub const UNSUFFIXED_MODELS: [&str; 2] =
    ["gemini-pro-orchestrator-neon", "gemini-pro-orchestrator"];

pub fn is_effort(value: &str) -> bool {
    EFFORTS.iter().any(|&(effort, _)| effort == value)
}

/// Whether `model_id` is a known native Antigravity model with no thinking-level suffix.
pub fn is_unsuffixed_model(model_id: &str) -> bool {
    let trimmed = model_id.trim();
    UNSUFFIXED_MODELS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(trimmed))
}

/// Split a trailing `-low`, `-medium`, `-high` or `-xhigh` from a nonempty model base.
pub fn split_agy_thinking_suffix(model_id: &str) -> (String, Option<String>) {
    match model_id.rsplit_once('-') {
        Some((base, effort)) if !base.is_empty() && is_effort(effort) => {
            (base.to_owned(), Some(effort.to_owned()))
        }
        _ => (model_id.to_owned(), None),
    }
}

/// Whether `model_id` ends with two consecutive thinking-level suffixes (for example,
/// `gemini-helium-xhigh-medium` from appending a default effort onto an already-suffixed ID).
pub fn has_double_thinking_suffix(model_id: &str) -> bool {
    let lower = model_id.trim().to_ascii_lowercase();
    let (base, first) = split_agy_thinking_suffix(&lower);
    first.is_some() && split_agy_thinking_suffix(&base).1.is_some()
}

/// Format the native `agy --model` value. An explicit supported effort replaces the suffix,
/// while known unsuffixed native models stay intact.
pub fn agy_cli_model_id(model: &str, thinking_level: Option<&str>) -> String {
    let model = model.trim().to_ascii_lowercase();
    if model.is_empty() {
        return String::new();
    }
    if is_unsuffixed_model(&model) {
        return model;
    }
    let (base, existing) = split_agy_thinking_suffix(&model);
    let base = match base.as_str() {
        "argon" | "argon-4" | "argon-4.0" | "gemini-4.0-argon" => "gemini-4-argon",
        other => other,
    };
    if base == MEDIUM_ONLY_MODEL {
        return format!("{base}-{DEFAULT_EFFORT}");
    }
    let explicit = thinking_level
        .map(|effort| effort.trim().to_ascii_lowercase())
        .filter(|effort| is_effort(effort));
    let effort = explicit
        .as_deref()
        .or(existing.as_deref())
        .unwrap_or(DEFAULT_EFFORT);
    format!("{base}-{effort}")
}
