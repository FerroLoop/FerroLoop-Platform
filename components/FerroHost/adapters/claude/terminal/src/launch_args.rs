use ferrohost_contracts::VendorAdapterError;
use ferrohost_contracts::argv::{is_plain_model_id, positional_prompt_argument};

use crate::session_validation::validate_session_id;
use crate::{CLAUDE_BINARY, REMOTE_CONTROL_ARG};

const SESSION_ID_ARG: &str = "--session-id";
const RESUME_ARG: &str = "--resume";

/// Supported effort levels accepted by Claude.
pub const CLAUDE_SUPPORTED_EFFORTS: &[&str] = &["low", "medium", "high", "xhigh", "max"];

/// Read ordered session selector candidates from a NUL-delimited process command line.
/// Skip undecodable tokens and preserve each nonempty candidate verbatim for evidence lookup.
pub fn session_id_candidates_from_cmdline(cmdline: &[u8]) -> impl Iterator<Item = &str> {
    let args = cmdline
        .split(|&byte| byte == 0)
        .filter_map(|arg| std::str::from_utf8(arg).ok());
    args.clone().zip(args.skip(1)).filter_map(|(flag, value)| {
        (matches!(flag, SESSION_ID_ARG | RESUME_ARG) && !value.is_empty()).then_some(value)
    })
}

/// Split an optional trailing context-window tag such as `[1m]` or `[200k]` off a model ID.
pub fn split_window_tag(id: &str) -> Option<(&str, &str)> {
    let (base, tag) = id.split_at(id.rfind('[')?);
    let inner = tag.strip_prefix('[')?.strip_suffix(']')?;
    let (&unit, digits) = inner.as_bytes().split_last()?;
    let valid = matches!(unit, b'k' | b'm')
        && (1..=4).contains(&digits.len())
        && digits.iter().all(u8::is_ascii_digit);
    valid.then_some((base, tag))
}

/// Normalize a plain model ID, allowing a single trailing context-window tag.
pub fn normalize_plain_model(requested: Option<&str>) -> Option<String> {
    let id = requested?.trim();
    let base = split_window_tag(id).map_or(id, |(base, _)| base);
    is_plain_model_id(base).then(|| id.to_owned())
}

/// Trim a plain terminal effort token and preserve its case.
pub fn plain_terminal_effort(level: Option<&str>) -> Option<&str> {
    level
        .map(str::trim)
        .filter(|level| is_plain_model_id(level))
}

fn normalize_strict_model(model: Option<&str>) -> Result<Option<String>, String> {
    model
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|raw| {
            normalize_plain_model(Some(raw)).ok_or_else(|| {
                format!(
                    "model `{raw}` is not a valid plain Claude model ID \
                     (expected plain model ID with optional [1m] or [200k] window tag)"
                )
            })
        })
        .transpose()
}

/// Normalize a hosted effort token, lowercasing known levels and preserving custom tokens.
pub fn plain_thinking_level(level: Option<&str>) -> Option<String> {
    let trimmed = plain_terminal_effort(level)?;
    if trimmed.len() > 32 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if CLAUDE_SUPPORTED_EFFORTS.contains(&lower.as_str()) {
        Some(lower)
    } else {
        Some(trimmed.to_owned())
    }
}

fn normalize_strict_effort(level: Option<&str>) -> Result<Option<String>, String> {
    level
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|raw| {
            plain_thinking_level(Some(raw))
                .ok_or_else(|| format!("thinking_effort `{raw}` is not a valid plain token"))
        })
        .transpose()
}

/// Validate Claude's hosted model and effort. Blank settings use Claude's own defaults.
pub fn validate_hosted_config(
    model: Option<&str>,
    effort: Option<&str>,
) -> Result<(Option<String>, Option<String>), VendorAdapterError> {
    let invalid = |reason| VendorAdapterError::InvalidConfig {
        vendor: CLAUDE_BINARY.into(),
        reason,
    };
    Ok((
        normalize_strict_model(model).map_err(invalid)?,
        normalize_strict_effort(effort).map_err(invalid)?,
    ))
}

/// Convert a persona ID into a capitalized name for Claude's `--name` option.
pub fn display_name_for_persona(persona: &str) -> Option<String> {
    let trimmed = persona.trim();
    if !is_plain_model_id(trimmed) {
        return None;
    }
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    let mut name = String::with_capacity(trimmed.len());
    name.push(first.to_ascii_uppercase());
    name.push_str(chars.as_str());
    Some(name)
}

/// Inputs for a fresh or resumed Claude terminal launch.
pub enum ClaudeTerminalLaunch<'a> {
    New {
        session_id: Option<&'a str>,
        persona: &'a str,
        prompt: &'a str,
    },
    Resume {
        session_id: &'a str,
        persona: &'a str,
    },
}

/// Build the arguments after the executable. Fresh launches omit invalid model and effort tokens.
/// Resumes require an explicit valid session ID and report invalid model or effort tokens.
pub fn build_terminal_args(
    remote_control: bool,
    permission_args: &[String],
    model: Option<&str>,
    effort: Option<&str>,
    launch: ClaudeTerminalLaunch<'_>,
) -> Result<Vec<String>, String> {
    match launch {
        ClaudeTerminalLaunch::New {
            session_id,
            persona,
            prompt,
        } => {
            let session_id = session_id
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(|id| validate_session_id(id, "prepare_launch"))
                .transpose()
                .map_err(|error| error.to_string())?;
            Ok(new_terminal_args(
                remote_control,
                permission_args,
                model,
                effort,
                ClaudeTerminalLaunch::New {
                    session_id,
                    persona,
                    prompt,
                },
            ))
        }
        ClaudeTerminalLaunch::Resume {
            session_id,
            persona,
        } => {
            let session_id =
                crate::validate_resume_uuid(session_id).map_err(|error| error.to_string())?;
            let model = normalize_strict_model(model)?;
            let effort = normalize_strict_effort(effort)?;
            Ok(render_args(
                remote_control,
                permission_args,
                model.as_deref(),
                effort.as_deref(),
                ClaudeTerminalLaunch::Resume {
                    session_id,
                    persona,
                },
                true,
            ))
        }
    }
}

pub(crate) fn new_terminal_args(
    remote_control: bool,
    permission_args: &[String],
    model: Option<&str>,
    effort: Option<&str>,
    launch: ClaudeTerminalLaunch<'_>,
) -> Vec<String> {
    let model = normalize_plain_model(model);
    render_args(
        remote_control,
        permission_args,
        model.as_deref(),
        plain_terminal_effort(effort),
        launch,
        true,
    )
}

/// Build the arguments after the hosted executable. The caller validates the session ID and config.
pub fn build_hosted_args(
    remote_control: bool,
    permission_args: &[String],
    model: Option<&str>,
    effort: Option<&str>,
    launch: ClaudeTerminalLaunch<'_>,
) -> Vec<String> {
    render_args(
        remote_control,
        permission_args,
        model,
        effort,
        launch,
        false,
    )
}

fn render_args(
    remote_control: bool,
    permission_args: &[String],
    model: Option<&str>,
    effort: Option<&str>,
    launch: ClaudeTerminalLaunch<'_>,
    preserve_blank_prompt: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    // Keep the optional-value remote flag ahead of the permission flags.
    if remote_control {
        args.push(REMOTE_CONTROL_ARG.to_owned());
    }
    args.extend_from_slice(permission_args);

    let (persona, prompt) = match launch {
        ClaudeTerminalLaunch::New {
            session_id,
            persona,
            prompt,
        } => {
            if let Some(session_id) = session_id {
                args.extend([SESSION_ID_ARG.to_owned(), session_id.to_owned()]);
            }
            (session_id.map(|_| persona), Some(prompt))
        }
        ClaudeTerminalLaunch::Resume {
            session_id,
            persona,
        } => {
            args.extend([RESUME_ARG.to_owned(), session_id.to_owned()]);
            (Some(persona), None)
        }
    };
    if let Some(name) = persona.and_then(display_name_for_persona) {
        args.extend(["--name".to_owned(), name]);
    }
    if let Some(model) = model {
        args.extend(["--model".to_owned(), model.to_owned()]);
    }
    if let Some(effort) = effort {
        args.extend(["--effort".to_owned(), effort.to_owned()]);
    }
    if let Some(prompt) = prompt.filter(|value| preserve_blank_prompt || !value.trim().is_empty()) {
        args.push(positional_prompt_argument(prompt));
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_session_selectors_preserve_order_and_raw_candidates() {
        let cmdline = b"claude\0--session-id\0\xff\0first\0--resume\0--session-id\0second\0--resume\0\0after-empty\0--resume=ignored\0--session-id\0 literal value \0--resume\0second\0--resume";
        assert_eq!(
            session_id_candidates_from_cmdline(cmdline).collect::<Vec<_>>(),
            [
                "first",
                "--session-id",
                "second",
                " literal value ",
                "second"
            ]
        );
        assert_eq!(session_id_candidates_from_cmdline(b"").next(), None);
    }
}
