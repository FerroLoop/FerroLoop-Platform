//! Evidence from the first turn of a newly provisioned supervisor thread.
use ferrohost_contracts::HostedStartupClaim;
#[cfg(unix)]
use serde_json::Value;
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::path::Path;

pub(super) fn valid_thread_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

#[cfg(unix)]
pub(super) fn confirms_startup(claim: &HostedStartupClaim<'_>) -> bool {
    if !claim.cwd.is_absolute() || !valid_thread_id(claim.vendor_session_id) {
        return false;
    }
    crate::app_server::startup_page(claim.endpoint, claim.vendor_session_id)
        .and_then(|page| first_turn_proves_registration(&page, claim))
        .unwrap_or(false)
}
#[cfg(not(unix))]
pub(super) fn confirms_startup(_: &HostedStartupClaim<'_>) -> bool {
    false
}

#[cfg(unix)]
fn first_turn_proves_registration(page: &Value, claim: &HostedStartupClaim<'_>) -> Option<bool> {
    let [first] = page["data"].as_array()?.as_slice() else {
        return None;
    };
    if first["itemsView"].as_str() != Some("full") {
        return None;
    }
    let (user_message, items) = first["items"].as_array()?.split_first()?;
    let [input] = user_message["content"].as_array()?.as_slice() else {
        return None;
    };
    if user_message["type"].as_str() != Some("userMessage")
        || input["type"].as_str() != Some("text")
        || format!("{:x}", Sha256::digest(input["text"].as_str()?.as_bytes()))
            != claim.prompt_digest
        || items.iter().any(|item| item["type"] == "userMessage")
    {
        return None;
    }
    Some(items.iter().any(|item| {
        item["type"].as_str() == Some("commandExecution")
            && matches!(
                item["source"].as_str(),
                Some("agent" | "unifiedExecStartup")
            )
            && item["status"].as_str() == Some("completed")
            && item["exitCode"].as_i64() == Some(0)
            && item["cwd"]
                .as_str()
                .is_some_and(|actual| Path::new(actual) == claim.cwd)
            && item["command"].as_str().is_some_and(|command| {
                startup_registration_command(
                    command,
                    claim.persona,
                    claim.project,
                    claim.role,
                    claim.generation,
                )
            })
    }))
}

#[cfg(unix)]
fn startup_registration_command(
    command: &str,
    persona: &str,
    project: &str,
    role: &str,
    generation: &str,
) -> bool {
    fn basename(word: &str) -> Option<&str> {
        Path::new(word).file_name()?.to_str()
    }
    let Some(mut argv) = shlex::split(command) else {
        return false;
    };
    // App-server displays shell tools as an argv-quoted shell invocation. Examine
    // the single command inside that wrapper, never substrings of arbitrary output.
    if let [shell, flag, body] = argv.as_slice()
        && matches!(basename(shell), Some("sh" | "bash" | "zsh" | "dash"))
        && matches!(flag.as_str(), "-c" | "-lc")
    {
        let Some(body_argv) = shlex::split(body) else {
            return false;
        };
        argv = body_argv;
    }
    let mut args = argv.as_slice();
    if args.first().is_some_and(|arg| basename(arg) == Some("env")) {
        args = &args[1..];
    }
    let mut exact_persona = false;
    let mut exact_generation = false;
    while let [first, rest @ ..] = args {
        if let Some(value) = first.strip_prefix("AGENT_PERSONA=") {
            if exact_persona || !value.eq_ignore_ascii_case(persona) {
                return false;
            }
            exact_persona = true;
        } else if let Some(value) = first.strip_prefix("AGENT_HYDRATION_GENERATION=") {
            if exact_generation || value != generation {
                return false;
            }
            exact_generation = true;
        } else {
            break;
        }
        args = rest;
    }
    if args.last().is_some_and(|arg| arg == "--json") {
        args = &args[..args.len() - 1];
    }
    let [
        fl,
        wire,
        register,
        agent,
        project_arg,
        named_project,
        role_arg,
        named_role,
        replace,
    ] = args
    else {
        return false;
    };
    exact_persona
        && exact_generation
        && fl == "fl"
        && wire == "wire"
        && register == "register"
        && agent.eq_ignore_ascii_case(persona)
        && project_arg == "--project"
        && named_project.eq_ignore_ascii_case(project)
        && role_arg == "--role"
        // FerroWire accepts the hyphenated spelling of the built-in Lab Manager role.
        && (named_role == role || (role == "lab_manager" && named_role == "lab-manager"))
        && replace == "--replace"
}
