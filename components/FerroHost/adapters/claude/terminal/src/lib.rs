//! Native Claude terminal launch, startup rules, model context, and transcript path evidence.

use ferrohost_contracts::{
    Adapter, Launch, LaunchSpec, ReadinessEvidence, Screen, StartupPromptRule, TerminalLaunch,
};

mod context_evidence;
mod launch_args;
mod model_facts;
mod screen;
mod session_validation;
mod workflow_path;

pub use context_evidence::{ClaudeContextEvidence, claude_context_evidence};
use launch_args::new_terminal_args;
pub use launch_args::{
    CLAUDE_SUPPORTED_EFFORTS, ClaudeTerminalLaunch, build_hosted_args, build_terminal_args,
    display_name_for_persona, normalize_plain_model, plain_terminal_effort, plain_thinking_level,
    session_id_candidates_from_cmdline, split_window_tag, validate_hosted_config,
};
pub use model_facts::{CLAUDE_STOCK_MODELS, ClaudeStockModel};
pub use screen::PartialPasteMarker;
pub use session_validation::{
    is_valid_session_id, validate_resume_uuid, validate_session_id, validate_transcript_path,
};
pub use workflow_path::{ClaudeWorkflowPath, claude_workflow_path, is_valid_transcript_uuid};

/// Default Claude executable name, including on Windows.
pub const CLAUDE_BINARY: &str = "claude";

/// Arguments to run Claude Code's own updater.
pub const SELF_UPDATE_ARGS: &[&str] = &["update"];

/// Environment variable for the Claude executable override.
pub const CLAUDE_BINARY_ENV_VAR: &str = "FL_WIRE_CLAUDE_BIN";
const REMOTE_CONTROL_ARG: &str = "--remote-control";

/// The modal Claude Code prints when auto mode asks to configure the environment.
pub const CLAUDE_AUTO_MODE_PROMPT: &str = "Teach auto mode about your environment";

/// The response to Claude's auto-mode introduction.
pub const CLAUDE_AUTO_MODE_RULE: StartupPromptRule = StartupPromptRule {
    match_text: CLAUDE_AUTO_MODE_PROMPT,
    response_keys: "Escape",
    warn_on_miss: false,
};

/// Native launch behavior for the interactive Claude terminal.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClaudeTerminalAdapter;

impl Adapter for ClaudeTerminalAdapter {
    fn vendor_id(&self) -> &'static str {
        CLAUDE_BINARY
    }
}

impl Launch for ClaudeTerminalAdapter {
    fn default_binary(&self) -> &str {
        CLAUDE_BINARY
    }

    fn check_thinking_level(&self, _model: Option<&str>, _level: &str) -> Result<(), String> {
        // Plain effort tokens pass through with or without an explicit model.
        Ok(())
    }
}

impl Screen for ClaudeTerminalAdapter {
    fn startup_prompt_rules(&self) -> &[StartupPromptRule] {
        std::slice::from_ref(&CLAUDE_AUTO_MODE_RULE)
    }

    fn readiness_evidence(&self, normalized_screen: &str) -> Option<ReadinessEvidence> {
        Some(screen::readiness_evidence(normalized_screen))
    }
}

impl TerminalLaunch for ClaudeTerminalAdapter {
    fn binary_env_var(&self) -> Option<&str> {
        Some(CLAUDE_BINARY_ENV_VAR)
    }

    fn normalize_model(&self, requested: Option<&str>) -> Option<String> {
        normalize_plain_model(requested)
    }

    fn supports_remote_control(&self) -> bool {
        true
    }

    fn remote_control_args(&self) -> Vec<String> {
        vec![REMOTE_CONTROL_ARG.to_owned()]
    }

    fn build_launch_spec(
        &self,
        binary: String,
        model: Option<&str>,
        thinking_level: Option<&str>,
        prompt: &str,
        permission_args: Vec<String>,
        remote_control: bool,
    ) -> LaunchSpec {
        let mut argv = vec![binary];
        argv.extend(new_terminal_args(
            remote_control,
            &permission_args,
            model,
            thinking_level,
            ClaudeTerminalLaunch::New {
                session_id: None,
                persona: "",
                prompt,
            },
        ));
        LaunchSpec {
            argv,
            env: Vec::new(),
        }
    }
}

/// Render the model switch for a live Claude terminal. The caller validates the model ID;
/// any bracketed context tag is part of the ID and is preserved.
pub fn model_command(model: &str) -> String {
    format!("/model {model}")
}

/// Render the effort switch for a live Claude terminal using the supplied effort token.
pub fn effort_command(effort: &str) -> String {
    format!("/effort {effort}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbound_terminal_keeps_supplied_binary_permissions_and_prompt() {
        let spec = ClaudeTerminalAdapter.build_launch_spec(
            "/path with spaces/claude".into(),
            Some(" opus[1m] "),
            Some(" XHigh "),
            "--fixture prompt\nnext line ",
            vec!["--permission-mode".into(), "auto".into()],
            true,
        );
        assert_eq!(
            spec.argv,
            [
                "/path with spaces/claude",
                "--remote-control",
                "--permission-mode",
                "auto",
                "--model",
                "opus[1m]",
                "--effort",
                "XHigh",
                "Prompt: --fixture prompt\nnext line ",
            ],
        );
        assert!(spec.env.is_empty());
        let spec = ClaudeTerminalAdapter.build_launch_spec(
            "claude".into(),
            Some("opus[1M]"),
            Some("--invalid"),
            "",
            Vec::new(),
            false,
        );
        assert_eq!(spec.argv, ["claude", ""]);
    }
}
