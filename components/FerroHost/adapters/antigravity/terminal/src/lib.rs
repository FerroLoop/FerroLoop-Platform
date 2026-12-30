//! Native terminal launch and startup prompt behavior for the Antigravity CLI.

use ferrohost_antigravity_model_evidence::{
    DEFAULT_EFFORT, MEDIUM_ONLY_MODEL, agy_cli_model_id, has_double_thinking_suffix, is_effort,
    is_unsuffixed_model, split_agy_thinking_suffix,
};
use ferrohost_antigravity_route_evidence::{AGY_BINARY, VENDOR_ID};
use ferrohost_contracts::argv::{is_plain_model_id, positional_prompt_argument};
use ferrohost_contracts::{
    Adapter, ComposerGeometry, Launch, LaunchSpec, Screen, TerminalLaunch, is_horizontal_rule_line,
    strip_dialog_box_prefix,
};

/// The text Antigravity prints when launching in an untrusted workspace directory.
pub const AGY_PROJECT_TRUST_PROMPT: &str = "Do you trust the contents of this project?";
const TRUST_CONFIRM_HINT: &str = "↑/↓ Navigate · enter Confirm";
const TRUST_GUIDANCE: &str =
    "Antigravity CLI requires permission to read, edit, and execute files here.";

/// An observation of the active terminal viewport immediately after launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceTrustPrompt {
    /// The CLI may still be drawing its initial screen.
    Waiting,
    /// The only selected consent is for the exact launch directory.
    ConfirmExactWorkspace,
    /// A composer, command dialog, or ambiguous trust decision is present.
    LeaveUntouched,
}

/// Classify the native workspace-trust dialog from the current rendered viewport.
/// The caller must separately prove ownership of the exact terminal stream.
pub fn workspace_trust_prompt(viewport: &str, cwd: &str) -> WorkspaceTrustPrompt {
    use WorkspaceTrustPrompt::{ConfirmExactWorkspace, LeaveUntouched, Waiting};

    let rows: Vec<_> = viewport
        .lines()
        .map(str::trim)
        .filter(|row| !row.is_empty())
        .collect();
    if rows.iter().any(|row| {
        matches!(
            strip_dialog_box_prefix(row)
                .trim_end_matches(['│', '┃'])
                .trim_end(),
            "Run this command?" | "Allow calling this tool?"
        )
    }) {
        return LeaveUntouched;
    }

    // A ruled composer can contain arbitrary draft text, including a pasted menu.
    let mut rules = rows
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(index, row)| is_horizontal_rule_line(row).then_some(index));
    if let (Some(bottom), Some(top)) = (rules.next(), rules.next())
        && rows[top + 1..bottom]
            .first()
            .is_some_and(|row| strip_dialog_box_prefix(row).starts_with(['>', '❯', '›']))
    {
        return LeaveUntouched;
    }

    if !rows.contains(&TRUST_CONFIRM_HINT) {
        return Waiting;
    }
    if rows
        .iter()
        .filter(|&&row| row == AGY_PROJECT_TRUST_PROMPT)
        .count()
        != 1
    {
        return LeaveUntouched;
    }
    let compact = [
        "Accessing workspace:",
        cwd,
        AGY_PROJECT_TRUST_PROMPT,
        "> Yes, I trust this folder",
        "No, exit",
        TRUST_CONFIRM_HINT,
    ];
    let [workspace, directory, title, yes, no, hint] = compact;
    let with_guidance = [workspace, directory, title, TRUST_GUIDANCE, yes, no, hint];
    if rows.ends_with(&compact)
        || rows.split_last().is_some_and(|(footer, preceding)| {
            preceding.ends_with(&with_guidance) && is_native_status_footer(footer)
        })
    {
        ConfirmExactWorkspace
    } else if rows.ends_with(&with_guidance) {
        // The native footer may still be drawing under the completed dialog.
        Waiting
    } else {
        LeaveUntouched
    }
}

fn is_native_status_footer(row: &str) -> bool {
    let mut fields = row.split(" · ");
    let (Some(mode), Some(model), effort, None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    matches!(mode, "default" | "accept-edits" | "auto" | "plan")
        && effort.is_none_or(is_effort)
        && !model.is_empty()
        && model.len() <= 64
        && model == model.trim()
        && model.starts_with(|c: char| c.is_ascii_alphanumeric())
        && model.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '(' | ')' | '+')
        })
}

/// Native launch and startup screen behavior for the interactive `agy` CLI.
#[derive(Debug, Clone, Copy, Default)]
pub struct AntigravityTerminalAdapter;

impl AntigravityTerminalAdapter {
    /// Native geometry used to locate the terminal composer.
    pub const COMPOSER_GEOMETRY: ComposerGeometry = ComposerGeometry::RuleDelimited;
}

impl Adapter for AntigravityTerminalAdapter {
    fn vendor_id(&self) -> &'static str {
        VENDOR_ID
    }
}

impl Launch for AntigravityTerminalAdapter {
    fn default_binary(&self) -> &str {
        AGY_BINARY
    }

    fn check_thinking_level(&self, model: Option<&str>, level: &str) -> Result<(), String> {
        let level = level.trim().to_ascii_lowercase();
        if !is_effort(&level) {
            return Err(format!(
                "antigravity supports thinking_level low, medium, high or xhigh, not `{level}`"
            ));
        }
        let Some(model) = model.map(str::trim).filter(|model| !model.is_empty()) else {
            return Err(
                "antigravity applies thinking_level only through the model id: pass a model too"
                    .to_owned(),
            );
        };
        let lower = model.to_ascii_lowercase();
        let (base, _) = split_agy_thinking_suffix(&lower);
        if is_unsuffixed_model(&base) {
            return Err(format!(
                "model {base} does not accept a thinking_level; omit it"
            ));
        }
        if base == MEDIUM_ONLY_MODEL && level != DEFAULT_EFFORT {
            return Err(format!(
                "model {MEDIUM_ONLY_MODEL} only runs at thinking_level {DEFAULT_EFFORT}, not `{level}`"
            ));
        }
        Ok(())
    }
}

impl Screen for AntigravityTerminalAdapter {}

impl TerminalLaunch for AntigravityTerminalAdapter {
    fn binary_env_var(&self) -> Option<&str> {
        Some("FL_WIRE_AGY_BIN")
    }

    fn normalize_model(&self, requested: Option<&str>) -> Option<String> {
        terminal_model(requested, None)
    }

    fn supports_remote_control(&self) -> bool {
        true
    }

    fn remote_control_args(&self) -> Vec<String> {
        vec!["--remote-control".to_owned()]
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
        let mut spec = self.launch_options(
            binary,
            model,
            thinking_level,
            permission_args,
            remote_control,
        );
        spec.argv.push("--prompt-interactive".to_owned());
        spec.argv.push(positional_prompt_argument(prompt));
        spec
    }
}

impl AntigravityTerminalAdapter {
    /// The CLI options shared by fresh interactive launch and exact resume.
    pub fn launch_options(
        &self,
        binary: String,
        model: Option<&str>,
        thinking_level: Option<&str>,
        permission_args: Vec<String>,
        remote_control: bool,
    ) -> LaunchSpec {
        let resolved = terminal_model(model, thinking_level);
        self.launch_options_with_resolved_model(
            binary,
            resolved.as_deref(),
            permission_args,
            remote_control,
        )
    }

    /// Build launch options with an already validated native CLI model ID passed verbatim.
    pub fn launch_options_with_resolved_model(
        &self,
        binary: String,
        resolved_model: Option<&str>,
        permission_args: Vec<String>,
        remote_control: bool,
    ) -> LaunchSpec {
        let mut argv = vec![binary];
        argv.extend(permission_args);
        if remote_control {
            argv.extend(self.remote_control_args());
        }
        if let Some(model) = resolved_model.filter(|id| is_plain_model_id(id)) {
            argv.extend(["--model".to_owned(), model.to_owned()]);
        }
        LaunchSpec {
            argv,
            env: Vec::new(),
        }
    }

    /// Build a fresh interactive launch spec with an already validated native CLI model ID.
    pub fn build_launch_spec_with_resolved_model(
        &self,
        binary: String,
        resolved_model: Option<&str>,
        prompt: &str,
        permission_args: Vec<String>,
        remote_control: bool,
    ) -> LaunchSpec {
        let mut spec = self.launch_options_with_resolved_model(
            binary,
            resolved_model,
            permission_args,
            remote_control,
        );
        spec.argv.push("--prompt-interactive".to_owned());
        spec.argv.push(positional_prompt_argument(prompt));
        spec
    }
}

fn terminal_model(model: Option<&str>, thinking_level: Option<&str>) -> Option<String> {
    let raw = model?.trim();
    if !is_plain_model_id(raw) || raw.ends_with('-') || has_double_thinking_suffix(raw) {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let (base, existing_effort) = split_agy_thinking_suffix(&lower);
    if is_unsuffixed_model(&base) && existing_effort.is_some() {
        return None;
    }
    let resolved = agy_cli_model_id(raw, thinking_level);
    is_plain_model_id(&resolved).then_some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_capability_exposes_the_native_binary_and_remote_mode() {
        let adapter: &dyn TerminalLaunch = &AntigravityTerminalAdapter;
        assert_eq!(adapter.vendor_id(), "antigravity");
        assert_eq!(adapter.default_binary(), "agy");
        assert_eq!(adapter.binary_env_var(), Some("FL_WIRE_AGY_BIN"));
        assert!(adapter.supports_remote_control());
        assert_eq!(adapter.remote_control_args(), ["--remote-control"]);
        assert!(adapter.startup_prompt_rules().is_empty());
    }

    const TRUST_VIEWPORT: &str = concat!(
        "Accessing workspace:\n",
        "/work/exact folder\n",
        "Do you trust the contents of this project?\n\n",
        "> Yes, I trust this folder\n",
        "  No, exit\n",
        "↑/↓ Navigate · enter Confirm\n",
    );

    #[test]
    fn trust_requires_a_complete_focused_dialog_for_the_exact_directory() {
        use WorkspaceTrustPrompt::{ConfirmExactWorkspace, LeaveUntouched, Waiting};

        let cwd = "/work/exact folder";
        assert_eq!(
            workspace_trust_prompt(TRUST_VIEWPORT, cwd),
            ConfirmExactWorkspace
        );
        assert_eq!(workspace_trust_prompt("", cwd), Waiting);
        assert_eq!(workspace_trust_prompt("Accessing workspace:", cwd), Waiting);
        assert_eq!(
            workspace_trust_prompt(TRUST_VIEWPORT, "/work/exact"),
            LeaveUntouched
        );
        for screen in [
            TRUST_VIEWPORT.replace("> Yes, I trust this folder", "  Yes, I trust this folder"),
            TRUST_VIEWPORT.replace(
                "> Yes, I trust this folder\n  No, exit",
                "  Yes, I trust this folder\n> No, exit",
            ),
            TRUST_VIEWPORT.replace("  No, exit", "  Trust parent folder\n  No, exit"),
            TRUST_VIEWPORT.replace(
                "> Yes, I trust this folder",
                "> Yes, I trust the parent folder",
            ),
            format!("{TRUST_VIEWPORT}{TRUST_VIEWPORT}"),
            format!("{TRUST_VIEWPORT}Run this command?\n> Yes, run command\n"),
            format!("Run this command?\n{TRUST_VIEWPORT}"),
            format!("│ Run this command? │\n{TRUST_VIEWPORT}"),
            format!(
                "│ Allow calling this tool? │\n> 1. Yes, allow tool call\n  4. No, deny tool call\n{TRUST_VIEWPORT}"
            ),
            format!("────────────────────\n> draft\n{TRUST_VIEWPORT}────────────────────\n"),
            format!(
                "{TRUST_VIEWPORT}────────────────────\n> Type a message\n────────────────────\n"
            ),
            "────────────────────\n> Type a message\n────────────────────\n".to_owned(),
        ] {
            assert_eq!(
                workspace_trust_prompt(&screen, cwd),
                LeaveUntouched,
                "{screen}"
            );
        }
    }

    #[test]
    fn trust_accepts_the_native_guidance_and_status_footer() {
        use WorkspaceTrustPrompt::{ConfirmExactWorkspace, LeaveUntouched, Waiting};

        let cwd = "/work/exact folder";
        let native = concat!(
            "Accessing workspace:\n\n",
            "/work/exact folder\n\n",
            "Do you trust the contents of this project?\n\n",
            "Antigravity CLI requires permission to read, edit, and execute files here.\n\n",
            "> Yes, I trust this folder\n",
            "  No, exit\n\n",
            "↑/↓ Navigate · enter Confirm\n",
        );
        let carbon = format!("{native}accept-edits · Gemini Carbon · low\n");
        let alternate = format!("{native}plan · Claude Sonnet 4.6 (Thinking) · high\n");
        let xhigh = format!("{native}auto · Gemini Neon · xhigh\n");
        let helium_xhigh = format!("{native}accept-edits · Gemini Helium · xhigh\n");
        let orchestrator = format!("{native}auto · Orchestrator (Neon)\n");
        assert_eq!(workspace_trust_prompt(&carbon, cwd), ConfirmExactWorkspace);
        assert_eq!(
            workspace_trust_prompt(&alternate, cwd),
            ConfirmExactWorkspace
        );
        assert_eq!(workspace_trust_prompt(&xhigh, cwd), ConfirmExactWorkspace);
        assert_eq!(
            workspace_trust_prompt(&helium_xhigh, cwd),
            ConfirmExactWorkspace
        );
        assert_eq!(
            workspace_trust_prompt(&orchestrator, cwd),
            ConfirmExactWorkspace
        );
        assert_eq!(workspace_trust_prompt(native, cwd), Waiting);
        assert_eq!(
            workspace_trust_prompt(&carbon, "/work/exact"),
            LeaveUntouched
        );

        for screen in [
            format!("{native}unknown · Gemini Carbon · low\n"),
            format!("{native}accept-edits · > Yes, run command · low\n"),
            format!("{native}accept-edits · > Yes, run command\n"),
            format!("{native}accept-edits · \n"),
            format!("{native}accept-edits · Gemini Carbon · unexpected\n"),
            format!("{native}accept-edits · Gemini Carbon · low · Run command\n"),
            format!("{carbon}Unexpected permission request\n"),
            format!("{TRUST_VIEWPORT}accept-edits · Gemini Carbon · low\n"),
            carbon.replace("execute files here.", "execute files anywhere."),
            carbon.replace("  No, exit", "  Trust parent folder\n  No, exit"),
        ] {
            assert_eq!(
                workspace_trust_prompt(&screen, cwd),
                LeaveUntouched,
                "{screen}"
            );
        }
    }

    #[test]
    fn launch_uses_the_resolved_binary_and_precompiled_flags_in_order() {
        let spec = AntigravityTerminalAdapter.build_launch_spec(
            "/path with spaces/custom-agy".to_owned(),
            Some(" Argon-4.0-low "),
            Some(" HIGH "),
            "--version is prompt text",
            vec!["--fixture-one".to_owned(), "--fixture-two".to_owned()],
            true,
        );
        assert_eq!(
            spec.argv,
            [
                "/path with spaces/custom-agy",
                "--fixture-one",
                "--fixture-two",
                "--remote-control",
                "--model",
                "gemini-4-argon-high",
                "--prompt-interactive",
                "Prompt: --version is prompt text",
            ]
        );
        assert!(spec.env.is_empty());
    }

    #[test]
    fn launch_accepts_an_empty_permission_list_and_omits_nonplain_models() {
        let adapter = AntigravityTerminalAdapter;
        for model in [
            None,
            Some(""),
            Some(" --help "),
            Some("gemini[1m]"),
            Some("gemini-helium-xhigh-medium"),
            Some("gemini-helium-"),
            Some("gemini-pro-orchestrator-neon-high"),
            Some("gemini-pro-orchestrator-xhigh"),
        ] {
            assert_eq!(adapter.normalize_model(model), None, "{model:?}");
            let spec = adapter.build_launch_spec(
                "/home/fixture/.local/bin/agy".to_owned(),
                model,
                Some("high"),
                " keep this prompt\nverbatim ",
                vec![],
                false,
            );
            assert_eq!(
                spec.argv,
                [
                    "/home/fixture/.local/bin/agy",
                    "--prompt-interactive",
                    " keep this prompt\nverbatim ",
                ]
            );
            assert!(spec.env.is_empty());
        }
        assert_eq!(
            adapter
                .normalize_model(Some("gemini-helium-xhigh"))
                .as_deref(),
            Some("gemini-helium-xhigh")
        );
        assert_eq!(
            adapter
                .normalize_model(Some("gemini-pro-orchestrator-neon"))
                .as_deref(),
            Some("gemini-pro-orchestrator-neon")
        );
        let verbatim = adapter.build_launch_spec_with_resolved_model(
            "/home/fixture/.local/bin/agy".to_owned(),
            Some("future-cli-unsuffixed-model"),
            "hydrate",
            vec![],
            false,
        );
        assert_eq!(
            verbatim.argv,
            [
                "/home/fixture/.local/bin/agy",
                "--model",
                "future-cli-unsuffixed-model",
                "--prompt-interactive",
                "hydrate",
            ]
        );
    }

    #[test]
    fn effort_check_remains_separate_from_model_normalization() {
        let adapter = AntigravityTerminalAdapter;
        assert_eq!(
            adapter.check_thinking_level(None, " UNKNOWN "),
            Err(
                "antigravity supports thinking_level low, medium, high or xhigh, not `unknown`"
                    .to_owned()
            )
        );
        assert_eq!(
            adapter.check_thinking_level(Some("gemini-helium"), " XHigh "),
            Ok(())
        );
        assert_eq!(
            adapter.check_thinking_level(Some(" "), "high"),
            Err(
                "antigravity applies thinking_level only through the model id: pass a model too"
                    .to_owned()
            )
        );
        assert_eq!(
            adapter.check_thinking_level(Some("gemini-pro-orchestrator-neon"), "high"),
            Err(
                "model gemini-pro-orchestrator-neon does not accept a thinking_level; omit it"
                    .to_owned()
            )
        );
        assert_eq!(
            adapter.check_thinking_level(Some("gemini-pro-orchestrator-neon-high"), "high"),
            Err(
                "model gemini-pro-orchestrator-neon does not accept a thinking_level; omit it"
                    .to_owned()
            )
        );
        assert_eq!(
            adapter.check_thinking_level(Some("gemini-pro-orchestrator-low"), "medium"),
            Err(
                "model gemini-pro-orchestrator does not accept a thinking_level; omit it"
                    .to_owned()
            )
        );
        assert_eq!(
            adapter.check_thinking_level(Some(" GPT-OSS-120B-low "), "high"),
            Err("model gpt-oss-120b only runs at thinking_level medium, not `high`".to_owned())
        );
        assert_eq!(
            adapter.check_thinking_level(Some(" GPT-OSS-120B-low "), " MEDIUM "),
            Ok(())
        );
        assert_eq!(
            adapter
                .normalize_model(Some(" GPT-OSS-120B-low "))
                .as_deref(),
            Some("gpt-oss-120b-medium")
        );
    }
}
