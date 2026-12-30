//! FerroLoop compatibility API for hosted Claude, Doctor and the compiled catalog.

use std::path::{Path, PathBuf};

use ferrohost_adapter_claude::{
    CLAUDE_BINARY, CLAUDE_BINARY_ENV_VAR, ClaudeCatalogAdapter, ClaudeSessionAdapter,
    ClaudeVersionAdapter, HostedClaudeAdapter, resolve_hosted_binary_from_env,
};
pub use ferrohost_adapter_claude::{
    CLAUDE_SUPPORTED_EFFORTS, display_name_for_persona, is_plain_model_id, normalize_plain_model,
    plain_thinking_level, safe_positional_prompt, split_window_tag,
};
use fl_core::vendor_adapter::{
    Adapter, AdapterDescriptor, AttachOrResumeRequest, Catalog, Launch, Provenance, Session,
    TeardownOutcome, TeardownTarget, VendorAdapterError, VendorCatalog, VendorConfigSpec,
    VendorHostAdapter, VendorLaunchPlan, VendorLaunchRequest,
};
use fl_core::{VendorDoctorContext, VendorUpdateStatus};

pub use fl_core::PostCompactionContext as ClaudePostCompactionContext;

/// Compatibility adapter for hosted Anthropic Claude Code (`claude`).
#[derive(Debug, Clone, Default)]
pub struct ClaudeHostAdapter;

impl ClaudeHostAdapter {
    pub fn new() -> Self {
        Self
    }

    fn native(&self) -> HostedClaudeAdapter {
        HostedClaudeAdapter::new(crate::CLAUDE_PERMISSION_FALLBACK)
    }

    /// Resolve the `claude` binary path using `FL_WIRE_CLAUDE_BIN`, `<home>/.local/bin/claude`,
    /// or `"claude"`.
    pub fn resolve_binary(&self, home_dir: Option<&Path>) -> String {
        resolve_hosted_binary_from_env(home_dir)
    }

    /// Locate the exact `<session-uuid>.jsonl` transcript file under `<home_dir>/.claude/projects/`
    /// (or `<home_dir>/.claude/archived/`).
    ///
    /// Never scans by newest `mtime`; only matches the exact `<vendor_session_id>.jsonl` filename.
    pub fn find_session_transcript_path(
        &self,
        home_dir: &Path,
        vendor_session_id: &str,
    ) -> Result<Option<PathBuf>, VendorAdapterError> {
        ClaudeSessionAdapter.find_session_transcript_path(home_dir, vendor_session_id)
    }

    /// Locate the active `<session-uuid>.jsonl` transcript file strictly under
    /// `<home_dir>/.claude/projects/*/` (deterministic sorted subdirectory order; never searches
    /// `.claude/archived/` and never scans by newest `mtime`).
    pub fn find_active_session_transcript_path(
        &self,
        home_dir: &Path,
        vendor_session_id: &str,
    ) -> Result<Option<PathBuf>, VendorAdapterError> {
        self.native()
            .find_active_session_transcript_path(home_dir, vendor_session_id)
    }

    /// Inspect only the final non-empty line of `<session-uuid>.jsonl` and truncate any torn
    /// trailing non-JSON write back to the last complete valid JSON line.
    ///
    /// Complete JSONL transcripts—including dangling `tool_use` turns (`stop_reason: "tool_use"`)
    /// and unarchived `SIGKILL` transcripts—are left 100% untouched (`Ok(0)`).
    pub fn repair_session_transcript_tail(
        &self,
        transcript_path: &Path,
    ) -> Result<usize, VendorAdapterError> {
        self.native()
            .repair_session_transcript_tail(transcript_path)
    }

    /// Estimate post-compaction active context tokens, conversational byte volume, latest real
    /// model ID, normalized turn count, and persisted Remote Control `bridgeSessionId`.
    pub fn estimate_post_compaction_context(
        &self,
        transcript_path: &Path,
    ) -> Result<ClaudePostCompactionContext, VendorAdapterError> {
        self.native()
            .estimate_post_compaction_context(transcript_path)
    }
}

pub(crate) fn version_adapter() -> ClaudeVersionAdapter {
    ClaudeVersionAdapter::default()
}

impl fl_core::VendorVersionAdapter for ClaudeHostAdapter {
    fn vendor_id(&self) -> &'static str {
        fl_core::VendorVersionAdapter::vendor_id(&version_adapter())
    }

    fn auto_update_disable_env(&self) -> Option<(&'static str, &'static str)> {
        fl_core::VendorVersionAdapter::auto_update_disable_env(&version_adapter())
    }

    fn apply_cli_update_policy(&self, argv: &mut Vec<String>, env: &mut Vec<(String, String)>) {
        fl_core::VendorVersionAdapter::apply_cli_update_policy(&version_adapter(), argv, env);
    }

    fn check_cli_update_policy(&self, argv: &[String]) -> Result<(), String> {
        fl_core::VendorVersionAdapter::check_cli_update_policy(&version_adapter(), argv)
    }

    fn configured_cli_updates(&self, context: &VendorDoctorContext<'_>) -> VendorUpdateStatus {
        fl_core::VendorVersionAdapter::configured_cli_updates(&version_adapter(), context)
    }

    fn hosted_cli_updates(&self, context: &VendorDoctorContext<'_>) -> VendorUpdateStatus {
        fl_core::VendorVersionAdapter::hosted_cli_updates(&version_adapter(), context)
    }

    fn version_from_executable(&self, executable: &Path) -> Option<String> {
        fl_core::VendorVersionAdapter::version_from_executable(&version_adapter(), executable)
    }
}

pub use ferrohost_adapter_claude::CLAUDE_HOSTED_SETTINGS;
#[cfg(test)]
pub(crate) use ferrohost_adapter_claude::CLAUDE_MANAGED_DIR;

/// Merges [`CLAUDE_HOSTED_SETTINGS`] into the inline JSON `--settings` of `options` (Claude
/// arguments without the executable and without anything after `--`), so they hold one
/// `--settings` carrying both. `Ok(false)`, unchanged: `options` has no `--settings`, or one
/// that is not an inline JSON object (a settings file). `Err`: a value of the existing settings
/// disagrees with the hosted ones; it is refused, never overwritten.
pub fn merge_hosted_settings(options: &mut Vec<String>) -> Result<bool, String> {
    version_adapter().merge_hosted_settings(options)
}

impl Adapter for ClaudeHostAdapter {
    fn vendor_id(&self) -> &'static str {
        ClaudeCatalogAdapter.vendor_id()
    }
}

/// Compose the native built-in Claude catalog with FerroLoop's compiled permission choices.
impl Catalog for ClaudeHostAdapter {
    fn descriptor(&self) -> AdapterDescriptor {
        ClaudeCatalogAdapter.descriptor()
    }

    fn built_in(&self) -> VendorCatalog {
        let mut catalog = ClaudeCatalogAdapter.built_in();
        let vendor = fl_core::permissions::Vendor::Claude;
        catalog.permission_modes = crate::catalog_common::permission_modes_for(vendor);
        catalog.permission_presets = crate::catalog_common::default_presets(vendor);
        catalog.permission_source = Provenance::built_in();
        catalog
    }
}

impl Launch for ClaudeHostAdapter {
    fn default_binary(&self) -> &str {
        CLAUDE_BINARY
    }

    fn prepare_launch(
        &self,
        request: &VendorLaunchRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.native().prepare_launch(request)
    }

    fn prepare_resume(
        &self,
        request: &AttachOrResumeRequest,
    ) -> Result<VendorLaunchPlan, VendorAdapterError> {
        self.native().prepare_resume(request)
    }
}

impl VendorHostAdapter for ClaudeHostAdapter {
    fn binary_env_var(&self) -> Option<&str> {
        Some(CLAUDE_BINARY_ENV_VAR)
    }

    fn validate_config(
        &self,
        model: Option<&str>,
        thinking_effort: Option<&str>,
    ) -> Result<VendorConfigSpec, VendorAdapterError> {
        self.native().validate_config(model, thinking_effort)
    }
}

impl Session for ClaudeHostAdapter {
    fn find_active_session_transcript_path(
        &self,
        home_dir: &Path,
        vendor_session_id: &str,
    ) -> Result<Option<PathBuf>, VendorAdapterError> {
        self.native()
            .find_active_session_transcript_path(home_dir, vendor_session_id)
    }

    fn repair_session_transcript_tail(
        &self,
        transcript_path: &Path,
    ) -> Result<usize, VendorAdapterError> {
        self.native()
            .repair_session_transcript_tail(transcript_path)
    }

    fn estimate_post_compaction_context(
        &self,
        transcript_path: &Path,
    ) -> Result<ClaudePostCompactionContext, VendorAdapterError> {
        self.native()
            .estimate_post_compaction_context(transcript_path)
    }

    fn archive(&self, target: &TeardownTarget) -> Result<TeardownOutcome, VendorAdapterError> {
        self.native().archive(target)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use fl_core::vendor_adapter::{
        AdapterIdentityBinding, classify_claude_turn_role, extract_claude_message_content,
    };

    use super::*;
    use serde_json::Value;
    use tempfile::TempDir;

    fn sample_binding() -> AdapterIdentityBinding {
        AdapterIdentityBinding::new("claude:ferris", 7, "Ferris.claude", Some((5150, 12345)))
    }

    #[test]
    fn composed_claude_catalog_preserves_stock_models_and_permission_choices() {
        let catalog = ClaudeHostAdapter::new().built_in();
        let all_efforts = ["low", "medium", "high", "xhigh", "max"];
        let expected = [
            ("claude-opus-5-5", Some(1_000_000), all_efforts.as_slice()),
            ("claude-sonnet-5-5", Some(1_000_000), all_efforts.as_slice()),
            ("claude-haiku-4-5", Some(200_000), &all_efforts[..3]),
        ];
        assert_eq!(catalog.models.len(), expected.len());
        for (model, (id, window, efforts)) in catalog.models.iter().zip(expected) {
            assert_eq!(model.id, id);
            assert_eq!(model.context_window, window);
            assert_eq!(
                model
                    .efforts
                    .iter()
                    .map(|effort| effort.id.as_str())
                    .collect::<Vec<_>>(),
                efforts,
            );
        }
        let native = ClaudeCatalogAdapter.built_in();
        assert_eq!(catalog.models, native.models);
        assert_eq!(catalog.models_source, Provenance::built_in());
        assert_eq!(catalog.permission_source, Provenance::built_in());
        assert_eq!(
            catalog
                .permission_modes
                .iter()
                .map(|mode| (mode.posture.as_str(), mode.is_default))
                .collect::<Vec<_>>(),
            [
                ("ask", false),
                ("accept-edits", false),
                ("auto", true),
                ("plan", false),
                ("bypass", false),
            ]
        );
        assert!(!catalog.permission_presets.is_empty());
        assert_eq!(
            catalog.permission_presets,
            crate::catalog_common::default_presets(fl_core::permissions::Vendor::Claude)
        );
        assert_eq!(catalog.validate(), Ok(()));
    }

    #[test]
    fn prepare_launch_places_remote_control_before_permission_mode_and_binds_session_id() {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();

        // Case 1: model and thinking_effort are both None — `--permission-mode` must still
        // sit immediately after `--remote-control` so Commander.js `--remote-control [name]`
        // never consumes the positional prompt.
        let req_minimal = VendorLaunchRequest {
            binding: sample_binding(),
            persona: "ferris".into(),
            model: None,
            thinking_effort: None,
            initial_prompt: "Hydrate and check roster".into(),
            cwd: Some(tmp.path().to_path_buf()),
            home_dir: Some(tmp.path().to_path_buf()),
            remote_control: true,
            posture: fl_core::permissions::Posture::Auto,
            auto_approval: None,
            permission_args: None,
        };
        let plan_minimal = adapter.prepare_launch(&req_minimal).unwrap();
        assert_eq!(
            &plan_minimal.argv[1..],
            &[
                "--remote-control",
                "--permission-mode",
                "auto",
                "Hydrate and check roster"
            ]
        );
        assert!(
            plan_minimal
                .env
                .iter()
                .any(|(k, v)| k == "AGENT_PERSONA" && v == "ferris"),
            "Claude launch env must carry AGENT_PERSONA"
        );

        // Case 2: explicit vendor_session_id binding, [1m] window tag on model, effort, and
        // leading-dash prompt.
        let session_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let req_bound = VendorLaunchRequest {
            binding: sample_binding().with_vendor_session_id(session_uuid),
            persona: "ferris".into(),
            model: Some("opus[1m]".into()),
            thinking_effort: Some("high".into()),
            initial_prompt: "-v check status".into(),
            cwd: Some(tmp.path().to_path_buf()),
            home_dir: Some(tmp.path().to_path_buf()),
            remote_control: true,
            posture: fl_core::permissions::Posture::Auto,
            auto_approval: None,
            permission_args: None,
        };
        let plan_bound = adapter.prepare_launch(&req_bound).unwrap();
        assert_eq!(
            &plan_bound.argv[1..],
            &[
                "--remote-control",
                "--permission-mode",
                "auto",
                "--session-id",
                session_uuid,
                "--name",
                "Ferris",
                "--model",
                "opus[1m]",
                "--effort",
                "high",
                "Prompt: -v check status",
            ]
        );
        assert_eq!(plan_bound.cwd.as_deref(), Some(tmp.path()));

        let invalid = VendorLaunchRequest {
            binding: sample_binding().with_vendor_session_id("--invalid-id"),
            model: Some("--invalid-model".into()),
            ..req_bound
        };
        assert!(matches!(
            adapter.prepare_launch(&invalid),
            Err(VendorAdapterError::InvalidConfig { reason, .. })
                if reason.starts_with("model `--invalid-model`")
        ));
    }

    /// The caller's precompiled permission arguments take the place of the posture flags, once,
    /// and the plan reports them; without them the plan reports the posture compile.
    #[test]
    fn precompiled_permission_args_are_used_as_they_are() {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();
        let args: Vec<String> = [
            "--permission-mode",
            "acceptEdits",
            "--settings",
            r#"{"permissions":{"deny":["WebFetch"]}}"#,
        ]
        .map(String::from)
        .to_vec();
        let req = VendorLaunchRequest {
            binding: sample_binding(),
            persona: "ferris".into(),
            model: None,
            thinking_effort: None,
            initial_prompt: "Hydrate".into(),
            cwd: None,
            home_dir: Some(tmp.path().to_path_buf()),
            remote_control: true,
            // A posture that would add a bypass flag: the precompiled arguments win.
            posture: fl_core::permissions::Posture::Bypass,
            auto_approval: None,
            permission_args: Some(args.clone()),
        };
        let plan = adapter.prepare_launch(&req).unwrap();
        let mut expected = vec!["--remote-control".to_string()];
        expected.extend(args.iter().cloned());
        expected.push("Hydrate".into());
        assert_eq!(&plan.argv[1..], expected.as_slice());
        assert_eq!(plan.permission_args, args);

        let empty = VendorLaunchRequest {
            permission_args: Some(Vec::new()),
            remote_control: false,
            ..req.clone()
        };
        let plan = adapter.prepare_launch(&empty).unwrap();
        assert_eq!(&plan.argv[1..], ["Hydrate"]);
        assert!(plan.permission_args.is_empty());

        let mut resume = AttachOrResumeRequest::new(
            sample_binding().with_vendor_session_id("550e8400-e29b-41d4-a716-446655440000"),
            "550e8400-e29b-41d4-a716-446655440000",
        );
        resume.posture = fl_core::permissions::Posture::Bypass;
        resume.permission_args = Some(args.clone());
        let plan = adapter.prepare_resume(&resume).unwrap();
        assert!(plan.argv.windows(args.len()).any(|w| w == args.as_slice()));
        assert!(!plan.argv.iter().any(|a| a == "bypassPermissions"));
        assert_eq!(plan.permission_args, args);

        let older = VendorLaunchRequest {
            permission_args: None,
            posture: fl_core::permissions::Posture::Auto,
            ..req
        };
        let plan = adapter.prepare_launch(&older).unwrap();
        assert_eq!(plan.permission_args, ["--permission-mode", "auto"]);
    }

    #[test]
    fn prepare_resume_requires_explicit_session_id_and_never_uses_continue() {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();

        let mut empty_req = AttachOrResumeRequest::new(sample_binding(), "   ");
        empty_req.model = Some("--invalid-model".into());
        let err = adapter.prepare_resume(&empty_req).unwrap_err();
        assert!(
            matches!(err, VendorAdapterError::MissingSessionIdentity { .. }),
            "empty vendor_session_id must fail with MissingSessionIdentity, got: {err:?}"
        );

        let flag_injection_req = AttachOrResumeRequest::new(sample_binding(), "--continue");
        let err = adapter.prepare_resume(&flag_injection_req).unwrap_err();
        assert!(
            matches!(err, VendorAdapterError::InvalidConfig { .. }),
            "flag-like vendor_session_id must fail with InvalidConfig, got: {err:?}"
        );

        let uuid = "019d8f34-89cd-7e43-8a66-31f3b49788b7";
        for (binding, requested) in [
            (sample_binding(), uuid),
            (
                sample_binding().with_vendor_session_id("550e8400-e29b-41d4-a716-446655440000"),
                uuid,
            ),
            (
                sample_binding().with_vendor_session_id("session-title"),
                "session-title",
            ),
        ] {
            let request = AttachOrResumeRequest::new(binding, requested);
            assert!(
                adapter.prepare_resume(&request).is_err(),
                "accepted {request:?}"
            );
        }
        let mut valid_req =
            AttachOrResumeRequest::new(sample_binding().with_vendor_session_id(uuid), uuid);
        valid_req.persona = Some("kayla".into());
        valid_req.model = Some("claude-sonnet-4-5[200k]".into());
        valid_req.thinking_effort = Some("max".into());
        valid_req.cwd = Some(tmp.path().to_path_buf());
        valid_req.home_dir = Some(tmp.path().to_path_buf());

        let plan = adapter.prepare_resume(&valid_req).unwrap();
        assert_eq!(
            &plan.argv[1..],
            &[
                "--remote-control",
                "--permission-mode",
                "auto",
                "--resume",
                uuid,
                "--name",
                "Kayla",
                "--model",
                "claude-sonnet-4-5[200k]",
                "--effort",
                "max",
            ]
        );
        assert!(
            !plan
                .argv
                .iter()
                .any(|arg| arg == "--continue" || arg == "-c")
        );
        assert_eq!(plan.cwd.as_deref(), Some(tmp.path()));
    }

    /// Role and content of each conversational record, as the post-compaction estimate counts
    /// them.
    fn conversational_turns(raw: &str) -> Vec<(String, String)> {
        raw.lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter_map(|val| {
                let role = classify_claude_turn_role(&val)?;
                let content = extract_claude_message_content(&val);
                (!content.is_empty()).then_some((role, content))
            })
            .collect()
    }

    #[test]
    fn queued_prompts_count_in_order_and_notifications_are_excluded() {
        let adapter = ClaudeHostAdapter::new();
        let raw = [
            r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"first tool"}]}}"#,
            r#"{"type":"attachment","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"human"},"prompt":"operator prompt"}}"#,
            r#"{"type":"attachment","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"peer"},"prompt":"peer prompt"}}"#,
            r#"{"type":"attachment","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"task-notification"},"prompt":"notification"}}"#,
            r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"second tool"}]}}"#,
        ].join("\n");
        let turns = conversational_turns(&raw);
        let turns: Vec<_> = turns
            .iter()
            .map(|(role, content)| (role.as_str(), content.as_str()))
            .collect();
        assert_eq!(
            turns,
            [
                ("tool", "first tool"),
                ("user", "operator prompt"),
                ("user", "peer prompt"),
                ("tool", "second tool")
            ]
        );
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join(".claude/projects/test");
        fs::create_dir_all(&project).unwrap();
        let path = project.join("session.jsonl");
        fs::write(&path, &raw).unwrap();
        let context = adapter.estimate_post_compaction_context(&path).unwrap();
        assert_eq!(context.turn_count, 4);
        let expected_bytes: usize = raw
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 3)
            .map(|(_, line)| line.len())
            .sum();
        assert_eq!(
            context.post_compact_conversational_bytes,
            expected_bytes as u64
        );
    }

    #[test]
    fn queued_prompt_arrays_extract_the_same_text_shapes_as_the_hub() {
        let adapter = ClaudeHostAdapter::new();
        let raw = [
            r#"{"type":"attachment","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"human"},"prompt":["raw string",{"text":"untyped text"},{"content":"untyped content"},{"type":"text","text":"typed text"},{"type":"image","source":{"type":"base64","data":"ignored"}},{"type":"thinking","text":"hidden"},{"type":"tool_use","name":"ignored"},{"type":"tool_result","content":["nested string",{"content":"nested content"}]}]}}"#,
            r#"{"type":"attachment","isSidechain":true,"attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"human"},"prompt":["sidechain"]}}"#,
            r#"{"type":"attachment","attachment":{"type":"queued_command","commandMode":"prompt","origin":{"kind":"task-notification"},"prompt":["notification"]}}"#,
        ].join("\n");
        let turns = conversational_turns(&raw);
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].0, "user");
        assert_eq!(
            turns[0].1,
            "raw string\nuntyped text\nuntyped content\ntyped text\nnested string\nnested content"
        );
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join(".claude/projects/test");
        fs::create_dir_all(&project).unwrap();
        let path = project.join("session.jsonl");
        fs::write(&path, &raw).unwrap();
        let context = adapter.estimate_post_compaction_context(&path).unwrap();
        assert_eq!(context.turn_count, 1);
        assert_eq!(
            context.post_compact_conversational_bytes,
            raw.lines().next().unwrap().len() as u64
        );
    }

    #[test]
    fn archive_requires_explicit_session_id_and_preserves_sibling_transcripts() {
        let tmp = TempDir::new().unwrap();
        let proj_dir = tmp
            .path()
            .join(".claude")
            .join("projects")
            .join("ferroloop");
        fs::create_dir_all(&proj_dir).unwrap();

        let owned_uuid = "11111111-2222-3333-4444-555555555555";
        let sibling_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let owned_file = proj_dir.join(format!("{owned_uuid}.jsonl"));
        let sibling_file = proj_dir.join(format!("{sibling_uuid}.jsonl"));
        fs::write(&owned_file, r#"{"uuid":"1","type":"user","content":"hi"}"#).unwrap();
        fs::write(
            &sibling_file,
            r#"{"uuid":"2","type":"user","content":"sibling"}"#,
        )
        .unwrap();

        let adapter = ClaudeHostAdapter::new();

        // Missing session ID is rejected.
        let missing_target = TeardownTarget {
            binding: sample_binding(),
            vendor_session_id: None,
            control_endpoint: None,
            home_dir: Some(tmp.path().to_path_buf()),
        };
        assert!(matches!(
            adapter.archive(&missing_target),
            Err(VendorAdapterError::MissingSessionIdentity { .. })
        ));

        // Archive moves only the owned session transcript and leaves the sibling untouched.
        let owned_target = TeardownTarget {
            binding: sample_binding(),
            vendor_session_id: Some(owned_uuid.into()),
            control_endpoint: None,
            home_dir: Some(tmp.path().to_path_buf()),
        };
        assert_eq!(
            adapter.archive(&owned_target).unwrap(),
            TeardownOutcome::Completed
        );
        assert!(
            !owned_file.exists(),
            "owned transcript must be moved out of projects/"
        );
        assert!(
            sibling_file.exists(),
            "sibling transcript in shared project dir must stay intact"
        );

        // Find still locates the archived transcript by exact UUID.
        let located = adapter
            .find_session_transcript_path(tmp.path(), owned_uuid)
            .unwrap()
            .expect("archived transcript should be locatable by exact UUID");
        assert!(located.exists());
    }

    #[test]
    fn find_active_session_transcript_path_ignores_archived_and_validates_session_id() {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();

        assert!(matches!(
            adapter.find_active_session_transcript_path(tmp.path(), "   "),
            Err(VendorAdapterError::MissingSessionIdentity { .. })
        ));
        for bad in ["../escape", "nested/id", "--continue", "-bad"] {
            assert!(
                matches!(
                    adapter.find_active_session_transcript_path(tmp.path(), bad),
                    Err(VendorAdapterError::InvalidConfig { .. })
                ),
                "expected InvalidConfig for {bad:?}"
            );
        }

        let uuid = "4d9bd978-abdb-432c-9f25-e002b9b3ae61";
        assert_eq!(
            adapter
                .find_active_session_transcript_path(tmp.path(), uuid)
                .unwrap(),
            None
        );

        let archived_dir = tmp
            .path()
            .join(".claude")
            .join("archived")
            .join("ferroloop");
        fs::create_dir_all(&archived_dir).unwrap();
        let archived_file = archived_dir.join(format!("{uuid}.jsonl"));
        fs::write(
            &archived_file,
            r#"{"uuid":"1","type":"user","content":"archived"}"#,
        )
        .unwrap();

        // Present only in archived/: active lookup MUST return None while general lookup finds it.
        assert_eq!(
            adapter
                .find_active_session_transcript_path(tmp.path(), uuid)
                .unwrap(),
            None
        );
        assert_eq!(
            adapter
                .find_session_transcript_path(tmp.path(), uuid)
                .unwrap(),
            Some(archived_file)
        );

        // Present in projects/: deterministic sorted project directory selection.
        let proj_b = tmp.path().join(".claude").join("projects").join("z-proj");
        let proj_a = tmp.path().join(".claude").join("projects").join("a-proj");
        fs::create_dir_all(&proj_b).unwrap();
        fs::create_dir_all(&proj_a).unwrap();
        let file_b = proj_b.join(format!("{uuid}.jsonl"));
        let file_a = proj_a.join(format!("{uuid}.jsonl"));
        fs::write(&file_b, r#"{"uuid":"b","type":"user","content":"b"}"#).unwrap();
        fs::write(&file_a, r#"{"uuid":"a","type":"user","content":"a"}"#).unwrap();

        assert_eq!(
            adapter
                .find_active_session_transcript_path(tmp.path(), uuid)
                .unwrap(),
            Some(file_a)
        );
    }

    #[test]
    fn repair_session_transcript_tail_preserves_complete_dangling_tool_use_and_sigkill_transcripts()
    {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();
        let proj_dir = tmp
            .path()
            .join(".claude")
            .join("projects")
            .join("ferroloop");
        fs::create_dir_all(&proj_dir).unwrap();

        // 1. Complete JSONL ending with a dangling tool_use + SIGKILL metadata (no Archive record).
        let dangling_path = proj_dir.join("dangling.jsonl");
        let complete_lines = concat!(
            r#"{"type":"bridge-session","sessionId":"4d9bd978-abdb-432c-9f25-e002b9b3ae61","bridgeSessionId":"cse_01SP4ortBQU3hQGNi4NtM8pN"}"#,
            "\n",
            r#"{"uuid":"u-1","type":"user","message":{"role":"user","content":"Run sleep"}}"#,
            "\n",
            r#"{"uuid":"a-1","type":"assistant","message":{"model":"claude-opus-5-5","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_01","name":"Bash","input":{"command":"sleep 25"}}]}}"#,
            "\n"
        );
        fs::write(&dangling_path, complete_lines).unwrap();
        assert_eq!(
            adapter
                .repair_session_transcript_tail(&dangling_path)
                .unwrap(),
            0
        );
        assert_eq!(fs::read(&dangling_path).unwrap(), complete_lines.as_bytes());

        // 2. Complete JSONL without a trailing newline must also remain byte-for-byte untouched.
        let no_nl_path = proj_dir.join("no_nl.jsonl");
        let no_nl = complete_lines.trim_end_matches('\n');
        fs::write(&no_nl_path, no_nl).unwrap();
        assert_eq!(
            adapter.repair_session_transcript_tail(&no_nl_path).unwrap(),
            0
        );
        assert_eq!(fs::read(&no_nl_path).unwrap(), no_nl.as_bytes());

        // 3. Torn trailing non-JSON fragment (including torn UTF-8 bytes) is backed up to
        //    `<file>.fl-torn-tail-<ts>` (mode 0600) and truncated back to the last valid newline.
        let torn_path = proj_dir.join("torn.jsonl");
        let mut torn_bytes = complete_lines.as_bytes().to_vec();
        let fragment = b"{\"type\":\"assistant\",\"message\":{\"content\":\"\xe2\x97";
        torn_bytes.extend_from_slice(fragment);
        fs::write(&torn_path, &torn_bytes).unwrap();

        let removed = adapter.repair_session_transcript_tail(&torn_path).unwrap();
        assert_eq!(removed, fragment.len());
        assert_eq!(fs::read(&torn_path).unwrap(), complete_lines.as_bytes());

        let backups: Vec<PathBuf> = fs::read_dir(&proj_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("torn.jsonl.fl-torn-tail-"))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected 1 torn-tail backup file");
        assert_eq!(fs::read(&backups[0]).unwrap(), fragment);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "backup must be 0600, got {mode:o}");
        }

        // 4. Transcript with zero valid JSON lines returns Err and is NEVER truncated on disk.
        let all_bad_path = proj_dir.join("all_bad.jsonl");
        let bad_payload = b"{\"type\":\"user\",\"message\":";
        fs::write(&all_bad_path, bad_payload).unwrap();
        assert!(matches!(
            adapter.repair_session_transcript_tail(&all_bad_path),
            Err(VendorAdapterError::Transport { .. })
        ));
        assert_eq!(fs::read(&all_bad_path).unwrap(), bad_payload);
        assert!(matches!(
            adapter.estimate_post_compaction_context(&all_bad_path),
            Err(VendorAdapterError::Transport { .. })
        ));

        // 5. Path outside `.claude/projects` or symlinked transcript is refused.
        let outside_path = tmp.path().join("outside.jsonl");
        fs::write(&outside_path, complete_lines).unwrap();
        assert!(matches!(
            adapter.repair_session_transcript_tail(&outside_path),
            Err(VendorAdapterError::Transport { .. })
        ));
        assert!(matches!(
            adapter.estimate_post_compaction_context(&outside_path),
            Err(VendorAdapterError::Transport { .. })
        ));

        #[cfg(unix)]
        {
            let symlink_path = proj_dir.join("symlinked.jsonl");
            std::os::unix::fs::symlink(&outside_path, &symlink_path).unwrap();
            assert!(matches!(
                adapter.repair_session_transcript_tail(&symlink_path),
                Err(VendorAdapterError::Transport { .. })
            ));
            assert!(matches!(
                adapter.estimate_post_compaction_context(&symlink_path),
                Err(VendorAdapterError::Transport { .. })
            ));
        }
    }

    #[test]
    fn estimate_post_compaction_context_computes_tokens_bytes_model_and_bridge_session() {
        let tmp = TempDir::new().unwrap();
        let adapter = ClaudeHostAdapter::new();
        let proj_dir = tmp
            .path()
            .join(".claude")
            .join("projects")
            .join("ferroloop");
        fs::create_dir_all(&proj_dir).unwrap();

        // Case 1: Uncompacted SIGKILL transcript with bridge-session, telemetry bloat, sidechains,
        // and a trailing <synthetic> 0-token interrupted-turn recovery record.
        let uncompacted_path = proj_dir.join("uncompacted.jsonl");
        let user_line = r#"{"uuid":"u-1","type":"user","isSidechain":false,"message":{"role":"user","content":"Inspect workspace"}}"#;
        let asst_line = r#"{"uuid":"a-1","type":"assistant","isSidechain":false,"message":{"model":"claude-opus-5-5","role":"assistant","usage":{"input_tokens":2,"cache_creation_input_tokens":974,"cache_read_input_tokens":387420,"output_tokens":612},"content":[{"type":"text","text":"Workspace clean."}]}}"#;
        let synth_tool = r#"{"uuid":"u-2","type":"user","isSidechain":false,"toolDenialKind":"interrupted","message":{"role":"user","content":[{"type":"tool_result","is_error":true,"tool_use_id":"toolu_01","content":"[Tool call interrupted]"}]}}"#;
        let synth_asst = r#"{"uuid":"a-2","type":"assistant","isSidechain":false,"message":{"model":"<synthetic>","role":"assistant","usage":{"input_tokens":0,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"content":[{"type":"text","text":"No response requested."}]}}"#;
        let uncompacted = [
            r#"{"type":"bridge-session","sessionId":"4d9bd978-abdb-432c-9f25-e002b9b3ae61","bridgeSessionId":"cse_01SP4ortBQU3hQGNi4NtM8pN"}"#,
            r#"{"type":"attachment","blob":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            r#"{"type":"api-request-shape","payload":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}"#,
            r#"{"type":"api-request","payload":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}"#,
            r#"{"type":"queue-operation","timestamp":"2026-11-09T20:00:00Z"}"#,
            r#"{"type":"cost-state","costUSD":1.25}"#,
            r#"{"type":"file-history-snapshot","files":[]}"#,
            user_line,
            asst_line,
            r#"{"uuid":"sc-1","type":"assistant","isSidechain":true,"message":{"model":"claude-haiku-4-5","role":"assistant","usage":{"input_tokens":999999,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"content":[{"type":"text","text":"sidechain"}]}}"#,
            synth_tool,
            synth_asst,
        ]
        .join("\n");
        fs::write(&uncompacted_path, &uncompacted).unwrap();

        let ctx = adapter
            .estimate_post_compaction_context(&uncompacted_path)
            .unwrap();
        assert_eq!(ctx.turn_count, 4);
        assert_eq!(ctx.latest_model.as_deref(), Some("claude-opus-5-5"));
        assert_eq!(ctx.active_context_tokens, Some(388_396));
        assert_eq!(
            ctx.post_compact_conversational_bytes,
            (user_line.len() + asst_line.len() + synth_tool.len() + synth_asst.len()) as u64
        );
        assert_eq!(
            ctx.bridge_session_id.as_deref(),
            Some("cse_01SP4ortBQU3hQGNi4NtM8pN")
        );
        assert!(ctx.has_persisted_bridge_session());

        // Case 2: Compacted transcript right after compact_boundary falls back to postTokens and
        // drops pre-compaction bytes/tokens while keeping bridge_session_id and latest_model.
        let compacted_path = proj_dir.join("compacted.jsonl");
        let compact_summary = r#"{"uuid":"cs-1","type":"user","isCompactSummary":true,"message":{"role":"user","content":"Compacted summary"}}"#;
        let compacted = [
            r#"{"type":"bridge-session","sessionId":"032bc4ff-1451-486f-95ec-69215c9773bc","bridgeSessionId":"cse_compacted_01"}"#,
            r#"{"uuid":"pre-u","type":"user","message":{"role":"user","content":"Huge pre-compact prompt"}}"#,
            r#"{"uuid":"pre-a","type":"assistant","message":{"model":"claude-sonnet-5-5","role":"assistant","usage":{"input_tokens":10,"cache_creation_input_tokens":1000,"cache_read_input_tokens":850000},"content":[{"type":"text","text":"Pre-compact reply"}]}}"#,
            r#"{"type":"system","subtype":"compact_boundary","compactMetadata":{"trigger":"auto","preTokens":851010,"postTokens":21769,"cumulativeDroppedTokens":2818270}}"#,
            compact_summary,
        ]
        .join("\n");
        fs::write(&compacted_path, &compacted).unwrap();

        let ctx_post_boundary = adapter
            .estimate_post_compaction_context(&compacted_path)
            .unwrap();
        assert_eq!(ctx_post_boundary.turn_count, 3);
        assert_eq!(
            ctx_post_boundary.latest_model.as_deref(),
            Some("claude-sonnet-5-5")
        );
        assert_eq!(ctx_post_boundary.active_context_tokens, Some(21_769));
        assert_eq!(
            ctx_post_boundary.post_compact_conversational_bytes,
            compact_summary.len() as u64
        );
        assert_eq!(
            ctx_post_boundary.bridge_session_id.as_deref(),
            Some("cse_compacted_01")
        );

        // Case 3: Real assistant turn after compact_boundary supersedes postTokens.
        let post_asst = r#"{"uuid":"post-a","type":"assistant","message":{"model":"claude-sonnet-5-5","role":"assistant","usage":{"input_tokens":2,"cache_creation_input_tokens":2085,"cache_read_input_tokens":893089},"content":[{"type":"text","text":"Post-compact reply"}]}}"#;
        let compacted_grown = format!("{compacted}\n{post_asst}\n");
        fs::write(&compacted_path, &compacted_grown).unwrap();

        let ctx_grown = adapter
            .estimate_post_compaction_context(&compacted_path)
            .unwrap();
        assert_eq!(ctx_grown.turn_count, 4);
        assert_eq!(ctx_grown.active_context_tokens, Some(895_176));
        assert_eq!(
            ctx_grown.post_compact_conversational_bytes,
            (compact_summary.len() + post_asst.len()) as u64
        );

        // Case 4: Torn trailing line is ignored by estimate without modifying the file, whereas
        // a corrupt non-trailing line returns Err.
        let torn_view_path = proj_dir.join("torn_view.jsonl");
        let with_torn_tail = format!("{compacted_grown}{{\"torn\":");
        fs::write(&torn_view_path, &with_torn_tail).unwrap();
        let ctx_torn = adapter
            .estimate_post_compaction_context(&torn_view_path)
            .unwrap();
        assert_eq!(ctx_torn, ctx_grown);
        assert_eq!(
            fs::read_to_string(&torn_view_path).unwrap(),
            with_torn_tail,
            "estimate_post_compaction_context must not modify transcript on disk"
        );

        let mid_corrupt_path = proj_dir.join("mid_corrupt.jsonl");
        let mid_corrupt = format!("{compacted}\n{{\"corrupt_mid\":\n{post_asst}\n");
        fs::write(&mid_corrupt_path, &mid_corrupt).unwrap();
        assert!(matches!(
            adapter.estimate_post_compaction_context(&mid_corrupt_path),
            Err(VendorAdapterError::Transport { .. })
        ));
    }

    #[test]
    fn vendor_host_adapter_trait_object_exposes_transcript_preflight_repair_and_estimation() {
        let tmp = TempDir::new().unwrap();
        let registry = crate::default_vendor_host_adapter_registry();
        let adapter: Arc<dyn VendorHostAdapter> =
            registry.lookup("claude").expect("claude host adapter");

        let uuid = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";
        let proj_dir = tmp
            .path()
            .join(".claude")
            .join("projects")
            .join("ferroloop");
        fs::create_dir_all(&proj_dir).unwrap();
        let tx_path = proj_dir.join(format!("{uuid}.jsonl"));
        let valid_line = r#"{"uuid":"a-1","type":"assistant","message":{"model":"claude-sonnet-4@20250514","role":"assistant","usage":{"input_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":1000},"content":[{"type":"text","text":"Ready"}]}}"#;
        fs::write(&tx_path, format!("{valid_line}\n{{\"torn\":")).unwrap();

        let located = adapter
            .find_active_session_transcript_path(tmp.path(), uuid)
            .unwrap()
            .expect("active transcript path via VendorHostAdapter");
        assert_eq!(located, tx_path);

        let removed = adapter.repair_session_transcript_tail(&located).unwrap();
        assert_eq!(removed, b"{\"torn\":".len());

        let ctx = adapter.estimate_post_compaction_context(&located).unwrap();
        assert_eq!(ctx.turn_count, 1);
        assert_eq!(
            ctx.latest_model.as_deref(),
            Some("claude-sonnet-4@20250514")
        );
        assert_eq!(ctx.active_context_tokens, Some(1010));
    }
}
