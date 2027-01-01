//! Golden tests for the data types that the Launch, Session and Screen contracts use (#635).
//!
//! These types moved to `ferrohost-contracts` in FerroHost migration phase 1 (from `fl-core`
//! and `fl-wire`). The tests pin their exact serialized JSON (both directions), their `Display`
//! and `FromStr` text and their defaults. They ran on the code before the move (in
//! `crates/core/tests` and the `fl-wire` unit tests); only the `use` lines changed when they
//! moved with the types.

use ferrohost_contracts::{
    AdapterIdentityBinding, AttachOrResumeRequest, AutoApproval, InteractiveTranscriptAvailability,
    InteractiveTranscriptEntry, InteractiveTranscriptRole, InteractiveTranscriptSnapshot,
    LaunchPrerequisiteRefusal, LaunchSignInIssue, LaunchSpec, PostCompactionContext, Posture,
    RulePreset, SandboxChoice, StartupPromptRule, TeardownOutcome, TeardownTarget,
    UnenforcedDefaults, VendorAdapterError, VendorDaemonLaunchEvidence, VendorLaunchOptions,
    VendorLaunchPlan, VendorLaunchRequest,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;
use std::path::PathBuf;

/// Assert that `value` serializes to exactly `json` and that `json` deserializes to `value`.
fn golden<T>(value: &T, json: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), json, "serialize");
    assert_eq!(
        &serde_json::from_str::<T>(json).unwrap(),
        value,
        "deserialize"
    );
}

fn binding() -> AdapterIdentityBinding {
    AdapterIdentityBinding::new("agent-1", 7, "fl-agent-1", Some((4242, 99)))
}

const BINDING_JSON: &str =
    r#"{"agent_id":"agent-1","generation":7,"host_session":"fl-agent-1","pid_birth":[4242,99]}"#;

#[test]
fn posture_serde_display_and_parse() {
    let cases = [
        (Posture::Ask, "ask"),
        (Posture::AcceptEdits, "accept-edits"),
        (Posture::Auto, "auto"),
        (Posture::Plan, "plan"),
        (Posture::Bypass, "bypass"),
    ];
    for (posture, text) in cases {
        golden(&posture, &format!("\"{text}\""));
        assert_eq!(posture.as_str(), text);
        assert_eq!(posture.to_string(), text);
        assert_eq!(text.parse::<Posture>(), Ok(posture));
    }
    assert_eq!(Posture::default(), Posture::Auto);
    assert_eq!(
        " Accept-Edits ".parse::<Posture>(),
        Ok(Posture::AcceptEdits)
    );
    assert_eq!(
        "accept_edits".parse::<Posture>(),
        Err("posture must be ask, accept-edits, auto, plan or bypass".to_string())
    );
    assert!(serde_json::from_str::<Posture>("\"Auto\"").is_err());
    assert!(Posture::Ask < Posture::AcceptEdits && Posture::Plan < Posture::Bypass);
}

#[test]
fn auto_approval_serde_display_and_parse() {
    let cases = [
        (AutoApproval::VendorReviewer, "vendor-reviewer"),
        (AutoApproval::AskHuman, "ask-human"),
        (AutoApproval::Native, "native"),
    ];
    for (choice, text) in cases {
        golden(&choice, &format!("\"{text}\""));
        assert_eq!(choice.as_str(), text);
        assert_eq!(choice.to_string(), text);
        assert_eq!(text.parse::<AutoApproval>(), Ok(choice));
    }
    assert_eq!(AutoApproval::ALL, cases.map(|(choice, _)| choice));
    assert_eq!(" NATIVE ".parse::<AutoApproval>(), Ok(AutoApproval::Native));
    assert_eq!(
        "reviewer".parse::<AutoApproval>(),
        Err("auto_approval must be vendor-reviewer, ask-human or native".to_string())
    );
    // Serde takes only the kebab-case spelling.
    assert!(serde_json::from_str::<AutoApproval>("\"VendorReviewer\"").is_err());
    assert!(serde_json::from_str::<AutoApproval>("\"vendor_reviewer\"").is_err());
}

/// Moved from `fl_core::permissions` with the catalog permission presets (#635); the same
/// assertions run there under the old names.
#[test]
fn sandbox_choice_serde() {
    golden(&SandboxChoice::Off, "\"off\"");
    golden(&SandboxChoice::VendorDefault, "\"vendor-default\"");
    assert!(serde_json::from_str::<SandboxChoice>("\"vendor_default\"").is_err());
    assert!(SandboxChoice::Off < SandboxChoice::VendorDefault);
}

/// Moved from `fl_core::permissions` with the preset acknowledgement (#668).
#[test]
fn unenforced_defaults_serde() {
    golden(&UnenforcedDefaults::Refuse, "\"refuse\"");
    golden(&UnenforcedDefaults::Acknowledge, "\"acknowledge\"");
    assert_eq!(UnenforcedDefaults::default(), UnenforcedDefaults::Refuse);
    assert!(serde_json::from_str::<UnenforcedDefaults>("\"Acknowledge\"").is_err());
}

#[test]
fn rule_preset_serde_and_names() {
    let cases = [
        (RulePreset::ReadOnly, "read-only"),
        (RulePreset::Workspace, "workspace"),
        (RulePreset::WorkspaceWeb, "workspace-web"),
        (RulePreset::Custom, "custom"),
    ];
    for (preset, text) in cases {
        golden(&preset, &format!("\"{text}\""));
        assert_eq!(preset.as_str(), text);
    }
    assert_eq!(RulePreset::ALL, cases.map(|(preset, _)| preset));
    assert!(serde_json::from_str::<RulePreset>("\"read_only\"").is_err());
    assert!(serde_json::from_str::<RulePreset>("\"ReadOnly\"").is_err());
}

#[test]
fn adapter_identity_binding_serde() {
    golden(&binding(), BINDING_JSON);
    golden(
        &AdapterIdentityBinding::new("a", 0, "h", None).with_vendor_session_id("sid-1"),
        r#"{"agent_id":"a","generation":0,"host_session":"h","pid_birth":null,"vendor_session_id":"sid-1"}"#,
    );
    assert_eq!(binding().host_session_name(), "fl-agent-1");
    assert_eq!(binding().vendor_session_id, None);
}

#[test]
fn vendor_launch_request_serde() {
    let mut request = VendorLaunchRequest {
        binding: binding(),
        persona: "ferris".into(),
        model: Some("gpt-5".into()),
        thinking_effort: None,
        initial_prompt: "hello".into(),
        cwd: Some(PathBuf::from("/work")),
        home_dir: None,
        remote_control: false,
        posture: Posture::Ask,
        auto_approval: None,
        permission_args: None,
    };
    golden(
        &request,
        &format!(
            r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"remote_control":false,"posture":"ask"}}"#
        ),
    );
    request.posture = Posture::Auto;
    request.auto_approval = Some(AutoApproval::AskHuman);
    golden(
        &request,
        &format!(
            r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"remote_control":false,"posture":"auto","auto_approval":"ask-human"}}"#
        ),
    );
    // `posture` defaults to auto when absent.
    request.auto_approval = None;
    let without_posture = format!(
        r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"remote_control":false}}"#
    );
    assert_eq!(
        serde_json::from_str::<VendorLaunchRequest>(&without_posture).unwrap(),
        request
    );
    // Unknown fields are ignored (no type uses `deny_unknown_fields`).
    let with_extra = format!(
        r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"remote_control":false,"posture":"auto","future_field":42}}"#
    );
    assert_eq!(
        serde_json::from_str::<VendorLaunchRequest>(&with_extra).unwrap(),
        request
    );
    // Unlike `AttachOrResumeRequest`, `remote_control` has no default here: it is required.
    let without_remote_control = format!(
        r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"posture":"auto"}}"#
    );
    let error = serde_json::from_str::<VendorLaunchRequest>(&without_remote_control).unwrap_err();
    assert!(
        error.to_string().contains("missing field `remote_control`"),
        "{error}"
    );
    // `permission_args` is written when the caller compiled the arguments, and absent otherwise.
    request.permission_args = Some(vec!["-a".into(), "never".into()]);
    golden(
        &request,
        &format!(
            r#"{{"binding":{BINDING_JSON},"persona":"ferris","model":"gpt-5","thinking_effort":null,"initial_prompt":"hello","cwd":"/work","home_dir":null,"remote_control":false,"posture":"auto","permission_args":["-a","never"]}}"#
        ),
    );
}

#[test]
fn vendor_launch_plan_serde() {
    golden(
        &VendorLaunchPlan {
            vendor_id: "codex".into(),
            binary: "codex".into(),
            argv: vec!["codex".into(), "--yolo".into()],
            env: vec![("A".into(), "1".into())],
            cwd: None,
            remote_control: true,
            permission_args: Vec::new(),
        },
        r#"{"vendor_id":"codex","binary":"codex","argv":["codex","--yolo"],"env":[["A","1"]],"cwd":null,"remote_control":true}"#,
    );
}

/// `permission_args` is new: absent from an older adapter's JSON (empty), left out when empty
/// (so the JSON above is unchanged), and written when the adapter reports arguments.
#[test]
fn vendor_launch_plan_permission_args_serde() {
    golden(
        &VendorLaunchPlan {
            vendor_id: "claude".into(),
            binary: "claude".into(),
            argv: vec![
                "claude".into(),
                "--permission-mode".into(),
                "auto".into(),
                "--settings".into(),
                r#"{"permissions":{"deny":["WebFetch"]}}"#.into(),
            ],
            env: Vec::new(),
            cwd: Some(PathBuf::from("/w")),
            remote_control: false,
            permission_args: vec![
                "--permission-mode".into(),
                "auto".into(),
                "--settings".into(),
                r#"{"permissions":{"deny":["WebFetch"]}}"#.into(),
            ],
        },
        r#"{"vendor_id":"claude","binary":"claude","argv":["claude","--permission-mode","auto","--settings","{\"permissions\":{\"deny\":[\"WebFetch\"]}}"],"env":[],"cwd":"/w","remote_control":false,"permission_args":["--permission-mode","auto","--settings","{\"permissions\":{\"deny\":[\"WebFetch\"]}}"]}"#,
    );
    let older = r#"{"vendor_id":"codex","binary":"codex","argv":["codex"],"env":[],"cwd":null,"remote_control":true}"#;
    let plan: VendorLaunchPlan = serde_json::from_str(older).unwrap();
    assert!(plan.permission_args.is_empty());
}

#[test]
fn attach_or_resume_request_serde_and_defaults() {
    let request = AttachOrResumeRequest::new(binding(), "sid-9");
    assert!(request.remote_control);
    assert_eq!(request.posture, Posture::Auto);
    golden(
        &request,
        &format!(
            r#"{{"binding":{BINDING_JSON},"vendor_session_id":"sid-9","control_endpoint":null,"cwd":null,"home_dir":null,"remote_control":true,"posture":"auto"}}"#
        ),
    );
    let full = AttachOrResumeRequest {
        control_endpoint: Some("unix:/run/c.sock".into()),
        cwd: Some(PathBuf::from("/w")),
        home_dir: Some(PathBuf::from("/h")),
        persona: Some("ferris".into()),
        model: Some("m".into()),
        thinking_effort: Some("high".into()),
        remote_control: false,
        posture: Posture::Bypass,
        auto_approval: Some(AutoApproval::Native),
        permission_args: Some(vec!["--permission-mode".into(), "bypassPermissions".into()]),
        ..request.clone()
    };
    golden(
        &full,
        &format!(
            r#"{{"binding":{BINDING_JSON},"vendor_session_id":"sid-9","control_endpoint":"unix:/run/c.sock","cwd":"/w","home_dir":"/h","persona":"ferris","model":"m","thinking_effort":"high","remote_control":false,"posture":"bypass","auto_approval":"native","permission_args":["--permission-mode","bypassPermissions"]}}"#
        ),
    );
    // `remote_control` defaults to true and `posture` to auto when absent.
    let minimal = format!(
        r#"{{"binding":{BINDING_JSON},"vendor_session_id":"sid-9","control_endpoint":null,"cwd":null,"home_dir":null}}"#
    );
    assert_eq!(
        serde_json::from_str::<AttachOrResumeRequest>(&minimal).unwrap(),
        request
    );
}

#[test]
fn post_compaction_context_serde() {
    let context = PostCompactionContext::default();
    assert!(!context.has_persisted_bridge_session());
    golden(
        &context,
        r#"{"turn_count":0,"latest_model":null,"active_context_tokens":null,"post_compact_conversational_bytes":0,"bridge_session_id":null}"#,
    );
    let context = PostCompactionContext {
        turn_count: 3,
        latest_model: Some("claude-x".into()),
        active_context_tokens: Some(12_345),
        post_compact_conversational_bytes: 678,
        bridge_session_id: Some("bridge-1".into()),
    };
    assert!(context.has_persisted_bridge_session());
    golden(
        &context,
        r#"{"turn_count":3,"latest_model":"claude-x","active_context_tokens":12345,"post_compact_conversational_bytes":678,"bridge_session_id":"bridge-1"}"#,
    );
}

#[test]
fn teardown_target_and_outcome_serde() {
    golden(
        &TeardownTarget {
            binding: binding(),
            vendor_session_id: Some("sid".into()),
            control_endpoint: None,
            home_dir: Some(PathBuf::from("/h")),
        },
        &format!(
            r#"{{"binding":{BINDING_JSON},"vendor_session_id":"sid","control_endpoint":null,"home_dir":"/h"}}"#
        ),
    );
    golden(&TeardownOutcome::Completed, r#"{"status":"completed"}"#);
    golden(
        &TeardownOutcome::AlreadyAbsent,
        r#"{"status":"already_absent"}"#,
    );
    golden(
        &TeardownOutcome::Unsupported {
            reason: "no archive".into(),
        },
        r#"{"status":"unsupported","reason":"no archive"}"#,
    );
    // An unknown tag is an error (no `#[serde(other)]` variant).
    let error = serde_json::from_str::<TeardownOutcome>(r#"{"status":"archived"}"#).unwrap_err();
    assert!(
        error.to_string().contains("unknown variant `archived`"),
        "{error}"
    );
}

#[test]
fn vendor_adapter_error_serde_and_display() {
    let v = || "codex".to_string();
    let r = || "why".to_string();
    let cases = [
        (
            VendorAdapterError::PermissionRefused {
                vendor: v(),
                reason: r(),
            },
            r#"{"kind":"permission_refused","vendor":"codex","reason":"why"}"#,
            "permission policy refused for vendor `codex`: why",
        ),
        (
            VendorAdapterError::InvalidConfig {
                vendor: v(),
                reason: r(),
            },
            r#"{"kind":"invalid_config","vendor":"codex","reason":"why"}"#,
            "invalid configuration for vendor `codex`: why",
        ),
        (
            VendorAdapterError::GenerationMismatch {
                expected: 2,
                actual: 3,
            },
            r#"{"kind":"generation_mismatch","expected":2,"actual":3}"#,
            "generation mismatch: expected 2, actual 3",
        ),
        (
            VendorAdapterError::MissingSessionIdentity {
                vendor: v(),
                reason: r(),
            },
            r#"{"kind":"missing_session_identity","vendor":"codex","reason":"why"}"#,
            "missing session identity for vendor `codex`: why",
        ),
        (
            VendorAdapterError::Transport {
                vendor: v(),
                reason: r(),
            },
            r#"{"kind":"transport","vendor":"codex","reason":"why"}"#,
            "transport error on vendor `codex`: why",
        ),
        (
            VendorAdapterError::Protocol {
                vendor: v(),
                reason: r(),
            },
            r#"{"kind":"protocol","vendor":"codex","reason":"why"}"#,
            "protocol error on vendor `codex`: why",
        ),
        (
            VendorAdapterError::Unsupported {
                vendor: v(),
                operation: "archive".into(),
                reason: r(),
            },
            r#"{"kind":"unsupported","vendor":"codex","operation":"archive","reason":"why"}"#,
            "operation `archive` is unsupported by vendor `codex`: why",
        ),
    ];
    for (error, json, display) in cases {
        golden(&error, json);
        assert_eq!(error.to_string(), display);
        let _: &dyn std::error::Error = &error;
    }
    // An unknown tag is an error (no `#[serde(other)]` variant).
    let error = serde_json::from_str::<VendorAdapterError>(
        r#"{"kind":"rate_limited","vendor":"codex","reason":"why"}"#,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("unknown variant `rate_limited`"),
        "{error}"
    );
}

#[test]
fn vendor_daemon_launch_evidence_serde() {
    golden(
        &VendorDaemonLaunchEvidence {
            config_home: PathBuf::from("/home/a/.codex"),
            socket: PathBuf::from("/run/codex.sock"),
            socket_identity: Some((1, 2, -3, 4)),
            peer_pid: Some(77),
        },
        r#"{"config_home":"/home/a/.codex","socket":"/run/codex.sock","socket_identity":[1,2,-3,4],"peer_pid":77}"#,
    );
    golden(
        &VendorDaemonLaunchEvidence {
            config_home: PathBuf::from("/c"),
            socket: PathBuf::from("/s"),
            socket_identity: None,
            peer_pid: None,
        },
        r#"{"config_home":"/c","socket":"/s","socket_identity":null,"peer_pid":null}"#,
    );
    // A path that is not a socket has no socket identity.
    assert_eq!(
        VendorDaemonLaunchEvidence::socket_identity(std::path::Path::new("/")),
        None
    );
}

#[test]
fn launch_prerequisite_refusal_fields() {
    let refusal = LaunchPrerequisiteRefusal {
        code: "daemon_down".into(),
        detail: "start it".into(),
    };
    assert_eq!(refusal.clone(), refusal);
    assert_eq!(
        format!("{refusal:?}"),
        r#"LaunchPrerequisiteRefusal { code: "daemon_down", detail: "start it" }"#
    );
}

#[test]
fn launch_sign_in_issue_messages() {
    assert_eq!(
        LaunchSignInIssue::Rejected.message(),
        "The managed Codex daemon rejected its sign-in. A hosted seat will wait at the sign-in screen until the daemon has a usable sign-in. Run `codex login`, then run `systemctl --user restart codex-app-server-daemon.service` to clear the rejected token from memory."
    );
    assert_eq!(
        LaunchSignInIssue::NotSignedIn.message(),
        "The managed Codex daemon has no usable sign-in. A hosted seat will wait at the sign-in screen until the daemon has a usable sign-in. Run `codex login`, then run `systemctl --user restart codex-app-server-daemon.service` so the daemon loads the sign-in."
    );
    assert_eq!(
        LaunchSignInIssue::Inconclusive.message(),
        "Codex sign-in not verified."
    );
    assert!(LaunchSignInIssue::Rejected.blocks_remodel());
    assert!(LaunchSignInIssue::NotSignedIn.blocks_remodel());
    assert!(!LaunchSignInIssue::Inconclusive.blocks_remodel());
}

/// The launch and screen data types that moved from `fl-wire` have no serde; pin their defaults
/// and fields.
#[test]
fn launch_and_screen_data_types_keep_their_defaults() {
    assert_eq!(
        VendorLaunchOptions::default(),
        VendorLaunchOptions {
            remote_control: true,
            posture: Posture::Auto,
            auto_approval: None,
            permission_args: None,
        }
    );
    let spec = LaunchSpec {
        env: vec![("A".into(), "1".into())],
        argv: vec!["claude".into(), "--help".into()],
    };
    assert_eq!(
        format!("{spec:?}"),
        r#"LaunchSpec { env: [("A", "1")], argv: ["claude", "--help"] }"#
    );
    let rule = StartupPromptRule {
        match_text: "Trust this folder?",
        response_keys: "Enter",
        warn_on_miss: true,
    };
    assert_eq!(
        format!("{rule:?}"),
        r#"StartupPromptRule { match_text: "Trust this folder?", response_keys: "Enter", warn_on_miss: true }"#
    );
}

#[test]
fn interactive_transcript_contract_serde_golden() {
    golden(&InteractiveTranscriptRole::User, r#""user""#);
    golden(&InteractiveTranscriptRole::Assistant, r#""assistant""#);
    assert!(serde_json::from_str::<InteractiveTranscriptRole>(r#""User""#).is_err());

    golden(
        &InteractiveTranscriptAvailability::Available,
        r#""available""#,
    );
    golden(&InteractiveTranscriptAvailability::Partial, r#""partial""#);
    golden(
        &InteractiveTranscriptAvailability::Unavailable,
        r#""unavailable""#,
    );
    assert!(serde_json::from_str::<InteractiveTranscriptAvailability>(r#""Available""#).is_err());

    let minimal_entry = InteractiveTranscriptEntry {
        role: InteractiveTranscriptRole::User,
        content: "hi".into(),
        streaming: false,
        entry_key: None,
        turn_id: None,
        message_id: None,
        client_request_id: None,
        created_at: None,
    };
    golden(&minimal_entry, r#"{"role":"user","content":"hi"}"#);

    let full_entry = InteractiveTranscriptEntry {
        role: InteractiveTranscriptRole::Assistant,
        content: "hello".into(),
        streaming: true,
        entry_key: Some("ek-1".into()),
        turn_id: Some("t-1".into()),
        message_id: Some("m-1".into()),
        client_request_id: Some("r-1".into()),
        created_at: Some("2027-01-01T00:00:00Z".into()),
    };
    golden(
        &full_entry,
        r#"{"role":"assistant","content":"hello","streaming":true,"entry_key":"ek-1","turn_id":"t-1","message_id":"m-1","client_request_id":"r-1","created_at":"2027-01-01T00:00:00Z"}"#,
    );

    golden(
        &InteractiveTranscriptSnapshot::available(vec![minimal_entry.clone()], false, 3),
        r#"{"availability":"available","entries":[{"role":"user","content":"hi"}],"revision":3}"#,
    );
    golden(
        &InteractiveTranscriptSnapshot::available(vec![minimal_entry], false, 3)
            .with_binding(binding()),
        &format!(
            r#"{{"availability":"available","binding":{BINDING_JSON},"entries":[{{"role":"user","content":"hi"}}],"revision":3}}"#
        ),
    );
    golden(
        &InteractiveTranscriptSnapshot::partial(vec![full_entry], true, 4),
        r#"{"availability":"partial","entries":[{"role":"assistant","content":"hello","streaming":true,"entry_key":"ek-1","turn_id":"t-1","message_id":"m-1","client_request_id":"r-1","created_at":"2027-01-01T00:00:00Z"}],"truncated":true,"revision":4}"#,
    );
    golden(
        &InteractiveTranscriptSnapshot::unavailable("source_not_available"),
        r#"{"availability":"unavailable","unavailable_reason":"source_not_available","entries":[],"revision":0}"#,
    );
}
