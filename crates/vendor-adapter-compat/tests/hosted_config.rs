use fl_core::VendorConfigSpec;
use fl_core::vendor_adapter::{VendorAdapterError, VendorHostAdapter};
use fl_vendor_adapter_compat::{ClaudeHostAdapter, CodexHostAdapter};
use serde_json::json;

fn assert_config(config: VendorConfigSpec, model: Option<&str>, effort: Option<&str>, scope: &str) {
    assert_eq!(
        serde_json::to_value(config).unwrap(),
        json!({
            "normalized_model": model,
            "normalized_thinking_effort": effort,
            "model_scope": scope,
            "thinking_effort_scope": scope,
        }),
    );
}

#[test]
fn hosted_config_validation_preserves_normalization_and_effective_scopes() {
    let claude = ClaudeHostAdapter::new();
    let codex = CodexHostAdapter::new();
    assert_config(
        claude
            .validate_config(Some("  claude-sonnet-4-6[1m] "), Some("\tXHIGH "))
            .unwrap(),
        Some("claude-sonnet-4-6[1m]"),
        Some("xhigh"),
        "next_launch",
    );
    assert_config(
        codex
            .validate_config(Some(" gpt-5 "), Some(" High_Effort "))
            .unwrap(),
        Some("gpt-5"),
        Some("High_Effort"),
        "next_turn",
    );

    for (adapter, scope) in [
        (&claude as &dyn VendorHostAdapter, "next_launch"),
        (&codex as &dyn VendorHostAdapter, "next_turn"),
    ] {
        assert_config(
            adapter.validate_config(None, None).unwrap(),
            None,
            None,
            scope,
        );
        assert_config(
            adapter.validate_config(Some(" \t"), Some("\n ")).unwrap(),
            None,
            None,
            scope,
        );
    }

    assert_eq!(
        claude.validate_config(None, Some(" high effort ")),
        Err(VendorAdapterError::InvalidConfig {
            vendor: "claude".into(),
            reason: "thinking_effort `high effort` is not a valid plain token".into(),
        }),
    );
    assert_eq!(
        codex.validate_config(Some("gpt-5[1m]"), None),
        Err(VendorAdapterError::InvalidConfig {
            vendor: "codex".into(),
            reason: "invalid Codex model id `gpt-5[1m]`; must be a plain model identifier without context-window tags"
                .into(),
        }),
    );
    assert_eq!(
        codex.validate_config(None, Some(" high effort ")),
        Err(VendorAdapterError::InvalidConfig {
            vendor: "codex".into(),
            reason: "invalid Codex reasoning effort `high effort`".into(),
        }),
    );

    let antigravity = fl_vendor_adapter_compat::default_vendor_host_adapter_registry()
        .lookup("antigravity")
        .expect("antigravity host adapter");
    assert_config(
        antigravity
            .validate_config(Some("gemini-helium-xhigh"), None)
            .unwrap(),
        Some("gemini-helium-xhigh"),
        None,
        "next_launch",
    );
    assert_config(
        antigravity
            .validate_config(Some("gemini-helium"), Some(" XHigh "))
            .unwrap(),
        Some("gemini-helium-xhigh"),
        Some("xhigh"),
        "next_launch",
    );
    assert_config(
        antigravity
            .validate_config(Some("gemini-pro-orchestrator-neon"), None)
            .unwrap(),
        Some("gemini-pro-orchestrator-neon"),
        None,
        "next_launch",
    );
    assert!(
        antigravity
            .validate_config(Some("gemini-helium-xhigh-medium"), None)
            .is_err()
    );
    assert!(
        antigravity
            .validate_config(Some("gemini-pro-orchestrator-neon"), Some("high"))
            .is_err()
    );
    assert!(
        antigravity
            .validate_config(Some("gemini-pro-orchestrator-neon-high"), None)
            .is_err()
    );
    assert!(
        antigravity
            .validate_config(Some("gemini-pro-orchestrator-neon-high"), Some("high"))
            .is_err()
    );
    assert!(
        antigravity
            .validate_config(Some("gemini-pro-orchestrator-xhigh"), None)
            .is_err()
    );
}
