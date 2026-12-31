//! `GET /api/v1/permissions/rule-sets`: the golden JSON FerroDeck reads, auth and method, and
//! that the answer is each preset's `policy()` (#667).

use fl_core::permissions::{
    Capability, Effect, PermissionPolicy, Preset, PresetPolicy, Rule, canonical_default,
};
use fl_core::pr_policy::ReviewerApps;
use serde_json::Value;
use tempfile::TempDir;

use crate::{HttpRequest, HubServerConfig, HubState, handle_http_request};

const OWNER: &str = "owner-tok-secret";
const PEER: &str = "peer-tok-secret";
const ROUTE: &str = "/api/v1/permissions/rule-sets";

fn hub(tmp: &TempDir) -> HubState {
    HubState::new(HubServerConfig {
        listen: "127.0.0.1:0".into(),
        store_path: tmp.path().join("store.redb"),
        repo_root: tmp.path().to_path_buf(),
        ui_dir: None,
        owner_login: "lmcfarlin".into(),
        reviewer_apps: ReviewerApps::default(),
        owner_token: Some(OWNER.into()),
        peer_token: Some(PEER.into()),
        trust_tailscale_headers: false,
        enable_terminal: false,
        session_ttl_secs: 3600,
        home_override: Some(tmp.path().to_path_buf()),
        isolate_lifecycle_runtime: false,
        github: crate::github_pr::HubGithub::default(),
    })
}

fn send(state: &HubState, method: &str, token: Option<&str>) -> (u16, String) {
    let mut req = HttpRequest::new(method, ROUTE);
    if let Some(token) = token {
        req = req.with_header("Authorization", format!("Bearer {token}"));
    }
    let resp = handle_http_request(state, &req);
    (resp.status, String::from_utf8(resp.body).unwrap())
}

/// The exact JSON FerroDeck reads. `ui/src/__tests__/fixtures/ruleSets.ts` holds a byte-for-byte
/// copy: when this changes, change both.
#[test]
fn golden_json_of_the_rule_sets() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let golden = concat!(
        r#"{"capabilities":[{"default":"ask","id":"fs_read_workspace"},"#,
        r#"{"default":"ask","id":"fs_read_external"},"#,
        r#"{"default":"ask","id":"fs_write_workspace"},"#,
        r#"{"default":"ask","id":"fs_write_external"},"#,
        r#"{"default":"deny","id":"fs_write_protected"},"#,
        r#"{"default":"ask","id":"shell_exec"},"#,
        r#"{"default":"ask","id":"network_web"},"#,
        r#"{"default":"ask","id":"mcp_tool_call"}],"#,
        r#""rule_sets":["#,
        r#"{"effects":{"fs_read_external":"ask","fs_read_workspace":"allow","#,
        r#""fs_write_external":"ask","fs_write_protected":"deny","fs_write_workspace":"deny","#,
        r#""mcp_tool_call":"ask","network_web":"deny","shell_exec":"ask"},"#,
        r#""id":"read-only","pattern_rules":[]},"#,
        r#"{"effects":{"fs_read_external":"ask","fs_read_workspace":"allow","#,
        r#""fs_write_external":"ask","fs_write_protected":"deny","fs_write_workspace":"allow","#,
        r#""mcp_tool_call":"ask","network_web":"deny","shell_exec":"ask"},"#,
        r#""id":"workspace","pattern_rules":[]},"#,
        r#"{"effects":{"fs_read_external":"ask","fs_read_workspace":"allow","#,
        r#""fs_write_external":"ask","fs_write_protected":"deny","fs_write_workspace":"allow","#,
        r#""mcp_tool_call":"ask","network_web":"allow","shell_exec":"ask"},"#,
        r#""id":"workspace-web","pattern_rules":[]},"#,
        r#"{"effects":{"fs_read_external":"ask","fs_read_workspace":"ask","#,
        r#""fs_write_external":"ask","fs_write_protected":"deny","fs_write_workspace":"ask","#,
        r#""mcp_tool_call":"ask","network_web":"ask","shell_exec":"ask"},"#,
        r#""id":"custom","pattern_rules":[]}]}"#,
    );
    assert_eq!(send(&state, "GET", Some(PEER)), (200, golden.to_string()));
    assert_eq!(send(&state, "GET", Some(OWNER)), (200, golden.to_string()));
}

#[test]
fn needs_authentication_and_takes_only_get() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    assert_eq!(send(&state, "GET", None).0, 401);
    let req =
        HttpRequest::new("POST", ROUTE).with_header("Authorization", format!("Bearer {OWNER}"));
    let resp = handle_http_request(&state, &req);
    assert_eq!(resp.status, 405);
    assert!(resp.headers.contains(&("Allow".into(), "GET".into())));
}

fn effect(value: &Value) -> Effect {
    serde_json::from_value(value.clone()).unwrap()
}

/// The answer is each preset's `policy()`, read back from the JSON: the capability list and its
/// defaults, the preset order and ids, and a policy rebuilt from `effects` and `pattern_rules`
/// that equals the preset's normalised policy.
#[test]
fn the_answer_is_each_presets_policy() {
    let tmp = TempDir::new().unwrap();
    let (status, body) = send(&hub(&tmp), "GET", Some(PEER));
    assert_eq!(status, 200);
    let body: Value = serde_json::from_str(&body).unwrap();

    let capabilities: Vec<(Capability, Effect)> = body["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let capability: Capability = serde_json::from_value(c["id"].clone()).unwrap();
            (capability, effect(&c["default"]))
        })
        .collect();
    let expected: Vec<_> = Capability::ALL
        .iter()
        .map(|&c| (c, canonical_default(c)))
        .collect();
    assert_eq!(capabilities, expected);

    let rule_sets = body["rule_sets"].as_array().unwrap();
    assert_eq!(rule_sets.len(), Preset::ALL.len());
    for (served, preset) in rule_sets.iter().zip(Preset::ALL) {
        let id: Preset = serde_json::from_value(served["id"].clone()).unwrap();
        assert_eq!(id, preset);
        assert_eq!(served["id"], preset.as_str());
        let effects = served["effects"].as_object().unwrap();
        assert_eq!(effects.len(), Capability::ALL.len(), "{preset:?}");

        let wanted = preset.policy().normalized().unwrap();
        let mut rebuilt = PermissionPolicy::new(wanted.posture, wanted.sandbox);
        for &(capability, default) in &capabilities {
            let served_effect = effect(&effects[capability.as_str()]);
            if served_effect != default {
                rebuilt
                    .rules
                    .push(Rule::new(capability, served_effect, None));
            }
        }
        for rule in served["pattern_rules"].as_array().unwrap() {
            let rule: Rule = serde_json::from_value(rule.clone()).unwrap();
            assert!(rule.pattern.is_some(), "{preset:?}: {rule:?}");
            rebuilt.rules.push(rule);
        }
        assert_eq!(rebuilt.normalized().unwrap(), wanted, "{preset:?}");
    }
}
