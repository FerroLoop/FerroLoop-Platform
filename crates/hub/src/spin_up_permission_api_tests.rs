//! `POST /api/v1/sessions/spin-up` with a permission preset or policy (#667, review of #683):
//! who may choose a permission that widens past the catalog's unconfirmed presets, unknown
//! fields, and the Hub's cached catalog as the source of `permission_preset`.

use fl_core::permissions::{LaunchPermission, Posture};
use fl_core::pr_policy::ReviewerApps;
use fl_core::vendor_adapter::PermissionPreset;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::lifecycle;
use crate::{HttpRequest, HttpResponse, HubServerConfig, HubState, handle_http_request};

const OWNER: &str = "owner-tok-secret";
const PEER: &str = "peer-tok-secret";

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

/// Installs the real catalog adapters on this thread (the HTTP handler runs on it); drop
/// removes them.
struct Catalogs;

impl Catalogs {
    fn install() -> Self {
        crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| {
            *slot.borrow_mut() = Some(fl_vendor_adapter_compat::default_catalog_registry())
        });
        Self
    }
}

impl Drop for Catalogs {
    fn drop(&mut self) {
        crate::vendors_api::TEST_CATALOG_REGISTRY.with(|slot| *slot.borrow_mut() = None);
    }
}

fn spin_up(state: &HubState, token: &str, body: &Value) -> HttpResponse {
    let req = HttpRequest::new("POST", "/api/v1/sessions/spin-up")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_json_body(body);
    handle_http_request(state, &req)
}

fn error_of(resp: &HttpResponse) -> String {
    serde_json::from_slice::<Value>(&resp.body).unwrap_or(Value::Null)["error"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn body(persona: &str, vendor: &str) -> Value {
    json!({ "persona": persona, "project": "FerroLoop", "role": "assistant", "vendor": vendor })
}

fn with(mut body: Value, key: &str, value: Value) -> Value {
    body[key] = value;
    body
}

fn hosted_records(state: &HubState) -> Vec<lifecycle::HostedSessionRecord> {
    lifecycle::list_hosted_sessions(&*state.open_store().unwrap()).unwrap()
}

fn stored_permission(state: &HubState, session_id: &str) -> Option<LaunchPermission> {
    hosted_records(state)
        .into_iter()
        .find(|r| r.session_id == session_id)
        .unwrap_or_else(|| panic!("no record `{session_id}`"))
        .launch_permission
}

fn presets(vendor: &str) -> Vec<PermissionPreset> {
    crate::vendors_api::built_in_catalog(vendor)
        .map(|c| c.permission_presets)
        .unwrap_or_default()
}

fn policy(posture: &str, sandbox: &str, unenforced: &str) -> Value {
    json!({
        "schema_version": 1, "posture": posture, "sandbox": sandbox,
        "unenforced_defaults": unenforced,
    })
}

/// The Lead ruling on the #683 review: a Peer needs Owner authority (403, the context window's
/// mechanism) for `confirm_permission_preset`, a preset whose catalog entry needs confirmation,
/// a policy with posture `bypass`, sandbox `off` or `unenforced_defaults: acknowledge`, or a
/// plain `posture: bypass` (#684). Nothing is recorded. The Owner launches each of them.
#[test]
fn a_peer_needs_the_owner_for_a_permission_past_the_unconfirmed_presets() {
    let _catalogs = Catalogs::install();
    let full = presets("claude")
        .into_iter()
        .find(|p| p.requires_confirmation)
        .expect("claude offers a preset that needs confirmation");
    let workspace = presets("claude")
        .into_iter()
        .find(|p| !p.requires_confirmation)
        .unwrap();
    let cases: Vec<(&str, Value, u16)> = vec![
        (
            "confirmed full access",
            with(
                with(body("ada", "claude"), "permission_preset", json!(full.id)),
                "confirm_permission_preset",
                json!(true),
            ),
            200,
        ),
        // The Owner must still confirm it (400); the Peer may not choose it at all.
        (
            "unconfirmed full access",
            with(body("ada", "claude"), "permission_preset", json!(full.id)),
            400,
        ),
        (
            "confirmation of an unconfirmed preset",
            with(
                with(
                    body("ada", "claude"),
                    "permission_preset",
                    json!(workspace.id),
                ),
                "confirm_permission_preset",
                json!(true),
            ),
            200,
        ),
        (
            "policy bypass",
            with(
                body("ada", "claude"),
                "permission_policy",
                policy("bypass", "vendor-default", "refuse"),
            ),
            200,
        ),
        (
            "policy sandbox off",
            with(
                body("ada", "claude"),
                "permission_policy",
                policy("accept-edits", "off", "refuse"),
            ),
            200,
        ),
        // What the review launched: Codex `-s danger-full-access` under accept-edits.
        (
            "codex policy sandbox off",
            with(
                body("ada", "codex"),
                "permission_policy",
                policy("accept-edits", "off", "acknowledge"),
            ),
            200,
        ),
        (
            "muse policy sandbox off",
            with(
                body("ada", "muse"),
                "permission_policy",
                policy("auto", "off", "acknowledge"),
            ),
            200,
        ),
        (
            "policy acknowledge",
            with(
                body("ada", "claude"),
                "permission_policy",
                policy("accept-edits", "vendor-default", "acknowledge"),
            ),
            200,
        ),
        // A posture alone, with no preset or policy (#684).
        (
            "plain posture bypass",
            with(body("ada", "claude"), "posture", json!("bypass")),
            200,
        ),
    ];
    for (what, request, owner_status) in cases {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let resp = spin_up(&state, PEER, &request);
        assert_eq!(resp.status, 403, "{what}: {}", error_of(&resp));
        assert!(
            error_of(&resp).starts_with("only Owner authority may choose"),
            "{what}: {}",
            error_of(&resp)
        );
        assert!(hosted_records(&state).is_empty(), "{what}");

        let resp = spin_up(&state, OWNER, &request);
        assert_eq!(resp.status, owner_status, "{what}: {}", error_of(&resp));
    }
}

/// A Peer keeps every catalog preset that needs no confirmation, including the Codex and Muse
/// workspace presets that acknowledge unenforced defaults through their catalog entry, the
/// adapter-tailored presets of Codex and Antigravity (resolved from the catalog like any other),
/// and a policy with none of the gated choices.
#[test]
fn a_peer_launches_the_unconfirmed_presets_and_a_plain_policy() {
    let _catalogs = Catalogs::install();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut launched = 0;
    let mut acknowledged = Vec::new();
    let mut ids = Vec::new();
    for vendor in ["claude", "codex", "muse", "antigravity"] {
        for (i, preset) in presets(vendor)
            .into_iter()
            .filter(|p| !p.requires_confirmation)
            .enumerate()
        {
            let persona = format!("{vendor}-p{i}");
            let request = with(
                body(&persona, vendor),
                "permission_preset",
                json!(preset.id),
            );
            let resp = spin_up(&state, PEER, &request);
            assert_eq!(
                resp.status,
                200,
                "{vendor} {}: {}",
                preset.id,
                error_of(&resp)
            );
            assert_eq!(
                stored_permission(&state, &format!("{vendor}:{persona}")),
                Some(LaunchPermission::from_preset(&preset, None)),
                "{vendor} {}",
                preset.id
            );
            if preset.unenforced_defaults == fl_core::permissions::UnenforcedDefaults::Acknowledge {
                acknowledged.push(format!("{vendor} {}", preset.id));
            }
            ids.push(preset.id.clone());
            launched += 1;
        }
    }
    assert!(launched >= 6, "only {launched} presets");
    for tailored in [
        "codex-accept-edits",
        "codex-ask-for-approval",
        "codex-approve-for-me",
        "antigravity-plan-first",
        "antigravity-accept-edits",
    ] {
        assert!(ids.iter().any(|id| id == tailored), "{tailored}: {ids:?}");
    }
    for vendor in ["codex", "muse"] {
        assert!(
            acknowledged.iter().any(|a| a.starts_with(vendor)),
            "no {vendor} preset acknowledges: {acknowledged:?}"
        );
    }

    let plain = with(
        body("plain", "claude"),
        "permission_policy",
        policy("accept-edits", "vendor-default", "refuse"),
    );
    let resp = spin_up(&state, PEER, &plain);
    assert_eq!(resp.status, 200, "{}", error_of(&resp));
    assert_eq!(
        stored_permission(&state, "claude:plain").map(|p| p.posture()),
        Some(Posture::AcceptEdits)
    );
}

/// A plain `posture: bypass` from a Peer is refused by name, before anything starts (#684); the
/// Owner's launches and is recorded with it. Every other plain posture stays open to a Peer.
#[test]
fn a_peer_needs_the_owner_for_a_plain_bypass_posture_only() {
    let _catalogs = Catalogs::install();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let bypass = with(body("ada", "claude"), "posture", json!("bypass"));
    let mut frames = state.subscribe();
    let resp = spin_up(&state, PEER, &bypass);
    assert_eq!(resp.status, 403, "{}", error_of(&resp));
    assert_eq!(
        error_of(&resp),
        "only Owner authority may choose a plain `posture: bypass`"
    );
    // Under `cfg(test)` no spin-up spawns a process; the record and the broadcast are what a
    // launch would leave.
    assert!(hosted_records(&state).is_empty());
    assert!(
        frames.try_recv().is_err(),
        "a refused spin-up broadcasts nothing"
    );

    let resp = spin_up(&state, OWNER, &bypass);
    assert_eq!(resp.status, 200, "{}", error_of(&resp));
    let records = hosted_records(&state);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].posture, Posture::Bypass);
    assert_eq!(records[0].launch_permission, None);

    for (i, posture) in ["ask", "accept-edits", "auto", "plan"]
        .into_iter()
        .enumerate()
    {
        let persona = format!("peer-{i}");
        let request = with(body(&persona, "claude"), "posture", json!(posture));
        let resp = spin_up(&state, PEER, &request);
        assert_eq!(resp.status, 200, "{posture}: {}", error_of(&resp));
        let record = hosted_records(&state)
            .into_iter()
            .find(|r| r.persona == persona)
            .unwrap_or_else(|| panic!("{posture}: no record"));
        assert_eq!(
            serde_json::to_value(record.posture).unwrap(),
            json!(posture)
        );
    }
}

/// `SpinUpRequest` refuses unknown fields: a misspelled permission field is a 400, not a launch
/// with the posture alone, and the Hub-internal `launch_permission` cannot be sent. FerroDeck's
/// payload, with the three worktree keys it sends (#682), is accepted.
#[test]
fn unknown_spin_up_fields_are_refused_and_the_ferrodeck_payload_is_accepted() {
    let _catalogs = Catalogs::install();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    for key in [
        "permision_preset",
        "permission_presets",
        "launch_permission",
    ] {
        let value = if key == "launch_permission" {
            json!({"kind": "axes", "posture": "bypass"})
        } else {
            json!("workspace")
        };
        let resp = spin_up(&state, OWNER, &with(body("ada", "claude"), key, value));
        assert_eq!(resp.status, 400, "{key}: {}", error_of(&resp));
        assert!(
            error_of(&resp).contains("unknown field"),
            "{key}: {}",
            error_of(&resp)
        );
    }
    assert!(hosted_records(&state).is_empty());

    // What `SpinUpAgentModal` sends with the worktree and permission controls touched.
    let ferrodeck = json!({
        "persona": "ada", "project": "ferroloop", "role": "assistant", "vendor": "claude",
        "model": "claude-opus-5-5", "posture": "accept-edits", "node_id": "local",
        "hosted": true, "worktree_policy": "create", "allocated_port": 4123,
        "allocated_vite_port": 5123,
        "permission_policy": {
            "schema_version": 1, "posture": "accept-edits", "sandbox": "vendor-default",
            "require_fs_enforcement": false, "unenforced_defaults": "refuse", "rules": []
        }
    });
    for token in [OWNER, PEER] {
        let tmp = TempDir::new().unwrap();
        let state = hub(&tmp);
        let resp = spin_up(&state, token, &ferrodeck);
        assert_eq!(resp.status, 200, "{}", error_of(&resp));
    }
}

/// The spin-up resolves `permission_preset` from the Hub's cached catalog answer
/// (`lifecycle_env`), the one `GET /api/v1/vendors/{id}/catalog` serves, before the built-in
/// catalog: a preset only the cache offers launches, and a cached entry that needs confirmation
/// is gated even where the built-in one is not.
#[test]
fn the_cached_catalog_resolves_the_preset() {
    let _catalogs = Catalogs::install();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let mut catalog = crate::vendors_api::built_in_catalog("claude").unwrap();
    let built_in = catalog
        .permission_presets
        .iter()
        .find(|p| !p.requires_confirmation)
        .cloned()
        .unwrap();
    let cached_only = PermissionPreset {
        id: "cache-only".into(),
        label: "Only in the cache".into(),
        description: None,
        posture: Posture::Plan,
        sandbox: fl_core::permissions::SandboxChoice::VendorDefault,
        auto_approval: None,
        rules: None,
        unenforced_defaults: fl_core::permissions::UnenforcedDefaults::Refuse,
        requires_confirmation: false,
        is_default: false,
    };
    assert!(presets("claude").iter().all(|p| p.id != cached_only.id));
    catalog.permission_presets.push(cached_only.clone());
    for preset in &mut catalog.permission_presets {
        if preset.id == built_in.id {
            preset.requires_confirmation = true;
        }
    }
    state
        .vendor_catalogs
        .seed("claude", catalog, crate::vendors_api::At::now());

    let resp = spin_up(
        &state,
        PEER,
        &with(
            body("ada", "claude"),
            "permission_preset",
            json!("cache-only"),
        ),
    );
    assert_eq!(resp.status, 200, "{}", error_of(&resp));
    assert_eq!(
        stored_permission(&state, "claude:ada"),
        Some(LaunchPermission::from_preset(&cached_only, None))
    );

    let changed = with(
        body("bea", "claude"),
        "permission_preset",
        json!(built_in.id),
    );
    let resp = spin_up(&state, PEER, &changed);
    assert_eq!(resp.status, 403, "{}", error_of(&resp));
    let resp = spin_up(&state, OWNER, &changed);
    assert_eq!(resp.status, 400, "{}", error_of(&resp));
    assert!(
        error_of(&resp).contains("needs confirmation"),
        "{}",
        error_of(&resp)
    );
}
