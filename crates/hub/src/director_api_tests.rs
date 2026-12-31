//! `/api/v1/director-model/*`: the Owner-only Director setting and parent links.

use fl_core::agent::AreaRecord;
use fl_core::at::At;
use fl_core::authority::pr_target::REPOSITORY_BINDINGS_SLUG;
use fl_core::authority::{
    AUTHORITY_AUDIT_PREFIX, AuthorityAudit, DIRECTOR_SETTING_SLUG, DirectorModel,
    read_director_setting,
};
use fl_core::pr_policy::ReviewerApps;
use fl_core::state::{StateConcern, StatePayload, StateScope};
use fl_core::store::{AgentRegistry, StateStore};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::director_api::{PARENT, SETTING};
use crate::{HttpRequest, HubServerConfig, HubState, handle_http_request};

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

fn call(
    state: &HubState,
    method: &str,
    path: &str,
    token: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut req = HttpRequest::new(method, path)
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("X-Fl-Agent", "ferris");
    if let Some(b) = body {
        req = req.with_json_body(b);
    }
    let resp = handle_http_request(state, &req);
    (resp.status, resp.json_value().unwrap_or(Value::Null))
}

fn post(state: &HubState, path: &str, token: &str, body: Value) -> (u16, Value) {
    call(state, "POST", path, token, Some(&body))
}

#[test]
fn owner_git_registry_import_refuses_peer_and_caller_supplied_trust() {
    const IMPORT: &str = "/api/v1/registry/git/import";
    let tmp = TempDir::new().unwrap();
    let state = HubState::new(HubServerConfig {
        trust_tailscale_headers: true,
        ..hub(&tmp).config
    });
    let input = json!({ "source_id": "workspace-registry" });
    assert_eq!(post(&state, IMPORT, PEER, input).0, 403);
    assert_eq!(call(&state, "GET", IMPORT, OWNER, None).0, 405);
    let tailscale = HttpRequest::new("POST", IMPORT)
        .with_header("Tailscale-User-Login", "lmcfarlin")
        .with_json_body(&json!({ "source_id": "workspace-registry" }));
    assert_eq!(handle_http_request(&state, &tailscale).status, 401);
    let cookie = HttpRequest::new("POST", IMPORT)
        .with_header("Cookie", "fl_hub_session=bogus-session-token")
        .with_json_body(&json!({ "source_id": "workspace-registry" }));
    assert_eq!(handle_http_request(&state, &cookie).status, 401);
    let invalid_bearer = HttpRequest::new("POST", IMPORT)
        .with_header("Authorization", "óóóó")
        .with_json_body(&json!({ "source_id": "workspace-registry" }));
    assert_eq!(handle_http_request(&state, &invalid_bearer).status, 401);
    let url_token = HttpRequest::new("POST", format!("{IMPORT}?token={OWNER}"))
        .with_json_body(&json!({ "source_id": "workspace-registry" }));
    assert_eq!(handle_http_request(&state, &url_token).status, 400);
    for key in [
        "endpoint",
        "branch_ref",
        "verified_tip",
        "raise_format",
        "store",
    ] {
        let mut input = json!({ "source_id": "workspace-registry" });
        input[key] = json!("caller-controlled");
        assert_eq!(post(&state, IMPORT, OWNER, input).0, 400, "{key}");
    }
    let request = HttpRequest::new("POST", format!("{IMPORT}?remote=origin"))
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_json_body(&json!({ "source_id": "workspace-registry" }));
    assert_eq!(handle_http_request(&state, &request).status, 400);
    assert!(!state.config.store_path.exists());
    assert!(!state.config.store_path.with_extension("fls").exists());
}

fn seed_areas(state: &HubState, keys: &[&str]) {
    let store = state.open_store().unwrap();
    for key in keys {
        store
            .upsert_area(
                AreaRecord::new(key, None, "test", At::from_unix_millis(1), "owner").unwrap(),
            )
            .unwrap();
    }
}

fn parent_of(state: &HubState, key: &str) -> Option<String> {
    let store = state.open_store().unwrap();
    store.get_area(key).unwrap().unwrap().parent
}

fn audits(state: &HubState) -> Vec<AuthorityAudit> {
    let store = state.open_store().unwrap();
    store
        .list_state(Some(&StateScope::Workspace), Some(StateConcern::Runtime))
        .unwrap()
        .into_iter()
        .filter(|e| e.slug.starts_with(AUTHORITY_AUDIT_PREFIX))
        .filter_map(|e| match e.payload {
            StatePayload::Runtime(rt) => serde_json::from_value(rt.value).ok(),
            _ => None,
        })
        .collect()
}

#[test]
fn a_peer_cannot_change_the_setting_or_a_parent_link() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    seed_areas(&state, &["artificial-humanity", "a", "b"]);
    let (status, body) = post(
        &state,
        SETTING,
        PEER,
        json!({ "director_model": "enabled", "workspace_node": "artificial-humanity" }),
    );
    assert_eq!(status, 403, "{body}");
    let (status, body) = post(&state, PARENT, PEER, json!({ "area": "b", "parent": "a" }));
    assert_eq!(status, 403, "{body}");
    assert_eq!(parent_of(&state, "b"), None);
    assert!(audits(&state).is_empty());
    // Anyone authenticated may read the setting: the default is off.
    let (status, body) = call(&state, "GET", SETTING, PEER, None);
    assert_eq!(status, 200);
    assert_eq!(
        body["setting"],
        json!({ "director_model": "disabled", "workspace_node": null })
    );
}

#[test]
fn the_generic_state_api_refuses_the_reserved_authority_keys() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    for token in [PEER, OWNER] {
        for slug in [
            DIRECTOR_SETTING_SLUG,
            REPOSITORY_BINDINGS_SLUG,
            "fl-authority-audit-1-0",
        ] {
            let (status, body) = post(
                &state,
                "/api/v1/state",
                token,
                json!({
                    "scope": "workspace",
                    "concern": "runtime",
                    "slug": slug,
                    "value": { "director_model": "enabled" },
                    "merge_mode": "last_writer",
                }),
            );
            assert_eq!(status, 403, "{slug}: {body}");
        }
    }
    let store = state.open_store().unwrap();
    assert_eq!(
        read_director_setting(&*store).unwrap().director_model,
        DirectorModel::Disabled
    );
}

#[test]
fn the_owner_sets_the_setting_with_an_audit_entry() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    seed_areas(&state, &["artificial-humanity", "a"]);
    let (status, body) = post(
        &state,
        SETTING,
        OWNER,
        json!({ "workspace_node": "nowhere" }),
    );
    assert_eq!(status, 400, "{body}");
    let (status, body) = post(&state, SETTING, OWNER, json!({ "director_model": "maybe" }));
    assert_eq!(status, 400, "{body}");
    let (status, body) = post(&state, SETTING, OWNER, json!({ "by": "someone" }));
    assert_eq!(status, 400, "{body}");
    let (status, body) = post(
        &state,
        SETTING,
        OWNER,
        json!({ "director_model": "enabled", "workspace_node": "artificial-humanity" }),
    );
    assert_eq!(status, 409, "{body}");
    assert!(body["error"].as_str().unwrap().contains("unavailable"));
    assert!(audits(&state).is_empty());

    let (status, body) = post(
        &state,
        SETTING,
        OWNER,
        json!({ "workspace_node": "Artificial-Humanity" }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["setting"],
        json!({ "director_model": "disabled", "workspace_node": "artificial-humanity" })
    );
    assert!(
        body["audit"]
            .as_str()
            .unwrap()
            .starts_with(AUTHORITY_AUDIT_PREFIX)
    );
    {
        let store = state.open_store().unwrap();
        let setting = read_director_setting(&*store).unwrap();
        assert!(!setting.enabled());
        let entry = store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                DIRECTOR_SETTING_SLUG,
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.by, "lmcfarlin");
    }
    // A partial body keeps the rest.
    let (status, body) = post(
        &state,
        SETTING,
        OWNER,
        json!({ "director_model": "disabled" }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["setting"]["workspace_node"], "artificial-humanity");
    let log = audits(&state);
    assert_eq!(log.len(), 2);
    assert!(
        log.iter()
            .all(|a| a.by == "lmcfarlin" && a.change == "director_setting")
    );
    assert_eq!(
        log[0].before,
        json!({ "director_model": "disabled", "workspace_node": null })
    );
    assert_eq!(log[1].before["workspace_node"], "artificial-humanity");
    let (_, body) = call(&state, "GET", SETTING, PEER, None);
    assert_eq!(body["setting"]["director_model"], "disabled");
}

#[test]
fn both_owner_write_paths_keep_the_workspace_a_root() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    seed_areas(&state, &["root", "child"]);
    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "child", "parent": "root", "raise_format": true }),
    );
    assert_eq!(status, 200, "{body}");

    let (status, body) = post(&state, SETTING, OWNER, json!({ "workspace_node": "child" }));
    assert_eq!(status, 409, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("must have no parent")
    );
    assert_eq!(audits(&state).len(), 1);

    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "child", "parent": null }),
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = post(&state, SETTING, OWNER, json!({ "workspace_node": "child" }));
    assert_eq!(status, 200, "{body}");

    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "CHILD", "parent": "root" }),
    );
    assert_eq!(status, 409, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("must have no parent")
    );
    assert_eq!(parent_of(&state, "child"), None);
    assert_eq!(audits(&state).len(), 3);

    // A project can point to the configured Workspace.
    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "root", "parent": "child" }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parent_of(&state, "root").as_deref(), Some("child"));
}

#[test]
fn the_owner_links_and_clears_parents_with_refusals_and_audits() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    seed_areas(&state, &["a", "b", "c"]);
    // The first link needs an explicit format raise.
    let (status, body) = post(&state, PARENT, OWNER, json!({ "area": "b", "parent": "a" }));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["needs_raise_format"], true);
    assert_eq!(parent_of(&state, "b"), None);

    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "b", "parent": "a", "raise_format": true }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["area"]["parent"], "a");
    assert_eq!(body["area"]["by"], "lmcfarlin");
    assert_eq!(parent_of(&state, "b").as_deref(), Some("a"));
    // The store is at format 10 now: no flag needed.
    let (status, body) = post(&state, PARENT, OWNER, json!({ "area": "c", "parent": "b" }));
    assert_eq!(status, 200, "{body}");

    for (body, want) in [
        (json!({ "area": "a", "parent": "c" }), 409),
        (json!({ "area": "a", "parent": "a" }), 409),
        (json!({ "area": "a", "parent": "missing" }), 400),
        (json!({ "area": "missing", "parent": "a" }), 404),
        (json!({ "area": "a" }), 400),
        (json!({ "area": "a", "parent": "b", "by": "x" }), 400),
    ] {
        let (status, resp) = post(&state, PARENT, OWNER, body.clone());
        assert_eq!(status, want, "{body}: {resp}");
    }
    assert_eq!(parent_of(&state, "a"), None);

    let (status, body) = post(
        &state,
        PARENT,
        OWNER,
        json!({ "area": "b", "parent": null }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(parent_of(&state, "b"), None);
    assert_eq!(parent_of(&state, "c").as_deref(), Some("b"));

    let log = audits(&state);
    let changes: Vec<(Option<&str>, &Value, &Value)> = log
        .iter()
        .map(|a| (a.area.as_deref(), &a.before, &a.after))
        .collect();
    assert_eq!(
        changes,
        vec![
            (Some("b"), &Value::Null, &json!("a")),
            (Some("c"), &Value::Null, &json!("b")),
            (Some("b"), &json!("a"), &Value::Null),
        ]
    );
    assert!(
        log.iter()
            .all(|a| a.by == "lmcfarlin" && a.change == "area_parent")
    );
}

#[test]
fn other_methods_are_refused() {
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp);
    let (status, _) = call(&state, "GET", PARENT, OWNER, None);
    assert_eq!(status, 405);
    let (status, _) = call(&state, "DELETE", SETTING, OWNER, None);
    assert_eq!(status, 405);
}

#[test]
fn authenticated_project_routes_preserve_workspace_and_audit_linked_leaf_deletion() {
    let tmp = TempDir::new().unwrap();
    let hub = hub(&tmp);
    seed_areas(&hub, &["workspace"]);
    assert_eq!(
        post(&hub, SETTING, OWNER, json!({"workspace_node": "workspace"})).0,
        200
    );

    let child = json!({"kind": "virtual", "name": "workspace/Child", "raise_format": true});
    assert_eq!(post(&hub, "/api/v1/projects", PEER, child.clone()).0, 403);
    let (status, body) = post(&hub, "/api/v1/projects", OWNER, child);
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        parent_of(&hub, "workspace-child").as_deref(),
        Some("workspace")
    );
    let linked = audits(&hub)
        .into_iter()
        .find(|entry| entry.area.as_deref() == Some("workspace-child"))
        .unwrap();
    assert_eq!(linked.by, "lmcfarlin");
    assert_eq!(linked.before, Value::Null);
    assert_eq!(linked.after, "workspace");

    for (key, credential, status) in [
        ("workspace", OWNER, 409),
        ("workspace-child", PEER, 403),
        ("workspace-child", OWNER, 200),
        ("workspace", OWNER, 409),
    ] {
        let path = format!("/api/v1/projects/{key}");
        let (actual, body) = call(&hub, "DELETE", &path, credential, Some(&json!({})));
        assert_eq!(actual, status, "{body}");
    }
    let entries = audits(&hub);
    let removed = entries
        .iter()
        .find(|entry| entry.area.as_deref() == Some("workspace-child") && entry.after.is_null())
        .unwrap();
    assert_eq!(removed.before, "workspace");
    assert_eq!(removed.by, "lmcfarlin");
    let store = hub.open_store().unwrap();
    assert!(store.get_area("workspace-child").unwrap().is_none());
    assert!(store.get_area("workspace").unwrap().is_some());
    assert_eq!(
        read_director_setting(&*store)
            .unwrap()
            .workspace_node
            .as_deref(),
        Some("workspace")
    );
}
