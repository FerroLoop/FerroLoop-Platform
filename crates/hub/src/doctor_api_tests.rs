//! `GET /api/v1/doctor`: Owner only, stable check IDs, the contract FerroDeck reads, and
//! nothing written.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use fl_core::doctor::ids::{VENDOR_UPDATE_POLICY, VENDOR_VERSION_DRIFT};
use fl_core::pr_policy::ReviewerApps;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{HttpRequest, HubServerConfig, HubState, handle_http_request};

const OWNER: &str = "owner-tok-secret";
const PEER: &str = "peer-tok-secret";
const IDS: [&str; 7] = [
    "G7.release-identity",
    "G7.receipt-integrity",
    "G7.path-ownership",
    "G7.store-health",
    "G7.vault-perms",
    "G7.code-ui-agree",
    "G7.unit-order",
];

/// The environment variables the doctor consults. A developer's real vault, install root or
/// store selection must never reach a test.
const DOCTOR_ENV: [&str; 8] = [
    "FL_INSTALL_ROOT",
    "FL_VAULT_PATH",
    "FL_VAULT_KEY_PATH",
    "FL_VAULT_MASTER_KEY",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "FL_STORE_BACKEND",
    "FL_DB",
];

/// Holds the lock that serialises these tests and removes [`DOCTOR_ENV`] until dropped, then
/// puts the values back.
struct CleanEnv {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

fn clean_env() -> CleanEnv {
    let lock = crate::SECRET_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let saved = DOCTOR_ENV
        .iter()
        .map(|k| (*k, std::env::var_os(k)))
        .collect();
    for k in DOCTOR_ENV {
        // SAFETY: every test that reads or sets these variables holds SECRET_ENV_LOCK.
        unsafe { std::env::remove_var(k) };
    }
    CleanEnv { saved, _lock: lock }
}

impl Drop for CleanEnv {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            // SAFETY: still holding SECRET_ENV_LOCK.
            unsafe {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

fn hub(tmp: &TempDir, with_ui: bool) -> HubState {
    crate::tests::private_workspace(tmp);
    let ui = tmp.path().join("ui");
    fs::create_dir_all(&ui).unwrap();
    HubState::new(HubServerConfig {
        listen: "127.0.0.1:0".into(),
        store_path: tmp.path().join("store.redb"),
        repo_root: tmp.path().to_path_buf(),
        ui_dir: with_ui.then_some(ui),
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

fn request(state: &HubState, method: &str, token: Option<&str>) -> (u16, Value) {
    let mut req = HttpRequest::new(method, "/api/v1/doctor");
    if let Some(t) = token {
        req = req.with_header("Authorization", format!("Bearer {t}"));
    }
    let resp = handle_http_request(state, &req);
    (resp.status, resp.json_value().unwrap_or(Value::Null))
}

fn get(state: &HubState, token: Option<&str>) -> (u16, Value) {
    request(state, "GET", token)
}

fn check_status<'a>(v: &'a Value, id: &str) -> &'a str {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["status"]
        .as_str()
        .unwrap()
}

fn detail<'a>(v: &'a Value, id: &str) -> &'a str {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["detail"]
        .as_str()
        .unwrap()
}

fn snapshot(dir: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let content = if meta.is_file() {
                format!("{:?}", fs::read(&p).unwrap())
            } else {
                String::new()
            };
            out.insert(
                p.strip_prefix(base).unwrap().display().to_string(),
                format!(
                    "{:o} {} {:?} {content}",
                    meta.permissions().mode(),
                    meta.len(),
                    meta.modified().unwrap()
                ),
            );
            if meta.is_dir() {
                walk(base, &p, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn only_the_owner_may_read_the_doctor() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, true);
    assert_eq!(get(&state, Some(OWNER)).0, 200);
    let (status, body) = get(&state, Some(PEER));
    assert_eq!(status, 403);
    assert_eq!(body["error"], "owner authority required");
    assert!(
        body.get("checks").is_none(),
        "a peer learned something: {body}"
    );
    assert_eq!(get(&state, None).0, 401);
    assert_eq!(get(&state, Some("wrong-token")).0, 401);
    // Only GET is served.
    for method in ["POST", "PUT", "DELETE"] {
        let (status, _) = request(&state, method, Some(OWNER));
        assert_ne!(status, 200, "{method}");
    }
}

#[test]
fn the_body_is_the_check_ids_in_order_in_the_shape_ferrodeck_reads() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let (status, v) = get(&hub(&tmp, false), Some(OWNER));
    assert_eq!(status, 200, "{v}");
    let ids: Vec<&str> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            IDS.as_slice(),
            &[VENDOR_VERSION_DRIFT, VENDOR_UPDATE_POLICY]
        ]
        .concat()
    );
    let allowed = ["pass", "warn", "fail", "not-installed", "unsupported"];
    for c in v["checks"].as_array().unwrap() {
        let mut keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["detail", "id", "status", "title"]);
        assert!(allowed.contains(&c["status"].as_str().unwrap()), "{c}");
    }
    assert_eq!(v["schema_version"], 1);
    assert!(allowed.contains(&v["overall"].as_str().unwrap()));
    assert_ne!(v["overall"], "pass", "an empty hub is not healthy");
    for key in ["pass", "warn", "fail", "not_installed", "unsupported"] {
        assert!(v["summary"][key].is_u64(), "summary.{key}: {v}");
    }
    // Nothing is installed here: unmanaged, not healthy.
    assert_eq!(check_status(&v, "G7.receipt-integrity"), "not-installed");
    assert_eq!(
        detail(&v, "G7.receipt-integrity"),
        "unmanaged (no install receipt)"
    );
    assert_eq!(check_status(&v, "G7.store-health"), "not-installed");
    assert_eq!(check_status(&v, "G7.vault-perms"), "not-installed");
    assert_eq!(check_status(&v, "G7.code-ui-agree"), "not-installed");
}

#[test]
fn it_writes_nothing_and_is_deterministic() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, true);
    // A store, a vault and a UI bundle for it to look at.
    drop(fl_store::FerroStore::open(tmp.path().join("store.fls")).unwrap());
    let vault = tmp.path().join(".local/share/fl/vault.enc");
    fs::create_dir_all(vault.parent().unwrap()).unwrap();
    fs::write(&vault, "SENTINEL-VAULT").unwrap();
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o600)).unwrap();
    let before = snapshot(tmp.path());
    let (_, a) = get(&state, Some(OWNER));
    let (_, b) = get(&state, Some(OWNER));
    assert_eq!(snapshot(tmp.path()), before, "the doctor wrote something");
    assert_eq!(a, b);
    let text = a.to_string();
    for needle in ["SENTINEL", OWNER, PEER] {
        assert!(!text.contains(needle), "{needle} leaked: {text}");
    }
}

#[test]
fn the_store_the_vault_and_the_ui_are_judged_from_the_hubs_own_context() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, true);
    // A healthy FerroStore at the configured path (`store.redb` is `store.fls` under ferro).
    drop(fl_store::FerroStore::open(tmp.path().join("store.fls")).unwrap());
    // A vault anyone may read.
    let vault = tmp.path().join(".local/share/fl/vault.enc");
    fs::create_dir_all(vault.parent().unwrap()).unwrap();
    fs::write(&vault, "x").unwrap();
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).unwrap();
    // A UI bundle from another commit.
    fs::write(
        tmp.path().join("ui/build-info.json"),
        json!({"commit": "fedcba9876543210fedcba9876543210fedcba98"}).to_string(),
    )
    .unwrap();
    let (_, v) = get(&state, Some(OWNER));
    assert_eq!(
        check_status(&v, "G7.store-health"),
        "pass",
        "{}",
        detail(&v, "G7.store-health")
    );
    assert_eq!(check_status(&v, "G7.vault-perms"), "fail");
    assert!(detail(&v, "G7.vault-perms").contains("0644"));
    let hub_known = crate::version_api::build_info().commit_known();
    assert_eq!(
        check_status(&v, "G7.code-ui-agree"),
        if hub_known { "fail" } else { "unsupported" }
    );
    assert_eq!(v["overall"], "fail");
}

#[test]
fn a_store_held_by_a_writer_is_a_warning_and_the_request_does_not_wait_long() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let mut state = hub(&tmp, false);
    state.store_backend = Some(fl_store::BackendKind::Redb);
    let _writer = fl_store::RedbStore::open(&tmp.path().join("store.redb")).unwrap();
    let t = std::time::Instant::now();
    let (status_code, v) = get(&state, Some(OWNER));
    assert_eq!(status_code, 200);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(3),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(
        check_status(&v, "G7.store-health"),
        "warn",
        "{}",
        detail(&v, "G7.store-health")
    );
    assert!(detail(&v, "G7.store-health").contains("held by a writer"));
    // The hub's own store lock was not taken: another request could have run.
    assert!(state.store_lock.try_lock().is_ok());
}

#[test]
fn a_corrupt_receipt_in_the_hubs_home_fails() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, false);
    let prefix = tmp.path().join(".local/share/fl");
    fs::create_dir_all(&prefix).unwrap();
    fs::write(prefix.join("receipt.json"), "{").unwrap();
    let (_, v) = get(&state, Some(OWNER));
    assert_eq!(check_status(&v, "G7.receipt-integrity"), "fail");
    assert_eq!(check_status(&v, "G7.path-ownership"), "unsupported");
    assert_eq!(v["overall"], "fail");
}

#[test]
fn a_store_the_hub_itself_holds_open_is_verified_at_once() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, false);
    // The hub's real case: its own guard holds the store (and `store_lock`) while the doctor
    // runs. The check takes neither, so it neither waits nor deadlocks.
    let guard = state.open_store().unwrap();
    let before = snapshot(tmp.path());
    let t = std::time::Instant::now();
    let (code, v) = get(&state, Some(OWNER));
    assert_eq!(code, 200, "{v}");
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(
        check_status(&v, "G7.store-health"),
        "pass",
        "{}",
        detail(&v, "G7.store-health")
    );
    assert_eq!(
        snapshot(tmp.path()),
        before,
        "the doctor changed the store directory"
    );
    drop(guard);
}

#[test]
fn everything_is_resolved_under_the_test_home() {
    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, true);
    drop(fl_store::FerroStore::open(tmp.path().join("store.fls")).unwrap());
    for rel in [".local/share/fl/vault.enc", ".config/fl/vault.key"] {
        let p = tmp.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(p.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (_, v) = get(&state, Some(OWNER));
    let home = tmp.path().to_str().unwrap();
    assert!(
        detail(&v, "G7.vault-perms").contains("owner matches"),
        "{v}"
    );
    let mut seen = 0;
    for c in v["checks"].as_array().unwrap() {
        for word in c["detail"]
            .as_str()
            .unwrap()
            .split(|ch: char| ch.is_whitespace() || ch == ';' || ch == ',' || ch == ':')
        {
            if word.starts_with('/') {
                seen += 1;
                assert!(
                    word.starts_with(home),
                    "{} names {word}, outside {home}",
                    c["id"]
                );
            }
        }
    }
    assert!(seen >= 1, "the store path must appear: {v}");
    // No path the real environment could have supplied.
    let text = v.to_string();
    if let Some(real) = std::env::var_os("HOME").and_then(|h| h.into_string().ok())
        && !home.starts_with(&real)
    {
        assert!(!text.contains(&real), "{real} leaked into {text}");
    }
}

#[test]
fn prompt_queue_doctor_observes_only_owner_safe_metadata() {
    use std::time::Duration;

    let _env = clean_env();
    let tmp = TempDir::new().unwrap();
    let state = hub(&tmp, false);
    let probe = |token: Option<&str>| {
        let mut req = HttpRequest::new("GET", "/api/v1/doctor/prompt-queue");
        if let Some(token) = token {
            req = req.with_header("Authorization", format!("Bearer {token}"));
        }
        handle_http_request(&state, &req)
    };
    assert_eq!(probe(None).status, 401);
    assert_eq!(probe(Some(PEER)).status, 403);
    let read = || {
        let response = probe(Some(OWNER));
        assert_eq!(response.status, 200);
        assert!(response.headers.iter().any(|(key, value)| {
            key.eq_ignore_ascii_case("cache-control") && value == "no-store"
        }));
        response.json_value().unwrap()
    };

    let native = "10000000-0000-4000-8000-000000000001";
    let enqueue = |key| {
        state
            .enqueue_session_prompt(
                key,
                None,
                "PROMPT-SENTINEL".into(),
                "BODY-SENTINEL".into(),
                OWNER.into(),
                vec![],
            )
            .0
    };
    let alias = format!("codex-{native}");
    let archive = enqueue(&alias);
    let (_, claim) = state
        .claim_queued_for_dispatch(&alias, &alias, &archive.id, false)
        .unwrap();
    state.hold_refused_queued_prompt(
        &alias,
        &archive.id,
        "REFUSAL-SENTINEL".into(),
        None,
        None,
        Some(fl_wire::CodexThreadUnavailable::Archived),
    );
    claim.finish();

    let unloaded = enqueue("unloaded-target");
    let (_, claim) = state
        .claim_queued_for_dispatch("unloaded-target", "unloaded-target", &unloaded.id, false)
        .unwrap();
    state.hold_refused_queued_prompt(
        "unloaded-target",
        &unloaded.id,
        "REFUSAL-SENTINEL".into(),
        None,
        None,
        Some(fl_wire::CodexThreadUnavailable::Unloaded),
    );
    claim.finish();

    let uncertain = enqueue("queued-uncertain");
    let (_, claim) = state
        .claim_queued_for_dispatch("queued-uncertain", "queued-uncertain", &uncertain.id, false)
        .unwrap();
    state.finish_unconfirmed_queued_prompt(
        "queued-uncertain",
        &uncertain.id,
        "TRANSPORT-SENTINEL".into(),
    );
    claim.finish();
    state
        .prompt_queues
        .lock()
        .unwrap()
        .queues
        .get_mut("queued-uncertain")
        .unwrap()[0]
        .unconfirmed_since = std::time::Instant::now().checked_sub(Duration::from_secs(300));
    // The queued flight already has its origin before any alias association.
    state.mark_claude_delivery_unconfirmed("queued-uncertain", crate::UnconfirmedOrigin::Queued);
    let pending = enqueue("waiting");
    state.mark_codex_dispatch_unconfirmed("direct-uncertain", crate::UnconfirmedOrigin::Direct);
    state.mark_claude_delivery_unconfirmed("claude-uncertain", crate::UnconfirmedOrigin::Direct);
    state.mark_session_in_flight_from_observation("completion-unknown", None);
    assert!(state.session_in_flight_unconfirmed("completion-unknown"));

    let files_before = snapshot(tmp.path());
    let before = state.session_queue("waiting");
    let _delivery = crate::api::stub_queued_delivery_success();
    crate::api::reset_queued_delivery_calls();
    let ((body, second), costs) = crate::discovery::cost_counters::measure(|| (read(), read()));
    assert_eq!(costs, crate::discovery::cost_counters::Costs::default());
    assert_eq!(crate::api::queued_delivery_calls(), 0);
    assert_eq!(state.session_queue("waiting"), before);
    assert_eq!(snapshot(tmp.path()), files_before);
    assert_eq!(body["queue_epoch"], second["queue_epoch"]);
    let queue = body["queue"].as_array().unwrap();
    let item = |id: &str| queue.iter().find(|item| item["id"] == id).unwrap();
    assert!(body["native_claim_refusals"].is_null());
    assert_eq!(body["legacy_registration_refusals"], json!([]));
    assert_eq!(body["refusal_history"], "complete");
    assert_eq!(item(&archive.id)["intended_codex_thread_id"], native);
    assert!(item(&unloaded.id)["intended_codex_thread_id"].is_null());
    assert_eq!(item(&archive.id)["codex_thread_unavailable"], "archived");
    assert_eq!(item(&unloaded.id)["codex_thread_unavailable"], "unloaded");
    assert_eq!(item(&uncertain.id)["state"], "unconfirmed");
    assert!(item(&uncertain.id)["unconfirmed_age_ms"].as_u64().unwrap() >= 300_000);
    assert_eq!(item(&pending.id)["state"], "pending");
    assert!(item(&pending.id)["codex_thread_unavailable"].is_null());
    assert!(item(&pending.id)["unconfirmed_age_ms"].is_null());
    let mut direct: Vec<_> = body["unconfirmed_dispatches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dispatch| dispatch["session_id"].as_str().unwrap())
        .collect();
    direct.sort_unstable();
    assert_eq!(direct, ["claude-uncertain", "direct-uncertain"]);
    let answer = body.to_string();
    for value in ["SENTINEL", OWNER, tmp.path().to_str().unwrap()] {
        assert!(!answer.contains(value), "{answer}");
    }

    // Interrupting the guard after queue finish must not manufacture a direct flight.
    let interrupted = enqueue("interrupted");
    let (_, guard) = state
        .claim_queued_for_dispatch("interrupted", "interrupted", &interrupted.id, false)
        .unwrap();
    state.finish_unconfirmed_queued_prompt("interrupted", &interrupted.id, "unknown".into());
    drop(guard);
    assert_eq!(
        read()["unconfirmed_dispatches"].as_array().unwrap().len(),
        2
    );

    // A queued mark can retain an earlier direct flight, even after alias association.
    state.mark_codex_dispatch_unconfirmed("retained", crate::UnconfirmedOrigin::Direct);
    state.mark_claude_delivery_unconfirmed("retained", crate::UnconfirmedOrigin::Queued);
    state.associate_unconfirmed_queue("retained", "queued-uncertain", &uncertain.id);
    let primary = state.route_files().primary();
    fs::create_dir_all(primary.parent().unwrap()).unwrap();
    fs::write(primary, "{truncated").unwrap();
    let degraded = read();
    assert_eq!(degraded["refusal_history"], "unavailable");
    assert_eq!(degraded["queue"].as_array().unwrap().len(), queue.len() + 1);
    assert!(
        degraded["unconfirmed_dispatches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flight| flight["session_id"] == "retained")
    );
}

#[test]
fn prompt_queue_reads_bounded_recorded_refusals_from_each_checked_sidecar() {
    let tmp = TempDir::new().unwrap();
    let primary = tmp.path().join("primary.json");
    let fallback = tmp.path().join("fallback.json");
    let now = fl_exec::stamp::now();
    let digest = "a".repeat(64);
    let legacy = json!({
        "at": now, "persona": "legacy", "reason": "hosted_identity_mismatch",
        "outcome": "refused", "challenger_adapter": "codex", "replace": false,
    });
    let typed = json!({
        "at": now, "persona": "historical", "reason": "thread_claim_conflict",
        "outcome": "refused", "challenger_adapter": "codex", "replace": false,
        "thread_claim": {"owner": "alpha", "adapter": "codex", "identity_digest": digest,
            "source": "route_sidecar"},
    });
    let mut invalid = typed.clone();
    invalid["thread_claim"]["identity_digest"] = json!("DIGEST-SENTINEL");
    let mut unverified = typed.clone();
    unverified.as_object_mut().unwrap().remove("thread_claim");
    let save = |path: &Path, diagnostics: Value| {
        let table = json!({"entries": {}, "registration_diagnostics": diagnostics});
        fs::write(path, serde_json::to_vec(&table).unwrap()).unwrap();
    };
    let observe = || {
        serde_json::to_value(super::observe_recorded_refusals(&primary, Some(&fallback))).unwrap()
    };

    assert_eq!(observe()["refusal_history"], "complete");
    fs::write(&fallback, r#"{"entries":{}}"#).unwrap();
    assert_eq!(observe()["refusal_history"], "complete");
    save(&fallback, json!([legacy, invalid, unverified]));
    let legacy_only = observe();
    assert!(legacy_only["native_claim_refusals"].is_null());
    let legacy_history = json!([{
        "challenger": "legacy", "adapter": "codex", "reason": "hosted_identity_mismatch",
        "last_seen_at": now,
    }]);
    assert_eq!(legacy_only["legacy_registration_refusals"], legacy_history);

    save(&fallback, json!([legacy, typed]));
    save(&primary, json!([legacy, typed]));
    let expected_history = json!([{
        "challenger": "historical", "owner": "alpha", "adapter": "codex",
        "identity_digest": digest, "last_seen_at": now,
    }]);
    let expect_history = |status: &str| {
        let result = observe();
        assert_eq!(result["refusal_history"], status);
        assert_eq!(result["native_claim_refusals"], expected_history);
        assert_eq!(result["legacy_registration_refusals"], legacy_history);
    };
    expect_history("complete");

    // A valid record in one source survives a malformed or oversized second source.
    fs::write(&primary, "{truncated").unwrap();
    expect_history("partial");
    fs::File::create(&primary)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    expect_history("partial");

    // Valid-looking refusal data in a malformed route snapshot is ignored.
    let invalid_source = json!({"entries": false, "registration_diagnostics": [typed]});
    fs::write(&primary, serde_json::to_vec(&invalid_source).unwrap()).unwrap();
    fs::remove_file(&fallback).unwrap();
    assert_eq!(observe()["refusal_history"], "unavailable");
    fs::create_dir(&fallback).unwrap();
    let neither = observe();
    assert_eq!(neither["refusal_history"], "unavailable");
    assert!(neither["native_claim_refusals"].is_null());
    assert_eq!(neither["legacy_registration_refusals"], json!([]));
}
