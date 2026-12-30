//! Request-cost tests: how many route scans, transcript reads and parses, and store reads one
//! hub request takes. They prove a costly step is skipped, not only that the answer is right.

use std::fs;
use std::path::Path;

use fl_core::ids::{RecordId, seq_iri};
use fl_core::log::{Attempt, AttemptStatus, PathsTouched};
use fl_core::pr_policy::ReviewerApps;
use fl_core::store::{Catalog, Ledger};
use serde_json::json;
use tempfile::TempDir;

use crate::discovery::RouteFiles;
use crate::discovery::cost_counters::{Costs, measure};
use crate::{HttpRequest, HttpResponse, HubServerConfig, HubState, handle_http_request};

const OWNER: &str = "Bearer owner-tok-secret";

/// A hub whose home is `tmp`: one Antigravity session for `ferris` with `turns` turns, and a
/// store with two projects and three attempts.
pub(crate) fn hub_with_ferris(tmp: &TempDir, turns: usize) -> HubState {
    crate::tests::private_workspace(tmp);
    let state = HubState::new(HubServerConfig {
        listen: "127.0.0.1:0".into(),
        store_path: tmp.path().join("store.redb"),
        repo_root: tmp.path().to_path_buf(),
        ui_dir: None,
        owner_login: "lmcfarlin".into(),
        reviewer_apps: ReviewerApps::default(),
        github: crate::github_pr::HubGithub::default(),
        owner_token: Some("owner-tok-secret".into()),
        peer_token: Some("peer-tok-secret".into()),
        trust_tailscale_headers: false,
        enable_terminal: false,
        session_ttl_secs: 3600,
        home_override: Some(tmp.path().to_path_buf()),
    });
    // Each fixture owns its transport; direct dispatch must never reach a live CLI.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin = tmp.path().join(".local/bin/agy");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, "#!/bin/sh\ncase \"$1 $2\" in\n  'agentapi send-message') printf '%s\\n' \"$4\" >> \"$0.calls\" ;;\nesac\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The prompt admission gate validates the selected primary before bare-alias
    // discovery. This fixture starts with a valid empty primary by default.
    let routes = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
    fs::create_dir_all(routes.parent().unwrap()).unwrap();
    fs::write(&routes, br#"{"entries":{}}"#).unwrap();
    write_ferris_transcript(tmp.path(), turns);
    {
        let store = state.open_store().unwrap();
        let p1 = store.add_project("one").unwrap();
        let p2 = store.add_project("two").unwrap();
        for (project, status) in [
            (&p1, AttemptStatus::Completed),
            (&p1, AttemptStatus::Refused),
            (&p2, AttemptStatus::Crashed),
        ] {
            store
                .append_attempt(Attempt {
                    id: None,
                    at: None,
                    project: project.clone(),
                    record: RecordId(seq_iri(9)),
                    adapter: "claude".into(),
                    status,
                    duration_ms: 1,
                    tokens_in: 1,
                    tokens_out: 1,
                    cost_usd_micros: 0,
                    paths_touched: PathsTouched::Counted(0),
                    output_excerpt: Some("done".into()),
                })
                .unwrap();
        }
    }
    state
}

/// A separate fixture process owns the exact conversation lock and listener.
#[cfg(target_os = "linux")]
pub(crate) struct AgyNativeFixture {
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
    pub(crate) address: String,
}

#[cfg(target_os = "linux")]
impl AgyNativeFixture {
    pub(crate) fn start(home: &Path, conversation: &str) -> Self {
        use std::process::{Command, Stdio};

        let lock =
            ferrohost_antigravity_route_evidence::control::presence_lock_path(home, conversation)
                .unwrap();
        fs::create_dir_all(lock.parent().unwrap()).unwrap();
        let executable = home.join(".local/bin/agy");
        let mut child = Command::new("/usr/bin/python3")
            .args([
                "-u",
                "-c",
                r#"
import contextlib
import fcntl
import socket
import subprocess
import sys

lock_path, conversation, executable = sys.argv[1:]
with open(lock_path, "w") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    previous_port = None
    while True:
        with contextlib.closing(socket.socket()) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            if port == previous_port:
                continue
            listener.listen()
            previous_port = port
            address = f"127.0.0.1:{port}"
            with subprocess.Popen(
                ["/bin/cat"],
                env={
                    "ANTIGRAVITY_CONVERSATION_ID": conversation,
                    "ANTIGRAVITY_LS_ADDRESS": address,
                    "ANTIGRAVITY_CSRF_TOKEN": "fixture-token",
                    "ANTIGRAVITY_AGENTAPI_EXE": executable,
                },
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
            ) as evidence:
                print(address, flush=True)
                restart = sys.stdin.readline() == "rebind\n"
                evidence.stdin.close()
        if not restart:
            break
"#,
            ])
            .arg(lock)
            .arg(conversation)
            .arg(executable)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut fixture = Self {
            child,
            output,
            address: String::new(),
        };
        fixture.read_address();
        fixture
    }

    fn read_address(&mut self) {
        use std::io::BufRead;

        self.address.clear();
        self.output.read_line(&mut self.address).unwrap();
        self.address.truncate(self.address.trim_end().len());
        assert!(self.address.starts_with("127.0.0.1:"), "{}", self.address);
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn rebind(&mut self) {
        use std::io::Write;

        let previous = self.address.clone();
        writeln!(self.child.stdin.as_mut().unwrap(), "rebind").unwrap();
        self.read_address();
        assert_ne!(
            self.address, previous,
            "the fixture must move to a different listener"
        );
    }
}

#[cfg(target_os = "linux")]
impl Drop for AgyNativeFixture {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

/// `turns` Antigravity turns for the `ferris` persona; the last one is an assistant reply.
pub(crate) fn write_ferris_transcript(home: &Path, turns: usize) {
    let logs = home
        .join(".gemini")
        .join("antigravity-cli")
        .join("brain")
        .join("conv-ferris-1")
        .join(".system_generated")
        .join("logs");
    fs::create_dir_all(&logs).unwrap();
    let mut body = String::new();
    for i in 0..turns.max(1) {
        let line = if i == 0 {
            json!({
                "step_index": 0,
                "type": "USER_INPUT",
                "content": "You will take the name of Ferris. Run cargo test.",
                "created_at": "2026-10-27T16:00:00Z"
            })
        } else {
            json!({
                "step_index": i,
                "type": "PLANNER_RESPONSE",
                "content": format!("reply {i}"),
                "created_at": "2026-10-27T16:01:00Z"
            })
        };
        body.push_str(&line.to_string());
        body.push('\n');
    }
    fs::write(logs.join("transcript.jsonl"), body).unwrap();
}

/// Synthetic passive identity without model, usage, or tail-offset evidence.
pub(crate) fn write_agy_identity(
    home: &Path,
    conversation: &str,
    persona: &str,
) -> std::path::PathBuf {
    let path = home
        .join(".gemini/antigravity-cli/brain")
        .join(conversation)
        .join(".system_generated/logs/transcript.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("{}\n", json!({"type": "USER_INPUT", "content": format!("You will take the name of {persona}.")}))).unwrap();
    path
}

pub(crate) fn get(state: &HubState, path: &str) -> (HttpResponse, Costs) {
    measure(|| {
        handle_http_request(
            state,
            &HttpRequest::new("GET", path).with_header("Authorization", OWNER),
        )
    })
}

#[test]
fn read_only_discovery_endpoints_share_one_store_snapshot_until_a_write() {
    let tmp = TempDir::new().unwrap();
    let mut state = hub_with_ferris(&tmp, 3);
    // A TTL no slow test run can outlast, so only the write below can drop the snapshot.
    state.discovery_snapshots = std::sync::Arc::new(crate::discovery::TtlCache::new(
        std::time::Duration::from_secs(3600),
    ));
    let (first, cold) = get(&state, "/api/v1/sessions");
    assert_eq!(first.status, 200);
    assert_eq!(cold.store_snapshots, 1);
    let attempts = |resp: &HttpResponse| {
        resp.json_value().unwrap()["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["source"] == "attempt")
            .count()
    };
    assert_eq!(
        attempts(&first),
        3,
        "every attempt row is listed, terminal ones too"
    );
    for path in [
        "/api/v1/sessions",
        "/api/v1/agents",
        "/api/v1/agents/liveness",
        "/api/v1/sessions/ferris/transcript",
    ] {
        let (resp, warm) = get(&state, path);
        assert_eq!(resp.status, 200, "{path}");
        assert_eq!(warm.store_snapshots, 0, "{path} reuses the snapshot");
    }
    // A write through the hub drops the snapshot, so its own change shows at once.
    let write = handle_http_request(
        &state,
        &HttpRequest::new("POST", "/api/v1/sessions/ferris/queue/none/send-now")
            .with_header("Authorization", OWNER),
    );
    assert_eq!(write.status, 404);
    let (_, after_write) = get(&state, "/api/v1/sessions");
    assert_eq!(after_write.store_snapshots, 1);
}

#[test]
fn a_zero_ttl_snapshot_cache_reads_the_store_every_time() {
    let tmp = TempDir::new().unwrap();
    let mut state = hub_with_ferris(&tmp, 3);
    state.discovery_snapshots =
        std::sync::Arc::new(crate::discovery::TtlCache::new(std::time::Duration::ZERO));
    for _ in 0..2 {
        let (_, costs) = get(&state, "/api/v1/sessions");
        assert_eq!(costs.store_snapshots, 1);
    }
}

// ---- item 1: the route discovery TTL cache ----

mod ttl_cache {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    use crate::discovery::TtlCache;

    const TTL: Duration = Duration::from_millis(100);

    /// A load that counts itself and yields `[value]`.
    fn counted_load(loads: &AtomicUsize, value: &str) -> Result<Vec<String>, String> {
        loads.fetch_add(1, Ordering::SeqCst);
        Ok(vec![value.to_string()])
    }

    #[test]
    fn a_read_inside_the_ttl_hits_and_one_at_the_ttl_loads_again() {
        let cache = TtlCache::new(TTL);
        let loads = AtomicUsize::new(0);
        let t0 = Instant::now();
        let first = cache.get_or_load("k", || t0, || counted_load(&loads, "a"));
        assert_eq!(first, Ok(vec!["a".to_string()]));
        let hit = cache.get_or_load(
            "k",
            || t0 + TTL - Duration::from_millis(1),
            || counted_load(&loads, "b"),
        );
        assert_eq!(hit, Ok(vec!["a".to_string()]), "inside the TTL: cached");
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        let expired = cache.get_or_load("k", || t0 + TTL, || counted_load(&loads, "c"));
        assert_eq!(
            expired,
            Ok(vec!["c".to_string()]),
            "at the TTL: loaded again"
        );
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_value_ages_from_the_end_of_its_load_not_the_start() {
        let cache = TtlCache::new(TTL);
        let t0 = Instant::now();
        // An injected clock: the load "takes" most of a TTL, as a 1.4 s host scan does.
        let now = std::cell::Cell::new(t0);
        let load_time = TTL - Duration::from_millis(10);
        let first = cache.get_or_load(
            "k",
            || now.get(),
            || {
                now.set(t0 + load_time);
                Ok::<_, ()>(vec!["scan".to_string()])
            },
        );
        assert_eq!(first, Ok(vec!["scan".to_string()]));
        let loaded = t0 + load_time;
        // Stamped at the start, this read would be past the TTL and load again.
        now.set(loaded + TTL - Duration::from_millis(1));
        let hit = cache.get_or_load("k", || now.get(), || Ok::<_, ()>(vec!["again".to_string()]));
        assert_eq!(
            hit,
            Ok(vec!["scan".to_string()]),
            "a whole TTL after the load"
        );
        now.set(loaded + TTL);
        let expired =
            cache.get_or_load("k", || now.get(), || Ok::<_, ()>(vec!["again".to_string()]));
        assert_eq!(
            expired,
            Ok(vec!["again".to_string()]),
            "a TTL after the load"
        );
    }

    #[test]
    fn a_slow_load_that_an_invalidation_overtook_is_not_served() {
        let cache = TtlCache::new(TTL);
        let t0 = Instant::now();
        let now = std::cell::Cell::new(t0);
        let during = cache.get_or_load(
            "k",
            || now.get(),
            || {
                now.set(t0 + Duration::from_millis(50));
                cache.invalidate();
                Ok::<_, ()>(vec!["before-change".to_string()])
            },
        );
        assert_eq!(during, Ok(vec!["before-change".to_string()]));
        let next = cache.get_or_load("k", || now.get(), || Ok::<_, ()>(vec!["after".to_string()]));
        assert_eq!(
            next,
            Ok(vec!["after".to_string()]),
            "stamped late, still discarded"
        );
    }

    #[test]
    fn a_caller_changing_its_copy_does_not_change_the_cache() {
        let cache = TtlCache::new(TTL);
        let t0 = Instant::now();
        let mut mine = cache
            .get_or_load("k", || t0, || Ok::<_, ()>(vec!["a".to_string()]))
            .unwrap();
        mine.push("leak".to_string());
        mine[0] = "changed".to_string();
        let again = cache
            .get_or_load("k", || t0, || Ok::<_, ()>(vec!["reloaded".to_string()]))
            .unwrap();
        assert_eq!(again, vec!["a".to_string()]);
    }

    #[test]
    fn invalidate_forces_the_next_read_to_load() {
        let cache = TtlCache::new(TTL);
        let loads = AtomicUsize::new(0);
        let t0 = Instant::now();
        cache
            .get_or_load("k", || t0, || counted_load(&loads, "a"))
            .unwrap();
        cache.invalidate();
        let after = cache.get_or_load("k", || t0, || counted_load(&loads, "b"));
        assert_eq!(after, Ok(vec!["b".to_string()]));
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn another_key_or_a_failed_load_is_not_served_from_the_cache() {
        let cache = TtlCache::new(TTL);
        let t0 = Instant::now();
        cache
            .get_or_load("k", || t0, || Ok::<_, String>(vec!["a".into()]))
            .unwrap();
        let other = cache.get_or_load("j", || t0, || Ok::<_, String>(vec!["j".into()]));
        assert_eq!(other, Ok(vec!["j".to_string()]), "a different key loads");
        let failed = cache.get_or_load("x", || t0, || Err::<Vec<String>, _>("down".to_string()));
        assert_eq!(failed, Err("down".to_string()));
        let next = cache.get_or_load("x", || t0, || Ok::<_, String>(vec!["x".into()]));
        assert_eq!(next, Ok(vec!["x".to_string()]), "an error is not cached");
    }

    #[test]
    fn an_invalidation_during_a_load_is_not_lost() {
        let cache = TtlCache::new(TTL);
        let t0 = Instant::now();
        // The load overlaps a lifecycle change: its result predates the change.
        let during = cache.get_or_load(
            "k",
            || t0,
            || {
                cache.invalidate();
                Ok::<_, ()>(vec!["before-change".to_string()])
            },
        );
        assert_eq!(during, Ok(vec!["before-change".to_string()]));
        let next = cache.get_or_load("k", || t0, || Ok::<_, ()>(vec!["after".to_string()]));
        assert_eq!(
            next,
            Ok(vec!["after".to_string()]),
            "the stale load was not cached"
        );
    }

    #[test]
    fn concurrent_misses_share_one_load() {
        let cache = Arc::new(TtlCache::new(Duration::from_secs(60)));
        let loads = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(8));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (cache, loads, start) = (cache.clone(), loads.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    cache
                        .get_or_load(
                            "k",
                            || t0,
                            || {
                                loads.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(Duration::from_millis(20));
                                Ok::<_, ()>(vec!["scan".to_string()])
                            },
                        )
                        .unwrap()
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), vec!["scan".to_string()]);
        }
        assert_eq!(
            loads.load(Ordering::SeqCst),
            1,
            "one scan for all eight callers"
        );
    }
}

#[test]
fn a_home_override_always_scans_fresh_and_never_shares_a_scan() {
    use fl_core::at::At;
    use fl_wire::identity::{RouteTable, VendorRoute};

    let tmp = TempDir::new().unwrap();
    let path = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
    let write = |persona: &str| {
        let mut routes = RouteTable::default();
        routes.upsert(
            persona,
            VendorRoute::Webhook {
                socket_path: tmp.path().join("w.sock"),
            },
            At::from_unix_millis(1),
        );
        routes.save(Some(&path)).unwrap();
    };
    write("first");
    let (one, costs_one) = measure(|| {
        crate::discovery::discovered_route_table(RouteFiles::for_home(Some(tmp.path())))
    });
    write("second");
    let (two, costs_two) = measure(|| {
        crate::discovery::discovered_route_table(RouteFiles::for_home(Some(tmp.path())))
    });
    assert!(one.get("first").is_some());
    assert!(
        two.get("second").is_some() && two.get("first").is_none(),
        "no cached table"
    );
    assert_eq!((costs_one.route_scans, costs_two.route_scans), (1, 1));
}

// ---- item 2: the transcript and prompt endpoints ----

#[test]
fn transcript_get_unstable_observation_is_unavailable_then_recovers() {
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let path = "/api/v1/sessions/conv-ferris-1/transcript";
    let stable = get(&state, path).0;
    assert_eq!(stable.status, 200);
    assert_eq!(stable.json_value().unwrap()["total_turns"], 3);

    let home = tmp.path().to_path_buf();
    crate::discovery::after_next_transcript_read(move || write_ferris_transcript(&home, 4));
    let unavailable = get(&state, path).0;
    assert_eq!(unavailable.status, 503);
    let body = unavailable.json_value().unwrap();
    assert_eq!(body["code"], "transcript_unavailable");
    assert_eq!(body["reason"], "unstable_or_unreadable");
    assert!(body.get("turns").is_none());
    assert_eq!(body["queue"], json!([]));
    assert_eq!(body["queue_epoch"], json!(state.queue_epoch));
    assert!(!String::from_utf8_lossy(&unavailable.body).contains(tmp.path().to_str().unwrap()));
    let recovered = get(&state, path).0;
    assert_eq!(recovered.status, 200);
    assert_eq!(recovered.json_value().unwrap()["total_turns"], 4);

    // Alias reads still evaluate the canonical busy observation before returning 503.
    // The first read changes; the canonical lookup then observes the completed reply.
    state.mark_session_in_flight_from_turns("conv-ferris-1", &[]);
    let home = tmp.path().to_path_buf();
    crate::discovery::after_next_transcript_read(move || write_ferris_transcript(&home, 5));
    assert_eq!(
        get(&state, "/api/v1/sessions/ferris/transcript").0.status,
        503
    );
    assert!(
        !state
            .prompt_queues
            .lock()
            .unwrap()
            .in_flight
            .contains_key("conv-ferris-1"),
        "the canonical observation must release completed in-flight state even on 503"
    );

    // The existing ready-queue drain also runs before an unrelated no-source refusal.
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "queued".into(),
        "queued".into(),
        "owner".into(),
        vec![],
    );
    assert_eq!(
        get(&state, "/api/v1/sessions/ghost/transcript").0.status,
        503
    );
    assert!(state.session_queue("conv-ferris-1").is_empty());
}

#[test]
fn transcript_get_distinguishes_observed_empty_absent_and_fallback() {
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let transcript = tmp.path().join(
        ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
    );
    fs::write(transcript, "").unwrap();
    let empty = get(&state, "/api/v1/sessions/conv-ferris-1/transcript").0;
    assert_eq!(empty.status, 200);
    assert_eq!(empty.json_value().unwrap()["turns"], json!([]));

    let absent = get(&state, "/api/v1/sessions/no-such-session/transcript").0;
    assert_eq!(absent.status, 503);
    let body = absent.json_value().unwrap();
    assert_eq!(body["code"], "transcript_unavailable");
    assert_eq!(body["reason"], "source_not_available");
    assert!(body.get("turns").is_none());
    assert_eq!(body["queue"], json!([]));
    assert_eq!(body["queue_epoch"], json!(state.queue_epoch));

    let sessions = get(&state, "/api/v1/sessions").0.json_value().unwrap();
    let attempt = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["source"] == "attempt")
        .unwrap();
    let id = attempt["id"].as_str().unwrap();
    let fallback = get(&state, &format!("/api/v1/sessions/{id}/transcript")).0;
    assert_eq!(fallback.status, 200);
    assert_eq!(
        fallback.json_value().unwrap()["turns"][0]["content"],
        "done"
    );
}

#[test]
fn transcript_get_only_reports_proved_resolved_identity() {
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    for id in ["ferris", "conv-ferris-1"] {
        let response = get(&state, &format!("/api/v1/sessions/{id}/transcript")).0;
        assert_eq!(response.status, 200);
        let body = response.json_value().unwrap();
        assert_eq!(body["session_id"], id);
        assert_eq!(body["resolved_session_id"], "conv-ferris-1");
    }
    let unmatched = get(&state, "/api/v1/sessions/ghost/transcript").0;
    assert!(
        unmatched
            .json_value()
            .unwrap()
            .get("resolved_session_id")
            .is_none()
    );
    // Record-based attempt fallback is observed history, but does not prove a session match.
    let record = seq_iri(9).to_string();
    let fallback = get(&state, &format!("/api/v1/sessions/{record}/transcript")).0;
    assert_eq!(fallback.status, 200);
    let body = fallback.json_value().unwrap();
    assert_eq!(body["session_id"], record);
    assert_eq!(body["turns"][0]["content"], "done");
    assert!(body.get("resolved_session_id").is_none());
}

/// The transcript response as the handler built it before the shared lookup: each step ran its
/// own route lookup and read (and parsed) its file again.
fn transcript_response_reference(
    state: &HubState,
    session_id: &str,
    limit: Option<usize>,
) -> Vec<u8> {
    use crate::discovery::{
        discover_route_sessions_without_model_info, read_session_context_usage_from_snapshot,
        read_session_quota_usage_with_home, read_session_transcript_from_snapshot,
    };
    let snap = state.cached_discovery_snapshot().unwrap_or_default();
    let home = state.config.home_override.as_deref();
    let trimmed = session_id.trim();
    let resolved = discover_route_sessions_without_model_info(&snap, home)
        .iter()
        .find(|s| s.id == trimmed || s.persona.as_deref() == Some(trimmed))
        .map(|m| (m.id.clone(), m.persona.clone()));
    let resolved_session_id = resolved.as_ref().map(|(id, _)| id.clone());
    let (canonical_id, _) =
        resolved.unwrap_or_else(|| (trimmed.to_string(), Some(trimmed.to_ascii_lowercase())));
    let all_turns = read_session_transcript_from_snapshot(session_id, &snap, home);
    let total_turns = all_turns.len();
    let turns = match limit {
        Some(limit) if total_turns > limit => all_turns[total_turns - limit..].to_vec(),
        _ => all_turns,
    };
    let busy_turns = read_session_transcript_from_snapshot(&canonical_id, &snap, home);
    let is_busy = state.is_session_busy_from_turns(&canonical_id, &busy_turns);
    let queue = state.session_queue(&canonical_id);
    let context_usage = read_session_context_usage_from_snapshot(session_id, &snap, home);
    let quota_usage = read_session_quota_usage_with_home(&canonical_id, home).or_else(|| {
        if canonical_id == session_id {
            None
        } else {
            read_session_quota_usage_with_home(session_id, home)
        }
    });
    HttpResponse::json(
        200,
        json!({
            "session_id": session_id,
            "resolved_session_id": resolved_session_id,
            "turns": turns,
            "total_turns": total_turns,
            "is_busy": is_busy,
            "in_flight_unconfirmed": state.session_in_flight_unconfirmed(&canonical_id),
            "queue": queue,
        "queue_epoch": state.queue_epoch,
            "context_usage": context_usage,
            "quota_usage": quota_usage,
        }),
    )
    .body
}

#[cfg(unix)]
#[test]
fn transcript_quota_does_not_assign_unbound_codex_account_to_route() {
    use base64::Engine as _;
    use fl_core::At;
    use fl_wire::identity::{RouteTable, VendorRoute};
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 1);
    let auth_dir = tmp.path().join(".codex");
    fs::create_dir_all(&auth_dir).unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(json!({"https://api.openai.com/auth":{"chatgpt_plan_type":"pro"}}).to_string());
    fs::write(
        auth_dir.join("auth.json"),
        json!({"tokens":{"id_token":format!("e30.{payload}.sig")}}).to_string(),
    )
    .unwrap();
    let mut routes = RouteTable::default();
    routes.upsert(
        "ada",
        VendorRoute::Codex {
            thread_id: "known-codex".into(),
            cwd: None,
        },
        At::from_unix_millis(1),
    );
    routes.upsert(
        "bob",
        VendorRoute::Grok {
            session_id: "known-grok".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        },
        At::from_unix_millis(1),
    );
    let path = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
    routes.save(Some(&path)).unwrap();
    let codex = get(&state, "/api/v1/sessions/known-codex/transcript")
        .0
        .json_value()
        .unwrap();
    assert!(codex["quota_usage"].is_null());
    let unknown = get(&state, "/api/v1/sessions/unknown/transcript")
        .0
        .json_value()
        .unwrap();
    assert!(unknown["quota_usage"].is_null());
    let grok = get(&state, "/api/v1/sessions/known-grok/transcript")
        .0
        .json_value()
        .unwrap();
    assert!(grok["quota_usage"].is_null());
}

#[test]
fn the_transcript_endpoint_scans_once_parses_once_and_answers_byte_for_byte_the_same() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 6);
    for (id, query, limit) in [
        // The persona resolves to the conversation id: two ids, one file.
        ("ferris", "", Some(250)),
        ("ferris", "?limit=2", Some(2)),
        ("ferris", "?limit=all", None),
        ("conv-ferris-1", "?limit=250", Some(250)),
    ] {
        let (resp, costs) = get(&state, &format!("/api/v1/sessions/{id}/transcript{query}"));
        assert_eq!(resp.status, 200);
        let expected = transcript_response_reference(&state, id, limit);
        assert_eq!(
            String::from_utf8_lossy(&resp.body),
            String::from_utf8_lossy(&expected),
            "{id}{query}"
        );
        assert_eq!(costs.route_scans, 1, "{id}{query}: one route lookup");
        assert_eq!(costs.transcript_parses, 1, "{id}{query}: parsed once");
        assert_eq!(costs.transcript_reads, 1, "{id}{query}: read once");
    }
    let ferris = get(&state, "/api/v1/sessions/ferris/transcript").0;
    assert_eq!(ferris.json_value().unwrap()["total_turns"], 6);
    let (missing, costs) = get(&state, "/api/v1/sessions/ghost/transcript");
    assert_eq!(missing.status, 503);
    assert_eq!(costs.route_scans, 1);
    assert_eq!((costs.transcript_reads, costs.transcript_parses), (0, 0));
}

fn post_prompt(state: &HubState, send_now: bool) -> (HttpResponse, Costs) {
    measure(|| {
        handle_http_request(
            state,
            &HttpRequest::new("POST", "/api/v1/sessions/ferris/prompt")
                .with_header("Authorization", OWNER)
                .with_json_body(&json!({ "prompt": "hi", "send_now": send_now })),
        )
    })
}

#[test]
fn normal_prompt_queues_while_finished_queue_send_has_not_marked_inflight() {
    use std::sync::{Arc, Mutex};
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = Arc::new(hub_with_ferris(&tmp, 3));
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "first".into(),
        "first".into(),
        "owner".into(),
        vec![],
    );
    let observed = Arc::new(Mutex::new(None));
    let (state_for_hook, observed_for_hook) = (state.clone(), observed.clone());
    crate::api::after_next_queue_finish(move || {
        let (response, _) = post_prompt(&state_for_hook, false);
        *observed_for_hook.lock().unwrap() = Some(response.json_value().unwrap());
    });
    crate::api::drain_ready_session_queues(&state);
    let response = observed.lock().unwrap().take().unwrap();
    assert_eq!(response["status"], "queued");
    assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn direct_dispatch_fences_queue_drain_and_other_direct_prompts() {
    crate::direct_quota::with_probe_lock(|| {
        use std::sync::{Arc, Mutex};
        let _delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = Arc::new(hub_with_ferris(&tmp, 3));
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let observed = Arc::new(Mutex::new(None));
        let (state_for_hook, observed_for_hook) = (state.clone(), observed.clone());
        crate::api::after_next_prompt_dispatch(move || {
            let (response, _) = post_prompt(&state_for_hook, false);
            let status = response.json_value().unwrap()["status"].clone();
            let (forced, _) = post_prompt(&state_for_hook, true);
            assert_eq!(
                forced.status, 409,
                "send-now cannot overlap an active delivery"
            );
            crate::api::drain_ready_session_queues(&state_for_hook);
            *observed_for_hook.lock().unwrap() =
                Some((status, state_for_hook.session_queue("conv-ferris-1").len()));
        });
        let (response, _) = post_prompt(&state, false);
        assert_eq!(response.json_value().unwrap()["status"], "sent");
        let (status, remaining) = observed.lock().unwrap().take().unwrap();
        assert_eq!(status, "queued");
        assert_eq!(
            remaining, 1,
            "queue drain must not dispatch during direct delivery"
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn send_now_unstable_post_read_keeps_queue_until_later_completion() {
    crate::direct_quota::with_probe_lock(|| {
        let _queued_delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let home = tmp.path().to_path_buf();
        crate::discovery::after_next_transcript_read(move || write_ferris_transcript(&home, 4));
        let (sent, _) = post_prompt(&state, true);
        assert_eq!(sent.json_value().unwrap()["status"], "sent");
        let (queued, _) = post_prompt(&state, false);
        assert_eq!(queued.json_value().unwrap()["status"], "queued");
        assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
        crate::api::drain_ready_session_queues(&state);
        assert_eq!(
            state.session_queue("conv-ferris-1").len(),
            1,
            "old idle turns cannot complete the new prompt"
        );
        write_ferris_transcript(tmp.path(), 5);
        crate::api::drain_ready_session_queues(&state);
        assert!(
            state.session_queue("conv-ferris-1").is_empty(),
            "a later assistant turn releases the queue"
        );
    });
}

fn make_composer_held(state: &HubState) -> String {
    let (item, _) = state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "held".into(),
        "held".into(),
        "owner".into(),
        vec![],
    );
    let (_claimed, claim) = state
        .claim_queued_for_dispatch("conv-ferris-1", "conv-ferris-1", &item.id, false)
        .unwrap();
    state.finish_queued_prompt(
        "conv-ferris-1",
        &item.id,
        Err(fl_wire::dispatcher::PushError::Failed(
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys".into(),
        )),
    );
    claim.finish();
    assert!(state.is_composer_held_prompt("conv-ferris-1", &item.id));
    item.id
}

#[test]
fn drain_composer_hold_delivers_only_on_clean_probe_and_exhausts() {
    // Clean probe: exactly one delivery, queue drained.
    {
        let _delivery = crate::api::stub_queued_delivery_success();
        let _probes = crate::api::stub_composer_probes(vec![Some(true)]);
        crate::api::reset_queued_delivery_calls();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _id = make_composer_held(&state);
        crate::api::drain_ready_session_queues(&state);
        assert_eq!(crate::api::composer_probe_calls(), 1);
        assert_eq!(crate::api::queued_delivery_calls(), 1);
        assert!(state.session_queue("conv-ferris-1").is_empty());
    }
    // Some(false) and None: zero deliveries, hold retained.
    for ready in [Some(false), None] {
        let _delivery = crate::api::stub_queued_delivery_success();
        let _probes = crate::api::stub_composer_probes(vec![ready]);
        crate::api::reset_queued_delivery_calls();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let id = make_composer_held(&state);
        crate::api::drain_ready_session_queues(&state);
        assert_eq!(crate::api::composer_probe_calls(), 1);
        assert_eq!(crate::api::queued_delivery_calls(), 0, "ready={ready:?}");
        assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
        assert!(state.is_composer_held_prompt("conv-ferris-1", &id));
    }
    // Exhaustion: 16 probes, then no further probes or deliveries.
    {
        let _delivery = crate::api::stub_queued_delivery_success();
        let _probes = crate::api::stub_composer_probes(vec![Some(false); 20]);
        crate::api::reset_queued_delivery_calls();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let id = make_composer_held(&state);
        for _ in 0..16 {
            {
                let mut guard = state.prompt_queues.lock().unwrap();
                if let Some(entry) = guard.composer_hold_probes.get_mut(&id) {
                    entry.1 = 0;
                }
            }
            crate::api::drain_ready_session_queues(&state);
        }
        assert_eq!(crate::api::composer_probe_calls(), 16);
        assert_eq!(crate::api::queued_delivery_calls(), 0);
        assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
        crate::api::drain_ready_session_queues(&state);
        assert_eq!(
            crate::api::composer_probe_calls(),
            16,
            "exhausted budget must not reprobe"
        );
    }
}

#[test]
fn drain_zero_key_hold_via_real_failing_dispatch_does_not_mark_in_flight_s1() {
    let _err = crate::api::stub_queued_delivery_error(
        "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys",
    );
    crate::api::reset_queued_delivery_calls();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let (item, _) = state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "held".into(),
        "held".into(),
        "owner".into(),
        vec![],
    );
    crate::api::drain_ready_session_queues(&state);
    assert_eq!(
        crate::api::queued_delivery_calls(),
        1,
        "drain must go through dispatch"
    );
    let q = state.session_queue("conv-ferris-1");
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].id, item.id);
    assert!(state.is_composer_held_prompt("conv-ferris-1", &item.id));
    assert_eq!(q[0].hold_reason.as_deref(), Some("composer_occupied"));
    assert!(
        !state.session_in_flight_unconfirmed("conv-ferris-1"),
        "zero-key hold must not mark in-flight (S1)"
    );
    drop(_err);
    // Clean probe + success delivers it.
    let _delivery = crate::api::stub_queued_delivery_success();
    let _probes = crate::api::stub_composer_probes(vec![Some(true)]);
    crate::api::drain_ready_session_queues(&state);
    assert!(state.session_queue("conv-ferris-1").is_empty());
}

#[test]
fn distinct_zero_key_holds_map_to_exact_hold_reasons_545() {
    for (wire_error, want) in [
        (
            "composer_occupied_by_non_wire_input: composer_unlocated: composer could not be located; holding delivery without sending keys",
            "composer_unlocated",
        ),
        (
            "composer_occupied_by_non_wire_input: session_busy: Claude session is not idle; holding delivery without sending keys",
            "session_busy",
        ),
        (
            "composer_occupied_by_non_wire_input: composer_occupied: composer holds non-wire input or active dialog; holding delivery without sending keys",
            "composer_occupied",
        ),
        (
            "composer_occupied_by_non_wire_input: composer_suggestion: Claude shows an inline suggestion; holding delivery without sending keys and retrying later",
            "composer_suggestion",
        ),
        (
            "composer_occupied_by_non_wire_input: composer_occupied: Claude composer changed before input; holding delivery without sending keys",
            "composer_occupied",
        ),
    ] {
        let _err = crate::api::stub_queued_delivery_error(wire_error);
        crate::api::reset_queued_delivery_calls();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let (item, _) = state.enqueue_session_prompt(
            "conv-ferris-1",
            Some("ferris".into()),
            "held".into(),
            "held".into(),
            "owner".into(),
            vec![],
        );
        crate::api::drain_ready_session_queues(&state);
        let q = state.session_queue("conv-ferris-1");
        assert_eq!(q.len(), 1);
        assert_eq!(
            q[0].hold_reason.as_deref(),
            Some(want),
            "wire error: {wire_error}"
        );
        assert!(state.is_composer_held_prompt("conv-ferris-1", &item.id));
        drop(_err);
    }
    // The mapping itself: exactly the four names, generic falls to occupied.
    assert_eq!(
        crate::composer_hold_reason(
            "composer_occupied_by_non_wire_input: composer holds non-wire input or active dialog; holding delivery without sending keys"
        ),
        "composer_occupied"
    );
    assert_eq!(
        crate::composer_hold_reason(
            "composer_occupied_by_non_wire_input: composer_unlocated: x; holding delivery without sending keys"
        ),
        "composer_unlocated"
    );
    assert_eq!(
        crate::composer_hold_reason(
            "composer_occupied_by_non_wire_input: session_busy: x; holding delivery without sending keys"
        ),
        "session_busy"
    );
}

#[test]
fn post_paste_error_stays_unconfirmed_and_never_reprobed_b1() {
    let _err = crate::api::stub_queued_delivery_error(
        "composer_occupied_by_non_wire_input: composer holds non-wire input after paste; aborting Enter retries",
    );
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let (item, _) = state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "x".into(),
        "x".into(),
        "owner".into(),
        vec![],
    );
    crate::api::drain_ready_session_queues(&state);
    let q = state.session_queue("conv-ferris-1");
    assert_eq!(q[0].delivery_state, crate::QueuedDeliveryState::Unconfirmed);
    assert!(!state.is_composer_held_prompt("conv-ferris-1", &item.id));
    assert!(q[0].hold_reason.is_none());
    drop(_err);
    let _probes = crate::api::stub_composer_probes(vec![Some(true)]);
    crate::api::drain_ready_session_queues(&state);
    assert_eq!(
        crate::api::composer_probe_calls(),
        0,
        "post-paste Unconfirmed must never be re-probed"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn removed_route_alias_falls_back_to_original_queue_and_refuses_send_now() {
    crate::direct_quota::with_probe_lock(|| {
        let _delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let path = tmp.path().join(
            ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
        );
        crate::api::after_next_prompt_dispatch(move || fs::remove_file(path).unwrap());
        let (sent, _) = post_prompt(&state, false);
        assert_eq!(sent.json_value().unwrap()["in_flight_unconfirmed"], true);
        let sessions = crate::discovery::discover_route_sessions_without_model_info(
            &crate::discovery::DiscoveryStoreSnapshot::default(),
            Some(tmp.path()),
        );
        assert!(
            sessions.is_empty(),
            "invalid passive route must stay removed"
        );
        assert_eq!(
            crate::api::resolve_session_target_in(&sessions, "ferris").0,
            "ferris"
        );
        let (queued, _) = post_prompt(&state, false);
        assert_eq!(queued.json_value().unwrap()["status"], "queued");
        assert_eq!(queued.json_value().unwrap()["session_id"], "conv-ferris-1");
        assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
        assert!(state.session_queue("ferris").is_empty());
        let (forced, _) = post_prompt(&state, true);
        assert_eq!(forced.json_value().unwrap()["delivered"], false);
        assert!(state.session_in_flight_unconfirmed("conv-ferris-1"));
        assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn replacement_session_cannot_overtake_fenced_queue_via_persona_alias() {
    crate::direct_quota::with_probe_lock(|| {
        for send_now in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = hub_with_ferris(&tmp, 3);
            let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
            let original = tmp.path().join(
                ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
            );
            let transcript = fs::read(&original).unwrap();
            crate::api::after_next_prompt_dispatch(move || fs::remove_file(original).unwrap());
            let (first, _) = post_prompt(&state, false);
            assert_eq!(first.json_value().unwrap()["delivered"], true);
            assert_eq!(first.json_value().unwrap()["in_flight_unconfirmed"], true);
            let (second, _) = post_prompt(&state, false);
            assert_eq!(second.json_value().unwrap()["status"], "queued");
            let _replacement_native = AgyNativeFixture::start(tmp.path(), "conv-ferris-2");
            let replacement = write_agy_identity(tmp.path(), "conv-ferris-2", "Ferris");
            fs::write(replacement, transcript).unwrap();
            crate::discovery::scan_and_save_route_table(RouteFiles::for_home(Some(tmp.path())));
            let calls = tmp.path().join(".local/bin/agy.calls");
            assert_eq!(fs::read_to_string(&calls).unwrap(), "conv-ferris-1\n");
            let mut refused_events = state.subscribe();
            let (third, _) = post_prompt(&state, send_now);
            assert_eq!(third.status, 409);
            let refused = third.json_value().unwrap();
            assert!(
                refused.get("accepted_at").is_none(),
                "a fenced alias must be refused before acceptance is recorded"
            );
            assert!(
                matches!(
                    refused_events.try_recv(),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty)
                ),
                "a fenced alias must not broadcast acceptance or queue changes"
            );
            let error = refused["error"].as_str().unwrap().to_owned();
            assert!(error.contains("fenced queued prompts on conv-ferris-1"));
            assert!(error.contains("resolve or discard"));
            assert_eq!(fs::read_to_string(&calls).unwrap(), "conv-ferris-1\n");
            let exact = handle_http_request(
                &state,
                &HttpRequest::new("POST", "/api/v1/sessions/conv-ferris-2/prompt")
                    .with_header("Authorization", OWNER)
                    .with_json_body(&json!({"prompt":"exact", "send_now":send_now})),
            );
            assert_eq!(exact.json_value().unwrap()["delivered"], true);
            assert_eq!(
                fs::read_to_string(&calls).unwrap(),
                "conv-ferris-1\nconv-ferris-2\n"
            );
            assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
            assert!(state.session_in_flight_unconfirmed("conv-ferris-1"));
        }
    });
}

#[test]
fn replacement_admission_checks_queue_created_after_its_discovery() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let original = crate::discovery::lookup_one_route_session(
        &crate::discovery::DiscoveryStoreSnapshot::default(),
        RouteFiles::for_home(Some(tmp.path())),
        "ferris",
    )
    .unwrap();
    let mut replacement = original.clone();
    replacement.id = "conv-ferris-2".into();
    let input = |session: &crate::DiscoveredSessionSummary| crate::DirectPromptInput {
        claude_terminal: false,
        claude_binding: None,
        intended_vendor: None,
        empty_id_placeholder: false,
        pinned_native_session: false,
        queue_target: crate::PromptQueueTarget::observed(session, "ferris"),
        intended_codex_thread_id: None,
        codex_registration: None,
        persona: Some("ferris".into()),
        prompt: "prompt".into(),
        effective_body: "prompt".into(),
        by: "owner".into(),
        attachments: vec![],
    };
    for force in [false, true] {
        // The replacement was discovered before another request enqueues on the original.
        let stale_input = input(&replacement);
        let mut queues = state.prompt_queues.lock().unwrap();
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let blocked = scope.spawn(|| {
                ready.wait();
                match state.admit_direct_prompt(
                    &replacement.id,
                    "ferris",
                    force,
                    false,
                    stale_input,
                ) {
                    crate::DirectPromptDecision::FencedAlias(session) => {
                        assert_eq!(session, "conv-ferris-1")
                    }
                    _ => panic!("stale discovery must not bypass concurrent enqueue"),
                }
            });
            ready.wait();
            queues.enqueue(&original.id, input(&original));
            drop(queues);
            blocked.join().unwrap();
        });
    }
    assert_eq!(state.session_queue(&original.id).len(), 2);
    assert!(state.session_queue(&replacement.id).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn queued_delivery_stub_does_not_short_circuit_direct_transport() {
    crate::direct_quota::with_probe_lock(|| {
        let _delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let (response, _) = post_prompt(&state, false);
        assert_eq!(response.json_value().unwrap()["delivered"], true);
        let calls = tmp.path().join(".local/bin/agy.calls");
        assert_eq!(
            fs::read_to_string(&calls).unwrap_or_default(),
            "conv-ferris-1\n",
            "direct delivery must exercise the transport"
        );
        let (queued, _) = post_prompt(&state, false);
        assert_eq!(queued.json_value().unwrap()["status"], "queued");
        write_ferris_transcript(tmp.path(), 4);
        crate::api::drain_ready_session_queues(&state);
        assert!(state.session_queue("conv-ferris-1").is_empty());
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            "conv-ferris-1\n",
            "queued delivery remains stubbed after validation"
        );
    });
}

#[test]
fn ambiguous_queued_alias_records_delivery_error_without_push() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let original = crate::discovery::lookup_one_route_session(
        &crate::discovery::DiscoveryStoreSnapshot::default(),
        RouteFiles::for_home(Some(tmp.path())),
        "ferris",
    )
    .unwrap();
    let mut replacement = original.clone();
    replacement.id = "conv-replacement".into();
    for session in [&original, &replacement] {
        let mut guard = state.prompt_queues.lock().unwrap();
        guard.remember_target(crate::PromptQueueTarget::observed(session, "ferris"));
        drop(guard);
        state.mark_session_in_flight_from_observation(&session.id, None);
    }
    let (item, _) = state.enqueue_session_prompt(
        "ferris",
        Some("ferris".into()),
        "queued".into(),
        "queued".into(),
        "owner".into(),
        vec![],
    );
    let mut events = state.subscribe();
    crate::api::drain_ready_session_queues(&state);
    let queue = state.session_queue("ferris");
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].id, item.id);
    assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
    assert!(
        queue[0]
            .delivery_error
            .as_deref()
            .is_some_and(|error| error.contains("ambiguous queued session alias")),
        "{queue:?}"
    );
    let event = events.try_recv().unwrap();
    assert!(
        serde_json::to_string(&event)
            .unwrap()
            .contains("ambiguous queued session alias")
    );
    assert!(!tmp.path().join(".local/bin/agy.calls").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn retained_queue_refuses_replacement_route_even_when_changed_before_dispatch() {
    crate::direct_quota::with_probe_lock(|| {
        use fl_wire::identity::{RouteTable, VendorRoute};
        for during_dispatch in [false, true] {
            let _delivery = crate::api::stub_queued_delivery_success();
            let tmp = TempDir::new().unwrap();
            let state = hub_with_ferris(&tmp, 3);
            let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
            let path = tmp.path().join(
                ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
            );
            let old = fs::read(&path).unwrap();
            let removed = path.clone();
            crate::api::after_next_prompt_dispatch(move || fs::remove_file(removed).unwrap());
            post_prompt(&state, false);
            let (queued, _) = post_prompt(&state, false);
            assert_eq!(queued.json_value().unwrap()["status"], "queued");
            fs::write(&path, old).unwrap();
            crate::api::drain_ready_session_queues(&state);
            write_ferris_transcript(tmp.path(), 4);
            let home = tmp.path().to_path_buf();
            let replace = move || {
                let path = crate::discovery::route_table_path(Some(&home)).unwrap();
                let mut routes = RouteTable::load(Some(&path));
                routes.upsert_explicit(
                    "ferris",
                    VendorRoute::Agy {
                        conversation_id: "conv-replacement".into(),
                        ls_pid: None,
                        ls_address: None,
                        csrf_token: None,
                        agentapi_exe: None,
                    },
                    fl_core::at::At::from_unix_millis(4_000_000_000_000),
                );
                routes.save(Some(&path)).unwrap();
            };
            if during_dispatch {
                crate::api::before_next_prompt_dispatch(replace);
            } else {
                replace();
            }
            crate::api::drain_ready_session_queues(&state);
            let pending = state.session_queue("conv-ferris-1");
            assert_eq!(
                pending.len(),
                1,
                "replacement must never receive old queue (race={during_dispatch})"
            );
            assert_eq!(
                pending[0].delivery_state,
                crate::QueuedDeliveryState::Pending
            );
            assert!(state.session_queue("conv-replacement").is_empty());
        }
    });
}

#[test]
fn retained_queue_refuses_source_removed_immediately_before_push() {
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "queued".into(),
        "queued".into(),
        "owner".into(),
        vec![],
    );
    let path = tmp.path().join(
        ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
    );
    let home = tmp.path().to_path_buf();
    crate::api::before_next_prompt_dispatch(move || {
        // The production fast path can use a route table scanned moments earlier.
        crate::discovery::scan_and_save_route_table(RouteFiles::for_home(Some(&home)));
        fs::remove_file(path).unwrap();
    });
    crate::api::drain_ready_session_queues(&state);
    let queue = state.session_queue("conv-ferris-1");
    assert_eq!(
        queue.len(),
        1,
        "missing passive source must refuse delivery"
    );
    assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
}

#[test]
fn retained_queue_refuses_a_replacement_discovered_on_connect_retry() {
    use fl_wire::identity::{RouteTable, VendorRoute};
    let _delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "queued".into(),
        "queued".into(),
        "owner".into(),
        vec![],
    );
    crate::discovery::scan_and_save_route_table(RouteFiles::for_home(Some(tmp.path())));
    let home = tmp.path().to_path_buf();
    let attempted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = attempted.clone();
    crate::api::refuse_next_prompt_push(move || {
        signal.store(true, std::sync::atomic::Ordering::SeqCst);
        let path = crate::discovery::route_table_path(Some(&home)).unwrap();
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert_explicit(
            "ferris",
            VendorRoute::Agy {
                conversation_id: "conv-replacement".into(),
                ls_pid: None,
                ls_address: None,
                csrf_token: None,
                agentapi_exe: None,
            },
            fl_core::at::At::from_unix_millis(4_000_000_000_000),
        );
        routes.save(Some(&path)).unwrap();
    });
    crate::api::drain_ready_session_queues(&state);
    assert!(
        attempted.load(std::sync::atomic::Ordering::SeqCst),
        "must exercise the connection refusal"
    );
    let queue = state.session_queue("conv-ferris-1");
    assert_eq!(
        queue.len(),
        1,
        "a retry cannot send to the replacement native ID"
    );
    assert_eq!(queue[0].delivery_state, crate::QueuedDeliveryState::Pending);
    assert!(
        queue[0]
            .delivery_error
            .as_deref()
            .unwrap()
            .contains("does not serve"),
        "must reach retry route validation"
    );
}

#[test]
fn retained_alias_is_ambiguous_until_its_original_queue_and_flight_are_gone() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let original = crate::discovery::lookup_one_route_session(
        &crate::discovery::DiscoveryStoreSnapshot::default(),
        RouteFiles::for_home(Some(tmp.path())),
        "ferris",
    )
    .unwrap();
    let mut replacement = original.clone();
    replacement.id = "conv-replacement".into();
    for session in [&original, &replacement] {
        let decision = state.admit_direct_prompt(
            &session.id,
            "ferris",
            false,
            false,
            crate::DirectPromptInput {
                claude_terminal: false,
                claude_binding: None,
                intended_vendor: None,
                empty_id_placeholder: false,
                pinned_native_session: false,
                queue_target: crate::PromptQueueTarget::observed(session, "ferris"),
                intended_codex_thread_id: None,
                codex_registration: None,
                persona: Some("ferris".into()),
                prompt: "one".into(),
                effective_body: "one".into(),
                by: "owner".into(),
                attachments: vec![],
            },
        );
        let crate::DirectPromptDecision::Dispatch(claim) = decision else {
            panic!("expected dispatch");
        };
        state.mark_session_in_flight_from_observation(&session.id, None);
        claim.finish();
    }
    let (queued, _) = state.enqueue_session_prompt(
        &original.id,
        Some("ferris".into()),
        "queued".into(),
        "queued".into(),
        "owner".into(),
        vec![],
    );
    assert!(state.prompt_queue_target("ferris").is_err());
    assert_eq!(
        state
            .prompt_queue_target(&original.id)
            .unwrap()
            .unwrap()
            .session_id,
        original.id
    );
    fs::remove_file(original.transcript_path.unwrap()).unwrap();
    let (refused, _) = post_prompt(&state, false);
    assert_eq!(
        refused.status, 409,
        "unresolved alias cannot pick an arbitrary flight"
    );
    state.clear_session_in_flight(&original.id);
    assert!(
        state.prompt_queue_target("ferris").is_err(),
        "queue still owns the old binding"
    );
    state
        .remove_queued_prompt(&original.id, &queued.id)
        .unwrap();
    assert_eq!(
        state
            .prompt_queue_target("ferris")
            .unwrap()
            .unwrap()
            .session_id,
        replacement.id
    );
    state.clear_session_in_flight(&replacement.id);
    assert!(state.prompt_queue_target("ferris").unwrap().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn removed_post_dispatch_transcript_keeps_queue_fenced_until_new_reply() {
    crate::direct_quota::with_probe_lock(|| {
        let _queued_delivery = crate::api::stub_queued_delivery_success();
        for send_now in [false, true] {
            let tmp = TempDir::new().unwrap();
            let state = hub_with_ferris(&tmp, 3);
            let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
            let path = tmp.path().join(
                ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
            );
            let old = fs::read(&path).unwrap();
            let target = path.clone();
            crate::api::after_next_prompt_dispatch(move || fs::remove_file(target).unwrap());
            let (sent, _) = post_prompt(&state, send_now);
            assert_eq!(sent.json_value().unwrap()["status"], "sent");
            assert_eq!(sent.json_value().unwrap()["in_flight_unconfirmed"], true);
            let (queued, _) = post_prompt(&state, false);
            assert_eq!(queued.json_value().unwrap()["status"], "queued");
            crate::api::drain_ready_session_queues(&state);
            assert_eq!(
                state.session_queue("conv-ferris-1").len(),
                1,
                "absence cannot set an unknown baseline to zero"
            );
            fs::write(&path, &old).unwrap();
            crate::api::drain_ready_session_queues(&state);
            assert_eq!(
                state.session_queue("conv-ferris-1").len(),
                1,
                "restored old turns do not complete a new prompt"
            );
            let request = HttpRequest::new("GET", "/api/v1/sessions/conv-ferris-1/transcript")
                .with_header("Authorization", OWNER);
            let observed = handle_http_request(&state, &request).json_value().unwrap();
            assert_eq!(observed["in_flight_unconfirmed"], true);
            assert_eq!(observed["queue"].as_array().unwrap().len(), 1);

            write_ferris_transcript(tmp.path(), 4);
            crate::api::drain_ready_session_queues(&state);
            assert!(
                state.session_queue("conv-ferris-1").is_empty(),
                "new reply releases queue"
            );
        }
    });
}

#[test]
fn removed_queued_dispatch_transcript_keeps_following_prompt_fenced() {
    let _queued_delivery = crate::api::stub_queued_delivery_success();
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let path = tmp.path().join(
        ".gemini/antigravity-cli/brain/conv-ferris-1/.system_generated/logs/transcript.jsonl",
    );
    let old = fs::read(&path).unwrap();
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "first".into(),
        "first".into(),
        "owner".into(),
        vec![],
    );
    state.enqueue_session_prompt(
        "conv-ferris-1",
        Some("ferris".into()),
        "second".into(),
        "second".into(),
        "owner".into(),
        vec![],
    );
    let target = path.clone();
    crate::api::after_next_prompt_dispatch(move || fs::remove_file(target).unwrap());
    crate::api::drain_ready_session_queues(&state);
    assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
    crate::api::drain_ready_session_queues(&state);
    assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
    fs::write(&path, &old).unwrap();
    crate::api::drain_ready_session_queues(&state);
    assert_eq!(state.session_queue("conv-ferris-1").len(), 1);
    write_ferris_transcript(tmp.path(), 4);
    crate::api::drain_ready_session_queues(&state);
    assert!(state.session_queue("conv-ferris-1").is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn accepted_at_is_captured_before_dispatch_across_direct_send_now_and_auto_drain() {
    crate::direct_quota::with_probe_lock(|| {
        use fl_core::at::At;
        use fl_exec::stamp;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let _queued_delivery = crate::api::stub_queued_delivery_success();
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let mut rx = state.subscribe();

        let next_prompt_sent = |rx: &mut tokio::sync::broadcast::Receiver<crate::HubWsFrame>| loop {
            let frame = rx.try_recv().expect("expected prompt_sent frame");
            if frame.channel == "session" && frame.event == "prompt_sent" {
                return frame.data;
            }
        };

        // 1. Direct prompt via POST /api/v1/sessions/ferris/prompt
        let turn_created_direct = Arc::new(Mutex::new(None));
        let turn_created_for_hook = turn_created_direct.clone();
        crate::api::after_next_prompt_dispatch(move || {
            std::thread::sleep(Duration::from_millis(5));
            *turn_created_for_hook.lock().unwrap() = Some(stamp::now());
            std::thread::sleep(Duration::from_millis(5));
        });
        let (direct_resp, _) = post_prompt(&state, false);
        let direct_received_at = stamp::now();
        assert_eq!(direct_resp.status, 200);
        let direct_body = direct_resp.json_value().unwrap();
        let direct_broadcast = next_prompt_sent(&mut rx);
        let direct_accepted = At::parse(direct_body["accepted_at"].as_str().unwrap()).unwrap();
        assert_eq!(
            direct_body["accepted_at"], direct_broadcast["accepted_at"],
            "HTTP response and prompt_sent broadcast must share pre-dispatch accepted_at"
        );
        let direct_turn_created = turn_created_direct.lock().unwrap().take().unwrap();
        assert!(
            direct_accepted < direct_turn_created && direct_turn_created < direct_received_at,
            "expected accepted_at ({direct_accepted}) < turn.created_at ({direct_turn_created}) < response_received_at ({direct_received_at})"
        );

        // 2. Queued prompt dispatched via POST /api/v1/sessions/ferris/queue/:prompt_id/send-now
        let (queued_item_1, _) = state.enqueue_session_prompt(
            "conv-ferris-1",
            Some("ferris".into()),
            "send-now queued".into(),
            "send-now queued".into(),
            "owner".into(),
            vec![],
        );
        let turn_created_send_now = Arc::new(Mutex::new(None));
        let turn_created_for_hook = turn_created_send_now.clone();
        crate::api::after_next_prompt_dispatch(move || {
            std::thread::sleep(Duration::from_millis(5));
            *turn_created_for_hook.lock().unwrap() = Some(stamp::now());
            std::thread::sleep(Duration::from_millis(5));
        });
        let send_now_resp = handle_http_request(
            &state,
            &HttpRequest::new(
                "POST",
                format!(
                    "/api/v1/sessions/ferris/queue/{}/send-now",
                    queued_item_1.id
                ),
            )
            .with_header("Authorization", OWNER),
        );
        let send_now_received_at = stamp::now();
        assert_eq!(send_now_resp.status, 200);
        let send_now_body = send_now_resp.json_value().unwrap();
        let send_now_broadcast = next_prompt_sent(&mut rx);
        let send_now_accepted = At::parse(send_now_body["accepted_at"].as_str().unwrap()).unwrap();
        assert_eq!(
            send_now_body["accepted_at"],
            send_now_broadcast["accepted_at"]
        );
        let send_now_turn_created = turn_created_send_now.lock().unwrap().take().unwrap();
        assert!(
            send_now_accepted < send_now_turn_created
                && send_now_turn_created < send_now_received_at,
            "expected accepted_at ({send_now_accepted}) < turn.created_at ({send_now_turn_created}) < response_received_at ({send_now_received_at})"
        );

        // 3. Auto-drained queued prompt via drain_ready_session_queues
        write_ferris_transcript(tmp.path(), 4);
        state.enqueue_session_prompt(
            "conv-ferris-1",
            Some("ferris".into()),
            "auto-drained queued".into(),
            "auto-drained queued".into(),
            "owner".into(),
            vec![],
        );
        let turn_created_drain = Arc::new(Mutex::new(None));
        let turn_created_for_hook = turn_created_drain.clone();
        crate::api::after_next_prompt_dispatch(move || {
            std::thread::sleep(Duration::from_millis(5));
            *turn_created_for_hook.lock().unwrap() = Some(stamp::now());
            std::thread::sleep(Duration::from_millis(5));
        });
        crate::api::drain_ready_session_queues(&state);
        let drain_received_at = stamp::now();
        let drain_broadcast = next_prompt_sent(&mut rx);
        let drain_accepted = At::parse(drain_broadcast["accepted_at"].as_str().unwrap()).unwrap();
        let drain_turn_created = turn_created_drain.lock().unwrap().take().unwrap();
        assert!(
            drain_accepted < drain_turn_created && drain_turn_created < drain_received_at,
            "expected accepted_at ({drain_accepted}) < turn.created_at ({drain_turn_created}) < response_received_at ({drain_received_at})"
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn known_prompt_skips_attempt_snapshot_and_reuses_unchanged_transcript() {
    crate::direct_quota::with_probe_lock(|| {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 3);
        let _native = AgyNativeFixture::start(tmp.path(), "conv-ferris-1");
        let (queued_check, checked) = post_prompt(&state, false);
        assert_eq!(queued_check.json_value().unwrap()["status"], "sent");
        // Busy check and in-flight mark share the unchanged transcript.
        assert_eq!(checked.transcript_parses, 1);
        assert_eq!(checked.store_snapshots, 0);

        let (sent, skipped) = post_prompt(&state, true);
        let body = sent.json_value().unwrap();
        assert_eq!(body["status"], "sent");
        assert_eq!(body["session_id"], "conv-ferris-1");
        assert_eq!(
            skipped.transcript_parses, 1,
            "only the in-flight mark parses"
        );
        assert_eq!(skipped.store_snapshots, 0);

        // The in-flight mark still took: a prompt without send_now now queues.
        let (queued, _) = post_prompt(&state, false);
        assert_eq!(queued.json_value().unwrap()["status"], "queued");
    });
}

#[test]
fn unknown_prompt_uses_full_attempt_fallback() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let (response, costs) = measure(|| {
        handle_http_request(
            &state,
            &HttpRequest::new("POST", "/api/v1/sessions/not-a-route/prompt")
                .with_header("Authorization", OWNER)
                .with_json_body(&json!({ "prompt": "hi", "send_now": true })),
        )
    });
    assert_eq!(response.status, 200);
    assert_eq!(
        costs.store_snapshots, 1,
        "unknown targets retain attempt fallback"
    );
}

#[test]
fn prompt_to_unbound_claude_attempt_is_refused() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    let listed = get(&state, "/api/v1/sessions").0.json_value().unwrap();
    let attempt = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["source"] == "attempt" && session["adapter"] == "claude")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let response = handle_http_request(
        &state,
        &HttpRequest::new("POST", format!("/api/v1/sessions/{attempt}/prompt"))
            .with_header("Authorization", OWNER)
            .with_json_body(&json!({ "prompt": "hi", "send_now": true })),
    );
    assert_eq!(response.status, 409);
}

#[test]
fn prompt_to_recorded_attempt_still_resolves_via_full_fallback() {
    let tmp = TempDir::new().unwrap();
    let state = hub_with_ferris(&tmp, 3);
    // The fallback path is vendor-independent; the shared attempts are Claude and
    // must be refused without a pinned registration. Use a separate non-Claude
    // attempt to exercise the normal recorded-attempt lookup.
    {
        let store = state.open_store().unwrap();
        let project = store.add_project("fallback-antigravity").unwrap();
        store
            .append_attempt(Attempt {
                id: None,
                at: None,
                project,
                record: RecordId(seq_iri(9)),
                adapter: "antigravity".into(),
                status: AttemptStatus::Completed,
                duration_ms: 1,
                tokens_in: 1,
                tokens_out: 1,
                cost_usd_micros: 0,
                paths_touched: PathsTouched::Counted(0),
                output_excerpt: Some("done".into()),
            })
            .unwrap();
    }
    let listed = get(&state, "/api/v1/sessions").0.json_value().unwrap();
    let attempt = listed["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["source"] == "attempt" && session["adapter"] == "antigravity")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let (response, costs) = measure(|| {
        handle_http_request(
            &state,
            &HttpRequest::new("POST", format!("/api/v1/sessions/{attempt}/prompt"))
                .with_header("Authorization", OWNER)
                .with_json_body(&json!({ "prompt": "hi", "send_now": true })),
        )
    });
    assert_eq!(response.status, 200);
    assert_eq!(response.json_value().unwrap()["session_id"], attempt);
    assert_eq!(costs.store_snapshots, 1);
}

#[test]
fn single_route_lookup_does_not_search_unrelated_transcripts() {
    use fl_core::at::At;
    use fl_wire::identity::{RouteTable, VendorRoute};
    let tmp = TempDir::new().unwrap();
    let path = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
    let mut routes = RouteTable::default();
    for i in 0..25 {
        routes.upsert(
            &format!("agent{i}"),
            VendorRoute::Codex {
                thread_id: format!("thread-{i}"),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
    }
    routes.save(Some(&path)).unwrap();
    let snapshot = crate::discovery::DiscoveryStoreSnapshot::default();
    let (found, costs) = measure(|| {
        crate::discovery::lookup_one_route_session(
            &snapshot,
            RouteFiles::for_home(Some(tmp.path())),
            "thread-12",
        )
    });
    assert_eq!(found.unwrap().persona.as_deref(), Some("agent12"));
    assert_eq!(
        costs.transcript_finds, 1,
        "only the selected route is searched"
    );
    let full = crate::discovery::lookup_sessions(&snapshot, RouteFiles::for_home(Some(tmp.path())));
    for requested in ["thread-12", "agent12", "missing"] {
        let fast = crate::discovery::lookup_one_route_session(
            &snapshot,
            RouteFiles::for_home(Some(tmp.path())),
            requested,
        );
        let full_match = full
            .iter()
            .find(|s| s.id == requested || s.persona.as_deref() == Some(requested));
        assert_eq!(fast.as_ref(), full_match, "{requested}");
    }
}

#[test]
fn fast_lookup_preserves_full_discoverys_deduplicated_route_order() {
    use fl_core::at::At;
    use fl_wire::identity::{RouteTable, VendorRoute};
    let tmp = TempDir::new().unwrap();
    let path = crate::discovery::route_table_path(Some(tmp.path())).unwrap();
    let mut routes = RouteTable::default();
    for persona in ["alice", "bob"] {
        routes.upsert(
            persona,
            VendorRoute::Codex {
                thread_id: "shared-thread".into(),
                cwd: None,
            },
            At::from_unix_millis(1),
        );
    }
    routes.save(Some(&path)).unwrap();
    let snapshot = crate::discovery::DiscoveryStoreSnapshot::default();
    let full = crate::discovery::lookup_sessions(&snapshot, RouteFiles::for_home(Some(tmp.path())));
    for requested in ["alice", "bob", "shared-thread"] {
        let fast = crate::discovery::lookup_one_route_session(
            &snapshot,
            RouteFiles::for_home(Some(tmp.path())),
            requested,
        );
        let full_match = full
            .iter()
            .find(|s| s.id == requested || s.persona.as_deref() == Some(requested));
        assert_eq!(fast.as_ref(), full_match, "{requested}");
    }
}

// ---- item 3: lazy route lookup ----

mod route_lookup {
    use std::cell::RefCell;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use fl_core::at::At;
    use fl_wire::dispatcher::{
        PushError, ROUTE_REDISCOVERY_INTERVAL, push_operator_prompt_to_route,
    };
    use fl_wire::identity::{RouteTable, VendorRoute};
    use tempfile::TempDir;

    use crate::discovery::cost_counters::measure;
    use crate::discovery::{RouteFiles, note_route_file_scan, route_table_path};
    use crate::lifecycle::{
        RouteLookup, RouteQuery, Undeliverable, dispatch_once, dispatch_with_rediscovery,
        lookup_route, undeliverable,
    };

    pub(super) fn routes_file(home: &Path) -> PathBuf {
        route_table_path(Some(home)).unwrap()
    }

    pub(super) fn save_route(home: &Path, persona: &str, route: VendorRoute) {
        let path = routes_file(home);
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert(persona, route, At::from_unix_millis(1));
        routes.save(Some(&path)).unwrap();
    }

    /// The hub scanned the host and saved the scan to `home`'s route file just now.
    pub(super) fn scanned_just_now(home: &Path) {
        note_route_file_scan(RouteFiles::for_home(Some(home)), Instant::now());
    }

    /// Wait for a closed listener to stop accepting connections. A concurrently forked test
    /// process can inherit the listener fd until exec, even after this test drops its copy.
    /// Bound the number of probes; unexpected errors are not a refusal.
    fn wait_for_connection_refusal(socket_path: &Path) {
        for _ in 0..32 {
            match UnixStream::connect(socket_path) {
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => return,
                Err(error) => panic!(
                    "{}: unexpected connect error: {error}",
                    socket_path.display()
                ),
                Ok(stream) => drop(stream),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "{} remained connectable after listener close",
            socket_path.display()
        );
    }

    /// A webhook route whose socket file exists (the cheap lookup check passes), with nothing
    /// listening on it: a connect is refused.
    fn refusing_webhook(home: &Path, name: &str) -> VendorRoute {
        let socket_path = home.join(name);
        drop(UnixListener::bind(&socket_path).unwrap());
        wait_for_connection_refusal(&socket_path);
        VendorRoute::Webhook { socket_path }
    }

    #[test]
    fn refusal_waits_for_a_retained_listener_copy_to_close() {
        let home = TempDir::new().unwrap();
        let path = home.path().join("retained.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let retained = listener.try_clone().unwrap();
        drop(listener);
        // A copied listener models the fd held by a child between fork and exec.
        assert!(UnixStream::connect(&path).is_ok());
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(retained);
        });
        wait_for_connection_refusal(&path);
        closer.join().unwrap();
        assert_eq!(
            UnixStream::connect(&path).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
    }

    /// What each connection made to `listener` so far carried, in order. Every send under test
    /// has returned by then, so each of its connections waits in the listener's backlog.
    pub(super) fn connections(listener: &UnixListener) -> Vec<String> {
        use std::io::Read;
        listener.set_nonblocking(true).unwrap();
        let mut carried = Vec::new();
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut text = String::new();
                    stream.read_to_string(&mut text).unwrap();
                    carried.push(text);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return carried,
                Err(e) => panic!("accept: {e}"),
            }
        }
    }

    /// A webhook route with a listener; the listener must outlive the test's dispatch.
    fn listening_webhook(home: &Path, name: &str) -> (VendorRoute, UnixListener) {
        let socket_path = home.join(name);
        let listener = UnixListener::bind(&socket_path).unwrap();
        (VendorRoute::Webhook { socket_path }, listener)
    }

    pub(super) fn agy(conversation_id: &str) -> VendorRoute {
        VendorRoute::Agy {
            conversation_id: conversation_id.into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        }
    }

    fn claude(session_id: &str, pid: u32) -> VendorRoute {
        VendorRoute::Claude {
            pid,
            session_id: session_id.into(),
            socket_path: PathBuf::from("/nonexistent/claude.sock"),
            key_path: None,
        }
    }

    /// The host now runs Claude session `session_id` for `persona` (its session record).
    fn host_runs_claude(home: &Path, persona: &str, session_id: &str) {
        let sessions = home.join(".claude").join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::write(
            sessions.join("4242.json"),
            serde_json::json!({
                "name": persona,
                "sessionId": session_id,
                "messagingSocketPath": home.join("new.sock"),
            })
            .to_string(),
        )
        .unwrap();
    }

    fn by_persona(persona: &str) -> RouteQuery<'_> {
        RouteQuery {
            persona: Some(persona),
            fallback_session_id: persona,
            session_id: None,
            allow_empty_id_placeholder: false,
            preferred_vendor: None,
        }
    }

    fn claude_session_id(route: &VendorRoute) -> &str {
        match route {
            VendorRoute::Claude { session_id, .. } => session_id,
            _ => "",
        }
    }

    fn conversation(found: &Option<RouteLookup>) -> Option<(bool, String)> {
        match found {
            Some(RouteLookup::Saved(VendorRoute::Agy {
                conversation_id, ..
            })) => Some((false, conversation_id.clone())),
            Some(RouteLookup::Scanned(VendorRoute::Agy {
                conversation_id, ..
            })) => Some((true, conversation_id.clone())),
            _ => None,
        }
    }

    // -- which saved routes a lookup trusts --

    #[test]
    fn a_fresh_saved_route_that_serves_the_session_is_used_without_a_scan() {
        let home = TempDir::new().unwrap();
        save_route(home.path(), "ada", agy("conv-ada"));
        scanned_just_now(home.path());
        let query = RouteQuery {
            persona: Some("ada"),
            fallback_session_id: "conv-ada",
            session_id: Some("conv-ada"),
            allow_empty_id_placeholder: false,
            preferred_vendor: None,
        };
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), query));
        assert_eq!(found, Some(RouteLookup::Saved(agy("conv-ada"))));
        assert_eq!(costs.route_scans, 0);
        // By persona alone too.
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), by_persona("ada")));
        assert_eq!(found, Some(RouteLookup::Saved(agy("conv-ada"))));
        assert_eq!(costs.route_scans, 0);
        // A route that names no session (a webhook) serves any session id.
        let (hook, _listener) = listening_webhook(home.path(), "bob.sock");
        save_route(home.path(), "bob", hook.clone());
        let query = RouteQuery {
            persona: Some("bob"),
            fallback_session_id: "webhook-bob",
            session_id: Some("webhook-bob"),
            allow_empty_id_placeholder: false,
            preferred_vendor: None,
        };
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), query));
        assert_eq!(
            (found, costs.route_scans),
            (Some(RouteLookup::Saved(hook)), 0)
        );
    }

    #[test]
    fn a_saved_route_to_the_old_conversation_rescans_for_the_new_session() {
        let home = TempDir::new().unwrap();
        // The saved table still names ada's old conversation; the host runs her new one.
        save_route(home.path(), "ada", claude("old-sid", 0));
        host_runs_claude(home.path(), "ada", "new-sid");
        scanned_just_now(home.path());
        let query = RouteQuery {
            persona: Some("ada"),
            fallback_session_id: "new-sid",
            session_id: Some("new-sid"),
            allow_empty_id_placeholder: false,
            preferred_vendor: None,
        };
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), query));
        let Some(RouteLookup::Scanned(route)) = found else {
            panic!("expected a scanned route, got {found:?}");
        };
        assert_eq!(claude_session_id(&route), "new-sid");
        assert_eq!(costs.route_scans, 1);
        // The scan was saved: the next lookup for the new session needs none.
        let (again, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), query));
        assert!(
            matches!(again, Some(RouteLookup::Saved(ref r)) if claude_session_id(r) == "new-sid")
        );
        assert_eq!(costs.route_scans, 0);
    }

    #[test]
    fn a_saved_table_older_than_the_rediscovery_interval_rescans() {
        let home = TempDir::new().unwrap();
        super::write_agy_identity(home.path(), "conv-ada", "ada");
        save_route(home.path(), "ada", agy("conv-ada"));
        // Never scanned in this process: the saved table may be any age.
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), by_persona("ada")));
        assert_eq!(conversation(&found), Some((true, "conv-ada".into())));
        assert_eq!(costs.route_scans, 1);

        let other = TempDir::new().unwrap();
        super::write_agy_identity(other.path(), "conv-ada", "ada");
        save_route(other.path(), "ada", agy("conv-ada"));
        let long_ago = Instant::now()
            .checked_sub(ROUTE_REDISCOVERY_INTERVAL + Duration::from_secs(1))
            .unwrap();
        note_route_file_scan(RouteFiles::for_home(Some(other.path())), long_ago);
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(other.path())), by_persona("ada")));
        assert_eq!(conversation(&found), Some((true, "conv-ada".into())));
        assert_eq!(costs.route_scans, 1, "older than the interval: scanned");
        // That scan made the table fresh again.
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(other.path())), by_persona("ada")));
        assert_eq!(conversation(&found), Some((false, "conv-ada".into())));
        assert_eq!(costs.route_scans, 0);
    }

    #[test]
    fn a_miss_scans_once_and_saves_so_the_next_lookup_needs_no_scan() {
        let home = TempDir::new().unwrap();
        super::write_ferris_transcript(home.path(), 2);
        let (first, cold) = measure(|| {
            lookup_route(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ferris"),
            )
        });
        assert_eq!(conversation(&first), Some((true, "conv-ferris-1".into())));
        assert_eq!(cold.route_scans, 1);
        let saved = RouteTable::load(Some(&routes_file(home.path())));
        assert!(saved.get("ferris").is_some(), "the scan was saved");
        let (second, warm) = measure(|| {
            lookup_route(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ferris"),
            )
        });
        assert_eq!(conversation(&second), Some((false, "conv-ferris-1".into())));
        assert_eq!(warm.route_scans, 0);
        // By session id too, when no persona has a route.
        let (by_id, costs) = measure(|| {
            lookup_route(
                RouteFiles::for_home(Some(home.path())),
                RouteQuery {
                    persona: None,
                    fallback_session_id: "conv-x",
                    session_id: None,
                    allow_empty_id_placeholder: false,
                    preferred_vendor: None,
                },
            )
        });
        assert_eq!(by_id, None, "no route matches: scanned");
        assert_eq!(costs.route_scans, 1);
    }

    #[test]
    fn a_dead_saved_route_is_rescanned() {
        let home = TempDir::new().unwrap();
        let dead = VendorRoute::Webhook {
            socket_path: home.path().join("gone.sock"),
        };
        save_route(home.path(), "ada", dead.clone());
        scanned_just_now(home.path());
        let (found, costs) =
            measure(|| lookup_route(RouteFiles::for_home(Some(home.path())), by_persona("ada")));
        // Discovery keeps a webhook route, so the scan finds the same one.
        assert_eq!(found, Some(RouteLookup::Scanned(dead)));
        assert_eq!(costs.route_scans, 1);
    }

    // -- the pre-delivery check and the single send --

    #[test]
    fn the_pre_delivery_check_names_each_refusal() {
        let home = TempDir::new().unwrap();
        assert_eq!(
            undeliverable(&VendorRoute::Webhook {
                socket_path: home.path().join("gone.sock")
            }),
            Some(Undeliverable::NoSocket)
        );
        // The check never connects, so a socket file that refuses passes it: the push finds the
        // refusal.
        assert_eq!(
            undeliverable(&refusing_webhook(home.path(), "dead.sock")),
            None
        );
        let (live, listener) = listening_webhook(home.path(), "live.sock");
        assert_eq!(undeliverable(&live), None);
        assert!(
            connections(&listener).is_empty(),
            "the check opened a connection to the receiver"
        );
        // No process can have this pid (it is above the kernel's pid limit).
        assert_eq!(
            undeliverable(&claude("sid", 4_000_000_000)),
            Some(Undeliverable::ProcessGone { pid: 4_000_000_000 })
        );
        assert_eq!(undeliverable(&claude("sid", std::process::id())), None);
        assert_eq!(undeliverable(&claude("sid", 0)), None, "no pid: no check");
        assert_eq!(undeliverable(&agy("conv")), None, "no cheap check");
    }

    #[test]
    fn a_prompt_to_a_missing_socket_goes_once_to_the_new_route() {
        let home = TempDir::new().unwrap();
        save_route(
            home.path(),
            "ada",
            VendorRoute::Webhook {
                socket_path: home.path().join("gone.sock"),
            },
        );
        host_runs_claude(home.path(), "ada", "new-sid");
        scanned_just_now(home.path());
        let tried = RefCell::new(Vec::new());
        let (outcome, costs) = measure(|| {
            dispatch_with_rediscovery(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ada"),
                |route| {
                    tried.borrow_mut().push(route.clone());
                    Ok("delivered")
                },
            )
        });
        assert_eq!(outcome, Some(Ok("delivered")));
        let tried = tried.into_inner();
        assert_eq!(tried.len(), 1, "one send, and none to the missing socket");
        assert_eq!(claude_session_id(&tried[0]), "new-sid");
        assert_eq!(costs.route_scans, 1);
        let saved = RouteTable::load(Some(&routes_file(home.path())));
        assert_eq!(
            saved.get("ada").map(|e| claude_session_id(&e.route)),
            Some("new-sid")
        );
    }

    #[test]
    fn a_prompt_whose_connect_is_refused_goes_to_the_new_route() {
        let home = TempDir::new().unwrap();
        let old = refusing_webhook(home.path(), "old.sock");
        save_route(home.path(), "ada", old.clone());
        host_runs_claude(home.path(), "ada", "new-sid");
        scanned_just_now(home.path());
        let tried = RefCell::new(Vec::new());
        let (outcome, costs) = measure(|| {
            dispatch_with_rediscovery(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ada"),
                |route| {
                    tried.borrow_mut().push(route.clone());
                    match route {
                        // The real push: the refused connect delivered nothing.
                        VendorRoute::Webhook { .. } => {
                            push_operator_prompt_to_route(route, "owner", "hi").map(|()| "webhook")
                        }
                        _ => Ok("delivered"),
                    }
                },
            )
        });
        assert_eq!(outcome, Some(Ok("delivered")));
        let tried = tried.into_inner();
        assert_eq!(tried.len(), 2, "the refused push, then the new route");
        assert_eq!(tried[0], old);
        assert_eq!(claude_session_id(&tried[1]), "new-sid");
        assert_eq!(costs.route_scans, 1);
    }

    #[test]
    fn a_prompt_to_a_webhook_route_opens_exactly_one_connection() {
        let home = TempDir::new().unwrap();
        let (hook, listener) = listening_webhook(home.path(), "ada.sock");
        save_route(home.path(), "ada", hook);
        scanned_just_now(home.path());
        let outcome = dispatch_with_rediscovery(
            RouteFiles::for_home(Some(home.path())),
            by_persona("ada"),
            |route| push_operator_prompt_to_route(route, "owner", "hi"),
        );
        assert_eq!(outcome, Some(Ok(())));
        let carried = connections(&listener);
        assert_eq!(carried.len(), 1, "one connection per push: {carried:?}");
        assert_eq!(carried[0].lines().count(), 1);
        assert!(carried[0].contains("\"operator_prompt\""));
    }

    #[test]
    fn a_failure_after_delivery_is_not_retried() {
        let home = TempDir::new().unwrap();
        let (hook, _listener) = listening_webhook(home.path(), "ada.sock");
        save_route(home.path(), "ada", hook.clone());
        // A newer route exists, so a retry would have somewhere to go.
        host_runs_claude(home.path(), "ada", "new-sid");
        scanned_just_now(home.path());
        let tried = RefCell::new(Vec::new());
        let (outcome, costs) = measure(|| {
            dispatch_with_rediscovery(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ada"),
                |route| {
                    tried.borrow_mut().push(route.clone());
                    Err::<(), _>(PushError::Failed(
                        "connection reset after the write".to_string(),
                    ))
                },
            )
        });
        assert_eq!(
            outcome,
            Some(Err("connection reset after the write".to_string()))
        );
        assert_eq!(tried.into_inner(), vec![hook]);
        assert_eq!(costs.route_scans, 0);
    }

    #[test]
    fn a_refused_route_with_no_newer_one_is_sent_once_as_it_is() {
        let home = TempDir::new().unwrap();
        let dead = refusing_webhook(home.path(), "dead.sock");
        save_route(home.path(), "ada", dead.clone());
        scanned_just_now(home.path());
        let tried = RefCell::new(Vec::new());
        let (outcome, costs) = measure(|| {
            dispatch_with_rediscovery(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ada"),
                |route| {
                    tried.borrow_mut().push(route.clone());
                    Err::<(), _>(PushError::NotConnected("refused".to_string()))
                },
            )
        });
        assert_eq!(outcome, Some(Err("refused".to_string())));
        assert_eq!(
            tried.into_inner(),
            vec![dead],
            "the scan found the same route: fl-wire's refusal is returned"
        );
        assert_eq!(costs.route_scans, 1);

        // A route that a scan just found is sent once and not rescanned when it fails.
        let fresh = TempDir::new().unwrap();
        super::write_ferris_transcript(fresh.path(), 2);
        let sends = RefCell::new(0);
        let (_, costs) = measure(|| {
            dispatch_with_rediscovery(
                RouteFiles::for_home(Some(fresh.path())),
                by_persona("ferris"),
                |_| {
                    *sends.borrow_mut() += 1;
                    Err::<(), _>(PushError::NotConnected("refused".to_string()))
                },
            )
        });
        assert_eq!((*sends.borrow(), costs.route_scans), (1, 1));
    }

    #[test]
    fn a_reset_that_fails_after_its_slash_command_is_not_run_again() {
        let home = TempDir::new().unwrap();
        // The host has a newer route, so a retry would have somewhere to go: a reset still runs
        // once, on the route the lookup chose.
        save_route(home.path(), "ada", claude("old-sid", 0));
        host_runs_claude(home.path(), "ada", "new-sid");
        scanned_just_now(home.path());
        let tried = RefCell::new(Vec::new());
        let (outcome, costs) = measure(|| {
            dispatch_once(
                RouteFiles::for_home(Some(home.path())),
                by_persona("ada"),
                |route| {
                    tried
                        .borrow_mut()
                        .push(claude_session_id(route).to_string());
                    Err::<(), _>("/clear landed; the reforge prompt failed".to_string())
                },
            )
        });
        assert_eq!(
            outcome,
            Some(Err("/clear landed; the reforge prompt failed".to_string()))
        );
        assert_eq!(tried.into_inner(), vec!["old-sid".to_string()]);
        assert_eq!(costs.route_scans, 0);
    }

    #[test]
    fn saving_a_scan_keeps_a_route_registered_while_it_ran() {
        let home = TempDir::new().unwrap();
        let path = routes_file(home.path());
        save_route(home.path(), "old", agy("conv-old"));
        let base = RouteTable::load(Some(&path));
        let mut scanned = base.clone();
        scanned.upsert("found", agy("conv-found"), At::from_unix_millis(5));
        // The daemon registers a route after the scan started.
        save_route(home.path(), "registered", agy("conv-registered"));
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &base,
            &scanned,
            Instant::now(),
        );
        let saved = RouteTable::load(Some(&path));
        for persona in ["old", "found", "registered"] {
            assert!(saved.get(persona).is_some(), "{persona} kept");
        }
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files left");
    }

    #[test]
    fn hub_save_route_scan_keeps_external_registration_after_hosted_codex_release() {
        for (restamp, prior_alias) in [(false, false), (true, true)] {
            let home = TempDir::new().unwrap();
            let path = routes_file(home.path());
            let hosted = VendorRoute::codex("hosted-thread".into(), None);
            let external = VendorRoute::codex("external-thread".into(), None);
            let mut base = RouteTable::default();
            base.upsert_explicit_with_meta(
                "ada",
                hosted,
                At::from_unix_millis(10),
                Some("codex:ada".into()),
                Some("01900000-0000-7000-8000-000000000001".into()),
                false,
            );
            assert!(
                base.get("ada")
                    .unwrap()
                    .registered_hosted_launch("ada")
                    .is_some()
            );
            if prior_alias {
                base.upsert_explicit(
                    "stale-alias",
                    VendorRoute::codex("independent-thread".into(), None),
                    At::from_unix_millis(10),
                );
            }
            base.save(Some(&path)).unwrap();

            let mut scanned = base.clone();
            if restamp {
                scanned.entries.get_mut("ada").unwrap().updated_at = At::from_unix_millis(30);
            }
            scanned.upsert("stale-alias", external.clone(), At::from_unix_millis(30));
            let alias = scanned.get("stale-alias").unwrap();
            assert_eq!(alias.route, external);
            assert_eq!(alias.explicit, prior_alias);
            scanned.upsert("found", agy("conv-found"), At::from_unix_millis(30));

            // The current writer released the hosted route and registered the external chat.
            let mut live = base.clone();
            live.entries.remove("ada");
            live.upsert_explicit("ada", external, At::from_unix_millis(20));
            live.save(Some(&path)).unwrap();

            crate::discovery::save_route_scan(
                RouteFiles::for_home(Some(home.path())),
                &base,
                &scanned,
                Instant::now(),
            );
            let saved = RouteTable::load(Some(&path));
            assert_eq!(saved.get("ada"), live.get("ada"));
            assert_eq!(saved.get("stale-alias"), live.get("stale-alias"));
            assert_eq!(saved.get("found"), scanned.get("found"));
        }
    }

    #[test]
    fn a_route_a_teardown_removed_during_the_scan_stays_removed() {
        let home = TempDir::new().unwrap();
        let path = routes_file(home.path());
        save_route(home.path(), "ada", agy("conv-ada"));
        save_route(home.path(), "bob", agy("conv-bob"));
        let base = RouteTable::load(Some(&path));
        // The scan left `ada` as it was and learned `found`.
        let mut scanned = base.clone();
        scanned.upsert("found", agy("conv-found"), At::from_unix_millis(5));
        // A teardown removes `ada` while the scan runs.
        assert_eq!(
            crate::lifecycle::remove_routes(RouteFiles::for_home(Some(home.path())), &["ada"], &[]),
            1
        );
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &base,
            &scanned,
            Instant::now(),
        );
        let saved = RouteTable::load(Some(&path));
        assert!(saved.get("ada").is_none(), "the removal is not undone");
        assert!(saved.get("bob").is_some() && saved.get("found").is_some());
    }

    #[test]
    fn a_route_the_scan_changed_is_saved_even_when_removed_meanwhile() {
        let home = TempDir::new().unwrap();
        let path = routes_file(home.path());
        save_route(home.path(), "ada", agy("conv-old"));
        let base = RouteTable::load(Some(&path));
        let mut scanned = base.clone();
        // The scan found ada's new conversation: that is news, not a stale copy.
        scanned.upsert("ada", agy("conv-new"), At::from_unix_millis(9));
        crate::lifecycle::remove_routes(RouteFiles::for_home(Some(home.path())), &["ada"], &[]);
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &base,
            &scanned,
            Instant::now(),
        );
        let saved = RouteTable::load(Some(&path));
        assert_eq!(saved.get("ada").map(|e| &e.route), Some(&agy("conv-new")));
    }

    #[test]
    fn a_teardown_waits_for_a_hub_save_in_progress() {
        let home = TempDir::new().unwrap();
        let path = routes_file(home.path());
        save_route(home.path(), "ada", agy("conv-ada"));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let remover = crate::discovery::with_route_file_lock(|| {
            let home = home.path().to_path_buf();
            let remover = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                crate::lifecycle::remove_routes(RouteFiles::for_home(Some(&home)), &["ada"], &[])
            });
            started_rx.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(
                RouteTable::load(Some(&path)).get("ada").is_some(),
                "the removal waits while another hub writer holds the file"
            );
            remover
        });
        assert_eq!(remover.join().unwrap(), 1);
        assert!(RouteTable::load(Some(&path)).get("ada").is_none());
    }

    #[test]
    fn hub_save_route_scan_replaces_scan_stamped_passive_agy_with_newer_codex_and_keeps_concurrent_explicit()
     {
        for initial_identity in [None, Some(At::from_unix_millis(9000))] {
            for concurrent_explicit in [false, true] {
                let home = TempDir::new().unwrap();
                let path = routes_file(home.path());
                let agy_transcript = home
                    .path()
                    .join(".gemini/antigravity-cli/brain/conv-kayla-100/.system_generated/logs/transcript.jsonl");
                std::fs::create_dir_all(agy_transcript.parent().unwrap()).unwrap();
                std::fs::write(
                    &agy_transcript,
                    "{\"type\":\"USER_INPUT\",\"content\":\"fl wire register Kayla\"}\n",
                )
                .unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&agy_transcript)
                    .unwrap()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_millis(100))
                    .unwrap();

                let codex_tid = "01900000-0000-7000-8000-000000000209";
                let codex_rollout = home.path().join(format!(
                    ".codex/sessions/2026/11/09/rollout-2026-11-09T00-00-00-{codex_tid}.jsonl"
                ));
                std::fs::create_dir_all(codex_rollout.parent().unwrap()).unwrap();
                std::fs::write(
                    &codex_rollout,
                    format!(
                        "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{codex_tid}\",\"cwd\":\"/tmp\"}}}}\n\
                         {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"fl wire register Kayla\"}}]}}}}\n"
                    ),
                )
                .unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&codex_rollout)
                    .unwrap()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_millis(200))
                    .unwrap();

                let mut base = RouteTable::default();
                base.entries.insert(
                    "kayla".into(),
                    fl_wire::identity::RouteEntry {
                        persona: "kayla".into(),
                        route: agy("conv-kayla-100"),
                        updated_at: At::from_unix_millis(9000),
                        identity_at: initial_identity.clone(),
                        explicit: false,
                        hosted_id: None,
                        hydration_generation: None,
                        registered_hosted_native_id: None,
                        external_rebind_from: None,
                        pid_start_time: None,
                    },
                );
                base.save(Some(&path)).unwrap();

                let mut scanned = RouteTable::load(Some(&path));
                scanned.discover_routes(Some(home.path()), At::from_unix_millis(9500));

                if concurrent_explicit {
                    let mut live_writer = RouteTable::load(Some(&path));
                    live_writer.upsert_explicit(
                        "kayla",
                        agy("conv-explicit-9200"),
                        At::from_unix_millis(9200),
                    );
                    live_writer.save(Some(&path)).unwrap();
                }

                crate::discovery::save_route_scan(
                    RouteFiles::for_home(Some(home.path())),
                    &base,
                    &scanned,
                    Instant::now(),
                );
                let saved = RouteTable::load(Some(&path));
                let entry = saved.get("kayla").expect("kayla in saved routes");
                if concurrent_explicit {
                    assert!(entry.explicit);
                    assert_eq!(entry.route, agy("conv-explicit-9200"));
                } else {
                    assert!(
                        matches!(&entry.route, VendorRoute::Codex { thread_id, .. } if thread_id == codex_tid),
                        "init={initial_identity:?}: expected Codex(200), got {entry:?}"
                    );
                    assert_eq!(entry.identity_at, Some(At::from_unix_millis(200)));
                }
            }
        }
    }

    #[test]
    fn hub_route_scan_preserves_a_partially_decodable_snapshot() {
        let home = tempfile::tempdir().unwrap();
        let path = crate::discovery::route_table_path(Some(home.path())).unwrap();
        let mut base = RouteTable::default();
        base.upsert(
            "unrelated",
            VendorRoute::Codex {
                thread_id: "before-scan".into(),
                cwd: None,
            },
            At::from_unix_millis(100),
        );
        base.save(Some(&path)).unwrap();
        let mut scanned = base.clone();
        scanned.upsert(
            "other",
            VendorRoute::Codex {
                thread_id: "from-scan".into(),
                cwd: None,
            },
            At::from_unix_millis(200),
        );
        let damaged =
            br#"{"unrelated":{"vendor":"codex","thread_id":"before-scan"},"missing":null}"#;
        std::fs::write(&path, damaged).unwrap();
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &base,
            &scanned,
            Instant::now(),
        );
        assert_eq!(std::fs::read(&path).unwrap(), damaged);

        base.save(Some(&path)).unwrap();
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &base,
            &scanned,
            Instant::now(),
        );
        let saved = RouteTable::load(Some(&path));
        assert_eq!(saved.get("unrelated"), base.get("unrelated"));
        assert_eq!(saved.get("other"), scanned.get("other"));
    }

    #[test]
    fn hub_save_route_scan_performs_zero_writes_across_advancing_active_same_session_mtimes() {
        use crate::discovery::cost_counters::ROUTE_CACHE_INVALIDATIONS;

        let home = TempDir::new().unwrap();
        let path = routes_file(home.path());
        let bin_dir = home.path().join(".local/bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let local_agy = bin_dir.join("agy");
        std::fs::write(&local_agy, b"#!/bin/sh\n").unwrap();

        let agy_transcript = home
            .path()
            .join(".gemini/antigravity-cli/brain/conv-kayla-active/.system_generated/logs/transcript.jsonl");
        std::fs::create_dir_all(agy_transcript.parent().unwrap()).unwrap();
        std::fs::write(
            &agy_transcript,
            "{\"type\":\"USER_INPUT\",\"content\":\"fl wire register Kayla\"}\n",
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&agy_transcript)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_millis(100))
            .unwrap();

        let codex_tid = "01900000-0000-7000-8000-000000000210";
        let codex_rollout = home.path().join(format!(
            ".codex/sessions/2026/11/09/rollout-2026-11-09T00-00-00-{codex_tid}.jsonl"
        ));
        std::fs::create_dir_all(codex_rollout.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_rollout,
            format!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"{codex_tid}\",\"cwd\":\"/tmp\"}}}}\n\
                 {{\"type\":\"response_item\",\"payload\":{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"fl wire register Ferris\"}}]}}}}\n"
            ),
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&codex_rollout)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_millis(100))
            .unwrap();

        // Initial discovery persists the winning Agy and Codex routes once.
        let empty = RouteTable::default();
        let mut initial_scan = empty.clone();
        initial_scan.discover_routes(Some(home.path()), At::from_unix_millis(1000));
        crate::discovery::save_route_scan(
            RouteFiles::for_home(Some(home.path())),
            &empty,
            &initial_scan,
            Instant::now(),
        );
        let saved_bytes = std::fs::read(&path).unwrap();

        // Over N = 5 scans with advancing active mtimes on the same sessions, `scanned` refreshes
        // `identity_at` in memory while `save_route_scan` performs zero writes to `routes.json`.
        let inv_before = ROUTE_CACHE_INVALIDATIONS.with(std::cell::Cell::get);
        for (i, mtime) in [200_u64, 300, 400, 500, 600].into_iter().enumerate() {
            for file in [&agy_transcript, &codex_rollout] {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(file)
                    .unwrap()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_millis(mtime))
                    .unwrap();
            }
            let base = RouteTable::load(Some(&path));
            let mut scanned = base.clone();
            scanned.discover_routes(
                Some(home.path()),
                At::from_unix_millis(2000 + i as u64 * 100),
            );
            assert_eq!(
                scanned.get("kayla").unwrap().identity_at,
                Some(At::from_unix_millis(mtime))
            );
            assert_eq!(
                scanned.get("ferris").unwrap().identity_at,
                Some(At::from_unix_millis(mtime))
            );
            assert!(scanned.same_routes(&base));
            crate::discovery::save_route_scan(
                RouteFiles::for_home(Some(home.path())),
                &base,
                &scanned,
                Instant::now(),
            );
        }
        let inv_after = ROUTE_CACHE_INVALIDATIONS.with(std::cell::Cell::get);
        assert_eq!(
            inv_after - inv_before,
            0,
            "active same-session transcript mtime advances must cause zero routes.json writes"
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved_bytes);
    }
}

mod wire_send {
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::at::At;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_core::ids::{AgentId, MessageId};
    use fl_core::store::{AgentRegistry, MessageStore};
    use fl_wire::identity::{RouteTable, VendorRoute, hosted_codex_assistant_binding};
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{OWNER, hub_with_ferris};
    use crate::discovery::cost_counters::{Costs, measure};
    use crate::discovery::{RouteFiles, route_table_path};
    use crate::{HttpRequest, HubState, handle_http_request};

    const RECOVERY_GENERATION: &str = "01900000-0000-7000-8000-000000000002";
    const REPLACEMENT_THREAD: &str = "replacement-thread";

    fn save_webhook(state: &HubState, persona: &str, socket: &std::path::Path) {
        let path = route_table_path(state.config.home_override.as_deref()).unwrap();
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert(
            persona,
            VendorRoute::Webhook {
                socket_path: socket.to_path_buf(),
            },
            At::from_unix_millis(1),
        );
        routes.save(Some(&path)).unwrap();
    }

    fn send(state: &HubState, to: &str) -> (Value, Costs) {
        let (resp, costs) = measure(|| {
            handle_http_request(
                state,
                &HttpRequest::new("POST", "/api/v1/wire/send")
                    .with_header("Authorization", OWNER)
                    .with_json_body(&json!({ "to": to, "subject": "s", "body": "b" })),
            )
        });
        assert_eq!(resp.status, 200);
        (resp.json_value().unwrap(), costs)
    }

    /// The line the first connection to `listener` carries (fl-wire's webhook contract: one
    /// connection per JSON line, so it must carry one).
    fn first_line(listener: UnixListener) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut line)
                .unwrap();
            assert!(!line.is_empty(), "the first connection carried no line");
            line
        })
    }

    fn register_ada(state: &HubState) -> AgentId {
        state
            .open_store()
            .unwrap()
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "FerroLoop".into(),
                role: AgentRole::Assistant,
                extra_areas: Vec::new(),
                create_area: true,
                replace: false,
                at: At::from_unix_millis(1),
                by: "test".into(),
            })
            .unwrap()
            .id
    }

    fn save_ada_runtime(store: &fl_store::AnyStore, status: &str) {
        let record = serde_json::from_value(json!({
            "session_id":"codex:ada", "persona":"ada", "project":"ferroloop", "role":"assistant",
            "vendor":"codex", "node_id":"test", "hosted":true, "status":status,
            "restart_policy":"on-failure", "restart_count":1, "hydration_dispatched":false,
            "hydration_generation":RECOVERY_GENERATION,
            "vendor_session_id":REPLACEMENT_THREAD, "created_at_ms":1, "updated_at_ms":2
        }))
        .unwrap();
        crate::lifecycle::persist_hosted_session(store, &record, "test").unwrap();
    }

    fn assert_unattempted_admission(store: &fl_store::AnyStore, id: &MessageId) {
        let receipts = store.list_wire_receipts(id).unwrap();
        let [receipt] = receipts.as_slice() else {
            panic!("expected one direct receipt, got {receipts:?}");
        };
        assert_eq!(receipt.status, DeliveryStatus::Pending);
        assert_eq!(receipt.attempts, 0);
        let admissions = store.list_wire_delivery_admissions().unwrap();
        let [admission] = admissions.as_slice() else {
            panic!("expected one delivery admission, got {admissions:?}");
        };
        assert_eq!(&admission.message_id, id);
        assert!(admission.hosted.is_some());
    }

    #[test]
    fn a_fresh_saved_route_delivers_without_a_scan() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let socket = tmp.path().join("ada.sock");
        let reader = first_line(UnixListener::bind(&socket).unwrap());
        save_webhook(&state, "ada", &socket);
        super::route_lookup::scanned_just_now(tmp.path());
        let (body, costs) = send(&state, "ada");
        assert!(reader.join().unwrap().contains("\"b\""));
        assert_eq!(body["receipts"][0]["status"], "acked");
        assert_eq!(costs.route_scans, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn antigravity_inline_wire_routes_use_the_configured_vendor_home() {
        use fl_core::ferrowire::WireQueueGuardArm;

        crate::direct_quota::with_probe_lock(|| {
            let tmp = TempDir::new().unwrap();
            let state = hub_with_ferris(&tmp, 1);
            let (seed, _) = send(&state, "guard-fixture");
            let seed_id: MessageId = serde_json::from_value(seed["message"]["id"].clone()).unwrap();
            {
                let store = state.open_store().unwrap();
                let receipts = store.list_wire_receipts(&seed_id).unwrap();
                assert_eq!(
                    store.arm_wire_queue_guard(&receipts[0], true).unwrap(),
                    WireQueueGuardArm::Armed
                );
                assert!(
                    store
                        .clear_wire_queue_guard_after_no_spawn(&receipts[0])
                        .unwrap()
                );
            }

            register_ada(&state);
            let conversation = "conv-inline-wire-home";
            let native = super::AgyNativeFixture::start(tmp.path(), conversation);
            let path = route_table_path(state.config.home_override.as_deref()).unwrap();
            let mut routes = RouteTable::load(Some(&path));
            routes.upsert_explicit(
                "ada",
                VendorRoute::Agy {
                    conversation_id: conversation.into(),
                    ls_pid: Some(native.pid()),
                    ls_address: Some(native.address.clone()),
                    csrf_token: Some("fixture-token".into()),
                    agentapi_exe: Some(tmp.path().join(".local/bin/agy")),
                },
                fl_exec::stamp::now(),
            );
            routes.save(Some(&path)).unwrap();
            super::route_lookup::scanned_just_now(tmp.path());

            for recipient in ["ada", "@area:ferroloop"] {
                let (body, costs) = send(&state, recipient);
                assert_eq!(body["receipts"][0]["status"], "delivered", "{body}");
                assert_eq!(body["receipts"][0]["attempts"], 1, "{body}");
                assert_eq!(costs.route_scans, 0);
            }
            assert_eq!(
                std::fs::read_to_string(tmp.path().join(".local/bin/agy.calls")).unwrap(),
                format!("{conversation}\n{conversation}\n"),
            );
        });
    }

    #[test]
    fn hosted_codex_direct_mail_waits_for_wire_during_registration() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let agent_id = register_ada(&state);
        save_ada_runtime(&state.open_store().unwrap(), "running");
        let path = route_table_path(state.config.home_override.as_deref()).unwrap();
        let mut routes = RouteTable::load(Some(&path));
        routes.upsert_explicit_with_meta(
            "ada",
            VendorRoute::codex("previous-thread".into(), None),
            At::from_unix_millis(1),
            Some("codex:ada".into()),
            Some("01900000-0000-7000-8000-000000000001".into()),
            false,
        );
        routes.save(Some(&path)).unwrap();
        super::route_lookup::scanned_just_now(tmp.path());

        let mut queued = Vec::new();
        for address in ["ada", agent_id.as_str()] {
            let (body, costs) = send(&state, address);
            assert_eq!(body["receipts"][0]["status"], "pending");
            assert_eq!(body["receipts"][0]["attempts"], 0);
            assert_eq!(costs.route_scans, 0);
            queued
                .push(serde_json::from_value::<MessageId>(body["message"]["id"].clone()).unwrap());
        }

        let socket = tmp.path().join("external.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        save_webhook(&state, "external", &socket);
        let (body, costs) = send(&state, "external");
        assert_eq!(body["receipts"][0]["status"], "acked");
        assert_eq!(body["receipts"][0]["attempts"], 1);
        assert_eq!(costs.route_scans, 0);
        let calls = super::route_lookup::connections(&listener);
        assert_eq!(calls.len(), 1);
        assert!(calls[0].contains("\"b\""));

        let store = state.open_store().unwrap();
        let markers = store.list_wire_awaiting_daemon().unwrap();
        assert_eq!(markers.len(), queued.len());
        assert_eq!(
            store.list_wire_delivery_admissions().unwrap().len(),
            queued.len()
        );
        for id in queued {
            assert!(markers.iter().any(|(marked, _)| marked == &id));
        }
    }

    #[test]
    fn direct_wire_send_preserves_admission_when_hosted_ownership_starts_before_push() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use fl_wire::daemon::{
            DaemonConfig, LocalClient, LocalRequest, LocalResponse, spawn_daemon,
        };

        // Native queue uses a process-wide executable override. Keep it local to this test.
        const CHILD: &str = "FL_TEST_HUB_HOSTED_REPLACEMENT_CALLS";
        let Some(calls) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let home = TempDir::new().unwrap();
            let bin = home.path().join("codex");
            let calls = home.path().join("codex.calls");
            std::fs::write(
                &bin,
                "#!/bin/sh\nset -eu\ntest \"$1\" = queue\ntest \"$2\" = --thread\nprintf '%s\\n' \"$3\" >> \"$0.calls\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "latency_tests::wire_send::direct_wire_send_preserves_admission_when_hosted_ownership_starts_before_push",
                    "--nocapture",
                ])
                .env_clear()
                .env(CHILD, &calls)
                .env("HOME", home.path())
                .env("PATH", home.path())
                .env("FL_WIRE_CODEX_BIN", &bin)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "replacement fixture failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(calls).unwrap(),
                format!("{REPLACEMENT_THREAD}\n")
            );
            return;
        };

        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let agent_id = register_ada(&state);
        let socket = tmp.path().join("ada.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        save_webhook(&state, "ada", &socket);
        super::route_lookup::scanned_just_now(tmp.path());

        crate::api::BEFORE_WIRE_DELIVERY_CLAIM.set(Some(Box::new(|store, message| {
            assert!(
                hosted_codex_assistant_binding(store, "ada")
                    .unwrap()
                    .is_none()
            );
            assert_unattempted_admission(store, &message.id);
            save_ada_runtime(store, "running");
        })));
        let (body, _) = send(&state, agent_id.as_str());
        assert_eq!(body["receipts"][0]["status"], "pending");
        assert_eq!(body["receipts"][0]["attempts"], 0);
        assert!(super::route_lookup::connections(&listener).is_empty());

        let id = serde_json::from_value(body["message"]["id"].clone()).unwrap();
        let path = state.config.store_path.clone();
        drop(state);
        let reopen = || Arc::new(fl_store::open_store(&path).unwrap());
        let reopened = reopen();
        assert!(
            hosted_codex_assistant_binding(reopened.as_ref(), "ada")
                .unwrap()
                .is_some()
        );
        assert_unattempted_admission(&reopened, &id);

        let config = DaemonConfig {
            node_id: "hub-recovery-test".into(),
            host: "hub-recovery-test".into(),
            socket_path: tmp.path().join("wire.sock"),
            routes_path: route_table_path(Some(tmp.path())),
            home_override: Some(tmp.path().to_path_buf()),
            listen_addr: None,
            peers: Vec::new(),
            psk: Vec::new(),
        };
        let mut waiting = spawn_daemon(Arc::clone(&reopened), config.clone()).unwrap();
        assert_unattempted_admission(&reopened, &id);
        let codex_home = tmp.path().join(".codex");
        std::fs::create_dir(&codex_home).unwrap();
        std::fs::write(
            codex_home.join("session_index.jsonl"),
            json!({"id": REPLACEMENT_THREAD, "persona": "ada"}).to_string(),
        )
        .unwrap();
        let routes_path = config.routes_path.as_deref();
        {
            // A route refresh reads the saved table. Let passive discovery write it first.
            let _writer = RouteTable::lock_registration_file(routes_path.unwrap()).unwrap();
            let mut routes = RouteTable::load_for_write(routes_path).unwrap();
            routes.discover_routes(Some(tmp.path()), fl_exec::stamp::now());
            routes.save(routes_path).unwrap();
        }
        let request = |socket: &std::path::Path, request: LocalRequest| {
            LocalClient::connect(socket, Duration::from_secs(3))
                .unwrap()
                .request(&request)
                .unwrap()
        };
        assert!(matches!(
            request(waiting.socket_path(), LocalRequest::RefreshRoutes),
            LocalResponse::RoutesRefreshed
        ));
        assert!(
            RouteTable::load(routes_path)
                .get("ada")
                .is_some_and(|entry| {
                    entry.route.session_identity() == Some(("codex", REPLACEMENT_THREAD))
                        && entry.registered_hosted_launch("ada").is_none()
                })
        );
        assert_unattempted_admission(&reopened, &id);
        assert!(!calls.exists());
        waiting.stop();
        drop(reopened);

        let reopened = reopen();
        let mut restarted = spawn_daemon(Arc::clone(&reopened), config).unwrap();
        assert_unattempted_admission(&reopened, &id);
        let response = request(
            restarted.socket_path(),
            LocalRequest::RegisterRoute {
                persona: "ada".into(),
                route: VendorRoute::codex(REPLACEMENT_THREAD.into(), None),
                explicit: true,
                replace: true,
                hosted_id: Some("codex:ada".into()),
                hydration_generation: Some(RECOVERY_GENERATION.into()),
                hosted_session_verified: true,
                unverified_process: true,
            },
        );
        assert!(matches!(response, LocalResponse::RouteRegistered));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let receipts = reopened.list_wire_receipts(&id).unwrap();
            if receipts[0].status == DeliveryStatus::Delivered {
                assert_eq!(receipts[0].attempts, 1);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "replacement receipt: {receipts:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        restarted.stop();
        assert!(reopened.list_wire_delivery_admissions().unwrap().is_empty());
        assert!(super::route_lookup::connections(&listener).is_empty());
    }

    #[test]
    fn direct_wire_send_retries_the_claim_when_runtime_changes_without_hosted_ownership() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let socket = tmp.path().join("ada.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        save_webhook(&state, "ada", &socket);
        super::route_lookup::scanned_just_now(tmp.path());

        crate::api::BEFORE_WIRE_DELIVERY_CLAIM.set(Some(Box::new(|store, message| {
            assert_unattempted_admission(store, &message.id);
            save_ada_runtime(store, "stopped");
            assert!(
                hosted_codex_assistant_binding(store, "ada")
                    .unwrap()
                    .is_none()
            );
        })));
        let (body, _) = send(&state, "ada");
        assert_eq!(body["receipts"][0]["status"], "acked");
        assert_eq!(body["receipts"][0]["attempts"], 1);
        assert_eq!(super::route_lookup::connections(&listener).len(), 1);
        assert!(
            state
                .open_store()
                .unwrap()
                .list_wire_delivery_admissions()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_stale_saved_table_is_scanned_once_before_the_push() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let socket = tmp.path().join("ada.sock");
        let reader = first_line(UnixListener::bind(&socket).unwrap());
        save_webhook(&state, "ada", &socket);
        let long_ago = std::time::Instant::now()
            .checked_sub(
                fl_wire::dispatcher::ROUTE_REDISCOVERY_INTERVAL + std::time::Duration::from_secs(1),
            )
            .unwrap();
        crate::discovery::note_route_file_scan(RouteFiles::for_home(Some(tmp.path())), long_ago);
        let (body, costs) = send(&state, "ada");
        assert!(reader.join().unwrap().contains("\"b\""));
        assert_eq!(body["receipts"][0]["status"], "acked");
        assert_eq!(
            costs.route_scans, 1,
            "every recipient had a route, the table was old"
        );
        // The scan was saved: the next send needs none.
        let socket_two = tmp.path().join("ada-2.sock");
        let reader = first_line(UnixListener::bind(&socket_two).unwrap());
        save_webhook(&state, "ada", &socket_two);
        let (_, costs) = send(&state, "ada");
        assert!(reader.join().unwrap().contains("\"b\""));
        assert_eq!(costs.route_scans, 0);
    }

    #[test]
    fn a_recipient_with_no_saved_route_scans_once() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let (body, costs) = send(&state, "nobody");
        assert_eq!(body["receipts"][0]["status"], "pending");
        assert_eq!(costs.route_scans, 1);
    }

    #[test]
    fn a_saved_route_that_refuses_scans_once_and_stays_pending() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        save_webhook(&state, "ada", &tmp.path().join("gone.sock"));
        super::route_lookup::scanned_just_now(tmp.path());
        let (body, costs) = send(&state, "ada");
        assert_eq!(body["receipts"][0]["status"], "pending");
        assert_eq!(
            body["receipts"][0]["attempts"], 1,
            "one push, never repeated"
        );
        assert_eq!(
            costs.route_scans, 1,
            "the pre-delivery check refused: one rescan"
        );

        // A socket file that refuses: the push itself finds the refusal, scans once, and the
        // scan finds the same route, so the receipt stays pending after one push.
        let socket = tmp.path().join("dead.sock");
        drop(UnixListener::bind(&socket).unwrap());
        save_webhook(&state, "ada", &socket);
        super::route_lookup::scanned_just_now(tmp.path());
        let (body, costs) = send(&state, "ada");
        assert_eq!(body["receipts"][0]["status"], "pending");
        assert_eq!(body["receipts"][0]["attempts"], 1);
        assert_eq!(costs.route_scans, 1, "the refused push: one rescan");
    }

    #[test]
    fn a_push_to_a_webhook_route_opens_exactly_one_connection() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        let socket = tmp.path().join("ada.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        save_webhook(&state, "ada", &socket);
        super::route_lookup::scanned_just_now(tmp.path());
        let (body, costs) = send(&state, "ada");
        assert_eq!(body["receipts"][0]["status"], "acked");
        assert_eq!(costs.route_scans, 0);
        let carried = super::route_lookup::connections(&listener);
        assert_eq!(carried.len(), 1, "one connection per push: {carried:?}");
        assert_eq!(carried[0].lines().count(), 1);
        assert!(carried[0].contains("\"b\""));
    }

    #[test]
    fn a_send_with_nothing_to_deliver_never_scans() {
        let tmp = TempDir::new().unwrap();
        let state = hub_with_ferris(&tmp, 1);
        // Never scanned in this process, so the saved table is not fresh: a send with a
        // recipient to deliver would scan. A send with no receipt to deliver must not.
        assert!(!crate::discovery::saved_routes_fresh(
            RouteFiles::for_home(Some(tmp.path())),
            std::time::Instant::now()
        ));
        let (body, costs) = send(&state, "@area:no-such-area");
        assert_eq!(body["receipts"], json!([]));
        assert_eq!(costs.route_scans, 0);
        // The same stale table, with a recipient to deliver: one scan.
        let (_, costs) = send(&state, "nobody");
        assert_eq!(costs.route_scans, 1);
    }
}

// ---- item 4: one bulk receipt read for the wire message list ----

mod wire_messages {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::at::At;
    use fl_core::ferrowire::{
        DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress,
    };
    use fl_core::store::{AgentRegistry, MessageStore};
    use fl_store::{AnyStore, BackendKind};
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{get, hub_with_ferris};
    use crate::{HttpResponse, HubState};

    /// The list as the handler built it before: one `list_wire_receipts` per message.
    fn per_message_reference(store: &AnyStore, unread_only: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for (_seq, msg) in store.wire_messages_after(0).unwrap() {
            let receipts = store.list_wire_receipts(&msg.id).unwrap_or_default();
            if unread_only && receipts.iter().all(|r| r.status == DeliveryStatus::Acked) {
                continue;
            }
            out.push(json!({ "message": msg, "receipts": receipts }));
        }
        HttpResponse::json(200, json!({ "messages": out })).body
    }

    fn send(store: &AnyStore, to: WireAddress, subject: &str, at: u64) -> fl_core::ids::MessageId {
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "jarvis".into(),
                sender_host: None,
                to,
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: subject.into(),
                body: format!("body of {subject}"),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: At::from_unix_millis(at),
            })
            .unwrap()
            .0
            .id
    }

    fn seed(state: &HubState) -> usize {
        let store = state.open_store().unwrap();
        // Registered in an order unlike their ids, so receipts sort by `recipient_id`.
        for name in ["Cy", "Ada", "Bob"] {
            store
                .register_agent(RegisterAgentArgs {
                    display_name: name.into(),
                    email: None,
                    project: "FerroLoop".into(),
                    role: AgentRole::Assistant,
                    extra_areas: Vec::new(),
                    create_area: true,
                    replace: false,
                    at: At::from_unix_millis(1),
                    by: "owner".into(),
                })
                .unwrap();
        }
        let all = send(&store, WireAddress::All, "to everyone", 10);
        let one = send(&store, WireAddress::AgentName("ada".into()), "to ada", 20);
        let unregistered = send(&store, WireAddress::AgentName("zed".into()), "to zed", 30);
        let nobody = send(
            &store,
            WireAddress::Area("no-such-area".into()),
            "to nobody",
            40,
        );
        assert!(
            store.list_wire_receipts(&nobody).unwrap().is_empty(),
            "a message with no receipts"
        );
        let acked = DeliveryStatus::Acked;
        store
            .update_wire_receipt(&all, "ada", acked, false, At::from_unix_millis(50))
            .unwrap();
        store
            .update_wire_receipt(
                &all,
                "bob",
                DeliveryStatus::Expired,
                true,
                At::from_unix_millis(51),
            )
            .unwrap();
        store
            .update_wire_receipt(
                &all,
                "cy",
                DeliveryStatus::Delivered,
                true,
                At::from_unix_millis(52),
            )
            .unwrap();
        store
            .update_wire_receipt(&one, "ada", acked, false, At::from_unix_millis(53))
            .unwrap();
        assert_eq!(store.list_wire_receipts(&unregistered).unwrap().len(), 1);
        assert!(
            store.list_wire_receipts(&all).unwrap().len() >= 3,
            "several recipients"
        );
        store.wire_messages_after(0).unwrap().len()
    }

    #[test]
    fn the_bulk_join_answers_exactly_as_the_per_message_reads_on_every_engine() {
        for (kind, file) in [
            (BackendKind::Redb, "hub.redb"),
            (BackendKind::Ferro, "hub.fls"),
        ] {
            let tmp = TempDir::new().unwrap();
            let mut state = hub_with_ferris(&tmp, 1);
            state.store_backend = Some(kind);
            state.config.store_path = tmp.path().join(file);
            let messages = seed(&state);
            assert_eq!(messages, 4, "{kind:?}");
            for (query, unread) in [("", false), ("?unread=true", true)] {
                let (resp, _) = get(&state, &format!("/api/v1/wire/messages{query}"));
                assert_eq!(resp.status, 200);
                let expected = per_message_reference(&state.open_store().unwrap(), unread);
                assert_eq!(
                    String::from_utf8_lossy(&resp.body),
                    String::from_utf8_lossy(&expected),
                    "{kind:?} {query}"
                );
                let listed: Value = resp.json_value().unwrap();
                let subjects: Vec<_> = listed["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["message"]["subject"].as_str().unwrap().to_string())
                    .collect();
                let want: &[&str] = if unread {
                    // A message whose receipts are all acked, or that has none, is read.
                    &["to everyone", "to zed"]
                } else {
                    &["to everyone", "to ada", "to zed", "to nobody"]
                };
                assert_eq!(subjects, want, "{kind:?} {query}");
            }
        }
    }
}
