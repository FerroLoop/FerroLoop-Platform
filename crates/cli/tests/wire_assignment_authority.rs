//! Black-box CLI integration tests for exclusive assignment authority through
//! the Wire daemon (`fl wire register` + `fl wire daemon`).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fl_core::store::AgentRegistry;
use fl_store::registry_authority::RegistryAuthorityGuard;
use fl_wire::daemon::{DEFAULT_LOCAL_RPC_TIMEOUT, LocalClient, LocalRequest, LocalResponse};
use tempfile::TempDir;

struct DaemonChild(Child);

impl Drop for DaemonChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct WireAuthorityEnv {
    _tmp: TempDir,
    root: PathBuf,
    cfg_dir: PathBuf,
    data_dir: PathBuf,
    work_dir: PathBuf,
    routes_file: PathBuf,
    sock_file: PathBuf,
}

impl WireAuthorityEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let cfg_dir = root.join("config");
        let data_dir = root.join("data");
        let work_dir = root.join("work");
        let routes_file = root.join("routes.json");
        let sock_file = root.join("wire.sock");
        std::fs::create_dir_all(cfg_dir.join("fl")).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(work_dir.join(".agents")).unwrap();
        Self {
            _tmp: tmp,
            root,
            cfg_dir,
            data_dir,
            work_dir,
            routes_file,
            sock_file,
        }
    }

    fn fl(&self, db_path: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fl"));
        c.current_dir(&self.work_dir)
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("XDG_CACHE_HOME", &self.root)
            .env("XDG_CONFIG_HOME", &self.cfg_dir)
            .env("XDG_DATA_HOME", &self.data_dir)
            .env("FL_WIRE_ROUTES", &self.routes_file)
            .env("FL_WIRE_SOCKET", &self.sock_file)
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env("FL_DB", db_path)
            .env_remove("AGENT_PERSONA")
            .env_remove("AGENT_NAME")
            .env_remove("FL_HOSTED_ID")
            .env_remove("AGENT_HYDRATION_GENERATION")
            .env_remove("CLAUDE_SESSION_ID")
            .env_remove("CLAUDE_CODE_MESSAGING_SOCKET")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("MUSE_SESSION_ID")
            .env_remove("GROK_SESSION_ID")
            .env_remove("GROK_HOOK_EVENT");
        c
    }

    fn spawn_daemon(&self, db_path: &Path) -> DaemonChild {
        let child = self
            .fl(db_path)
            .args([
                "wire",
                "daemon",
                "--socket",
                self.sock_file.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let guard = DaemonChild(child);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(mut client) = LocalClient::connect(&self.sock_file, DEFAULT_LOCAL_RPC_TIMEOUT)
                && matches!(
                    client.request(&LocalRequest::Status {
                        include_codex_queues: false,
                    }),
                    Ok(LocalResponse::Status(_))
                )
            {
                return guard;
            }
            assert!(
                Instant::now() < deadline,
                "fl wire daemon failed to become ready at {}",
                self.sock_file.display()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[test]
fn two_store_single_daemon_refuses_both_same_and_changed_project_registrations() {
    let env = WireAuthorityEnv::new();
    let store_a = env.root.join("a.fls");
    let store_b = env.root.join("b.fls");

    // Seed `fixture` in `old` on Store B before starting a daemon bound to Store A.
    let init = env
        .fl(&store_b)
        .args([
            "wire",
            "register",
            "fixture",
            "--project",
            "old",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "initial register failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    let _daemon = env.spawn_daemon(&store_a);

    for project in ["old", "new"] {
        let out = env
            .fl(&store_b)
            .env("CODEX_THREAD_ID", "fixture-thread")
            .args([
                "wire",
                "register",
                "fixture",
                "--project",
                project,
                "--role",
                "assistant",
                "--replace",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "registration in `{project}` against mismatched daemon store must fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("different workspace registry"),
            "expected registry mismatch refusal for `{project}`, got: {stderr}"
        );
        assert!(
            !env.routes_file.exists(),
            "routes.json must stay absent after refused `{project}` registration"
        );
        let reopened_b = fl_store::open_store(&store_b).unwrap();
        assert_eq!(
            reopened_b
                .agent_by_name("fixture")
                .unwrap()
                .unwrap()
                .project,
            "old",
            "Store B assignment must remain `old` after refused `{project}` registration"
        );
    }

    let reopened_a = fl_store::open_store(&store_a).unwrap();
    assert!(
        reopened_a.agent_by_name("fixture").unwrap().is_none(),
        "Store A must remain untouched"
    );
}

#[test]
fn same_store_daemon_assignment_change_respects_shared_authority_guard() {
    let env = WireAuthorityEnv::new();
    let store_a = env.root.join("a.fls");

    let init = env
        .fl(&store_a)
        .args([
            "wire",
            "register",
            "fixture",
            "--project",
            "old",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "initial register failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    let _daemon = env.spawn_daemon(&store_a);
    let handle_a = fl_store::open_store(&store_a).unwrap();
    let shared = RegistryAuthorityGuard::acquire(&handle_a, false).unwrap();

    // Project-changing registration fails Busy while a shared guard is held.
    let blocked = env
        .fl(&store_a)
        .env("CODEX_THREAD_ID", "t2")
        .args([
            "wire",
            "register",
            "fixture",
            "--project",
            "new",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let blocked_stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        blocked_stderr.contains("operation is in progress"),
        "expected Busy error while shared guard is held, got: {blocked_stderr}"
    );
    assert_eq!(
        handle_a.agent_by_name("fixture").unwrap().unwrap().project,
        "old"
    );
    assert!(
        !env.routes_file.exists(),
        "blocked assignment change must not publish a route"
    );

    // Same-project registration still succeeds while the shared guard is held.
    let same = env
        .fl(&store_a)
        .env("CODEX_THREAD_ID", "t1")
        .args([
            "wire",
            "register",
            "fixture",
            "--project",
            "old",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        same.status.success(),
        "same-assignment registration should succeed under shared guard:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&same.stdout),
        String::from_utf8_lossy(&same.stderr)
    );
    let routes_after_same = std::fs::read_to_string(&env.routes_file).unwrap();
    assert!(routes_after_same.contains("t1"));
    assert!(!routes_after_same.contains("t2"));

    // After releasing the shared guard, project-changing registration succeeds via daemon.
    drop(shared);
    let moved = env
        .fl(&store_a)
        .env("CODEX_THREAD_ID", "t2")
        .args([
            "wire",
            "register",
            "fixture",
            "--project",
            "new",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        moved.status.success(),
        "assignment change should succeed once shared guard is released:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&moved.stdout),
        String::from_utf8_lossy(&moved.stderr)
    );
    assert_eq!(
        handle_a.agent_by_name("fixture").unwrap().unwrap().project,
        "new"
    );
    let routes_after_move = std::fs::read_to_string(&env.routes_file).unwrap();
    assert!(routes_after_move.contains("t2"));
}

#[test]
fn queued_replacement_refused_when_mismatched_daemon_arrives_during_wait() {
    let env = WireAuthorityEnv::new();
    let store_a = env.root.join("a.fls");
    let store_b = env.root.join("b.fls");

    // Seed `Fixture` in `old` on Store B.
    let init = env
        .fl(&store_b)
        .args([
            "wire",
            "register",
            "Fixture",
            "--project",
            "old",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "initial register failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr)
    );

    // Hold a shared authority guard on Store B so a queued replacement waits for exclusive lock.
    let handle_b = fl_store::open_store(&store_b).unwrap();
    let shared = RegistryAuthorityGuard::acquire(&handle_b, false).unwrap();

    let mut queued = env
        .fl(&store_b)
        .env("CODEX_THREAD_ID", "thread-new")
        .env(
            "AGENT_HYDRATION_GENERATION",
            "01a1eb3a-351b-7000-8000-8225f982f971",
        )
        .args([
            "wire",
            "register",
            "Fixture",
            "--project",
            "new",
            "--role",
            "assistant",
            "--replace",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Confirm the client is still waiting on Store B's authority lock before starting Store A's daemon.
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        queued.try_wait().unwrap().is_none(),
        "queued replacement exited before Store A daemon arrived"
    );

    let _daemon = env.spawn_daemon(&store_a);

    // Control check: same-project registration against Store B fails against Store A's daemon.
    let control = env
        .fl(&store_b)
        .env("CODEX_THREAD_ID", "thread-control")
        .args([
            "wire",
            "register",
            "Fixture",
            "--project",
            "old",
            "--role",
            "assistant",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        !control.status.success(),
        "control registration against mismatched daemon must fail"
    );

    // Release Store B's shared guard and verify the queued replacement rechecks daemon absence,
    // routes through the newly arrived daemon with Store B's original identity, and is refused.
    drop(shared);
    let queued_out = queued.wait_with_output().unwrap();
    assert!(
        !queued_out.status.success(),
        "queued replacement must be refused after Store A daemon arrives:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&queued_out.stdout),
        String::from_utf8_lossy(&queued_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&queued_out.stderr);
    assert!(
        stderr.contains("different workspace registry"),
        "expected registry mismatch refusal, got: {stderr}"
    );
    assert!(
        !env.routes_file.exists(),
        "routes.json must stay absent after queued replacement refusal"
    );
    assert_eq!(
        handle_b.agent_by_name("fixture").unwrap().unwrap().project,
        "old",
        "Store B assignment must remain `old`"
    );
    let reopened_a = fl_store::open_store(&store_a).unwrap();
    assert!(
        reopened_a.agent_by_name("fixture").unwrap().is_none(),
        "Store A must remain untouched"
    );
}

#[test]
fn readonly_route_dir_aborts_before_store_mutation_for_both_standalone_and_daemon() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirMode(PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    for mode in ["standalone", "daemon"] {
        let mut env = WireAuthorityEnv::new();
        let routes_dir = env.root.join("routes");
        std::fs::create_dir_all(&routes_dir).unwrap();
        std::fs::set_permissions(&routes_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        env.routes_file = routes_dir.join("table.json");
        let db = env.root.join("workspace.fls");

        let _daemon = (mode == "daemon").then(|| env.spawn_daemon(&db));

        let init = env
            .fl(&db)
            .env("CODEX_THREAD_ID", "thread-old")
            .args([
                "wire",
                "register",
                "Fixture",
                "--project",
                "old",
                "--role",
                "assistant",
                "--replace",
            ])
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{mode}: initial register failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );
        let before = std::fs::read(&env.routes_file).unwrap();

        let _restore = RestoreDirMode(routes_dir.clone());
        std::fs::set_permissions(&routes_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let failed = env
            .fl(&db)
            .env("CODEX_THREAD_ID", "thread-new")
            .args([
                "wire",
                "register",
                "Fixture",
                "--project",
                "new",
                "--role",
                "assistant",
                "--replace",
            ])
            .output()
            .unwrap();
        drop(_restore);

        assert!(
            !failed.status.success(),
            "{mode}: registration into read-only routes dir must fail:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&failed.stdout),
            String::from_utf8_lossy(&failed.stderr)
        );
        assert_eq!(
            std::fs::read(&env.routes_file).unwrap(),
            before,
            "{mode}: route file must remain unchanged (still pointing to thread-old)"
        );
        let reopened = fl_store::open_store(&db).unwrap();
        assert_eq!(
            reopened.agent_by_name("fixture").unwrap().unwrap().project,
            "old",
            "{mode}: store assignment must remain `old` when route save fails"
        );
    }
}
