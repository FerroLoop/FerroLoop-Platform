//! Lifecycle regressions against a private real host, never the resident daemon.
#![cfg(unix)]

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fl_core::state::{
    MergeMode, RuntimeEntry, SensitivityPatch, StatePayload, StateScope, UpsertStateArgs,
};
use fl_core::store::StateStore;
use fl_host_proto::{
    BlockingHostClient, ChildState, HostEndpoint, SessionId, SpawnKind, SpawnSpec,
};
use serde_json::Value;

struct Fixture {
    daemon: std::sync::Mutex<FixtureDaemon>,
    root: tempfile::TempDir,
    endpoint: HostEndpoint,
}

struct FixtureDaemon(Child);

impl Drop for FixtureDaemon {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        unsafe {
            libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.0.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct FixtureHub {
    child: Child,
    stdout: BufReader<File>,
}

impl FixtureHub {
    fn spawn(command: &mut Command, root: &Path) -> Self {
        // A regular file lets readiness polling return at EOF while the Hub is still running.
        // Reopen it so the reader and child have independent file offsets.
        let output = tempfile::NamedTempFile::new_in(root).unwrap();
        let stdout = BufReader::new(output.reopen().unwrap());
        let child = command.stdout(output.into_file()).spawn().unwrap();
        Self { child, stdout }
    }

    fn wait_for_readiness(&mut self, timeout: Duration) -> io::Result<String> {
        let deadline = Instant::now() + timeout;
        let mut banner = String::new();
        loop {
            self.stdout.read_line(&mut banner)?;
            if banner.ends_with('\n') {
                return Ok(banner);
            }
            if let Some(status) = self.child.try_wait()? {
                return Err(io::Error::other(format!(
                    "private Hub exited before its readiness banner ({status})"
                )));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no readiness banner from the private Hub",
                ));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }
}

impl Drop for FixtureHub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Fixture {
    fn new() -> Self {
        Self::with_host(Path::new(env!("CARGO_BIN_EXE_fl")))
    }
    fn with_host(executable: &Path) -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let endpoint = HostEndpoint::unix(root.path().join("h.sock")).unwrap();
        let stub = root.path().join("vendor");
        std::fs::write(&stub, "#!/bin/sh\nexec /bin/cat\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let daemon = Self::start_daemon(executable, root.path(), &endpoint);
        Self {
            root,
            daemon: std::sync::Mutex::new(daemon),
            endpoint,
        }
    }
    fn start_daemon(executable: &Path, root: &Path, endpoint: &HostEndpoint) -> FixtureDaemon {
        let mut daemon = FixtureDaemon(
            Command::new(executable)
                .env_clear()
                .env("HOME", root)
                .env("PATH", "/usr/bin:/bin")
                .args(["host", "serve", "--socket"])
                .arg(endpoint.socket_path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while BlockingHostClient::connect(endpoint).is_err() {
            assert!(daemon.0.try_wait().unwrap().is_none(), "host exited");
            assert!(Instant::now() < deadline, "host startup timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        daemon
    }
    #[cfg(target_os = "linux")]
    fn replace_daemon(&self, executable: &Path) {
        let mut daemon = self.daemon.lock().unwrap();
        daemon.0.kill().unwrap();
        daemon.0.wait().unwrap();
        *daemon = Self::start_daemon(executable, self.root.path(), &self.endpoint);
    }
    fn rpc(&self) -> BlockingHostClient {
        BlockingHostClient::connect(&self.endpoint).unwrap()
    }
    fn command(&self) -> Command {
        self.command_with_db(&self.root.path().join("fl.fls"))
    }
    fn command_with_db(&self, db: &std::path::Path) -> Command {
        let mut c = self.command_without_db();
        c.args(["--db"]).arg(db);
        c
    }
    fn command_without_db(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fl"));
        c.env_clear()
            .current_dir(self.root.path())
            .env("HOME", self.root.path())
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_RUNTIME_DIR", self.root.path())
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_DATA_HOME", self.root.path().join("data"))
            .env("FL_HOST_SOCK", self.endpoint.socket_path())
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env("FL_WIRE_CLAUDE_BIN", self.root.path().join("vendor"))
            .env("FL_WIRE_AGY_BIN", self.root.path().join("vendor"));
        c
    }
    fn json(&self, args: &[&str], no_spawn: bool) -> Value {
        let mut c = self.command();
        c.args(args);
        if no_spawn {
            c.env("FL_TEST_SPINUP_NO_SPAWN", "1");
        }
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "args {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn owner_spin_up(&self, command: Command, request: Value) -> Value {
        self.owner_spin_up_with_status(command, request, 200, None)
    }
    fn owner_spin_up_with_status(
        &self,
        command: Command,
        request: Value,
        expected_status: u16,
        retry_busy_persona: Option<&str>,
    ) -> Value {
        self.owner_lifecycle(
            command,
            "/api/v1/sessions/spin-up",
            request,
            expected_status,
            retry_busy_persona,
        )
    }
    const OWNER_TOKEN: &str = "private-host-fixture-owner-token";

    fn owner_hub(&self, mut command: Command) -> (FixtureHub, String, ureq::Agent) {
        let token_file = self.root.path().join("owner.token");
        std::fs::write(&token_file, Self::OWNER_TOKEN).unwrap();
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut hub = FixtureHub::spawn(
            command
                .args(["hub", "serve", "--listen", "127.0.0.1:0", "--no-terminal"])
                .arg("--repo-root")
                .arg(self.root.path())
                .arg("--owner-token-file")
                .arg(&token_file)
                .stdin(Stdio::null())
                .stderr(Stdio::inherit()),
            self.root.path(),
        );
        let ready = hub.wait_for_readiness(Duration::from_secs(10)).unwrap();
        let url = ready
            .trim()
            .strip_prefix("ferroloop-hub listening on ")
            .unwrap_or_else(|| panic!("expected private Hub readiness banner: {ready:?}"));
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .build()
            .new_agent();
        (hub, url.to_owned(), agent)
    }
    fn owner_lifecycle(
        &self,
        command: Command,
        path: &str,
        request: Value,
        expected_status: u16,
        retry_busy_persona: Option<&str>,
    ) -> Value {
        let (_hub, url, agent) = self.owner_hub(command);
        let token = Self::OWNER_TOKEN;
        let busy_error = retry_busy_persona
            .map(|persona| format!("lifecycle operation for `{persona}` is in progress"));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut post = agent
                .post(format!("{url}{path}"))
                .header("Authorization", format!("Bearer {token}"));
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "lifecycle lock did not clear");
            post = post.config().timeout_global(Some(remaining)).build();
            let mut reply = post.send_json(&request).unwrap();
            let body: Value = reply.body_mut().read_json().unwrap();
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "lifecycle lock did not clear: {body}");
            let lock_busy = reply.status() == 409
                && body["error"]
                    .as_str()
                    .zip(busy_error.as_deref())
                    .and_then(|(error, prefix)| error.strip_prefix(prefix))
                    .is_some_and(|detail| detail.is_empty() || detail.starts_with("; holder "));
            let store_busy = reply.status() == 409
                && body["error"] == "workspace store is busy with another operation; retry";
            if !lock_busy && !store_busy {
                assert_eq!(reply.status(), expected_status, "{request}: {body}");
                return body;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }
    fn spin(&self, vendor: &str, no_spawn: bool) -> Value {
        self.json(
            &[
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                vendor,
                "--by",
                "owner",
                "--json",
            ],
            no_spawn,
        )
    }
    fn teardown(&self, vendor: &str) -> Value {
        self.json(
            &[
                "agent",
                "decommission",
                &format!("{vendor}:ada"),
                "--mode",
                "teardown",
                "--by",
                "owner",
                "--json",
            ],
            false,
        )
    }
    fn raw_spawn(&self, id: &str, owner: Option<&str>) {
        let mut env = std::collections::BTreeMap::new();
        if let Some(owner) = owner {
            env.insert("FL_HOSTED_ID".into(), owner.into());
        }
        self.rpc()
            .spawn_pty_session(
                SpawnSpec {
                    session: SessionId::new(id).unwrap(),
                    kind: SpawnKind::Pty,
                    argv: vec!["/bin/cat".into()],
                    cwd: self.root.path().into(),
                    env_allow: env.keys().cloned().collect(),
                    env,
                },
                None,
            )
            .unwrap();
    }
    fn running(&self, id: &str) -> bool {
        self.rpc()
            .list_sessions()
            .unwrap()
            .iter()
            .any(|s| s.stream.session.as_str() == id && matches!(s.state, ChildState::Running(_)))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok(mut rpc) = BlockingHostClient::connect(&self.endpoint)
            && let Ok(sessions) = rpc.list_sessions()
        {
            for s in sessions {
                if let Ok(grant) = rpc.claim_controller(s.stream.clone()) {
                    let _ = rpc.kill_session(s.stream, grant.lease);
                }
            }
        }
    }
}

#[test]
fn owner_hub_fixture_times_out_when_child_stays_silent() {
    let root = tempfile::tempdir().unwrap();
    let mut hub = FixtureHub::spawn(Command::new("/bin/sleep").arg("60"), root.path());
    let error = hub
        .wait_for_readiness(Duration::from_millis(50))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn antigravity_terminal_launch_uses_native_flags_and_wire_environment() {
    let f = Fixture::new();
    let root = f.root.path();
    let binary = root.join("custom agy");
    std::fs::write(
        &binary,
        r#"#!/bin/bash
printf '%s\000' "$@" > agy.argv
printf '%s\n' "$AGENT_PERSONA" "$FL_HOSTED_ID" "$AGENT_HYDRATION_GENERATION" > agy.env
sleep 2.5
printf '%s\n' 'Accessing workspace:' "$(pwd -P)" 'Do you trust the contents of this project?' \
    '> Yes, I trust this folder' '  No, exit' '↑/↓ Navigate · enter Confirm'
IFS= read -r answer
printf '%s\n' "$answer" > agy.trust
printf '%s\n' 'Run this command?' '> 1. Yes, run command' '  4. No, cancel'
if IFS= read -r -t 0.3 answer; then
    printf '%s\n' 'unexpected input' > agy.command-result
else
    printf '%s\n' 'untouched' > agy.command-result
fi
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let spawn = |posture: &str| {
        f.command()
            .env("FL_WIRE_AGY_BIN", &binary)
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "antigravity",
                "--model",
                "Argon",
                "--thinking-level",
                "high",
                "--posture",
                posture,
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(root)
            .output()
            .unwrap()
    };
    let refused = spawn("ask");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{stderr}");
    assert!(stderr.contains("no explicit ask mode"), "{stderr}");
    assert!(!root.join("agy.argv").exists());

    let started = spawn("plan");
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let response: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(response["runtime_spawned"], true, "{response}");
    let argv = std::fs::read_to_string(root.join("agy.argv")).unwrap();
    let argv: Vec<_> = argv.split_terminator('\0').collect();
    assert_eq!(
        &argv[..6],
        [
            "--mode",
            "plan",
            "--remote-control",
            "--model",
            "gemini-4-argon-high",
            "--prompt-interactive"
        ],
    );
    assert_eq!(argv[6..], [response["prompt"].as_str().unwrap()]);
    let env = std::fs::read_to_string(root.join("agy.env")).unwrap();
    assert_eq!(
        env.lines().collect::<Vec<_>>(),
        [
            "ada",
            "antigravity:ada",
            response["hydration_generation"].as_str().unwrap()
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let trust = loop {
        if let Ok(trust) = std::fs::read_to_string(root.join("agy.trust"))
            && !trust.is_empty()
        {
            break trust;
        }
        assert!(
            Instant::now() < deadline,
            "trust prompt did not receive Enter"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(trust, "\n");
    wait_for_fixture_outcome(&root.join("agy.command-result"), "untouched\n");
}

#[test]
fn antigravity_startup_ignores_stale_trust_when_a_command_dialog_is_active() {
    let f = Fixture::new();
    let root = f.root.path();
    let binary = root.join("custom agy");
    std::fs::write(
        &binary,
        r#"#!/bin/bash
printf '%s\n' 'Accessing workspace:' "$(pwd -P)" 'Do you trust the contents of this project?' \
    '> Yes, I trust this folder' '  No, exit' '↑/↓ Navigate · enter Confirm' \
    'Run this command?' '> 1. Yes, run command' '  4. No, cancel'
if IFS= read -r -t 4.25 answer; then
    printf '%s\n' 'unexpected input' > agy.command-result
else
    printf '%s\n' 'untouched' > agy.command-result
fi
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let started = f
        .command()
        .env("FL_WIRE_AGY_BIN", &binary)
        .args([
            "agent",
            "spin-up",
            "ada",
            "--project",
            "FerroLoop",
            "--role",
            "assistant",
            "--vendor",
            "antigravity",
            "--posture",
            "plan",
            "--by",
            "owner",
            "--cwd",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    wait_for_fixture_outcome(&root.join("agy.command-result"), "untouched\n");
}

fn wait_for_fixture_outcome(path: &Path, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(outcome) = std::fs::read_to_string(path)
            && !outcome.is_empty()
        {
            assert_eq!(outcome, expected, "{}", path.display());
            return;
        }
        assert!(
            Instant::now() < deadline,
            "fixture did not report an outcome: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn hosted_vendor_path_launch_preserves_explicit_home_and_reused_slots() {
    use std::os::unix::ffi::OsStrExt;

    let f = Fixture::new();
    let root = f.root.path();
    let project = root.join("project");
    let relative = project.join("relative/bin/agy");
    let blocked = root.join("nonexecutable/agy");
    let other_only = root.join("other-execute-only/agy");
    let non_utf8 = root.join(std::ffi::OsStr::from_bytes(b"non-utf8-\xff/agy"));
    let path_binary = root.join("first with spaces/agy");
    let later_binary = root.join("later/agy");
    let home_binary = root.join(".local/bin/agy");
    let explicit_binary = root.join("explicit/agy");
    let bare_override = project.join("agy");
    let stub = |binary: &Path, mode| {
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::write(
            binary,
            "#!/bin/sh\nprintf '%s\\n' \"$0\" > \"$AGENT_PERSONA.agy-launch\"\nexec /bin/cat\n",
        )
        .unwrap();
        std::fs::set_permissions(binary, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for binary in [
        &relative,
        &non_utf8,
        &path_binary,
        &later_binary,
        &bare_override,
    ] {
        stub(binary, 0o700);
    }
    stub(&blocked, 0o600);
    // A privileged test runner may execute a file when any execute bit is set.
    // SAFETY: geteuid takes no arguments and has no caller preconditions.
    let mode = if unsafe { libc::geteuid() } == 0 {
        0o600
    } else {
        0o601
    };
    stub(&other_only, mode);
    let path = std::env::join_paths([
        Path::new(""),
        Path::new("relative/bin"),
        blocked.parent().unwrap(),
        other_only.parent().unwrap(),
        non_utf8.parent().unwrap(),
        path_binary.parent().unwrap(),
        later_binary.parent().unwrap(),
    ])
    .unwrap();
    let routes_path = root.join("routes.json");
    let launch = |persona: &str, path: &std::ffi::OsStr, configured: Option<&Path>| -> Value {
        let mut command = f.command();
        command
            .env_remove("FL_WIRE_AGY_BIN")
            .env("FL_WIRE_ROUTES", &routes_path)
            .env("PATH", path)
            .current_dir(&project);
        if let Some(binary) = configured {
            command.env("FL_WIRE_AGY_BIN", binary);
        }
        let out = command
            .args([
                "agent",
                "spin-up",
                persona,
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "antigravity",
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(&project)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{persona}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let assert_executable = |persona: &str, binary: &Path, response: &Value| {
        assert_eq!(response["runtime_spawned"], true, "{persona}: {response}");
        let recorded =
            std::fs::read_to_string(project.join(format!("{persona}.agy-launch"))).unwrap();
        assert_eq!(recorded.trim_end(), binary.to_str().unwrap(), "{persona}");
    };
    let started = launch("from-path", &path, None);
    assert_executable("from-path", &path_binary, &started);
    let stream = f.rpc().list_sessions().unwrap()[0].stream.clone();
    // The occupied stream can only be reused after that launch has reported
    // its native conversation. Preserve the original generation and epoch.
    let mut routes = fl_wire::identity::RouteTable::default();
    routes.upsert_explicit_with_meta(
        "from-path",
        fl_wire::identity::VendorRoute::Agy {
            conversation_id: "019a0000-0000-7000-8000-000000000111".into(),
            agentapi_exe: None,
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
        },
        fl_exec::stamp::now(),
        Some(started["session_id"].as_str().unwrap().into()),
        Some(started["hydration_generation"].as_str().unwrap().into()),
        false,
    );
    routes.save(Some(&routes_path)).unwrap();
    let reused = launch("from-path", std::ffi::OsStr::new(""), None);
    assert_eq!(reused["runtime_spawned"], false, "{reused}");
    assert!(f.running(stream.session.as_str()));
    assert_eq!(
        started["hydration_generation"],
        reused["hydration_generation"]
    );
    assert_eq!(f.rpc().list_sessions().unwrap()[0].stream, stream);

    stub(&home_binary, 0o700);
    stub(&explicit_binary, 0o700);
    assert_executable(
        "explicit",
        &explicit_binary,
        &launch("explicit", &path, Some(&explicit_binary)),
    );
    assert_executable(
        "same-name",
        Path::new("agy"),
        &launch("same-name", &path, Some(Path::new("agy"))),
    );
    assert_executable(
        "from-home",
        &home_binary,
        &launch("from-home", &path, Some(Path::new(""))),
    );
}

#[test]
fn hosted_vendor_path_launch_checks_admission_before_registration() {
    use fl_core::store::AgentRegistry;

    let f = Fixture::new();
    let root = f.root.path();
    let path_dir = root.join("hub-only-bin");
    std::fs::create_dir(&path_dir).unwrap();
    let request = |persona, project| {
        serde_json::json!({
            "persona": persona,
            "project": project,
            "role": "assistant",
            "vendor": "antigravity",
            "cwd": root,
        })
    };
    let command = || {
        let mut command = f.command();
        command.env_remove("FL_WIRE_AGY_BIN").env("PATH", &path_dir);
        command
    };
    let refusal =
        f.owner_spin_up_with_status(command(), request("missing", "FerroLoop"), 400, None);
    let error = refusal["error"].as_str().unwrap();
    assert!(error.contains("`agy` is not executable"), "{error}");
    assert!(error.contains("FL_WIRE_AGY_BIN"), "{error}");
    {
        let store = fl_store::open_store(&root.join("fl.fls")).unwrap();
        assert!(store.agent_by_name("missing").unwrap().is_none());
        assert!(
            fl_hub::lifecycle::find_hosted_session(&store, &["antigravity:missing"])
                .unwrap()
                .is_none()
        );
    }
    assert!(f.rpc().list_sessions().unwrap().is_empty());

    let external_id = "External.antigravity";
    f.raw_spawn(external_id, None);
    let before = f.rpc().list_sessions().unwrap()[0].stream.clone();
    let external = f.owner_spin_up(command(), request("external", "FerroLoop"));
    assert_eq!(external["runtime_spawned"], false, "{external}");
    assert!(f.running(external_id));
    assert_eq!(f.rpc().list_sessions().unwrap()[0].stream, before);

    let mut unhosted_request = request("unhosted", "FerroLoop");
    unhosted_request["hosted"] = false.into();
    let unhosted = f.owner_spin_up(command(), unhosted_request);
    assert_eq!(unhosted["runtime_spawned"], false, "{unhosted}");
    // Hub startup reconciliation can briefly hold this persona's lifecycle lock.
    let conflict = f.owner_spin_up_with_status(
        command(),
        request("unhosted", "Other"),
        409,
        Some("unhosted"),
    );
    assert!(
        conflict["error"]
            .as_str()
            .unwrap()
            .contains("already active"),
        "{conflict}"
    );

    // Only the launching Hub has this directory on PATH. The already running Host does not.
    let binary = path_dir.join("agy");
    std::fs::write(&binary, "#!/bin/sh\nexec /bin/cat\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let started = f.owner_spin_up(command(), request("from-hub", "FerroLoop"));
    assert_eq!(started["runtime_spawned"], true, "{started}");
    assert!(f.running(started["host_session_id"].as_str().unwrap()));
}

#[test]
fn hosted_vendor_path_launch_checks_exact_slot_despite_liveness_alias() {
    let f = Fixture::new();
    let root = f.root.path();
    let path_dir = root.join("cli-only-bin");
    std::fs::create_dir(&path_dir).unwrap();
    let binary = path_dir.join("agy");
    std::fs::write(&binary, "#!/bin/sh\nexec /bin/cat\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let spin_up = |hosted: &str| -> Value {
        let out = f
            .command()
            .env_remove("FL_WIRE_AGY_BIN")
            .env("PATH", &path_dir)
            .args([
                "agent",
                "spin-up",
                "codex",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "antigravity",
                "--hosted",
                hosted,
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "hosted={hosted}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let seeded = spin_up("false");
    assert_eq!(seeded["runtime_spawned"], false, "{seeded}");
    let generation = seeded["hydration_generation"].as_str().unwrap();
    assert!(f.rpc().list_sessions().unwrap().is_empty());

    // Liveness accepts this alias for Codex:antigravity. Spawn uses the exact slot.
    let alias = "Antigravity.codex";
    let exact = "Codex.antigravity";
    f.raw_spawn(alias, None);
    let original = f.rpc().list_sessions().unwrap()[0].stream.clone();
    assert!(!f.running(exact));

    let started = spin_up("true");
    assert_eq!(started["hydration_generation"], generation, "{started}");
    assert_eq!(started["host_session_id"], exact, "{started}");
    assert_eq!(started["runtime_spawned"], true, "{started}");
    assert!(f.running(exact));
    assert!(f.rpc().list_sessions().unwrap().iter().any(|session| {
        session.stream == original && matches!(session.state, ChildState::Running(_))
    }));
}

#[test]
fn grok_terminal_launch_uses_native_flags_wire_environment_and_trust_rule() {
    let f = Fixture::new();
    let root = f.root.path();
    let binary = root.join("custom grok");
    std::fs::write(
        &binary,
        r#"#!/bin/sh
printf '%s\000' "$@" > grok.argv
printf '%s\n' "$AGENT_PERSONA" "$FL_HOSTED_ID" "$AGENT_HYDRATION_GENERATION" > grok.env
stty -icanon -echo
printf '%s\n' 'Do you trust the contents of this directory?'
dd bs=1 count=1 of=grok.trust 2>/dev/null
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();

    let started = f
        .command()
        .env("FL_WIRE_GROK_BIN", &binary)
        .args([
            "agent",
            "spin-up",
            "ada",
            "--project",
            "FerroLoop",
            "--role",
            "assistant",
            "--vendor",
            "grok",
            "--model",
            "Grok-fixture_4.7",
            "--posture",
            "plan",
            "--by",
            "owner",
            "--json",
            "--cwd",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let response: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(response["runtime_spawned"], true, "{response}");
    let argv = std::fs::read_to_string(root.join("grok.argv")).unwrap();
    assert_eq!(
        argv.split_terminator('\0').collect::<Vec<_>>(),
        [
            "--permission-mode",
            "plan",
            "--model",
            "Grok-fixture_4.7",
            response["prompt"].as_str().unwrap(),
        ]
    );
    let env = std::fs::read_to_string(root.join("grok.env")).unwrap();
    assert_eq!(
        env.lines().collect::<Vec<_>>(),
        [
            "ada",
            "grok:ada",
            response["hydration_generation"].as_str().unwrap()
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(trust) = std::fs::read_to_string(root.join("grok.trust"))
            && !trust.is_empty()
        {
            assert_eq!(trust, "y");
            break;
        }
        assert!(Instant::now() < deadline, "trust prompt did not receive y");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn muse_terminal_launch_keeps_native_argv_environment_and_preflight() {
    let f = Fixture::new();
    let root = f.root.path();
    let cwd = root.join("Muse project");
    std::fs::create_dir(&cwd).unwrap();
    let binary = root.join("custom muse");
    std::fs::write(
        &binary,
        r#"#!/bin/sh
set -eu
test -t 0
test -t 1
printf '%s\000' "$@" > muse.argv
printf '%s\n' "$AGENT_PERSONA" "$FL_HOSTED_ID" "$AGENT_HYDRATION_GENERATION" "$MUSE_NO_AUTO_UPDATE" "$PATH" > muse.env
: > muse.ready
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();

    let spawn = |posture, effort| {
        f.command()
            .env("FL_WIRE_MUSE_BIN", &binary)
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "muse",
                "--model",
                " Muse-Spark ",
                "--thinking-level",
                effort,
                "--posture",
                posture,
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(&cwd)
            .output()
            .unwrap()
    };
    for (posture, effort, reason) in [
        (
            "plan",
            "high",
            "plan needs a caller-verified read-only permission profile",
        ),
        ("auto", "extreme", "muse supports thinking_level"),
    ] {
        let refused = spawn(posture, effort);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!cwd.join("muse.argv").exists());
        assert!(f.rpc().list_sessions().unwrap().is_empty());
    }
    let records = f.json(&["state", "list", "--concern", "runtime", "--json"], false);
    assert!(records.as_array().unwrap().is_empty(), "{records}");

    let started = spawn("auto", " HIGH ");
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let response: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(response["runtime_spawned"], true, "{response}");
    assert_eq!(response["tmux_target"], "muse:ada");
    assert!(f.running("muse.ada"));

    let deadline = Instant::now() + Duration::from_secs(3);
    while !cwd.join("muse.ready").exists() {
        assert!(
            Instant::now() < deadline,
            "Muse PTY did not run in its working directory"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let argv = std::fs::read_to_string(cwd.join("muse.argv")).unwrap();
    assert_eq!(
        argv.split_terminator('\0').collect::<Vec<_>>(),
        [
            "--model",
            "muse-spark-1.3",
            "--reasoning-effort",
            "high",
            "--approval-mode",
            "on-request",
            "--approval-judge",
            "on",
            "--disable-sandbox",
            response["prompt"].as_str().unwrap(),
        ]
    );
    let env = std::fs::read_to_string(cwd.join("muse.env")).unwrap();
    let path = format!("{}:/usr/bin:/bin", root.join(".local/bin").display());
    assert_eq!(
        env.lines().collect::<Vec<_>>(),
        [
            "ada",
            "muse:ada",
            response["hydration_generation"].as_str().unwrap(),
            "1",
            &path,
        ]
    );
}

#[test]
fn ollama_terminal_launch_keeps_native_argv_and_wire_environment() {
    let f = Fixture::new();
    let root = f.root.path();
    let cwd = root.join("Ollama project");
    std::fs::create_dir(&cwd).unwrap();
    let local_bin = root.join(".local/bin");
    std::fs::create_dir_all(&local_bin).unwrap();
    let shadowed_binary = local_bin.join("ollama");
    std::fs::write(&shadowed_binary, "#!/bin/sh\nexit 99\n").unwrap();
    std::fs::set_permissions(&shadowed_binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let binary = root.join("custom ollama");
    std::fs::write(
        &binary,
        r#"#!/bin/sh
set -eu
test -t 0
test -t 1
printf '%s\000' "$@" > ollama.argv
printf '%s\n' "$AGENT_PERSONA" "$FL_HOSTED_ID" "$AGENT_HYDRATION_GENERATION" "$PATH" > ollama.env
printf '%s\n' "${AGENT_NAME-unset}" "${OLLAMA_HOST-unset}" "${OLLAMA_MODELS-unset}" "${FL_WIRE_OLLAMA_BIN-unset}" >> ollama.env
: > ollama.ready
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();

    let spawn = |posture, extra: &[&str]| {
        f.command()
            .env("FL_WIRE_OLLAMA_BIN", &binary)
            .env("OLLAMA_HOST", "fixture.invalid")
            .env("OLLAMA_MODELS", root.join("ambient models"))
            .env("AGENT_NAME", "ambient-name")
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "ollama",
                "--model",
                " hf.co/org/model:Q4_K_M ",
                "--posture",
                posture,
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(&cwd)
            .args(extra)
            .output()
            .unwrap()
    };
    for (posture, extra, reason) in [
        ("plan", &[][..], "no permission flags exist for it"),
        (
            "auto",
            &["--thinking-level", "high"][..],
            "does not support thinking_level",
        ),
    ] {
        let refused = spawn(posture, extra);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!cwd.join("ollama.argv").exists());
        assert!(f.rpc().list_sessions().unwrap().is_empty());
    }
    let records = f.json(&["state", "list", "--concern", "runtime", "--json"], false);
    assert!(records.as_array().unwrap().is_empty(), "{records}");

    let started = spawn("auto", &[]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let response: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(response["runtime_spawned"], true, "{response}");
    assert_eq!(response["tmux_target"], "Ada:ollama");
    assert_eq!(response["host_session_id"], "Ada.ollama");
    assert!(f.running("Ada.ollama"));

    let deadline = Instant::now() + Duration::from_secs(3);
    while !cwd.join("ollama.ready").exists() {
        assert!(
            Instant::now() < deadline,
            "Ollama PTY did not run in its working directory"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let argv = std::fs::read_to_string(cwd.join("ollama.argv")).unwrap();
    assert_eq!(
        argv.split_terminator('\0').collect::<Vec<_>>(),
        [
            "run",
            "hf.co/org/model:Q4_K_M",
            response["prompt"].as_str().unwrap()
        ]
    );
    let env = std::fs::read_to_string(cwd.join("ollama.env")).unwrap();
    let path = format!("{}:/usr/bin:/bin", root.join(".local/bin").display());
    assert_eq!(
        env.lines().collect::<Vec<_>>(),
        [
            "ada",
            "ollama:ada",
            response["hydration_generation"].as_str().unwrap(),
            &path,
            "unset",
            "unset",
            "unset",
            "unset",
        ]
    );
}

#[test]
fn lemonade_terminal_launch_keeps_native_argv_and_wire_environment() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let f = Fixture::new();
    let root = f.root.path();
    let cwd = root.join("Lemonade project");
    std::fs::create_dir(&cwd).unwrap();
    let local_bin = root.join(".local/bin");
    std::fs::create_dir_all(&local_bin).unwrap();
    let shadowed_binary = local_bin.join("lemonade");
    std::fs::write(&shadowed_binary, "#!/bin/sh\nexit 99\n").unwrap();
    std::fs::set_permissions(&shadowed_binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let binary = root.join("custom lemonade");
    std::fs::write(
        &binary,
        r#"#!/bin/sh
set -eu
test -t 0
test -t 1
printf '%s\000' "$@" > lemonade.argv
printf '%s\n' "$AGENT_PERSONA" "$FL_HOSTED_ID" "$AGENT_HYDRATION_GENERATION" "$PATH" > lemonade.env
printf '%s\n' "${FL_LEMONADE_HOST-unset}" "${LEMONADE_HOST-unset}" "${FL_LEMONADE_PORT-unset}" "${LEMONADE_PORT-unset}" "${FL_WIRE_LEMONADE_BIN-unset}" >> lemonade.env
: > lemonade.ready
exec /bin/cat
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();

    let spawn = |posture, extra: &[&str]| {
        f.command()
            .env("FL_WIRE_LEMONADE_BIN", &binary)
            .env("FL_LEMONADE_HOST", " \t::1 ")
            .env("LEMONADE_HOST", "unused.invalid")
            .env("FL_LEMONADE_PORT", OsStr::from_bytes(b"\xff"))
            .env("LEMONADE_PORT", " 8097 ")
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "lemonade",
                "--model",
                " qwen3.5_9b ",
                "--posture",
                posture,
                "--by",
                "owner",
                "--json",
                "--cwd",
            ])
            .arg(&cwd)
            .args(extra)
            .output()
            .unwrap()
    };
    for (posture, extra, reason) in [
        ("plan", &[][..], "no permission flags exist for it"),
        (
            "auto",
            &["--thinking-level", "high"][..],
            "does not support thinking_level",
        ),
    ] {
        let refused = spawn(posture, extra);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(!cwd.join("lemonade.argv").exists());
        assert!(f.rpc().list_sessions().unwrap().is_empty());
    }
    let records = f.json(&["state", "list", "--concern", "runtime", "--json"], false);
    assert!(records.as_array().unwrap().is_empty(), "{records}");

    let started = spawn("auto", &[]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let response: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert_eq!(response["runtime_spawned"], true, "{response}");
    assert_eq!(response["tmux_target"], "Ada:lemonade");
    assert_eq!(response["host_session_id"], "Ada.lemonade");
    assert!(f.running("Ada.lemonade"));

    let deadline = Instant::now() + Duration::from_secs(3);
    while !cwd.join("lemonade.ready").exists() {
        assert!(
            Instant::now() < deadline,
            "Lemonade PTY did not run in its working directory"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let argv = std::fs::read_to_string(cwd.join("lemonade.argv")).unwrap();
    assert_eq!(
        argv.split_terminator('\0').collect::<Vec<_>>(),
        [
            "--no-discovery",
            "--host",
            " \t::1 ",
            "--port",
            " 8097 ",
            "chat",
            "--system",
            response["prompt"].as_str().unwrap(),
            "qwen3.5_9b",
        ]
    );
    let env = std::fs::read_to_string(cwd.join("lemonade.env")).unwrap();
    let path = format!("{}:/usr/bin:/bin", root.join(".local/bin").display());
    assert_eq!(
        env.lines().collect::<Vec<_>>(),
        [
            "ada",
            "lemonade:ada",
            response["hydration_generation"].as_str().unwrap(),
            &path,
            "unset",
            "unset",
            "unset",
            "unset",
            "unset",
        ]
    );
}

#[test]
fn host_list_preserves_live_rows_without_migrating_a_store() {
    let f = Fixture::new();
    f.raw_spawn("Ada.claude", Some("claude:ada"));
    let rows = f.json(&["host", "list", "--json"], false);
    let row = &rows[0];
    assert_eq!(row["id"], "Ada.claude");
    assert_eq!(row["unit"], "Ada:claude");
    assert_eq!(row["vendor"], "claude");
    assert_eq!(row["state"], "running");
    assert!(row["pid"].as_u64().is_some());
    assert_eq!(row.get("vendor_versions"), Some(&Value::Null));
    assert!(!f.root.path().join("fl.fls").exists());

    let empty_ferro = f.root.path().join("fl.fls");
    std::fs::write(&empty_ferro, []).unwrap();
    assert_eq!(f.json(&["host", "list", "--json"], false), rows);
    assert_eq!(std::fs::metadata(&empty_ferro).unwrap().len(), 0);

    let legacy = f.root.path().join("legacy.redb");
    drop(fl_store::open_redb(&legacy).unwrap());
    let original = std::fs::read(&legacy).unwrap();
    let output = f
        .command_with_db(&legacy)
        .args(["host", "list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("CLI VERSION"));
    assert!(text.contains("Ada.claude"));
    assert!(text.contains("unknown"));
    assert_eq!(std::fs::read(&legacy).unwrap(), original);
    assert!(!legacy.with_extension("fls").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn host_list_reports_standalone_launch_and_restart_versions_from_the_workspace_store() {
    let f = Fixture::new();
    let root = f.root.path();
    let project_store = root.join("bound.fls");
    let config_dir = root.join("config/fl");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        format!("[[project]]\nroot = {root:?}\nstore = {project_store:?}\n"),
    )
    .unwrap();

    let versions = root.join(".local/share/claude/versions");
    std::fs::create_dir_all(&versions).unwrap();
    let workspace_store = root.join("data/fl/fl.fls");
    let install = |version: &str, resume: bool| {
        let executable = versions.join(version);
        let script = if resume {
            // Keep the versioned /proc/exe path while the CLI fixture runs a
            // real SessionStart hook from the process that owns its socket.
            std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
            std::os::unix::fs::symlink(&executable, root.join("claude")).unwrap();
            format!(
                "#!/bin/sh\nexport FL_TEST_CLAUDE_RESUME_ROOT={root:?} FL_TEST_CLAUDE_RESUME_DB={workspace_store:?}\nexec {root:?}/claude --exact hosted_claude_resume_hook_child --nocapture\n"
            )
        } else {
            std::fs::copy("/bin/sh", &executable).unwrap();
            format!("#!/bin/sh\nexec {executable:?} -c 'while IFS= read -r line; do :; done'\n")
        };
        std::fs::write(root.join("vendor"), script).unwrap();
    };
    let run = |mut command: Command, args: &[&str]| -> (Value, String) {
        // Host discovery is disabled in this fixture, so Hub and the hook must
        // explicitly agree on the same private route file.
        let output = command
            .env("FL_WIRE_ROUTES", root.join(".cache/agent-bus/routes.json"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            output.status.success(),
            "{args:?}: {stderr}; hook: {:?}",
            std::fs::read_to_string(root.join("hook_stderr"))
        );
        (serde_json::from_slice(&output.stdout).unwrap(), stderr)
    };
    let list = |command| run(command, &["host", "list", "--json"]).0;

    install("1.2.3", false);
    let (started, warnings) = run(
        f.command_without_db(),
        &[
            "agent",
            "spin-up",
            "ada",
            "--project",
            "FerroLoop",
            "--role",
            "assistant",
            "--vendor",
            "claude",
            "--by",
            "owner",
            "--json",
        ],
    );
    assert_eq!(
        started["runtime_spawned"],
        true,
        "{started}: {warnings}; Host output: {:?}",
        f.rpc()
            .capture_output(SessionId::new("Ada.claude").unwrap(), 4096),
    );
    let rows = list(f.command_without_db());
    assert_eq!(rows[0]["id"], "Ada.claude");
    assert_eq!(rows[0]["vendor_versions"]["cli"], "1.2.3");
    assert_eq!(rows[0]["vendor_versions"]["changes"], serde_json::json!([]));

    let confined = list(f.command_with_db(&project_store));
    assert_eq!(confined[0]["vendor_versions"], Value::Null);
    let mut confined = f.command_without_db();
    confined.env("FL_DB", &project_store);
    assert_eq!(list(confined)[0]["vendor_versions"], Value::Null);
    assert!(!project_store.exists());

    let native = prepare_claude_resume(
        root,
        &workspace_store,
        started["hydration_generation"].as_str().unwrap(),
    );
    // Host retains completed epochs in its inventory. Require exactly one
    // running stream for Ada at each step, regardless of inventory order.
    let live_stream = || {
        let sessions = f.rpc().list_sessions().unwrap();
        let mut running = sessions.into_iter().filter(|s| {
            s.stream.session.as_str() == "Ada.claude" && matches!(s.state, ChildState::Running(_))
        });
        let stream = running.next().expect("missing live Ada stream").stream;
        assert!(running.next().is_none(), "duplicate live Ada stream");
        stream
    };
    let mut rpc = f.rpc();
    let stream = live_stream();
    let grant = rpc.claim_controller(stream.clone()).unwrap();
    rpc.kill_session(stream.clone(), grant.lease).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while rpc
        .list_sessions()
        .unwrap()
        .iter()
        .any(|s| s.stream == stream && !matches!(s.state, ChildState::CleanupComplete(_)))
    {
        assert!(Instant::now() < deadline, "standalone fixture did not stop");
        std::thread::sleep(Duration::from_millis(10));
    }

    install("1.2.4", true);
    // Direct launch holds the exclusive assignment guard through the
    // survival watch. The real hook can register only after that operation
    // releases the guard. An explicit retry must reattach without relaunch.
    let args = ["agent", "restart", "claude:ada", "--by", "owner", "--json"];
    let first = f
        .command_without_db()
        .env("FL_WIRE_ROUTES", root.join(".cache/agent-bus/routes.json"))
        .args(args)
        .output()
        .unwrap();
    assert!(!first.status.success());
    let warnings = String::from_utf8_lossy(&first.stderr);
    assert!(
        warnings.contains("Resume pending exact native registration"),
        "{warnings}"
    );
    wait_for_fixture_outcome(&root.join("hook_status"), "0");
    let replacement = live_stream();
    assert_ne!(replacement, stream);
    let (restart, retry_stderr) = run(f.command_without_db(), &args);
    assert_eq!(live_stream(), replacement);
    assert!(!retry_stderr.contains("version changed"));
    assert_eq!(restart["runtime_live"], true);
    let store = fl_store::open_store(&workspace_store).unwrap();
    let resumed = fl_hub::lifecycle::find_hosted_session(&store, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(resumed.vendor_session_id.as_deref(), Some(native.as_str()));
    assert_eq!(
        resumed.hydration_generation.as_deref(),
        started["hydration_generation"].as_str()
    );
    assert_eq!(
        resumed.hydration_status,
        fl_hub::lifecycle::HydrationStatus::Confirmed
    );
    drop(store);
    assert_eq!(
        warnings
            .matches("version changed from 1.2.3 to 1.2.4")
            .count(),
        1
    );
    let versions = &list(f.command_without_db())[0]["vendor_versions"];
    assert_eq!(versions["cli"], "1.2.4");
    assert_eq!(
        versions["changes"],
        serde_json::json!([
            {"component": "cli", "previous": "1.2.3", "current": "1.2.4"}
        ])
    );
}

#[test]
fn stale_spawn_flag_still_stops_the_verified_stream_then_spawns_new_vendor() {
    let f = Fixture::new();
    assert_eq!(f.spin("antigravity", false)["runtime_spawned"], true);
    {
        // Retain the launch evidence written by spin-up and model a registered
        // conversation whose runtime flag was cleared independently.
        let store = fl_store::open_store(&f.root.path().join("fl.fls")).unwrap();
        let mut record = fl_hub::lifecycle::get_hosted_session_by_id(&store, "antigravity:ada")
            .unwrap()
            .unwrap();
        record.runtime_spawned = false;
        record.vendor_session_id = Some("conv-ada".into());
        fl_hub::lifecycle::persist_hosted_session(&store, &record, "owner").unwrap();
    }
    assert!(f.running("Ada.antigravity"));
    assert_eq!(f.teardown("antigravity")["runtime_stopped"], true);
    assert!(!f.running("Ada.antigravity"));
    assert_eq!(f.spin("claude", false)["runtime_spawned"], true);
    assert!(f.running("Ada.claude"));
    assert_eq!(f.teardown("claude")["runtime_stopped"], true);
    assert!(!f.running("Ada.claude"));
}

#[test]
fn stale_record_preserves_every_unpinned_child_even_with_the_same_owner() {
    for owner in [None, Some("foreign:ada"), Some("antigravity:ada")] {
        let f = Fixture::new();
        f.spin("antigravity", true);
        f.raw_spawn("Ada.antigravity", owner);
        let before = f.json(&["state", "list", "--scope", "workspace", "--json"], true);
        let out = f
            .command()
            .args([
                "agent",
                "decommission",
                "antigravity:ada",
                "--mode",
                "teardown",
                "--by",
                "owner",
                "--json",
            ])
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "owner={owner:?}");
        assert!(
            error.contains("cannot confirm the exact Host launch for `antigravity:ada`"),
            "{error}"
        );
        assert!(f.running("Ada.antigravity"));
        assert_eq!(
            before,
            f.json(&["state", "list", "--scope", "workspace", "--json"], true)
        );
    }
}

#[test]
fn spawn_and_teardown_do_not_match_other_vendors_by_persona() {
    let f = Fixture::new();
    f.raw_spawn("Ada.antigravity", Some("antigravity:ada"));
    assert_eq!(f.spin("claude", false)["runtime_spawned"], true);
    assert!(f.running("Ada.claude"));
    assert_eq!(f.teardown("claude")["runtime_stopped"], true);
    assert!(f.running("Ada.antigravity"));
    assert!(!f.running("Ada.claude"));
}

#[test]
fn ownership_query_binds_owner_host_and_epoch_and_refuses_unmarked_sessions() {
    let f = Fixture::new();
    f.raw_spawn("Ada.antigravity", Some("antigravity:ada"));
    f.raw_spawn("Ada.claude", None);
    let mut rpc = f.rpc();
    let stream = rpc
        .list_sessions()
        .unwrap()
        .into_iter()
        .find(|s| s.stream.session.as_str() == "Ada.antigravity")
        .unwrap()
        .stream;
    assert!(
        rpc.check_session_owner(stream.clone(), "antigravity:ada")
            .unwrap()
    );
    assert!(
        !rpc.check_session_owner(stream.clone(), "claude:ada")
            .unwrap()
    );
    assert!(!rpc.check_session_owner(stream.clone(), "").unwrap());
    assert!(
        !rpc.check_session_owner(stream.clone(), &"x".repeat(129))
            .unwrap()
    );
    let mut stale = stream.clone();
    stale.epoch.0 += 1;
    assert!(!rpc.check_session_owner(stale, "antigravity:ada").unwrap());
    let mut stale = stream.clone();
    stale.host = fl_host_proto::HostInstance::new([0; 16]);
    assert!(!rpc.check_session_owner(stale, "antigravity:ada").unwrap());
    let unmarked = rpc
        .list_sessions()
        .unwrap()
        .into_iter()
        .find(|s| s.stream.session.as_str() == "Ada.claude")
        .unwrap()
        .stream;
    assert!(!rpc.check_session_owner(unmarked, "claude:ada").unwrap());
    let grant = rpc.claim_controller(stream.clone()).unwrap();
    rpc.kill_session(stream.clone(), grant.lease).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while rpc
        .list_sessions()
        .unwrap()
        .iter()
        .any(|s| s.stream == stream && !matches!(s.state, ChildState::CleanupComplete(_)))
    {
        assert!(Instant::now() < deadline, "cleanup deadline");
        std::thread::sleep(Duration::from_millis(10));
    }
    f.raw_spawn("Ada.antigravity", Some("replacement-owner"));
    assert!(!rpc.check_session_owner(stream, "antigravity:ada").unwrap());
}

#[tokio::test]
async fn ownership_query_never_sends_unknown_request_to_older_host() {
    use fl_host_proto::{
        ExtensionRequest as Req, ExtensionResponse as Resp, HostConfig, HostInstance, HostListener,
        HostRequest, HostResponse, SessionEpoch, StreamId,
    };
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let endpoint = HostEndpoint::unix(root.path().join("old.sock")).unwrap();
    let mut cfg = HostConfig::new(endpoint.clone());
    cfg.minor = 1;
    let mut listener = HostListener::bind(cfg).await.unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let HostRequest::Extended {
            id,
            request: Req::Capabilities,
        } = conn.recv().await.unwrap()
        else {
            panic!("expected capability query");
        };
        conn.respond(&HostResponse::Extended {
            id,
            response: Resp::Capabilities {
                host: HostInstance::new([1; 16]),
                features: fl_host_proto::RELIABLE_FEATURE,
                limits: Default::default(),
            },
        })
        .await
        .unwrap();
        // Unsupported means no new request reaches this decoder, and no mutation occurs.
        assert!(
            tokio::time::timeout(Duration::from_secs(5), conn.recv())
                .await
                .unwrap()
                .is_err()
        );
    });
    tokio::task::spawn_blocking(move || {
        let mut client = BlockingHostClient::connect(&endpoint).unwrap();
        assert!(
            !client
                .check_session_owner(
                    StreamId {
                        host: HostInstance::new([1; 16]),
                        session: SessionId::new("Ada.claude").unwrap(),
                        epoch: SessionEpoch(1),
                    },
                    "claude:ada"
                )
                .unwrap()
        );
    })
    .await
    .unwrap();
    server.await.unwrap();
}

#[test]
fn recorded_spawn_does_not_kill_a_foreign_replacement() {
    for owner in [Some("foreign:ada"), None] {
        let f = Fixture::new();
        f.spin("claude", true);
        let entries = f.json(&["state", "list", "--concern", "runtime", "--json"], true);
        let entry = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["slug"] == "hosted-session-claude-ada")
            .unwrap();
        let mut record = entry["payload"]["runtime"]["value"].clone();
        record["runtime_spawned"] = true.into();
        fl_store::open_store(&f.root.path().join("fl.fls"))
            .unwrap()
            .upsert_state(UpsertStateArgs {
                scope: StateScope::Workspace,
                slug: "hosted-session-claude-ada".into(),
                sensitivity: SensitivityPatch::Inherit,
                payload: StatePayload::Runtime(RuntimeEntry {
                    value: record,
                    merge_mode: MergeMode::Conflict,
                }),
                at: fl_exec::stamp::now(),
                by: "owner".into(),
            })
            .unwrap();
        f.raw_spawn("Ada.claude", owner);
        let out = f
            .command()
            .args([
                "agent",
                "decommission",
                "claude:ada",
                "--mode",
                "teardown",
                "--by",
                "owner",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error.contains("cannot identify a unique Host launch for `claude:ada`"),
            "{error}"
        );
        assert!(f.running("Ada.claude"));
        let entries = f.json(&["state", "list", "--concern", "runtime", "--json"], true);
        let value = &entries
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["slug"] == "hosted-session-claude-ada")
            .unwrap()["payload"]["runtime"]["value"];
        assert_eq!(value["status"], "running");
    }
}

#[tokio::test]
async fn spawn_refuses_older_host_before_creating_an_unverifiable_child() {
    use fl_host_proto::{
        ExtensionRequest as Req, ExtensionResponse as Resp, HostConfig, HostInstance, HostListener,
        HostRequest, HostResponse,
    };
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let endpoint = HostEndpoint::unix(root.path().join("old.sock")).unwrap();
    let mut cfg = HostConfig::new(endpoint.clone());
    cfg.minor = 1;
    let mut listener = HostListener::bind(cfg).await.unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let HostRequest::Extended {
            id,
            request: Req::Capabilities,
        } = conn.recv().await.unwrap()
        else {
            panic!("expected capability preflight");
        };
        conn.respond(&HostResponse::Extended {
            id,
            response: Resp::Capabilities {
                host: HostInstance::new([1; 16]),
                features: fl_host_proto::RELIABLE_FEATURE,
                limits: Default::default(),
            },
        })
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), conn.recv())
                .await
                .unwrap()
                .is_err()
        );
    });
    let out = tokio::task::spawn_blocking(move || {
        let out = Command::new(env!("CARGO_BIN_EXE_fl"))
            .env_clear()
            .current_dir(root.path())
            .env("HOME", root.path())
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_RUNTIME_DIR", root.path())
            .env("XDG_CONFIG_HOME", root.path().join("config"))
            .env("XDG_DATA_HOME", root.path().join("data"))
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env("FL_HOST_SOCK", endpoint.socket_path())
            .arg("--db")
            .arg(root.path().join("fl.fls"))
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                "claude",
                "--by",
                "owner",
                "--json",
            ])
            .output()
            .unwrap();
        use fl_core::store::AgentRegistry;
        let store = fl_store::open_store(&root.path().join("fl.fls")).unwrap();
        assert!(store.agent_by_name("ada").unwrap().is_none());
        assert!(
            fl_hub::lifecycle::list_hosted_sessions(&store)
                .unwrap()
                .is_empty()
        );
        out
    })
    .await
    .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("SESSION_OWNER_FEATURE"), "{error}");
    assert!(
        error.contains("upgrade and restart ferroloop-host.service"),
        "{error}"
    );
    server.await.unwrap();
}

/// An old daemon that knows reliable sessions but has no ownership extension. Any
/// unknown request fails the test, and every kill must use the exact listed stream.
async fn old_host(
    endpoint: HostEndpoint,
    sessions: Vec<fl_host_proto::SessionSummary>,
) -> (
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::Mutex<Vec<fl_host_proto::StreamId>>>,
) {
    use fl_host_proto::{
        ControllerLease, ExtensionRequest as Req, ExtensionResponse as Resp, HostConfig,
        HostInstance, HostListener, HostRequest, HostResponse,
    };
    let mut cfg = HostConfig::new(endpoint);
    cfg.minor = 1;
    let listener = HostListener::bind(cfg).await.unwrap();
    // A recorded stream must fail specifically for the missing ownership
    // capability, even when the fixture advertises the correct Host instance.
    let instance = sessions
        .first()
        .map(|s| s.stream.host.clone())
        .unwrap_or_else(|| HostInstance::new([1; 16]));
    let sessions = std::sync::Arc::new(std::sync::Mutex::new(sessions));
    let killed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = killed.clone();
    let task = tokio::spawn(async move {
        let mut listener = listener;
        while let Ok(mut conn) = listener.accept().await {
            let sessions = sessions.clone();
            let instance = instance.clone();
            let killed = killed.clone();
            tokio::spawn(async move {
                while let Ok(HostRequest::Extended { id, request }) = conn.recv().await {
                    let response = match request {
                        Req::Capabilities => Resp::Capabilities {
                            host: instance.clone(),
                            features: fl_host_proto::RELIABLE_FEATURE,
                            limits: Default::default(),
                        },
                        Req::ListSessions => Resp::Sessions {
                            records: sessions.lock().unwrap().clone(),
                        },
                        Req::ClaimController { stream } => {
                            assert!(sessions.lock().unwrap().iter().any(|s| s.stream == stream));
                            Resp::Controller {
                                lease: ControllerLease(1),
                                acked: 0,
                                latest: 0,
                            }
                        }
                        Req::KillSession { stream, lease } => {
                            assert_eq!(lease, ControllerLease(1));
                            let mut sessions = sessions.lock().unwrap();
                            assert!(sessions.iter().any(|s| s.stream == stream));
                            sessions.retain(|s| s.stream != stream);
                            killed.lock().unwrap().push(stream);
                            Resp::Controlled
                        }
                        unexpected => panic!("old host received {unexpected:?}"),
                    };
                    conn.respond(&HostResponse::Extended { id, response })
                        .await
                        .unwrap();
                }
            });
        }
    });
    (task, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_host_refuses_cleanup_until_writable_ownership_can_be_verified() {
    for recorded in [true, false] {
        let (f, summaries) = tokio::task::spawn_blocking(move || {
            let f = Fixture::new();
            f.spin("claude", !recorded);
            if !recorded {
                f.raw_spawn("Ada.claude", None);
            }
            f.raw_spawn("Ada.antigravity", None);
            let summaries = f.rpc().list_sessions().unwrap();
            (f, summaries)
        })
        .await
        .unwrap();
        let endpoint = HostEndpoint::unix(f.root.path().join("old.sock")).unwrap();
        let (server, killed) = old_host(endpoint.clone(), summaries).await;
        tokio::task::spawn_blocking(move || {
            let before = f.json(&["state", "list", "--scope", "workspace", "--json"], true);
            let out = f
                .command()
                .env("FL_HOST_SOCK", endpoint.socket_path())
                .args([
                    "agent",
                    "decommission",
                    "claude:ada",
                    "--mode",
                    "teardown",
                    "--by",
                    "owner",
                    "--json",
                ])
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "recorded={recorded}");
            assert!(
                error.contains("cannot confirm the exact Host launch for `claude:ada`"),
                "{error}"
            );
            assert!(killed.lock().unwrap().is_empty());
            assert_eq!(
                before,
                f.json(&["state", "list", "--scope", "workspace", "--json"], true)
            );
            if recorded {
                // The same durable selection succeeds against its original capable Host.
                assert_eq!(f.teardown("claude")["runtime_stopped"], true);
                assert!(!f.running("Ada.claude"));
            } else {
                assert!(f.running("Ada.claude"));
            }
            assert!(f.running("Ada.antigravity"));
        })
        .await
        .unwrap();
        server.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_reports_old_host_refusal_without_creating_session_or_agent() {
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let endpoint = HostEndpoint::unix(root.path().join("old.sock")).unwrap();
    let (server, killed) = old_host(endpoint.clone(), Vec::new()).await;
    let out = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", "/usr/bin:/bin")
            .env("FL_HOST_SOCK", endpoint.socket_path())
            .env("F397_HUB_CHILD", root.path())
            .args(["--exact", "hub_old_host_refusal_child", "--nocapture"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(killed.lock().unwrap().is_empty());
    server.abort();
}

#[test]
fn hub_old_host_refusal_child() {
    use fl_core::store::AgentRegistry;
    let Some(root) = std::env::var_os("F397_HUB_CHILD").map(std::path::PathBuf::from) else {
        return;
    };
    let path = root.join("hub.fls");
    let state = fl_hub::HubState::new(fl_hub::HubServerConfig {
        store_path: path.clone(),
        repo_root: root.clone(),
        home_override: Some(root.clone()),
        owner_token: Some("test-owner".into()),
        ..Default::default()
    });
    let req = fl_hub::HttpRequest::new("POST", "/api/v1/sessions/spin-up")
        .with_header("authorization", "Bearer test-owner")
        .with_json_body(&serde_json::json!({"persona":"ada", "project":"FerroLoop", "role":"assistant", "vendor":"claude"}));
    let response = fl_hub::handle_http_request(&state, &req);
    assert_eq!(
        response.status,
        409,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert!(
        String::from_utf8_lossy(&response.body)
            .contains("upgrade and restart ferroloop-host.service")
    );
    let store = fl_store::open_store(&path).unwrap();
    assert!(store.agent_by_name("ada").unwrap().is_none());
    assert!(
        fl_hub::lifecycle::list_hosted_sessions(&store)
            .unwrap()
            .is_empty()
    );
    use fl_hub::lifecycle::{self, Caller, LifecycleEnv, SpinUpRequest};
    let mut env = LifecycleEnv::new(Some(&root));
    env.spawn_runtime = false;
    let seed = SpinUpRequest {
        persona: "ada".into(),
        project: "FerroLoop".into(),
        role: "assistant".into(),
        vendor: "claude".into(),
        ..Default::default()
    };
    lifecycle::spin_up(&store, &env, &seed, "owner", Caller::Owner).unwrap();
    let before = lifecycle::list_hosted_sessions(&store).unwrap();
    for (path, body) in [
        (
            "/api/v1/hosted-sessions/claude:ada/restart",
            serde_json::json!({}),
        ),
        (
            "/api/v1/sessions/claude:ada/remodel",
            serde_json::json!({"vendor":"codex", "mode":"execute"}),
        ),
    ] {
        let req = fl_hub::HttpRequest::new("POST", path)
            .with_header("authorization", "Bearer test-owner")
            .with_json_body(&body);
        let response = fl_hub::handle_http_request(&state, &req);
        assert_eq!(
            response.status,
            409,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert!(String::from_utf8_lossy(&response.body).contains("SESSION_OWNER_FEATURE"));
        assert_eq!(before, lifecycle::list_hosted_sessions(&store).unwrap());
    }
    use lifecycle::SessionRuntime;
    for id in [String::new(), "x".repeat(129)] {
        let error = lifecycle::HostRuntime.preflight_spawn(&id).unwrap_err();
        assert_eq!(error.status(), 400);
        assert!(error.to_string().contains("1..=128 bytes"));
    }
    assert_eq!(before, lifecycle::list_hosted_sessions(&store).unwrap());
}

// Each HTTP request runs in a subprocess so its host endpoint cannot affect parallel tests.
#[test]
fn hub_refuses_remodel_of_foreign_or_unmarked_replacement_before_any_effect() {
    for owner in [Some("foreign:ada"), None] {
        for hosted in [true, false] {
            let f = Fixture::new();
            f.spin("claude", true);
            f.raw_spawn("Ada.claude", owner);
            let sessions = serde_json::to_value(f.rpc().list_sessions().unwrap()).unwrap();
            let out = Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env("HOME", f.root.path())
                .env("PATH", "/usr/bin:/bin")
                .env("FL_HOST_SOCK", f.endpoint.socket_path())
                .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
                .env("F397_REMODEL_CHILD", f.root.path())
                .env("F397_REMODEL_HOSTED", hosted.to_string())
                .args(["--exact", "hub_remodel_owner_refusal_child", "--nocapture"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "owner={owner:?}, hosted={hosted}: {}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            // The original epoch remains running, and no destination or restore was spawned.
            assert_eq!(
                sessions,
                serde_json::to_value(f.rpc().list_sessions().unwrap()).unwrap()
            );
        }
    }
}

#[test]
fn hub_remodel_owner_refusal_child() {
    use fl_core::store::{AgentRegistry, StateStore};
    use fl_hub::lifecycle;
    let Some(root) = std::env::var_os("F397_REMODEL_CHILD").map(std::path::PathBuf::from) else {
        return;
    };
    let hosted: bool = std::env::var("F397_REMODEL_HOSTED")
        .unwrap()
        .parse()
        .unwrap();
    let path = root.join("fl.fls");
    let store = fl_store::open_store(&path).unwrap();
    let mut record = lifecycle::list_hosted_sessions(&store).unwrap().remove(0);
    // The record describes the prior owned child, which has since been replaced.
    record.runtime_spawned = true;
    lifecycle::persist_hosted_session(&store, &record, "owner").unwrap();
    let routes_path = root.join(".cache/agent-bus/routes.json");
    let mut routes = fl_wire::identity::RouteTable::default();
    routes.upsert(
        "ada",
        fl_wire::identity::VendorRoute::Webhook {
            socket_path: root.join("none.sock"),
        },
        fl_core::At::from_unix_millis(1),
    );
    routes.save(Some(&routes_path)).unwrap();
    let before_routes = std::fs::read(&routes_path).unwrap();
    let before_state = store.list_state(None, None).unwrap();
    let before_agents = store.list_agents(None, true).unwrap();
    let before_registry = store.registry_events_after(0).unwrap();
    let state = fl_hub::HubState::new(fl_hub::HubServerConfig {
        store_path: path,
        repo_root: root.clone(),
        home_override: Some(root),
        owner_token: Some("test-owner".into()),
        ..Default::default()
    });
    let req = fl_hub::HttpRequest::new("POST", "/api/v1/sessions/claude:ada/remodel")
        .with_header("authorization", "Bearer test-owner")
        .with_json_body(&serde_json::json!({"vendor":"codex", "mode":"execute", "hosted":hosted}));
    let response = fl_hub::handle_http_request(&state, &req);
    assert_eq!(
        response.status,
        409,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let error = String::from_utf8_lossy(&response.body);
    assert!(
        error.contains("cannot identify a unique Host launch for `claude:ada`"),
        "{error}"
    );
    // Includes hosted records and the durable remodel handoff: no rollback/restore revisions.
    assert_eq!(before_state, store.list_state(None, None).unwrap());
    assert_eq!(before_agents, store.list_agents(None, true).unwrap());
    assert_eq!(before_registry, store.registry_events_after(0).unwrap());
    assert_eq!(before_routes, std::fs::read(&routes_path).unwrap());
}

/// These children have the prompt in argv but cannot consume it until the test releases them.
/// A dialog waits for input; delayed startup waits for a separate initialization gate.
fn hydration_waiting_child_stays_unconfirmed(dialog: bool) {
    let f = Fixture::new();
    let gate = if dialog {
        "printf 'Trust this workspace? [y/N]\\n'; read answer; [ \"$answer\" = y ] || exit 1"
    } else {
        "printf 'Initializing vendor runtime...\\n'; while [ ! -f \"$root/release\" ]; do sleep 0.01; done"
    };
    std::fs::write(
        f.root.path().join("vendor"),
        format!(
            "#!/bin/sh\nroot=$(dirname \"$0\")\nprintf 'launch\\n' >> \"$root/handoffs\"\nprintf '%s\\n' \"$@\" > \"$root/arguments\"\n{gate}\nprintf 'consumed\\n' > \"$root/consumed\"\nexec /bin/cat\n"
        ),
    ).unwrap();
    let out = f.spin("claude", false);
    let deadline = Instant::now() + Duration::from_secs(5);
    let marker = if dialog {
        "Trust this workspace?"
    } else {
        "Initializing vendor runtime..."
    };
    loop {
        let screen = f
            .rpc()
            .capture_output(SessionId::new("Ada.claude").unwrap(), 65536)
            .unwrap();
        if screen.contains(marker) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "child did not reach its gate: {screen:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(f.running("Ada.claude"));
    assert!(
        !f.root.path().join("consumed").exists(),
        "child must still be blocked"
    );
    assert_eq!(
        std::fs::read_to_string(f.root.path().join("handoffs")).unwrap(),
        "launch\n"
    );
    assert!(
        std::fs::read_to_string(f.root.path().join("arguments"))
            .unwrap()
            .contains(out["prompt"].as_str().unwrap())
    );
    assert_eq!(out["hydration_dispatched"], true);
    assert_eq!(out["hydration_status"], "unconfirmed");
    if dialog {
        let mut rpc = f.rpc();
        let stream = rpc
            .list_sessions()
            .unwrap()
            .into_iter()
            .find(|s| s.stream.session.as_str() == "Ada.claude")
            .unwrap()
            .stream;
        let grant = rpc.claim_controller(stream.clone()).unwrap();
        rpc.send_line(stream, grant.lease, "y".into()).unwrap();
    } else {
        std::fs::write(f.root.path().join("release"), "ready").unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !f.root.path().join("consumed").exists() {
        assert!(
            Instant::now() < deadline,
            "child did not finish initialization"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let records = f.json(&["state", "list", "--concern", "runtime", "--json"], false);
    let record = records
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == "hosted-session-claude-ada")
        .unwrap();
    assert_eq!(
        record["payload"]["runtime"]["value"]["hydration_status"],
        "unconfirmed"
    );
    assert_eq!(
        std::fs::read_to_string(f.root.path().join("handoffs")).unwrap(),
        "launch\n"
    );
}

#[test]
fn hydration_status_live_dialog_is_unconfirmed_without_a_second_handoff() {
    hydration_waiting_child_stays_unconfirmed(true);
}

#[test]
fn hydration_status_delayed_start_remains_unconfirmed_after_initialization() {
    hydration_waiting_child_stays_unconfirmed(false);
}

fn publish_fixture_file(root: &Path, name: &str, contents: impl AsRef<[u8]>) {
    // Readers treat the final path's existence as a signal that its contents are ready.
    let mut temporary = tempfile::NamedTempFile::new_in(root).unwrap();
    temporary.write_all(contents.as_ref()).unwrap();
    temporary.persist(root.join(name)).unwrap();
}

/// Record the launch receipt and the corresponding Claude transcript. The
/// replacement CLI still has to publish its own exact SessionStart route.
fn prepare_claude_resume(root: &Path, db_path: &Path, ada_gen: &str) -> String {
    let ada_sid = {
        let store = fl_store::open_store(db_path).unwrap();
        let rec = fl_hub::lifecycle::find_hosted_session(&store, &["claude:ada"])
            .unwrap()
            .unwrap();
        let sid = rec.vendor_session_id.clone().unwrap();
        assert!(
            fl_hub::lifecycle::record_hydration_ack(
                &store,
                "ada",
                true,
                Some(ada_gen),
                Some("claude:ada"),
            )
            .unwrap()
        );
        sid
    };

    // Write active transcript `<ada_sid>.jsonl` under `<home>/.claude/projects/ferroloop/`.
    let proj_dir = root.join(".claude/projects/ferroloop");
    std::fs::create_dir_all(&proj_dir).unwrap();
    std::fs::write(
        proj_dir.join(format!("{ada_sid}.jsonl")),
        format!(
            "{{\"type\":\"user\",\"sessionId\":\"{ada_sid}\",\"uuid\":\"u1\",\"message\":{{\"role\":\"user\",\"content\":\"hi\"}}}}\n\
             {{\"type\":\"assistant\",\"sessionId\":\"{ada_sid}\",\"uuid\":\"a1\",\"message\":{{\"model\":\"claude-opus-5-5\",\"role\":\"assistant\",\"stop_reason\":\"end_turn\",\"usage\":{{\"input_tokens\":2,\"cache_creation_input_tokens\":10,\"cache_read_input_tokens\":100}},\"content\":[{{\"type\":\"text\",\"text\":\"ready\"}}]}}}}\n\
             {{\"type\":\"bridge-session\",\"sessionId\":\"{ada_sid}\",\"bridgeSessionId\":\"cse_01SP4ortBQU3hQGNi4NtM8pN\"}}\n"
        ),
    )
    .unwrap();

    let hook_payload = serde_json::json!({
        "hook_event_name": "SessionStart",
        "source": "resume",
        "session_id": ada_sid,
        "cwd": root,
    });
    std::fs::write(root.join("hook_payload.json"), hook_payload.to_string()).unwrap();

    ada_sid
}

#[test]
fn hosted_claude_resume_hook_child() {
    let Some(root) = std::env::var_os("FL_TEST_CLAUDE_RESUME_ROOT").map(std::path::PathBuf::from)
    else {
        return;
    };
    let socket = root.join(format!("{}.sock", std::process::id()));
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fl"))
        .arg("--db")
        .arg(
            std::env::var_os("FL_TEST_CLAUDE_RESUME_DB")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| root.join("fl.fls")),
        )
        .args(["wire", "hook", "claude"])
        .env("CLAUDE_CODE_MESSAGING_SOCKET", socket)
        .env("FL_WIRE_ROUTES", root.join(".cache/agent-bus/routes.json"))
        .stdin(File::open(root.join("hook_payload.json")).unwrap())
        .output()
        .unwrap();
    std::fs::write(root.join("hook_stdout"), output.stdout).unwrap();
    std::fs::write(root.join("hook_stderr"), output.stderr).unwrap();
    publish_fixture_file(
        &root,
        "hook_status",
        output.status.code().unwrap().to_string(),
    );
    let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
}

#[test]
fn claude_resume_and_child_env_isolation_prevent_session_start_hook_from_hijacking_foreign_persona()
{
    let f = Fixture::new();
    let routes_path = f.root.path().join(".cache/agent-bus/routes.json");
    let db_path = f.root.path().join("fl.fls");
    std::os::unix::fs::symlink(
        std::env::current_exe().unwrap(),
        f.root.path().join("claude"),
    )
    .unwrap();
    std::fs::write(
        f.root.path().join("vendor"),
        "#!/bin/sh\n\
             root=$(dirname \"$0\")\n\
             printf '%s\\n' \"$@\" > \"$root/arguments\"\n\
             env_tmp=$(mktemp \"$root/.child_env.XXXXXX\") || exit 1\n\
             printf 'AGENT_PERSONA=%s\\nAGENT_NAME=%s\\nFL_HOSTED_ID=%s\\nAGENT_HYDRATION_GENERATION=%s\\nDISABLE_AUTOUPDATER=%s\\n' \\\n\
               \"${AGENT_PERSONA:-<unset>}\" \"${AGENT_NAME:-<unset>}\" \"${FL_HOSTED_ID:-<unset>}\" \"${AGENT_HYDRATION_GENERATION:-<unset>}\" \"${DISABLE_AUTOUPDATER:-<unset>}\" \\\n\
               > \"$env_tmp\" || exit 1\n\
             mv -f \"$env_tmp\" \"$root/child_env\" || exit 1\n\
             case \" $* \" in\n\
               *\" --resume \"*)\n\
                 if [ -f \"$root/hook_payload.json\" ]; then\n\
                   export FL_TEST_CLAUDE_RESUME_ROOT=\"$root\"\n\
                   exec \"$root/claude\" --exact hosted_claude_resume_hook_child --nocapture\n\
                 fi\n\
                 ;;\n\
             esac\n\
             exec /bin/cat\n",
    )
    .unwrap();

    // 1. Spin up both `feira` (antigravity, no_spawn) and `ada` (claude, spawned on private fl-host
    //    while parent caller environment is polluted with foreign `feira` identity vars).
    let mut unspawned_supervisor = f.command();
    unspawned_supervisor.env("FL_TEST_SPINUP_NO_SPAWN", "1");
    f.owner_spin_up(
        unspawned_supervisor,
        serde_json::json!({
            "persona": "feira",
            "project": "ferroloop",
            "role": "lead",
            "vendor": "antigravity",
            "cwd": f.root.path()
        }),
    );
    let mut spin_cmd = f.command();
    spin_cmd
        .env("AGENT_PERSONA", "feira")
        .env("AGENT_NAME", "feira")
        .env("FL_HOSTED_ID", "antigravity:feira")
        .env(
            "AGENT_HYDRATION_GENERATION",
            "01900000-0000-7000-8000-000000000099",
        )
        .args([
            "agent",
            "spin-up",
            "ada",
            "--project",
            "FerroLoop",
            "--role",
            "assistant",
            "--vendor",
            "claude",
            "--by",
            "owner",
            "--json",
        ]);
    let spin_out = spin_cmd.output().unwrap();
    assert!(
        spin_out.status.success(),
        "spin-up failed: {}",
        String::from_utf8_lossy(&spin_out.stderr)
    );
    let spun_ada: Value = serde_json::from_slice(&spin_out.stdout).unwrap();
    assert_eq!(spun_ada["runtime_spawned"], true);
    let ada_gen = spun_ada["hydration_generation"]
        .as_str()
        .expect("ada hydration_generation")
        .to_string();
    assert_ne!(
        ada_gen, "01900000-0000-7000-8000-000000000099",
        "spin_up must mint a fresh hydration_generation for ada"
    );

    let child_env_path = f.root.path().join("child_env");
    let wait_for_file = |path: &std::path::Path| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait_for_file(&child_env_path);
    let spin_child_env = std::fs::read_to_string(&child_env_path).unwrap();
    assert_eq!(
        spin_child_env,
        format!(
            "AGENT_PERSONA=ada\nAGENT_NAME=<unset>\nFL_HOSTED_ID=claude:ada\nAGENT_HYDRATION_GENERATION={ada_gen}\nDISABLE_AUTOUPDATER=1\n"
        ),
        "spawned child process on spin_up must receive ada's identity and never polluted parent feira vars"
    );

    let ada_sid = prepare_claude_resume(f.root.path(), &db_path, &ada_gen);

    use fl_core::MessageStore;
    use fl_core::ferrowire::{
        DeliveryStatus, MessageKind, MessageUrgency, SendWireArgs, WireAddress,
    };
    let (message, _) = fl_store::open_store(&db_path)
        .unwrap()
        .send_wire(SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "owner".into(),
            sender_host: None,
            to: WireAddress::AgentName("ada".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: "Awaiting Ada's resumed launch".into(),
            body: "Only Ada should receive this.".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: fl_exec::stamp::now(),
        })
        .unwrap();

    // Seed `feira`'s route in routes.json before restarting `ada`.
    let feira_route = fl_wire::identity::VendorRoute::Agy {
        conversation_id: "019a0000-0000-7000-8000-000000000111".into(),
        agentapi_exe: None,
        ls_pid: None,
        ls_address: Some("127.0.0.1:42100".into()),
        csrf_token: Some("tok".into()),
    };
    let mut routes = fl_wire::identity::RouteTable::default();
    routes.upsert(
        "feira",
        feira_route.clone(),
        fl_core::At::from_unix_millis(100),
    );
    routes.save(Some(&routes_path)).unwrap();

    // 2. Kill `Ada.claude` on private fl-host and restart `claude:ada` via `restart_hosted_session`
    //    while parent caller environment is polluted with `feira` identity vars ->
    //    must launch with `--resume <ada_sid>`, preserve `ada_sid` and `ada_gen`, and pass clean
    //    `ada` identity env vars to the spawned child process.
    {
        let mut rpc = f.rpc();
        let stream = rpc
            .list_sessions()
            .unwrap()
            .into_iter()
            .find(|s| s.stream.session.as_str() == "Ada.claude")
            .unwrap()
            .stream;
        let grant = rpc.claim_controller(stream.clone()).unwrap();
        rpc.kill_session(stream.clone(), grant.lease).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while rpc
            .list_sessions()
            .unwrap()
            .iter()
            .any(|s| s.stream == stream && !matches!(s.state, ChildState::CleanupComplete(_)))
        {
            assert!(Instant::now() < deadline, "cleanup deadline");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let _ = std::fs::remove_file(&child_env_path);

    let out = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", f.root.path())
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_RUNTIME_DIR", f.root.path())
        .env("XDG_CONFIG_HOME", f.root.path().join("config"))
        .env("XDG_DATA_HOME", f.root.path().join("data"))
        .env("FL_HOST_SOCK", f.endpoint.socket_path())
        .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
        .env("FL_WIRE_CLAUDE_BIN", f.root.path().join("vendor"))
        .env("F433_RESTART_CHILD", f.root.path())
        .env("AGENT_NAME", "feira")
        .env("AGENT_PERSONA", "feira")
        .env("FL_HOSTED_ID", "antigravity:feira")
        .env(
            "AGENT_HYDRATION_GENERATION",
            "01900000-0000-7000-8000-000000000099",
        )
        .args(["--exact", "hub_restart_claude_resume_child", "--nocapture"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(f.running("Ada.claude"));

    let hook_status_path = f.root.path().join("hook_status");
    wait_for_file(&child_env_path);
    wait_for_file(&hook_status_path);

    let restart_child_env = std::fs::read_to_string(&child_env_path).unwrap();
    assert_eq!(
        restart_child_env,
        format!(
            "AGENT_PERSONA=ada\nAGENT_NAME=<unset>\nFL_HOSTED_ID=claude:ada\nAGENT_HYDRATION_GENERATION={ada_gen}\nDISABLE_AUTOUPDATER=1\n"
        ),
        "spawned child process on restart_hosted_session must receive ada's identity and never polluted parent feira vars"
    );
    assert_eq!(
        std::fs::read_to_string(&hook_status_path).unwrap().trim(),
        "0",
        "SessionStart:resume hook inside spawned child failed: {}",
        std::fs::read_to_string(f.root.path().join("hook_stderr")).unwrap_or_default()
    );

    let args_after = std::fs::read_to_string(f.root.path().join("arguments")).unwrap();
    let arg_lines: Vec<&str> = args_after.lines().collect();
    assert!(
        arg_lines
            .windows(2)
            .any(|w| w == ["--resume", ada_sid.as_str()]),
        "expected --resume {ada_sid} in spawned arguments: {arg_lines:?}"
    );
    assert!(
        !arg_lines.contains(&"--session-id"),
        "--resume spawn must not pass --session-id: {arg_lines:?}"
    );

    // Prove `routes.json` updated `ada` to `<ada_sid>` and left `feira`'s route untouched!
    let after_routes = fl_wire::identity::RouteTable::load(Some(&routes_path));
    assert_eq!(
        after_routes.get("feira").map(|e| &e.route),
        Some(&feira_route),
        "feira's route must never be hijacked by ada's resumed session hook"
    );
    match after_routes.get("ada").map(|e| &e.route) {
        Some(fl_wire::identity::VendorRoute::Claude {
            session_id,
            pid,
            socket_path,
            ..
        }) => {
            assert_eq!(session_id, &ada_sid);
            let store = fl_store::open_store(&db_path).unwrap();
            let record = fl_hub::lifecycle::find_hosted_session(&store, &["claude:ada"])
                .unwrap()
                .unwrap();
            assert_eq!(record.pid, Some(*pid));
            assert_eq!(
                record.pid_start_time,
                fl_wire::identity::proc_start_time_ticks(*pid)
            );
            assert_eq!(socket_path, &f.root.path().join(format!("{pid}.sock")));
            assert_eq!(
                after_routes
                    .get("ada")
                    .unwrap()
                    .registered_hosted_launch("ada"),
                Some(("claude:ada", ada_gen.as_str()))
            );
            let output: Value =
                serde_json::from_slice(&std::fs::read(f.root.path().join("hook_stdout")).unwrap())
                    .unwrap();
            assert!(
                output["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .unwrap()
                    .contains(&message.subject)
            );
            assert_eq!(
                store.list_wire_receipts(&message.id).unwrap()[0].status,
                DeliveryStatus::Acked
            );
        }
        other => panic!(
            "expected Claude route for ada with {ada_sid}, got {other:?}\nstdout: {}\nstderr: {}",
            std::fs::read_to_string(f.root.path().join("hook_stdout")).unwrap_or_default(),
            std::fs::read_to_string(f.root.path().join("hook_stderr")).unwrap_or_default()
        ),
    }
}

#[cfg(target_os = "linux")]
#[path = "common/claude_publication.rs"]
mod claude_publication;

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct EarlyClaudeHook<'a> {
    host: &'a dyn fl_hub::lifecycle::SessionRuntime,
    registry: &'a Path,
}

#[cfg(target_os = "linux")]
impl fl_hub::lifecycle::SessionRuntime for EarlyClaudeHook<'_> {
    fn separate_vendor_units(&self) -> bool {
        self.host.separate_vendor_units()
    }

    fn unit<'a>(&self, target: &'a str) -> &'a str {
        self.host.unit(target)
    }

    fn spawn(
        &self,
        session: &str,
        window: &str,
        cwd: Option<&str>,
        launch: Option<&fl_hub::lifecycle::LaunchSpec>,
        hosted_id: &str,
    ) -> bool {
        self.host.spawn(session, window, cwd, launch, hosted_id)
    }

    fn spawn_with_admission(
        &self,
        session: &str,
        window: &str,
        cwd: Option<&str>,
        launch: Option<&fl_hub::lifecycle::LaunchSpec>,
        hosted_id: &str,
        admission: fl_hub::lifecycle::NativeSpawnAdmission,
    ) -> (bool, Option<fl_host_proto::StreamId>, Option<u32>) {
        // Hub has committed the resume but cannot publish the process until
        // spawn returns. Only the new hook opens the assignment guard here.
        let checked = claude_publication::watch_hook_check(self.registry);
        let spawned = self
            .host
            .spawn_with_admission(session, window, cwd, launch, hosted_id, admission);
        assert!(spawned.0);
        checked();
        spawned
    }

    fn kill(&self, unit: &str, id: &str) -> bool {
        self.host.kill(unit, id)
    }

    fn exists(&self, unit: &str) -> bool {
        self.host.exists(unit)
    }

    fn presence(&self, unit: &str) -> fl_hub::lifecycle::RuntimePresence {
        self.host.presence(unit)
    }

    fn owns(&self, unit: &str, id: &str) -> bool {
        self.host.owns(unit, id)
    }

    fn resume_leader_pid(
        &self,
        unit: &str,
        id: &str,
        stream: Option<&fl_host_proto::StreamId>,
    ) -> Option<u32> {
        self.host.resume_leader_pid(unit, id, stream)
    }

    fn recorded_pid(&self, unit: &str, id: &str) -> Option<u32> {
        self.host.recorded_pid(unit, id)
    }

    fn settle_delay(&self) -> Duration {
        self.host.settle_delay()
    }
}

#[test]
fn hub_restart_claude_resume_child() {
    use fl_hub::lifecycle;
    let Some(root) = std::env::var_os("F433_RESTART_CHILD").map(std::path::PathBuf::from) else {
        return;
    };
    lifecycle::set_global_vendor_version_adapters(
        fl_vendor_adapters::default_vendor_version_registry(),
    );
    let store = fl_store::open_store(&root.join("fl.fls")).unwrap();
    let mut env = lifecycle::LifecycleEnv::new(Some(&root));
    env.spawn_runtime = true;
    #[cfg(target_os = "linux")]
    let early_hook = EarlyClaudeHook {
        host: env.runtime,
        registry: &store.registry_path().unwrap(),
    };
    #[cfg(target_os = "linux")]
    {
        env.runtime = &early_hook;
    }
    let restarted = lifecycle::restart_hosted_session(&store, &env, "claude:ada", "owner").unwrap();
    assert!(restarted.record.runtime_spawned);
    assert_eq!(
        restarted.record.hydration_status,
        lifecycle::HydrationStatus::Confirmed
    );
}

/// Exercise actual private fl-host launch and a live-shaped hydration command for every adapter.
/// Codex tools instead run under a separate app-server fixture, just like its remote TUI.
#[test]
#[cfg(target_os = "linux")]
fn real_host_live_vendor_hydration_register_confirms_and_routes() {
    use fl_wire::identity::RouteTable;
    use std::os::unix::process::CommandExt;

    for (vendor, bin_name, bin_env, session_env) in [
        (
            "claude",
            "claude",
            "FL_WIRE_CLAUDE_BIN",
            "CLAUDE_CODE_MESSAGING_SOCKET",
        ),
        ("codex", "codex", "FL_WIRE_CODEX_BIN", "CODEX_THREAD_ID"),
        ("muse", "muse", "FL_WIRE_MUSE_BIN", "MUSE_SESSION_ID"),
        (
            "antigravity",
            "agy",
            "FL_WIRE_AGY_BIN",
            "ANTIGRAVITY_CONVERSATION_ID",
        ),
        ("grok", "grok", "FL_WIRE_GROK_BIN", "GROK_SESSION_ID"),
    ] {
        let f = Fixture::new();
        let root = f.root.path();
        let binary = root.join(bin_name);
        let routes = root.join("routes.json");
        let db = root.join("fl.fls");
        let script = format!(
            r##"#!/bin/sh
root='{root}'
if [ '{vendor}' != codex ] || [ "$1" != --fixture-app-server ]; then
  if [ '{vendor}' = codex ]; then [ -t 0 ] && [ -t 1 ] || exit 1; fi
  policy_tmp=$(mktemp "$root/.startup-policy.XXXXXX") || exit 1
  case '{vendor}' in
    claude) printf '%s\n' "${{DISABLE_AUTOUPDATER:-missing}}" "$1" "$2" ;;
    antigravity) printf '%s\n' "${{AGY_CLI_DISABLE_AUTO_UPDATE:-missing}}" ;;
    grok) printf '%s\n' "${{GROK_DISABLE_AUTOUPDATER:-missing}}" ;;
    muse) printf '%s\n' "${{MUSE_NO_AUTO_UPDATE:-missing}}" ;;
    codex)
      printf '%s\000' "$@" > codex.argv || exit 1
      printf '%s\n' "$CODEX_HOME" "$PATH" "$FL_HOSTED_ID" "${{AGENT_PERSONA-<unset>}}" "${{AGENT_HYDRATION_GENERATION-<unset>}}" > codex.env || exit 1
      printf '%s\n' "$1" "$2"
      ;;
  esac > "$policy_tmp" || exit 1
  mv -f "$policy_tmp" "$root/startup-policy" || exit 1
  if [ '{vendor}' = codex ]; then /bin/cat; exit; fi
fi
# The Codex app server must wait for the separate host process to write its launch files.
while [ ! -f "$root/go" ] || [ ! -f "$root/startup-policy" ]; do sleep 0.05; done
export HOME="$root" XDG_RUNTIME_DIR="$root" XDG_CONFIG_HOME="$root/config" XDG_DATA_HOME="$root/data"
export FL_HOST_SOCK="$root/h.sock" FL_WIRE_ROUTES="$root/routes.json" FL_WIRE_DISABLE_HOST_DISCOVERY=1
export AGENT_PERSONA=ada AGENT_HYDRATION_GENERATION="$(cat "$root/go")"
unset FL_HOSTED_ID CLAUDE_CODE_MESSAGING_SOCKET CLAUDE_SESSION_ID CODEX_THREAD_ID MUSE_SESSION_ID GROK_SESSION_ID ANTIGRAVITY_CONVERSATION_ID ANTIGRAVITY_AGENT
if [ '{vendor}' = claude ]; then export CLAUDE_CODE_MESSAGING_SOCKET="$root/$$.sock"; else export {session_env}=live-session-id; fi
'{fl}' --db "$root/fl.fls" wire register Ada --project FerroLoop --role assistant --replace >"$root/register.out" 2>"$root/register.err"
status=$?
status_tmp=$(mktemp "$root/.register.status.XXXXXX") || exit 1
printf '%s\n' "$status" > "$status_tmp" || exit 1
mv -f "$status_tmp" "$root/register.status" || exit 1
exec /bin/cat
"##,
            root = root.display(),
            fl = env!("CARGO_BIN_EXE_fl")
        );
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let codex_home = root.join("codex-home");
        let _codex_control = (vendor == "codex").then(|| {
            std::fs::create_dir_all(&codex_home).unwrap();
            std::fs::write(
                codex_home.join("config.toml"),
                format!(
                    "[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
                    root.display()
                ),
            )
            .unwrap();
            // Launch preflight uses the pinned CODEX_HOME, not a delivery socket override.
            // Keep its connect-only prerequisite alive while the app-server tool fixture runs.
            let socket = codex_home.join(fl_vendor_adapters::codex::CODEX_CONTROL_SOCKET_REL);
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            assert_eq!(
                listener.local_addr().unwrap().as_pathname(),
                Some(socket.as_path())
            );
            listener
        });
        let mut spin = f.command();
        spin.env(bin_env, &binary)
            .env("CODEX_HOME", &codex_home)
            .env("FL_WIRE_ROUTES", &routes)
            .args([
                "agent",
                "spin-up",
                "ada",
                "--project",
                "FerroLoop",
                "--role",
                "assistant",
                "--vendor",
                vendor,
                "--by",
                "owner",
                "--json",
            ]);
        if vendor == "codex" {
            // The dotted effort is accepted by the interactive terminal grammar only. This
            // exercises the executable's terminal fallback while keeping the remote route live.
            spin.args([
                "--model",
                "gpt-5.4",
                "--thinking-level",
                "xhigh.fixture",
                "--cwd",
            ])
            .arg(root.join("."));
        }
        let output = spin.output().unwrap();
        assert!(
            output.status.success(),
            "{vendor} spin-up: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(out["runtime_spawned"], true, "{vendor}");
        let generation = out["hydration_generation"].as_str().unwrap();
        let records = f.json(&["state", "list", "--concern", "runtime", "--json"], false);
        let slug = format!("hosted-session-{vendor}-ada");
        let record = records
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["slug"] == slug)
            .unwrap();
        let pid = record["payload"]["runtime"]["value"]["pid"]
            .as_u64()
            .unwrap() as u32;
        assert!(
            fl_wire::identity::proc_is_vendor_cli(pid),
            "{vendor}: recorded PID {pid} is not the launched CLI"
        );
        let mut app_server = (vendor == "codex").then(|| {
            Command::new(&binary)
                .arg("--fixture-app-server")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap()
        });
        publish_fixture_file(root, "go", generation);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !root.join("register.status").exists() {
            assert!(
                Instant::now() < deadline,
                "{vendor}: hydration register timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let status = std::fs::read_to_string(root.join("register.status")).unwrap();
        if let Some(ref mut server) = app_server {
            unsafe {
                libc::kill(-(server.id() as i32), libc::SIGKILL);
            }
            let _ = server.wait();
        }
        let policy = std::fs::read_to_string(root.join("startup-policy")).unwrap();
        let expected = match vendor {
            "antigravity" => "true\n",
            "codex" => "-c\ncheck_for_update_on_startup=false\n",
            "claude" => "1\n--settings\n{\"env\":{\"DISABLE_AUTOUPDATER\":\"1\"}}\n",
            _ => "1\n",
        };
        assert_eq!(policy, expected, "{vendor} startup update policy");
        if vendor == "codex" {
            let argv = std::fs::read_to_string(root.join("codex.argv")).unwrap();
            assert_eq!(
                argv.split_terminator('\0').collect::<Vec<_>>(),
                [
                    "-c",
                    "check_for_update_on_startup=false",
                    "--approve-for-me",
                    "--remote",
                    "unix://",
                    "--model",
                    "gpt-5.4",
                    "-c",
                    "model_reasoning_effort=\"xhigh.fixture\"",
                    out["prompt"].as_str().unwrap(),
                ]
            );
            let env = std::fs::read_to_string(root.join("codex.env")).unwrap();
            let path = format!("{}:/usr/bin:/bin", root.join(".local/bin").display());
            assert_eq!(
                env.lines().collect::<Vec<_>>(),
                [
                    codex_home.to_str().unwrap(),
                    &path,
                    "codex:ada",
                    "<unset>",
                    "<unset>"
                ]
            );
        }
        assert_eq!(
            status.trim(),
            "0",
            "{vendor}: {}",
            std::fs::read_to_string(root.join("register.err")).unwrap_or_default()
        );
        let store = fl_store::open_store(&db).unwrap();
        let session = fl_hub::lifecycle::find_hosted_session(&store, &[&format!("{vendor}:ada")])
            .unwrap()
            .unwrap();
        assert_eq!(
            session.hydration_status,
            fl_hub::lifecycle::HydrationStatus::Confirmed,
            "{vendor}"
        );
        let table = RouteTable::load(Some(&routes));
        assert_eq!(table.get("ada").unwrap().route.canonical_vendor(), vendor);
    }
}

#[cfg(target_os = "linux")]
#[path = "host_lifecycle/hosted_supervisor.rs"]
mod hosted_supervisor;

#[cfg(target_os = "linux")]
#[path = "host_lifecycle/native_menu.rs"]
mod native_menu;
