use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

struct TestEnv {
    _tmp: TempDir,
    root: PathBuf,
    cfg_dir: PathBuf,
    data_dir: PathBuf,
    work_dir: PathBuf,
    routes_file: PathBuf,
    sock_file: PathBuf,
}

impl TestEnv {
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

        let store_path = data_dir.join("fl/fl.redb");
        std::fs::write(
            cfg_dir.join("fl/config.toml"),
            format!(
                "[state]\nstore = \"{}\"\n\n[wire]\nsocket = \"{}\"\nretention_days = 30\nsync_wire = true\n",
                store_path.display(),
                sock_file.display()
            ),
        )
        .unwrap();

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

    fn cmd_for(&self, bin_path: &std::path::Path) -> Command {
        let mut c = Command::new(bin_path);
        c.current_dir(&self.work_dir)
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("XDG_CACHE_HOME", &self.root)
            .env("XDG_CONFIG_HOME", &self.cfg_dir)
            .env("XDG_DATA_HOME", &self.data_dir)
            .env("FL_WIRE_ROUTES", &self.routes_file)
            .env("FL_WIRE_SOCKET", &self.sock_file)
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env_remove("FL_DB")
            .env_remove("AGENT_PERSONA")
            .env_remove("AGENT_NAME")
            .env_remove("FL_HOSTED_ID")
            .env_remove("AGENT_HYDRATION_GENERATION")
            .env_remove("CLAUDE_SESSION_ID")
            .env_remove("ANTIGRAVITY_LS_ADDRESS")
            .env_remove("ANTIGRAVITY_CSRF_TOKEN")
            .env_remove("ANTIGRAVITY_AGENTAPI_EXE")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("TMUX")
            .env_remove("TMUX_PANE")
            .env_remove("CLAUDE_CODE_MESSAGING_SOCKET")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("MUSE_SESSION_ID")
            .env_remove("GROK_SESSION_ID")
            .env_remove("GROK_HOOK_EVENT");
        c
    }

    fn fl(&self) -> Command {
        self.cmd_for(std::path::Path::new(env!("CARGO_BIN_EXE_fl")))
    }

    fn symlink_bin(&self, name: &str) -> PathBuf {
        let link = self.root.join(name);
        if !link.exists() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_fl"), &link).unwrap();
        }
        link
    }
}

fn run_json(mut cmd: Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "command failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn register_json_reports_discarded_hydration_context() {
    let env = TestEnv::new();
    let output = env
        .fl()
        .args([
            "wire",
            "register",
            "Felix",
            "--project",
            "ferroloop",
            "--replace",
            "--json",
        ])
        .env("AGENT_PERSONA", "felix")
        .env("FL_HOSTED_ID", "claude:ferris")
        .env(
            "AGENT_HYDRATION_GENERATION",
            "01a1eb3a-351b-7000-8000-8225f982f971",
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["hosted_identity_dropped"], true);
    assert_eq!(result["hydration_generation_dropped"], true);
    assert_eq!(result["hydration_ack"], "not_written");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("discarded hosted identity and hydration generation"),
        "{stderr}"
    );
    assert!(stderr.contains("prior receipt may exist"), "{stderr}");

    let plain = TestEnv::new();
    let output = plain
        .fl()
        .args([
            "wire",
            "register",
            "Felix",
            "--project",
            "ferroloop",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["hosted_identity_dropped"], false);
    assert_eq!(result["hydration_generation_dropped"], false);
    assert_eq!(result["hydration_ack"], "not_written");
}

#[test]
fn registry_authority_is_held_during_wire_route_publication() {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    use fl_core::AgentRegistry;
    use fl_hub::lifecycle::{Caller, LifecycleError, protect_registry_assignments};
    use fl_wire::daemon::{DaemonStatus, LocalRequest, LocalResponse};

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let listener = UnixListener::bind(&env.sock_file).unwrap();
    listener.set_nonblocking(true).unwrap();
    let socket_path = env.sock_file.clone();
    let (output, owner_result) = std::thread::scope(|threads| {
        let peer = threads.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(5);
            let receive = || {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "Wire request did not arrive");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("accept Wire request: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut line = String::new();
                BufReader::new(&mut stream).read_line(&mut line).unwrap();
                (stream, serde_json::from_str::<LocalRequest>(&line).unwrap())
            };
            let (mut stream, request) = receive();
            assert!(matches!(request, LocalRequest::Status { .. }));
            let status = LocalResponse::Status(DaemonStatus {
                node_id: "fixture-node".into(),
                host: "fixture-host".into(),
                socket_path,
                listen_addr: None,
                connected_peers: vec![],
                routes: vec![],
                dispatch_diagnostics: None,
                registration_diagnostics: vec![],
                pending_recipients: vec![],
                delivery_observations: vec![],
                delivery_observations_complete: None,
                codex_queues: vec![],
            });
            writeln!(stream, "{}", serde_json::to_string(&status).unwrap()).unwrap();
            drop(stream);

            let (mut stream, request) = receive();
            assert!(matches!(
                request,
                LocalRequest::RegisterWorkspaceRoute { registration, .. }
                    if registration.persona == "ada"
            ));
            // The CLI has admitted the member and is waiting for publication to finish.
            // Recast and Owner Git import must wait for this workspace guard.
            let owner_store = fl_store::open_store(&store_path).unwrap();
            let owner_result = protect_registry_assignments(&owner_store, Caller::Owner);
            let ack = serde_json::to_string(&LocalResponse::RouteRegistered).unwrap();
            writeln!(stream, "{ack}").unwrap();
            owner_result
        });
        let output = env
            .fl()
            .args(["wire", "register", "Ada", "--project", "ferroloop"])
            .env("CODEX_THREAD_ID", "01a1eb3a-351b-7000-8000-8225f982f971")
            .output()
            .unwrap();
        (output, peer.join().unwrap())
    });

    assert!(output.status.success(), "{output:?}");
    assert!(matches!(owner_result, Err(LifecycleError::Conflict(_))));
    let store = fl_store::open_store(&store_path).unwrap();
    assert!(store.agent_by_name("ada").unwrap().is_some());
    assert!(protect_registry_assignments(&store, Caller::Owner).is_ok());
}

#[test]
fn daemon_binds_codex_native_route_from_generation_only_registration() {
    assert_daemon_binds_codex_native_route_from_hosted_generation(false, false);
    assert_daemon_binds_codex_native_route_from_hosted_generation(true, false);
}

#[test]
fn first_hosted_registration_waits_for_owner_launch_guard() {
    assert_daemon_binds_codex_native_route_from_hosted_generation(true, true);
}

#[test]
fn first_hosted_registration_expires_without_publishing_when_owner_guard_stays_busy() {
    use fl_core::state::{StateConcern, StateScope};
    use fl_core::{AgentRegistry, StateStore};
    use fl_hub::lifecycle::{hydration_ack_slug, next_hydration_generation};
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = fl_store::open_store(&store_path).unwrap();
    let _owner_guard = RegistryAuthorityGuard::acquire(&store, true).unwrap();
    let generation = next_hydration_generation();
    let started = Instant::now();
    let output = env
        .fl()
        .args([
            "wire",
            "register",
            "Feira",
            "--project",
            "sample",
            "--role",
            "assistant",
            "--replace",
        ])
        .env("AGENT_PERSONA", "feira")
        .env("AGENT_HYDRATION_GENERATION", &generation)
        .env("CODEX_THREAD_ID", "current-native-thread")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("lifecycle operation is in progress"));
    assert!(started.elapsed() >= Duration::from_secs(4));
    assert!(store.agent_by_name("feira").unwrap().is_none());
    assert!(!env.routes_file.exists());
    assert!(
        store
            .get_state_by_key(
                &StateScope::Workspace,
                StateConcern::Runtime,
                &hydration_ack_slug(&generation)
            )
            .unwrap()
            .is_none()
    );
}

fn assert_daemon_binds_codex_native_route_from_hosted_generation(
    supervisor: bool,
    owner_overlap: bool,
) {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::state::{StateConcern, StateScope};
    use fl_core::{AgentRegistry, At, StateStore};
    use fl_hub::lifecycle::{
        HostedSessionRecord, HydrationStatus, STATUS_RUNNING, hydration_ack_slug,
        next_hydration_generation, persist_hosted_session,
    };
    use fl_wire::identity::{RouteTable, VendorRoute};
    use std::sync::Arc;

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = Arc::new(fl_store::open_store(&store_path).unwrap());
    let role = if supervisor { "lead" } else { "assistant" };
    let supervisor_record = if supervisor {
        Some(
            store
                .register_agent(RegisterAgentArgs {
                    display_name: "Feira".into(),
                    email: None,
                    project: "ferroloop".into(),
                    role: AgentRole::Lead,
                    extra_areas: vec![],
                    create_area: true,
                    replace: false,
                    at: At::from_unix_millis(1),
                    by: "owner".into(),
                })
                .unwrap(),
        )
    } else {
        None
    };
    let generation = next_hydration_generation();
    let ack_slug = hydration_ack_slug(&generation);
    let mut hosted = HostedSessionRecord {
        session_protocol: fl_core::SessionProtocolKind::Native,
        acp_session_id: None,
        acp_generation: None,
        acp_profile_fingerprint: None,
        acp_assignment: None,
        acp_uncertain_permission_fences: Vec::new(),
        session_id: "codex:feira".into(),
        persona: "feira".into(),
        project: "FerroLoop".into(),
        role: role.into(),
        vendor: "codex".into(),
        model: None,
        thinking_level: None,
        node_id: "local".into(),
        hosted: true,
        status: STATUS_RUNNING.into(),
        block: None,
        stop_reason: None,
        launch_prerequisite_detail: None,
        restart_policy: "on-failure".into(),
        restart_count: 0,
        tmux_target: None,
        host_session_id: Some("Feira.codex".into()),
        cwd: supervisor.then(|| env.work_dir.to_string_lossy().into_owned()),
        context_window: None,
        posture: fl_core::permissions::Posture::Auto,
        launch_permission: None,
        permission_preset: None,
        permission_preset_confirmed: false,
        confirmed_permission: None,
        hydration_dispatched: true,
        hydration_status: HydrationStatus::Unconfirmed,
        hydration_generation: Some(generation.clone()),
        runtime_spawned: true,
        tombstone_ids: Vec::new(),
        vendor_session_id: None,
        pid: Some(u32::MAX),
        runtime_leader_pid: None,
        pid_start_time: None,
        created_at_ms: 1,
        updated_at_ms: 1,
        supervisor_transfer: false,
        decommission_prepared_at_ms: None,
    };
    if !owner_overlap {
        persist_hosted_session(&*store, &hosted, "owner").unwrap();
    }
    let mut daemon = fl_wire::daemon::spawn_workspace_daemon(
        Arc::clone(&store),
        fl_wire::daemon::DaemonConfig {
            node_id: "node-generation-only".into(),
            host: "local".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    let register = |thread: &str| {
        let mut cmd = env.fl();
        cmd.args([
            "wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            role,
            "--replace",
            "--json",
        ])
        .env("AGENT_PERSONA", "feira")
        .env("CODEX_THREAD_ID", thread);
        cmd
    };
    if supervisor && !owner_overlap {
        let unbound = register("hosted-native-thread")
            .env("AGENT_HYDRATION_GENERATION", &generation)
            .env("FL_HOSTED_ID", "codex:feira")
            .output()
            .unwrap();
        assert_eq!(unbound.status.code(), Some(1));
        assert!(
            RouteTable::load(Some(&env.routes_file))
                .get("feira")
                .is_none()
        );

        hosted.vendor_session_id = Some("hosted-native-thread".into());
        persist_hosted_session(&*store, &hosted, "owner").unwrap();
        let forged = register("foreign-native-thread")
            .env("AGENT_HYDRATION_GENERATION", &generation)
            .env("FL_HOSTED_ID", "codex:feira")
            .output()
            .unwrap();
        assert_eq!(forged.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&forged.stderr).contains("authenticated Owner"));
        assert!(
            RouteTable::load(Some(&env.routes_file))
                .get("feira")
                .is_none()
        );
    }
    // Codex supplies the thread ID. Hosted hydration adds only persona and generation.
    let mut current = register("hosted-native-thread");
    current.env("AGENT_HYDRATION_GENERATION", &generation);
    let output = if owner_overlap {
        use fl_store::registry_authority::RegistryAuthorityGuard;

        let owner_guard = RegistryAuthorityGuard::acquire(&store, true).unwrap();
        let mut child = current
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let early_exit = child.try_wait().unwrap();
        assert!(
            RouteTable::load(Some(&env.routes_file))
                .get("feira")
                .is_none()
        );
        assert!(
            store
                .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &ack_slug)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_state_by_key(
                    &StateScope::Workspace,
                    StateConcern::Runtime,
                    "hosted-session-codex-feira",
                )
                .unwrap()
                .is_none()
        );
        if supervisor {
            hosted.vendor_session_id = Some("hosted-native-thread".into());
        }
        persist_hosted_session(&*store, &hosted, "owner").unwrap();
        drop(owner_guard);
        let output = child.wait_with_output().unwrap();
        assert!(
            early_exit.is_none(),
            "startup should wait for the Owner guard: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    } else {
        current.output().unwrap()
    };
    if supervisor {
        // The Owner-created row has an ID but no writable launch binding. It cannot
        // establish a new supervisor destination or accept startup on that thread.
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("authenticated Owner"));
        assert!(
            RouteTable::load(Some(&env.routes_file))
                .get("feira")
                .is_none()
        );
        assert!(
            store
                .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &ack_slug)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.agent_by_name("feira").unwrap(), supervisor_record);
        daemon.stop();
        return;
    }
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let current: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(current["hydration_ack"], "written");
    let ack = store
        .get_state_by_key(&StateScope::Workspace, StateConcern::Runtime, &ack_slug)
        .unwrap()
        .unwrap();
    assert_eq!(store.state_revisions(&ack.id).unwrap().len(), 1);

    let table = RouteTable::load(Some(&env.routes_file));
    assert_eq!(
        table
            .get("feira")
            .unwrap()
            .registered_hosted_launch("feira"),
        Some(("codex:feira", generation.as_str()))
    );

    let newer_generation = next_hydration_generation();
    hosted.hydration_generation = Some(newer_generation.clone());
    persist_hosted_session(&*store, &hosted, "owner").unwrap();
    let stale = register("stale-native-thread")
        .env("AGENT_HYDRATION_GENERATION", &generation)
        .output()
        .unwrap();
    assert_eq!(stale.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("superseded by a newer launch"));
    let table = RouteTable::load(Some(&env.routes_file));
    assert!(matches!(
        &table.get("feira").unwrap().route,
        VendorRoute::Codex { thread_id, .. } if thread_id == "hosted-native-thread"
    ));

    let foreign = register("foreign-native-thread")
        .env("AGENT_PERSONA", "someone-else")
        .env("AGENT_HYDRATION_GENERATION", &newer_generation)
        .output()
        .unwrap();
    if let Some(supervisor_record) = supervisor_record {
        assert_eq!(foreign.status.code(), Some(1));
        assert_eq!(
            register("external-native-thread")
                .output()
                .unwrap()
                .status
                .code(),
            Some(1)
        );
        assert_eq!(
            run_json(register("hosted-native-thread"))["hydration_ack"],
            "not_written"
        );
        assert_eq!(
            store.agent_by_name("feira").unwrap().unwrap(),
            supervisor_record
        );
        assert_eq!(
            RouteTable::load(Some(&env.routes_file))
                .get("feira")
                .unwrap()
                .registered_hosted_launch("feira"),
            Some(("codex:feira", generation.as_str()))
        );
        daemon.stop();
        return;
    }

    assert!(!foreign.status.success());
    let table = RouteTable::load(Some(&env.routes_file));
    assert_eq!(
        table
            .get("feira")
            .unwrap()
            .registered_hosted_launch("feira"),
        Some(("codex:feira", generation.as_str()))
    );
    assert!(
        !register("external-native-thread")
            .output()
            .unwrap()
            .status
            .success()
    );

    hosted.vendor_session_id = Some("replacement-native-thread".into());
    persist_hosted_session(&*store, &hosted, "owner").unwrap();
    let wrong_current_native = register("hosted-native-thread")
        .env("AGENT_HYDRATION_GENERATION", &newer_generation)
        .output()
        .unwrap();
    assert!(!wrong_current_native.status.success());
    let mut current = register("replacement-native-thread");
    current.env("AGENT_HYDRATION_GENERATION", &newer_generation);
    assert_eq!(run_json(current)["hydration_ack"], "written");
    let table = RouteTable::load(Some(&env.routes_file));
    let replacement = table.get("feira").unwrap();
    assert_eq!(
        replacement.route.session_identity(),
        Some(("codex", "replacement-native-thread"))
    );
    assert_eq!(
        replacement.registered_hosted_launch("feira"),
        Some(("codex:feira", newer_generation.as_str()))
    );

    // Releasing the hosted route still permits external registration.
    hosted.status = "stopped".into();
    persist_hosted_session(&*store, &hosted, "owner").unwrap();
    use fl_wire::daemon::{LocalClient, LocalRequest, LocalResponse};
    let mut client =
        LocalClient::connect(&env.sock_file, std::time::Duration::from_secs(2)).unwrap();
    assert!(matches!(
        client
            .request(&LocalRequest::UnregisterRoute {
                persona: "feira".into()
            })
            .unwrap(),
        LocalResponse::RouteUnregistered
    ));
    assert_eq!(
        run_json(register("external-native-thread"))["hydration_ack"],
        "not_written"
    );
    let table = RouteTable::load(Some(&env.routes_file));
    let external = table.get("feira").unwrap();
    assert!(matches!(
        &external.route,
        VendorRoute::Codex { thread_id, .. } if thread_id == "external-native-thread"
    ));
    assert_eq!(external.registered_hosted_launch("feira"), None);
    daemon.stop();
}

#[cfg(target_os = "linux")]
fn claude_hosted_fixture(
    store: &fl_store::AnyStore,
    supervisor: bool,
) -> (
    fl_hub::lifecycle::HostedSessionRecord,
    fl_core::ids::MessageId,
) {
    claude_hosted_fixture_for(store, "feira", supervisor)
}

#[cfg(target_os = "linux")]
fn claude_hosted_fixture_for(
    store: &fl_store::AnyStore,
    persona: &str,
    supervisor: bool,
) -> (
    fl_hub::lifecycle::HostedSessionRecord,
    fl_core::ids::MessageId,
) {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
    use fl_core::{AgentRegistry, At, MessageStore};
    use fl_hub::lifecycle::{HostedSessionRecord, HydrationStatus, STATUS_RUNNING};

    let role = if supervisor {
        AgentRole::Lead
    } else {
        AgentRole::Assistant
    };
    store
        .register_agent(RegisterAgentArgs {
            display_name: persona.into(),
            email: None,
            project: "ferroloop".into(),
            role: role.clone(),
            extra_areas: vec![],
            create_area: true,
            replace: false,
            at: At::from_unix_millis(1),
            by: "owner".into(),
        })
        .unwrap();
    let (message, _) = store
        .send_wire(SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "owner".into(),
            sender_host: None,
            to: WireAddress::AgentName(persona.into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: "Hosted inbox marker".into(),
            body: "Current launch only".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: At::from_unix_millis(2),
        })
        .unwrap();

    let pid = std::process::id();
    (
        HostedSessionRecord {
            session_protocol: fl_core::SessionProtocolKind::Native,
            acp_session_id: None,
            acp_generation: None,
            acp_profile_fingerprint: None,
            acp_assignment: None,
            acp_uncertain_permission_fences: Vec::new(),
            session_id: format!("claude:{persona}"),
            persona: persona.into(),
            project: "FerroLoop".into(),
            role: role.to_string(),
            vendor: "claude".into(),
            model: None,
            thinking_level: None,
            node_id: "local".into(),
            hosted: true,
            status: STATUS_RUNNING.into(),
            block: None,
            stop_reason: None,
            launch_prerequisite_detail: None,
            restart_policy: "on-failure".into(),
            restart_count: 0,
            tmux_target: None,
            host_session_id: Some(format!("{persona}.claude")),
            cwd: None,
            context_window: None,
            posture: fl_core::permissions::Posture::Auto,
            launch_permission: None,
            permission_preset: None,
            permission_preset_confirmed: false,
            confirmed_permission: None,
            hydration_dispatched: true,
            hydration_status: HydrationStatus::Unconfirmed,
            hydration_generation: Some(fl_hub::lifecycle::next_hydration_generation()),
            runtime_spawned: true,
            tombstone_ids: Vec::new(),
            vendor_session_id: Some("01a1eb3a-351b-7000-8000-8225f982f971".into()),
            pid: Some(pid),
            pid_start_time: fl_wire::identity::proc_start_time_ticks(pid),
            runtime_leader_pid: Some(pid),
            created_at_ms: 3,
            updated_at_ms: 3,
            supervisor_transfer: false,
            decommission_prepared_at_ms: None,
        },
        message.id,
    )
}

#[cfg(target_os = "linux")]
fn start_claude_hook(
    env: &TestEnv,
    generation: Option<&str>,
    native_id: &str,
    socket: Option<&std::path::Path>,
    database: Option<&std::path::Path>,
) -> std::process::Child {
    start_claude_hook_for(env, "feira", generation, native_id, socket, database)
}

#[cfg(target_os = "linux")]
fn start_claude_hook_for(
    env: &TestEnv,
    persona: &str,
    generation: Option<&str>,
    native_id: &str,
    socket: Option<&std::path::Path>,
    database: Option<&std::path::Path>,
) -> std::process::Child {
    start_claude_hook_with_source(env, persona, generation, native_id, socket, database, None)
}

#[cfg(target_os = "linux")]
fn start_claude_hook_with_source(
    env: &TestEnv,
    persona: &str,
    generation: Option<&str>,
    native_id: &str,
    socket: Option<&std::path::Path>,
    database: Option<&std::path::Path>,
    source: Option<&str>,
) -> std::process::Child {
    let mut cmd = env.fl();
    if let Some(db) = database {
        cmd.arg("--db").arg(db);
        if db.extension().is_some_and(|extension| extension == "redb") {
            cmd.env("FL_STORE_BACKEND", "redb");
        }
    }
    cmd.args(["wire", "hook", "claude"])
        .env("AGENT_PERSONA", persona)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(generation) = generation {
        cmd.env("FL_HOSTED_ID", format!("claude:{persona}"))
            .env("AGENT_HYDRATION_GENERATION", generation);
    }
    if let Some(socket) = socket {
        cmd.env("CLAUDE_CODE_MESSAGING_SOCKET", socket);
    }
    let mut child = cmd.spawn().unwrap();
    serde_json::to_writer(
        child.stdin.take().unwrap(),
        &json!({
            "source": source,
            "hook_event_name": "SessionStart",
            "session_id": native_id,
            "cwd": env.work_dir,
        }),
    )
    .unwrap();
    child
}

#[cfg(target_os = "linux")]
fn claude_hook_store_daemon(
    env: &TestEnv,
    store: &std::sync::Arc<fl_store::AnyStore>,
) -> fl_wire::daemon::DaemonHandle {
    fl_wire::daemon::spawn_workspace_daemon(
        std::sync::Arc::clone(store),
        fl_wire::daemon::DaemonConfig {
            node_id: "node-claude-hook".into(),
            host: "local".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap()
}

#[cfg(target_os = "linux")]
fn write_muse_roster(env: &TestEnv) -> PathBuf {
    let roster = env.root.join(".config/muse/active-sessions.json");
    std::fs::create_dir_all(roster.parent().unwrap()).unwrap();
    std::fs::write(
        &roster,
        r#"{"feira": {"session_id": "old-muse"}, "other": {}}"#,
    )
    .unwrap();
    roster
}

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_hook_waits_for_exact_owner_launch_and_acks_once() {
    use fl_core::ferrowire::DeliveryStatus;
    use fl_core::state::{StateConcern, StateScope};
    use fl_core::{At, MessageStore, StateStore};
    use fl_hub::lifecycle::{hydration_ack_slug, persist_hosted_session};
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use fl_wire::identity::{RouteTable, VendorRoute};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::time::Duration;

    for (network, supervisor, resumed, staged_pid) in [
        (true, false, false, false),
        (true, true, true, true),
        (false, true, false, true),
    ] {
        let env = TestEnv::new();
        let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
        let (record, message) = claude_hosted_fixture(&store, supervisor);
        let generation = record.hydration_generation.as_deref().unwrap();
        let native_id = record.vendor_session_id.as_deref().unwrap();
        let current_socket = env.root.join(format!("{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&current_socket).unwrap();
        let roster = write_muse_roster(&env);
        let mut table = RouteTable::default();
        if resumed {
            table.upsert_explicit_with_meta(
                "feira",
                VendorRoute::Claude {
                    pid: u32::MAX,
                    session_id: native_id.into(),
                    socket_path: env.root.join("old.sock"),
                    key_path: None,
                },
                At::from_unix_millis(1),
                Some("claude:feira".into()),
                Some(fl_hub::lifecycle::next_hydration_generation()),
                true,
            );
            table.save(Some(&env.routes_file)).unwrap();
        }
        let before = std::fs::read(&env.routes_file).ok();
        let mut daemon = network.then(|| claude_hook_store_daemon(&env, &store));
        let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
        if staged_pid {
            let mut staged = record.clone();
            staged.pid = None;
            staged.pid_start_time = None;
            staged.runtime_leader_pid = None;
            persist_hosted_session(&*store, &staged, "owner").unwrap();
        }
        let mut child = start_claude_hook(
            &env,
            Some(generation),
            native_id,
            Some(&current_socket),
            None,
        );
        std::thread::sleep(Duration::from_millis(250));
        let early_exit = child.try_wait().unwrap();
        assert_eq!(std::fs::read(&env.routes_file).ok(), before);
        assert_eq!(
            store.list_wire_receipts(&message).unwrap()[0].status,
            DeliveryStatus::Pending
        );
        let staged_launch =
            fl_hub::lifecycle::find_hosted_session(&*store, &["claude:feira"]).unwrap();
        assert_eq!(staged_launch.is_some(), staged_pid);
        if let Some(staged) = staged_launch {
            assert_eq!(staged.hydration_generation.as_deref(), Some(generation));
            assert_eq!(staged.vendor_session_id.as_deref(), Some(native_id));
            assert!(staged.pid.is_none());
        }
        persist_hosted_session(&*store, &record, "owner").unwrap();
        drop(owner);

        let output = child.wait_with_output().unwrap();
        assert!(
            early_exit.is_none() && output.status.success(),
            "{output:?}"
        );
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            payload["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some_and(|text| text.contains("Hosted inbox marker")),
            "{output:?}",
        );
        let route = RouteTable::load(Some(&env.routes_file));
        let entry = route.get("feira").unwrap();
        assert_eq!(
            entry.route,
            VendorRoute::Claude {
                pid: std::process::id(),
                session_id: native_id.into(),
                socket_path: current_socket.clone(),
                key_path: None,
            }
        );
        assert_eq!(
            entry.registered_hosted_launch("feira"),
            Some(("claude:feira", generation))
        );
        let receipt = store.list_wire_receipts(&message).unwrap().remove(0);
        assert_eq!(receipt.status, DeliveryStatus::Acked);
        assert!(
            store
                .get_state_by_key(
                    &StateScope::Workspace,
                    StateConcern::Runtime,
                    &hydration_ack_slug(generation),
                )
                .unwrap()
                .is_none(),
            "hook inbox ACK is distinct from startup hydration"
        );

        let repeat = start_claude_hook(
            &env,
            Some(generation),
            native_id,
            Some(&current_socket),
            None,
        )
        .wait_with_output()
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&repeat.stdout).unwrap(),
            json!({}),
            "{repeat:?}"
        );
        assert_eq!(store.list_wire_receipts(&message).unwrap()[0], receipt);
        if !supervisor {
            // A member's /clear keeps the verified process but changes its native ID.
            let reset_id = "01a1eb3a-351b-7000-8000-8225f982f972";
            let reset = start_claude_hook_with_source(
                &env,
                "feira",
                Some(generation),
                reset_id,
                Some(&current_socket),
                None,
                Some("clear"),
            )
            .wait_with_output()
            .unwrap();
            let table = RouteTable::load(Some(&env.routes_file));
            assert_eq!(
                table.get("feira").unwrap().route.session_identity(),
                Some(("claude", reset_id)),
                "{reset:?}"
            );
            assert_eq!(store.list_wire_receipts(&message).unwrap()[0], receipt);
        }
        let roster: Value = serde_json::from_slice(&std::fs::read(roster).unwrap()).unwrap();
        assert_eq!(roster, json!({"other": {}}));
        if let Some(daemon) = daemon.as_mut() {
            daemon.stop();
        }
    }
}

#[cfg(target_os = "linux")]
#[path = "common/claude_publication.rs"]
mod claude_publication;

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_resume_refuses_missing_replaced_or_invalid_publication() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::{HydrationStatus, next_hydration_generation, persist_hosted_session};
    use fl_store::registry_authority::{RegistryAuthorityError, RegistryAuthorityGuard};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    for case in [
        "generation",
        "native",
        "restaged",
        "terminal",
        "process",
        "partial",
        "stale",
        "clear",
        "timeout",
    ] {
        let env = TestEnv::new();
        let store = fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap();
        let (mut record, message) = claude_hosted_fixture(&store, false);
        let socket = env.root.join(format!("{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&socket).unwrap();
        record.hydration_status = HydrationStatus::Confirmed;
        record.updated_at_ms = fl_exec::stamp::now().unix_millis();
        let mut staged = record.clone();
        staged.pid = None;
        staged.pid_start_time = None;
        staged.runtime_leader_pid = None;
        match case {
            "partial" => staged.pid_start_time = record.pid_start_time,
            "stale" => staged.updated_at_ms = 3,
            _ => {}
        }
        persist_hosted_session(&store, &staged, "owner").unwrap();
        drop(RegistryAuthorityGuard::acquire(&store, true).unwrap());
        let registry = store.registry_path().unwrap();
        let checked = claude_publication::watch_hook_check(&registry);
        let started = Instant::now();
        let mut child = start_claude_hook_with_source(
            &env,
            "feira",
            record.hydration_generation.as_deref(),
            record.vendor_session_id.as_deref().unwrap(),
            Some(&socket),
            None,
            Some(if case == "clear" { "clear" } else { "resume" }),
        );
        checked();
        let untouched = || {
            assert!(!env.routes_file.exists(), "{case}");
            assert_eq!(
                store.list_wire_receipts(&message).unwrap()[0].status,
                DeliveryStatus::Pending,
                "{case}"
            );
        };
        untouched();
        if !matches!(case, "timeout" | "partial" | "stale" | "clear") {
            // After the first guard closes, a later hook poll can take it again.
            let deadline = Instant::now() + Duration::from_secs(1);
            let _guard = loop {
                match RegistryAuthorityGuard::acquire(&store, true) {
                    Ok(guard) => break guard,
                    Err(RegistryAuthorityError::Busy) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => {
                        panic!("{case}: could not acquire fixture mutation guard: {error}")
                    }
                }
            };
            match case {
                "generation" => record.hydration_generation = Some(next_hydration_generation()),
                "native" => record.vendor_session_id = Some("different-native-session".into()),
                "terminal" => record.status = fl_hub::lifecycle::STATUS_DECOMMISSIONING.into(),
                "restaged" => {
                    record = staged;
                    record.updated_at_ms += 1;
                }
                "process" => record.pid_start_time = Some(record.pid_start_time.unwrap() + 1),
                _ => unreachable!(),
            }
            persist_hosted_session(&store, &record, "owner").unwrap();
        }
        while child.try_wait().unwrap().is_none() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{case} exceeded the startup deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{case}: {output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({}),
            "{case}"
        );
        let error = String::from_utf8_lossy(&output.stderr);
        if case == "timeout" {
            assert!(error.contains("timed out"), "{case}: {error}");
        } else {
            assert!(
                error.contains("does not match the active hosted launch"),
                "{case}: {error}"
            );
        }
        untouched();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_hook_refuses_cancelled_launch_and_wrong_evidence() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::{STATUS_DECOMMISSIONING, persist_hosted_session};
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::time::Duration;

    for network in [false, true] {
        let env = TestEnv::new();
        let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
        let (mut record, message) = claude_hosted_fixture(&store, true);
        let generation = record.hydration_generation.clone().unwrap();
        let native_id = record.vendor_session_id.clone().unwrap();
        let current_socket = env.root.join(format!("{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&current_socket).unwrap();
        let wrong_socket = env
            .root
            .join("other")
            .join(current_socket.file_name().unwrap());
        std::fs::create_dir(wrong_socket.parent().unwrap()).unwrap();
        let roster = write_muse_roster(&env);
        let before = std::fs::read(&roster).unwrap();
        let mut daemon = network.then(|| claude_hook_store_daemon(&env, &store));
        persist_hosted_session(&*store, &record, "owner").unwrap();

        for (token, id, socket) in [
            (
                fl_hub::lifecycle::next_hydration_generation(),
                native_id.as_str(),
                Some(current_socket.as_path()),
            ),
            (
                generation.clone(),
                "foreign-native-thread",
                Some(current_socket.as_path()),
            ),
            (
                generation.clone(),
                native_id.as_str(),
                Some(wrong_socket.as_path()),
            ),
        ] {
            let output = start_claude_hook(&env, Some(&token), id, socket, None)
                .wait_with_output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                json!({})
            );
        }

        let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
        let child = start_claude_hook(&env, Some(&generation), &native_id, None, None);
        std::thread::sleep(Duration::from_millis(250));
        record.status = STATUS_DECOMMISSIONING.into();
        record.hydration_generation = None;
        persist_hosted_session(&*store, &record, "owner").unwrap();
        drop(owner);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({})
        );
        assert_eq!(
            store.list_wire_receipts(&message).unwrap()[0].status,
            DeliveryStatus::Pending
        );
        assert!(!env.routes_file.exists());
        assert_eq!(std::fs::read(&roster).unwrap(), before);
        if let Some(daemon) = daemon.as_mut() {
            daemon.stop();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_hook_leaves_redb_available_while_waiting_for_owner() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::persist_hosted_session;
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let db = env.data_dir.join("fl/fl.redb");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let store = fl_store::open_redb(&db).unwrap();
    let (record, message) = claude_hosted_fixture(&store, false);
    let generation = record.hydration_generation.as_deref().unwrap();
    let native_id = record.vendor_session_id.as_deref().unwrap();
    let socket = env.root.join(format!("{}.sock", std::process::id()));
    let _listener = UnixListener::bind(&socket).unwrap();
    let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
    drop(store);

    let mut child = start_claude_hook(&env, Some(generation), native_id, Some(&socket), Some(&db));
    std::thread::sleep(Duration::from_millis(250));
    let early_exit = child.try_wait().unwrap();
    let start = Instant::now();
    let store = owner.reopen_store().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "hook kept the redb writer open"
    );
    persist_hosted_session(&store, &record, "owner").unwrap();
    drop(store);
    drop(owner);
    let output = child.wait_with_output().unwrap();
    assert!(
        early_exit.is_none() && output.status.success(),
        "{output:?}"
    );
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        payload["hookSpecificOutput"]["hookEventName"], "SessionStart",
        "{output:?}"
    );
    let store = fl_store::open_redb(&db).unwrap();
    assert_eq!(
        store.list_wire_receipts(&message).unwrap()[0].status,
        DeliveryStatus::Acked
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_hook_does_not_outwait_its_deadline_for_a_redb_writer() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::persist_hosted_session;
    use fl_store::registry_authority::RegistryAuthorityGuard;
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let db = env.data_dir.join("fl/fl.redb");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let store = fl_store::open_redb(&db).unwrap();
    let (record, message) = claude_hosted_fixture(&store, false);
    let owner = RegistryAuthorityGuard::acquire(&store, true).unwrap();
    drop(store);
    let started = Instant::now();
    let mut child = start_claude_hook(
        &env,
        record.hydration_generation.as_deref(),
        record.vendor_session_id.as_deref().unwrap(),
        None,
        Some(&db),
    );
    std::thread::sleep(Duration::from_millis(4600));
    let before_deadline = child.try_wait().unwrap();
    let store = owner.reopen_store().unwrap();
    persist_hosted_session(&store, &record, "owner").unwrap();
    drop(owner);
    while started.elapsed() < Duration::from_millis(6250) && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(25));
    }
    let during_writer = child.try_wait().unwrap();
    drop(store);
    let output = child.wait_with_output().unwrap();
    assert!(
        before_deadline.is_none() && during_writer.is_some(),
        "{output:?}"
    );
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload, json!({}), "{output:?}");
    let store = fl_store::open_redb(&db).unwrap();
    assert_eq!(
        store.list_wire_receipts(&message).unwrap()[0].status,
        DeliveryStatus::Pending
    );
}

#[cfg(target_os = "linux")]
#[test]
fn standalone_hosted_claude_hooks_serialize_route_publication_and_receipts() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::persist_hosted_session;
    use fl_wire::identity::RouteTable;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    let env = TestEnv::new();
    let store = fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap();
    let (first, first_message) = claude_hosted_fixture_for(&store, "feira", false);
    let (mut second, second_message) = claude_hosted_fixture_for(&store, "riva", false);
    second.vendor_session_id = Some("01a1eb3a-351b-7000-8000-8225f982f972".into());
    for record in [&first, &second] {
        persist_hosted_session(&store, record, "owner").unwrap();
    }
    let socket = env.root.join(format!("{}.sock", std::process::id()));
    let _listener = UnixListener::bind(&socket).unwrap();
    let lock = RouteTable::lock_registration_file(&env.routes_file).unwrap();
    let run = |record: &fl_hub::lifecycle::HostedSessionRecord| {
        start_claude_hook_for(
            &env,
            &record.persona,
            record.hydration_generation.as_deref(),
            record.vendor_session_id.as_deref().unwrap(),
            Some(&socket),
            None,
        )
    };
    let mut first_hook = run(&first);
    let second_hook = run(&second);
    let duplicate_hook = run(&first);
    std::thread::sleep(Duration::from_millis(250));
    let early_exit = first_hook.try_wait().unwrap();
    let wrote_route_while_locked = env.routes_file.exists();
    drop(lock);
    let mut counts = [0; 2];
    for (idx, child) in [(0, first_hook), (1, second_hook), (0, duplicate_hook)] {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        counts[idx] += usize::from(payload["hookSpecificOutput"]["additionalContext"].is_string());
    }
    assert!(!wrote_route_while_locked && early_exit.is_none());
    assert_eq!(counts, [1, 1]);
    let routes = RouteTable::load(Some(&env.routes_file));
    assert!(routes.get("feira").is_some() && routes.get("riva").is_some());
    for message in [first_message, second_message] {
        assert_eq!(
            store.list_wire_receipts(&message).unwrap()[0].status,
            DeliveryStatus::Acked
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hosted_claude_route_lock_times_out_without_route_or_receipt_effects() {
    use fl_core::MessageStore;
    use fl_core::ferrowire::DeliveryStatus;
    use fl_hub::lifecycle::persist_hosted_session;
    use fl_wire::identity::RouteTable;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    for via_daemon in [false, true] {
        let env = TestEnv::new();
        let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
        let (record, message) = claude_hosted_fixture(&store, false);
        persist_hosted_session(&*store, &record, "owner").unwrap();
        let socket = env.root.join(format!("{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&socket).unwrap();
        let mut daemon = via_daemon.then(|| claude_hook_store_daemon(&env, &store));
        let guard = RouteTable::lock_registration_file(&env.routes_file).unwrap();
        let mut child = start_claude_hook(
            &env,
            record.hydration_generation.as_deref(),
            record.vendor_session_id.as_deref().unwrap(),
            Some(&socket),
            None,
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && child.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(25));
        }
        let before_release = child.try_wait().unwrap();
        drop(guard);
        let output = child.wait_with_output().unwrap();
        assert!(
            before_release.is_some() && output.status.success(),
            "{output:?}"
        );
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(payload, json!({}), "{output:?}");
        assert!(!env.routes_file.exists());
        assert_eq!(
            store.list_wire_receipts(&message).unwrap()[0].status,
            DeliveryStatus::Pending
        );
        if let Some(daemon) = daemon.as_mut() {
            daemon.stop();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn standalone_registration_refuses_a_partially_decodable_route_snapshot() {
    use fl_wire::identity::RouteTable;

    let env = TestEnv::new();
    let complete = br#"{"unrelated":{"vendor":"codex","thread_id":"saved"}}"#;
    let damaged_snapshots: &[&[u8]] = &[
        br#"{"unrelated":{"vendor":"codex","thread_id":"saved"},"partial":null}"#,
        br#"{"entries":{},"unrelated":{"vendor":"codex","thread_id":"saved"}}"#,
        br#"{"route_format":"ferrowire-route-envelope-v1","entries":{"unrelated":{"persona":"unrelated","updated_at":"2026-12-03T12:00:00.000Z","route":{"vendor":"codex","native_id":"saved","payload":{}}},"partial":null}}"#,
    ];
    let register = || {
        env.fl()
            .env("FL_WIRE_SOCKET", env.root.join("offline.sock"))
            .env("CODEX_THREAD_ID", "separate-thread")
            .args(["wire", "register", "separate", "--project", "ferroloop"])
            .output()
            .unwrap()
    };
    for &damaged in damaged_snapshots {
        std::fs::write(&env.routes_file, damaged).unwrap();
        let output = register();
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("restore a valid route file"),
            "{output:?}"
        );
        assert_eq!(std::fs::read(&env.routes_file).unwrap(), damaged);
    }

    std::fs::write(&env.routes_file, complete).unwrap();
    let before = RouteTable::load(Some(&env.routes_file));
    let output = register();
    assert!(output.status.success(), "{output:?}");
    let after = RouteTable::load(Some(&env.routes_file));
    assert_eq!(after.get("unrelated"), before.get("unrelated"));
    assert!(after.get("separate").is_some());
}

#[test]
fn standalone_explicit_registration_finds_a_mixed_case_route_key() {
    let env = TestEnv::new();
    let register = |extra: &[&str]| {
        env.fl()
            .env("CODEX_THREAD_ID", "ada-thread")
            .args(["wire", "register", "Ada", "--project", "ferroloop"])
            .args(extra)
            .output()
            .unwrap()
    };

    let output = register(&[]);
    assert!(output.status.success(), "{output:?}");
    let raw = std::fs::read(&env.routes_file).unwrap();
    let original: Value = serde_json::from_slice(&raw).unwrap();
    let entry = &original["entries"]["ada"];
    assert_eq!(entry["explicit"], true);
    let legacy = json!({"entries": {"Ada": entry}});
    std::fs::write(&env.routes_file, serde_json::to_vec(&legacy).unwrap()).unwrap();

    let output = register(&["--replace"]);
    assert!(output.status.success(), "{output:?}");
    let raw = std::fs::read(&env.routes_file).unwrap();
    let persisted: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(persisted["entries"].as_object().unwrap().len(), 1);
    assert_eq!(persisted["entries"]["ada"]["route"], entry["route"]);
}

#[test]
fn standalone_registration_checks_loose_agent_bus_claims_before_rewriting() {
    use fl_wire::identity::RouteTable;

    let env = TestEnv::new();
    let register = || {
        env.fl()
            .env("FL_WIRE_SOCKET", env.root.join("offline.sock"))
            .env("CODEX_THREAD_ID", "new-native")
            .args(["wire", "register", "separate", "--project", "fixture"])
            .output()
            .unwrap()
    };
    for damaged in [
        br#"{"alias":{"kind":"codex","thread_id":"a","persona":"Ada"},"ada":{"kind":"codex","thread_id":"b"}}"#.as_slice(),
        br#"{"alias":{"kind":"codex","thread_id":"a","persona":"Ada"}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","persona":false}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","identity_at":"2026-10-10T00:00:00.000Z"}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","cwd":99}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","thread_name":99}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","thread_name":null}}"#,
        br#"{"ada":{"kind":"grok","session_id":"a","thread_name":"Ada"}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","session_id":"b"}}"#,
        br#"{"ada":{"kind":"codex","vendor":"muse","thread_id":"a"}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","pid":4294967296}}"#,
        br#"{"ada":{"kind":"codex","thread_id":"a","updated_at":"2026-10-10T00:00:00.000invalid"}}"#,
    ] {
        std::fs::write(&env.routes_file, damaged).unwrap();
        let output = register();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(std::fs::read(&env.routes_file).unwrap(), damaged);
    }

    let old = json!({
        "Ada": {"persona": "ADA", "kind": "codex", "thread_id": "a", "session_id": "a",
                "cwd": "/fixture/project", "updated_at": "2026-10-10T00:00:00.123456Z",
                "codex_exe": "/fixture/codex", "transcript_path": "/fixture/rollout.jsonl",
                "pid": 42, "tmux_pane": "%1", "tmux_target": "codex:ada", "tmux_session": "codex"},
        "bea": {"persona": "bea", "kind": "muse", "session_id": "b", "pid": null,
                "cwd": null, "muse_exe": "/fixture/muse", "tmux_window": "bea",
                "tmux_session": "muse", "tmux_pane": "%2", "socket_path": "/fixture/muse.sock"},
        "cal": {"persona": "cal", "kind": "claude", "session_id": null,
                "cwd": null, "pid": 42, "socket_path": "/fixture/42.sock", "peer_token": "fixture"},
        "dee": {"kind": "grok", "sessionId": "d", "pid": 42, "grok_exe": "/fixture/grok"},
        "eve": {"kind": "agy", "vendor": "antigravity", "conversation_id": "e", "cwd": "/fixture"},
        "fay": {"kind": "host_cli", "vendor": "ollama", "session_id": "f"},
        // Named Codex discovery from the old Agent Bus session index.
        "gin": {"persona": "gin", "kind": "codex", "thread_id": "g",
                "thread_name": "Gin", "codex_exe": "/fixture/codex"}
    });
    std::fs::write(&env.routes_file, serde_json::to_vec(&old).unwrap()).unwrap();
    let output = register();
    assert!(output.status.success(), "{output:?}");
    let saved = RouteTable::load_for_write(Some(&env.routes_file)).unwrap();
    assert_eq!(saved.entries.len(), 8);
    assert_eq!(saved.get("ada").unwrap().persona, "ADA");
    assert_eq!(
        saved.get("ada").unwrap().updated_at.as_str(),
        "2026-10-10T00:00:00.123Z"
    );
    assert_eq!(
        saved.get("ada").unwrap().route.session_identity(),
        Some(("codex", "a"))
    );
    assert_eq!(
        saved.get("bea").unwrap().route.session_identity(),
        Some(("muse", "b"))
    );
    assert_eq!(
        saved.get("dee").unwrap().route.session_identity(),
        Some(("grok", "d"))
    );
    let local = &saved.get("fay").unwrap().route;
    assert_eq!(local.canonical_vendor(), "ollama");
    assert_eq!(local.session_identity(), Some(("host_cli", "f")));
    let named = saved.get("gin").unwrap();
    assert_eq!(named.persona, "gin");
    assert_eq!(named.route.session_identity(), Some(("codex", "g")));
    assert!(saved.get("separate").is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_rebases_route_changes_after_other_process_publication() {
    use fl_wire::daemon::{LocalClient, LocalRequest, LocalResponse};
    use fl_wire::identity::{RouteTable, VendorRoute};
    use std::sync::Arc;
    use std::time::Duration;

    let env = TestEnv::new();
    let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
    let mut daemon = claude_hook_store_daemon(&env, &store);
    let mut client = LocalClient::connect(&env.sock_file, Duration::from_secs(3)).unwrap();
    let hook_route = |name: &str| VendorRoute::Webhook {
        socket_path: env.root.join(format!("{name}.sock")),
    };
    assert!(matches!(
        client
            .request(&LocalRequest::register("stale", hook_route("stale"), true))
            .unwrap(),
        LocalResponse::RouteRegistered
    ));
    {
        let _writer = RouteTable::lock_registration_file(&env.routes_file).unwrap();
        let mut routes = RouteTable::load(Some(&env.routes_file));
        assert!(routes.entries.remove("stale").is_some());
        routes.save(Some(&env.routes_file)).unwrap();
    }

    let out = env
        .fl()
        .env("FL_WIRE_SOCKET", env.root.join("offline.sock"))
        .env("CLAUDE_CODE_MESSAGING_SOCKET", env.root.join("4812.sock"))
        .env("CLAUDE_SESSION_ID", "01a1eb3a-351b-7000-8000-8225f982f971")
        .args(["wire", "register", "separate", "--project", "ferroloop"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let before = RouteTable::load(Some(&env.routes_file));
    assert!(before.get("separate").is_some() && before.get("stale").is_none());
    let mut client = LocalClient::connect(&env.sock_file, Duration::from_secs(3)).unwrap();
    assert!(matches!(
        client
            .request(&LocalRequest::register(
                "online",
                hook_route("online"),
                true
            ))
            .unwrap(),
        LocalResponse::RouteRegistered
    ));
    let after = RouteTable::load(Some(&env.routes_file));
    assert!(after.get("stale").is_none());
    assert_eq!(after.get("separate"), before.get("separate"));
    assert!(after.get("online").is_some());
    daemon.stop();
}

#[cfg(target_os = "linux")]
#[test]
fn standalone_and_daemon_registrations_read_envelopes_and_write_legacy_routes() {
    use fl_wire::daemon::{LocalClient, LocalRequest, LocalResponse};
    use fl_wire::identity::{RouteTable, VendorRoute};
    use std::sync::Arc;
    use std::time::Duration;

    let env = TestEnv::new();
    let mut envelope = json!({
        "route_format": "ferrowire-route-envelope-v1",
        "entries": {"unrelated": {
            "persona": "unrelated",
            "updated_at": "2026-12-03T12:00:00.000Z",
            "identity_at": "2026-12-03T11:59:00.000Z",
            "explicit": true,
            "hosted_id": "codex:unrelated",
            "hydration_generation": "fixture-generation",
            "registered_hosted_native_id": "saved-thread",
            "route": {
                "vendor": "codex", "native_id": "saved-thread",
                "payload": {"cwd": "../workspace/./unrelated"},
            },
        }},
        "registration_diagnostics": [{
            "at": "2026-12-03T12:00:01.000Z", "count": 2, "persona": "unrelated",
            "outcome": "refused", "reason": "registration_contention",
            "challenger_adapter": "claude", "replace": false,
        }],
    });
    let mut expected_unrelated = envelope["entries"]["unrelated"].clone();
    expected_unrelated["route"] = json!({
        "kind": "codex", "thread_id": "saved-thread", "cwd": "../workspace/./unrelated",
    });
    let publish_envelope = |snapshot: &Value| {
        let _writer = RouteTable::lock_registration_file(&env.routes_file).unwrap();
        std::fs::write(&env.routes_file, serde_json::to_vec(snapshot).unwrap()).unwrap();
    };
    let read_legacy = || -> Value {
        let saved: Value =
            serde_json::from_slice(&std::fs::read(&env.routes_file).unwrap()).unwrap();
        assert!(saved.get("route_format").is_none(), "{saved}");
        assert_eq!(saved["entries"]["unrelated"], expected_unrelated);
        saved
    };
    publish_envelope(&envelope);

    let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
    let mut daemon = claude_hook_store_daemon(&env, &store);
    let output = env
        .fl()
        .env("FL_WIRE_SOCKET", env.root.join("offline.sock"))
        .env("CODEX_THREAD_ID", "separate-thread")
        .args(["wire", "register", "separate", "--project", "ferroloop"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let after_cli = read_legacy();
    assert_eq!(
        after_cli["registration_diagnostics"],
        envelope["registration_diagnostics"]
    );
    let separate = &after_cli["entries"]["separate"];
    assert_eq!(separate["route"]["kind"], "codex");
    assert_eq!(separate["route"]["thread_id"], "separate-thread");

    // Simulate a newer writer publishing the CLI's registration as an envelope
    // while the daemon still holds its startup snapshot.
    envelope["entries"]["separate"] = separate.clone();
    envelope["entries"]["separate"]["route"] = json!({
        "vendor": "codex", "native_id": "separate-thread",
        "payload": {"cwd": separate["route"]["cwd"]},
    });
    envelope["registration_diagnostics"][0]["count"] = json!(3);
    publish_envelope(&envelope);
    let online_socket = env.root.join("online.sock");
    let mut client = LocalClient::connect(&env.sock_file, Duration::from_secs(3)).unwrap();
    assert!(matches!(
        client
            .request(&LocalRequest::register(
                "online",
                VendorRoute::Webhook {
                    socket_path: online_socket.clone(),
                },
                true,
            ))
            .unwrap(),
        LocalResponse::RouteRegistered
    ));
    let after_daemon = read_legacy();
    assert_eq!(after_daemon["entries"]["separate"], *separate);
    assert_eq!(
        after_daemon["entries"]["online"]["route"],
        json!({"kind": "webhook", "socket_path": online_socket})
    );
    assert_eq!(
        after_daemon["registration_diagnostics"],
        envelope["registration_diagnostics"]
    );
    daemon.stop();
}

#[cfg(target_os = "linux")]
#[test]
fn supervisor_route_noop_in_another_registry_preserves_muse_roster() {
    use fl_core::At;
    use fl_wire::identity::{RouteTable, VendorRoute};
    use std::sync::Arc;

    let env = TestEnv::new();
    let store = Arc::new(fl_store::open_store(&env.data_dir.join("fl/fl.redb")).unwrap());
    let (record, _) = claude_hosted_fixture(&store, true);
    let native_id = record.vendor_session_id.unwrap();
    let socket = env.root.join(format!("{}.sock", std::process::id()));
    let roster = write_muse_roster(&env);
    let roster_before = std::fs::read(&roster).unwrap();
    let mut routes = RouteTable::default();
    routes.upsert_explicit_with_meta(
        "feira",
        VendorRoute::Claude {
            pid: std::process::id(),
            session_id: native_id.clone(),
            socket_path: socket.clone(),
            key_path: None,
        },
        At::from_unix_millis(1),
        None,
        None,
        false,
    );
    routes.save(Some(&env.routes_file)).unwrap();
    let routes_before = std::fs::read(&env.routes_file).unwrap();
    let mut daemon = claude_hook_store_daemon(&env, &store);
    let other_database = env.data_dir.join("fl/other.fls");
    let output = start_claude_hook(&env, None, &native_id, Some(&socket), Some(&other_database))
        .wait_with_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("without publishing"),
        "{output:?}"
    );
    assert_eq!(std::fs::read(&roster).unwrap(), roster_before);
    assert_eq!(std::fs::read(&env.routes_file).unwrap(), routes_before);
    daemon.stop();
}

#[test]
fn fl_wire_cli_send_broadcast_ask_reply_read_ack_wait_status_and_prune() {
    let env = TestEnv::new();

    // Register three agents: ferris (ferroloop assistant), kayla (kaggle-gemma4 assistant), kacey (kaggle-gemma4 journalist, registered via the legacy `scribe` spelling)
    let agent_msg_bin = env.symlink_bin("agent-msg");
    for (name, proj, role) in [
        ("Ferris", "ferroloop", "assistant"),
        ("Kayla", "kaggle-gemma4", "assistant"),
        ("Kacey", "kaggle-gemma4", "scribe"),
    ] {
        let out = env
            .cmd_for(&agent_msg_bin)
            .args(["register", name, "--project", proj, "--role", role])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "register {name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify agent-msg roster reflects registered agents without creating .agents/REGISTRY.md
    let roster_out = env
        .cmd_for(&agent_msg_bin)
        .args(["roster"])
        .output()
        .unwrap();
    assert!(roster_out.status.success());
    let roster_txt = String::from_utf8_lossy(&roster_out.stdout);
    assert!(roster_txt.contains("Ferris") && roster_txt.contains("journalist"));
    assert!(!roster_txt.contains("scribe"), "{roster_txt}");
    assert!(!env.work_dir.join(".agents/REGISTRY.md").exists());

    // Verify collision returns exit code 2 without --replace
    let dup = env
        .cmd_for(&agent_msg_bin)
        .args([
            "register",
            "Ferris",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
        ])
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(2));

    // Direct send from ferris to kayla
    let mut send_cmd = env.fl();
    send_cmd.args([
        "wire",
        "send",
        "kayla",
        "Spec review",
        "Please check section 3.",
        "--from",
        "ferris",
        "--json",
    ]);
    let sent = run_json(send_cmd);
    let msg_id = sent["message"]["id"].as_str().unwrap().to_string();
    assert_eq!(sent["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(sent["receipts"][0]["recipient_name"], "kayla");

    // Area+role selector send: @area:kaggle-gemma4/journalist -> only kacey
    let mut role_cmd = env.fl();
    role_cmd.args([
        "wire",
        "send",
        "@area:kaggle-gemma4/journalist",
        "Log update",
        "Update experiment table.",
        "--from",
        "ferris",
        "--json",
    ]);
    let role_sent = run_json(role_cmd);
    assert_eq!(role_sent["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(role_sent["receipts"][0]["recipient_name"], "kacey");

    // Broadcast from ferris -> reaches kayla and kacey, not ferris
    let mut bcast_cmd = env.fl();
    bcast_cmd.args([
        "wire",
        "broadcast",
        "Maintenance window",
        "Rebooting in 10m.",
        "--from",
        "ferris",
        "--json",
    ]);
    let bcast = run_json(bcast_cmd);
    assert_eq!(bcast["receipts"].as_array().unwrap().len(), 2);

    // Read kayla's inbox without --ack, then ack explicitly
    let mut read_cmd = env.fl();
    read_cmd.args(["wire", "read", "--for", "kayla", "--json"]);
    let inbox = run_json(read_cmd);
    assert_eq!(inbox.as_array().unwrap().len(), 2);

    let mut ack_cmd = env.fl();
    ack_cmd.args(["wire", "ack", &msg_id, "--for", "kayla", "--json"]);
    let acked = run_json(ack_cmd);
    assert_eq!(acked[0]["status"], "acked");

    // Ask + Reply correlation
    let mut ask_cmd = env.fl();
    ask_cmd.args([
        "wire",
        "ask",
        "kayla",
        "GPU free?",
        "Need 1 GPU for 5m.",
        "--from",
        "ferris",
        "--json",
    ]);
    let ask_sent = run_json(ask_cmd);
    let ask_id = ask_sent["id"]
        .as_str()
        .or_else(|| ask_sent["message"]["id"].as_str())
        .unwrap()
        .to_string();

    let mut reply_cmd = env.fl();
    reply_cmd.args([
        "wire",
        "reply",
        &ask_id,
        "Yes, GPU 0 is idle.",
        "--from",
        "kayla",
        "--json",
    ]);
    let reply_sent = run_json(reply_cmd);
    assert_eq!(reply_sent["message"]["correlation_id"], ask_id);
    assert_eq!(reply_sent["message"]["subject"], "Re: GPU free?");

    // Non-blocking wait prints dispatcher status and exits 0 when inbox is empty
    let mut drain_cmd = env.fl();
    drain_cmd.args(["wire", "read", "--ack", "--for", "ferris", "--json"]);
    let _ = run_json(drain_cmd);

    let wait_out = env
        .fl()
        .args(["wire", "wait", "--for", "ferris"])
        .output()
        .unwrap();
    assert!(wait_out.status.success());
    assert!(
        String::from_utf8_lossy(&wait_out.stdout)
            .contains("Central FerroWire dispatcher is active for 'ferris'")
    );

    // Status and prune
    let mut status_cmd = env.fl();
    status_cmd.args(["wire", "status", "--json"]);
    let st = run_json(status_cmd);
    assert_eq!(st["daemon"], "inactive");

    let mut prune_cmd = env.fl();
    prune_cmd.args(["wire", "prune", "--older-than-days", "30", "--json"]);
    let pruned = run_json(prune_cmd);
    assert_eq!(pruned["pruned"], 0);

    // Unregister via agent-msg
    let unreg = env
        .cmd_for(&agent_msg_bin)
        .args(["unregister", "kacey"])
        .output()
        .unwrap();
    assert!(unreg.status.success());
}

#[test]
fn claude_and_codex_hook_delivers_and_acks_unread_messages() {
    let env = TestEnv::new();
    let hook_bin = env.symlink_bin("agent-bus-claude-hook");

    // Send a message to jarvis
    let mut send_cmd = env.fl();
    send_cmd.args([
        "wire",
        "send",
        "jarvis",
        "Hook alert",
        "Check systemd unit.",
        "--from",
        "ferris",
    ]);
    assert!(send_cmd.status().unwrap().success());

    // Invoke Stop hook with AGENT_PERSONA=jarvis
    let mut child = env
        .cmd_for(&hook_bin)
        .env("AGENT_PERSONA", "jarvis")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            serde_json::to_vec(&json!({
                "hook_event_name": "Stop",
                "session_id": "sess-123",
                "cwd": env.work_dir,
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let resp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp["decision"], "block");
    assert!(resp["reason"].as_str().unwrap().contains("Hook alert"));

    // Second Stop hook call sees empty inbox and prints {}
    let mut child2 = env
        .cmd_for(&hook_bin)
        .env("AGENT_PERSONA", "jarvis")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{\"hook_event_name\":\"Stop\"}")
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    let resp2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(resp2, json!({}));

    // Send another message and test SessionStart with a .codex transcript path
    let mut send_cmd2 = env.fl();
    send_cmd2.args([
        "wire",
        "send",
        "jarvis",
        "Codex startup",
        "Welcome back.",
        "--from",
        "ferris",
    ]);
    assert!(send_cmd2.status().unwrap().success());

    let codex_transcript = env.root.join(".codex/sessions/t-99.jsonl");
    std::fs::create_dir_all(codex_transcript.parent().unwrap()).unwrap();
    std::fs::write(&codex_transcript, "take the name of JARVIS\n").unwrap();

    let mut child3 = env
        .cmd_for(&hook_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child3
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            serde_json::to_vec(&json!({
                "hook_event_name": "SessionStart",
                "thread_id": "thread-codex-99",
                "transcript_path": codex_transcript,
                "cwd": env.work_dir,
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let out3 = child3.wait_with_output().unwrap();
    let resp3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(resp3["hookSpecificOutput"]["hookEventName"], "SessionStart");
    assert!(
        resp3["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("Codex startup")
    );

    // Send a message to mira (Meta Muse) and test `fl wire hook muse` with `"event": "SessionStart"`
    let mut send_muse = env.fl();
    send_muse.args([
        "wire",
        "send",
        "mira",
        "Muse hook check",
        "Muse session active.",
        "--from",
        "ferris",
    ]);
    assert!(send_muse.status().unwrap().success());

    let mut muse_child = env
        .fl()
        .args(["wire", "hook", "muse"])
        .env("AGENT_PERSONA", "mira")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    muse_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            serde_json::to_vec(&json!({
                "event": "SessionStart",
                "session_id": "muse-sess-77",
                "cwd": env.work_dir,
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let muse_out = muse_child.wait_with_output().unwrap();
    assert!(muse_out.status.success());
    let muse_resp: Value = serde_json::from_slice(&muse_out.stdout).unwrap();
    assert_eq!(
        muse_resp["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(
        muse_resp["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("Muse hook check")
    );

    // Send a message to gideon (xAI Grok) and test `fl wire hook grok` with `"hookEventName": "Stop"` and `"sessionId"`
    let mut send_grok = env.fl();
    send_grok.args([
        "wire",
        "send",
        "gideon",
        "Grok hook check",
        "Grok stop hook active.",
        "--from",
        "ferris",
    ]);
    assert!(send_grok.status().unwrap().success());

    let mut grok_child = env
        .fl()
        .args(["wire", "hook", "grok"])
        .env("AGENT_PERSONA", "gideon")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    grok_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            serde_json::to_vec(&json!({
                "hookEventName": "Stop",
                "sessionId": "grok-sess-88",
                "cwd": env.work_dir,
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let grok_out = grok_child.wait_with_output().unwrap();
    assert!(grok_out.status.success());
    let grok_resp: Value = serde_json::from_slice(&grok_out.stdout).unwrap();
    assert_eq!(grok_resp["decision"], "block");
    assert!(
        grok_resp["reason"]
            .as_str()
            .unwrap()
            .contains("Grok hook check")
    );
}

#[test]
fn claude_shaped_hook_preserves_response_bytes_alias_priority_and_acknowledgement() {
    use fl_wire::identity::{RouteTable, VendorRoute};

    let env = TestEnv::new();
    let run_hook = |raw: &str| {
        let mut child = env
            .fl()
            .args(["wire", "hook", "claude"])
            .env("AGENT_PERSONA", "jarvis")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let send = || {
        let mut cmd = env.fl();
        cmd.args([
            "wire",
            "send",
            "jarvis",
            "Check hook",
            "Review the log.",
            "--from",
            "ferris",
            "--json",
        ]);
        let sent = run_json(cmd);
        sent["message"]["id"].as_str().unwrap().to_string()
    };
    let context = |id: &str| {
        serde_json::to_string(&format!(
            "Incoming FerroWire message(s) for 'jarvis':\n\n[fl-wire mail/normal] from ferris (id: {id}): Check hook\nReview the log."
        ))
        .unwrap()
    };

    let first = send();
    assert_eq!(run_hook("  "), "{}\n");
    assert_eq!(run_hook(r#"{"stop_hook_active":true}"#), "{}\n");
    let expected = format!(
        "{{\"decision\":\"block\",\"reason\":{}}}\n",
        context(&first)
    );
    assert_eq!(
        run_hook(
            r#"{"hook_event_name":null,"hookEventName":"SessionStart","session_id":null,"sessionId":"masked-grok-session"}"#
        ),
        expected,
    );
    let routes = RouteTable::load(Some(&env.routes_file));
    assert!(routes.get("jarvis").is_none());

    let invalid = send();
    let expected = format!(
        "{{\"decision\":\"block\",\"reason\":{}}}\n",
        context(&invalid)
    );
    assert_eq!(run_hook("{"), expected);

    for name in ["SessionStart", "UserPromptSubmit", "PostToolUse"] {
        let id = send();
        let expected = format!(
            "{{\"hookSpecificOutput\":{{\"additionalContext\":{},\"hookEventName\":\"{name}\"}}}}\n",
            context(&id)
        );
        assert_eq!(
            run_hook(&format!("{{\"hook_event_name\":\"{name}\"}}")),
            expected
        );
    }

    let unknown = send();
    assert_eq!(
        run_hook(
            r#"{"hook_event_name":"UnknownEvent","event":"SessionStart","session_id":"unknown-muse-session"}"#
        ),
        "{}\n",
    );
    let routes = RouteTable::load(Some(&env.routes_file));
    assert!(matches!(
        &routes.get("jarvis").unwrap().route,
        VendorRoute::Muse { session_id, .. } if session_id == "unknown-muse-session"
    ));

    let mut read = env.fl();
    read.args(["wire", "read", "--for", "jarvis", "--all", "--json"]);
    let inbox = run_json(read);
    let item = inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == unknown.as_str())
        .unwrap();
    assert_eq!(item["status"], "acked");
}

#[test]
fn mcp_server_exposes_and_executes_all_ferrowire_tools() {
    let env = TestEnv::new();
    let mcp_bin = env.symlink_bin("agent-bus-mcp");

    let mut child = env
        .cmd_for(&mcp_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut call = |req: Value| -> Value {
        let line = format!("{}\n", serde_json::to_string(&req).unwrap());
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).unwrap();
        serde_json::from_str(&resp_line).unwrap()
    };

    // 1. tools/list
    let list_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }));
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    for expected in [
        "send_message",
        "broadcast_message",
        "ask_message",
        "reply_message",
        "get_messages",
        "ack_message",
    ] {
        assert!(
            tools.iter().any(|t| t["name"] == expected),
            "missing MCP tool {expected}"
        );
    }

    // 2. send_message
    let send_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "send_message",
            "arguments": {
                "to": "sonya",
                "subject": "Vocoder checkpoint",
                "body": "Step 50k ready.",
                "from_agent": "ferris"
            }
        }
    }));
    assert_eq!(send_resp["result"]["isError"], false);

    // 3. get_messages for sonya
    let get_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "get_messages",
            "arguments": {
                "agent": "sonya",
                "unread_only": true,
                "ack": false
            }
        }
    }));
    let text = get_resp["result"]["content"][0]["text"].as_str().unwrap();
    let msgs: Vec<Value> = serde_json::from_str(text).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["recipient"], "sonya");
    assert_eq!(msgs[0]["to"], "sonya");
    let mid = msgs[0]["id"].as_str().unwrap().to_string();

    // 4. ack_message
    let ack_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "ack_message",
            "arguments": {
                "message_id": mid,
                "agent": "sonya"
            }
        }
    }));
    assert_eq!(ack_resp["result"]["isError"], false);

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn agent_msg_unregister_cannot_retire_a_supervisor_or_remove_its_route() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::{AgentRegistry, At};
    use fl_wire::identity::{RouteTable, VendorRoute};

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = fl_store::open_store(&store_path).unwrap();
    let agent = store
        .register_agent(RegisterAgentArgs {
            display_name: "Ferris".into(),
            email: None,
            project: "ferroloop".into(),
            role: AgentRole::Lead,
            extra_areas: vec![],
            create_area: true,
            replace: false,
            at: At::from_unix_millis(1),
            by: "owner".into(),
        })
        .unwrap();
    drop(store);
    let mut table = RouteTable::default();
    table.upsert(
        "ferris",
        VendorRoute::Webhook {
            socket_path: env.root.join("absent.sock"),
        },
        At::from_unix_millis(1),
    );
    table.save(Some(&env.routes_file)).unwrap();
    let route = std::fs::read(&env.routes_file).unwrap();

    let out = env
        .cmd_for(&env.symlink_bin("agent-msg"))
        .env("AGENT_PERSONA", "owner")
        .args(["unregister", "ferris"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("supervisor retirement requires an authenticated Owner")
    );
    assert_eq!(
        fl_store::open_store(&store_path)
            .unwrap()
            .get_agent(&agent.id)
            .unwrap(),
        Some(agent)
    );
    assert_eq!(std::fs::read(&env.routes_file).unwrap(), route);
}

#[test]
fn agent_msg_register_and_unregister_update_the_workspace_registry_from_a_subdirectory() {
    let env = TestEnv::new();
    let agent_msg_bin = env.symlink_bin("agent-msg");
    let sub = env.work_dir.join("ProjectA").join("src");
    std::fs::create_dir_all(&sub).unwrap();
    let registry = env.work_dir.join(".agents/REGISTRY.md");

    for (name, proj, role) in [
        ("Ferris", "ferroloop", "assistant"),
        ("Kayla", "kaggle", "assistant"),
    ] {
        let out = env
            .cmd_for(&agent_msg_bin)
            .current_dir(&sub)
            .args(["register", name, "--project", proj, "--role", role])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let roster_out = env
        .cmd_for(&agent_msg_bin)
        .current_dir(&sub)
        .args(["roster"])
        .output()
        .unwrap();
    assert!(roster_out.status.success());
    let roster = String::from_utf8_lossy(&roster_out.stdout);
    assert!(
        roster.contains("Ferris") && roster.contains("Kayla"),
        "{roster}"
    );
    assert!(
        !registry.exists(),
        ".agents/REGISTRY.md must not be created in the workspace root"
    );
    assert!(
        !sub.join(".agents").exists(),
        "no registry may be created in the subdirectory"
    );

    let out = env
        .cmd_for(&agent_msg_bin)
        .current_dir(&sub)
        .args(["unregister", "kayla"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let roster_out = env
        .cmd_for(&agent_msg_bin)
        .current_dir(&sub)
        .args(["roster"])
        .output()
        .unwrap();
    assert!(roster_out.status.success());
    let roster = String::from_utf8_lossy(&roster_out.stdout);
    assert!(roster.contains("Ferris"), "{roster}");
    assert!(
        !roster.contains("Kayla"),
        "a retired agent must leave the active roster: {roster}"
    );
    assert!(
        !registry.exists(),
        ".agents/REGISTRY.md must not be created after unregister"
    );
}

#[test]
fn agent_msg_read_defaults_to_unread_and_all_includes_acknowledged() {
    let env = TestEnv::new();
    let agent_msg_bin = env.symlink_bin("agent-msg");
    for (name, proj) in [("Ferris", "ferroloop"), ("Kayla", "kaggle")] {
        assert!(
            env.cmd_for(&agent_msg_bin)
                .args(["register", name, "--project", proj, "--role", "assistant"])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        env.fl()
            .args([
                "wire",
                "send",
                "kayla",
                "Unread default",
                "body",
                "--from",
                "ferris"
            ])
            .status()
            .unwrap()
            .success()
    );
    let read = |args: &[&str]| {
        let out = env
            .cmd_for(&agent_msg_bin)
            .env("AGENT_PERSONA", "kayla")
            .arg("read")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(read(&["--ack"]).contains("Unread default"));
    assert!(
        !read(&[]).contains("Unread default"),
        "an acknowledged message is not unread"
    );
    assert!(read(&["--all"]).contains("Unread default"));
    assert!(
        !read(&["--all", "--unread-only"]).contains("Unread default"),
        "--unread-only wins over --all"
    );
}

#[test]
fn agent_msg_hydrate_runs_agent_hydrate_and_forwards_its_exit_status() {
    use std::os::unix::fs::PermissionsExt;
    let env = TestEnv::new();
    let agent_msg_bin = env.symlink_bin("agent-msg");
    let bindir = env.root.join("fake-bin");
    std::fs::create_dir_all(&bindir).unwrap();
    let args_out = env.root.join("hydrate.args");
    let script = bindir.join("agent-hydrate");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"$*\" > \"{}\"\nexit 7\n",
            args_out.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bindir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let out = env
        .cmd_for(&agent_msg_bin)
        .env("PATH", path)
        .args(["hydrate", "Kayla", "--replace"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&args_out).unwrap().trim(),
        "Kayla --replace"
    );
}

#[test]
fn standalone_registration_keeps_the_owner_assignment_and_refuses_privileged_changes() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_core::{AgentRegistry, At};

    let env = TestEnv::new();
    let db = env.data_dir.join("fl/fl.redb");
    let store = fl_store::open_store(&db).unwrap();
    let manager = store
        .register_agent(RegisterAgentArgs {
            display_name: "Manager".into(),
            email: Some("manager@example.com".into()),
            project: "lab".into(),
            role: AgentRole::LabManager,
            extra_areas: vec!["agents".into(), "notes".into()],
            create_area: true,
            replace: false,
            at: At::from_unix_millis(1),
            by: "owner".into(),
        })
        .unwrap();
    drop(store);

    let worker = env
        .fl()
        .args([
            "agent",
            "register",
            "Worker",
            "--project",
            "lab",
            "--role",
            "assistant",
            "--by",
            "worker",
        ])
        .output()
        .unwrap();
    assert!(
        worker.status.success(),
        "{}",
        String::from_utf8_lossy(&worker.stderr)
    );

    // An old reforge invocation can reuse the Owner's Lab Manager assignment.
    let reused = env
        .cmd_for(&env.symlink_bin("agent-msg"))
        .args([
            "register",
            "Manager",
            "--project",
            "lab",
            "--role",
            "lead",
            "--replace",
        ])
        .output()
        .unwrap();
    assert!(
        reused.status.success(),
        "{}",
        String::from_utf8_lossy(&reused.stderr)
    );

    for command in ["agent", "wire"] {
        for (name, project, role) in [
            ("NewLead", "elsewhere", "LEAD"),
            ("NewManager", "elsewhere", "lab-manager"),
            ("NewDirector", "elsewhere", "custom:Director"),
            ("Worker", "lab", "director"),
            ("Manager", "lab", "assistant"),
            ("Manager", "elsewhere", "LAB_MANAGER"),
        ] {
            let mut register = env.fl();
            register.args([
                command,
                "register",
                name,
                "--project",
                project,
                "--role",
                role,
                "--replace",
            ]);
            if command == "agent" {
                register.args(["--by", "owner"]);
            }
            let refused = register.output().unwrap();
            assert_eq!(refused.status.code(), Some(1), "{command} {name}");
            assert!(
                String::from_utf8_lossy(&refused.stderr).contains("authenticated Owner"),
                "{command} {name}: {}",
                String::from_utf8_lossy(&refused.stderr)
            );
        }
    }

    let new_coverage = env
        .fl()
        .args([
            "wire",
            "register",
            "Manager",
            "--project",
            "lab",
            "--role",
            "lab-manager",
            "--extra-areas",
            "notes,elsewhere",
            "--replace",
        ])
        .output()
        .unwrap();
    assert_eq!(new_coverage.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&new_coverage.stderr).contains("authenticated Owner"));

    let redirect = env
        .fl()
        .args([
            "wire",
            "register",
            "Manager",
            "--project",
            "lab",
            "--role",
            "lab-manager",
            "--replace",
        ])
        .env("CODEX_THREAD_ID", "new-thread")
        .output()
        .unwrap();
    assert_eq!(redirect.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&redirect.stderr).contains("authenticated Owner"),
        "{}",
        String::from_utf8_lossy(&redirect.stderr)
    );

    let store = fl_store::open_store(&db).unwrap();
    assert_eq!(store.agent_by_name("manager").unwrap().unwrap(), manager);
    assert_eq!(
        store.agent_by_name("worker").unwrap().unwrap().role,
        AgentRole::Assistant
    );
    assert_eq!(store.list_agents(None, true).unwrap().len(), 2);
    assert!(store.get_area("elsewhere").unwrap().is_none());
    let status = fl_wire::identity::RouteTable::load(Some(&env.routes_file));
    assert!(status.get("manager").is_none());
}

// Scripted peers exercise actual CLI Unix framing with fixture-only paths.
fn scripted_status(env: &TestEnv, diagnostics: Option<Value>, json_output: bool) -> String {
    let listener = std::os::unix::net::UnixListener::bind(&env.sock_file).unwrap();
    let mut response = json!({
        "status": "status", "node_id": "fixture-node", "host": "fixture-host",
        "socket_path": env.sock_file, "listen_addr": null,
        "connected_peers": ["fixture-peer"], "routes": [],
    });
    if let Some(snapshot) = diagnostics {
        response["dispatch_diagnostics"] = snapshot;
    }
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"op":"status","include_codex_queues":true})
        );
        writeln!(stream, "{response}").unwrap();
    });
    let mut command = env.fl();
    command.args(["wire", "status"]);
    if json_output {
        command.arg("--json");
    }
    let output = command.output().unwrap();
    peer.join().unwrap();
    std::fs::remove_file(&env.sock_file).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn diagnostic_fixture(held: bool) -> Value {
    json!({
        "schema_version": 1, "instance_nonce": null, "instance_started_at": "2026-11-06T00:00:00.000Z",
        "scope": "daemon_lifetime", "global_capacity_exhausted": false,
        "diagnostics_partial": false, "omitted_evidence_total": 0,
        "omitted_evidence_total_saturated": false,
        "records": if held { vec![json!({
            "recipient": "fixture-held", "recipient_digest": null, "recipient_invalid": false,
            "trigger_message_id": null, "trigger_message_id_digest": null,
            "trigger_message_id_omitted": false, "hold_observed_at": "2026-11-06T00:00:00.000Z",
            "phase": "retained_fence", "first_reason": "receipt_write_error",
            "decisive_reason": "unresolved_receipt_status",
            "failure_stages": ["receipt_write_error", "unresolved_receipt_status"],
            "omitted_failure_stages": 0, "omitted_failure_stages_saturated": false,
            "route_observations": [], "omitted_route_observations": 0,
            "omitted_route_observations_saturated": false, "route_dispatch_calls": 1,
            "route_dispatch_calls_saturated": false, "registration_generation": null,
        })] } else { vec![] },
    })
}

#[test]
fn wire_status_diagnostics_scripted_supported_empty_and_held() {
    let env = TestEnv::new();
    for held in [false, true] {
        let fixture = diagnostic_fixture(held);
        let output = scripted_status(&env, Some(fixture.clone()), true);
        let status: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(status["dispatch_diagnostics"], fixture);
        assert_eq!(status["connected_peers"], json!(["fixture-peer"]));
        let output = scripted_status(&env, Some(fixture), false);
        assert!(output.contains(&format!("dispatch_diagnostics=available\tholds={}\tglobal_capacity_exhausted=false\tomitted_evidence=0", usize::from(held))), "{output}");
        if held {
            assert!(output.contains("unresolved_receipt_status=1"), "{output}");
        }
    }
}

#[test]
fn wire_status_diagnostics_old_and_offline_are_unavailable() {
    let env = TestEnv::new();
    let output = scripted_status(&env, None, true);
    let value: Value = serde_json::from_str(&output).unwrap();
    assert!(value.get("dispatch_diagnostics").is_none());
    let output = scripted_status(&env, None, false);
    assert!(
        output.contains("dispatch_diagnostics=unavailable"),
        "{output}"
    );
    assert!(!output.contains("holds="));
    let mut cmd = env.fl();
    cmd.args(["wire", "status", "--json"]);
    let value = run_json(cmd);
    assert_eq!(value["daemon"], "inactive");
    assert_eq!(value.get("dispatch_diagnostics"), Some(&Value::Null));
    let output = env.fl().args(["wire", "status"]).output().unwrap();
    assert!(output.status.success());
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.contains("dispatch_diagnostics=unavailable"),
        "{output}"
    );
    assert!(!output.contains("holds="));
}

#[test]
fn wire_status_diagnostics_active_daemon_is_supported_empty() {
    let env = TestEnv::new();
    let _daemon = fl_wire::daemon::spawn_daemon(
        std::sync::Arc::new(fl_store::RedbStore::open(&env.root.join("active.redb")).unwrap()),
        fl_wire::daemon::DaemonConfig {
            node_id: "fixture-node".into(),
            host: "fixture-host".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();
    let mut command = env.fl();
    command.args(["wire", "status", "--json"]);
    let value = run_json(command);
    assert_eq!(value["node_id"], "fixture-node");
    let snapshot = &value["dispatch_diagnostics"];
    assert_eq!(snapshot["schema_version"], 1);
    assert_eq!(snapshot["records"], json!([]));
    assert_eq!(snapshot["global_capacity_exhausted"], false);
    if let Some(nonce) = snapshot["instance_nonce"].as_str() {
        assert_eq!(nonce.len(), 32);
        assert!(
            nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    } else {
        assert!(snapshot["instance_nonce"].is_null());
    }
    let output = env.fl().args(["wire", "status"]).output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("dispatch_diagnostics=available\tholds=0")
    );
}

#[test]
fn wire_status_diagnostics_omission_and_saturation_remain_visible() {
    let env = TestEnv::new();
    let mut fixture = diagnostic_fixture(false);
    fixture["global_capacity_exhausted"] = json!(true);
    fixture["diagnostics_partial"] = json!(true);
    fixture["omitted_evidence_total"] = json!(u64::MAX);
    fixture["omitted_evidence_total_saturated"] = json!(true);
    let value: Value =
        serde_json::from_str(&scripted_status(&env, Some(fixture.clone()), true)).unwrap();
    assert_eq!(value["dispatch_diagnostics"], fixture);
    let output = scripted_status(&env, Some(fixture), false);
    for field in [
        "dispatch_diagnostics=available",
        "holds=0",
        "global_capacity_exhausted=true",
        "omitted_evidence=18446744073709551615",
        "diagnostics_partial=true",
        "omitted_evidence_saturated=true",
    ] {
        assert!(output.contains(field), "missing {field}: {output}");
    }
}

#[test]
fn wire_status_reports_pending_recipients_depth_and_age() {
    let env = TestEnv::new();
    let listener = std::os::unix::net::UnixListener::bind(&env.sock_file).unwrap();
    let response = json!({
        "status": "status",
        "node_id": "fixture-node",
        "host": "fixture-host",
        "socket_path": env.sock_file,
        "listen_addr": null,
        "connected_peers": [],
        "routes": [],
        "dispatch_diagnostics": diagnostic_fixture(false),
        "pending_recipients": [{
            "recipient": "fiona",
            "pending_count": 2,
            "oldest_pending_at": "2026-11-09T00:00:00.000Z",
            "oldest_pending_age_ms": 45000
        }]
    });
    let resp_json = response.clone();
    let peer = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            writeln!(stream, "{resp_json}").unwrap();
        }
    });

    let mut json_cmd = env.fl();
    json_cmd.args(["wire", "status", "--json"]);
    let st = run_json(json_cmd);
    assert_eq!(st["pending_recipients"][0]["recipient"], "fiona");
    assert_eq!(st["pending_recipients"][0]["pending_count"], 2);
    assert_eq!(st["pending_recipients"][0]["oldest_pending_age_ms"], 45000);

    let text_out = env.fl().args(["wire", "status"]).output().unwrap();
    peer.join().unwrap();
    std::fs::remove_file(&env.sock_file).unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("pending_recipients=fiona:2(oldest_age=45000ms)"),
        "{text}"
    );
}

#[test]
fn wire_status_renders_codex_queues_known_bounded_estimated_age_and_unknown_never_zero() {
    let env = TestEnv::new();
    let listener = std::os::unix::net::UnixListener::bind(&env.sock_file).unwrap();
    let response = json!({
        "status": "status",
        "node_id": "fixture-node",
        "host": "fixture-host",
        "socket_path": env.sock_file,
        "listen_addr": null,
        "connected_peers": [],
        "routes": [],
        "dispatch_diagnostics": diagnostic_fixture(false),
        "codex_queues": [
            {
                "persona": "felix",
                "project": "ferroloop",
                "thread_id": "thread-felix",
                "queue": {
                    "state": "known",
                    "depth": 100,
                    "has_more": true,
                    "estimated_oldest_age_secs": 42,
                    "verified_codex_version": "0.167.0"
                }
            },
            {
                "persona": "kacey",
                "project": "ferroloop",
                "thread_id": "thread-kacey",
                "queue": {
                    "state": "known",
                    "depth": 0,
                    "has_more": false,
                    "verified_codex_version": "0.167.0"
                }
            },
            {
                "persona": "ghost",
                "queue": {
                    "state": "unknown",
                    "reason": "unverified Codex app-server version 0.168.0 (verified 0.167.0)",
                    "verified_codex_version": "0.167.0",
                    "detected_codex_version": "0.168.0"
                }
            },
            {
                "persona": "future",
                "queue": {
                    "state": "future_v2",
                    "extra": 42
                }
            }
        ]
    });
    let resp_json = response.clone();
    let peer = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["op"], "status");
            assert_eq!(req["include_codex_queues"], true);
            writeln!(stream, "{resp_json}").unwrap();
        }
    });

    let mut json_cmd = env.fl();
    json_cmd.args(["wire", "status", "--json"]);
    let st = run_json(json_cmd);
    assert_eq!(st["codex_queues"][0]["persona"], "felix");
    assert_eq!(st["codex_queues"][0]["queue"]["state"], "known");
    assert_eq!(st["codex_queues"][0]["queue"]["depth"], 100);
    assert_eq!(st["codex_queues"][0]["queue"]["has_more"], true);
    assert_eq!(
        st["codex_queues"][0]["queue"]["estimated_oldest_age_secs"],
        42
    );
    assert_eq!(st["codex_queues"][1]["queue"]["depth"], 0);
    assert_eq!(st["codex_queues"][2]["queue"]["state"], "unknown");
    assert!(st["codex_queues"][2]["queue"].get("depth").is_none());
    assert_eq!(
        st["codex_queues"][2]["queue"]["detected_codex_version"],
        "0.168.0"
    );
    assert_eq!(st["codex_queues"][3]["persona"], "future");
    assert_eq!(st["codex_queues"][3]["queue"]["state"], "unsupported");
    assert!(st["codex_queues"][3]["queue"].get("depth").is_none());
    assert!(st["codex_queues"][3]["queue"].get("extra").is_none());

    let text_out = env.fl().args(["wire", "status"]).output().unwrap();
    peer.join().unwrap();
    std::fs::remove_file(&env.sock_file).unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains(
            "codex_queues=felix[ferroloop]: at least 100 queued, oldest ~42s (estimated from queue id); kacey[ferroloop]: 0 queued; ghost: unknown (unverified Codex app-server version 0.168.0 (verified 0.167.0)); future: unknown (unsupported queue state)"
        ),
        "{text}"
    );
    assert!(!text.contains("ghost: 0"), "{text}");
    assert!(!text.contains("future: 0"), "{text}");
}

#[test]
fn wire_status_active_and_inactive_daemon_fail_codex_queue_to_unknown_when_offline() {
    let env = TestEnv::new();
    let reg = env
        .fl()
        .args([
            "wire",
            "register",
            "Felix",
            "--project",
            "ferroloop",
            "--role",
            "web-developer",
        ])
        .output()
        .unwrap();
    assert!(reg.status.success());

    let mut table = fl_wire::identity::RouteTable::default();
    table.upsert_explicit(
        "felix",
        fl_wire::identity::VendorRoute::Codex {
            thread_id: "thread-e2e".into(),
            cwd: Some(env.work_dir.clone()),
        },
        fl_core::at::At::from_unix_millis(1_762_000_000_000),
    );
    table.save(Some(&env.routes_file)).unwrap();

    // 1. Inactive daemon + offline Codex control socket -> Unknown (never 0).
    let mut inactive_json_cmd = env.fl();
    inactive_json_cmd
        .env_remove("CODEX_HOME")
        .env_remove("FL_WIRE_CODEX_BIN")
        .env_remove("FL_WIRE_CODEX_CONTROL_SOCK")
        .args(["wire", "status", "--json"]);
    let inactive = run_json(inactive_json_cmd);
    assert_eq!(inactive["daemon"], "inactive");
    assert_eq!(inactive["codex_queues"][0]["persona"], "felix");
    assert_eq!(inactive["codex_queues"][0]["project"], "ferroloop");
    assert_eq!(inactive["codex_queues"][0]["queue"]["state"], "unknown");
    assert!(inactive["codex_queues"][0]["queue"].get("depth").is_none());

    let inactive_text_out = env
        .fl()
        .env_remove("CODEX_HOME")
        .env_remove("FL_WIRE_CODEX_BIN")
        .env_remove("FL_WIRE_CODEX_CONTROL_SOCK")
        .args(["wire", "status"])
        .output()
        .unwrap();
    assert!(inactive_text_out.status.success());
    let inactive_text = String::from_utf8(inactive_text_out.stdout).unwrap();
    assert!(
        inactive_text.contains("codex_queues=felix[ferroloop]: unknown ("),
        "{inactive_text}"
    );
    assert!(
        !inactive_text.contains("felix[ferroloop]: 0"),
        "{inactive_text}"
    );

    // 2. Live daemon + offline Codex control socket -> Unknown (never 0).
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());
    let mut daemon = fl_wire::daemon::spawn_daemon(
        store,
        fl_wire::daemon::DaemonConfig {
            node_id: "fixture-node".into(),
            host: "fixture-host".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    let mut active_json_cmd = env.fl();
    active_json_cmd.args(["wire", "status", "--json"]);
    let active = run_json(active_json_cmd);
    assert_eq!(active["node_id"], "fixture-node");
    assert_eq!(active["codex_queues"][0]["persona"], "felix");
    assert_eq!(active["codex_queues"][0]["project"], "ferroloop");
    assert_eq!(active["codex_queues"][0]["queue"]["state"], "unknown");
    assert_eq!(
        active["codex_queues"][0]["queue"]["verified_codex_version"],
        "0.167.0"
    );
    assert!(active["codex_queues"][0]["queue"].get("depth").is_none());

    let active_text_out = env.fl().args(["wire", "status"]).output().unwrap();
    daemon.stop();
    assert!(active_text_out.status.success());
    let active_text = String::from_utf8(active_text_out.stdout).unwrap();
    assert!(
        active_text.contains("daemon=active")
            && active_text.contains("codex_queues=felix[ferroloop]: unknown ("),
        "{active_text}"
    );
    assert!(
        !active_text.contains("felix[ferroloop]: 0"),
        "{active_text}"
    );
}

#[test]
fn daemon_hook_hijack_blocked_records_diagnostic_and_leaves_mail_unacked() {
    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());

    let mut routes = fl_wire::identity::RouteTable::default();
    routes.upsert_explicit_with_meta(
        "feira",
        fl_wire::identity::VendorRoute::Agy {
            conversation_id: "conv-hosted-feira".into(),
            ls_pid: Some(std::process::id()),
            ls_address: Some("127.0.0.1:1".into()),
            csrf_token: Some("SECRET_CSRF".into()),
            agentapi_exe: Some(env.root.join("nonexistent-agy")),
        },
        fl_core::at::At::from_unix_millis(1_700_000_000_100),
        Some("antigravity:feira".into()),
        Some("gen-1".into()),
        false,
    );
    routes.save(Some(&env.routes_file)).unwrap();

    // Seed unread mail waiting in store for `feira`.
    {
        use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
        use fl_core::store::MessageStore;
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("feira".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Hosted inbox message".into(),
                body: "Must remain unacked across spike child hooks".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: fl_core::at::At::from_unix_millis(1_700_000_000_200),
            })
            .unwrap();
    }

    let mut daemon = fl_wire::daemon::spawn_daemon(
        std::sync::Arc::clone(&store),
        fl_wire::daemon::DaemonConfig {
            node_id: "node-460".into(),
            host: "host-460".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    let spike_sock = env.root.join("999999.sock");
    for (idx, hosted_env) in [Some("antigravity:feira"), Some("Feira.antigravity"), None]
        .into_iter()
        .enumerate()
    {
        let mut cmd = env.fl();
        cmd.args(["wire", "hook", "claude"])
            .env("AGENT_PERSONA", "feira")
            .env("CLAUDE_CODE_MESSAGING_SOCKET", &spike_sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(hid) = hosted_env {
            cmd.env("FL_HOSTED_ID", hid);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(
                serde_json::to_vec(&json!({
                    "hook_event_name": "SessionStart",
                    "session_id": format!("spike-sess-{idx}"),
                    "cwd": env.work_dir,
                }))
                .unwrap()
                .as_slice(),
            )
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "case {idx} exited non-zero");
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed, json!({}), "case {idx} must return empty JSON");
    }

    // Check daemon status: route is still Agy, registration_diagnostics recorded 3 refusals,
    // and unread mail for `feira` is still unacked!
    let mut st_cmd = env.fl();
    st_cmd.args(["wire", "status", "--json"]);
    let st = run_json(st_cmd);
    assert_eq!(st["routes"].as_array().unwrap().len(), 1);
    assert_eq!(st["routes"][0]["persona"], "feira");
    assert_eq!(st["routes"][0]["route"]["kind"], "agy");
    assert_eq!(
        st["routes"][0]["route"]["conversation_id"],
        "conv-hosted-feira"
    );
    let reg_diags = st["registration_diagnostics"].as_array().unwrap();
    assert_eq!(reg_diags.len(), 2);
    assert_eq!(reg_diags[0]["outcome"], "refused");
    assert_eq!(reg_diags[0]["reason"], "foreign_hosted_env");
    assert_eq!(reg_diags[0]["count"], 2);
    assert!(reg_diags[0]["last_seen_at"].is_string());
    assert_eq!(reg_diags[1]["outcome"], "refused");
    assert_eq!(reg_diags[1]["reason"], "vendor_mismatch");
    assert_eq!(reg_diags[1]["count"], 1);

    let text_out = env.fl().args(["wire", "status"]).output().unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains(
            "registration_diagnostics=3(refused=3,replaced=0,latest=feira:refused:vendor_mismatch)"
        ),
        "{text}"
    );

    let mut read_cmd = env.fl();
    read_cmd.args(["wire", "read", "--for", "feira", "--json"]);
    let inbox = run_json(read_cmd);
    daemon.stop();
    let arr = inbox.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["subject"], "Hosted inbox message");
    assert_eq!(arr[0]["status"], "pending");
}

#[test]
fn dead_explicit_route_with_held_mail_surfaces_dead_explicit_route_in_fl_wire_status() {
    let mut exited = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
    let dead_pid = exited.id();
    let _ = exited.wait();

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());

    let mut routes = fl_wire::identity::RouteTable::default();
    routes.upsert_explicit_with_meta(
        "feira",
        fl_wire::identity::VendorRoute::Claude {
            pid: dead_pid,
            session_id: "claude-dead-460".into(),
            socket_path: env.root.join("missing.sock"),
            key_path: None,
        },
        fl_core::at::At::from_unix_millis(1_700_000_000_100),
        Some("claude:feira".into()),
        Some("gen-1".into()),
        false,
    );
    routes.save(Some(&env.routes_file)).unwrap();

    {
        use fl_core::ferrowire::{MessageKind, MessageUrgency, SendWireArgs, WireAddress};
        use fl_core::store::MessageStore;
        store
            .send_wire(SendWireArgs {
                id: None,
                sender_id: None,
                sender_name: "felix".into(),
                sender_host: None,
                to: WireAddress::AgentName("feira".into()),
                kind: MessageKind::Mail,
                urgency: MessageUrgency::Normal,
                durable: true,
                subject: "Held mail".into(),
                body: "Dead explicit PID".into(),
                reply_to: None,
                thread_id: None,
                deadline_at: None,
                at: fl_core::at::At::from_unix_millis(1_700_000_000_200),
            })
            .unwrap();
    }

    // 1. Inactive daemon `fl wire status` (JSON + text).
    let mut inactive_json_cmd = env.fl();
    inactive_json_cmd.args(["wire", "status", "--json"]);
    let inactive_json = run_json(inactive_json_cmd);
    assert_eq!(inactive_json["daemon"], "inactive");
    assert_eq!(
        inactive_json["pending_recipients"][0]["hold_reason"],
        "dead_explicit_route"
    );

    let inactive_text_out = env.fl().args(["wire", "status"]).output().unwrap();
    assert!(inactive_text_out.status.success());
    let inactive_text = String::from_utf8(inactive_text_out.stdout).unwrap();
    assert!(
        inactive_text.contains("hold=dead_explicit_route"),
        "{inactive_text}"
    );

    // 2. Active daemon `fl wire status` (JSON + text).
    let mut daemon = fl_wire::daemon::spawn_daemon(
        store,
        fl_wire::daemon::DaemonConfig {
            node_id: "node-dead".into(),
            host: "host-dead".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    let mut active_json_cmd = env.fl();
    active_json_cmd.args(["wire", "status", "--json"]);
    let active_json = run_json(active_json_cmd);
    assert_eq!(
        active_json["pending_recipients"][0]["hold_reason"],
        "dead_explicit_route"
    );
    assert_eq!(
        active_json["dispatch_diagnostics"]["records"][0]["decisive_reason"],
        "dead_explicit_route"
    );

    let active_text_out = env.fl().args(["wire", "status"]).output().unwrap();
    daemon.stop();
    assert!(active_text_out.status.success());
    let active_text = String::from_utf8(active_text_out.stdout).unwrap();
    assert!(
        active_text.contains("decisive_reasons=dead_explicit_route=1")
            && active_text.contains("hold=dead_explicit_route"),
        "{active_text}"
    );
}

#[test]
fn daemon_hosted_replace_operator_replace_and_foreign_child_replace_e2e() {
    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());
    let g1 = fl_hub::lifecycle::next_hydration_generation();
    let g2 = fl_hub::lifecycle::next_hydration_generation();

    let hosted_agy = fl_hub::lifecycle::HostedSessionRecord {
        session_protocol: fl_core::SessionProtocolKind::Native,
        acp_session_id: None,
        acp_generation: None,
        acp_profile_fingerprint: None,
        acp_assignment: None,
        acp_uncertain_permission_fences: Vec::new(),
        session_id: "antigravity:feira".into(),
        persona: "feira".into(),
        project: "ferroloop".into(),
        role: "assistant".into(),
        vendor: "antigravity".into(),
        model: None,
        thinking_level: None,
        node_id: "local".into(),
        hosted: true,
        status: fl_hub::lifecycle::STATUS_RUNNING.into(),
        block: None,
        stop_reason: None,
        launch_prerequisite_detail: None,
        restart_policy: "on-failure".into(),
        restart_count: 0,
        tmux_target: None,
        host_session_id: Some("Feira.antigravity".into()),
        cwd: None,
        context_window: None,
        posture: fl_core::permissions::Posture::Auto,
        launch_permission: None,
        permission_preset: None,
        permission_preset_confirmed: false,
        confirmed_permission: None,
        hydration_dispatched: true,
        hydration_status: fl_hub::lifecycle::HydrationStatus::Unconfirmed,
        hydration_generation: Some(g1.clone()),
        runtime_spawned: true,
        tombstone_ids: Vec::new(),
        vendor_session_id: None,
        pid: None,
        runtime_leader_pid: None,
        pid_start_time: None,
        created_at_ms: 1,
        updated_at_ms: 1,
        supervisor_transfer: false,
        decommission_prepared_at_ms: None,
    };
    fl_hub::lifecycle::persist_hosted_session(&*store, &hosted_agy, "owner").unwrap();

    let mut daemon = fl_wire::daemon::spawn_workspace_daemon(
        std::sync::Arc::clone(&store),
        fl_wire::daemon::DaemonConfig {
            node_id: "node-rep".into(),
            host: "host-rep".into(),
            socket_path: env.sock_file.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    // 1. Hosted session's own `--replace` succeeds.
    let reg1 = env
        .fl()
        .args([
            "wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--replace",
        ])
        .env("AGENT_PERSONA", "feira")
        .env("FL_HOSTED_ID", "antigravity:feira")
        .env("AGENT_HYDRATION_GENERATION", &g1)
        .env("ANTIGRAVITY_CONVERSATION_ID", "conv-e2e-g1")
        .output()
        .unwrap();
    assert!(
        reg1.status.success(),
        "{:?}",
        String::from_utf8_lossy(&reg1.stderr)
    );

    // 2. Foreign-vendor child with `FL_HOSTED_ID=antigravity:feira` attempting `claude --replace` is refused!
    let spike_sock = env.root.join(format!("{}.sock", std::process::id()));
    let foreign = env
        .fl()
        .args([
            "wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--replace",
        ])
        .env("AGENT_PERSONA", "feira")
        .env("FL_HOSTED_ID", "antigravity:feira")
        .env("AGENT_HYDRATION_GENERATION", &g1)
        .env("CLAUDE_CODE_MESSAGING_SOCKET", &spike_sock)
        .env("CLAUDE_SESSION_ID", "spike-child-replace")
        .output()
        .unwrap();
    assert!(!foreign.status.success());

    // 3. Remodel to `claude` with `g2` succeeds and records `Replaced`.
    let mut remodeled = hosted_agy;
    remodeled.session_id = "claude:feira".into();
    remodeled.vendor = "claude".into();
    remodeled.hydration_status = fl_hub::lifecycle::HydrationStatus::Unconfirmed;
    remodeled.hydration_generation = Some(g2.clone());
    fl_hub::lifecycle::persist_hosted_session(&*store, &remodeled, "owner").unwrap();

    let reg2 = env
        .fl()
        .args([
            "wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--replace",
        ])
        .env("AGENT_PERSONA", "feira")
        .env("FL_HOSTED_ID", "claude:feira")
        .env("AGENT_HYDRATION_GENERATION", &g2)
        .env("CLAUDE_CODE_MESSAGING_SOCKET", &spike_sock)
        .env("CLAUDE_SESSION_ID", "claude-e2e-g2")
        .output()
        .unwrap();
    assert!(
        reg2.status.success(),
        "{:?}",
        String::from_utf8_lossy(&reg2.stderr)
    );

    // 4. Operator `--replace` (no `FL_HOSTED_ID`) switches to Codex and records `Replaced`.
    let op_reg = env
        .fl()
        .args([
            "wire",
            "register",
            "Feira",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--replace",
        ])
        .env("CODEX_THREAD_ID", "codex-op-e2e")
        .output()
        .unwrap();
    assert!(
        op_reg.status.success(),
        "{:?}",
        String::from_utf8_lossy(&op_reg.stderr)
    );

    let mut st_cmd = env.fl();
    st_cmd.args(["wire", "status", "--json"]);
    let st = run_json(st_cmd);
    daemon.stop();
    assert_eq!(st["routes"][0]["route"]["kind"], "codex");
    assert_eq!(st["routes"][0]["route"]["thread_id"], "codex-op-e2e");
    let diags = st["registration_diagnostics"].as_array().unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d["outcome"] == "refused" && d["reason"] == "foreign_hosted_env"),
        "{diags:?}"
    );
    assert!(
        diags.iter().filter(|d| d["outcome"] == "replaced").count() >= 2,
        "{diags:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn mcp_and_cli_discover_daemon_via_run_user_fallback_without_xdg_runtime_dir_and_fanout_agy_persona()
 {
    use fl_core::ferrowire::{
        MessageKind, MessageUrgency, SendWireArgs, WireAddress, WireQueueGuardArm,
    };
    use fl_core::store::MessageStore;
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let run_user_dir = env.root.join("run-user-synth");
    std::fs::create_dir_all(&run_user_dir).unwrap();
    let sock_in_run_user = run_user_dir.join("fl-wire.sock");
    let routes_in_run_user = run_user_dir.join("fl-wire-routes.json");

    // Write a config without `[wire] socket = ...` so the CLI/MCP must resolve the socket via `/run/user/<uid>` fallback.
    std::fs::write(
        env.cfg_dir.join("fl/config.toml"),
        format!("[state]\nstore = \"{}\"\n", store_path.display()),
    )
    .unwrap();

    let agy_log = env.root.join("agy-invocations.log");
    let fake_agy = env.root.join("fake-agy.sh");
    std::fs::write(
        &fake_agy,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
            agy_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_agy, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Register felicia and felix in the store and seed `routes_in_run_user` with a bare-UUID Agy route for felicia.
    let mut reg_felicia = env.fl();
    reg_felicia.args([
        "wire",
        "register",
        "felicia",
        "--project",
        "ferroloop",
        "--role",
        "assistant",
    ]);
    assert!(reg_felicia.output().unwrap().status.success());

    let mut reg_felix = env.fl();
    reg_felix.args([
        "wire",
        "register",
        "felix",
        "--project",
        "ferroloop",
        "--role",
        "assistant",
    ]);
    assert!(reg_felix.output().unwrap().status.success());

    let conversation = "019d0000-0000-7000-8000-00000000beef";
    let presence =
        ferrohost_antigravity_route_evidence::control::presence_lock_path(&env.root, conversation)
            .unwrap();
    std::fs::create_dir_all(presence.parent().unwrap()).unwrap();
    let presence_lock = std::fs::File::create(presence).unwrap();
    // SAFETY: the held file descriptor belongs to this isolated native listener fixture.
    assert_eq!(
        unsafe { libc::flock(presence_lock.as_raw_fd(), libc::LOCK_EX) },
        0
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();

    let mut table = fl_wire::identity::RouteTable::default();
    table.upsert_explicit(
        "felicia",
        fl_wire::identity::VendorRoute::Agy {
            conversation_id: conversation.into(),
            ls_pid: Some(std::process::id()),
            ls_address: Some(listener.local_addr().unwrap().to_string()),
            csrf_token: Some("fixture-token".into()),
            agentapi_exe: Some(fake_agy),
        },
        fl_core::At::from_unix_millis(100),
    );
    table.save(Some(&routes_in_run_user)).unwrap();

    // Start daemon at `<run_user_dir>/fl-wire.sock` with `<run_user_dir>/fl-wire-routes.json`.
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());
    let (_, fixture) = store
        .send_wire(SendWireArgs {
            id: None,
            sender_id: None,
            sender_name: "fixture".into(),
            sender_host: None,
            to: WireAddress::AgentName("guard-fixture".into()),
            kind: MessageKind::Mail,
            urgency: MessageUrgency::Normal,
            durable: true,
            subject: "enable fixture receipt guard".into(),
            body: "fixture".into(),
            reply_to: None,
            thread_id: None,
            deadline_at: None,
            at: fl_core::At::from_unix_millis(100),
        })
        .unwrap();
    assert_eq!(
        store.arm_wire_queue_guard(&fixture[0], true).unwrap(),
        WireQueueGuardArm::Armed
    );
    assert!(
        store
            .clear_wire_queue_guard_after_no_spawn(&fixture[0])
            .unwrap()
    );
    let mut daemon = fl_wire::daemon::spawn_daemon(
        store,
        fl_wire::daemon::DaemonConfig {
            node_id: "node-run-user".into(),
            host: "host-run-user".into(),
            socket_path: sock_in_run_user.clone(),
            routes_path: Some(routes_in_run_user.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    // 1. `fl wire status --json` with `XDG_RUNTIME_DIR`, `FL_WIRE_SOCKET`, and `FL_WIRE_ROUTES` UNSET
    //    (and `--db` omitted, discovering `/run/user/<uid>` via `FL_TEST_RUN_USER_DIR`).
    let status_out = Command::new(env!("CARGO_BIN_EXE_fl"))
        .current_dir(&env.work_dir)
        .env("HOME", &env.root)
        .env("XDG_CONFIG_HOME", &env.cfg_dir)
        .env("XDG_DATA_HOME", &env.data_dir)
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("FL_WIRE_SOCKET")
        .env_remove("FL_WIRE_ROUTES")
        .env("FL_TEST_RUN_USER_DIR", &run_user_dir)
        .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
        .env_remove("AGENT_PERSONA")
        .env_remove("AGENT_NAME")
        .env_remove("FL_HOSTED_ID")
        .env_remove("AGENT_HYDRATION_GENERATION")
        .args(["wire", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "{}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let st: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(
        st["node_id"].as_str(),
        Some("node-run-user"),
        "CLI status without XDG_RUNTIME_DIR must reach the active daemon via /run/user/<uid> fallback: {st}"
    );

    // 2. `fl wire mcp` (`send_message` and `broadcast_message`) with `XDG_RUNTIME_DIR` UNSET
    //    must connect to the daemon at `<run_user_dir>/fl-wire.sock`, deliver through the daemon's
    //    loaded route table, and push both direct send and `@all` broadcast fan-out!
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_fl"))
        .current_dir(&env.work_dir)
        .env("HOME", &env.root)
        .env("XDG_CONFIG_HOME", &env.cfg_dir)
        .env("XDG_DATA_HOME", &env.data_dir)
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("FL_WIRE_SOCKET")
        .env_remove("FL_WIRE_ROUTES")
        .env("FL_TEST_RUN_USER_DIR", &run_user_dir)
        .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
        .env("AGENT_PERSONA", "felix")
        .env_remove("AGENT_NAME")
        .env_remove("FL_HOSTED_ID")
        .env_remove("AGENT_HYDRATION_GENERATION")
        .args(["wire", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        let reqs = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "send_message",
                    "arguments": {
                        "to": "felicia",
                        "subject": "direct-via-mcp",
                        "body": "hello direct"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "broadcast_message",
                    "arguments": {
                        "subject": "group-via-mcp",
                        "body": "hello broadcast"
                    }
                }
            }),
        ];
        for r in &reqs {
            writeln!(stdin, "{r}").unwrap();
        }
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut invocations = String::new();
    while Instant::now() < deadline {
        invocations = std::fs::read_to_string(&agy_log).unwrap_or_default();
        if invocations.matches("agentapi send-message").count() >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    daemon.stop();

    assert_eq!(
        invocations.matches("agentapi send-message").count(),
        2,
        "expected both direct MCP send and broadcast MCP send to push via daemon Agy route, got: {invocations}"
    );
    assert!(
        invocations.contains("direct-via-mcp") && invocations.contains("group-via-mcp"),
        "expected both direct and broadcast subjects in Agy invocations: {invocations}"
    );
    assert!(
        invocations.contains("019d0000-0000-7000-8000-00000000beef"),
        "expected Agy conversation_id in invocation: {invocations}"
    );
}

#[cfg(unix)]
#[test]
fn cli_queues_when_daemon_unreachable_and_daemon_delivers_on_startup() {
    use fl_core::MessageStore;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    let env = TestEnv::new();
    let store_path = env.data_dir.join("fl/fl.redb");
    let sock = env.root.join("delayed-daemon.sock");
    let hook_sock = env.root.join("felicia-hook.sock");
    let listener = UnixListener::bind(&hook_sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    // Register felicia in store and save her webhook route in routes.json.
    let mut reg_cmd = env.fl();
    reg_cmd.args([
        "wire",
        "register",
        "felicia",
        "--project",
        "ferroloop",
        "--role",
        "assistant",
    ]);
    assert!(reg_cmd.output().unwrap().status.success());

    let mut table = fl_wire::identity::RouteTable::default();
    table.upsert(
        "felicia",
        fl_wire::identity::VendorRoute::Webhook {
            socket_path: hook_sock,
        },
        fl_core::At::from_unix_millis(100),
    );
    table.save(Some(&env.routes_file)).unwrap();

    // 0. If the store write fails while the daemon is unreachable, the client returns an error
    //    and never claims it queued anything.
    let mut bad_send = env.fl();
    bad_send.env("FL_WIRE_SOCKET", &sock).args([
        "wire",
        "send",
        "@nonexistent-group",
        "bad-subj",
        "bad-body",
        "--from",
        "felix",
    ]);
    let bad_out = bad_send.output().unwrap();
    assert!(!bad_out.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !bad_stderr.contains("queued, the daemon will deliver"),
        "failed store write must not claim message was queued: {bad_stderr}"
    );

    // 1. Send with no daemon running at `sock` (and without `--no-daemon`):
    //    must queue for the daemon (`Pending`, `attempts == 0`), print notice on stderr, and NOT push in-process.
    let mut send_cmd = env.fl();
    send_cmd.env("FL_WIRE_SOCKET", &sock).args([
        "wire",
        "send",
        "felicia",
        "queued-subj",
        "queued-body",
        "--from",
        "felix",
        "--json",
    ]);
    let send_out = send_cmd.output().unwrap();
    assert!(
        send_out.status.success(),
        "{}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let stderr_text = String::from_utf8_lossy(&send_out.stderr);
    assert!(
        stderr_text.contains("queued, the daemon will deliver"),
        "expected queue notice on stderr, got: {stderr_text}"
    );
    let sent_json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(sent_json["receipts"][0]["status"], "pending");
    assert_eq!(sent_json["receipts"][0]["attempts"], 0);
    assert!(
        listener.accept().is_err(),
        "CLI send without --no-daemon must not dispatch in-process"
    );

    // 2. Start the daemon at `sock`: it drains the queued message and delivers it to `felicia`!
    let store = std::sync::Arc::new(fl_store::open_store(&store_path).unwrap());
    let mut daemon = fl_wire::daemon::spawn_daemon(
        std::sync::Arc::clone(&store),
        fl_wire::daemon::DaemonConfig {
            node_id: "node-delayed".into(),
            host: "host-delayed".into(),
            socket_path: sock.clone(),
            routes_path: Some(env.routes_file.clone()),
            home_override: Some(env.root.clone()),
            listen_addr: None,
            peers: vec![],
            psk: vec![],
        },
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut delivered = None;
    while Instant::now() < deadline && delivered.is_none() {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut s = String::new();
            let _ = stream.read_to_string(&mut s);
            delivered = Some(s);
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let payload = delivered.expect("daemon must pick up and deliver queued message");
    assert!(payload.contains("queued-subj"));
    assert!(store.list_wire_awaiting_daemon().unwrap().is_empty());

    // 3. While the daemon is running at `sock`, a client pointing at the WRONG socket path
    //    (`wrong-client.sock`) writes to the shared store and the running daemon picks it up
    //    via the store-backed awaiting-daemon marker and delivers it!
    let wrong_sock = env.root.join("wrong-client.sock");
    let mut wrong_sock_cmd = env.fl();
    wrong_sock_cmd.env("FL_WIRE_SOCKET", &wrong_sock).args([
        "wire",
        "send",
        "felicia",
        "wrong-sock-subj",
        "wrong-sock-body",
        "--from",
        "felix",
        "--json",
    ]);
    let wrong_out = wrong_sock_cmd.output().unwrap();
    assert!(
        wrong_out.status.success(),
        "{}",
        String::from_utf8_lossy(&wrong_out.stderr)
    );
    let wrong_stderr = String::from_utf8_lossy(&wrong_out.stderr);
    assert!(
        wrong_stderr.contains("queued, the daemon will deliver"),
        "expected queue notice on stderr, got: {wrong_stderr}"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered_wrong_sock = None;
    while Instant::now() < deadline && delivered_wrong_sock.is_none() {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut s = String::new();
            let _ = stream.read_to_string(&mut s);
            delivered_wrong_sock = Some(s);
        } else {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    daemon.stop();
    let payload_2 = delivered_wrong_sock
        .expect("running daemon must pick up message from client with wrong socket path");
    assert!(payload_2.contains("wrong-sock-subj"));
    assert!(store.list_wire_awaiting_daemon().unwrap().is_empty());
}
