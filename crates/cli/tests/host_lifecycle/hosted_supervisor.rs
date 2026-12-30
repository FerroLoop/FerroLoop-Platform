use super::*;

#[test]
#[cfg(target_os = "linux")]
fn shared_codex_supervisor_reconcile_child() {
    use fl_hub::lifecycle::{HostRuntime, LifecycleEnv};

    let Some(root) = std::env::var_os("FL_FIXTURE_CODEX_RECONCILE_ROOT") else {
        return;
    };
    let root = std::path::Path::new(&root);
    fl_hub::lifecycle::set_global_vendor_host_adapters(
        fl_vendor_adapters::default_vendor_host_adapter_registry(),
    );
    let store = fl_store::open_store(&root.join("fl.fls")).unwrap();
    let mut lifecycle = LifecycleEnv::new(Some(root));
    lifecycle.runtime = &HostRuntime;
    fl_hub::lifecycle::reconcile_and_respawn_hosted_sessions(&store, &lifecycle).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn shared_codex_supervisor_confirms_initial_and_recovery_launches() {
    use fl_hub::lifecycle::HydrationStatus;
    use std::path::Path;

    const THREADS: [&str; 4] = [
        "01955f90-04c5-7a13-8bc2-a117218804a1",
        "01955f90-04c5-7a13-8bc2-a117218804a2",
        "01955f90-04c5-7a13-8bc2-a117218804a3",
        "01955f90-04c5-7a13-8bc2-a117218804a4",
    ];
    let host = std::env::var_os("FL_FIXTURE_BASELINE_HOST").map(std::path::PathBuf::from);
    let f = std::sync::Arc::new(Fixture::with_host(
        host.as_deref()
            .unwrap_or(Path::new(env!("CARGO_BIN_EXE_fl"))),
    ));
    let root = f.root.path();
    std::fs::create_dir(root.join(".git")).unwrap();
    let config = root.join("codex-home");
    let routes = root.join(".cache/agent-bus/routes.json");
    // This installation is available on the caller PATH only. The Host daemon and
    // the conventional HOME installation do not have it.
    let bin_dir = root.join("caller-bin");
    std::fs::create_dir(&bin_dir).unwrap();
    let bin = bin_dir.join("codex");
    let caller_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    let argv = root.join("argv");
    std::fs::write(
        &bin,
        format!(
            "#!/bin/sh\nprintf '%s\\0' \"$@\" > '{}'\nexec /bin/cat\n",
            argv.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        format!(
            "[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
            root.display()
        ),
    )
    .unwrap();
    let socket = config.join(fl_vendor_adapters::codex::CODEX_CONTROL_SOCKET_REL);
    let host_instance = |f: &Fixture| {
        let response = f
            .rpc()
            .extension_request(fl_host_proto::ExtensionRequest::Capabilities)
            .unwrap();
        let fl_host_proto::ExtensionResponse::Capabilities { host, .. } = response else {
            panic!("private Host did not report its instance")
        };
        host
    };
    let admitted_instance = host_instance(&f);
    let private_host = std::sync::Arc::downgrade(&f);
    let app_server = mock_codex_app_server(&socket, root.to_path_buf(), &THREADS, move |thread| {
        if thread == THREADS[3] {
            private_host
                .upgrade()
                .unwrap()
                .replace_daemon(Path::new(env!("CARGO_BIN_EXE_fl")));
        }
    });
    let command = || {
        let mut cmd = f.command();
        cmd.env("PATH", &caller_path)
            .env("CODEX_HOME", &config)
            .env("FL_WIRE_ROUTES", &routes);
        cmd
    };
    let run = |cmd: &mut Command| {
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{cmd:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    const OUTGOING: &str = "01955f90-04c5-7a13-8bc2-a11721880abc";
    // An external supervisor already has a conversation and a deliberate Wire destination.
    {
        use fl_core::AgentRegistry;
        use fl_core::agent::{AgentRole, RegisterAgentArgs};
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        db.register_agent(RegisterAgentArgs {
            display_name: "Ada".into(),
            email: None,
            project: "FerroLoop".into(),
            role: AgentRole::Lead,
            extra_areas: vec![],
            create_area: true,
            replace: false,
            at: fl_core::At::from_unix_millis(1),
            by: "owner".into(),
        })
        .unwrap();
    }
    let mut initial = fl_wire::identity::RouteTable::default();
    initial.upsert_explicit(
        "ada",
        fl_wire::identity::VendorRoute::codex(OUTGOING.into(), Some(root.into())),
        fl_core::At::from_unix_millis(1),
    );
    initial.save(Some(&routes)).unwrap();
    let request = serde_json::json!({
        "persona": "ada",
        "project": "FerroLoop",
        "role": "lead",
        "vendor": "codex",
        "permission_preset": "workspace",
        "model":"gpt-6.2-sol",
        "thinking_level":"high",
        "cwd": root
    });
    let mut launch = f.owner_spin_up_with_status(command(), request.clone(), 200, Some("ada"));
    let mut non_hosted = request.clone();
    non_hosted["hosted"] = false.into();
    f.owner_spin_up_with_status(command(), non_hosted, 409, Some("ada"));
    {
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let pending = fl_hub::lifecycle::find_hosted_session(&db, &["codex:ada"])
            .unwrap()
            .unwrap();
        assert!(pending.supervisor_transfer && pending.hosted);
        assert_eq!(pending.hydration_status, HydrationStatus::Unconfirmed);
        assert_eq!(
            pending.hydration_generation.as_deref(),
            launch["hydration_generation"].as_str()
        );
        assert_eq!(
            fl_wire::identity::RouteTable::load(Some(&routes)).get("ada"),
            initial.get("ada")
        );
    }
    let mut previous_generation = String::new();
    for (index, thread) in THREADS[..2].iter().enumerate() {
        let generation = launch["hydration_generation"].as_str().unwrap();
        assert_ne!(generation, previous_generation);
        previous_generation = generation.to_string();
        let deadline = Instant::now() + Duration::from_secs(6);
        let startup_prompt = loop {
            let args = std::fs::read_to_string(&argv).unwrap_or_default();
            let args: Vec<_> = args
                .strip_suffix('\0')
                .unwrap_or_default()
                .split('\0')
                .collect();
            if let [.., "resume", native_id, prompt] = args.as_slice()
                && native_id == thread
            {
                assert!(args.windows(2).any(|args| args == ["--remote", "unix://"]));
                assert!(
                    args.windows(2)
                        .any(|args| args == ["--model", "gpt-6.2-sol"])
                );
                assert!(
                    args.windows(2)
                        .any(|args| args == ["-c", r#"model_reasoning_effort="high""#])
                );
                assert!(!prompt.is_empty());
                break (*prompt).to_string();
            }
            assert!(
                Instant::now() < deadline,
                "expected native resume, found {args:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(f.running("Ada.codex"));
        let socket_path = root.join("fl-wire.sock");
        let register = |thread: &str| {
            let mut cmd = command();
            cmd.env("CODEX_THREAD_ID", thread)
                .env("AGENT_PERSONA", "ada")
                .env("AGENT_HYDRATION_GENERATION", generation)
                .args([
                    "wire",
                    "register",
                    "Ada",
                    "--project",
                    "FerroLoop",
                    "--role",
                    "lead",
                    "--replace",
                    "--json",
                ]);
            cmd
        };
        let before = std::fs::read(&routes).ok();
        if index == 0 {
            assert_eq!(
                fl_wire::identity::RouteTable::load(Some(&routes))
                    .get("ada")
                    .unwrap()
                    .route
                    .session_identity(),
                Some(("codex", OUTGOING))
            );
        }
        struct PrivateWire(Child);
        impl Drop for PrivateWire {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let _wire = (index == 1).then(|| {
            let mut child = PrivateWire(
                command()
                    .args(["wire", "daemon", "--socket"])
                    .arg(&socket_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !socket_path.exists() {
                assert!(
                    Instant::now() < deadline && child.0.try_wait().unwrap().is_none(),
                    "private Wire did not start"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            child
        });
        let wrong_thread = register(THREADS[1 - index]).output().unwrap();
        if index == 0 {
            assert!(!wrong_thread.status.success());
        } else if wrong_thread.status.success() {
            // The previously bound thread may query its unchanged assignment. It cannot
            // publish a route or confirm the new launch generation.
            let result: Value = serde_json::from_slice(&wrong_thread.stdout).unwrap();
            assert_eq!(result["hydration_ack"], "not_written");
        }
        assert_eq!(std::fs::read(&routes).ok(), before);
        // A fresh unrelated process can copy the public native ID and generation.
        // This may establish the canonical destination, but cannot release the startup hold.
        let store = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let receipt = run(&mut register(thread));
        assert_eq!(receipt["hydration_ack"], "not_written");
        let owned_route = std::fs::read(&routes).unwrap();
        let outgoing = command()
            .env("CODEX_THREAD_ID", OUTGOING)
            .env("AGENT_PERSONA", "ada")
            .args(["wire", "read", "--json"])
            .output()
            .unwrap();
        assert!(
            outgoing.status.success(),
            "{}",
            String::from_utf8_lossy(&outgoing.stderr)
        );
        assert_eq!(
            std::fs::read(&routes).unwrap(),
            owned_route,
            "outgoing ordinary activity must preserve the hosted route"
        );
        let session = || {
            fl_hub::lifecycle::find_hosted_session(&store, &["codex:ada"])
                .unwrap()
                .unwrap()
        };
        let reconcile = || {
            let output = Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env("HOME", root)
                .env("PATH", &caller_path)
                .env("XDG_RUNTIME_DIR", root)
                .env("FL_HOST_SOCK", f.endpoint.socket_path())
                .env("FL_WIRE_ROUTES", &routes)
                .env("FL_FIXTURE_CODEX_RECONCILE_ROOT", root)
                .args([
                    "--exact",
                    "hosted_supervisor::shared_codex_supervisor_reconcile_child",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };
        reconcile();
        assert_eq!(session().hydration_status, HydrationStatus::Unconfirmed);
        let correct_command = format!(
            "/bin/bash -lc 'AGENT_PERSONA=ada AGENT_HYDRATION_GENERATION={generation} fl wire register Ada --project FerroLoop --role lead --replace'"
        );
        let current_item = serde_json::json!({
            "type": "commandExecution", "source": "unifiedExecStartup", "status": "completed",
            "exitCode": 0, "cwd": root, "command": correct_command,
        });
        let mut untrusted_item = current_item.clone();
        untrusted_item["source"] = serde_json::json!("userShell");
        let mut stale_item = current_item.clone();
        stale_item["command"] = serde_json::json!(correct_command.replace(generation, "stale"));
        let mut failed_item = current_item.clone();
        failed_item["exitCode"] = serde_json::json!(1);
        let mut wrong_directory = current_item.clone();
        wrong_directory["cwd"] = serde_json::json!(root.join("unrelated"));
        let mut interaction = current_item.clone();
        interaction["source"] = serde_json::json!("unifiedExecInteraction");
        let user_message = |text: &str| serde_json::json!({"type": "userMessage", "content":[{"type":"text","text":text}]});
        let startup_message = user_message(&startup_prompt);
        let other_message = user_message("ordinary later task");
        app_server.set_turns(
            thread,
            vec![vec![
                startup_message.clone(),
                untrusted_item,
                interaction,
                stale_item,
                failed_item,
                wrong_directory,
                serde_json::json!({"type": "agentMessage", "text": correct_command}),
            ]],
        );
        let queries_before = app_server.startup_queries();
        reconcile();
        assert_eq!(
            app_server.startup_queries(),
            queries_before + 1,
            "a negative observation must end after one first-turn query"
        );
        assert_eq!(session().hydration_status, HydrationStatus::Unconfirmed);
        app_server.set_turns(
            thread,
            vec![
                vec![startup_message.clone()],
                vec![other_message.clone(), current_item.clone()],
            ],
        );
        reconcile();
        assert_eq!(session().hydration_status, HydrationStatus::Unconfirmed);
        app_server.set_turns(
            thread,
            vec![vec![other_message.clone(), current_item.clone()]],
        );
        reconcile();
        assert_eq!(session().hydration_status, HydrationStatus::Unconfirmed);
        // A steer within the startup turn does not establish launch-only provenance.
        app_server.set_turns(
            thread,
            vec![vec![
                startup_message.clone(),
                other_message.clone(),
                current_item.clone(),
            ]],
        );
        reconcile();
        assert_eq!(session().hydration_status, HydrationStatus::Unconfirmed);
        // A later unrelated turn may complete before the next Hub sweep.
        app_server.set_turns(
            thread,
            vec![vec![startup_message, current_item], vec![other_message]],
        );
        reconcile();
        assert_eq!(session().hydration_status, HydrationStatus::Confirmed);
        let session = session();
        let table = fl_wire::identity::RouteTable::load(Some(&routes));
        assert_eq!(
            table.get("ada").unwrap().route.session_identity(),
            Some(("codex", *thread))
        );
        assert!(
            session
                .cwd
                .as_deref()
                .is_some_and(|cwd| Path::new(cwd) == root)
        );
        drop(store);
        if index == 0 {
            // The preceding release kept the exact launch proof without a teardown allocation.
            // Trying to reuse it must leave the original record and its legacy teardown intact.
            let (current_state, legacy_record) = {
                let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
                let current =
                    fl_hub::lifecycle::load_hosted_respawn_state(&db, "codex:ada").unwrap();
                let mut old = current.clone();
                old.transfer = None;
                fl_hub::lifecycle::save_hosted_respawn_state(&db, "codex:ada", &old, "fixture")
                    .unwrap();
                let mut legacy = session.clone();
                legacy.supervisor_transfer = false;
                fl_hub::lifecycle::persist_hosted_session(&db, &legacy, "fixture").unwrap();
                (current, legacy)
            };
            f.owner_spin_up_with_status(command(), request.clone(), 409, Some("ada"));
            {
                let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
                let saved = fl_hub::lifecycle::find_hosted_session(&db, &["codex:ada"])
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    serde_json::to_value(saved).unwrap(),
                    serde_json::to_value(legacy_record).unwrap()
                );
                fl_hub::lifecycle::persist_hosted_session(&db, &session, "fixture").unwrap();
                fl_hub::lifecycle::save_hosted_respawn_state(
                    &db,
                    "codex:ada",
                    &current_state,
                    "fixture",
                )
                .unwrap();
            }
            let reused = f.owner_spin_up_with_status(command(), request.clone(), 200, Some("ada"));
            assert_eq!(reused["hydration_generation"], generation);
            assert_eq!(reused["hydration_status"], "confirmed");
            assert_eq!(reused["runtime_spawned"], false);
            // Restart a hosted child through the normal lifecycle entry point. The fallback
            // launch gets a new generation and an independently allocated app-server thread.
            let mut host = f.rpc();
            let stream = host.list_sessions().unwrap().remove(0).stream;
            let grant = host.claim_controller(stream.clone()).unwrap();
            host.kill_session(stream.clone(), grant.lease).unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            while host.list_sessions().unwrap().iter().any(|summary| {
                summary.stream == stream && !matches!(summary.state, ChildState::CleanupComplete(_))
            }) {
                assert!(Instant::now() < deadline, "first hosted child did not stop");
                std::thread::sleep(Duration::from_millis(10));
            }
            let installed = std::fs::read(&routes).unwrap();
            // The old route remains usable, while a stopped stream cannot restamp it
            // as a successful new launch.
            let stale = register(thread).output().unwrap();
            if stale.status.success() {
                let response: Value = serde_json::from_slice(&stale.stdout).unwrap();
                assert_eq!(response["hydration_ack"], "not_written");
            }
            assert_eq!(std::fs::read(&routes).unwrap(), installed);
            let restarted =
                run(command().args(["agent", "restart", "codex:ada", "--by", "owner", "--json"]));
            launch = restarted;
        }
    }
    // Model rollback while the external conversation is still the installed route.
    initial.save(Some(&routes)).unwrap();
    let prepared = f.owner_lifecycle(
        command(),
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"prepare"}),
        200,
        Some("ada"),
    );
    assert_eq!(prepared["handshake_dispatched"], false);
    let mut offline = command();
    offline.env("FL_HOST_SOCK", root.join("offline.sock"));
    let refused = f.owner_lifecycle(
        offline,
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"teardown"}),
        409,
        Some("ada"),
    );
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("verify cleanup"),
        "{refused}"
    );
    {
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let pending = fl_hub::lifecycle::find_hosted_session(&db, &["codex:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(pending.status, "decommissioning");
        assert_eq!(
            pending.hydration_generation.as_deref(),
            Some(previous_generation.as_str())
        );
        assert!(
            fl_hub::lifecycle::load_hosted_respawn_state(&db, "codex:ada")
                .unwrap()
                .transfer
                .is_some()
        );
    }
    assert!(f.running("Ada.codex"));
    let unrelated_host = Fixture::new();
    let mut wrong_host = command();
    wrong_host.env("FL_HOST_SOCK", unrelated_host.endpoint.socket_path());
    f.owner_lifecycle(
        wrong_host,
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"teardown"}),
        409,
        Some("ada"),
    );
    assert!(f.running("Ada.codex"));
    let stop_current = || {
        let mut host = f.rpc();
        let stream = host
            .list_sessions()
            .unwrap()
            .into_iter()
            .find(|s| matches!(s.state, ChildState::Running(_)))
            .unwrap()
            .stream;
        let grant = host.claim_controller(stream.clone()).unwrap();
        host.kill_session(stream.clone(), grant.lease).unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while host
            .list_sessions()
            .unwrap()
            .iter()
            .any(|s| s.stream == stream && !matches!(s.state, ChildState::CleanupComplete(_)))
        {
            assert!(
                Instant::now() < deadline,
                "private Host cleanup did not complete"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    stop_current();
    // Even the same logical owner on the original Host can have a newer epoch.
    f.raw_spawn("Ada.codex", Some("codex:ada"));
    // A stop receipt for the predecessor cannot authorize cleanup while
    // its successor occupies the slot, even on a second attempt.
    for _ in 0..2 {
        let response = f.owner_lifecycle(
            command(),
            "/api/v1/sessions/codex%3Aada/decommission",
            serde_json::json!({"mode":"teardown"}),
            409,
            Some("ada"),
        );
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("verify cleanup")
        );
        assert!(f.running("Ada.codex"), "replacement epoch must stay up");
        assert_eq!(
            fl_wire::identity::RouteTable::load(Some(&routes)).get("ada"),
            initial.get("ada")
        );
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let record = fl_hub::lifecycle::find_hosted_session(&db, &["codex:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(record.status, "decommissioning");
        assert!(
            fl_hub::lifecycle::load_hosted_respawn_state(&db, "codex:ada")
                .unwrap()
                .transfer
                .is_some()
        );
    }
    stop_current();
    for _ in 0..2 {
        let response = f.owner_lifecycle(
            command(),
            "/api/v1/sessions/codex%3Aada/decommission",
            serde_json::json!({"mode":"teardown"}),
            200,
            Some("ada"),
        );
        assert_eq!(response["status"], "decommissioned");
        assert_eq!(response["unregistered"], false);
        use fl_core::AgentRegistry;
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        assert_eq!(
            db.agent_by_name("ada").unwrap().unwrap().status,
            fl_core::agent::AgentStatus::Active
        );
    }
    assert_eq!(
        fl_wire::identity::RouteTable::load(Some(&routes))
            .get("ada")
            .unwrap()
            .route
            .session_identity(),
        Some(("codex", OUTGOING))
    );
    // The same external seat can retry. A pending replacement restores its parked route,
    // even when ordinary recovery has already cleared its transient launch evidence.
    let retry = f.owner_spin_up_with_status(command(), request.clone(), 200, Some("ada"));
    let generation = retry["hydration_generation"].as_str().unwrap();
    assert_ne!(generation, previous_generation);
    let receipt = run(command()
        .env("CODEX_THREAD_ID", THREADS[2])
        .env("AGENT_PERSONA", "ada")
        .env("AGENT_HYDRATION_GENERATION", generation)
        .args([
            "wire",
            "register",
            "Ada",
            "--project",
            "FerroLoop",
            "--role",
            "lead",
            "--replace",
            "--json",
        ]));
    assert_eq!(receipt["hydration_ack"], "not_written");
    {
        let store = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let mut state = fl_hub::lifecycle::load_hosted_respawn_state(&store, "codex:ada").unwrap();
        state.exit_evidence = Default::default();
        fl_hub::lifecycle::save_hosted_respawn_state(&store, "codex:ada", &state, "fixture")
            .unwrap();
    }
    let result = f.owner_lifecycle(
        command(),
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"teardown"}),
        200,
        Some("ada"),
    );
    assert_eq!(result["unregistered"], false);
    assert_eq!(
        fl_wire::identity::RouteTable::load(Some(&routes)).get("ada"),
        initial.get("ada")
    );
    // Restart the private Host after the thread is allocated and before spawn.
    let refused = f.owner_spin_up_with_status(command(), request, 409, Some("ada"));
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("reserved Host slot"),
        "{refused}"
    );
    assert_ne!(admitted_instance, host_instance(&f));
    assert!(
        f.rpc().list_sessions().unwrap().is_empty(),
        "replacement Host received a spawn"
    );
    {
        use fl_core::AgentRegistry;
        let db = fl_store::open_store(&root.join("fl.fls")).unwrap();
        let record = fl_hub::lifecycle::find_hosted_session(&db, &["codex:ada"])
            .unwrap()
            .unwrap();
        assert_eq!(record.vendor_session_id.as_deref(), Some(THREADS[3]));
        assert!(!record.runtime_spawned);
        assert_eq!(
            record.stop_reason.as_deref(),
            Some(fl_hub::lifecycle::STOP_REASON_PREREQUISITE_UNAVAILABLE)
        );
        let state = fl_hub::lifecycle::load_hosted_respawn_state(&db, "codex:ada").unwrap();
        assert!(state.respawn_timestamps_ms.is_empty() && state.next_allowed_at_ms.is_some());
        assert_eq!(
            db.agent_by_name("ada").unwrap().unwrap().status,
            fl_core::agent::AgentStatus::Active
        );
    }
    // No spawn was sent to the old Host. Cleanup can release the reserved
    // thread on a new Host only after proving its slot is vacant.
    f.raw_spawn("Ada.codex", Some("codex:ada"));
    let refused = f.owner_lifecycle(
        command(),
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"teardown"}),
        409,
        Some("ada"),
    );
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("verify cleanup")
    );
    assert!(f.running("Ada.codex"));
    assert_eq!(
        fl_wire::identity::RouteTable::load(Some(&routes)).get("ada"),
        initial.get("ada")
    );
    stop_current();
    let result = f.owner_lifecycle(
        command(),
        "/api/v1/sessions/codex%3Aada/decommission",
        serde_json::json!({"mode":"teardown"}),
        200,
        Some("ada"),
    );
    assert_eq!(result["unregistered"], false);
    assert_eq!(
        fl_wire::identity::RouteTable::load(Some(&routes)).get("ada"),
        initial.get("ada")
    );
    assert_eq!(
        app_server.finish(),
        [
            serde_json::json!({"threadId":THREADS[1]}),
            serde_json::json!({"threadId":THREADS[2]}),
            serde_json::json!({"threadId":THREADS[3]})
        ]
    );
}

struct MockCodexAppServer {
    #[cfg(target_os = "linux")]
    turns: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<Value>>>>,
    #[cfg(target_os = "linux")]
    startup_queries: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: std::thread::JoinHandle<Vec<Value>>,
}

impl MockCodexAppServer {
    #[cfg(target_os = "linux")]
    fn startup_queries(&self) -> usize {
        self.startup_queries
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(target_os = "linux")]
    fn set_turns(&self, thread: &str, turns: Vec<Vec<Value>>) {
        let turns = turns.into_iter().enumerate().map(|(id, items)| {
            serde_json::json!({"id":format!("turn-{id}"), "itemsView":"full", "items":items})
        }).collect();
        self.turns.lock().unwrap().insert(thread.into(), turns);
    }

    fn finish(self) -> Vec<Value> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.worker.join().unwrap()
    }
}

fn mock_codex_app_server(
    socket: &std::path::Path,
    project_directory: std::path::PathBuf,
    threads: &'static [&'static str],
    on_provision: impl Fn(&str) + Send + 'static,
) -> MockCodexAppServer {
    use base64::Engine;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let turns = Arc::new(Mutex::new(BTreeMap::<String, Vec<Value>>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "linux")]
    let startup_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    #[cfg(target_os = "linux")]
    let observed_queries = Arc::clone(&startup_queries);
    let observed_turns = Arc::clone(&turns);
    let stop_worker = Arc::clone(&stop);
    let worker = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut pending = threads.iter().copied().peekable();
        let mut archives = Vec::new();
        while !stop_worker.load(Ordering::Relaxed) {
            let mut socket = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "missing provider session allocation"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(error) => panic!("app-server listener: {error}"),
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut input = BufReader::new(socket.try_clone().unwrap());
            let mut key = None;
            loop {
                let mut line = String::new();
                if input.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((header, value)) = line.split_once(':')
                    && header.eq_ignore_ascii_case("sec-websocket-key")
                {
                    key = Some(format!(
                        "{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
                        value.trim()
                    ));
                }
            }
            let Some(key) = key else { continue }; // Launch prerequisite checks connect only.
            let hash =
                ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(hash);
            if write!(socket, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").is_err() {
                continue;
            }
            let mut allocation = None;
            let mut named = false;
            let mut experimental = false;
            loop {
                let mut header = [0; 2];
                if input.read_exact(&mut header).is_err() || header[0] == 0x88 {
                    break;
                }
                assert_eq!(header[0], 0x81);
                let mut len = usize::from(header[1] & 127);
                if len == 126 {
                    let mut extended = [0; 2];
                    input.read_exact(&mut extended).unwrap();
                    len = usize::from(u16::from_be_bytes(extended));
                }
                assert!(len < 4096);
                let mut mask = [0; 4];
                input.read_exact(&mut mask).unwrap();
                let mut bytes = vec![0; len];
                input.read_exact(&mut bytes).unwrap();
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte ^= mask[i % mask.len()];
                }
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "initialize" => {
                        experimental = request["params"]["capabilities"]["experimentalApi"] == true;
                        serde_json::json!({"userAgent":"codex/0.0.0"})
                    }
                    "initialized" => continue,
                    "configRequirements/read" => serde_json::json!({"requirements":null}),
                    "thread/start" => {
                        assert!(experimental);
                        assert!(allocation.is_none());
                        let params = &request["params"];
                        let cwd = params["cwd"].as_str().unwrap();
                        assert_eq!(std::path::Path::new(cwd), project_directory);
                        assert_eq!(params["historyMode"], "paginated");
                        assert_eq!(params["model"], "gpt-6.2-sol");
                        assert_eq!(params["config"]["model_reasoning_effort"], "high");
                        assert_eq!(params["config"]["web_search"], "live");
                        assert_eq!(
                            params["config"]["sandbox_workspace_write.network_access"],
                            true
                        );
                        assert_eq!(params["approvalPolicy"], "on-request");
                        assert_eq!(params["approvalsReviewer"], "auto_review");
                        assert_eq!(params["sandbox"], "workspace-write");
                        let response = serde_json::json!({
                            "model": params["model"],
                            "cwd": cwd,
                            "approvalPolicy": params["approvalPolicy"],
                            "approvalsReviewer": params["approvalsReviewer"],
                            "sandbox": {"type": "workspaceWrite", "networkAccess": true},
                            "thread": {"id": pending.peek().unwrap(), "historyMode": "paginated", "cwd": cwd},
                        });
                        allocation = Some(response.clone());
                        response
                    }
                    "thread/name/set" => {
                        assert!(allocation.is_some());
                        assert!(!named);
                        assert_eq!(request["params"]["threadId"], *pending.peek().unwrap());
                        assert_eq!(request["params"]["name"], "ada");
                        on_provision(pending.peek().unwrap());
                        named = true;
                        serde_json::json!({})
                    }
                    "thread/resume" => {
                        assert!(named);
                        assert_eq!(
                            request["params"],
                            serde_json::json!({"threadId": pending.peek().unwrap()})
                        );
                        allocation.take().unwrap()
                    }
                    "thread/read" => {
                        let thread = request["params"]["threadId"].as_str().unwrap();
                        assert!(threads.contains(&thread));
                        assert_eq!(request["params"]["includeTurns"], false);
                        serde_json::json!({"thread":{"id":thread, "historyMode":"paginated"}})
                    }
                    "thread/turns/list" => {
                        #[cfg(target_os = "linux")]
                        observed_queries.fetch_add(1, Ordering::Relaxed);
                        assert!(experimental);
                        let thread = request["params"]["threadId"].as_str().unwrap();
                        assert!(threads.contains(&thread));
                        assert_eq!(request["params"]["itemsView"], "full");
                        assert_eq!(request["params"]["sortDirection"], "asc");
                        assert_eq!(request["params"]["limit"], 1);
                        let data: Vec<_> = observed_turns
                            .lock()
                            .unwrap()
                            .get(thread)
                            .into_iter()
                            .flatten()
                            .take(1)
                            .cloned()
                            .collect();
                        serde_json::json!({"data":data})
                    }
                    "thread/archive" => {
                        archives.push(request["params"].clone());
                        serde_json::json!({})
                    }
                    method => panic!("unexpected hosted app-server method: {method}"),
                };
                let response =
                    serde_json::to_vec(&serde_json::json!({"id":request["id"], "result":result}))
                        .unwrap();
                if response.len() < 126 {
                    socket.write_all(&[0x81, response.len() as u8]).unwrap();
                } else {
                    socket.write_all(&[0x81, 126]).unwrap();
                    socket
                        .write_all(&(response.len() as u16).to_be_bytes())
                        .unwrap();
                }
                socket.write_all(&response).unwrap();
                if request["method"] == "thread/resume" {
                    pending.next();
                    break;
                }
            }
        }
        assert!(
            pending.next().is_none(),
            "each expected launch must allocate a native thread"
        );
        archives
    });
    MockCodexAppServer {
        #[cfg(target_os = "linux")]
        turns,
        #[cfg(target_os = "linux")]
        startup_queries,
        stop,
        worker,
    }
}
