use super::*;
use serde_json::json;

#[test]
fn owner_native_menu_operates_only_on_a_qualified_pre_registration_launch() {
    let supported = fl_vendor_adapters::default_vendor_host_adapter_registry()
        .lookup("antigravity")
        .unwrap()
        .native_menu_cli_version()
        .unwrap();
    for version in [supported, "0.0.1"] {
        let f = Fixture::new();
        let root = f.root.path();
        // A script's /proc/exe points at its interpreter. Exercise the actual
        // native image version observer instead of injecting a version receipt.
        let binary = root.join("agy");
        let build = Command::new("rustc")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/host_lifecycle/fixtures/agy.rs"
            ))
            .arg("-o")
            .arg(&binary)
            .env("FIXTURE_AGY_VERSION", version)
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let mut command = f.command();
        command.env("FL_WIRE_AGY_BIN", &binary);
        let (_hub, url, agent) = f.owner_hub(command);
        let token = format!("Bearer {}", Fixture::OWNER_TOKEN);
        let get = |path: &str| {
            let mut reply = agent
                .get(format!("{url}{path}"))
                .header("Authorization", &token)
                .call()
                .unwrap();
            (
                reply.status().as_u16(),
                reply.body_mut().read_json::<Value>().unwrap(),
            )
        };
        let post = |path: &str, body: &Value| {
            let mut reply = agent
                .post(format!("{url}{path}"))
                .header("Authorization", &token)
                .send_json(body)
                .unwrap();
            (
                reply.status().as_u16(),
                reply.body_mut().read_json::<Value>().unwrap(),
            )
        };
        let (code, launch) = post(
            "/api/v1/sessions/spin-up",
            &json!({
                "persona":"ada", "project":"FerroLoop", "role":"assistant",
                "vendor":"antigravity", "cwd":root, "hosted":true,
            }),
        );
        assert_eq!(code, 200, "{launch}");
        assert_eq!(launch["runtime_spawned"], true, "{launch}");
        let generation = launch["hydration_generation"].as_str().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let record = loop {
            let (status, body) = get("/api/v1/hosted-sessions");
            assert_eq!(status, 200, "{body}");
            let record = &body["sessions"][0];
            if !record["vendor_versions"].is_null() {
                break record.clone();
            }
            assert!(Instant::now() < deadline, "no launch observation: {record}");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(record["vendor_versions"]["cli"], version, "{record}");
        assert_eq!(record["session_id"], "antigravity:ada");
        assert_eq!(record["hosted"], true);
        assert_eq!(record["status"], "running");
        assert_eq!(record["hydration_generation"], generation);
        assert!(record["vendor_session_id"].is_null());
        let stream = f.rpc().list_sessions().unwrap()[0].stream.clone();
        assert_eq!(
            stream.session.as_str(),
            record["host_session_id"].as_str().unwrap()
        );
        let snapshot = || f.rpc().capture_rendered_for_input(stream.clone()).unwrap();
        let (_, _, before) = snapshot();
        assert_eq!(before.input_seq, 0, "unexpected startup input");
        let path = "/api/v1/hosted-sessions/antigravity%3Aada/native-menu";
        let read = || get(&format!("{path}?generation={generation}"));
        let submit = |view: &Value| {
            post(
                path,
                &json!({
                    "view_id":view["view_id"], "generation":generation, "action":"confirm"
                }),
            )
        };
        let (status, first) = read();
        if version != supported {
            assert_eq!(status, 409, "{first}");
            assert!(
                first["error"]
                    .as_str()
                    .unwrap()
                    .contains("supported CLI version")
            );
            // An otherwise valid request must hit the same version check
            // before attempting to consume a view or contact the Host.
            assert_eq!(
                submit(&json!({"view_id": uuid::Uuid::now_v7()})),
                (409, first)
            );
            assert_eq!(snapshot().2.input_seq, before.input_seq);
            continue;
        }
        assert_eq!(status, 200, "{first}");
        assert_eq!(first["session_id"], record["session_id"]);
        assert_eq!(first["generation"], generation);
        assert!(
            first["contents"]
                .as_str()
                .unwrap()
                .contains("Waiting for a menu choice")
        );
        assert!(first["cursor_row"].as_u64().unwrap() < first["rows"].as_u64().unwrap());
        assert!(first["cursor_col"].as_u64().unwrap() < first["cols"].as_u64().unwrap());
        assert!((1..=30_000).contains(&first["expires_in_ms"].as_u64().unwrap()));
        assert_eq!(first["actions"], json!(["up", "down", "confirm", "cancel"]));
        let (status, fresh) = read();
        assert_eq!(status, 200, "{fresh}");
        assert_ne!(fresh["view_id"], first["view_id"]);
        assert_eq!(submit(&first).0, 409);
        assert_eq!(snapshot().2.input_seq, before.input_seq);
        let (status, reply) = submit(&fresh);
        assert_eq!(status, 200, "{reply}");
        assert_eq!(reply["session_id"], record["session_id"]);
        assert_eq!(reply["generation"], generation);
        assert_eq!(reply["outcome"], "written");
        assert_eq!(submit(&fresh).0, 409);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let (screen, _, after) = snapshot();
            assert_eq!(after.input_seq, before.input_seq + 1);
            if screen.contents.contains("Received Enter") {
                break;
            }
            assert!(Instant::now() < deadline, "{}", screen.contents);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
