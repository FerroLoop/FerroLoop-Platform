#[path = "common/registry.rs"]
mod registry;

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fl_hub::HubWsClient;
use serde_json::{Value, json};
use tempfile::TempDir;

struct TestEnv {
    _tmp: TempDir,
    root: PathBuf,
    cfg_dir: PathBuf,
    data_dir: PathBuf,
    work_dir: PathBuf,
    store_path: PathBuf,
    owner_token_file: PathBuf,
    peer_token_file: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let cfg_dir = root.join("config");
        let data_dir = root.join("data");
        let work_dir = root.join("work");
        let store_path = data_dir.join("fl").join("fl.redb");
        let owner_token_file = root.join("owner.token");
        let peer_token_file = root.join("peer.token");

        fs::create_dir_all(cfg_dir.join("fl")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(work_dir.join(".agents")).unwrap();
        fs::write(&peer_token_file, "peer-wire-secret-token\n").unwrap();

        Self {
            _tmp: tmp,
            root,
            cfg_dir,
            data_dir,
            work_dir,
            store_path,
            owner_token_file,
            peer_token_file,
        }
    }

    fn write_config(&self) {
        let cfg_toml = format!(
            "[state]\nstore = \"{store}\"\n\n\
             [wire]\ntoken_file = \"{peer_tok}\"\n\n\
             [hub]\nlisten = \"127.0.0.1:8420\"\nowner_token_file = \"{owner_tok}\"\ntrust_tailscale_headers = true\n\n\
             [[project]]\nname = \"ferroloop\"\nroot = \"{work}\"\nstore = \"{store}\"\n",
            store = self.store_path.display(),
            peer_tok = self.peer_token_file.display(),
            owner_tok = self.owner_token_file.display(),
            work = self.work_dir.display(),
        );
        fs::write(self.cfg_dir.join("fl/config.toml"), cfg_toml).unwrap();
    }

    fn fl_in(&self, dir: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fl"));
        c.current_dir(dir)
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("XDG_CACHE_HOME", &self.root)
            .env("XDG_CONFIG_HOME", &self.cfg_dir)
            .env("XDG_DATA_HOME", &self.data_dir)
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env_remove("FL_DB")
            .env_remove("FL_HUB_OWNER_TOKEN")
            .env_remove("FL_WIRE_TOKEN")
            .env_remove("AGENT_PERSONA")
            .env_remove("AGENT_NAME")
            .env_remove("FL_HOSTED_ID")
            .env_remove("AGENT_HYDRATION_GENERATION")
            .env_remove("CLAUDE_CODE_MESSAGING_SOCKET")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env_remove("ANTIGRAVITY_AGENT")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("MUSE_SESSION_ID")
            .env_remove("GROK_SESSION_ID")
            .env_remove("GROK_HOOK_EVENT");
        c
    }

    fn fl(&self) -> Command {
        self.fl_in(&self.work_dir)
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

struct RunningHubGuard {
    child: Child,
}

impl Drop for RunningHubGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn arch_scan_walk_respects_monorepo_component_boundaries() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::write(root.join("Cargo.toml"), include_str!("../../../Cargo.toml")).unwrap();

    let included = [
        "crates/core/Cargo.toml",
        "components/FerroHost/Cargo.toml",
        "components/FerroHost/host/Cargo.toml",
        "components/FerroHost/proto/Cargo.toml",
        "components/FerroHost/contracts/Cargo.toml",
        "components/FerroHost/build/stamp.rs",
    ];
    let excluded = [
        "submodules/FerroState/Cargo.toml",
        "submodules/FerroHost/host/Cargo.toml",
        "components/FerroHost/.git",
        "components/FerroDeck/Cargo.toml",
        "components/FerroGate/Cargo.toml",
        "components/FerroState/Cargo.toml",
        "components/FerroStore/Cargo.toml",
        "components/FerroTrack/Cargo.toml",
        "components/FerroWire/Cargo.toml",
    ];
    for path in included.into_iter().chain(excluded) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    let discovered: BTreeSet<_> = fl_hub::discovery::arch_scan_walk(root)
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.path().strip_prefix(root).unwrap().to_path_buf())
        .collect();
    let expected = included
        .into_iter()
        .chain(["Cargo.toml"])
        .map(PathBuf::from)
        .collect();
    assert_eq!(discovered, expected);
}

#[test]
fn fl_arch_init_show_check_and_likec4_export_end_to_end() {
    let env = TestEnv::new();
    env.write_config();

    // 1. Verify `fl arch check --json`, `fl arch show --json`, and `fl arch likec4`
    // pass on the FerroLoop repository's own `.fl/architecture.toml`.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let repo_check = run_json({
        let mut c = env.fl_in(repo_root);
        c.args(["arch", "check", "--json"]);
        c
    });
    assert_eq!(repo_check["system_id"], "ferroloop");
    assert_eq!(
        repo_check["passed"], true,
        "expected FerroLoop's .fl/architecture.toml to pass conformance check, got violations: {}",
        repo_check["violations"]
    );
    assert_eq!(repo_check["violations"].as_array().unwrap().len(), 0);

    let repo_show = run_json({
        let mut c = env.fl_in(repo_root);
        c.args(["arch", "show", "--json"]);
        c
    });
    assert_eq!(repo_show["system_id"], "ferroloop");
    assert!(repo_show["components"].as_array().unwrap().len() >= 9);

    let repo_c4_out = env
        .fl_in(repo_root)
        .args(["arch", "likec4"])
        .output()
        .unwrap();
    assert!(repo_c4_out.status.success());
    let repo_c4 = String::from_utf8_lossy(&repo_c4_out.stdout);
    assert!(repo_c4.contains("specification {"));
    assert!(repo_c4.contains("ferroloop = system 'FerroLoop'"));
    assert!(repo_c4.contains("fl_hub -> fl_core"));
    assert!(repo_c4.contains("view index of ferroloop"));

    // 2. Create a temporary multi-crate Cargo workspace in `env.work_dir` and test
    // `fl arch init`, `fl arch show`, `fl arch likec4 --output`, and `fl arch check`.
    fs::create_dir_all(env.work_dir.join("crates/alpha/src")).unwrap();
    fs::create_dir_all(env.work_dir.join("crates/beta/src")).unwrap();
    fs::write(
        env.work_dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/alpha\", \"crates/beta\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        env.work_dir.join("crates/alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        env.work_dir.join("crates/alpha/src/lib.rs"),
        "pub fn alpha_fn() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::write(
        env.work_dir.join("crates/beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nalpha = { path = \"../alpha\" }\n",
    )
    .unwrap();
    fs::write(
        env.work_dir.join("crates/beta/src/lib.rs"),
        "use alpha::alpha_fn;\npub fn beta_fn() -> u32 { alpha_fn() + 1 }\n",
    )
    .unwrap();

    let init_json = run_json({
        let mut c = env.fl();
        c.args(["arch", "init", "--json"]);
        c
    });
    assert!(env.work_dir.join(".fl/architecture.toml").is_file());
    assert_eq!(
        init_json["model"]["components"].as_array().unwrap().len(),
        2
    );
    assert_eq!(init_json["model"]["edges"].as_array().unwrap().len(), 1);

    let check_pass = run_json({
        let mut c = env.fl();
        c.args(["arch", "check", "--json"]);
        c
    });
    assert_eq!(check_pass["passed"], true);

    let c4_file = env.work_dir.join("landscape.c4");
    let c4_write = env
        .fl()
        .args(["arch", "likec4", "--output", c4_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(c4_write.status.success());
    let c4_contents = fs::read_to_string(&c4_file).unwrap();
    assert!(c4_contents.contains("beta -> alpha"));

    // 3. Introduce an undeclared dependency (`alpha -> beta`) and verify `fl arch check`
    // exits with code 1 and reports `undeclared_dependency`.
    fs::write(
        env.work_dir.join("crates/alpha/src/lib.rs"),
        "use beta::beta_fn;\npub fn alpha_fn() -> u32 { beta_fn() }\n",
    )
    .unwrap();

    let check_fail_out = env.fl().args(["arch", "check", "--json"]).output().unwrap();
    assert_eq!(
        check_fail_out.status.code(),
        Some(1),
        "expected exit code 1 on architecture violation"
    );
    let check_fail: Value = serde_json::from_slice(&check_fail_out.stdout).unwrap();
    assert_eq!(check_fail["passed"], false);
    let violations = check_fail["violations"].as_array().unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0]["kind"], "undeclared_dependency");
    assert_eq!(violations[0]["from_component"], "alpha");
    assert_eq!(violations[0]["to_component"], "beta");
}

#[test]
fn fl_arch_check_rejects_a_target_dev_alias_to_the_native_registry_facade() {
    let env = TestEnv::new();
    fs::write(
        env.work_dir.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*"]
resolver = "3"

[workspace.dependencies]
registry_facade = { package = "fl-vendor-adapters", path = "crates/facade" }
"#,
    )
    .unwrap();
    for (dir, package, dependencies) in [
        (
            "cli",
            "fl-cli",
            "[dependencies]\nregistry_facade = { package = \"fl-vendor-adapters\", path = \"../facade\" }\n",
        ),
        (
            "facade",
            "fl-vendor-adapters",
            "[dependencies]\nferrohost-adapter-registry = { path = \"../native\" }\n",
        ),
        ("native", "ferrohost-adapter-registry", ""),
        ("exec", "fl-exec", ""),
    ] {
        let package_dir = env.work_dir.join("crates").join(dir);
        fs::create_dir_all(package_dir.join("src")).unwrap();
        fs::write(
            package_dir.join("Cargo.toml"),
            format!(
                "[package]\nname = {package:?}\nversion = \"0.1.0\"\nedition = \"2024\"\n\n{dependencies}"
            ),
        )
        .unwrap();
        fs::write(package_dir.join("src/lib.rs"), "").unwrap();
    }

    let green_init = run_json({
        let mut cmd = env.fl();
        cmd.args(["arch", "init", "--json"]);
        cmd
    });
    assert_eq!(green_init["model"]["edges"].as_array().unwrap().len(), 2);
    let green = run_json({
        let mut cmd = env.fl();
        cmd.args(["arch", "check", "--json"]);
        cmd
    });
    assert_eq!(green["passed"], true);
    assert_eq!(green["violations"], json!([]));

    let exec_manifest = env.work_dir.join("crates/exec/Cargo.toml");
    let original = fs::read_to_string(&exec_manifest).unwrap();
    fs::write(
        exec_manifest,
        format!(
            "{original}[target.'cfg(unix)'.dev-dependencies]\nregistry_facade.workspace = true\n"
        ),
    )
    .unwrap();
    let init_with_alias = run_json({
        let mut cmd = env.fl();
        cmd.args(["arch", "init", "--force", "--json"]);
        cmd
    });
    assert_eq!(init_with_alias["model"], green_init["model"]);

    let red = env.fl().args(["arch", "check", "--json"]).output().unwrap();
    assert_eq!(
        red.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&red.stdout),
        String::from_utf8_lossy(&red.stderr),
    );
    assert!(red.stderr.is_empty());
    let report: Value = serde_json::from_slice(&red.stdout).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["system_id"], green["system_id"]);
    assert_eq!(report["checked_packages"], green["checked_packages"]);
    assert_eq!(report["checked_files"], green["checked_files"]);
    assert_eq!(
        report["violations"],
        json!([{
            "kind": "forbidden_dependency",
            "evidence": "package `fl-exec` must not depend on `fl-vendor-adapters` (in `crates/exec/Cargo.toml`)"
        }])
    );
}

#[test]
fn fl_hub_token_pair_serve_status_and_rest_api_end_to_end() {
    let env = TestEnv::new();

    // 1. Initialize git repository in `work_dir` so `/api/v1/worktrees` has real git state.
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ferris@artificialhumanity.io"][..],
        &["config", "user.name", "Ferris"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&env.work_dir)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(env.work_dir.join("README.md"), "# FerroLoop Workspace\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "README.md"])
            .current_dir(&env.work_dir)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-qm", "initial commit"])
            .current_dir(&env.work_dir)
            .status()
            .unwrap()
            .success()
    );
    // Modify README.md so the worktree has a dirty file for `/api/v1/worktrees`.
    fs::write(
        env.work_dir.join("README.md"),
        "# FerroLoop Workspace\nDirty line\n",
    )
    .unwrap();

    // 2. Generate owner token via `fl hub token --generate --output ... --json`.
    let tok_json = run_json({
        let mut c = env.fl();
        c.args([
            "hub",
            "token",
            "--generate",
            "--output",
            env.owner_token_file.to_str().unwrap(),
            "--json",
        ]);
        c
    });
    let owner_token = tok_json["token"].as_str().unwrap().to_string();
    assert_eq!(owner_token.len(), 64);
    assert_eq!(
        fs::read_to_string(&env.owner_token_file).unwrap().trim(),
        owner_token
    );

    // Write config binding `owner_token_file`, `peer_token_file`, and `store_path`.
    env.write_config();

    // 3. Initialize `.fl/architecture.toml` in `work_dir`.
    let _ = run_json({
        let mut c = env.fl();
        c.args(["arch", "init", "--json"]);
        c
    });

    // 4. Set up the roster, project and workflow definition.
    registry::seed_supervisor(
        &env.store_path,
        "Ferris",
        "ferroloop",
        fl_core::agent::AgentRole::Lead,
    );
    let _ = run_json({
        let mut cmd = env.fl();
        cmd.args([
            "agent",
            "register",
            "Felicia",
            "--project",
            "ferroloop",
            "--role",
            "assistant",
            "--create-area",
            "--by",
            "owner",
            "--json",
        ]);
        cmd
    });

    let proj_out = env
        .fl()
        .args(["project", "add", env.work_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(proj_out.status.success());

    let flow_file = env.work_dir.join("review-flow.toml");
    fs::write(
        &flow_file,
        r#"slug = "review-flow"
title = "Review Flow"
start_step = "draft"

[[steps]]
step_id = "draft"
title = "Draft Step"
prompt = "Write implementation"
assignee = { kind = "agent", name = "felicia" }
completion = { mode = "human_sign_off", approval_tier = "lead" }

[[edges]]
from_step = "draft"
to_step = "END"
on = "pass"
"#,
    )
    .unwrap();
    let flow_add = env
        .fl()
        .args(["flow", "add", "--file", flow_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        flow_add.status.success(),
        "flow add failed: {}",
        String::from_utf8_lossy(&flow_add.stderr)
    );

    // 5. Start `fl hub serve --listen 127.0.0.1:0` and read the bound address from stdout.
    let mut serve_cmd = env.fl();
    serve_cmd
        .args(["hub", "serve", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = serve_cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    let _hub_guard = RunningHubGuard { child };

    let base_url = ready_line
        .trim()
        .strip_prefix("ferroloop-hub listening on ")
        .expect("expected readiness banner from `fl hub serve`")
        .to_string();
    let addr_str = base_url.strip_prefix("http://").unwrap();

    // 6. Verify `fl hub status --url <base_url> --json`.
    let status_json = run_json({
        let mut c = env.fl();
        c.args(["hub", "status", "--url", &base_url, "--json"]);
        c
    });
    assert_eq!(status_json["reachable"], true);
    assert_eq!(status_json["health"]["status"], "ok");
    assert_eq!(status_json["authenticated"], true);
    assert_eq!(status_json["session"]["authority"]["tier"], "owner");

    // 7. Mint a one-time pairing code with `fl hub pair --url <base_url> --json`
    // while `fl hub serve` is running, then exchange it at `POST /api/v1/auth/pair`.
    let pair_json = run_json({
        let mut c = env.fl();
        c.args(["hub", "pair", "--url", &base_url, "--json"]);
        c
    });
    let pair_code = pair_json["code"].as_str().unwrap();
    assert!(
        pair_json["pair_url"]
            .as_str()
            .unwrap()
            .starts_with(&base_url)
    );

    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .build()
        .into();

    let pair_resp = http
        .post(&format!("{base_url}/api/v1/auth/pair"))
        .send_json(json!({ "code": pair_code }))
        .unwrap();
    assert_eq!(pair_resp.status().as_u16(), 200);
    let set_cookie = pair_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let pair_body: Value = pair_resp.into_body().read_json().unwrap();
    assert_eq!(pair_body["authenticated"], true);
    assert_eq!(pair_body["authority"]["tier"], "owner");

    // 8. Exercise `/api/v1/agents`, `/api/v1/worktrees`, `/api/v1/wire/send`,
    // `/api/v1/workflow-runs`, and `/api/v1/architecture`.
    let agents_resp: Value = http
        .get(&format!("{base_url}/api/v1/agents"))
        .header("Cookie", &cookie_pair)
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(agents_resp["agents"].as_array().unwrap().len(), 2);

    let worktrees_resp: Value = http
        .get(&format!("{base_url}/api/v1/worktrees"))
        .header("Cookie", &cookie_pair)
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    let wts = worktrees_resp["worktrees"].as_array().unwrap();
    assert_eq!(wts.len(), 1);
    assert_eq!(wts[0]["is_clean"], false);

    let wire_send_resp = http
        .post(&format!("{base_url}/api/v1/wire/send"))
        .header("Authorization", "Bearer peer-wire-secret-token")
        .header("X-Fl-Agent", "ferris")
        .send_json(json!({
            "from": "ferris",
            "to": ["felicia"],
            "subject": "E2E Hub check",
            "body": "Testing /api/v1/wire/send"
        }))
        .unwrap();
    assert_eq!(wire_send_resp.status().as_u16(), 200);

    let start_run_resp = http
        .post(&format!("{base_url}/api/v1/workflow-runs"))
        .header("Cookie", &cookie_pair)
        .send_json(json!({
            "workflow": "review-flow",
            "title": "Hub E2E Run",
            "by": "ferris"
        }))
        .unwrap();
    assert_eq!(start_run_resp.status().as_u16(), 200);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let started: Value = start_run_resp.into_body().read_json().unwrap();
        let run_id = started["run"]["id"].as_str().unwrap();
        let executable = env.work_dir.join("muse-workflow-fixture.sh");
        fs::write(
            &executable,
            r#"#!/bin/sh
test "$#" = 3 && test "$1" = exec && test "$2" = --json || exit 7
printf '%s\n' '{"text":"drafted","usage":{"input_tokens":7,"output_tokens":3}}'
printf '%s\n' '{"text":"done","usage":{"input_tokens":11,"output_tokens":5},"cost_usd_micros":4}'
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

        let step = http
            .post(&format!("{base_url}/api/v1/workflow-runs/{run_id}/step"))
            .header("Cookie", &cookie_pair)
            .send_json(json!({
                "adapter": "muse",
                "binary": &executable,
                "timeout_secs": 5,
            }))
            .unwrap();
        let status = step.status().as_u16();
        let step: Value = step.into_body().read_json().unwrap();
        assert_eq!(status, 200, "{step}");
        assert_eq!(step["action"]["action"], "executed", "{step}");
        assert_eq!(step["action"]["adapter"], "muse", "{step}");
        assert_eq!(step["run"]["total_tokens"], 26, "{step}");
        assert_eq!(step["run"]["total_cost_usd_micros"], 4, "{step}");
    }

    let runs_resp: Value = http
        .get(&format!("{base_url}/api/v1/workflow-runs"))
        .header("Cookie", &cookie_pair)
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(runs_resp["runs"].as_array().unwrap().len(), 1);

    let arch_resp: Value = http
        .get(&format!("{base_url}/api/v1/architecture"))
        .header("Cookie", &cookie_pair)
        .call()
        .unwrap()
        .into_body()
        .read_json()
        .unwrap();
    assert_eq!(arch_resp["conformance"]["passed"], true);
    assert!(
        arch_resp["likec4_dsl"]
            .as_str()
            .unwrap()
            .contains("specification")
    );

    // 9. Connect WebSocket client to `/ws/v1` with session cookie and verify `system:connected`.
    let mut ws = HubWsClient::connect(
        &format!("ws://{addr_str}/ws/v1"),
        &[("Cookie", &cookie_pair)],
        Duration::from_secs(3),
    )
    .unwrap();
    let connected = ws.recv_frame().unwrap();
    assert_eq!(connected.channel, "system");
    assert_eq!(connected.event, "connected");
    assert_eq!(connected.data["authority"]["tier"], "owner");
    let _ = ws.close();
}

fn unix_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn config_text(env: &TestEnv) -> String {
    fs::read_to_string(env.cfg_dir.join("fl/config.toml")).unwrap()
}

fn toml_key_count(text: &str, key: &str) -> usize {
    text.lines()
        .filter(|line| line.trim_start().starts_with(key))
        .count()
}

#[test]
fn fl_hub_init_json_writes_config_tokens_and_hub_node() {
    let env = TestEnv::new();
    let init = run_json({
        let mut c = env.fl();
        c.args(["hub", "init", "--json"]);
        c
    });
    assert!(init["service_file"].is_null());
    let node_id = init["node_id"].as_str().unwrap();
    assert!(!node_id.is_empty());
    assert_eq!(init["listen"].as_str(), Some("127.0.0.1:8420"));

    let doc: toml::Value = toml::from_str(&config_text(&env)).unwrap();
    let store = doc["state"]["store"].as_str().unwrap();
    assert!(Path::new(store).is_absolute(), "{store}");
    assert_eq!(store, init["store"].as_str().unwrap());
    assert_eq!(doc["hub"]["listen"].as_str(), Some("127.0.0.1:8420"));

    let owner = env.cfg_dir.join("fl/hub-owner.token");
    let peer = env.cfg_dir.join("fl/hub-peer.token");
    assert_eq!(init["owner_token_file"].as_str(), owner.to_str());
    assert_eq!(init["peer_token_file"].as_str(), peer.to_str());
    assert_eq!(unix_mode(&owner), 0o600);
    assert_eq!(unix_mode(&peer), 0o600);
    let owner_bytes = fs::read(&owner).unwrap();
    assert!(!owner_bytes.iter().all(u8::is_ascii_whitespace));
    assert!(!fs::read(&peer).unwrap().iter().all(u8::is_ascii_whitespace));
    assert!(
        !init
            .to_string()
            .contains(std::str::from_utf8(&owner_bytes).unwrap().trim())
    );

    let again = run_json({
        let mut c = env.fl();
        c.args(["hub", "init", "--json"]);
        c
    });
    assert_eq!(again["node_id"].as_str(), Some(node_id));
    assert_eq!(fs::read(&owner).unwrap(), owner_bytes);
    let text = config_text(&env);
    assert_eq!(toml_key_count(&text, "owner_token_file"), 1);
    assert_eq!(toml_key_count(&text, "token_file"), 1);
    assert_eq!(toml_key_count(&text, "listen"), 1);
    assert_eq!(toml_key_count(&text, "store"), 1);

    let store_db = fl_store::open_store(Path::new(store)).unwrap();
    let hub = fl_hub::find_hub_node(&store_db).unwrap().expect("hub node");
    assert_eq!(hub.node_id, node_id);
    assert_eq!(hub.role, "hub");
}

/// `cmd` with the umask set to 0 in the child only, between fork and exec.
fn under_umask_0(mut cmd: Command) -> Command {
    use std::os::unix::process::CommandExt;
    // SAFETY: umask is async-signal-safe and touches nothing but the child's own mask.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0);
            Ok(())
        });
    }
    cmd
}

/// Answers one `POST /api/v1/nodes/enroll` with a node token, the way a hub does.
fn fake_enroll_hub() -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = conn.read(&mut buf).unwrap();
            assert!(n > 0, "the client closed before the request ended");
            req.extend_from_slice(&buf[..n]);
            if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&req[..header_end]).to_ascii_lowercase();
        assert!(head.starts_with("post /api/v1/nodes/enroll "), "{head}");
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().unwrap());
        while req.len() < header_end + len {
            let n = conn.read(&mut buf).unwrap();
            assert!(n > 0, "the client closed before the body ended");
            req.extend_from_slice(&buf[..n]);
        }
        let body = json!({ "node_token": "node-secret-token", "node_id": "worker-u" }).to_string();
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    (base_url, handle)
}

/// `fl hub init` (owner and peer tokens) and `fl hub join` (the node token) each write secrets
/// into a config directory they may be the first to create. Under umask 0 a plain `mkdir` gives
/// `0777`: the new `fl` directory must still be owner-only. The `config` directory above it is
/// an intermediate the same run creates with the default mode, so it proves the umask was 0.
#[test]
fn fl_hub_init_and_join_make_a_fresh_config_dir_owner_only_whatever_the_umask() {
    let env = TestEnv::new();

    let init_home = env.root.join("fresh-init").join("config");
    let init = under_umask_0({
        let mut c = env.fl();
        c.env("XDG_CONFIG_HOME", &init_home)
            .args(["hub", "init", "--json"]);
        c
    });
    let init_out = run_json(init);
    assert_eq!(
        init_out["owner_token_file"].as_str(),
        init_home.join("fl/hub-owner.token").to_str()
    );
    assert_eq!(
        unix_mode(&init_home),
        0o777,
        "fl hub init must run under umask 0"
    );
    assert_eq!(unix_mode(&init_home.join("fl")), 0o700, "fl hub init");

    let (base_url, hub) = fake_enroll_hub();
    let join_home = env.root.join("fresh-join").join("config");
    let join = under_umask_0({
        let mut c = env.fl();
        c.env("XDG_CONFIG_HOME", &join_home).args([
            "hub", "join", &base_url, "--token", "code", "--name", "worker-u", "--json",
        ]);
        c
    });
    let joined = run_json(join);
    hub.join().unwrap();
    assert_eq!(
        joined["token_file"].as_str(),
        join_home.join("fl/hub-node.token").to_str()
    );
    assert_eq!(
        unix_mode(&join_home),
        0o777,
        "fl hub join must run under umask 0"
    );
    assert_eq!(unix_mode(&join_home.join("fl")), 0o700, "fl hub join");
}

#[test]
fn fl_hub_init_service_writes_systemd_unit() {
    let env = TestEnv::new();
    let init = run_json({
        let mut c = env.fl();
        c.args(["hub", "init", "--service", "--json"]);
        c
    });
    let service = env.cfg_dir.join("systemd/user/ferroloop-hub.service");
    assert_eq!(init["service_file"].as_str(), service.to_str());
    let text = fs::read_to_string(&service).unwrap();
    assert!(text.contains("hub serve"), "{text}");
    assert!(text.contains("ExecStart="), "{text}");
    assert!(text.contains(&env.work_dir.display().to_string()), "{text}");
    assert!(
        text.contains("Wants=ferrostore.service ferrowire.service"),
        "{text}"
    );
    assert!(
        text.contains("After=ferrostore.service ferrowire.service"),
        "{text}"
    );
    assert!(text.contains("Restart=on-failure"), "{text}");
    assert!(text.contains("RestartSec=3"), "{text}");
    assert!(text.contains("WantedBy=default.target"), "{text}");
    assert!(
        !text.contains("After=default.target"),
        "the generated unit must not order itself after default.target: {text}"
    );
}

#[test]
fn fl_hub_enroll_token_join_and_nodes_round_trip() {
    let env = TestEnv::new();
    let _init = run_json({
        let mut c = env.fl();
        c.args(["hub", "init", "--json"]);
        c
    });

    let mut serve_cmd = env.fl();
    serve_cmd
        .args(["hub", "serve", "--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = serve_cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    let _hub_guard = RunningHubGuard { child };

    let base_url = ready_line
        .trim()
        .strip_prefix("ferroloop-hub listening on ")
        .expect("expected readiness banner from `fl hub serve`")
        .to_string();

    let minted = run_json({
        let mut c = env.fl();
        c.args([
            "hub",
            "enroll-token",
            "--url",
            &base_url,
            "--label",
            "lab",
            "--json",
        ]);
        c
    });
    let code = minted["code"].as_str().unwrap();
    let join_command = minted["join_command"].as_str().unwrap();
    assert!(join_command.contains("fl hub join"), "{join_command}");
    assert!(join_command.contains("--token"), "{join_command}");
    assert!(join_command.contains(code), "{join_command}");
    assert!(join_command.contains("--label"), "{join_command}");

    let joined = run_json({
        let mut c = env.fl();
        c.args([
            "hub", "join", &base_url, "--token", code, "--name", "worker-a", "--json",
        ]);
        c
    });
    assert_eq!(joined["node_id"], "worker-a");
    assert_eq!(joined["hub_url"].as_str(), Some(base_url.as_str()));
    let token_file = PathBuf::from(joined["token_file"].as_str().unwrap());
    assert_eq!(token_file, env.cfg_dir.join("fl/hub-node.token"));
    assert_eq!(unix_mode(&token_file), 0o600);
    let node_token = joined["node_token"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(&token_file).unwrap(),
        format!("{node_token}\n")
    );
    let node_toml = fs::read_to_string(env.cfg_dir.join("fl/node.toml")).unwrap();
    let node_doc: toml::Value = toml::from_str(&node_toml).unwrap();
    assert_eq!(node_doc["node_id"].as_str(), Some("worker-a"));
    assert_eq!(node_doc["hub_url"].as_str(), Some(base_url.as_str()));
    assert_eq!(node_doc["token_file"].as_str(), token_file.to_str());

    let nodes = run_json({
        let mut c = env.fl();
        c.args(["hub", "nodes", "--url", &base_url, "--json"]);
        c
    });
    assert!(!nodes.to_string().contains("token_hash"));
    let listed = nodes["nodes"].as_array().unwrap();
    assert!(listed.iter().any(|node| node["role"] == "hub"));
    assert!(listed.iter().any(|node| node["node_id"] == "worker-a"));

    let second = env
        .fl()
        .args([
            "hub", "join", &base_url, "--token", code, "--name", "worker-b", "--json",
        ])
        .output()
        .unwrap();
    assert!(!second.status.success());
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(output.contains("used"), "{output}");
}

#[test]
fn fl_hub_init_preserves_existing_project() {
    let env = TestEnv::new();
    let cfg_path = env.cfg_dir.join("fl/config.toml");
    fs::write(
        &cfg_path,
        format!(
            "[wire]\npeers = [\"ws://127.0.0.1:9\"]\n\n[[project]]\nname = \"keep-me\"\nroot = \"{}\"\nstore = \"{}\"\n",
            env.work_dir.display(),
            env.store_path.display(),
        ),
    )
    .unwrap();

    let _init = run_json({
        let mut c = env.fl();
        c.args(["hub", "init", "--json"]);
        c
    });

    let doc: toml::Value = toml::from_str(&config_text(&env)).unwrap();
    let projects = doc["project"].as_array().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0]["name"].as_str(), Some("keep-me"));
    assert_eq!(doc["wire"]["peers"][0].as_str(), Some("ws://127.0.0.1:9"));
}

// ---- `[hub] repo_root` and `fl hub serve --repo-root` (#205 A4d) ------------------------------

const REPO_ROOT_OWNER_TOKEN: &str = "repo-root-owner-token";

/// A git repository with one commit and one source file holding `symbol`.
fn make_repo(dir: &Path, symbol: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        format!("pub fn {symbol}() -> u32 {{ 1 }}\n"),
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ferris@artificialhumanity.io"][..],
        &["config", "user.name", "Ferris"][..],
        &["add", "."][..],
        &["commit", "-qm", "initial"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} in {}", dir.display());
    }
}

impl TestEnv {
    /// A config with the `[hub]` table the test asks for (`hub_extra` is raw TOML lines).
    fn write_repo_root_config(&self, hub_extra: &str) {
        fs::write(&self.owner_token_file, format!("{REPO_ROOT_OWNER_TOKEN}\n")).unwrap();
        let cfg_toml = format!(
            "[state]\nstore = \"{store}\"\n\n\
             [hub]\nowner_token_file = \"{owner_tok}\"\n{hub_extra}\n",
            store = self.store_path.display(),
            owner_tok = self.owner_token_file.display(),
        );
        fs::write(self.cfg_dir.join("fl/config.toml"), cfg_toml).unwrap();
    }

    /// A Hub command that can only see this fixture's routes, Store and runtime.
    fn isolated_prompt_hub(&self, route_path: &Path) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fl"));
        cmd.current_dir(&self.work_dir)
            .env_clear()
            .env("PATH", &self.work_dir)
            .env("TMUX_TMPDIR", &self.root)
            .env("HOME", &self.root)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("XDG_CACHE_HOME", &self.root)
            .env("XDG_CONFIG_HOME", &self.cfg_dir)
            .env("XDG_DATA_HOME", &self.data_dir)
            .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1")
            .env("FL_WIRE_ROUTES", route_path)
            .env("FL_WIRE_SOCKET", self.root.join("absent-wire.sock"))
            .env(
                "FL_WIRE_CODEX_CONTROL_SOCK",
                self.root.join("absent-control.sock"),
            );
        cmd
    }

    /// Start `fl hub serve` in `cwd` on an ephemeral port; returns the guard and the base URL.
    fn serve_in(&self, cwd: &Path, extra_args: &[&str]) -> (RunningHubGuard, String) {
        serve_test_hub(self.fl_in(cwd), extra_args)
    }
}

fn serve_test_hub(mut cmd: Command, extra_args: &[&str]) -> (RunningHubGuard, String) {
    cmd.args(["hub", "serve", "--listen", "127.0.0.1:0"])
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    // The guard kills the child if the banner never comes.
    let guard = RunningHubGuard { child };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(120))
        .expect("no readiness banner from `fl hub serve` within 120s");
    let base = line
        .trim()
        .strip_prefix("ferroloop-hub listening on ")
        .unwrap_or_else(|| panic!("no readiness banner from `fl hub serve`: {line:?}"))
        .to_string();
    (guard, base)
}

fn hub_get(base: &str, path: &str) -> Value {
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = http
        .get(&format!("{base}{path}"))
        .header("Authorization", &format!("Bearer {REPO_ROOT_OWNER_TOKEN}"))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200, "GET {path}");
    resp.body_mut().read_json().unwrap()
}

/// Run after building root ui/dist. PLAYWRIGHT_MODULE can point at a locally installed
/// Playwright package; Playwright's usual browser cache configuration is supported.
#[test]
#[ignore = "requires the built root UI and a local Playwright Chromium"]
fn deck_bundle_switches_native_transcripts_after_hub_restart() {
    use fl_core::AgentRegistry;
    use fl_core::agent::{AgentRole, RegisterAgentArgs};
    use fl_hub::lifecycle::{HostedSessionRecord, persist_hosted_session};
    use fl_wire::identity::{RouteTable, VendorRoute};

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let ui = repo.join("ui/dist");
    let head_output = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head_output.status.success());
    let head = String::from_utf8(head_output.stdout).unwrap();
    let bundle: Value =
        serde_json::from_slice(&fs::read(ui.join("build-info.json")).unwrap()).unwrap();
    assert!(head.trim().starts_with(bundle["commit"].as_str().unwrap()));
    assert_eq!(
        bundle["dirty"], false,
        "rebuild root ui/dist from the committed checkout"
    );

    let env = TestEnv::new();
    env.write_repo_root_config("");
    let store = fl_store::FerroStore::open(env.store_path.with_extension("fls")).unwrap();
    let now = fl_exec::stamp::now();
    let a = (
        "smoke-hosted",
        "10000000-0000-4000-8000-000000000001",
        "Hosted fixture transcript",
    );
    let b = (
        "smoke-external",
        "10000000-0000-4000-8000-000000000002",
        "External fixture transcript",
    );
    let hosted_id = format!("codex:{}", a.0);
    let mut routes = RouteTable::default();
    let rollouts = env.root.join(".codex/sessions/2026/12/18");
    fs::create_dir_all(&rollouts).unwrap();
    for (persona, thread, reply) in [a, b] {
        store
            .register_agent(RegisterAgentArgs {
                display_name: persona.into(),
                email: None,
                project: "ferroloop".into(),
                role: AgentRole::Assistant,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: now.clone(),
                by: "owner".into(),
            })
            .unwrap();
        let route = VendorRoute::codex(thread.into(), Some(env.work_dir.clone()));
        if persona == a.0 {
            routes.upsert_explicit_with_meta(
                persona,
                route,
                now.clone(),
                Some(hosted_id.clone()),
                Some("smoke-generation".into()),
                false,
            );
        } else {
            routes.upsert_explicit(persona, route, now.clone());
        }
        let header = json!({"type":"session_meta","payload":{"id":thread,"cwd":env.work_dir}});
        let turn = json!({"type":"response_item","payload":{
            "type":"message","role":"assistant","content":[{"type":"output_text","text":reply}]
        }});
        fs::write(
            rollouts.join(format!("rollout-2026-12-18T00-00-00-{thread}.jsonl")),
            format!("{header}\n{turn}\n"),
        )
        .unwrap();
    }
    let hosted: HostedSessionRecord = serde_json::from_value(json!({
        "session_id": hosted_id, "persona": a.0, "project": "ferroloop", "role": "assistant",
        "vendor": "codex", "node_id": "smoke-node", "hosted": true, "status": "stopped",
        "restart_policy": "never", "restart_count": 0, "hydration_dispatched": false,
        "hydration_generation": "smoke-generation", "runtime_spawned": false,
        "vendor_session_id": a.1, "created_at_ms": now.unix_millis(), "updated_at_ms": now.unix_millis(),
    })).unwrap();
    persist_hosted_session(&store, &hosted, "owner").unwrap();
    drop(store);
    let route_path = env.root.join("routes.json");
    routes.save(Some(&route_path)).unwrap();

    let run_hub = || {
        serve_test_hub(
            env.isolated_prompt_hub(&route_path),
            &["--no-terminal", "--ui-dir", ui.to_str().unwrap()],
        )
    };
    let assert_classification = |base: &str| {
        let route_list = hub_get(base, "/api/v1/sessions");
        let sessions = route_list["sessions"].as_array().unwrap();
        let session = |id| sessions.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(session(a.1)["persona"], a.0);
        assert_eq!(session(a.1)["hosted_launch"]["session_id"], hosted_id);
        assert_eq!(session(b.1)["persona"], b.0);
        assert!(session(b.1)["hosted_launch"].is_null());
    };
    let exercise_bundle = |base: &str| {
        assert_classification(base);
        let version = hub_get(base, "/api/v1/version");
        assert_eq!(version["ui"], bundle, "{base}");
        assert_eq!(version["commit"], head.trim(), "{base}");
        assert_eq!(version["code_ui_agree"], true, "{base}");

        let doctor = hub_get(base, "/api/v1/doctor/prompt-queue");
        let epoch: uuid::Uuid = serde_json::from_value(doctor["queue_epoch"].clone()).unwrap();
        let result = Command::new("node")
            .arg(repo.join("ui/scripts/deck-browser-smoke.mjs"))
            .args([base, REPO_ROOT_OWNER_TOKEN, ui.to_str().unwrap()])
            .arg(json!([a, b]).to_string())
            .status()
            .unwrap();
        assert!(
            result.success(),
            "root FerroDeck browser smoke failed at {base}: {result}"
        );
        epoch
    };

    let (original, base) = run_hub();
    let before = exercise_bundle(&base);
    drop(original);

    let (_restarted, base) = run_hub();
    let after = exercise_bundle(&base);
    assert_ne!(before, after);
}

#[test]
fn explicit_db_shares_saved_and_discovered_routes_between_deck_and_wire() {
    use fl_wire::identity::{RouteTable, VendorRoute};

    let env = TestEnv::new();
    env.write_repo_root_config("");
    let custom = env.root.join("custom");
    fs::create_dir(&custom).unwrap();
    let db = custom.join("workspace.fls");
    let custom_routes = custom.join("fl-wire-routes.json");
    let default_routes = env.root.join("fl-wire-routes.json");
    let write_route = |path: &Path, persona, thread: &str| {
        let mut table = RouteTable::default();
        table.upsert_explicit(
            persona,
            VendorRoute::codex(thread.into(), Some(env.work_dir.clone())),
            fl_exec::stamp::now(),
        );
        table.save(Some(path)).unwrap();
    };
    let registered = "10000000-0000-4000-8000-000000000001";
    let discovered = "10000000-0000-4000-8000-000000000002";
    write_route(&custom_routes, "ferris", registered);
    write_route(
        &default_routes,
        "default-route",
        "10000000-0000-4000-8000-000000000003",
    );
    let default_before = fs::read(&default_routes).unwrap();

    let codex = env.root.join(".codex");
    fs::create_dir(&codex).unwrap();
    fs::write(
        codex.join("session_index.jsonl"),
        json!({"id": discovered, "agentName": "scanned-agent", "cwd": env.work_dir}).to_string(),
    )
    .unwrap();
    let fl = || {
        let mut cmd = env.fl();
        cmd.arg("--db")
            .arg(&db)
            .env_remove("FL_WIRE_ROUTES")
            .env_remove("FL_WIRE_DISABLE_HOST_DISCOVERY")
            .env_remove("CODEX_HOME");
        cmd
    };
    let (_hub, base) = serve_test_hub(fl(), &[]);
    let sessions = hub_get(&base, "/api/v1/sessions");
    let sessions = sessions["sessions"].as_array().unwrap();
    for id in [registered, discovered] {
        assert!(
            sessions.iter().any(|session| session["id"] == id),
            "{sessions:?}"
        );
    }
    assert!(
        sessions
            .iter()
            .all(|session| session["persona"] != "default-route")
    );

    // Boot reconciliation must save the scan in the same file the Wire CLI reads.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while RouteTable::load(Some(&custom_routes))
        .get("scanned-agent")
        .is_none()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "Hub did not save its discovery scan to the custom route file"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut wire = fl();
    wire.args(["wire", "status", "--json"]);
    let status = run_json(wire);
    let routes = status["routes"].as_array().unwrap();
    for persona in ["ferris", "scanned-agent"] {
        assert!(
            routes.iter().any(|route| route["persona"] == persona),
            "{status}"
        );
    }
    assert_eq!(fs::read(default_routes).unwrap(), default_before);
}

#[cfg(unix)]
#[test]
fn runtime_account_probes_suppress_updates_in_their_vendor_launchers() {
    use std::os::unix::fs::PermissionsExt as _;

    let env = TestEnv::new();
    env.write_repo_root_config("");
    let fixtures = [
        (
            "muse",
            "FL_HUB_MUSE_BIN",
            "MUSE_NO_AUTO_UPDATE",
            "usage --json",
            r#"{"allowance":{"tier":"fixture-muse"}}"#,
        ),
        (
            "claude",
            "FL_HUB_CLAUDE_BIN",
            "DISABLE_AUTOUPDATER",
            r#"--settings {"env":{"DISABLE_AUTOUPDATER":"1"}} auth status --json"#,
            r#"{"subscriptionType":"fixture-claude"}"#,
        ),
    ];
    let mut cmd = env.fl();
    cmd.env_clear()
        .env("HOME", &env.root)
        .env("XDG_CONFIG_HOME", &env.cfg_dir)
        .env("XDG_DATA_HOME", &env.data_dir)
        .env("XDG_RUNTIME_DIR", &env.root)
        .env("PATH", env.root.join("empty-path"))
        .env("FL_WIRE_DISABLE_HOST_DISCOVERY", "1");
    for (vendor, binary_var, update_var, args, output) in fixtures {
        let script = env.root.join(format!("account-{vendor}"));
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$*\" = '{args}' ] || exit 2\n\
                 [ \"${{{update_var}:-}}\" = 1 ] || : > \"$HOME/{vendor}-updated\"\n\
                 printf '%s\\n' '{output}'\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        cmd.env(binary_var, script).env(update_var, "0");
    }

    let (_guard, base) = serve_test_hub(cmd, &[]);
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    for vendor in ["muse", "claude"] {
        let report: Value = http
            .post(&format!("{base}/api/v1/runtimes/probe"))
            .header("Authorization", &format!("Bearer {REPO_ROOT_OWNER_TOKEN}"))
            .send_json(json!({ "target": vendor }))
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        assert_eq!(
            report["vendor_quotas"][vendor]["tier"].as_str(),
            Some(format!("fixture-{vendor}").as_str()),
            "{report}"
        );
        assert!(!env.root.join(format!("{vendor}-updated")).exists());
    }
}

/// The canonical paths `/api/v1/worktrees` lists.
fn worktree_paths(base: &str) -> Vec<PathBuf> {
    let body = hub_get(base, "/api/v1/worktrees");
    body["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| fs::canonicalize(w["path"].as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn the_hub_repo_root_is_the_flag_then_the_config_then_the_working_directory() {
    let env = TestEnv::new();
    let (repo_a, repo_b, elsewhere) = (
        env.root.join("repo-a"),
        env.root.join("repo-b"),
        env.root.join("elsewhere"),
    );
    make_repo(&repo_a, "alpha_symbol");
    make_repo(&repo_b, "beta_symbol");
    fs::create_dir_all(&elsewhere).unwrap();
    let (canon_a, canon_b) = (
        fs::canonicalize(&repo_a).unwrap(),
        fs::canonicalize(&repo_b).unwrap(),
    );

    // The config names repo A; the process runs somewhere that is not a repository at all.
    env.write_repo_root_config(&format!("repo_root = \"{}\"", repo_a.display()));
    let (_g, base) = env.serve_in(&elsewhere, &[]);
    assert_eq!(worktree_paths(&base), vec![canon_a.clone()], "config");
    let search = hub_get(&base, "/api/v1/state/code-search?q=alpha_symbol&kind=def");
    assert_eq!(search["symbols"][0]["name"], "alpha_symbol", "{search}");
    drop(_g);

    // The flag beats the config.
    let b = repo_b.display().to_string();
    let (_g, base) = env.serve_in(&elsewhere, &["--repo-root", &b]);
    assert_eq!(worktree_paths(&base), vec![canon_b.clone()], "flag");
    let search = hub_get(&base, "/api/v1/state/code-search?q=beta_symbol&kind=def");
    assert_eq!(search["symbols"][0]["name"], "beta_symbol", "{search}");
    drop(_g);

    // Neither: the working directory.
    env.write_repo_root_config("");
    let (_g, base) = env.serve_in(&repo_b, &[]);
    assert_eq!(worktree_paths(&base), vec![canon_b], "cwd");
}

#[test]
fn a_hub_whose_configured_root_is_the_home_directory_does_not_scan_it() {
    let env = TestEnv::new();
    let elsewhere = env.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    // HOME is `env.root` (see `fl_in`); put code under it that a scan would find.
    fs::create_dir_all(env.root.join("src")).unwrap();
    fs::write(env.root.join("src/lib.rs"), "pub fn home_symbol() {}\n").unwrap();
    env.write_repo_root_config(&format!("repo_root = \"{}\"", env.root.display()));
    let (_g, base) = env.serve_in(&elsewhere, &[]);
    let search = hub_get(&base, "/api/v1/state/code-search?q=home_symbol&kind=def");
    assert_eq!(search["symbols"].as_array().unwrap().len(), 0, "{search}");
    let note = search["note"].as_str().unwrap_or_default();
    assert!(note.contains("repo_root"), "{search}");
}

#[test]
fn a_bad_repo_root_stops_the_hub_before_it_listens() {
    let env = TestEnv::new();
    env.write_repo_root_config("");
    let file = env.root.join("a-file");
    fs::write(&file, "x").unwrap();
    let missing = env.root.join("missing");
    let cases: [(PathBuf, &str); 3] = [
        (
            PathBuf::from("rel/repo"),
            "`--repo-root` must be an absolute path",
        ),
        (missing, "`--repo-root` cannot be used"),
        (file, "`--repo-root` is not a directory"),
    ];
    for (path, want) in cases {
        let out = env
            .fl()
            .args(["hub", "serve", "--listen", "127.0.0.1:0", "--repo-root"])
            .arg(&path)
            .output()
            .unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(2), "{path:?}: {stdout}{stderr}");
        assert!(stderr.contains(want), "{path:?}: {stderr}");
        assert!(!stdout.contains("listening"), "{path:?}: {stdout}");
    }
    // The config value is refused by the loader (absolute) or at startup (a directory).
    env.write_repo_root_config("repo_root = \"rel/repo\"");
    let out = env
        .fl()
        .args(["hub", "serve", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`hub.repo_root` must be an absolute path"),
        "{stderr}"
    );
    env.write_repo_root_config(&format!(
        "repo_root = \"{}\"",
        env.root.join("gone").display()
    ));
    let out = env
        .fl()
        .args(["hub", "serve", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`[hub] repo_root` cannot be used"),
        "{stderr}"
    );
}

/// The body of an unauthenticated `GET path` (the static UI needs no token).
fn hub_get_text(base: &str, path: &str) -> String {
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = http.get(&format!("{base}{path}")).call().unwrap();
    assert_eq!(resp.status().as_u16(), 200, "GET {path}");
    resp.body_mut().read_to_string().unwrap()
}

#[test]
fn the_default_ui_dir_follows_the_repo_root_and_an_explicit_ui_dir_wins() {
    let env = TestEnv::new();
    let (repo, other, elsewhere) = (
        env.root.join("repo"),
        env.root.join("other-ui"),
        env.root.join("elsewhere"),
    );
    for (dir, marker) in [
        (repo.join("ui/dist"), "UI-OF-REPO"),
        (other.clone(), "UI-EXPLICIT"),
    ] {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.html"), format!("<html>{marker}</html>")).unwrap();
    }
    fs::create_dir_all(&elsewhere).unwrap();

    // No `ui_dir`: `<repo_root>/ui/dist`, though the process runs elsewhere.
    env.write_repo_root_config(&format!("repo_root = \"{}\"", repo.display()));
    let (_g, base) = env.serve_in(&elsewhere, &[]);
    assert!(hub_get_text(&base, "/").contains("UI-OF-REPO"));
    drop(_g);

    // An explicit `[hub] ui_dir` still wins.
    env.write_repo_root_config(&format!(
        "repo_root = \"{}\"\nui_dir = \"{}\"",
        repo.display(),
        other.display()
    ));
    let (_g, base) = env.serve_in(&elsewhere, &[]);
    assert!(hub_get_text(&base, "/").contains("UI-EXPLICIT"));
}

mod codex_journal_move {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
    use uuid::Uuid;

    fn private_dir(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn private_file(path: &Path, bytes: impl AsRef<[u8]>) {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(bytes.as_ref())
            .unwrap();
    }

    fn cli(env: &TestEnv, store: &Path, args: &[&str]) -> Command {
        let mut cmd = env.fl();
        cmd.env("FL_STORE_BACKEND", "ferro")
            .arg("--db")
            .arg(store)
            .args(["hub", "codex-journal"])
            .args(args);
        cmd
    }

    fn refused(mut cmd: Command, reason: &str) {
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        assert!(out.stdout.is_empty());
    }

    fn seed_ready(store: &Path, authority: &Path, witness: &Path) {
        // Seed only the local evidence normally created on native dispatch.
        // The subprocesses use the real CLI without running Hub or Codex.
        drop(fl_store::FerroStore::open(store).unwrap());
        private_dir(authority);
        private_dir(&authority.join("binding"));
        private_dir(&authority.join("journal"));
        let hub_id = Uuid::now_v7();
        let attempt = Uuid::now_v7();
        let revision = Uuid::now_v7();
        let owner = json!(store.as_os_str().as_bytes());
        let authority_bytes = json!(authority.as_os_str().as_bytes());
        let registration = "a".repeat(64);
        let snapshot = format!(
            r#"{{"version":1,"hub_id":"{hub_id}","pending":[{{"attempt_id":"{attempt}","thread_id":"codex-pending","registration_id":"{registration}","staged_at_ms":1,"status":"unresolved"}}]}}"#,
        );
        let binding = format!(
            r#"{{"version":1,"hub_id":"{hub_id}","backend":"ferro","endpoint":null,"physical_path":{owner},"initial_store_names":[{owner}]}}"#,
        );
        let binding_digest: [u8; 32] = Sha256::digest(binding.as_bytes()).into();
        let binding_digest = json!(binding_digest);
        let checkpoint = format!(
            r#"{{"revision":"{revision}","binding_digest":{binding_digest},"phase":"ready","snapshot":{snapshot}}}"#,
        );
        let digest: [u8; 32] = Sha256::digest(checkpoint.as_bytes()).into();
        let digest = json!(digest);
        private_file(&authority.join("binding/owner.json"), binding);
        private_file(&authority.join("journal/journal.json"), snapshot);
        private_file(&authority.join("journal/journal.lock"), b"");
        private_file(&authority.join("checkpoint.json"), &checkpoint);
        private_file(
            witness,
            format!(
                r#"{{"version":2,"authority_path":{authority_bytes},"checkpoint_digest":{digest},"checkpoint":{checkpoint}}}"#,
            ),
        );
        let claim = format!(
            r#"{{"version":1,"hub_id":"{hub_id}","owner":{owner},"authority":{authority_bytes}}}"#,
        );
        for name in [
            "store.fls.codex-direct.owner-claim",
            "store.fls.codex-direct.owner-claim.witness",
        ] {
            private_file(&store.with_file_name(name), &claim);
        }
    }

    #[test]
    fn cli_reports_prepare_fences_and_distinguishes_recorded_completion() {
        let env = TestEnv::new();
        fs::set_permissions(&env.root, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = env.root.canonicalize().unwrap().join("store");
        private_dir(&dir);
        let store = dir.join("store.fls");
        let dest = dir.join("moved.fls");
        let authority = dir.join("store.codex-direct.workspace");
        let witness = dir.join("store.codex-direct.workspace.witness");
        let checkpoint = authority.join("checkpoint.json");
        let journal = authority.join("journal/journal.json");
        seed_ready(&store, &authority, &witness);
        let ready = fs::read(&checkpoint).unwrap();
        let journal_inode = fs::metadata(&journal).unwrap().ino();

        let prepare = || {
            cli(
                &env,
                &store,
                &["prepare-move", "--to", dest.to_str().unwrap(), "--json"],
            )
        };
        let help = cli(&env, &store, &["prepare-move", "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        assert!(
            String::from_utf8_lossy(&help.stdout)
                .contains("requires the original Store and journal and matching durable evidence")
        );
        let socket = fl_store::default_socket_path_for_store(&store);
        symlink(dir.join("absent.sock"), &socket).unwrap();
        refused(prepare(), "prepare requires the Store owner offline");
        assert_eq!(fs::read(&checkpoint).unwrap(), ready);
        assert!(!dir.join("moved.fls.codex-direct.owner-claim").exists());
        fs::remove_file(socket).unwrap();

        let conflict = authority.join("unused.fls");
        refused(
            cli(
                &env,
                &store,
                &["prepare-move", "--to", conflict.to_str().unwrap()],
            ),
            "conflicts with Codex journal or Store metadata",
        );
        assert!(
            !authority
                .join("unused.fls.codex-direct.owner-claim")
                .exists()
        );

        let prepared = run_json(prepare());
        assert_eq!(prepared["phase"], "prepared");
        assert_eq!(prepared["pending_count"], 1);
        let op = prepared["operation_id"].as_str().unwrap();
        let prepared_checkpoint = fs::read(&checkpoint).unwrap();
        let prepared_witness = fs::read(&witness).unwrap();
        let complete = || {
            cli(
                &env,
                &store,
                &["complete-move", "--operation", op, "--json"],
            )
        };
        fs::write(&checkpoint, &ready).unwrap();
        refused(
            prepare(),
            "inner checkpoint and sibling freshness witness disagree",
        );
        assert_eq!(fs::read(&checkpoint).unwrap(), ready);
        assert_eq!(fs::read(&witness).unwrap(), prepared_witness);
        fs::write(&checkpoint, prepared_checkpoint).unwrap();
        let staging = authority.join("write.tmp");
        private_file(&staging, b"{");
        refused(prepare(), staging.to_str().unwrap());
        assert_eq!(fs::read(&staging).unwrap(), b"{");
        fs::remove_file(staging).unwrap();
        assert_eq!(run_json(prepare()), prepared);

        let original_journal = dir.join("parked-journal");
        fs::rename(&journal, &original_journal).unwrap();
        private_file(&journal, fs::read(&original_journal).unwrap());
        refused(prepare(), "original Codex journal");
        refused(complete(), "original Codex journal");
        fs::rename(original_journal, &journal).unwrap();
        fs::rename(&store, &dest).unwrap();
        symlink(&dest, &store).unwrap();
        let completed = run_json(complete());
        assert_eq!(completed["phase"], "completed");
        assert!(completed.get("recorded_result").is_none());
        assert_eq!(fs::metadata(journal).unwrap().ino(), journal_inode);

        let original_store = dir.join("parked-store");
        let checkpoint_bytes = fs::read(&checkpoint).unwrap();
        let witness_bytes = fs::read(&witness).unwrap();
        fs::rename(&dest, &original_store).unwrap();
        fs::copy(original_store, &dest).unwrap();
        let recorded = run_json(complete());
        assert_eq!(recorded["phase"], "completed");
        assert_eq!(recorded["operation_id"], op);
        assert_eq!(recorded["recorded_result"], true);
        assert_eq!(fs::read(&checkpoint).unwrap(), checkpoint_bytes);
        assert_eq!(fs::read(&witness).unwrap(), witness_bytes);
    }

    #[test]
    fn cli_uninitialized_status_requires_a_private_location() {
        let env = TestEnv::new();
        let prefix = tempfile::Builder::new().tempdir().unwrap();
        let path = prefix.path().canonicalize().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
        let dir = path.join("private-store");
        private_dir(&dir);
        let store = dir.join("store.fls");
        let status = || cli(&env, &store, &["status", "--json"]);
        assert_eq!(
            run_json(status()),
            json!({"phase":"uninitialized","operation_id":null,"pending_count":null})
        );
        fs::set_permissions(path, fs::Permissions::from_mode(0o770)).unwrap();
        refused(status(), "unsafe ancestor");
        assert!(fs::read_dir(dir).unwrap().next().is_none());
    }
}
