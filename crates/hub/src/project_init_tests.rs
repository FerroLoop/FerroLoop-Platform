//! Project initialization: the shared flow and `POST /api/v1/projects`. Every path lives under
//! a temporary directory, and the flow reads no environment variable, so nothing here reaches
//! a real config or data directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fl_core::routing::{Routes, Tier};
use fl_core::store::{AgentRegistry, Catalog, Tracker};
use fl_store::AnyStore;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::project_init::{
    Credential, DEFAULT_ROUTING_AREAS, INITIAL_COMMIT_MESSAGE, InitError, InitOutcome, InitPaths,
    InitRequest, ProjectKind, VirtualRequest, create_virtual, has_git, init_project,
    user_config_path,
};
use crate::project_list::{ProjectSummary, UpdateRequest, list_projects, update_project};
use crate::{HttpRequest, HttpResponse, HubServerConfig, HubState, handle_http_request};

// --- the shared flow --------------------------------------------------------------------------

struct Sandbox {
    _tmp: TempDir,
    /// Canonical base of everything the test makes.
    base: PathBuf,
    paths: InitPaths,
    _config_fixture: std::sync::MutexGuard<'static, ()>,
}

impl Sandbox {
    fn new() -> Self {
        let config_fixture = crate::project_init::CONFIG_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let paths = InitPaths {
            config_path: base.join("cfg/fl/config.toml"),
            store_dir: base.join("data/fl"),
            workspace_store: base.join("data/fl/fl.fls"),
        };
        Self {
            _config_fixture: config_fixture,
            _tmp: tmp,
            base,
            paths,
        }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.base.join("work").join(name)
    }

    fn config(&self) -> String {
        fs::read_to_string(&self.paths.config_path).unwrap_or_default()
    }

    fn request(&self, path: &Path) -> InitRequest {
        InitRequest {
            path: path.to_path_buf(),
            slug: None,
            display_name: None,
            create_parent: false,
            resume_flat: false,
            github: None,
            credential: None,
            purpose: None,
            git_init: true,
            by: "tester".into(),
        }
    }

    fn open_ws(&self) -> Result<Box<AnyStore>, InitError> {
        fl_store::open_store(&self.paths.workspace_store)
            .map(Box::new)
            .map_err(|e| InitError::Failed(format!("workspace store: {e}")))
    }

    fn open_project(path: &Path) -> Result<Box<AnyStore>, InitError> {
        fl_store::open_store(path)
            .map(Box::new)
            .map_err(|e| InitError::Failed(format!("project store: {e}")))
    }

    fn init(&self, req: &InitRequest) -> Result<InitOutcome, InitError> {
        init_project(
            req,
            &self.paths,
            || self.open_ws(),
            |r| Self::open_project(&r.store),
        )
    }

    fn virtual_group(&self, req: &VirtualRequest) -> Result<InitOutcome, InitError> {
        create_virtual(req, &self.paths, || self.open_ws())
    }

    fn vrequest(&self, name: &str) -> VirtualRequest {
        VirtualRequest {
            slug: None,
            display_name: name.into(),
            create_parent: false,
            purpose: None,
            by: "tester".into(),
        }
    }

    fn list(&self) -> Vec<ProjectSummary> {
        {
            let ws = self.open_ws().unwrap();
            let held = ws.list_projects().unwrap();
            list_projects(&self.paths.config_path, &[], &held, &*ws).unwrap()
        }
    }

    fn update(&self, slug: &str, req: &UpdateRequest) -> Result<ProjectSummary, InitError> {
        update_project(
            slug,
            req,
            &self.paths,
            &[],
            || self.open_ws(),
            Self::open_project,
        )
    }

    fn workspace(&self) -> AnyStore {
        fl_store::open_store(&self.paths.workspace_store).unwrap()
    }

    /// The `[[project]]` blocks of the config, parsed.
    fn blocks(&self) -> Vec<toml::Table> {
        let doc: toml::Table = toml::from_str(&self.config()).unwrap();
        doc.get("project")
            .and_then(|p| p.as_array())
            .map(|a| a.iter().map(|t| t.as_table().unwrap().clone()).collect())
            .unwrap_or_default()
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_count(dir: &Path) -> usize {
    git(dir, &["rev-list", "--count", "HEAD"]).parse().unwrap()
}

fn git_with_history(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    for (n, msg) in [(1, "first"), (2, "second")] {
        fs::write(dir.join(format!("f{n}.txt")), msg).unwrap();
        git(dir, &["add", "-A"]);
        git(
            dir,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-qm",
                msg,
            ],
        );
    }
}

fn invalid(r: Result<InitOutcome, InitError>) -> String {
    match r {
        Err(InitError::Invalid(m)) => m,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

fn config_invalid(r: Result<InitOutcome, InitError>) -> String {
    match r {
        Err(InitError::ConfigInvalid(m)) => m,
        other => panic!("expected ConfigInvalid, got {other:?}"),
    }
}

fn conflict(r: Result<InitOutcome, InitError>) -> String {
    match r {
        Err(InitError::Conflict(m)) => m,
        other => panic!("expected Conflict, got {other:?}"),
    }
}

#[test]
fn a_fresh_directory_becomes_a_registered_project() {
    let sb = Sandbox::new();
    let root = sb.dir("alpha");
    assert!(!root.exists());
    let out = sb.init(&sb.request(&root)).unwrap();

    assert_eq!(out.slug, "alpha");
    assert_eq!(
        out.root.as_deref(),
        Some(root.display().to_string().as_str())
    );
    assert!(out.registered);
    assert!(out.git.as_ref().unwrap().initialized && out.git.as_ref().unwrap().initial_commit);
    assert!(root.join(".git").exists());
    assert_eq!(
        git(&root, &["rev-parse", "HEAD"]),
        out.git.as_ref().unwrap().head
    );
    assert_eq!(
        git(&root, &["log", "-1", "--format=%s"]),
        INITIAL_COMMIT_MESSAGE
    );
    assert_eq!(git(&root, &["log", "-1", "--format=%an"]), "tester");
    assert_eq!(commit_count(&root), 1);
    assert!(
        git(&root, &["show", "--stat", "--format=", "HEAD"]).is_empty(),
        "the initial commit is empty"
    );

    let blocks = sb.blocks();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0]["name"].as_str(), Some("alpha"));
    assert_eq!(blocks[0]["root"].as_str(), out.root.as_deref());
    let store = sb.paths.store_dir.join("alpha.fls");
    assert_eq!(blocks[0]["store"].as_str(), Some(store.to_str().unwrap()));
    assert!(blocks[0].get("tracker").is_none());
    assert!(store.is_file());
}

#[test]
fn an_existing_directory_that_is_not_a_repository_gets_git_and_an_empty_commit() {
    let sb = Sandbox::new();
    let root = sb.dir("plain");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("notes.txt"), "keep me").unwrap();

    let out = sb.init(&sb.request(&root)).unwrap();
    assert!(out.git.as_ref().unwrap().initialized && out.git.as_ref().unwrap().initial_commit);
    assert_eq!(commit_count(&root), 1);
    // The commit is empty: the user's file is untouched and still untracked.
    assert_eq!(
        fs::read_to_string(root.join("notes.txt")).unwrap(),
        "keep me"
    );
    assert!(git(&root, &["status", "--porcelain"]).contains("notes.txt"));
}

#[test]
fn a_repository_with_history_is_left_exactly_as_it_is() {
    let sb = Sandbox::new();
    let root = sb.dir("history");
    git_with_history(&root);
    let head = git(&root, &["rev-parse", "HEAD"]);
    let log = git(&root, &["log", "--format=%H %s"]);

    let out = sb.init(&sb.request(&root)).unwrap();
    assert!(!out.git.as_ref().unwrap().initialized && !out.git.as_ref().unwrap().initial_commit);
    assert_eq!(out.git.as_ref().unwrap().head, head);
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), head);
    assert_eq!(git(&root, &["log", "--format=%H %s"]), log);
    assert_eq!(commit_count(&root), 2);
}

#[test]
fn a_repository_without_a_head_gets_the_commit_and_no_second_init() {
    let sb = Sandbox::new();
    let root = sb.dir("unborn");
    fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q"]);
    fs::write(root.join(".git/marker"), "same repository").unwrap();

    let out = sb.init(&sb.request(&root)).unwrap();
    assert!(
        !out.git.as_ref().unwrap().initialized,
        "the repository was already there"
    );
    assert!(out.git.as_ref().unwrap().initial_commit);
    assert_eq!(commit_count(&root), 1);
    assert_eq!(
        fs::read_to_string(root.join(".git/marker")).unwrap(),
        "same repository"
    );
}

#[test]
fn the_name_comes_from_the_flag_or_the_lowercase_directory_name() {
    let sb = Sandbox::new();
    assert_eq!(
        sb.init(&sb.request(&sb.dir("My-App"))).unwrap().slug,
        "my-app"
    );

    let mut req = sb.request(&sb.dir("dir-two"));
    req.slug = Some("Chosen_Name".into());
    let out = sb.init(&req).unwrap();
    assert_eq!(out.slug, "chosen_name");
    assert!(sb.paths.store_dir.join("chosen_name.fls").is_file());

    for bad in [
        "",
        "   ",
        "9lives",
        "has space",
        "a/b",
        "-dash",
        "x.y",
        &"a".repeat(65),
    ] {
        let mut req = sb.request(&sb.dir("never"));
        req.slug = Some(bad.into());
        let msg = invalid(sb.init(&req));
        assert!(msg.contains("project name"), "{bad:?}: {msg}");
    }
    // A directory name that is no name needs --name, and the refusal says so.
    let msg = invalid(sb.init(&sb.request(&sb.dir("9 lives"))));
    assert!(msg.contains("--name"), "{msg}");
    assert!(!sb.dir("never").exists() && !sb.dir("9 lives").exists());
}

#[test]
fn running_it_again_changes_nothing() {
    let sb = Sandbox::new();
    let root = sb.dir("again");
    let mut req = sb.request(&root);
    req.github = Some("acme/widgets".into());
    let first = sb.init(&req).unwrap();
    let config = sb.config();
    let head = git(&root, &["rev-parse", "HEAD"]);

    let second = sb.init(&req).unwrap();
    assert!(first.registered && !second.registered);
    assert_eq!(
        second.project, first.project,
        "the project is not made twice"
    );
    assert_eq!(second.git.as_ref().unwrap().head, head);
    assert!(
        !second.git.as_ref().unwrap().initialized && !second.git.as_ref().unwrap().initial_commit
    );
    assert!(!second.mcp_catalog_created);
    assert_eq!(sb.config(), config, "the config is byte for byte the same");
    assert_eq!(sb.blocks().len(), 1);
    assert_eq!(commit_count(&root), 1);

    let store = fl_store::open_store(&sb.paths.store_dir.join("again.fls")).unwrap();
    assert_eq!(store.list_projects().unwrap().len(), 1);
    // With no name given, the name the config already gives the root is used.
    let mut other = sb.request(&root);
    other.slug = None;
    assert_eq!(sb.init(&other).unwrap().slug, "again");
}

#[test]
fn a_name_taken_at_another_root_is_refused_and_nothing_is_made() {
    let sb = Sandbox::new();
    let mut req = sb.request(&sb.dir("first"));
    req.slug = Some("shared".into());
    sb.init(&req).unwrap();
    let config = sb.config();

    let second = sb.dir("second");
    let mut clash = sb.request(&second);
    clash.slug = Some("SHARED".into());
    let msg = conflict(sb.init(&clash));
    assert!(msg.contains("`shared` is already registered"), "{msg}");
    assert!(msg.contains("--name"), "{msg}");
    assert!(!second.exists(), "a refused request makes no directory");
    assert_eq!(sb.config(), config);

    // The directory name collides the same way.
    let mut by_dir = sb.request(&sb.base.join("elsewhere/shared"));
    by_dir.slug = None;
    conflict(sb.init(&by_dir));

    // And one root cannot be registered under a second name.
    let mut rename = sb.request(&sb.dir("first"));
    rename.slug = Some("renamed".into());
    let msg = conflict(sb.init(&rename));
    assert!(
        msg.contains("already registered as project `shared`"),
        "{msg}"
    );
    assert_eq!(sb.config(), config);
}

#[test]
fn the_config_keeps_every_other_project_and_comment() {
    let sb = Sandbox::new();
    let original = "\
# my fl config
[state]
store = \"/somewhere/fl.redb\" # the workspace store

[[project]]
name = \"old\"
root = \"/srv/old\"
store = \"/srv/old.fls\"
tracker = { github = \"acme/old\", credential = \"env\" }

[hub]
listen = \"127.0.0.1:9\"
";
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(&sb.paths.config_path, original).unwrap();

    sb.init(&sb.request(&sb.dir("new"))).unwrap();
    let after = sb.config();
    assert!(
        after.starts_with(original),
        "everything that was there is kept as it was:\n{after}"
    );
    let blocks = sb.blocks();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["name"].as_str(), Some("old"));
    assert_eq!(blocks[1]["name"].as_str(), Some("new"));
    // Still the file the CLI's loader reads: every key is one it knows.
    assert!(toml::from_str::<toml::Table>(&after).is_ok());
}

#[test]
fn a_block_is_written_with_the_tracker_only_when_one_is_asked_for() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("local"))).unwrap();

    let mut gh = sb.request(&sb.dir("hosted"));
    gh.github = Some("acme/widgets".into());
    let out = sb.init(&gh).unwrap();
    assert_eq!(out.tracker.as_ref().unwrap().github, "acme/widgets");
    assert_eq!(out.tracker.as_ref().unwrap().credential, Credential::App);

    let mut envc = sb.request(&sb.dir("envy"));
    envc.github = Some("acme/envy".into());
    envc.credential = Some(Credential::Env);
    sb.init(&envc).unwrap();

    let blocks = sb.blocks();
    assert!(blocks[0].get("tracker").is_none());
    assert_eq!(
        blocks[1]["tracker"]["github"].as_str(),
        Some("acme/widgets")
    );
    assert_eq!(blocks[1]["tracker"]["credential"].as_str(), Some("app"));
    assert_eq!(blocks[2]["tracker"]["credential"].as_str(), Some("env"));
    assert!(sb.config().contains("[project.tracker]"));
}

#[test]
fn a_repository_or_credential_that_cannot_be_used_is_refused() {
    let sb = Sandbox::new();
    for bad in [
        "widgets",
        "acme/",
        "/widgets",
        "a/b/c",
        "acme/wid gets",
        "../x",
        "a/..",
    ] {
        let mut req = sb.request(&sb.dir("p"));
        req.github = Some(bad.into());
        let msg = invalid(sb.init(&req));
        assert!(msg.contains("owner/repo"), "{bad:?}: {msg}");
    }
    let mut lone = sb.request(&sb.dir("p"));
    lone.credential = Some(Credential::Env);
    let msg = invalid(sb.init(&lone));
    assert!(msg.contains("`github`"), "{msg}");
    assert!(!sb.dir("p").exists() && !sb.paths.config_path.exists());

    assert_eq!("app".parse::<Credential>(), Ok(Credential::App));
    assert_eq!("env".parse::<Credential>(), Ok(Credential::Env));
    assert!("token".parse::<Credential>().is_err());
    assert!("".parse::<Credential>().is_err());
}

#[test]
fn a_tracker_is_added_to_a_project_that_has_none_and_never_rebound() {
    let sb = Sandbox::new();
    let root = sb.dir("grows");
    sb.init(&sb.request(&root)).unwrap();

    let mut gh = sb.request(&root);
    gh.github = Some("acme/grows".into());
    let out = sb.init(&gh).unwrap();
    assert!(!out.registered);
    assert_eq!(sb.blocks().len(), 1);
    assert_eq!(
        sb.blocks()[0]["tracker"]["github"].as_str(),
        Some("acme/grows")
    );

    // The same binding again is a no-op, in either spelling of the case.
    let before = sb.config();
    gh.github = Some("ACME/grows".into());
    sb.init(&gh).unwrap();
    assert_eq!(sb.config(), before);

    // Another repository, or another credential, is a different binding: refused.
    let mut other = sb.request(&root);
    other.github = Some("acme/else".into());
    let msg = conflict(sb.init(&other));
    assert!(msg.contains("will not rebind"), "{msg}");
    let mut cred = sb.request(&root);
    cred.github = Some("acme/grows".into());
    cred.credential = Some(Credential::Env);
    conflict(sb.init(&cred));
    assert_eq!(sb.config(), before);
}

#[test]
fn project_create_refuses_to_add_another_projects_tracker() {
    let sb = Sandbox::new();
    let mut parent = sb.request(&sb.dir("parent"));
    parent.github = Some("Org/Team".into());
    sb.init(&parent).unwrap();
    let mut child = sb.request(&parent.path.join("child"));
    child.git_init = false;
    sb.init(&child).unwrap();

    let config = sb.config();
    let events = sb.workspace().registry_events_after(0).unwrap();
    child.github = Some("org/team".into());
    child.purpose = Some("Would update the child".into());
    let message = conflict(sb.init(&child));
    assert!(
        message.contains("org/team") && message.contains("`parent`"),
        "{message}"
    );
    assert_eq!(sb.config(), config);
    assert_eq!(sb.workspace().registry_events_after(0).unwrap(), events);

    child.github = Some("Org/Child".into());
    let added = sb.init(&child).unwrap();
    assert_eq!(added.tracker.unwrap().github, "Org/Child");
    child.github = Some("org/child".into());
    let config = sb.config();
    sb.init(&child).unwrap();
    assert_eq!(sb.config(), config);
}

#[test]
fn adding_a_tracker_keeps_the_blocks_own_comments() {
    let sb = Sandbox::new();
    let root = sb.dir("annotated");
    fs::create_dir_all(&root).unwrap();
    let own_store = sb.base.join("stores/a.fls");
    let original = format!(
        "# top\n[[project]] # mine\nname = \"annotated\" # why\nroot = \"{}\"\nstore = \"{}\"\n\n[[project]]\nroot = \"/other\"\nstore = \"/s/o.fls\"\n",
        root.display(),
        own_store.display()
    );
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(&sb.paths.config_path, &original).unwrap();

    let mut req = sb.request(&root);
    req.github = Some("acme/annotated".into());
    let out = sb.init(&req).unwrap();
    assert!(!out.registered);
    assert_eq!(
        out.store.as_deref(),
        Some(own_store.display().to_string().as_str()),
        "an existing block keeps its store"
    );
    assert!(own_store.is_file());
    let after = sb.config();
    for kept in [
        "# top",
        "[[project]] # mine",
        "name = \"annotated\" # why",
        "root = \"/other\"",
    ] {
        assert!(after.contains(kept), "{kept}: {after}");
    }
    let blocks = sb.blocks();
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        blocks[0]["tracker"]["github"].as_str(),
        Some("acme/annotated")
    );
    assert!(blocks[1].get("tracker").is_none());
}

#[test]
fn a_config_with_no_final_newline_gets_a_separate_block() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(&sb.paths.config_path, "[wire]\nsync_wire = true").unwrap();
    sb.init(&sb.request(&sb.dir("tail"))).unwrap();
    let after = sb.config();
    assert!(
        after.starts_with("[wire]\nsync_wire = true\n\n[[project]]\n"),
        "{after:?}"
    );
    assert_eq!(sb.blocks().len(), 1);
}

#[test]
fn unsafe_paths_are_refused_before_anything_is_written() {
    let sb = Sandbox::new();
    let file = sb.base.join("a-file");
    fs::write(&file, "x").unwrap();
    let cases: Vec<(PathBuf, &str)> = vec![
        (PathBuf::from(""), "empty"),
        (PathBuf::from("   "), "empty"),
        (PathBuf::from("/tmp/bad\0path"), "NUL"),
        (PathBuf::from("relative/dir"), "absolute"),
        (PathBuf::from("."), "absolute"),
        (sb.base.join("a/../b"), ".."),
        (file.clone(), "not a directory"),
        (file.join("below"), "cannot be resolved"),
    ];
    for (path, why) in cases {
        let msg = invalid(sb.init(&sb.request(&path)));
        assert!(msg.contains(why), "{path:?}: {msg}");
    }
    assert!(!sb.paths.config_path.exists());
    assert!(!sb.paths.store_dir.exists());
    assert_eq!(fs::read_to_string(&file).unwrap(), "x");
}

#[test]
fn a_name_that_would_be_the_workspace_store_is_refused() {
    let sb = Sandbox::new();
    let mut req = sb.request(&sb.dir("fl"));
    req.slug = Some("fl".into());
    let msg = conflict(sb.init(&req));
    assert!(msg.contains("workspace store"), "{msg}");
    assert!(!sb.dir("fl").exists());
}

#[test]
fn a_root_that_holds_the_stores_is_refused() {
    let sb = Sandbox::new();
    for root in [sb.base.join("data"), sb.paths.store_dir.join("inside")] {
        let mut req = sb.request(&root);
        req.slug = Some("holder".into());
        let msg = invalid(sb.init(&req));
        assert!(msg.contains("contain one another"), "{msg}");
    }
}

#[test]
fn a_store_that_holds_another_project_is_not_taken_over() {
    let sb = Sandbox::new();
    fs::create_dir_all(&sb.paths.store_dir).unwrap();
    {
        let held = fl_store::open_store(&sb.paths.store_dir.join("taken.fls")).unwrap();
        held.add_project("/workspace/taken").unwrap();
    }
    let mut req = sb.request(&sb.dir("taken"));
    req.slug = Some("taken".into());
    let msg = conflict(sb.init(&req));
    assert!(msg.contains("/workspace/taken"), "{msg}");
    assert!(sb.blocks().is_empty(), "the project was not registered");
}

#[test]
fn the_project_store_holds_the_project_and_the_seven_local_areas() {
    let sb = Sandbox::new();
    let root = sb.dir("seeded");
    let out = sb.init(&sb.request(&root)).unwrap();
    assert_eq!(out.areas, DEFAULT_ROUTING_AREAS);
    assert_eq!(
        DEFAULT_ROUTING_AREAS,
        [
            "backlog", "code", "design", "product", "security", "tests", "ux"
        ]
    );

    let store = fl_store::open_store(&sb.paths.store_dir.join("seeded.fls")).unwrap();
    let projects = store.list_projects().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].root, root.display().to_string());
    assert_eq!(Some(projects[0].id.iri().as_str()), out.project.as_deref());
    let map = store
        .routes(&projects[0].id)
        .unwrap()
        .expect("a routing map");
    let names: Vec<&str> = map.areas.iter().map(|a| a.area.as_str()).collect();
    assert_eq!(names, DEFAULT_ROUTING_AREAS);
    assert!(map.areas.iter().all(|a| a.tier == Tier::Local));
    assert_eq!(
        map.areas
            .iter()
            .filter(|a| a.sensitive)
            .map(|a| a.area.as_str())
            .collect::<Vec<_>>(),
        ["security"]
    );
}

#[test]
fn a_routing_map_the_user_changed_survives_a_rerun() {
    let sb = Sandbox::new();
    let root = sb.dir("custom");
    sb.init(&sb.request(&root)).unwrap();
    let store = fl_store::open_store(&sb.paths.store_dir.join("custom.fls")).unwrap();
    let id = store.list_projects().unwrap().remove(0).id;
    let changed = store
        .routes(&id)
        .unwrap()
        .unwrap()
        .with("design", Tier::Github, false);
    store.set_routes(&id, &changed).unwrap();
    drop(store);

    let out = sb.init(&sb.request(&root)).unwrap();
    assert_eq!(out.areas, DEFAULT_ROUTING_AREAS);
    let store = fl_store::open_store(&sb.paths.store_dir.join("custom.fls")).unwrap();
    assert_eq!(store.routes(&id).unwrap().unwrap(), changed);
}

#[test]
fn the_workspace_area_is_upserted_and_keeps_its_purpose() {
    let sb = Sandbox::new();
    let root = sb.dir("area");
    let mut req = sb.request(&root);
    req.purpose = Some("the area project".into());
    let out = sb.init(&req).unwrap();
    assert_eq!(out.purpose, "the area project");

    let area = sb.workspace().get_area("area").unwrap().unwrap();
    assert_eq!(area.area_key, "area");
    assert_eq!(area.name, "area");
    assert_eq!(area.path.as_deref(), out.root.as_deref());
    assert_eq!(area.purpose, "the area project");
    assert_eq!(area.by, "tester");

    // No purpose on a re-run keeps the one the area has; a new one replaces it.
    assert_eq!(
        sb.init(&sb.request(&root)).unwrap().purpose,
        "the area project"
    );
    let mut again = sb.request(&root);
    again.purpose = Some("renamed purpose".into());
    sb.init(&again).unwrap();
    let areas = sb.workspace().list_areas().unwrap();
    assert_eq!(areas.len(), 1, "one area, upserted: {areas:?}");
    assert_eq!(areas[0].purpose, "renamed purpose");

    // Without any purpose a new project still gets a valid one.
    let out = sb.init(&sb.request(&sb.dir("plain"))).unwrap();
    assert_eq!(out.purpose, "Project plain");

    let mut bad = sb.request(&sb.dir("multi"));
    bad.purpose = Some("two\nlines".into());
    invalid(sb.init(&bad));
    let mut empty = sb.request(&sb.dir("multi"));
    empty.purpose = Some("  ".into());
    invalid(sb.init(&empty));
    assert!(!sb.dir("multi").exists());
}

#[test]
fn the_starter_mcp_catalog_is_made_only_when_absent() {
    let sb = Sandbox::new();
    let fresh = sb.dir("catalog");
    let out = sb.init(&sb.request(&fresh)).unwrap();
    assert!(out.mcp_catalog_created);
    let made = fs::read_to_string(fresh.join(".fl/mcp.toml")).unwrap();
    assert!(
        made.starts_with("# The MCP servers this project uses"),
        "{made}"
    );
    assert!(
        fl_mcp::catalog::Catalog::load(&fresh).unwrap().is_some(),
        "the starter is a valid catalog"
    );

    let kept = sb.dir("kept");
    fs::create_dir_all(kept.join(".fl")).unwrap();
    let mine = "# mine\n[server.x]\nenabled = true\ntransport = \"stdio\"\ncommand = \"x\"\n";
    fs::write(kept.join(".fl/mcp.toml"), mine).unwrap();
    let out = sb.init(&sb.request(&kept)).unwrap();
    assert!(!out.mcp_catalog_created);
    assert_eq!(fs::read_to_string(kept.join(".fl/mcp.toml")).unwrap(), mine);
}

#[test]
fn a_config_that_is_not_toml_is_never_overwritten() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(&sb.paths.config_path, "this is [not toml").unwrap();
    let msg = config_invalid(sb.init(&sb.request(&sb.dir("p"))));
    assert!(msg.contains("not valid TOML"), "{msg}");
    assert!(
        msg.contains(&sb.paths.config_path.display().to_string()),
        "{msg}"
    );
    assert_eq!(sb.config(), "this is [not toml");
    assert!(!sb.dir("p").exists());

    fs::write(&sb.paths.config_path, "project = [1, 2]\n").unwrap();
    let msg = config_invalid(sb.init(&sb.request(&sb.dir("p"))));
    assert!(msg.contains("`[[project]]` tables"), "{msg}");
    assert_eq!(sb.config(), "project = [1, 2]\n");
}

#[cfg(unix)]
#[test]
fn a_symlinked_config_is_written_through_and_stays_a_link() {
    let sb = Sandbox::new();
    let real = sb.base.join("dotfiles/config.toml");
    fs::create_dir_all(real.parent().unwrap()).unwrap();
    fs::write(&real, "# kept\n").unwrap();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real, &sb.paths.config_path).unwrap();

    sb.init(&sb.request(&sb.dir("linked"))).unwrap();
    assert!(
        fs::symlink_metadata(&sb.paths.config_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let text = fs::read_to_string(&real).unwrap();
    assert!(
        text.starts_with("# kept\n") && text.contains("name = \"linked\""),
        "{text:?}"
    );
}

#[test]
fn no_temporary_file_is_left_beside_the_config() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("tidy"))).unwrap();
    let mut names: Vec<String> = fs::read_dir(sb.paths.config_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["config.toml", "config.toml.projects.lock"]);
}

#[test]
fn the_hubs_config_is_in_its_home() {
    assert_eq!(
        user_config_path(Some(Path::new("/h"))),
        Some(PathBuf::from("/h/.config/fl/config.toml"))
    );
}

// --- POST /api/v1/projects --------------------------------------------------------------------

const OWNER: &str = "owner-tok-secret";
const PEER: &str = "peer-tok-secret";

struct Hub {
    _tmp: TempDir,
    base: PathBuf,
    state: HubState,
    _config_fixture: std::sync::MutexGuard<'static, ()>,
}

impl Hub {
    fn new() -> Self {
        let config_fixture = crate::project_init::CONFIG_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        for dir in ["home", "data", "repo", "work"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }
        // The Hub's repository is the test's workspace: a deletion that finds no workspace root
        // refuses to remove a directory.
        fs::create_dir_all(base.join("repo/Notes")).unwrap();
        let mut state = HubState::new(HubServerConfig {
            listen: "127.0.0.1:0".into(),
            store_path: base.join("data/store.redb"),
            repo_root: base.join("repo"),
            ui_dir: None,
            owner_login: "lmcfarlin".into(),
            reviewer_apps: fl_core::pr_policy::ReviewerApps::default(),
            owner_token: Some(OWNER.into()),
            peer_token: Some(PEER.into()),
            trust_tailscale_headers: false,
            enable_terminal: false,
            session_ttl_secs: 3600,
            home_override: Some(base.join("home")),
            isolate_lifecycle_runtime: false,
            github: crate::github_pr::HubGithub::default(),
        });
        state.store_backend = Some(fl_store::BackendKind::Ferro);
        Self {
            _config_fixture: config_fixture,
            _tmp: tmp,
            base,
            state,
        }
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> HttpResponse {
        let mut req = HttpRequest::new(method, path);
        if let Some(token) = token {
            req = req.with_header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            req = req.with_json_body(body);
        }
        handle_http_request(&self.state, &req)
    }

    fn post(&self, token: &str, body: &Value) -> HttpResponse {
        self.send("POST", "/api/v1/projects", Some(token), Some(body))
    }

    fn listed(&self) -> Vec<String> {
        let resp = self.send("GET", "/api/v1/projects", Some(OWNER), None);
        assert_eq!(resp.status, 200);
        resp.json_value().unwrap()["projects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["slug"].as_str().unwrap().to_string())
            .collect()
    }

    fn get(&self, path: &str) -> HttpResponse {
        self.send("GET", path, Some(OWNER), None)
    }

    fn patch(&self, token: &str, slug: &str, body: &Value) -> HttpResponse {
        self.send(
            "PATCH",
            &format!("/api/v1/projects/{slug}"),
            Some(token),
            Some(body),
        )
    }

    /// The entry of one project in `GET /api/v1/projects`.
    fn entry(&self, slug: &str) -> Value {
        let resp = self.get("/api/v1/projects");
        assert_eq!(resp.status, 200);
        resp.json_value().unwrap()["projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["slug"] == slug)
            .cloned()
            .unwrap_or(Value::Null)
    }

    fn workspace(&self) -> crate::HubStoreGuard<'_> {
        self.state.open_store().unwrap()
    }

    fn work(&self, name: &str) -> PathBuf {
        self.base.join("work").join(name)
    }

    fn config(&self) -> PathBuf {
        self.base.join("home/.config/fl/config.toml")
    }
}

fn body_of(resp: &HttpResponse) -> Value {
    resp.json_value().unwrap()
}

fn error_of(resp: &HttpResponse) -> String {
    body_of(resp)["error"].as_str().unwrap_or("").to_string()
}

fn text_of(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

// --- git is optional --------------------------------------------------------------------------

#[test]
fn git_is_not_required_and_not_touched_unless_asked() {
    let sb = Sandbox::new();
    let root = sb.dir("nogit");
    let mut req = sb.request(&root);
    req.git_init = false;
    let out = sb.init(&req).unwrap();

    assert!(out.registered);
    assert!(out.git.is_none(), "no git outcome when none was asked for");
    assert!(!root.join(".git").exists(), "no repository was made");
    assert!(root.is_dir() && root.join(".fl/mcp.toml").is_file());
    assert_eq!(sb.blocks().len(), 1);
    let listed = sb.list();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].has_git);

    // A repository with history is left exactly as it is, without --git-init too.
    let repo = sb.dir("history-nogit");
    git_with_history(&repo);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    let mut req = sb.request(&repo);
    req.git_init = false;
    assert!(sb.init(&req).unwrap().git.is_none());
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), head);
    assert_eq!(commit_count(&repo), 2);

    // A repository with no commit stays without one: no `git init`, no initial commit.
    let bare = sb.dir("headless");
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "-q"]);
    let mut req = sb.request(&bare);
    req.git_init = false;
    sb.init(&req).unwrap();
    assert!(
        Command::new("git")
            .args(["rev-parse", "--verify", "-q", "HEAD"])
            .current_dir(&bare)
            .env_remove("GIT_DIR")
            .output()
            .unwrap()
            .stdout
            .is_empty(),
        "still no HEAD"
    );
}

#[test]
fn git_init_runs_git_only_when_asked_and_a_repeat_changes_nothing() {
    let sb = Sandbox::new();
    let root = sb.dir("asked");
    let out = sb.init(&sb.request(&root)).unwrap(); // git_init: true
    let git_outcome = out.git.unwrap();
    assert!(git_outcome.initialized && git_outcome.initial_commit);
    assert!(sb.list()[0].has_git);
    let again = sb.init(&sb.request(&root)).unwrap().git.unwrap();
    assert!(!again.initialized && !again.initial_commit);
    assert_eq!(again.head, git_outcome.head);
    assert_eq!(commit_count(&root), 1);
}

#[test]
fn git_init_gives_a_directory_nested_in_another_repository_its_own_repository() {
    let sb = Sandbox::new();
    let parent = sb.dir("parent");
    fs::create_dir_all(&parent).unwrap();
    git(&parent, &["init", "-q"]);
    git(
        &parent,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "parent",
        ],
    );
    let parent_head = git(&parent, &["rev-parse", "HEAD"]);
    let nested = parent.join("child");
    let out = sb.init(&sb.request(&nested)).unwrap();
    let outcome = out.git.unwrap();
    assert!(
        outcome.initialized && outcome.initial_commit,
        "the nested directory got its own repository: {outcome:?}"
    );
    assert!(nested.join(".git").exists());
    assert_ne!(outcome.head, parent_head);
    assert_eq!(commit_count(&nested), 1);
    assert_eq!(
        commit_count(&parent),
        1,
        "the parent repository is untouched"
    );
    assert_eq!(git(&parent, &["rev-parse", "HEAD"]), parent_head);
    // A repeat changes nothing.
    let again = sb.init(&sb.request(&nested)).unwrap().git.unwrap();
    assert!(!again.initialized && !again.initial_commit);
    assert_eq!(again.head, outcome.head);
}

#[test]
fn has_git_sees_a_repository_with_or_without_a_commit_and_changes_nothing() {
    let tmp = TempDir::new().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let plain = base.join("plain");
    fs::create_dir_all(&plain).unwrap();
    assert!(!has_git(&plain));
    assert!(!has_git(&base.join("missing")));
    let headless = base.join("headless");
    fs::create_dir_all(&headless).unwrap();
    git(&headless, &["init", "-q"]);
    assert!(has_git(&headless), "a repository with no commit counts");
    // A linked worktree's `.git` is a file.
    let linked = base.join("linked");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join(".git"), "gitdir: /elsewhere\n").unwrap();
    assert!(has_git(&linked));
    // Asking changed nothing.
    assert!(!plain.join(".git").exists());
    assert_eq!(fs::read_dir(&plain).unwrap().count(), 0);
}

// --- virtual groups ---------------------------------------------------------------------------

#[test]
fn a_virtual_group_writes_its_area_and_nothing_else() {
    let sb = Sandbox::new();
    let mut req = sb.vrequest("Council");
    req.purpose = Some("the strategists".into());
    let out = sb.virtual_group(&req).unwrap();

    assert_eq!(out.slug, "council");
    assert_eq!(out.kind, ProjectKind::Virtual);
    assert!(out.registered);
    assert!(out.root.is_none() && out.store.is_none() && out.project.is_none());
    assert!(out.git.is_none() && out.config.is_none() && out.areas.is_empty());

    let area = sb.workspace().get_area("council").unwrap().unwrap();
    assert_eq!(area.name, "Council");
    assert_eq!(area.path, None);
    assert!(area.is_virtual());
    assert_eq!(area.purpose, "the strategists");
    assert_eq!(area.by, "tester");

    // The coordination sidecar does not register a project or create a config file.
    assert!(!sb.paths.config_path.exists(), "no config file");
    assert!(
        sb.paths
            .config_path
            .with_extension("toml.projects.lock")
            .is_file()
    );
    let mut made: Vec<String> = fs::read_dir(&sb.paths.store_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    made.sort();
    assert_eq!(
        made,
        ["fl.fls", "fl.fls.director.lock"],
        "only workspace files"
    );
    assert!(!sb.base.join("work").exists(), "no project directory");

    let listed = sb.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].kind, ProjectKind::Virtual);
    assert_eq!(listed[0].name, "Council");
    assert!(listed[0].path.is_none() && listed[0].store_path.is_none() && !listed[0].has_git);
}

#[test]
fn a_virtual_group_is_idempotent_and_updates_what_it_is_given() {
    let sb = Sandbox::new();
    let mut req = sb.vrequest("Ops Team");
    req.purpose = Some("on call".into());
    let first = sb.virtual_group(&req).unwrap();
    assert_eq!(first.slug, "ops-team");
    // A new name keeps the slug only when the slug is given: the slug is what names the group.
    req.slug = Some("ops-team".into());
    let area = sb.workspace().get_area("ops-team").unwrap().unwrap();

    let second = sb.virtual_group(&req).unwrap();
    assert!(!second.registered);
    assert_eq!(
        sb.workspace().get_area("ops-team").unwrap().unwrap(),
        area,
        "an identical request does not even rewrite the area"
    );
    // No purpose keeps the group's; a new purpose and name replace them.
    req.purpose = None;
    assert_eq!(sb.virtual_group(&req).unwrap().purpose, "on call");
    req.purpose = Some("pager duty".into());
    req.display_name = "Ops".into();
    assert!(!sb.virtual_group(&req).unwrap().registered);
    let area = sb.workspace().get_area("ops-team").unwrap().unwrap();
    assert_eq!(
        (area.name.as_str(), area.purpose.as_str()),
        ("Ops", "pager duty")
    );
    assert_eq!(sb.workspace().list_areas().unwrap().len(), 1);
}

#[test]
fn a_config_that_is_not_toml_is_a_500_naming_the_file_for_every_route() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("alpha") }));
    let config = hub.config();
    fs::write(&config, "this is [not toml").unwrap();
    let named = config.display().to_string();
    let check = |what: &str, resp: HttpResponse| {
        assert_eq!(resp.status, 500, "{what}: {}", text_of(&resp));
        let msg = error_of(&resp);
        assert!(
            msg.contains(&named) && msg.contains("not valid TOML"),
            "{what}: {msg}"
        );
    };
    check("GET", hub.get("/api/v1/projects"));
    check(
        "POST",
        hub.post(OWNER, &json!({ "path": hub.work("beta") })),
    );
    check(
        "POST virtual",
        hub.post(OWNER, &json!({ "kind": "virtual", "name": "Council" })),
    );
    check(
        "PATCH",
        hub.patch(OWNER, "alpha", &json!({ "name": "Renamed" })),
    );
    check("DELETE", hub.delete(OWNER, "alpha", None));
    assert_eq!(fs::read_to_string(&config).unwrap(), "this is [not toml");
    assert!(!hub.work("beta").exists());
}

#[test]
fn a_virtual_groups_slug_is_explicit_or_derived_and_checked() {
    let sb = Sandbox::new();
    let mut req = sb.vrequest("Anything Goes");
    req.slug = Some("ag".into());
    assert_eq!(sb.virtual_group(&req).unwrap().slug, "ag");
    for (name, slug, why) in [
        ("Bad", Some("Has Space"), "project name"),
        ("Bad", Some("9lives"), "project name"),
        ("9 lives", None, "cannot derive a slug"),
        ("   ", None, "name"),
        ("two\nlines", None, "name"),
        ("all", None, "@all"),
        ("Everyone", Some("all"), "@all"),
        ("fl", None, "`fl`"),
    ] {
        let mut req = sb.vrequest(name);
        req.slug = slug.map(String::from);
        let msg = match sb.virtual_group(&req) {
            Err(InitError::Invalid(m)) => m,
            other => panic!("{name:?}/{slug:?}: expected Invalid, got {other:?}"),
        };
        assert!(msg.contains(why), "{name:?}/{slug:?}: {msg}");
    }
    let mut long = sb.vrequest("ok");
    long.display_name = "x".repeat(81);
    assert!(matches!(
        sb.virtual_group(&long),
        Err(InitError::Invalid(_))
    ));
    let mut bad_purpose = sb.vrequest("fine");
    bad_purpose.purpose = Some("a\nb".into());
    assert!(matches!(
        sb.virtual_group(&bad_purpose),
        Err(InitError::Invalid(_))
    ));
    assert_eq!(sb.workspace().list_areas().unwrap().len(), 1, "only `ag`");
}

#[test]
fn a_group_is_refused_on_a_slug_the_list_shows_as_a_project() {
    let sb = Sandbox::new();
    // The default project is a project though it has no config block and no store here.
    let mut req = sb.vrequest("ferroloop");
    req.slug = Some("ferroloop".into());
    let why = conflict(sb.virtual_group(&req));
    assert!(why.contains("already a project"), "{why}");
    // A project the workspace store holds a row for (`fl project add`).
    sb.workspace().add_project("/work/held-one").unwrap();
    let mut req = sb.vrequest("Held One");
    req.slug = Some("held-one".into());
    let why = conflict(sb.virtual_group(&req));
    assert!(why.contains("already a project"), "{why}");
    assert!(sb.workspace().get_area("ferroloop").unwrap().is_none());
    assert!(sb.workspace().get_area("held-one").unwrap().is_none());
    // A name no project has still makes a group.
    sb.virtual_group(&sb.vrequest("Council")).unwrap();
}

#[test]
fn a_project_does_not_re_point_an_area_that_records_another_directory() {
    let sb = Sandbox::new();
    let elsewhere = sb.dir("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    // `alpha` is an area for `elsewhere` (made by `fl agent register`), with no config block.
    sb.workspace()
        .upsert_area(fl_core::agent::AreaRecord {
            area_key: "alpha".into(),
            name: "Alpha".into(),
            path: Some(elsewhere.display().to_string()),
            parent: None,
            purpose: "p".into(),
            updated_at: fl_core::At::from_unix_millis(1),
            by: "t".into(),
        })
        .unwrap();
    let root = sb.dir("alpha");
    let why = conflict(sb.init(&sb.request(&root)));
    assert!(
        why.contains("already an area") && why.contains("elsewhere"),
        "{why}"
    );
    assert!(!root.exists(), "nothing was made");
    assert!(!sb.paths.config_path.exists());
    let area = sb.workspace().get_area("alpha").unwrap().unwrap();
    assert_eq!(area.path.as_deref(), Some(elsewhere.to_str().unwrap()));
    // The same directory is the same project: it registers.
    let mut same = sb.request(&elsewhere);
    same.slug = Some("alpha".into());
    sb.init(&same).unwrap();
    assert_eq!(
        sb.workspace()
            .get_area("alpha")
            .unwrap()
            .unwrap()
            .path
            .as_deref(),
        Some(elsewhere.to_str().unwrap())
    );
}

#[test]
fn a_slug_names_one_kind() {
    let sb = Sandbox::new();
    // A virtual group first: a project onto its slug is refused, with a way out, before
    // anything is made.
    sb.virtual_group(&sb.vrequest("Taken")).unwrap();
    let root = sb.dir("taken");
    let msg = conflict(sb.init(&sb.request(&root)));
    assert!(msg.contains("virtual group"), "{msg}");
    assert!(
        msg.contains("fl agent area set taken --path"),
        "the way out is named: {msg}"
    );
    assert!(!root.exists(), "no directory");
    assert!(sb.blocks().is_empty(), "no config block");
    assert!(!sb.paths.store_dir.join("taken.fls").exists(), "no store");

    // The way out works: give the area a path and the project can be made.
    let mut area = sb.workspace().get_area("taken").unwrap().unwrap();
    area.path = Some(root.display().to_string());
    sb.workspace().upsert_area(area).unwrap();
    sb.init(&sb.request(&root)).unwrap();
    assert_eq!(sb.list()[0].kind, ProjectKind::Project);

    // The other way round: a virtual group onto a project's slug is refused ...
    let msg = conflict(sb.virtual_group(&sb.vrequest("Taken")));
    assert!(msg.contains("already"), "{msg}");
    // ... whether the project is in the config, only a store file, or only an area with a path.
    let mut by_config = sb.vrequest("x");
    by_config.slug = Some("taken".into());
    assert!(conflict(sb.virtual_group(&by_config)).contains("directory-backed project"));
    fs::write(sb.paths.store_dir.join("stored.fls"), "x").unwrap();
    let mut by_store = sb.vrequest("Stored");
    by_store.slug = Some("stored".into());
    assert!(conflict(sb.virtual_group(&by_store)).contains("store"));
    sb.workspace()
        .upsert_area(AreaRecordFixture::with_path("pathy", "/work/pathy"))
        .unwrap();
    let mut by_area = sb.vrequest("Pathy");
    by_area.slug = Some("pathy".into());
    assert!(conflict(sb.virtual_group(&by_area)).contains("/work/pathy"));
    assert_eq!(sb.blocks().len(), 1, "the config is as it was");
}

/// Areas as tests need them.
struct AreaRecordFixture;

impl AreaRecordFixture {
    fn with_path(key: &str, path: &str) -> fl_core::agent::AreaRecord {
        fl_core::agent::AreaRecord {
            area_key: key.into(),
            name: key.into(),
            path: Some(path.into()),
            parent: None,
            purpose: "p".into(),
            updated_at: fl_core::at::At::from_unix_millis(1),
            by: "t".into(),
        }
    }
}

#[test]
fn a_display_name_gives_the_slug_unless_a_slug_or_the_config_says() {
    let sb = Sandbox::new();
    let mut req = sb.request(&sb.dir("whatever"));
    req.display_name = Some("My Project".into());
    let out = sb.init(&req).unwrap();
    assert_eq!(out.slug, "my-project");
    let listed = sb.list();
    assert_eq!(
        (listed[0].slug.as_str(), listed[0].name.as_str()),
        ("my-project", "My Project")
    );

    // Naming it again without a slug keeps the slug the config has, and the new name shows.
    let mut again = sb.request(&sb.dir("whatever"));
    again.display_name = Some("Renamed Entirely".into());
    assert_eq!(sb.init(&again).unwrap().slug, "my-project");
    assert_eq!(sb.list()[0].name, "Renamed Entirely");

    // An explicit slug wins over the name; a name that gives no slug asks for one.
    let mut explicit = sb.request(&sb.dir("other"));
    explicit.display_name = Some("Pretty Name".into());
    explicit.slug = Some("plain".into());
    assert_eq!(sb.init(&explicit).unwrap().slug, "plain");
    let mut hopeless = sb.request(&sb.dir("third"));
    hopeless.display_name = Some("1 2 3".into());
    assert!(invalid(sb.init(&hopeless)).contains("cannot derive a slug"));
    let mut long = sb.request(&sb.dir("fourth"));
    long.display_name = Some("n".repeat(81));
    assert!(invalid(sb.init(&long)).contains("name"));
}

// --- the list ---------------------------------------------------------------------------------

fn register(
    sb: &Sandbox,
    name: &str,
    project: &str,
    extra: &[&str],
    role: fl_core::agent::AgentRole,
) -> fl_core::agent::AgentRecord {
    sb.workspace()
        .register_agent(fl_core::agent::RegisterAgentArgs {
            display_name: name.into(),
            email: None,
            project: project.into(),
            role,
            extra_areas: extra.iter().map(|s| s.to_string()).collect(),
            create_area: true,
            replace: false,
            at: fl_core::at::At::from_unix_millis(5),
            by: "t".into(),
        })
        .unwrap()
}

#[test]
fn the_list_has_both_kinds_by_slug_with_their_facts() {
    use fl_core::agent::AgentRole;
    let sb = Sandbox::new();
    let mut a = sb.request(&sb.dir("alpha"));
    a.github = Some("acme/alpha".into());
    a.credential = Some(Credential::Env);
    a.purpose = Some("the alpha".into());
    sb.init(&a).unwrap();
    let mut b = sb.request(&sb.dir("beta"));
    b.git_init = false;
    sb.init(&b).unwrap();
    let mut g = sb.vrequest("Council");
    g.purpose = Some("seats".into());
    sb.virtual_group(&g).unwrap();
    register(&sb, "ada", "alpha", &[], AgentRole::Lead);
    register(&sb, "bea", "council", &["alpha"], AgentRole::Strategist);
    register(&sb, "cy", "council", &[], AgentRole::Journalist);
    let retired = register(&sb, "di", "alpha", &[], AgentRole::Tester);
    sb.workspace()
        .retire_agent(&retired.id, fl_core::at::At::from_unix_millis(9), "t")
        .unwrap();

    let listed = sb.list();
    let slugs: Vec<_> = listed.iter().map(|p| p.slug.as_str()).collect();
    assert_eq!(slugs, ["alpha", "beta", "council"]);
    let alpha = &listed[0];
    assert_eq!(alpha.kind, ProjectKind::Project);
    assert_eq!(
        alpha.path.as_deref(),
        Some(sb.dir("alpha").to_str().unwrap())
    );
    assert!(alpha.has_git);
    assert_eq!(alpha.purpose, "the alpha");
    assert_eq!(
        alpha
            .tracker
            .as_ref()
            .map(|t| (t.github.as_str(), t.credential)),
        Some(("acme/alpha", Credential::Env))
    );
    assert_eq!(
        alpha.store_path.as_deref(),
        Some(sb.paths.store_dir.join("alpha.fls").to_str().unwrap())
    );
    // ada (project) and bea (extra area) count; the retired agent does not.
    assert_eq!(alpha.active_agent_count, 2);
    assert!(!listed[1].has_git && listed[1].tracker.is_none());
    assert_eq!(listed[1].active_agent_count, 0);
    let council = &listed[2];
    assert_eq!(council.kind, ProjectKind::Virtual);
    assert_eq!(council.active_agent_count, 2);
    assert!(council.path.is_none() && council.store_path.is_none());
}

#[test]
fn a_store_known_to_the_caller_is_a_project_even_without_a_config_block() {
    let sb = Sandbox::new();
    sb.virtual_group(&sb.vrequest("Ghost")).unwrap();
    let hints = vec![
        ("ferroloop".to_string(), None),
        (
            "ghost".to_string(),
            Some(sb.paths.store_dir.join("ghost.fls")),
        ),
    ];
    let listed =
        list_projects(&sb.paths.config_path, &hints, &[], &*sb.open_ws().unwrap()).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].slug, "ferroloop");
    assert_eq!(listed[0].kind, ProjectKind::Project);
    assert!(listed[0].path.is_none() && listed[0].store_path.is_none());
    // A store file beats a same-named area with no path: one slug, one kind.
    assert_eq!(listed[1].slug, "ghost");
    assert_eq!(listed[1].kind, ProjectKind::Project);
    assert!(listed[1].store_path.is_some());
}

// --- the list reports the physical store file -------------------------------------------------

/// A config with one hand-written `[[project]]` block, `slug`, whose `store` names `configured`
/// (a legacy `.redb` alias, say).
fn config_with_store(sb: &Sandbox, slug: &str, configured: &Path) {
    let root = sb.dir(slug);
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(
        &sb.paths.config_path,
        format!(
            "[[project]]\nname = \"{slug}\"\nroot = \"{}\"\nstore = \"{}\"\n",
            root.display(),
            configured.display()
        ),
    )
    .unwrap();
}

fn listed_store(sb: &Sandbox, slug: &str) -> Option<String> {
    sb.list()
        .into_iter()
        .find(|p| p.slug == slug)
        .unwrap_or_else(|| panic!("no project {slug}"))
        .store_path
}

/// A real FerroStore file at `fls` (the physical store of the default backend).
fn make_fls(fls: &Path) {
    drop(fl_store::open_store(fls).unwrap());
    assert!(fls.is_file());
}

/// A real redb file at `redb`.
fn make_redb(redb: &Path) {
    drop(fl_store::open_redb(redb).unwrap());
    assert!(redb.is_file());
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Holds the lock that serialises tests that touch process environment variables and removes
/// `FL_STORE_BACKEND` until dropped, then puts it back: the list reads it, and a developer's own
/// selection must not decide what these tests see.
struct NoBackendEnv {
    saved: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

fn no_backend_env() -> NoBackendEnv {
    let lock = crate::SECRET_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let saved = std::env::var_os(fl_store::BACKEND_ENV);
    // SAFETY: every test that reads or sets this variable holds SECRET_ENV_LOCK.
    unsafe { std::env::remove_var(fl_store::BACKEND_ENV) };
    NoBackendEnv { saved, _lock: lock }
}

impl Drop for NoBackendEnv {
    fn drop(&mut self) {
        // SAFETY: still holding SECRET_ENV_LOCK.
        unsafe {
            match self.saved.take() {
                Some(v) => std::env::set_var(fl_store::BACKEND_ENV, v),
                None => std::env::remove_var(fl_store::BACKEND_ENV),
            }
        }
    }
}

#[test]
fn a_redb_alias_in_the_config_is_listed_as_the_fls_that_exists_on_disk() {
    let _env = no_backend_env();
    let sb = Sandbox::new();
    let dir = sb.base.join("stores");
    fs::create_dir_all(&dir).unwrap();
    let redb = dir.join("site.redb");
    let fls = dir.join("site.fls");
    make_fls(&fls);
    config_with_store(&sb, "site", &redb);

    assert_eq!(listed_store(&sb, "site"), Some(fls.display().to_string()));
    assert!(!redb.exists(), "listing makes no .redb");
}

#[test]
fn a_redb_alias_with_both_files_beside_it_is_listed_as_the_fls() {
    let _env = no_backend_env();
    let sb = Sandbox::new();
    let dir = sb.base.join("stores");
    fs::create_dir_all(&dir).unwrap();
    let redb = dir.join("site.redb");
    let fls = dir.join("site.fls");
    make_redb(&redb);
    make_fls(&fls);
    config_with_store(&sb, "site", &redb);

    assert_eq!(listed_store(&sb, "site"), Some(fls.display().to_string()));
}

#[test]
fn a_lone_unmigrated_redb_is_listed_as_the_redb_and_listing_touches_nothing() {
    let _env = no_backend_env();
    let sb = Sandbox::new();
    let dir = sb.base.join("stores");
    fs::create_dir_all(&dir).unwrap();
    let redb = dir.join("site.redb");
    make_redb(&redb);
    config_with_store(&sb, "site", &redb);
    // The workspace store is opened (and made) by the list's caller, not by the list itself.
    drop(sb.open_ws().unwrap());
    let bytes = fs::read(&redb).unwrap();
    let modified = fs::metadata(&redb).unwrap().modified().unwrap();
    let names = file_names(&dir);

    assert_eq!(listed_store(&sb, "site"), Some(redb.display().to_string()));

    let fls = dir.join("site.fls");
    assert!(!fls.exists(), "listing must not migrate the redb");
    assert!(
        !fl_store::MigrationLock::path_for(&fls).exists(),
        "listing must not take the migration lock"
    );
    assert_eq!(file_names(&dir), names, "listing created or removed a file");
    assert_eq!(fs::read(&redb).unwrap(), bytes);
    assert_eq!(fs::metadata(&redb).unwrap().modified().unwrap(), modified);
}

#[test]
fn a_redb_alias_with_nothing_on_disk_is_listed_as_the_fls_it_would_be_created_at() {
    let _env = no_backend_env();
    let sb = Sandbox::new();
    let dir = sb.base.join("stores");
    fs::create_dir_all(&dir).unwrap();
    config_with_store(&sb, "site", &dir.join("site.redb"));

    assert_eq!(
        listed_store(&sb, "site"),
        Some(dir.join("site.fls").display().to_string())
    );
    assert!(file_names(&dir).is_empty(), "listing creates nothing");
}

#[test]
fn a_scanned_hint_and_a_stores_only_project_are_listed_by_their_physical_file() {
    let _env = no_backend_env();
    let sb = Sandbox::new();
    let dir = sb.base.join("stores");
    fs::create_dir_all(&dir).unwrap();
    let hint_fls = dir.join("hinted.fls");
    make_fls(&hint_fls);
    // A config block with no `store`: the hint names the file, here as a `.redb` alias.
    let root = sb.dir("hinted");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(
        &sb.paths.config_path,
        format!(
            "[[project]]\nname = \"hinted\"\nroot = \"{}\"\n",
            root.display()
        ),
    )
    .unwrap();
    let only_fls = dir.join("only.fls");
    make_fls(&only_fls);
    let hints = vec![
        ("hinted".to_string(), Some(dir.join("hinted.redb"))),
        ("only".to_string(), Some(dir.join("only.redb"))),
    ];
    let listed =
        list_projects(&sb.paths.config_path, &hints, &[], &*sb.open_ws().unwrap()).unwrap();
    let store = |slug: &str| {
        listed
            .iter()
            .find(|p| p.slug == slug)
            .unwrap()
            .store_path
            .clone()
    };
    assert_eq!(store("hinted"), Some(hint_fls.display().to_string()));
    assert_eq!(store("only"), Some(only_fls.display().to_string()));
}

#[test]
fn effective_store_path_follows_the_backend_and_the_files_on_disk() {
    use crate::project_list::effective_store_path_with as eff;
    let tmp = TempDir::new().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let redb = dir.join("x.redb");
    let fls = dir.join("x.fls");

    // The explicit redb override keeps the configured file, whatever is on disk.
    assert_eq!(eff(&redb, Some("redb")), redb);
    make_fls(&fls);
    assert_eq!(eff(&redb, Some("redb")), redb);
    assert_eq!(eff(&redb, Some(" REDB ")), redb);
    // An `.fls` path is ferro whatever the environment says.
    assert_eq!(eff(&fls, Some("redb")), fls);
    assert_eq!(eff(&fls, None), fls);
    assert_eq!(eff(&fls, Some("ferro")), fls);
    // Default and explicit ferro map the alias onto the `.fls`.
    assert_eq!(eff(&redb, None), fls);
    assert_eq!(eff(&redb, Some("ferro")), fls);
    assert_eq!(eff(&redb, Some("")), fls);
    // An environment value that names no engine leaves the path as configured.
    assert_eq!(eff(&redb, Some("sqlite")), redb);
    assert_eq!(
        eff(Path::new("/nowhere/y.redb"), Some("bogus")),
        Path::new("/nowhere/y.redb")
    );
    // A name that is no store file's stays as configured (the delete flow refuses it by name).
    assert_eq!(eff(&dir.join("x.txt"), None), dir.join("x.txt"));
    assert_eq!(eff(&dir.join("x"), None), dir.join("x"));
    // Nothing is made by asking.
    assert_eq!(file_names(&dir), ["x.fls"]);
}

#[test]
fn effective_store_path_keeps_a_lone_legacy_file_and_is_idempotent() {
    use crate::project_list::effective_store_path_with as eff;
    let tmp = TempDir::new().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let redb = dir.join("x.redb");
    make_redb(&redb);
    assert_eq!(
        eff(&redb, None),
        redb,
        "a lone legacy redb is what is on disk"
    );
    // A directory or a missing file is not "a file on disk": the `.fls` is where it would be.
    let odd = dir.join("odd.redb");
    fs::create_dir(&odd).unwrap();
    assert_eq!(eff(&odd, None), dir.join("odd.fls"));
    assert_eq!(eff(&dir.join("gone.redb"), None), dir.join("gone.fls"));
    // Idempotent.
    for p in [&redb, &odd, &dir.join("gone.redb"), &dir.join("z.fls")] {
        let once = eff(p, None);
        assert_eq!(eff(&once, None), once, "{}", p.display());
    }
}

#[cfg(unix)]
#[test]
fn a_dangling_fls_link_beside_a_redb_is_the_fls_not_a_lone_legacy_file() {
    use crate::project_list::effective_store_path_with as eff;
    let tmp = TempDir::new().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let redb = dir.join("x.redb");
    let fls = dir.join("x.fls");
    make_redb(&redb);
    std::os::unix::fs::symlink(dir.join("nowhere"), &fls).unwrap();
    assert!(!fls.exists() && fs::symlink_metadata(&fls).is_ok());
    // Something is at the `.fls` (open_ferro sees it too), so it is the physical store.
    assert_eq!(eff(&redb, None), fls);
}

#[test]
fn a_virtual_group_and_a_project_with_no_store_keep_a_null_store_path() {
    let sb = Sandbox::new();
    sb.virtual_group(&sb.vrequest("Council")).unwrap();
    let root = sb.dir("bare");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(
        &sb.paths.config_path,
        format!(
            "[[project]]\nname = \"bare\"\nroot = \"{}\"\n",
            root.display()
        ),
    )
    .unwrap();
    assert_eq!(listed_store(&sb, "council"), None);
    assert_eq!(listed_store(&sb, "bare"), None);
}

#[test]
fn the_agent_matcher_ignores_case_matches_the_area_name_and_skips_the_inactive() {
    use fl_core::agent::{AgentRecord, AgentRole, AgentStatus, AreaRecord, ProjectAssignments};
    use fl_core::ids::AgentId;
    let agent = |project: &str, extra: &[&str], status| AgentRecord {
        id: AgentId(fl_core::ids::seq_iri(1)),
        name_key: "a".into(),
        display_name: "a".into(),
        email: "a@artificialhumanity.io".into(),
        project: project.into(),
        role: AgentRole::Tester,
        extra_areas: extra.iter().map(|s| s.to_string()).collect(),
        status,
        updated_at: fl_core::at::At::from_unix_millis(1),
        by: "t".into(),
    };
    let unbound = ProjectAssignments::new([]);
    let project = unbound.for_project("ferroloop");
    for stored in ["ferroloop", "FerroLoop", "FERROLOOP", " ferroloop "] {
        assert!(
            project.includes(&agent(stored, &[], AgentStatus::Active)),
            "{stored:?}"
        );
    }
    assert!(!project.includes(&agent("sonora", &[], AgentStatus::Active)));
    assert!(!project.includes(&agent("ferroloop2", &[], AgentStatus::Active)));
    // The area's name matches too, as spelt in the registry.
    let named = agent("Ferro-Loop", &[], AgentStatus::Active);
    assert!(!project.includes(&named));
    let mut area = AreaRecord::new(
        "ferroloop",
        None,
        "test",
        fl_core::At::from_unix_millis(1),
        "t",
    )
    .unwrap();
    area.name = "ferro-LOOP".into();
    assert!(
        ProjectAssignments::new([&area])
            .for_project("ferroloop")
            .includes(&named)
    );
    // An extra area counts; a retired agent never does.
    assert!(project.includes(&agent("sonora", &["FerroLoop"], AgentStatus::Active)));
    assert!(!project.includes(&agent("ferroloop", &[], AgentStatus::Retired)));
}

#[test]
fn the_active_agent_count_uses_the_matcher() {
    use fl_core::agent::{AgentRole, AreaRecord};
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("ferroloop"))).unwrap();
    sb.init(&sb.request(&sb.dir("other"))).unwrap();
    // An agent whose project is stored in another case is counted for the slug.
    {
        let ws = sb.workspace();
        for (n, key) in [(1u64, "FerroLoop"), (2, "FERROLOOP")] {
            ws.upsert_area(AreaRecord {
                area_key: key.to_ascii_lowercase(),
                name: key.into(),
                path: Some(sb.dir("ferroloop").display().to_string()),
                parent: None,
                purpose: "p".into(),
                updated_at: fl_core::at::At::from_unix_millis(n),
                by: "t".into(),
            })
            .unwrap();
        }
    }
    // Registry rules keep new assignments lowercase. The matcher test covers legacy spellings.
    register(&sb, "ada", "ferroloop", &[], AgentRole::Lead);
    register(&sb, "bea", "other", &[], AgentRole::Lead);
    let listed = sb.list();
    assert_eq!(
        listed
            .iter()
            .find(|p| p.slug == "ferroloop")
            .unwrap()
            .active_agent_count,
        1
    );
    assert_eq!(
        listed
            .iter()
            .find(|p| p.slug == "other")
            .unwrap()
            .active_agent_count,
        1
    );
}

// --- the golden JSON --------------------------------------------------------------------------

#[test]
fn a_project_summary_serializes_with_exactly_these_fields() {
    let project = ProjectSummary {
        slug: "ferroloop".into(),
        name: "FerroLoop".into(),
        parent: None,
        ancestors: vec![],
        kind: ProjectKind::Project,
        path: Some("/abs/root".into()),
        has_git: true,
        purpose: "p".into(),
        tracker: Some(crate::project_init::Tracker {
            github: "owner/repo".into(),
            credential: Credential::App,
        }),
        store_path: Some("/abs/ferroloop.fls".into()),
        active_agent_count: 5,
    };
    assert_eq!(
        serde_json::to_value(&project).unwrap(),
        json!({
            "slug": "ferroloop", "name": "FerroLoop", "parent": null, "ancestors": [], "kind": "project", "path": "/abs/root",
            "has_git": true, "purpose": "p",
            "tracker": { "kind": "github", "repo": "owner/repo", "credential": "app" },
            "store_path": "/abs/ferroloop.fls", "active_agent_count": 5
        })
    );
    let group = ProjectSummary {
        slug: "council".into(),
        name: "Council".into(),
        parent: None,
        ancestors: vec![],
        kind: ProjectKind::Virtual,
        path: None,
        has_git: false,
        purpose: "p".into(),
        tracker: None,
        store_path: None,
        active_agent_count: 3,
    };
    let value = serde_json::to_value(&group).unwrap();
    assert_eq!(
        value,
        json!({
            "slug": "council", "name": "Council", "parent": null, "ancestors": [], "kind": "virtual", "path": null,
            "has_git": false, "purpose": "p", "tracker": null, "store_path": null,
            "active_agent_count": 3
        })
    );
    // Null, not absent.
    let object = value.as_object().unwrap();
    for key in ["parent", "path", "tracker", "store_path"] {
        assert!(object.contains_key(key), "{key} is present as null");
    }
    assert_eq!(object.len(), 11);
}

// --- PATCH, as a flow -------------------------------------------------------------------------

fn change() -> UpdateRequest {
    UpdateRequest {
        by: "tester".into(),
        ..UpdateRequest::default()
    }
}

#[test]
fn an_update_changes_the_name_and_purpose_and_never_the_slug() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("proj"))).unwrap();
    let config = sb.config();
    let mut req = change();
    req.name = Some("The Project".into());
    req.purpose = Some("new purpose".into());
    let after = sb.update("proj", &req).unwrap();
    assert_eq!(after.slug, "proj");
    assert_eq!(after.name, "The Project");
    assert_eq!(after.purpose, "new purpose");
    let area = sb.workspace().get_area("proj").unwrap().unwrap();
    assert_eq!(
        (area.name.as_str(), area.purpose.as_str()),
        ("The Project", "new purpose")
    );
    assert_eq!(
        area.path.as_deref(),
        Some(sb.dir("proj").to_str().unwrap()),
        "the path stays"
    );
    assert_eq!(sb.config(), config, "the config block is untouched");
    // Repeating it changes nothing at all.
    let stamp = area.updated_at.clone();
    assert_eq!(sb.update("proj", &req).unwrap(), after);
    assert_eq!(
        sb.workspace().get_area("proj").unwrap().unwrap().updated_at,
        stamp
    );
    assert_eq!(sb.config(), config);
}

#[test]
fn a_legacy_flat_name_with_a_slash_can_still_be_edited() {
    let sb = Sandbox::new();
    sb.virtual_group(&sb.vrequest("Council")).unwrap();
    let mut req = change();
    req.name = Some("The / Council".into());
    let old = sb.update("council", &req).unwrap();
    assert_eq!(old.name, "The / Council");
    req.name = Some("The/Council".into());
    let edited = sb.update("council", &req).unwrap();
    assert_eq!(edited.name, "The/Council");
    assert_eq!(edited.parent, None);
}

#[test]
fn an_empty_purpose_resets_it_to_the_default_for_the_kind_and_a_repeat_is_a_no_op() {
    let sb = Sandbox::new();
    let mut with_purpose = sb.request(&sb.dir("proj"));
    with_purpose.purpose = Some("custom".into());
    sb.init(&with_purpose).unwrap();
    let mut group = sb.vrequest("Council");
    group.purpose = Some("the strategists".into());
    sb.virtual_group(&group).unwrap();
    let config = sb.config();
    for (slug, default) in [
        ("proj", "Project proj"),
        ("council", "Virtual group council"),
    ] {
        for blank in ["", "   "] {
            // Put a custom purpose back first, so each blank form is a real reset.
            let mut set = change();
            set.purpose = Some("custom".into());
            assert_eq!(sb.update(slug, &set).unwrap().purpose, "custom");
            let mut reset = change();
            reset.purpose = Some(blank.into());
            let after = sb.update(slug, &reset).unwrap();
            assert_eq!(after.purpose, default, "{slug} {blank:?}");
            let area = sb.workspace().get_area(slug).unwrap().unwrap();
            assert_eq!(area.purpose, default);
            assert_eq!(
                sb.list().into_iter().find(|p| p.slug == slug).unwrap(),
                after,
                "the list says the default"
            );
            // Asking again changes nothing, the stamp included.
            assert_eq!(sb.update(slug, &reset).unwrap(), after);
            assert_eq!(
                sb.workspace().get_area(slug).unwrap().unwrap().updated_at,
                area.updated_at
            );
        }
    }
    assert_eq!(sb.config(), config, "the purpose is not in the config");
}

#[test]
fn a_non_empty_purpose_that_cannot_be_used_is_still_refused_and_changes_nothing() {
    let sb = Sandbox::new();
    let mut with_purpose = sb.request(&sb.dir("proj"));
    with_purpose.purpose = Some("custom".into());
    sb.init(&with_purpose).unwrap();
    for bad in ["a\nb".to_string(), "x".repeat(10_000)] {
        let mut set = change();
        set.purpose = Some(bad);
        assert!(matches!(
            sb.update("proj", &set),
            Err(InitError::Invalid(m)) if m.contains("purpose")
        ));
    }
    assert_eq!(
        sb.workspace().get_area("proj").unwrap().unwrap().purpose,
        "custom"
    );
}

#[test]
fn a_failed_config_write_puts_the_previous_purpose_back_after_a_reset() {
    let sb = Sandbox::new();
    let mut with_purpose = sb.request(&sb.dir("proj"));
    with_purpose.purpose = Some("custom".into());
    sb.init(&with_purpose).unwrap();
    let config = sb.config();
    crate::project_delete::hooks::reset();
    crate::project_delete::hooks::inject(crate::project_delete::hooks::Fault::WriteConfig);
    let mut set = change();
    set.purpose = Some(String::new());
    set.github = Some("acme/one".into());
    let err = sb.update("proj", &set).unwrap_err();
    assert!(matches!(err, InitError::Failed(_)), "{err:?}");
    assert_eq!(
        sb.workspace().get_area("proj").unwrap().unwrap().purpose,
        "custom",
        "the reset is undone with the rest"
    );
    assert_eq!(sb.config(), config);
    crate::project_delete::hooks::reset();
}

#[test]
fn an_update_refuses_what_cannot_be_used_and_changes_nothing() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("proj"))).unwrap();
    sb.virtual_group(&sb.vrequest("Group")).unwrap();
    let config = sb.config();
    let area = sb.workspace().get_area("proj").unwrap().unwrap();
    let bad = |f: &dyn Fn(&mut UpdateRequest)| {
        let mut r = change();
        f(&mut r);
        r
    };
    let cases: Vec<(&str, UpdateRequest, &str)> = vec![
        ("proj", change(), "nothing to change"),
        ("proj", bad(&|r| r.name = Some("  ".into())), "name"),
        ("proj", bad(&|r| r.name = Some("a\nb".into())), "name"),
        ("proj", bad(&|r| r.purpose = Some("a\nb".into())), "purpose"),
        (
            "proj",
            bad(&|r| r.github = Some("nope".into())),
            "owner/repo",
        ),
        (
            "proj",
            bad(&|r| r.credential = Some(Credential::Env)),
            "no tracker",
        ),
        (
            "proj",
            bad(&|r| {
                r.github = Some(String::new());
                r.credential = Some(Credential::Env);
            }),
            "clears",
        ),
        (
            "proj",
            bad(&|r| r.path = Some(PathBuf::from("rel/dir"))),
            "absolute",
        ),
        (
            "proj",
            bad(&|r| r.path = Some(sb.base.join("a/../b"))),
            "..",
        ),
        (
            "proj",
            bad(&|r| r.path = Some(sb.dir("not-there"))),
            "existing directory",
        ),
        (
            "proj",
            bad(&|r| r.path = Some(sb.base.join("data"))),
            "contain one another",
        ),
        ("group", bad(&|r| r.path = Some(sb.base.clone())), "no path"),
        (
            "group",
            bad(&|r| r.github = Some("a/b".into())),
            "no tracker",
        ),
        (
            "group",
            bad(&|r| r.credential = Some(Credential::App)),
            "no tracker",
        ),
    ];
    for (slug, req, why) in cases {
        match sb.update(slug, &req) {
            Err(InitError::Invalid(m)) => assert!(m.contains(why), "{slug}/{why}: {m}"),
            other => panic!("{slug}/{why}: expected Invalid, got {other:?}"),
        }
    }
    let mut blank = change();
    blank.name = Some("x".into());
    blank.by = " ".into();
    assert!(matches!(
        sb.update("proj", &blank),
        Err(InitError::Invalid(_))
    ));
    let mut missing = change();
    missing.name = Some("x".into());
    assert!(matches!(
        sb.update("nosuch", &missing),
        Err(InitError::NotFound(_))
    ));
    assert_eq!(sb.config(), config);
    assert_eq!(sb.workspace().get_area("proj").unwrap().unwrap(), area);
    assert_eq!(
        sb.workspace().get_area("group").unwrap().unwrap().name,
        "Group"
    );
}

#[test]
fn a_failed_config_write_removes_the_area_the_update_made() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("proj"))).unwrap();
    // The project has a config block and a store but no area (a hand-edited registry).
    sb.workspace()
        .delete_area("proj", fl_core::At::from_unix_millis(3), "t")
        .unwrap();
    let config = sb.config();
    crate::project_delete::hooks::reset();
    crate::project_delete::hooks::inject(crate::project_delete::hooks::Fault::WriteConfig);
    let mut set = change();
    set.name = Some("Renamed".into());
    set.github = Some("acme/one".into());
    let err = sb.update("proj", &set).unwrap_err();
    assert!(matches!(err, InitError::Failed(_)), "{err:?}");
    assert!(
        sb.workspace().get_area("proj").unwrap().is_none(),
        "the area the update made is gone again"
    );
    assert_eq!(sb.config(), config);
    // Without the fault the same update makes the area and writes the config.
    crate::project_delete::hooks::reset();
    sb.update("proj", &set).unwrap();
    assert_eq!(
        sb.workspace().get_area("proj").unwrap().unwrap().name,
        "Renamed"
    );
}

#[test]
fn a_move_of_a_project_whose_store_file_is_gone_is_refused_and_makes_no_store() {
    let sb = Sandbox::new();
    let out = sb.init(&sb.request(&sb.dir("proj"))).unwrap();
    let store = PathBuf::from(out.store.unwrap());
    fs::remove_file(&store).unwrap();
    let there = sb.dir("there");
    fs::create_dir_all(&there).unwrap();
    let config = sb.config();
    let mut mv = change();
    mv.path = Some(there.clone());
    let err = sb.update("proj", &mv).unwrap_err();
    assert!(
        matches!(&err, InitError::Conflict(m) if m.contains("does not exist")),
        "{err:?}"
    );
    assert!(!store.exists(), "no empty store was made");
    assert_eq!(sb.config(), config);
    let area = sb.workspace().get_area("proj").unwrap().unwrap();
    assert_eq!(area.path.as_deref(), Some(sb.dir("proj").to_str().unwrap()));
}

#[test]
fn an_update_sets_replaces_and_clears_the_tracker_and_keeps_the_rest_of_the_config() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(
        &sb.paths.config_path,
        "# my machine\n[github]\napp_id = 7\n\n[[project]]\n# the second one\nname = \"zeta\"\nroot = \"/nowhere/zeta\"\nstore = \"/nowhere/zeta.fls\"\n\n",
    )
    .unwrap();
    sb.init(&sb.request(&sb.dir("proj"))).unwrap();

    let mut set = change();
    set.github = Some("acme/one".into());
    let after = sb.update("proj", &set).unwrap();
    let t = after.tracker.unwrap();
    assert_eq!(
        (t.github.as_str(), t.credential),
        ("acme/one", Credential::App)
    );
    let blocks = sb.blocks();
    assert_eq!(blocks[1]["tracker"]["github"].as_str(), Some("acme/one"));
    assert!(
        sb.config()
            .starts_with("# my machine\n[github]\napp_id = 7\n")
    );
    assert!(sb.config().contains("# the second one"));

    // The credential alone changes the credential; a replacement keeps it unless one is given.
    let mut cred = change();
    cred.credential = Some(Credential::Env);
    assert_eq!(
        sb.update("proj", &cred)
            .unwrap()
            .tracker
            .unwrap()
            .credential,
        Credential::Env
    );
    let mut replace = change();
    replace.github = Some("acme/two".into());
    let t = sb.update("proj", &replace).unwrap().tracker.unwrap();
    assert_eq!(
        (t.github.as_str(), t.credential),
        ("acme/two", Credential::Env)
    );
    let mut both = change();
    both.github = Some("acme/three".into());
    both.credential = Some(Credential::App);
    let t = sb.update("proj", &both).unwrap().tracker.unwrap();
    assert_eq!(
        (t.github.as_str(), t.credential),
        ("acme/three", Credential::App)
    );

    // Repeating a request is a no-op, byte for byte.
    let text = sb.config();
    sb.update("proj", &both).unwrap();
    assert_eq!(sb.config(), text);

    let mut clear = change();
    clear.github = Some(String::new());
    assert!(sb.update("proj", &clear).unwrap().tracker.is_none());
    assert!(sb.blocks()[1].get("tracker").is_none());
    assert_eq!(sb.blocks().len(), 2, "the other block stayed");
    assert!(sb.config().contains("# the second one"));
}

#[test]
fn a_credential_change_keeps_the_trackers_other_keys() {
    let sb = Sandbox::new();
    let root = sb.dir("led");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(sb.paths.config_path.parent().unwrap()).unwrap();
    fs::write(
        &sb.paths.config_path,
        format!(
            "[[project]]\nname = \"led\"\nroot = {root:?}\nstore = {:?}\ntracker = {{ github = \"acme/led\", credential = \"env\", ledger = \"github\" }}\n",
            sb.paths.store_dir.join("led.fls")
        ),
    )
    .unwrap();
    let mut cred = change();
    cred.credential = Some(Credential::App);
    sb.update("led", &cred).unwrap();
    let text = sb.config();
    assert!(text.contains("ledger"), "{text}");
    assert!(text.contains("credential = \"app\""), "{text}");
}

#[test]
fn a_moved_project_keeps_its_store_gates_and_records_and_everything_agrees() {
    let sb = Sandbox::new();
    let old = sb.dir("movable");
    sb.init(&sb.request(&old)).unwrap();
    let new = sb.dir("moved-here");
    fs::create_dir_all(&new).unwrap();
    let store_path = sb.paths.store_dir.join("movable.fls");
    let (project_id, record) = {
        let store = fl_store::open_store(&store_path).unwrap();
        let id = store.list_projects().unwrap().remove(0).id;
        let record = store.add_record(&id, "keep me").unwrap();
        (id, record)
    };

    let mut req = change();
    req.path = Some(new.clone());
    let after = sb.update("movable", &req).unwrap();
    assert_eq!(after.path.as_deref(), Some(new.to_str().unwrap()));
    assert_eq!(sb.blocks()[0]["root"].as_str(), Some(new.to_str().unwrap()));
    assert_eq!(
        sb.workspace()
            .get_area("movable")
            .unwrap()
            .unwrap()
            .path
            .as_deref(),
        Some(new.to_str().unwrap())
    );
    let store = fl_store::open_store(&store_path).unwrap();
    let held = store.list_projects().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].id, project_id, "the same project");
    assert_eq!(held[0].root, new.display().to_string());
    assert!(
        store.get_record(&record).unwrap().is_some(),
        "its records stayed"
    );
    drop(store);

    // Creating again at the new path is idempotent: the store holds the project at the new root.
    let out = sb.init(&sb.request(&new)).unwrap();
    assert!(!out.registered);
    assert_eq!(out.slug, "movable");
    // A second update to the same path is a no-op.
    let text = sb.config();
    let after = sb.list().remove(0);
    assert_eq!(sb.update("movable", &req).unwrap(), after);
    assert_eq!(sb.config(), text);
    // The old directory is not touched and may now be another project's.
    assert!(old.is_dir());
    let mut reborn = sb.request(&old);
    reborn.slug = Some("reborn".into());
    sb.init(&reborn).unwrap();
    // But the old slug cannot be taken by it: it names the project that moved.
    let mut taken = sb.request(&sb.dir("elsewhere"));
    taken.slug = Some("movable".into());
    assert!(conflict_of(sb.init(&taken)).contains("`movable`"));
}

#[test]
fn a_project_cannot_move_onto_another_projects_directory() {
    let sb = Sandbox::new();
    sb.init(&sb.request(&sb.dir("one"))).unwrap();
    sb.init(&sb.request(&sb.dir("two"))).unwrap();
    let text = sb.config();
    let mut req = change();
    req.path = Some(sb.dir("two"));
    let msg = conflict_of(sb.update("one", &req));
    assert!(msg.contains("`two`"), "{msg}");
    assert_eq!(sb.config(), text);
}

fn conflict_of<T: std::fmt::Debug>(r: Result<T, InitError>) -> String {
    match r {
        Err(InitError::Conflict(m)) => m,
        other => panic!("expected Conflict, got {other:?}"),
    }
}

#[test]
fn a_project_with_a_store_but_no_config_block_can_be_renamed_but_not_moved() {
    let sb = Sandbox::new();
    fs::create_dir_all(&sb.paths.store_dir).unwrap();
    let hints = vec![(
        "stored".to_string(),
        Some(sb.paths.store_dir.join("stored.fls")),
    )];
    let mut req = change();
    req.name = Some("Stored One".into());
    let after = update_project(
        "stored",
        &req,
        &sb.paths,
        &hints,
        || sb.open_ws(),
        Sandbox::open_project,
    )
    .unwrap();
    assert_eq!(after.name, "Stored One");
    assert_eq!(
        after.kind,
        ProjectKind::Project,
        "an area with no path does not make it virtual"
    );
    let mut moving = change();
    moving.path = Some(sb.base.clone());
    let msg = conflict_of(update_project(
        "stored",
        &moving,
        &sb.paths,
        &hints,
        || sb.open_ws(),
        Sandbox::open_project,
    ));
    assert!(msg.contains("no [[project]] block"), "{msg}");
}

// --- GET / POST /api/v1/projects --------------------------------------------------------------

#[test]
fn get_lists_both_kinds_in_the_canonical_shape_with_the_artifact_fields() {
    let hub = Hub::new();
    let root = hub.work("shape");
    hub.post(
        OWNER,
        &json!({ "name": "Shape", "path": root, "github": "acme/shape", "purpose": "p1" }),
    );
    hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Council", "purpose": "p2" }),
    );
    let artifacts = hub.base.join("data/artifacts");
    let resp = hub.get("/api/v1/projects");
    assert_eq!(resp.status, 200);
    assert_eq!(
        body_of(&resp),
        json!({ "projects": [
            {
                "id": "council", "slug": "council", "name": "Council", "parent": null, "ancestors": [], "kind": "virtual",
                "parent": null, "ancestors": [],
                "path": null, "has_git": false, "purpose": "p2", "tracker": null,
                "store_path": null, "active_agent_count": 0,
                "artifacts_dir": null, "default_artifacts_dir": null,
                "effective_artifacts_dir": null
            },
            {
                "id": "ferroloop", "slug": "ferroloop", "name": "ferroloop", "kind": "project",
                "parent": null, "ancestors": [],
                "path": null, "has_git": false, "purpose": "", "tracker": null,
                "store_path": null, "active_agent_count": 0,
                "artifacts_dir": null,
                "default_artifacts_dir": artifacts.join("ferroloop").display().to_string(),
                "effective_artifacts_dir": artifacts.join("ferroloop").display().to_string()
            },
            {
                "id": "shape", "slug": "shape", "name": "Shape", "kind": "project",
                "parent": null, "ancestors": [],
                "path": root.display().to_string(), "has_git": false, "purpose": "p1",
                "tracker": { "kind": "github", "repo": "acme/shape", "credential": "app" },
                "store_path": hub.base.join("home/.local/share/fl/shape.fls").display().to_string(),
                "active_agent_count": 0,
                "artifacts_dir": null,
                "default_artifacts_dir": artifacts.join("shape").display().to_string(),
                "effective_artifacts_dir": artifacts.join("shape").display().to_string()
            }
        ] })
    );
    assert_eq!(hub.send("GET", "/api/v1/projects", None, None).status, 401);
}

#[test]
fn explicit_parent_creates_project_and_virtual_group_with_compact_responses() {
    let hub = Hub::new();
    let seeded = hub.post(OWNER, &json!({ "kind": "virtual", "name": "Division" }));
    assert_eq!(seeded.status, 201, "{}", text_of(&seeded));
    let mut frames = hub.state.subscribe();
    let group = hub.post(
        OWNER,
        &json!({
            "kind": "virtual", "name": "Lab", "parent": "division", "raise_format": true,
        }),
    );
    assert_eq!(group.status, 201, "{}", text_of(&group));
    let group = body_of(&group);
    assert_eq!(group["name"], "Lab");
    assert_eq!(group["slug"], "lab");
    assert_eq!(group["parent"], "division");
    assert!(group.get("ancestors").is_none());
    assert_eq!(frames.try_recv().unwrap().data, group);

    let root = hub.work("checkout");
    let created = hub.post(
        OWNER,
        &json!({ "name": "Work Item", "parent": "lab", "path": root, "github": "acme/work" }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let created = body_of(&created);
    assert_eq!(created["name"], "Work Item");
    assert_eq!(created["slug"], "work-item");
    assert_eq!(created["parent"], "lab");
    assert_eq!(created["tracker"]["repo"], "acme/work");
    assert!(created.get("ancestors").is_none());
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "project.created");
    assert_eq!(frame.data, created);
    assert!(root.join(".fl/mcp.toml").is_file());
    assert_eq!(
        hub.entry("work-item")["ancestors"],
        json!(["division", "lab"])
    );
    let store = created["store_path"].as_str().unwrap();
    let store = fl_store::open_store(Path::new(store)).unwrap();
    assert_eq!(
        store.list_projects().unwrap()[0].root,
        root.to_string_lossy()
    );
}

#[test]
fn explicit_parent_refuses_unusable_requests_before_project_setup() {
    let hub = Hub::new();
    let seeded = hub.post(OWNER, &json!({ "kind": "virtual", "name": "Lab" }));
    assert_eq!(seeded.status, 201, "{}", text_of(&seeded));
    let workspace = hub.workspace();
    let mut broken = workspace.get_area("lab").unwrap().unwrap();
    broken.area_key = "broken".into();
    broken.parent = Some("missing".into());
    workspace.upsert_area(broken.clone()).unwrap();
    broken.area_key = "cyclic".into();
    broken.parent = Some("cycle-parent".into());
    workspace.upsert_area(broken.clone()).unwrap();
    broken.area_key = "cycle-parent".into();
    broken.parent = Some("cyclic".into());
    workspace.upsert_area(broken).unwrap();
    drop(workspace);

    let path = hub.work("refused");
    let mut valid = json!({ "name": "Child", "parent": "lab", "path": path, "git_init": true });
    assert_eq!(hub.post(PEER, &valid).status, 403);
    for (change, expected, evidence) in [
        (json!({ "parent": "  " }), 400, "parent"),
        (json!({ "parent": null }), 400, "string"),
        (json!({ "parent": 2 }), 400, "string"),
        (json!({ "parent": "Lab/Other" }), 400, "parent"),
        (json!({ "name": null }), 400, "name"),
        (json!({ "name": "Lab/Child" }), 400, "name"),
        (json!({ "name": "a".repeat(81) }), 400, "name"),
        (json!({ "create_parent": true }), 400, "create_parent"),
        (json!({ "parent": "missing" }), 400, "missing"),
        (json!({ "parent": "broken" }), 409, "unknown parent"),
        (json!({ "parent": "cyclic" }), 409, "cycle"),
    ] {
        let mut body = valid.clone();
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        let response = hub.post(OWNER, &body);
        assert_eq!(response.status, expected, "{body}: {}", text_of(&response));
        assert!(
            error_of(&response).contains(evidence),
            "{body}: {}",
            text_of(&response)
        );
    }
    assert!(!path.exists());
    assert!(!hub.base.join("home/.local/share/fl/child.fls").exists());
    assert!(!hub.config().exists());
    assert!(hub.workspace().get_area("child").unwrap().is_none());
    drop(hub);

    // The malformed chain fixtures wrote raw parent links before this request. Use a
    // separate workspace to exercise the first-link format gate on its actual starting format.
    let clean = Hub::new();
    assert_eq!(
        clean
            .post(OWNER, &json!({ "kind": "virtual", "name": "Lab" }))
            .status,
        201
    );
    let path = clean.work("unconsented");
    valid["path"] = json!(path);
    let unconsented = clean.post(OWNER, &valid);
    assert_eq!(unconsented.status, 409, "{}", text_of(&unconsented));
    assert_eq!(body_of(&unconsented)["needs_raise_format"], true);
    assert!(!path.exists());
    assert!(!clean.base.join("home/.local/share/fl/child.fls").exists());
    assert!(!clean.config().exists());
    assert!(clean.workspace().get_area("child").unwrap().is_none());
}

#[test]
fn explicit_parent_retries_legacy_leaf_but_never_reattaches_existing_projects() {
    let hub = Hub::new();
    let path = hub.work("child");
    let legacy = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Café", "path": path, "create_parent": true, "raise_format": true,
            "purpose": "original", "github": "acme/child",
        }),
    );
    assert_eq!(legacy.status, 201, "{}", text_of(&legacy));
    for name in ["Other", "Flat"] {
        assert_eq!(
            hub.post(OWNER, &json!({ "kind": "virtual", "name": name }))
                .status,
            201
        );
    }
    let legacy_group = hub.post(OWNER, &json!({ "kind": "virtual", "name": "Lab/Society" }));
    assert_eq!(legacy_group.status, 201, "{}", text_of(&legacy_group));

    let config = fs::read(hub.config()).unwrap();
    let areas = hub.workspace().list_areas().unwrap();
    let repeated = hub.post(
        OWNER,
        &json!({
            "name": "Cafe\u{301}", "path": path, "parent": "lab", "git_init": true,
            "purpose": "replacement", "github": "acme/replacement",
        }),
    );
    assert_eq!(repeated.status, 200, "{}", text_of(&repeated));
    let mut original = body_of(&legacy);
    original.as_object_mut().unwrap().remove("ancestors");
    assert_eq!(body_of(&repeated), original);
    let repeated = hub.post(
        OWNER,
        &json!({
            "kind": "virtual", "name": "Society", "slug": "lab-society", "parent": "lab",
        }),
    );
    assert_eq!(repeated.status, 200, "{}", text_of(&repeated));
    assert_eq!(body_of(&repeated)["name"], "Lab/Society");

    let wrong_root = hub.work("another");
    for body in [
        json!({ "name": "Café", "path": path, "parent": "other" }),
        json!({ "name": "Different", "path": path, "parent": "lab" }),
        json!({ "name": "Café", "slug": "lab-cafe", "path": wrong_root, "parent": "lab" }),
        json!({ "kind": "virtual", "name": "Flat", "parent": "lab" }),
        json!({ "kind": "virtual", "name": "Society", "slug": "lab-society", "parent": "other" }),
    ] {
        let response = hub.post(OWNER, &body);
        assert_eq!(response.status, 409, "{body}: {}", text_of(&response));
    }
    assert!(!wrong_root.exists());
    assert!(!has_git(&path));
    assert_eq!(fs::read(hub.config()).unwrap(), config);
    assert_eq!(hub.workspace().list_areas().unwrap(), areas);
}

#[test]
fn explicit_parent_creates_below_registry_chains_longer_than_display_paths() {
    let hub = Hub::new();
    let workspace = hub.workspace();
    let parent_depth = 67;
    for depth in 0..=parent_depth {
        workspace
            .upsert_area(fl_core::agent::AreaRecord {
                area_key: format!("level-{depth}"),
                name: format!("Level {depth}"),
                path: None,
                parent: (depth > 0).then(|| format!("level-{}", depth - 1)),
                purpose: "Depth fixture".into(),
                updated_at: fl_exec::stamp::now(),
                by: "tester".into(),
            })
            .unwrap();
    }
    drop(workspace);

    let parent = format!("level-{parent_depth}");
    let response = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Child", "parent": parent }),
    );
    assert_eq!(response.status, 201, "{}", text_of(&response));
    assert_eq!(body_of(&response)["parent"], parent);
    assert!(body_of(&response).get("ancestors").is_none());
    let stored = hub.workspace().get_area("child").unwrap().unwrap();
    assert_eq!(stored.name, "Child");
    assert_eq!(stored.parent.as_deref(), Some(parent.as_str()));
    assert!(hub.entry("child")["parent"].is_null());
    let compact = hub.get("/api/v1/projects?include_ancestors=0");
    assert_eq!(compact.status, 200);
    let compact = body_of(&compact);
    let row = compact["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["slug"] == "child")
        .unwrap();
    assert_eq!(row["parent"], parent);
}

#[test]
fn get_counts_the_active_agents_of_each_project() {
    use fl_core::agent::AgentRole;
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("counted") }));
    hub.post(OWNER, &json!({ "kind": "virtual", "name": "Crew" }));
    {
        let ws = hub.workspace();
        for (name, project, extra) in [
            ("ada", "counted", vec![]),
            ("bea", "crew", vec!["counted".to_string()]),
            ("cy", "crew", vec![]),
        ] {
            ws.register_agent(fl_core::agent::RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: project.into(),
                role: AgentRole::Tester,
                extra_areas: extra,
                create_area: false,
                replace: false,
                at: fl_core::at::At::from_unix_millis(3),
                by: "t".into(),
            })
            .unwrap();
        }
    }
    assert_eq!(hub.entry("counted")["active_agent_count"], 2);
    assert_eq!(hub.entry("crew")["active_agent_count"], 2);
    assert_eq!(hub.entry("ferroloop")["active_agent_count"], 0);
}

#[test]
fn the_owner_creates_a_project_and_gets_its_summary() {
    let hub = Hub::new();
    assert_eq!(hub.listed(), ["ferroloop"]);
    let root = hub.work("hubby");
    let resp = hub.post(
        OWNER,
        &json!({ "name": "Hubby", "path": root, "github": "acme/hubby", "credential": "env",
                 "purpose": "from the hub", "git_init": true }),
    );
    assert_eq!(resp.status, 201, "{}", text_of(&resp));
    let artifacts = hub.base.join("data/artifacts/hubby").display().to_string();
    assert_eq!(
        body_of(&resp),
        json!({
            "id": "hubby", "slug": "hubby", "name": "Hubby", "parent": null, "ancestors": [], "kind": "project",
            "path": root.display().to_string(), "has_git": true, "purpose": "from the hub",
            "tracker": { "kind": "github", "repo": "acme/hubby", "credential": "env" },
            "store_path": hub.base.join("home/.local/share/fl/hubby.fls").display().to_string(),
            "active_agent_count": 0,
            "artifacts_dir": null,
            "default_artifacts_dir": artifacts, "effective_artifacts_dir": artifacts
        })
    );
    assert_eq!(hub.listed(), ["ferroloop", "hubby"]);
    assert!(hub.base.join("home/.local/share/fl/hubby.fls").is_file());
    assert_eq!(
        git(&root, &["log", "-1", "--format=%s"]),
        INITIAL_COMMIT_MESSAGE
    );
    assert!(root.join(".fl/mcp.toml").is_file());
    let config = fs::read_to_string(hub.config()).unwrap();
    assert!(config.contains("name = \"hubby\""), "{config}");
    assert!(config.contains("credential = \"env\""), "{config}");
    // The display name is the area's, not the config's.
    assert!(!config.contains("Hubby"), "{config}");
    let (name, purpose) = {
        let ws = hub.workspace();
        let area = ws.get_area("hubby").unwrap().unwrap();
        (area.name, area.purpose)
    };
    assert_eq!((name.as_str(), purpose.as_str()), ("Hubby", "from the hub"));

    // The records API reaches the new project's store.
    let board = hub.get("/api/v1/records?project=hubby");
    assert_eq!(board.status, 200, "{}", text_of(&board));
    let made = hub.send(
        "POST",
        "/api/v1/records",
        Some(OWNER),
        Some(&json!({ "project": "hubby", "title": "first card" })),
    );
    assert_eq!(made.status, 201, "{}", text_of(&made));
}

#[test]
fn the_hub_refuses_a_shared_tracker_and_registers_the_nested_checkout_with_local_routing() {
    let hub = Hub::new();
    let parent = hub.work("Kaggle-Competitions");
    let child = parent.join("Gaming-Agent");
    assert_eq!(
        hub.post(
            OWNER,
            &json!({ "kind": "virtual", "name": "Artificial-Humanity" })
        )
        .status,
        201,
    );
    assert_eq!(
        hub.post(
            OWNER,
            &json!({
                "slug": "kaggle", "name": "Artificial-Humanity/Kaggle", "path": parent,
                "github": "Artificial-Humanity/Kaggle-Competitions",
                "git_init": true, "raise_format": true,
            })
        )
        .status,
        201,
    );
    fs::create_dir(&child).unwrap();
    assert_eq!(
        git(&child, &["rev-parse", "--show-toplevel"]),
        parent.to_str().unwrap()
    );

    let config = fs::read_to_string(hub.config()).unwrap();
    let events = hub.workspace().registry_events_after(0).unwrap();
    let mut request = json!({
        "slug": "gaming-agent", "name": "Artificial-Humanity/Kaggle/Gaming-Agent",
        "path": child, "create_only": true, "github": "artificial-humanity/kaggle-competitions",
    });
    let rejected = hub.post(OWNER, &request);
    assert_eq!(rejected.status, 409, "{}", text_of(&rejected));
    assert!(error_of(&rejected).contains("`kaggle`"));
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);
    assert!(!hub.data_file("gaming-agent.fls").exists());
    assert!(!child.join(".fl").exists());
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());

    request.as_object_mut().unwrap().remove("github");
    let local = hub.post(OWNER, &request);
    assert_eq!(local.status, 201, "{}", text_of(&local));
    let local = body_of(&local);
    assert_eq!(local["ancestors"], json!(["artificial-humanity", "kaggle"]));
    assert_eq!(local["tracker"], Value::Null);
    assert_ne!(local["store_path"], hub.entry("kaggle")["store_path"]);
    let child_store = hub.data_file("gaming-agent.fls");
    let check_local_store = || {
        let store = fl_store::open_store(&child_store).unwrap();
        let projects = store.list_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].root, child.to_str().unwrap());
        assert_eq!(
            store.routes(&projects[0].id).unwrap().unwrap(),
            crate::project_init::default_routing_map(),
        );
    };
    check_local_store();

    let another = parent.join("Another");
    fs::create_dir(&another).unwrap();
    let request = json!({
        "github": "ARTIFICIAL-HUMANITY/Kaggle-Competitions",
        "path": another, "purpose": "Would update the child",
    });
    for prior in [None, Some("Artificial-Humanity/Gaming-Agent")] {
        if let Some(repo) = prior {
            let bound = hub.patch(OWNER, "gaming-agent", &json!({ "github": repo }));
            assert_eq!(bound.status, 200, "{}", text_of(&bound));
        }
        let previous = hub.entry("gaming-agent");
        assert_eq!(
            previous["tracker"]["repo"],
            prior.map_or(Value::Null, |repo| json!(repo))
        );
        assert_eq!(previous["path"], child.to_str().unwrap());
        let config = fs::read(hub.config()).unwrap();
        let events = hub.workspace().registry_events_after(0).unwrap();

        let rejected = hub.patch(OWNER, "gaming-agent", &request);
        assert_eq!(rejected.status, 409, "{}", text_of(&rejected));
        assert!(error_of(&rejected).contains("`kaggle`"));
        assert_eq!(hub.entry("gaming-agent"), previous);
        assert_eq!(fs::read(hub.config()).unwrap(), config);
        assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);
        check_local_store();
    }
}

#[test]
fn a_project_is_made_without_git_unless_git_init_is_true() {
    let hub = Hub::new();
    let root = hub.work("plain");
    let resp = hub.post(OWNER, &json!({ "path": root }));
    assert_eq!(resp.status, 201, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["has_git"], false);
    assert!(!root.join(".git").exists(), "git_init defaults to false");
    // An explicit false is the same, and a later request asking for git adds it.
    assert_eq!(
        hub.post(OWNER, &json!({ "path": root, "git_init": false }))
            .status,
        200
    );
    assert!(!root.join(".git").exists());
    let resp = hub.post(OWNER, &json!({ "path": root, "git_init": true }));
    assert_eq!(resp.status, 200);
    assert_eq!(body_of(&resp)["has_git"], true);
    assert_eq!(commit_count(&root), 1);
    // An existing directory that is not a repository is a project as it is.
    let existing = hub.work("existing");
    fs::create_dir_all(&existing).unwrap();
    fs::write(existing.join("notes.txt"), "mine").unwrap();
    assert_eq!(hub.post(OWNER, &json!({ "path": existing })).status, 201);
    assert!(!existing.join(".git").exists());
    assert_eq!(
        fs::read_to_string(existing.join("notes.txt")).unwrap(),
        "mine"
    );
}

#[test]
fn the_slug_is_given_or_derived_from_the_name_or_the_directory() {
    let hub = Hub::new();
    let r = |resp: HttpResponse| {
        (
            resp.status,
            body_of(&resp)["slug"].as_str().map(String::from),
        )
    };
    assert_eq!(
        r(hub.post(
            OWNER,
            &json!({ "name": "My Project", "path": hub.work("a") })
        )),
        (201, Some("my-project".into()))
    );
    assert_eq!(
        r(hub.post(
            OWNER,
            &json!({ "name": "Pretty", "slug": "ugly_slug", "path": hub.work("b") })
        )),
        (201, Some("ugly_slug".into()))
    );
    // An empty slug or name counts as absent.
    assert_eq!(
        r(hub.post(
            OWNER,
            &json!({ "name": "", "slug": "", "path": hub.work("Dir-C") })
        )),
        (201, Some("dir-c".into()))
    );
    for (body, why) in [
        (
            json!({ "slug": "Bad Slug", "path": hub.work("d") }),
            "project name",
        ),
        (
            json!({ "name": "1 2 3", "path": hub.work("d") }),
            "cannot derive a slug",
        ),
        (
            json!({ "name": "x".repeat(81), "path": hub.work("d") }),
            "name",
        ),
    ] {
        let resp = hub.post(OWNER, &body);
        assert_eq!(resp.status, 400, "{body}: {}", text_of(&resp));
        assert!(error_of(&resp).contains(why), "{body}: {}", error_of(&resp));
    }
    assert!(!hub.work("d").exists());
}

#[test]
fn a_virtual_group_is_made_by_kind_or_by_the_earlier_flag_and_writes_only_its_area() {
    let hub = Hub::new();
    let resp = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Council", "purpose": "the seats",
                 "path": "/ignored", "git_init": true, "github": "a/b", "credential": "env" }),
    );
    assert_eq!(resp.status, 201, "{}", text_of(&resp));
    assert_eq!(
        body_of(&resp),
        json!({
            "id": "council", "slug": "council", "name": "Council", "parent": null, "ancestors": [], "kind": "virtual",
            "path": null, "has_git": false, "purpose": "the seats", "tracker": null,
            "store_path": null, "active_agent_count": 0,
            "artifacts_dir": null, "default_artifacts_dir": null,
            "effective_artifacts_dir": null
        })
    );
    assert!(!hub.config().exists(), "no config");
    assert!(
        !hub.base.join("home/.local/share/fl").exists(),
        "no project store directory"
    );
    assert!(!Path::new("/ignored").exists());
    let area_path = hub.workspace().get_area("council").unwrap().unwrap().path;
    assert_eq!(area_path, None);

    // The earlier spelling; a repeat is a 200; the slug can be given.
    let resp = hub.post(
        OWNER,
        &json!({ "virtual": true, "name": "Ops", "slug": "oncall" }),
    );
    assert_eq!(resp.status, 201);
    assert_eq!(body_of(&resp)["slug"], "oncall");
    assert_eq!(body_of(&resp)["name"], "Ops");
    assert_eq!(
        hub.post(
            OWNER,
            &json!({ "virtual": true, "name": "Ops", "slug": "oncall" })
        )
        .status,
        200
    );
    assert_eq!(hub.listed(), ["council", "ferroloop", "oncall"]);
    assert!(!hub.config().exists());
    // Both spellings together must agree.
    let resp = hub.post(
        OWNER,
        &json!({ "kind": "project", "virtual": true, "name": "x", "path": hub.work("x") }),
    );
    assert_eq!(resp.status, 400);
    assert!(!hub.work("x").exists());
    // A virtual group needs a name.
    assert_eq!(hub.post(OWNER, &json!({ "kind": "virtual" })).status, 400);
    assert_eq!(
        hub.post(OWNER, &json!({ "kind": "bogus", "name": "x" }))
            .status,
        400
    );
}

#[test]
fn virtual_create_only_retries_historical_group_when_both_slugs_are_occupied() {
    let hub = Hub::new();
    let old_slug = "kaggle-pok-mon";
    let new_slug = "kaggle-pokemon";
    let name = "Kaggle/Pokémon";
    hub.workspace()
        .upsert_area(fl_core::agent::AreaRecord {
            area_key: old_slug.into(),
            name: name.into(),
            path: None,
            parent: None,
            purpose: "original historical purpose".into(),
            updated_at: fl_exec::stamp::now(),
            by: "historical".into(),
        })
        .unwrap();
    let existing = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Some other group", "slug": new_slug }),
    );
    assert_eq!(existing.status, 201, "{}", text_of(&existing));
    let before: Vec<_> = [old_slug, new_slug]
        .map(|slug| hub.workspace().get_area(slug).unwrap().unwrap())
        .into_iter()
        .collect();

    let repeated = hub.post(
        OWNER,
        &json!({
            "kind": "virtual", "name": name, "create_parent": true,
            "create_only": true, "purpose": "should not replace the original",
        }),
    );
    assert_eq!(repeated.status, 200, "{}", text_of(&repeated));
    assert_eq!(body_of(&repeated)["slug"], old_slug);
    assert_eq!(body_of(&repeated)["parent"], Value::Null);
    for area in before {
        let after = hub.workspace().get_area(&area.area_key).unwrap().unwrap();
        assert_eq!(json!(after), json!(area));
    }
    assert!(hub.workspace().get_area("kaggle").unwrap().is_none());
}

#[test]
fn virtual_create_only_rejects_an_unrelated_group_even_with_a_stale_slug_list() {
    let hub = Hub::new();
    let created = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Original", "slug": "taken", "create_only": true }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let before = hub.workspace().get_area("taken").unwrap().unwrap();

    for body in [
        json!({ "kind": "virtual", "name": "Taken", "create_only": true, "purpose": "replacement" }),
        json!({ "kind": "virtual", "name": "Different", "slug": "taken", "create_only": true }),
    ] {
        let refused = hub.post(OWNER, &body);
        assert_eq!(refused.status, 409, "{}", text_of(&refused));
        assert!(
            error_of(&refused).contains("taken"),
            "{}",
            text_of(&refused)
        );
    }
    let after = hub.workspace().get_area("taken").unwrap().unwrap();
    assert_eq!(json!(after), json!(before));

    let update = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "New Name", "slug": "taken" }),
    );
    assert_eq!(update.status, 200, "{}", text_of(&update));
    assert_eq!(body_of(&update)["name"], "New Name");
}

#[test]
fn directory_create_only_refuses_to_rename_an_existing_project_at_the_same_root() {
    let hub = Hub::new();
    let root = hub.work("same-root");
    let seeded = hub.post(
        OWNER,
        &json!({ "name": "Original", "slug": "taken", "path": root, "purpose": "original purpose" }),
    );
    assert_eq!(seeded.status, 201, "{}", text_of(&seeded));
    let before = hub.workspace().get_area("taken").unwrap().unwrap();
    let config = fs::read(hub.config()).unwrap();

    let refused = hub.post(
        OWNER,
        &json!({
            "name": "Taken", "path": root, "create_only": true,
            "purpose": "replacement purpose", "git_init": true, "github": "example/replacement",
        }),
    );
    assert_eq!(refused.status, 409, "{}", text_of(&refused));
    assert!(
        error_of(&refused).contains("taken"),
        "{}",
        text_of(&refused)
    );
    assert_eq!(hub.workspace().get_area("taken").unwrap(), Some(before));
    assert_eq!(fs::read(hub.config()).unwrap(), config);
    assert!(!has_git(&root));

    let update = hub.post(
        OWNER,
        &json!({ "name": "Taken", "path": root, "purpose": "replacement purpose" }),
    );
    assert_eq!(update.status, 200, "{}", text_of(&update));
    assert_eq!(body_of(&update)["name"], "Taken");
    assert_eq!(body_of(&update)["purpose"], "replacement purpose");
}

#[test]
fn directory_create_only_retries_a_registered_linked_project_without_updates() {
    let hub = Hub::new();
    let root = hub.work("child");
    let seeded = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": root, "create_parent": true, "raise_format": true,
            "purpose": "original purpose", "github": "example/original",
        }),
    );
    assert_eq!(seeded.status, 201, "{}", text_of(&seeded));
    let before = hub.workspace().get_area("lab-child").unwrap().unwrap();
    let config = fs::read(hub.config()).unwrap();

    let repeated = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": root, "create_only": true,
            "purpose": "replacement purpose", "git_init": true, "github": "example/replacement",
        }),
    );
    assert_eq!(repeated.status, 200, "{}", text_of(&repeated));
    assert_eq!(body_of(&repeated), body_of(&seeded));
    assert_eq!(hub.workspace().get_area("lab-child").unwrap(), Some(before));
    assert_eq!(fs::read(hub.config()).unwrap(), config);
    assert!(!has_git(&root));
}

#[test]
fn directory_create_only_resumes_historical_area_with_both_slugs_occupied() {
    let hub = Hub::new();
    let root = hub.work("historical");
    let seeded = hub.post(
        OWNER,
        &json!({ "name": "Original", "slug": "kaggle-pok-mon", "path": root, "purpose": "historical" }),
    );
    assert_eq!(seeded.status, 201, "{}", text_of(&seeded));
    fs::remove_file(hub.config()).unwrap();
    let mut historical = hub.workspace().get_area("kaggle-pok-mon").unwrap().unwrap();
    historical.name = "Kaggle/Pokémon".into();
    hub.workspace().upsert_area(historical.clone()).unwrap();
    let occupied = hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Independent", "slug": "kaggle-pokemon" }),
    );
    assert_eq!(occupied.status, 201, "{}", text_of(&occupied));

    let resumed = hub.post(
        OWNER,
        &json!({
            "name": historical.name, "path": root, "create_only": true,
            "create_parent": true, "purpose": "replacement purpose",
        }),
    );
    assert_eq!(resumed.status, 201, "{}", text_of(&resumed));
    let resumed = body_of(&resumed);
    assert_eq!(resumed["slug"], "kaggle-pok-mon");
    assert_eq!(resumed["store_path"], body_of(&seeded)["store_path"]);
    assert_eq!(resumed["parent"], Value::Null);
    assert!(hub.config().is_file());
    assert_eq!(
        hub.workspace().get_area("kaggle-pok-mon").unwrap(),
        Some(historical)
    );
    assert_eq!(hub.entry("kaggle-pokemon"), body_of(&occupied));
    assert!(hub.workspace().get_area("kaggle").unwrap().is_none());
}

#[test]
fn directory_create_only_validates_a_store_only_slug_before_setup() {
    let hub = Hub::new();
    let other = hub.work("other-owner");
    fs::create_dir(&other).unwrap();
    let store_path = hub.base.join("home/.local/share/fl/taken.fls");
    fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let store = fl_store::open_store(&store_path).unwrap();
    store.add_project(other.to_str().unwrap()).unwrap();
    drop(store);

    let root = hub.work("new-root");
    let refused = hub.post(
        OWNER,
        &json!({ "name": "Taken", "path": root, "create_only": true, "git_init": true }),
    );
    assert_eq!(refused.status, 409, "{}", text_of(&refused));
    assert!(
        error_of(&refused).contains("taken"),
        "{}",
        text_of(&refused)
    );
    assert!(!root.exists());
    assert!(!hub.config().exists());
    assert!(hub.workspace().get_area("taken").unwrap().is_none());

    let resumed = hub.post(
        OWNER,
        &json!({ "name": "Taken", "path": other, "create_only": true }),
    );
    assert_eq!(resumed.status, 201, "{}", text_of(&resumed));
    assert_eq!(body_of(&resumed)["slug"], "taken");
    assert_eq!(body_of(&resumed)["store_path"], json!(store_path));
}

#[test]
fn directory_create_only_preserves_lone_redb_ownership_before_setup() {
    let _env = no_backend_env();
    let hub = Hub::new();
    let original = hub.work("original");
    fs::create_dir(&original).unwrap();
    let redb = hub.base.join("home/.local/share/fl/taken.redb");
    let fls = redb.with_extension("fls");
    let store_dir = redb.parent().unwrap();
    fs::create_dir_all(store_dir).unwrap();
    let store = fl_store::open_redb(&redb).unwrap();
    let project = store.add_project(original.to_str().unwrap()).unwrap();
    drop(store);
    let before = fs::read(&redb).unwrap();
    let metadata = fs::metadata(&redb).unwrap();
    let files = file_names(store_dir);

    for slug in [None, Some("taken")] {
        let root = hub.work("unrelated");
        let mut body = json!({
            "name": "Taken", "path": root, "create_only": true, "git_init": true,
        });
        if let Some(slug) = slug {
            body["slug"] = json!(slug);
        }
        let refused = hub.post(OWNER, &body);
        assert_eq!(refused.status, 409, "{}", text_of(&refused));
        assert!(
            error_of(&refused).contains("original"),
            "{}",
            text_of(&refused)
        );
        assert!(!root.exists());
        assert!(!hub.config().exists());
        assert!(hub.workspace().get_area("taken").unwrap().is_none());
        assert_eq!(
            file_names(store_dir),
            files,
            "refusal created store artifacts"
        );
        assert_eq!(fs::read(&redb).unwrap(), before);
        let after = fs::metadata(&redb).unwrap();
        assert_eq!(after.modified().unwrap(), metadata.modified().unwrap());
        assert_eq!(
            after.permissions().readonly(),
            metadata.permissions().readonly()
        );
    }

    let resumed = hub.post(
        OWNER,
        &json!({ "name": "Taken", "path": original, "create_only": true }),
    );
    assert_eq!(resumed.status, 201, "{}", text_of(&resumed));
    assert_eq!(body_of(&resumed)["slug"], "taken");
    assert_eq!(body_of(&resumed)["store_path"], json!(fls));
    assert!(original.join(".fl/mcp.toml").is_file());
    let held = fl_store::open_store(&fls).unwrap().list_projects().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].id, project);
    assert_eq!(held[0].root, original.to_str().unwrap());
}

#[test]
fn a_slug_cannot_be_both_kinds_over_http() {
    let hub = Hub::new();
    assert_eq!(
        hub.post(OWNER, &json!({ "kind": "virtual", "name": "Shared" }))
            .status,
        201
    );
    let resp = hub.post(OWNER, &json!({ "path": hub.work("shared") }));
    assert_eq!(resp.status, 409, "{}", text_of(&resp));
    assert!(
        error_of(&resp).contains("fl agent area set"),
        "{}",
        error_of(&resp)
    );
    assert!(!hub.work("shared").exists());
    assert!(!hub.base.join("home/.local/share/fl/shared.fls").exists());

    assert_eq!(
        hub.post(OWNER, &json!({ "path": hub.work("solid") }))
            .status,
        201
    );
    let resp = hub.post(OWNER, &json!({ "kind": "virtual", "name": "Solid" }));
    assert_eq!(resp.status, 409, "{}", text_of(&resp));
    assert!(error_of(&resp).contains("directory-backed project"));
    assert_eq!(hub.entry("solid")["kind"], "project");
}

#[test]
fn posting_the_same_project_again_is_idempotent() {
    let hub = Hub::new();
    let body = json!({ "path": hub.work("twice"), "name": "Twice" });
    let first = hub.post(OWNER, &body);
    assert_eq!(first.status, 201);
    let config = fs::read_to_string(hub.config()).unwrap();
    let second = hub.post(OWNER, &body);
    assert_eq!(second.status, 200);
    assert_eq!(body_of(&second), body_of(&first));
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert_eq!(hub.listed(), ["ferroloop", "twice"]);
}

#[test]
fn only_the_owner_may_create_a_project() {
    let hub = Hub::new();
    for body in [
        json!({ "path": hub.work("nope") }),
        json!({ "kind": "virtual", "name": "Nope" }),
    ] {
        assert_eq!(
            hub.send("POST", "/api/v1/projects", None, Some(&body))
                .status,
            401
        );
        assert_eq!(
            hub.send("POST", "/api/v1/projects", Some("wrong"), Some(&body))
                .status,
            401
        );
        let resp = hub.post(PEER, &body);
        assert_eq!(resp.status, 403);
        assert!(error_of(&resp).contains("Owner"));
    }
    // A peer is refused before its body is read.
    assert_eq!(hub.post(PEER, &json!({ "bogus": 1 })).status, 403);
    assert!(
        !hub.work("nope").exists(),
        "a refused request makes no directory"
    );
    assert!(!hub.config().exists(), "or a config");
    assert_eq!(hub.listed(), ["ferroloop"], "or a group");
}

#[test]
fn a_request_that_cannot_be_used_is_a_client_error_and_changes_nothing() {
    let hub = Hub::new();
    let work = hub.work("x");
    let cases: Vec<(Value, u16, &str)> = vec![
        (
            json!({ "path": work, "slug": "Bad Name" }),
            400,
            "project name",
        ),
        (json!({ "path": work, "slug": "1abc" }), 400, "project name"),
        (json!({ "path": work, "github": "nope" }), 400, "owner/repo"),
        (
            json!({ "path": work, "github": "a/b", "credential": "token" }),
            400,
            "credential",
        ),
        (json!({ "path": work, "credential": "env" }), 400, "github"),
        (json!({ "path": work, "purpose": "a\nb" }), 400, "purpose"),
        (json!({ "path": "relative/dir" }), 400, "absolute"),
        (json!({ "path": "" }), 400, "empty"),
        (json!({ "path": "/tmp/a\u{0}b" }), 400, "NUL"),
        (json!({ "path": hub.base.join("a/../b") }), 400, ".."),
        (json!({ "path": "/etc/fl-project" }), 400, "protected"),
        (json!({ "path": "/" }), 400, "home"),
        (json!({ "path": hub.base.join("home") }), 400, "home"),
        (
            json!({ "path": hub.base.join("home/.ssh/proj") }),
            400,
            "protected",
        ),
        (json!({}), 400, "path"),
        (json!({ "path": work, "extra": 1 }), 400, "extra"),
        (json!({ "path": work, "git_init": "yes" }), 400, "boolean"),
    ];
    for (body, status, why) in cases {
        let resp = hub.post(OWNER, &body);
        assert_eq!(resp.status, status, "{body}: {}", text_of(&resp));
        assert!(error_of(&resp).contains(why), "{body}: {}", error_of(&resp));
    }
    let not_json = HttpRequest::new("POST", "/api/v1/projects")
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_body(b"{not json".to_vec());
    assert_eq!(handle_http_request(&hub.state, &not_json).status, 400);

    let file = hub.base.join("a-file");
    fs::write(&file, "x").unwrap();
    assert_eq!(hub.post(OWNER, &json!({ "path": file })).status, 400);

    assert!(!work.exists());
    assert!(!hub.config().exists());
    assert_eq!(hub.listed(), ["ferroloop"]);
}

#[test]
fn a_name_in_use_at_another_root_is_a_409() {
    let hub = Hub::new();
    assert_eq!(
        hub.post(OWNER, &json!({ "path": hub.work("one"), "slug": "taken" }))
            .status,
        201
    );
    let config = fs::read_to_string(hub.config()).unwrap();
    let resp = hub.post(OWNER, &json!({ "path": hub.work("two"), "slug": "taken" }));
    assert_eq!(resp.status, 409);
    assert!(error_of(&resp).contains("already registered"));
    assert!(!hub.work("two").exists());
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert_eq!(hub.listed(), ["ferroloop", "taken"]);
}

#[test]
fn the_hub_announces_a_new_project() {
    let hub = Hub::new();
    let mut frames = hub.state.subscribe();
    assert_eq!(
        hub.post(OWNER, &json!({ "path": hub.work("news") })).status,
        201
    );
    let frame = frames.try_recv().unwrap();
    assert_eq!(
        (frame.channel.as_str(), frame.event.as_str()),
        ("projects", "project.created")
    );
    assert_eq!(frame.data["id"], "news");
    assert_eq!(frame.data["kind"], "project");
}

// --- PATCH /api/v1/projects/:slug -------------------------------------------------------------

#[test]
fn patch_updates_the_name_purpose_and_tracker_and_returns_the_summary() {
    let hub = Hub::new();
    let root = hub.work("patched");
    hub.post(OWNER, &json!({ "path": root, "purpose": "before" }));
    let resp = hub.patch(
        OWNER,
        "patched",
        &json!({ "name": "Patched Up", "purpose": "after", "github": "acme/patched", "credential": "env" }),
    );
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    let body = body_of(&resp);
    assert_eq!(body["slug"], "patched");
    assert_eq!(body["id"], "patched");
    assert_eq!(body["name"], "Patched Up");
    assert_eq!(body["purpose"], "after");
    assert_eq!(
        body["tracker"],
        json!({ "kind": "github", "repo": "acme/patched", "credential": "env" })
    );
    assert_eq!(body["path"], root.display().to_string());
    assert_eq!(
        hub.entry("patched"),
        body,
        "the list says what the patch said"
    );
    let config = fs::read_to_string(hub.config()).unwrap();
    assert!(config.contains("acme/patched"), "{config}");

    // A repeat changes nothing; clearing the tracker removes it from config and list.
    let again = hub.patch(OWNER, "patched", &json!({ "name": "Patched Up" }));
    assert_eq!(again.status, 200);
    assert_eq!(body_of(&again), body);
    let cleared = hub.patch(OWNER, "patched", &json!({ "github": "" }));
    assert_eq!(cleared.status, 200);
    assert_eq!(body_of(&cleared)["tracker"], Value::Null);
    assert!(
        !fs::read_to_string(hub.config())
            .unwrap()
            .contains("acme/patched")
    );
    // PATCH is idempotent on a clear, too.
    assert_eq!(
        hub.patch(OWNER, "patched", &json!({ "github": "" })).status,
        200
    );
}

#[test]
fn patch_preserves_the_tracker_when_only_github_spelling_changes() {
    use crate::project_delete::hooks::{self, Fault};

    let hub = Hub::new();
    let created = hub.post(
        OWNER,
        &json!({ "path": hub.work("team"), "github": "Org/Team", "credential": "env" }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let mut config = fs::read_to_string(hub.config()).unwrap();
    config.push_str("ledger = \"github\"\n");
    fs::write(hub.config(), &config).unwrap();
    let events = hub.workspace().registry_events_after(0).unwrap();

    hooks::inject(Fault::WriteConfig);
    let same = hub.patch(OWNER, "team", &json!({ "github": " org/team " }));
    hooks::reset();
    assert_eq!(same.status, 200, "{}", text_of(&same));
    assert_eq!(
        body_of(&same)["tracker"],
        json!({ "kind": "github", "repo": "Org/Team", "credential": "env" }),
    );
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);

    let changed = hub.patch(
        OWNER,
        "team",
        &json!({ "github": "ORG/team", "credential": "app" }),
    );
    assert_eq!(changed.status, 200, "{}", text_of(&changed));
    assert_eq!(
        body_of(&changed)["tracker"],
        json!({ "kind": "github", "repo": "Org/Team", "credential": "app" }),
    );
    assert_eq!(
        fs::read_to_string(hub.config()).unwrap(),
        config.replace("credential = \"env\"", "credential = \"app\""),
    );
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);

    let replaced = hub.patch(OWNER, "team", &json!({ "github": "Org/Replacement" }));
    assert_eq!(replaced.status, 200, "{}", text_of(&replaced));
    assert_eq!(
        body_of(&replaced)["tracker"],
        json!({ "kind": "github", "repo": "Org/Replacement", "credential": "app" }),
    );
    assert!(!fs::read_to_string(hub.config()).unwrap().contains("ledger"));
}

#[test]
fn patch_with_an_empty_purpose_resets_it_to_the_default_for_both_kinds() {
    let hub = Hub::new();
    hub.post(
        OWNER,
        &json!({ "path": hub.work("resets"), "purpose": "before" }),
    );
    hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Council", "purpose": "before" }),
    );
    for (slug, default) in [
        ("resets", "Project resets"),
        ("council", "Virtual group council"),
    ] {
        for blank in ["", "   "] {
            let set = hub.patch(OWNER, slug, &json!({ "purpose": "before" }));
            assert_eq!(set.status, 200, "{}", text_of(&set));
            assert_eq!(body_of(&set)["purpose"], "before");
            let resp = hub.patch(OWNER, slug, &json!({ "purpose": blank }));
            assert_eq!(resp.status, 200, "{slug} {blank:?}: {}", text_of(&resp));
            assert_eq!(body_of(&resp)["purpose"], default);
            assert_eq!(hub.entry(slug)["purpose"], default, "GET says the default");
            let again = hub.patch(OWNER, slug, &json!({ "purpose": blank }));
            assert_eq!(again.status, 200);
            assert_eq!(body_of(&again), body_of(&resp));
        }
    }
    // A purpose that cannot be used is still refused, and the default stays.
    let bad = hub.patch(OWNER, "resets", &json!({ "purpose": "a\nb" }));
    assert_eq!(bad.status, 400, "{}", text_of(&bad));
    let long = hub.patch(OWNER, "council", &json!({ "purpose": "x".repeat(10_000) }));
    assert_eq!(long.status, 400, "{}", text_of(&long));
    assert_eq!(hub.entry("resets")["purpose"], "Project resets");
    assert_eq!(hub.entry("council")["purpose"], "Virtual group council");
}

#[test]
fn patch_moves_a_project_and_keeps_the_hubs_views_in_step() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("walker") }));
    let board = hub.send(
        "POST",
        "/api/v1/records",
        Some(OWNER),
        Some(&json!({ "project": "walker", "title": "stays" })),
    );
    assert_eq!(board.status, 201, "{}", text_of(&board));
    let there = hub.work("there");
    fs::create_dir_all(&there).unwrap();
    let resp = hub.patch(OWNER, "walker", &json!({ "path": there }));
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["path"], there.display().to_string());
    let config = fs::read_to_string(hub.config()).unwrap();
    assert!(config.contains(&there.display().to_string()), "{config}");
    let area_path = hub.workspace().get_area("walker").unwrap().unwrap().path;
    assert_eq!(area_path.as_deref(), Some(there.to_str().unwrap()));
    let records = hub.get("/api/v1/records?project=walker");
    assert_eq!(records.status, 200);
    assert!(text_of(&records).contains("stays"), "its records stayed");
}

#[test]
fn patch_refuses_what_cannot_be_used() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("p") }));
    hub.post(OWNER, &json!({ "kind": "virtual", "name": "Grp" }));
    let before = fs::read_to_string(hub.config()).unwrap();
    let cases: Vec<(&str, Value, u16, &str)> = vec![
        ("p", json!({}), 400, "nothing to change"),
        ("p", json!({ "name": " " }), 400, "name"),
        ("p", json!({ "purpose": "a\nb" }), 400, "purpose"),
        ("p", json!({ "github": "nope" }), 400, "owner/repo"),
        ("p", json!({ "credential": "token" }), 400, "credential"),
        ("p", json!({ "credential": "env" }), 400, "no tracker"),
        ("p", json!({ "path": "rel" }), 400, "absolute"),
        (
            "p",
            json!({ "path": hub.work("absent") }),
            400,
            "existing directory",
        ),
        ("p", json!({ "path": "/etc" }), 400, "protected"),
        ("p", json!({ "path": hub.base.join("home") }), 400, "home"),
        ("p", json!({ "slug": "renamed" }), 400, "slug"),
        ("p", json!({ "kind": "virtual" }), 400, "kind"),
        ("grp", json!({ "path": hub.work("p") }), 400, "no path"),
        ("grp", json!({ "github": "a/b" }), 400, "no tracker"),
        ("nosuch", json!({ "name": "x" }), 404, "no project"),
        ("Bad%20Slug", json!({ "name": "x" }), 400, "letters"),
    ];
    for (slug, body, status, why) in cases {
        let resp = hub.patch(OWNER, slug, &body);
        assert_eq!(resp.status, status, "{slug} {body}: {}", text_of(&resp));
        assert!(
            error_of(&resp).contains(why),
            "{slug} {body}: {}",
            error_of(&resp)
        );
    }
    let bad_json = HttpRequest::new("PATCH", "/api/v1/projects/p")
        .with_header("Authorization", format!("Bearer {OWNER}"))
        .with_body(b"{nope".to_vec());
    assert_eq!(handle_http_request(&hub.state, &bad_json).status, 400);
    // A directory-backed project cannot move onto another project's directory.
    hub.post(OWNER, &json!({ "path": hub.work("q") }));
    let resp = hub.patch(OWNER, "p", &json!({ "path": hub.work("q") }));
    assert_eq!(resp.status, 409, "{}", text_of(&resp));
    assert_eq!(hub.entry("p")["path"], hub.work("p").display().to_string());
    assert!(
        fs::read_to_string(hub.config())
            .unwrap()
            .starts_with(&before)
    );
}

#[test]
fn only_the_owner_may_patch_a_project() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("guarded") }));
    let body = json!({ "name": "Hijacked" });
    assert_eq!(
        hub.send("PATCH", "/api/v1/projects/guarded", None, Some(&body))
            .status,
        401
    );
    assert_eq!(
        hub.send(
            "PATCH",
            "/api/v1/projects/guarded",
            Some("wrong"),
            Some(&body)
        )
        .status,
        401
    );
    let resp = hub.patch(PEER, "guarded", &body);
    assert_eq!(resp.status, 403);
    assert!(error_of(&resp).contains("Owner"));
    assert_eq!(
        hub.patch(PEER, "nosuch", &body).status,
        403,
        "refused before the project is looked up"
    );
    assert_eq!(hub.entry("guarded")["name"], "guarded");
}

#[test]
fn patch_updates_a_virtual_group_and_announces_it() {
    let hub = Hub::new();
    hub.post(
        OWNER,
        &json!({ "kind": "virtual", "name": "Council", "purpose": "old" }),
    );
    let mut frames = hub.state.subscribe();
    let resp = hub.patch(
        OWNER,
        "council",
        &json!({ "name": "The Council", "purpose": "new" }),
    );
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    let body = body_of(&resp);
    assert_eq!(
        (body["name"].as_str(), body["purpose"].as_str()),
        (Some("The Council"), Some("new"))
    );
    assert_eq!(body["kind"], "virtual");
    assert_eq!(body["path"], Value::Null);
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "project.updated");
    assert!(!hub.config().exists());
}

// --- consumers of the project list: virtual groups never reach a store or a root --------------

#[test]
fn a_virtual_group_has_no_records_and_no_artifacts_directory() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "kind": "virtual", "name": "Council" }));
    // The records API refuses the slug instead of answering from the hub store.
    let resp = hub.get("/api/v1/records?project=council");
    assert_eq!(resp.status, 404, "{}", text_of(&resp));
    assert!(error_of(&resp).contains("virtual group"));
    let made = hub.send(
        "POST",
        "/api/v1/records",
        Some(OWNER),
        Some(&json!({ "project": "council", "title": "nowhere" })),
    );
    assert_eq!(made.status, 404, "{}", text_of(&made));
    // The per-project artifacts-directory routes do not know it.
    assert_eq!(
        hub.get("/api/v1/projects/council/artifacts-dir").status,
        404
    );
    let set = hub.send(
        "POST",
        "/api/v1/projects/council/artifacts-dir",
        Some(OWNER),
        Some(&json!({ "new_path": hub.base.join("elsewhere") })),
    );
    assert_eq!(set.status, 404);
    // Nothing was made: no store for it, no directory.
    assert!(!hub.base.join("home/.local/share/fl/council.fls").exists());
    assert!(!hub.base.join("data/artifacts/council").exists());
    // The records board still works for a real project and the default.
    assert_eq!(hub.get("/api/v1/records").status, 200);
}

#[test]
fn a_project_with_a_pathless_area_still_serves_its_records() {
    let hub = Hub::new();
    // The default project served from the hub store, with an area that has no path (what
    // `fl agent register --create-area` makes), and a project the hub store holds a row for.
    hub.agent("Ada", "ferroloop", fl_core::agent::AgentRole::Assistant);
    hub.workspace().add_project("/work/held-proj").unwrap();
    hub.agent("Bo", "held-proj", fl_core::agent::AgentRole::Assistant);
    for slug in ["ferroloop", "held-proj"] {
        assert!(
            hub.workspace()
                .get_area(slug)
                .unwrap()
                .is_some_and(|a| a.is_virtual()),
            "{slug} has a pathless area"
        );
        let resp = hub.get(&format!("/api/v1/records?project={slug}"));
        assert_eq!(resp.status, 200, "{slug}: {}", text_of(&resp));
    }
    // A group no project row, no config block and no store file backs is still not served.
    hub.agent("Cy", "council", fl_core::agent::AgentRole::Assistant);
    let resp = hub.get("/api/v1/records?project=council");
    assert_eq!(resp.status, 404, "{}", text_of(&resp));
    assert!(error_of(&resp).contains("virtual group"));
}

#[test]
fn a_virtual_group_does_not_appear_among_the_available_projects_of_the_records_board() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "kind": "virtual", "name": "Council" }));
    hub.post(OWNER, &json!({ "path": hub.work("real") }));
    let board = body_of(&hub.get("/api/v1/records"));
    assert_eq!(board["available_projects"], json!(["ferroloop", "real"]));
}

// --- DELETE /api/v1/projects/:slug ------------------------------------------------------------

impl Hub {
    fn delete(&self, token: &str, slug: &str, body: Option<&Value>) -> HttpResponse {
        self.send(
            "DELETE",
            &format!("/api/v1/projects/{slug}"),
            Some(token),
            body,
        )
    }

    fn data_file(&self, name: &str) -> PathBuf {
        self.base.join("home/.local/share/fl").join(name)
    }

    fn agent(&self, name: &str, project: &str, role: fl_core::agent::AgentRole) {
        self.workspace()
            .register_agent(fl_core::agent::RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: project.into(),
                role,
                extra_areas: vec![],
                create_area: true,
                replace: false,
                at: fl_core::At::from_unix_millis(5),
                by: "tester".into(),
            })
            .unwrap();
    }
}

#[test]
fn delete_with_no_body_unregisters_and_deletes_no_file() {
    let hub = Hub::new();
    let root = hub.work("doomed");
    hub.post(OWNER, &json!({ "path": root }));
    hub.post(OWNER, &json!({ "path": hub.work("kept") }));
    let mut frames = hub.state.subscribe();

    let resp = hub.delete(OWNER, "doomed", None);
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(
        body_of(&resp),
        json!({
            "deleted": "doomed",
            "reassigned_agents": 0,
            "decommissioned_agents": 0,
            "store_deleted": false,
            "dir_deleted": false,
        })
    );
    let frame = frames.try_recv().unwrap();
    assert_eq!(frame.event, "project.deleted");
    let config = fs::read_to_string(hub.config()).unwrap();
    assert!(
        !config.contains("doomed") && config.contains("kept"),
        "{config}"
    );
    assert!(hub.workspace().get_area("doomed").unwrap().is_none());
    assert!(root.join(".fl/mcp.toml").is_file(), "the directory stays");
    assert!(hub.data_file("doomed.fls").is_file(), "the store stays");
    // The Hub lists a project from a store file in its data directory, so the slug is still
    // listed, with no path, until the store file is deleted too.
    assert_eq!(hub.entry("doomed")["path"], Value::Null);
    assert_eq!(hub.delete(OWNER, "nosuch", None).status, 404);

    // An empty object is the same request, and deleting the store removes the slug.
    let resp = hub.delete(OWNER, "doomed", Some(&json!({ "delete_store": true })));
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["store_deleted"], true);
    assert!(!hub.data_file("doomed.fls").exists());
    assert_eq!(hub.entry("doomed"), Value::Null);
    assert_eq!(hub.delete(OWNER, "doomed", Some(&json!({}))).status, 404);
}

#[test]
fn delete_answers_409_with_the_active_agents_and_changes_nothing() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("busy") }));
    hub.agent("Ada", "busy", fl_core::agent::AgentRole::Assistant);
    hub.agent("Bo", "busy", fl_core::agent::AgentRole::Assistant);
    let config = fs::read_to_string(hub.config()).unwrap();

    let resp = hub.delete(OWNER, "busy", Some(&json!({ "delete_dir": true })));
    assert_eq!(resp.status, 409, "{}", text_of(&resp));
    let mut body = body_of(&resp);
    body["active_agents"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|a| a.to_string());
    assert_eq!(
        body,
        json!({
            "error": "project has active agents",
            "active_agent_count": 2,
            "active_agents": ["Ada", "Bo"],
        })
    );
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert!(hub.workspace().get_area("busy").unwrap().is_some());
    assert!(hub.work("busy").is_dir() && hub.data_file("busy.fls").is_file());
    assert_eq!(hub.entry("busy")["active_agent_count"], 2);
}

#[test]
fn delete_can_reassign_or_decommission_the_agents_but_not_both() {
    let hub = Hub::new();
    for name in ["one", "two", "three"] {
        hub.post(OWNER, &json!({ "path": hub.work(name) }));
    }
    hub.agent("Ada", "one", fl_core::agent::AgentRole::Assistant);
    hub.agent("Bo", "two", fl_core::agent::AgentRole::Assistant);

    let both = hub.delete(
        OWNER,
        "one",
        Some(&json!({ "reassign_to": "three", "decommission_agents": true })),
    );
    assert_eq!(both.status, 400, "{}", text_of(&both));
    assert!(hub.workspace().get_area("one").unwrap().is_some());
    let unknown = hub.delete(OWNER, "one", Some(&json!({ "reassign_to": "nosuch" })));
    assert_eq!(unknown.status, 404);
    let same = hub.delete(OWNER, "one", Some(&json!({ "reassign_to": "one" })));
    assert_eq!(same.status, 400);
    assert!(hub.workspace().get_area("one").unwrap().is_some());

    let moved = hub.delete(OWNER, "one", Some(&json!({ "reassign_to": "three" })));
    assert_eq!(moved.status, 200, "{}", text_of(&moved));
    assert_eq!(body_of(&moved)["reassigned_agents"], 1);
    assert_eq!(hub.entry("three")["active_agent_count"], 1);

    let retired = hub.delete(OWNER, "two", Some(&json!({ "decommission_agents": true })));
    assert_eq!(retired.status, 200, "{}", text_of(&retired));
    assert_eq!(body_of(&retired)["decommissioned_agents"], 1);
    let bo = hub.workspace().agent_by_name("bo").unwrap().unwrap();
    assert_eq!(bo.status, fl_core::agent::AgentStatus::Retired);
}

#[test]
fn deleting_a_nested_project_uses_assigned_slugs_even_when_leaf_labels_match() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};

    let hub = Hub::new();
    for name in ["Alpha", "Beta", "Elsewhere"] {
        let resp = hub.post(OWNER, &json!({ "kind": "virtual", "name": name }));
        assert_eq!(resp.status, 201, "{}", text_of(&resp));
    }
    for (slug, parent) in [("notes", "alpha"), ("beta-notes", "beta")] {
        let resp = hub.post(
            OWNER,
            &json!({
                "name": "Notes", "slug": slug, "parent": parent,
                "path": hub.work(slug), "raise_format": true,
            }),
        );
        assert_eq!(resp.status, 201, "{}", text_of(&resp));
        assert_eq!(body_of(&resp)["name"], "Notes");
    }
    hub.agent("Ada", "notes", AgentRole::Assistant);
    hub.workspace()
        .register_agent(RegisterAgentArgs {
            display_name: "Bo".into(),
            email: None,
            project: "notes".into(),
            role: AgentRole::Assistant,
            extra_areas: vec!["beta-notes".into()],
            create_area: false,
            replace: false,
            at: fl_core::At::from_unix_millis(5),
            by: "tester".into(),
        })
        .unwrap();
    assert_eq!(hub.entry("notes")["active_agent_count"], 2);
    assert_eq!(hub.entry("beta-notes")["active_agent_count"], 1);

    let moved = hub.delete(
        OWNER,
        "beta-notes",
        Some(&json!({ "reassign_to": "elsewhere" })),
    );
    assert_eq!(moved.status, 200, "{}", text_of(&moved));
    assert_eq!(body_of(&moved)["reassigned_agents"], 1);
    let store = hub.workspace();
    let ada = store.agent_by_name("ada").unwrap().unwrap();
    assert_eq!(ada.project, "notes");
    assert!(ada.extra_areas.is_empty());
    let bo = store.agent_by_name("bo").unwrap().unwrap();
    assert_eq!(bo.project, "notes");
    assert_eq!(bo.extra_areas, ["elsewhere"]);
    assert!(store.get_area("beta-notes").unwrap().is_none());
}

#[test]
fn deletion_requires_exact_membership_for_effects_and_counts_unique_legacy_aliases() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs, RegistryEvent, RegistryEventKind};

    let hub = Hub::new();
    for (slug, name) in [
        ("alpha-notes", "Team Notes"),
        ("beta-notes", "team notes"),
        ("journal", "Team Journal"),
        ("elsewhere", "Elsewhere"),
    ] {
        let resp = hub.post(
            OWNER,
            &json!({ "kind": "virtual", "name": name, "slug": slug }),
        );
        assert_eq!(resp.status, 201, "{}", text_of(&resp));
    }
    hub.agent("Ada", "elsewhere", AgentRole::Assistant);
    hub.agent("Bo", "elsewhere", AgentRole::Assistant);
    {
        let store = hub.workspace();
        let mut ada = store.agent_by_name("ada").unwrap().unwrap();
        let mut bo = store.agent_by_name("bo").unwrap().unwrap();
        ada.extra_areas = vec![" TEAM Notes ".into()];
        bo.project = " TEAM Journal ".into();
        store
            .import_registry_events(&[ada, bo].map(|agent| RegistryEvent {
                event_id: fl_core::ids::seq_iri(if agent.name_key == "ada" { 1 } else { 2 }),
                at: fl_core::At::from_unix_millis(6),
                by: "legacy-fixture".into(),
                kind: RegistryEventKind::AgentUpsert(agent),
            }))
            .unwrap();
    }
    assert_eq!(hub.entry("alpha-notes")["active_agent_count"], 0);
    assert_eq!(hub.entry("beta-notes")["active_agent_count"], 0);
    assert_eq!(hub.entry("journal")["active_agent_count"], 1);

    let reassignment = json!({ "reassign_to": "elsewhere" });
    let decommission = json!({ "decommission_agents": true });
    for (slug, body) in [
        ("alpha-notes", &reassignment),
        ("beta-notes", &decommission),
    ] {
        let resp = hub.delete(OWNER, slug, Some(body));
        assert_eq!(resp.status, 409, "{}", text_of(&resp));
        let message = error_of(&resp);
        assert!(
            message.contains("ambiguous legacy area assignment"),
            "{message}"
        );
        assert!(hub.workspace().get_area(slug).unwrap().is_some());
    }
    let resp = hub.delete(OWNER, "journal", None);
    assert_eq!(resp.status, 409, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["active_agents"], json!(["Bo"]));
    for body in [&reassignment, &decommission] {
        let resp = hub.delete(OWNER, "journal", Some(body));
        assert_eq!(resp.status, 409, "{}", text_of(&resp));
        assert!(error_of(&resp).contains("Reassign it to an exact area slug"));
        let bo = hub.workspace().agent_by_name("bo").unwrap().unwrap();
        assert_eq!(bo.project, " TEAM Journal ");
        assert_eq!(bo.status, fl_core::agent::AgentStatus::Active);
    }
    hub.workspace()
        .register_agent(RegisterAgentArgs {
            display_name: "Bo".into(),
            email: None,
            project: "journal".into(),
            role: AgentRole::Assistant,
            extra_areas: vec![],
            create_area: false,
            replace: true,
            at: fl_core::At::from_unix_millis(10),
            by: "tester".into(),
        })
        .unwrap();
    let resp = hub.delete(OWNER, "journal", Some(&reassignment));
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["reassigned_agents"], 1);
    let store = hub.workspace();
    let ada = store.agent_by_name("ada").unwrap().unwrap();
    assert_eq!(ada.project, "elsewhere");
    assert_eq!(ada.extra_areas, [" TEAM Notes "]);
    assert_eq!(ada.status, fl_core::agent::AgentStatus::Active);
    assert_eq!(
        store.agent_by_name("bo").unwrap().unwrap().project,
        "elsewhere"
    );
}

#[test]
fn exact_project_bindings_without_area_rows_win_over_nested_display_names() {
    use fl_core::agent::{AgentRole, AgentStatus, RegistryEvent, RegistryEventKind};

    for (source, listing_slug, deletion, changed) in [
        ("config", "notes", None, false),
        ("config", "notes", None, true),
        ("legacy-store", "notes", None, false),
        ("store", "notes", None, true),
        (
            "store",
            "notes",
            Some(json!({ "decommission_agents": true })),
            false,
        ),
        (
            "store",
            "Notes",
            Some(json!({ "decommission_agents": true })),
            false,
        ),
        (
            "catalog",
            "notes",
            Some(json!({ "reassign_to": "beta" })),
            false,
        ),
        ("catalog", "notes", None, true),
    ] {
        let hub = Hub::new();
        let resp = hub.post(OWNER, &json!({ "kind": "virtual", "name": "Beta" }));
        assert_eq!(resp.status, 201, "{}", text_of(&resp));
        let resp = hub.post(
            OWNER,
            &json!({
                "name": "Notes", "slug": "beta-notes", "parent": "beta",
                "path": hub.work("beta-notes"), "raise_format": true,
            }),
        );
        assert_eq!(resp.status, 201, "{}", text_of(&resp));
        match source {
            "config" => {
                use std::io::Write;
                let original = fs::read(hub.config()).unwrap();
                if changed {
                    let config = hub.config();
                    crate::project_delete::hooks::before_unregister(move || {
                        fs::write(config, original).unwrap()
                    });
                }
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(hub.config())
                    .unwrap();
                writeln!(
                    file,
                    "\n[[project]]\nname = \"notes\"\nroot = {:?}",
                    hub.work("notes")
                )
                .unwrap();
            }
            "store" | "legacy-store" => {
                let ext = if source == "store" { "fls" } else { "redb" };
                let path = hub.data_file(&format!("{listing_slug}.{ext}"));
                fs::File::create(&path).unwrap();
                if changed {
                    crate::project_delete::hooks::before_unregister(move || {
                        fs::remove_file(path).unwrap()
                    });
                }
            }
            "catalog" => {
                let project = hub
                    .workspace()
                    .add_project(hub.work("notes").to_str().unwrap())
                    .unwrap();
                if changed {
                    let physical = hub.state.config.store_path.with_extension("fls");
                    let renamed = hub.work("renamed");
                    crate::project_delete::hooks::before_unregister(move || {
                        fl_store::open_store(&physical)
                            .unwrap()
                            .set_project_root(&project, renamed.to_str().unwrap())
                            .unwrap();
                    });
                }
            }
            _ => unreachable!(),
        }
        hub.agent("Ada", "beta", AgentRole::Assistant);
        {
            let store = hub.workspace();
            assert!(store.get_area("notes").unwrap().is_none(), "{source}");
            let mut ada = store.agent_by_name("ada").unwrap().unwrap();
            ada.project = "notes".into();
            store
                .import_registry_events(&[RegistryEvent {
                    event_id: fl_core::ids::seq_iri(1),
                    at: fl_core::At::from_unix_millis(6),
                    by: "legacy-fixture".into(),
                    kind: RegistryEventKind::AgentUpsert(ada),
                }])
                .unwrap();
        }
        if listing_slug == "Notes" {
            // The CLI scanner accepts mixed-case names. Hub's HTTP discovery requires
            // canonical filenames, so exercise the shared listing with the actual CLI hints.
            let file = hub.data_file("Notes.fls");
            let hints = crate::project_list::scan_store_dir(file.parent().unwrap(), "fls");
            let store = hub.workspace();
            let held = store.list_projects().unwrap();
            let projects =
                crate::project_list::list_projects(&hub.config(), &hints, &held, &*store).unwrap();
            let mixed_case = projects
                .iter()
                .find(|project| project.slug == "Notes")
                .unwrap();
            assert_eq!(mixed_case.store_path.as_deref(), file.to_str());
            assert_eq!(mixed_case.active_agent_count, 1);
            let nested = projects
                .iter()
                .find(|project| project.slug == "beta-notes")
                .unwrap();
            assert_eq!(nested.active_agent_count, 0);
        }
        if listing_slug == "Notes" || source == "legacy-store" {
            assert!(hub.entry(listing_slug).is_null(), "{source}");
        } else {
            assert_eq!(hub.entry(listing_slug)["active_agent_count"], 1, "{source}");
        }
        assert_eq!(hub.entry("beta-notes")["active_agent_count"], 0, "{source}");

        let original = fs::read(hub.config()).unwrap();
        let resp = hub.delete(OWNER, "beta-notes", deletion.as_ref());
        if changed {
            assert_eq!(resp.status, 409, "{source}: {}", text_of(&resp));
            if source == "catalog" {
                assert_eq!(body_of(&resp)["active_agents"], json!(["Ada"]));
            } else {
                assert!(
                    error_of(&resp).contains("bindings"),
                    "{source}: {}",
                    text_of(&resp)
                );
            }
            if source != "config" {
                assert_eq!(fs::read(hub.config()).unwrap(), original);
            }
            assert!(
                fs::read_to_string(hub.config())
                    .unwrap()
                    .contains("beta-notes")
            );
            assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
        } else {
            assert_eq!(resp.status, 200, "{source}: {}", text_of(&resp));
            assert_eq!(body_of(&resp)["reassigned_agents"], 0, "{source}");
            assert_eq!(body_of(&resp)["decommissioned_agents"], 0, "{source}");
        }
        let store = hub.workspace();
        let ada = store.agent_by_name("ada").unwrap().unwrap();
        assert_eq!(ada.project, "notes", "{source}");
        assert_eq!(ada.status, AgentStatus::Active, "{source}");
        assert_eq!(
            store.get_area("beta-notes").unwrap().is_some(),
            changed,
            "{source}"
        );
        assert!(store.get_area("notes").unwrap().is_none(), "{source}");
    }
}

#[test]
fn a_project_omitted_from_the_store_scan_still_owns_its_legacy_assignment() {
    use fl_core::agent::{AgentRole, RegistryEvent, RegistryEventKind};
    let hub = Hub::new();
    assert_eq!(
        hub.post(OWNER, &json!({"kind":"virtual", "name":"Beta"}))
            .status,
        201
    );
    assert_eq!(hub.post(OWNER, &json!({"kind":"virtual", "parent":"beta", "slug":"beta-notes", "name":"Notes","raise_format":true})).status, 201);
    hub.agent("Ada", "beta", AgentRole::Assistant);
    fs::create_dir_all(hub.data_file("unused").parent().unwrap()).unwrap();
    for i in 0..225 {
        fs::File::create(hub.data_file(&format!("legacy-{i}.fls"))).unwrap();
    }
    // read_dir ordering varies by filesystem. Select an actual omitted slug.
    let listed = hub.get("/api/v1/projects").json_value().unwrap();
    let listed = listed["projects"].as_array().unwrap();
    let omitted = (0..225)
        .map(|i| format!("legacy-{i}"))
        .find(|slug| !listed.iter().any(|p| p["slug"] == *slug))
        .unwrap();
    {
        let store = hub.workspace();
        let mut nested = store.get_area("beta-notes").unwrap().unwrap();
        nested.name = omitted.clone();
        store.upsert_area(nested).unwrap();
        let mut agent = store.agent_by_name("ada").unwrap().unwrap();
        agent.project = omitted.clone();
        store
            .import_registry_events(&[RegistryEvent {
                event_id: fl_core::ids::seq_iri(1),
                at: fl_core::At::from_unix_millis(12),
                by: "legacy".into(),
                kind: RegistryEventKind::AgentUpsert(agent),
            }])
            .unwrap();
    }
    assert!(hub.entry(&omitted).is_null());
    assert_eq!(hub.entry("beta-notes")["active_agent_count"], 0);
    let resp = hub.delete(OWNER, "beta-notes", None);
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(
        hub.workspace()
            .agent_by_name("ada")
            .unwrap()
            .unwrap()
            .project,
        omitted
    );
}

#[test]
fn delete_dir_removes_only_the_registered_directory_inside_the_hubs_home() {
    let hub = Hub::new();
    let root = hub.work("scrap");
    hub.post(OWNER, &json!({ "path": root }));
    hub.post(OWNER, &json!({ "path": hub.work("sibling") }));
    let resp = hub.delete(OWNER, "scrap", Some(&json!({ "delete_dir": true })));
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["dir_deleted"], true);
    assert!(!root.exists());
    assert!(hub.work("sibling").is_dir() && hub.base.join("work").is_dir());
}

#[test]
fn delete_dir_is_refused_for_the_hubs_home_and_changes_nothing() {
    let hub = Hub::new();
    let config = hub.config();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let home = hub.base.join("home");
    fs::write(
        &config,
        format!(
            "[[project]]\nname = \"homeish\"\nroot = \"{}\"\n",
            home.display()
        ),
    )
    .unwrap();
    let before = fs::read_to_string(&config).unwrap();
    let resp = hub.delete(OWNER, "homeish", Some(&json!({ "delete_dir": true })));
    assert_eq!(resp.status, 400, "{}", text_of(&resp));
    assert!(
        error_of(&resp).contains("home directory"),
        "{}",
        error_of(&resp)
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), before);
    assert!(home.join(".config/fl/config.toml").is_file());
}

#[test]
fn delete_removes_a_virtual_group_and_refuses_store_and_dir_for_it() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "kind": "virtual", "name": "Council" }));
    for body in [
        json!({ "delete_dir": true }),
        json!({ "delete_store": true }),
    ] {
        assert_eq!(hub.delete(OWNER, "council", Some(&body)).status, 400);
        assert_ne!(hub.entry("council"), Value::Null);
    }
    let resp = hub.delete(OWNER, "council", Some(&json!({})));
    assert_eq!(resp.status, 200, "{}", text_of(&resp));
    assert_eq!(body_of(&resp)["deleted"], "council");
    assert_eq!(hub.entry("council"), Value::Null);
    assert!(hub.workspace().get_area("council").unwrap().is_none());
    assert!(!hub.config().exists());
}

#[test]
fn only_the_owner_may_delete_a_project() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("guarded") }));
    assert_eq!(
        hub.send("DELETE", "/api/v1/projects/guarded", None, None)
            .status,
        401
    );
    let resp = hub.delete(PEER, "guarded", None);
    assert_eq!(resp.status, 403);
    assert!(error_of(&resp).contains("Owner"));
    assert_eq!(
        hub.delete(PEER, "nosuch", None).status,
        403,
        "refused before the project is looked up"
    );
    assert_ne!(hub.entry("guarded"), Value::Null);
    assert!(hub.work("guarded").is_dir());
}

#[test]
fn delete_refuses_an_unknown_field_and_a_bad_slug() {
    let hub = Hub::new();
    hub.post(OWNER, &json!({ "path": hub.work("p") }));
    let resp = hub.delete(OWNER, "p", Some(&json!({ "delete_everything": true })));
    assert_eq!(resp.status, 400, "{}", text_of(&resp));
    assert_eq!(hub.delete(OWNER, "Not%20A%20Slug", None).status, 400);
    assert_ne!(hub.entry("p"), Value::Null);
}

#[test]
fn deep_nested_project_routes_agree_and_protect_parent_links() {
    let hub = Hub::new();
    let root = hub.work("real-project");
    let directory = hub.post(OWNER, &json!({"name": "Kaggle", "path": root}));
    assert_eq!(directory.status, 201, "{}", error_of(&directory));

    let request = json!({
        "name": "Kaggle / Poke\u{301}mon / Audit / Review / 結果",
        "slug": "audit-results",
        "kind": "virtual",
        "create_parent": true
    });
    let config = fs::read(hub.config()).unwrap();
    let areas = hub.workspace().list_areas().unwrap();
    let format = hub.workspace().format_version().unwrap();
    assert_eq!(hub.post(PEER, &request).status, 403);
    assert_eq!(hub.workspace().list_areas().unwrap(), areas);
    assert_eq!(fs::read(hub.config()).unwrap(), config);
    let refused = hub.post(OWNER, &request);
    assert_eq!(refused.status, 409, "{}", text_of(&refused));
    assert_eq!(body_of(&refused)["needs_raise_format"], true);
    assert_eq!(hub.workspace().format_version().unwrap(), format);
    assert_eq!(hub.workspace().list_areas().unwrap(), areas);
    assert_eq!(fs::read(hub.config()).unwrap(), config);

    let mut approved = request.clone();
    approved["raise_format"] = json!(true);
    let resp = hub.post(OWNER, &approved);
    assert_eq!(resp.status, 201, "{}", error_of(&resp));
    assert_eq!(body_of(&resp)["name"], "Kaggle/Pokémon/Audit/Review/結果");
    let expected = json!([
        "kaggle",
        "kaggle-pokemon",
        "kaggle-pokemon-audit",
        "kaggle-pokemon-audit-review"
    ]);
    assert_eq!(body_of(&resp)["ancestors"], expected);

    let bench = hub.work("bench");
    let directory = hub.post(
        OWNER,
        &json!({
            "name": "Kaggle/Pokémon/Audit/Review/結果/Bench",
            "slug": "audit-bench",
            "path": bench
        }),
    );
    assert_eq!(directory.status, 201, "{}", error_of(&directory));
    let bench_ancestors = json!([
        "kaggle",
        "kaggle-pokemon",
        "kaggle-pokemon-audit",
        "kaggle-pokemon-audit-review",
        "audit-results"
    ]);
    assert_eq!(body_of(&directory)["ancestors"], bench_ancestors);
    assert!(bench.join(".fl/mcp.toml").is_file());
    assert!(hub.data_file("audit-bench.fls").is_file());
    assert!(!hub.data_file("audit-results.fls").exists());

    let roster = body_of(&hub.get("/api/v1/agents"));
    let areas = roster["areas"].as_array().unwrap();
    for (slug, parent, ancestors) in [
        ("audit-results", "kaggle-pokemon-audit-review", &expected),
        ("audit-bench", "audit-results", &bench_ancestors),
    ] {
        let entry = hub.entry(slug);
        assert_eq!(entry["parent"], parent);
        assert_eq!(&entry["ancestors"], ancestors);
        let child = areas.iter().find(|a| a["area_key"] == slug).unwrap();
        assert_eq!(child["parent"], parent);
        assert_eq!(&child["ancestors"], ancestors);
    }
    assert_eq!(hub.post(OWNER, &request).status, 200);
    assert_eq!(
        hub.patch(OWNER, "audit-results", &json!({"name": "Detached"}))
            .status,
        409
    );
    assert_eq!(
        hub.patch(OWNER, "kaggle", &json!({"name": "Renamed"}))
            .status,
        409
    );
    let updated = hub.patch(OWNER, "audit-results", &json!({"purpose": "new purpose"}));
    assert_eq!(updated.status, 200, "{}", error_of(&updated));
    assert_eq!(body_of(&updated)["ancestors"], expected);
    assert_eq!(
        hub.delete(
            OWNER,
            "kaggle",
            Some(&json!({"delete_dir": true, "delete_store": true}))
        )
        .status,
        409
    );
    assert!(root.is_dir());
    assert!(hub.data_file("kaggle.fls").is_file());
    assert_eq!(hub.entry("audit-results")["ancestors"], expected);
}

#[test]
fn nested_project_creation_stores_links_beyond_the_legacy_view_limit() {
    use fl_core::authority::MAX_AREA_DEPTH;

    let hub = Hub::new();
    let prefix = ["A"; MAX_AREA_DEPTH].join("/");
    let name = format!("{prefix}/Edge");
    let accepted = hub.post(
        OWNER,
        &json!({
            "name": name, "slug": "depth-edge", "kind": "virtual",
            "create_parent": true, "raise_format": true,
        }),
    );
    assert_eq!(accepted.status, 201, "{}", error_of(&accepted));
    let row = body_of(&accepted);
    assert_eq!(row["ancestors"].as_array().unwrap().len(), MAX_AREA_DEPTH);
    assert_eq!(row["name"], name);

    let root = hub.work("overflow");
    let created = hub.post(
        OWNER,
        &json!({
            "name": format!("{name}/Overflow"), "slug": "depth-overflow", "path": root,
            "git_init": true,
        }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    assert_eq!(body_of(&created)["ancestors"], json!([]));
    assert_eq!(
        hub.workspace()
            .get_area("depth-overflow")
            .unwrap()
            .unwrap()
            .parent
            .as_deref(),
        Some("depth-edge")
    );
    let compact = body_of(&hub.get("/api/v1/projects?include_ancestors=0"));
    let row = compact["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["slug"] == "depth-overflow")
        .unwrap();
    assert_eq!(row["parent"], "depth-edge");
    assert!(hub.config().exists());
    assert!(root.join(".git").is_dir());
    assert!(hub.data_file("depth-overflow.fls").is_file());
}

#[test]
fn reparented_project_child_placement_reuses_the_stable_parent_key() {
    let hub = Hub::new();
    for (slug, name) in [
        ("lab", "Lab"),
        ("kaggle", "Kaggle"),
        ("kaggle-gemma4", "Gemma4-SWE"),
    ] {
        let created = hub.post(
            OWNER,
            &json!({"kind": "virtual", "name": name, "slug": slug}),
        );
        assert_eq!(created.status, 201, "{}", text_of(&created));
    }
    for (area, parent) in [("kaggle", "lab"), ("kaggle-gemma4", "kaggle")] {
        let linked = hub.send(
            "POST",
            crate::director_api::PARENT,
            Some(OWNER),
            Some(&json!({"area": area, "parent": parent, "raise_format": true})),
        );
        assert_eq!(linked.status, 200, "{}", text_of(&linked));
    }

    let directory = hub.post(
        OWNER,
        &json!({"name": "Lab/Kaggle/Gemma4-SWE/Bench", "path": hub.work("bench")}),
    );
    let virtual_child = hub.post(
        OWNER,
        &json!({
            "kind": "virtual", "name": "Lab/Kaggle/Gemma4-SWE/Notes", "create_parent": true,
        }),
    );
    for result in [directory, virtual_child] {
        assert_eq!(result.status, 201, "{}", text_of(&result));
        let row = body_of(&result);
        assert_eq!(row["parent"], "kaggle-gemma4");
        assert_eq!(row["ancestors"], json!(["lab", "kaggle", "kaggle-gemma4"]));
    }
    assert_eq!(hub.entry("kaggle-gemma4")["name"], "Gemma4-SWE");
    assert!(hub.entry("lab-kaggle-gemma4-swe").is_null());
    assert!(hub.entry("lab-kaggle").is_null());
}

#[test]
fn reparented_project_child_placement_refuses_projected_sibling_ambiguity() {
    let hub = Hub::new();
    for (slug, name) in [("lab", "Lab"), ("one", "Démo"), ("two", "De\u{301}mo")] {
        let created = hub.post(
            OWNER,
            &json!({"kind": "virtual", "name": name, "slug": slug}),
        );
        assert_eq!(created.status, 201, "{}", text_of(&created));
        if slug != "lab" {
            let linked = hub.send(
                "POST",
                crate::director_api::PARENT,
                Some(OWNER),
                Some(&json!({"area": slug, "parent": "lab", "raise_format": true})),
            );
            assert_eq!(linked.status, 200, "{}", text_of(&linked));
        }
    }
    let child = hub.post(
        OWNER,
        &json!({"kind": "virtual", "name": "Lab/Démo/Bench", "create_parent": true}),
    );
    assert_eq!(child.status, 409, "{}", text_of(&child));
    assert!(error_of(&child).contains("ambiguous"));
    assert!(hub.entry("lab-demo").is_null());
    assert!(hub.entry("lab-demo-bench").is_null());
}

#[test]
fn reparented_project_child_placement_uses_the_current_ancestry_for_prefixed_names() {
    let hub = Hub::new();
    for (slug, name) in [("old", "Old"), ("new", "New"), ("reparented", "Old/Démo")] {
        let created = hub.post(
            OWNER,
            &json!({"kind": "virtual", "name": name, "slug": slug, "raise_format": true}),
        );
        assert_eq!(created.status, 201, "{}", text_of(&created));
    }
    assert_eq!(hub.entry("reparented")["parent"], "old");
    let linked = hub.send(
        "POST",
        crate::director_api::PARENT,
        Some(OWNER),
        Some(&json!({"area": "reparented", "parent": "new"})),
    );
    assert_eq!(linked.status, 200, "{}", text_of(&linked));

    let stale = hub.post(OWNER, &json!({"kind": "virtual", "name": "Old/Démo/Bench"}));
    assert_eq!(stale.status, 400, "{}", text_of(&stale));
    assert!(error_of(&stale).contains("does not exist"));
    assert!(hub.entry("old-demo").is_null());

    let replacement = hub.post(
        OWNER,
        &json!({"kind": "virtual", "name": "Old/Démo", "slug": "replacement"}),
    );
    assert_eq!(replacement.status, 201, "{}", text_of(&replacement));
    let old_path = hub.post(
        OWNER,
        &json!({"kind": "virtual", "name": "Old/Démo/Bench", "create_parent": true}),
    );
    assert_eq!(old_path.status, 201, "{}", text_of(&old_path));
    assert_eq!(body_of(&old_path)["parent"], "replacement");
    assert_eq!(
        body_of(&old_path)["ancestors"],
        json!(["old", "replacement"])
    );

    let current = hub.post(
        OWNER,
        &json!({"kind": "virtual", "name": "New / De\u{301}mo / Bench"}),
    );
    assert_eq!(current.status, 201, "{}", text_of(&current));
    let row = body_of(&current);
    assert_eq!(row["parent"], "reparented");
    assert_eq!(row["ancestors"], json!(["new", "reparented"]));
    assert_eq!(hub.entry("reparented")["name"], "Old/Démo");
}

#[test]
fn reparented_project_child_placement_keeps_legacy_and_dangling_names_reserved() {
    let hub = Hub::new();
    let lab = hub.post(OWNER, &json!({"kind": "virtual", "name": "Lab"}));
    assert_eq!(lab.status, 201, "{}", text_of(&lab));
    let ws = hub.workspace();
    for (key, name, parent) in [
        ("historical", "Lab/Reserved", None),
        ("dangling", "Orphan", Some("lab-new")),
    ] {
        ws.upsert_area(fl_core::agent::AreaRecord {
            area_key: key.into(),
            name: name.into(),
            path: None,
            parent: parent.map(str::to_string),
            purpose: "existing".into(),
            updated_at: fl_exec::stamp::now(),
            by: "tester".into(),
        })
        .unwrap();
    }
    drop(ws);
    for (name, would_create) in [
        ("Lab/Reserved/Bench", "lab-reserved"),
        ("Lab/New/Orphan/Bench", "lab-new"),
    ] {
        let child = hub.post(
            OWNER,
            &json!({"kind": "virtual", "name": name, "create_parent": true, "raise_format": true}),
        );
        assert_eq!(child.status, 409, "{}", text_of(&child));
        assert!(error_of(&child).contains("incompatible parent chain"));
        assert!(hub.entry(would_create).is_null());
    }
}

#[test]
fn project_and_roster_reads_follow_stored_parent_links_for_flat_names() {
    let hub = Hub::new();
    for (slug, name, path) in [
        ("training-lab", "Training Lab", hub.work("training-lab")),
        (
            "model-registry",
            "Model Registry",
            hub.work("model-registry"),
        ),
        (
            "benchmarks",
            "Benchmark Suite",
            hub.base.join("external/benchmarks"),
        ),
    ] {
        let created = hub.post(OWNER, &json!({"slug": slug, "name": name, "path": path}));
        assert_eq!(created.status, 201, "{}", text_of(&created));
    }

    for (area, parent) in [
        ("model-registry", "training-lab"),
        ("benchmarks", "model-registry"),
    ] {
        let linked = hub.send(
            "POST",
            crate::director_api::PARENT,
            Some(OWNER),
            Some(&json!({"area": area, "parent": parent, "raise_format": true})),
        );
        assert_eq!(linked.status, 200, "{}", text_of(&linked));
    }

    let roster = hub.get("/api/v1/agents");
    assert_eq!(roster.status, 200, "{}", text_of(&roster));
    let roster = body_of(&roster);
    let areas = roster["areas"].as_array().unwrap();
    for (slug, parent, ancestors) in [
        ("training-lab", Value::Null, json!([])),
        (
            "model-registry",
            json!("training-lab"),
            json!(["training-lab"]),
        ),
        (
            "benchmarks",
            json!("model-registry"),
            json!(["training-lab", "model-registry"]),
        ),
    ] {
        let project = hub.entry(slug);
        assert_eq!(project["slug"], slug);
        let area = areas.iter().find(|a| a["area_key"] == slug).unwrap();
        for row in [&project, area] {
            assert_eq!(row.get("parent"), Some(&parent), "{slug}");
            assert_eq!(row["ancestors"], ancestors, "{slug}");
        }
    }
}

#[test]
fn nested_directory_creation_preflights_consent_and_leaves_no_link_on_config_failure() {
    let hub = Hub::new();
    let root = hub.work("child-checkout");
    let mut request = json!({
        "name": "Lab/Child", "path": root, "create_parent": true, "git_init": true
    });
    let format = hub.workspace().format_version().unwrap();
    let denied = hub.post(OWNER, &request);
    assert_eq!(denied.status, 409, "{}", text_of(&denied));
    assert_eq!(body_of(&denied)["needs_raise_format"], true);
    assert!(!root.exists());
    assert!(!hub.data_file("lab-child.fls").exists());
    assert!(!hub.config().exists());

    request["raise_format"] = json!(true);
    crate::project_delete::hooks::inject(crate::project_delete::hooks::Fault::WriteConfig);
    let failed = hub.post(OWNER, &request);
    crate::project_delete::hooks::reset();
    assert_eq!(failed.status, 500, "{}", text_of(&failed));
    assert!(!hub.config().exists());
    {
        let ws = hub.workspace();
        assert!(ws.get_area("lab").unwrap().is_none());
        assert!(ws.get_area("lab-child").unwrap().is_none());
        assert_eq!(ws.format_version().unwrap(), format);
    }
    let approved = hub.post(OWNER, &request);
    assert_eq!(approved.status, 201, "{}", text_of(&approved));
    assert_eq!(body_of(&approved)["parent"], "lab");
    assert_eq!(commit_count(&root), 1);
}

#[test]
fn directory_project_rechecks_virtual_ancestors_after_opening_its_store() {
    use crate::project_init::{InitPolicy, init_project_with_policy};

    let sb = Sandbox::new();
    let mut request = sb.request(&sb.dir("child"));
    request.display_name = Some("Lab/Nested/Child".into());
    request.create_parent = true;
    request.git_init = false;
    let block = format!(
        "[[project]]\nname = \"lab-nested\"\nroot = {:?}\n",
        sb.dir("other")
    );
    let result = init_project_with_policy(
        &request,
        &sb.paths,
        InitPolicy {
            owner_raise_format: Some(true),
            ..InitPolicy::default()
        },
        || sb.open_ws(),
        |resolved| {
            fs::write(&sb.paths.config_path, &block).unwrap();
            Sandbox::open_project(&resolved.store)
        },
    );
    assert!(
        matches!(result, Err(InitError::Conflict(ref msg)) if msg.contains("lab-nested") && msg.contains("directory-backed project")),
        "{result:?}"
    );
    assert!(sb.workspace().list_areas().unwrap().is_empty());
    assert_eq!(sb.config(), block);
    assert!(!crate::project_config_edit::is_pending(&sb.paths.workspace_store).unwrap());
}

#[test]
fn virtual_project_rechecks_its_leaf_and_ancestors_after_opening_the_workspace() {
    use crate::project_init::{InitPolicy, create_virtual_with_policy};

    for slug in ["lab", "lab-child"] {
        let sb = Sandbox::new();
        let mut request = sb.vrequest("Lab/Child");
        request.create_parent = true;
        let block = format!(
            "[[project]]\nname = \"{slug}\"\nroot = {:?}\n",
            sb.dir("other")
        );
        let result = create_virtual_with_policy(
            &request,
            &sb.paths,
            InitPolicy {
                owner_raise_format: Some(true),
                ..InitPolicy::default()
            },
            || {
                fs::write(&sb.paths.config_path, &block).unwrap();
                sb.open_ws()
            },
        );
        assert!(
            matches!(result, Err(InitError::Conflict(ref msg)) if msg.contains(slug) && msg.contains("directory-backed project")),
            "{result:?}"
        );
        assert!(sb.workspace().list_areas().unwrap().is_empty());
        assert_eq!(sb.config(), block);
    }
}

#[test]
fn a_durable_nested_create_keeps_its_config_when_sync_delivery_fails() {
    use fl_core::store::StoreError;
    use fl_store::ferrostore::{SyncAdapter, SyncBatch, SyncMode};

    struct Offline;
    impl SyncAdapter for Offline {
        fn name(&self) -> &str {
            "offline"
        }

        fn on_commit(&self, _: &SyncBatch) -> Result<(), StoreError> {
            Err(StoreError::Backend("test adapter is offline".into()))
        }
    }

    let sb = Sandbox::new();
    let store = fl_store::FerroStore::open(&sb.paths.workspace_store).unwrap();
    store
        .attach_sync_adapter(SyncMode::WriteThrough, std::sync::Arc::new(Offline))
        .unwrap();
    let mut request = sb.request(&sb.dir("child"));
    request.display_name = Some("Lab/Child".into());
    request.create_parent = true;
    let result = crate::project_init::init_project_with_policy(
        &request,
        &sb.paths,
        crate::project_init::InitPolicy {
            owner_raise_format: Some(true),
            ..crate::project_init::InitPolicy::default()
        },
        || Ok(Box::new(store.into())),
        |resolved| Sandbox::open_project(&resolved.store),
    );
    assert!(matches!(
        result,
        Err(InitError::Topology(
            fl_store::director::DirectorEditError::Store(StoreError::Undelivered { .. })
        ))
    ));
    assert_eq!(sb.blocks()[0]["name"].as_str(), Some("lab-child"));
    assert_eq!(
        sb.workspace()
            .get_area("lab-child")
            .unwrap()
            .unwrap()
            .parent
            .as_deref(),
        Some("lab")
    );
}

#[test]
fn nested_project_creation_preflights_names_and_slug_collisions() {
    let hub = Hub::new();
    let root = hub.work("must-not-exist");
    for display in ["/Child", "Parent//Child", "Parent/ /Child", "München/結果"] {
        let rejected = hub.post(
            OWNER,
            &json!({
                "name": display, "path": root, "create_parent": true
            }),
        );
        assert_eq!(rejected.status, 400, "{display}: {}", error_of(&rejected));
        assert!(!root.exists());
    }

    assert_eq!(
        hub.post(
            OWNER,
            &json!({"kind": "virtual", "name": "Taken", "slug": "lab-a"})
        )
        .status,
        201
    );
    let conflict = hub.post(
        OWNER,
        &json!({
            "name": "Lab/A/Child", "path": root, "create_parent": true
        }),
    );
    assert_eq!(conflict.status, 409, "{}", error_of(&conflict));
    assert!(!root.exists());
    assert!(hub.workspace().get_area("lab").unwrap().is_none());

    for slug in ["one", "two"] {
        assert_eq!(
            hub.post(
                OWNER,
                &json!({
                    "kind": "virtual", "name": "Ambiguous", "slug": slug
                })
            )
            .status,
            201
        );
    }
    let ambiguous = hub.post(
        OWNER,
        &json!({
            "name": "Ambiguous/Child", "path": root, "create_parent": true
        }),
    );
    assert_eq!(ambiguous.status, 409, "{}", error_of(&ambiguous));
    assert!(!root.exists());
    assert!(
        hub.workspace()
            .get_area("ambiguous-child")
            .unwrap()
            .is_none()
    );
}

#[test]
fn nested_readers_keep_legacy_and_malformed_areas_visible_as_roots() {
    let hub = Hub::new();
    let ws = hub.workspace();
    for (key, name, parent) in [
        ("old", "Legacy/History", None),
        ("orphan", "Scope/Orphan", Some("missing")),
        ("cycle-one", "Scope", Some("cycle-two")),
        ("cycle-two", "Scope/Child", Some("cycle-one")),
    ] {
        ws.upsert_area(fl_core::agent::AreaRecord {
            area_key: key.into(),
            name: name.into(),
            path: None,
            parent: parent.map(str::to_string),
            purpose: "existing".into(),
            updated_at: fl_exec::stamp::now(),
            by: "tester".into(),
        })
        .unwrap();
    }
    drop(ws);
    let same = hub.post(
        OWNER,
        &json!({
            "kind": "virtual", "name": "Legacy/History", "slug": "old"
        }),
    );
    assert_eq!(same.status, 200, "{}", error_of(&same));
    let roster = body_of(&hub.get("/api/v1/agents"));
    for key in ["old", "orphan", "cycle-one", "cycle-two"] {
        let entry = hub.entry(key);
        assert_eq!(entry["slug"], key);
        assert!(entry["parent"].is_null());
        assert_eq!(entry["ancestors"], json!([]));
        let row = roster["areas"]
            .as_array()
            .unwrap()
            .iter()
            .find(|area| area["area_key"] == key)
            .unwrap();
        assert!(row["parent"].is_null());
        assert_eq!(row["ancestors"], json!([]));
    }
}

#[test]
fn compact_project_and_roster_reads_project_verified_parents_at_any_depth() {
    let hub = Hub::new();
    // Sort the deepest area first so verification walks the whole chain before it can reuse
    // a result from another row.
    const MAX_FIXTURE_DEPTH: usize = 66;
    let key = |depth| format!("tier-{:02}", MAX_FIXTURE_DEPTH - depth);
    let created = hub.post(
        OWNER,
        &json!({"slug": key(MAX_FIXTURE_DEPTH), "name": "Directory child", "path": hub.work("checkout")}),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let ws = hub.workspace();
    for i in 0..=MAX_FIXTURE_DEPTH {
        let area_key = key(i);
        let mut area =
            ws.get_area(&area_key)
                .unwrap()
                .unwrap_or_else(|| fl_core::agent::AreaRecord {
                    area_key: area_key.clone(),
                    name: format!("Tier {i}"),
                    path: None,
                    parent: None,
                    purpose: format!("Depth fixture {i}"),
                    updated_at: fl_exec::stamp::now(),
                    by: "tester".into(),
                });
        area.parent = (i > 0).then(|| key(i - 1));
        ws.upsert_area(area).unwrap();
    }
    let invalid_links = [
        ("broken", "missing"),
        ("broken-child", "broken"),
        ("cycle-one", "cycle-two"),
        ("cycle-two", "cycle-one"),
        ("cycle-child", "cycle-one"),
    ];
    for (slug, parent) in invalid_links {
        ws.upsert_area(fl_core::agent::AreaRecord {
            area_key: slug.into(),
            name: slug.into(),
            path: None,
            parent: Some(parent.into()),
            purpose: "Invalid chain fixture".into(),
            updated_at: fl_exec::stamp::now(),
            by: "tester".into(),
        })
        .unwrap();
    }
    drop(ws);

    for (path, rows, slug_field) in [
        ("/api/v1/projects", "projects", "slug"),
        ("/api/v1/agents", "areas", "area_key"),
    ] {
        let read = |path: &str| {
            let response = hub.get(path);
            assert_eq!(response.status, 200, "{}", text_of(&response));
            body_of(&response)
        };
        let mut expected = read(path);
        let explicit_legacy = read(&format!("{path}?include_ancestors=1"));
        assert_eq!(explicit_legacy, expected);
        let legacy_rows = expected[rows].as_array_mut().unwrap();
        for slug in (0..=MAX_FIXTURE_DEPTH)
            .map(key)
            .chain(invalid_links.map(|(slug, _)| slug.to_owned()))
        {
            assert!(
                legacy_rows.iter().any(|row| row[slug_field] == slug),
                "{path}: {slug}"
            );
        }
        for row in legacy_rows {
            let slug = row[slug_field].as_str().unwrap();
            let depth = slug
                .strip_prefix("tier-")
                .map(|value| MAX_FIXTURE_DEPTH - value.parse::<usize>().unwrap());
            let legacy_depth = depth.filter(|&i| i <= 32).unwrap_or(0);
            assert_eq!(
                row["ancestors"],
                json!((0..legacy_depth).map(key).collect::<Vec<_>>())
            );
            assert_eq!(
                row["parent"],
                json!((legacy_depth > 0).then(|| key(legacy_depth - 1)))
            );

            row["parent"] = json!(depth.filter(|&i| i > 0).map(|i| key(i - 1)));
            assert!(row.as_object_mut().unwrap().remove("ancestors").is_some());
        }
        let compact = read(&format!("{path}?include_ancestors=0"));
        assert!(
            compact[rows].as_array().unwrap()[0]
                .get("ancestors")
                .is_none(),
            "{path}"
        );
        assert_eq!(compact, expected, "{path}");
    }
}

#[test]
fn legacy_project_retry_preserves_bound_flat_names_with_slashes() {
    let sb = Sandbox::new();
    for (slug, name) in [("old-empty", "Legacy//Child"), ("old-deep", "A/B/C/D/E")] {
        let root = sb.dir(slug);
        let mut request = sb.request(&root);
        request.git_init = false;
        let original = sb.init(&request).unwrap();
        let ws = sb.workspace();
        let mut area = ws.get_area(slug).unwrap().unwrap();
        area.name = name.into();
        ws.upsert_area(area.clone()).unwrap();
        drop(ws);

        let config = sb.config();
        request.display_name = Some(format!(" {name} "));
        request.create_parent = true;
        let repeated = sb.init(&request).unwrap();
        assert!(!repeated.registered);
        assert_eq!(repeated.slug, slug);
        assert_eq!(repeated.project, original.project);
        assert_eq!(repeated.store, original.store);
        assert_eq!(sb.workspace().get_area(slug).unwrap(), Some(area));
        assert_eq!(sb.config(), config);
        request.display_name = Some("Different//Child".into());
        assert!(invalid(sb.init(&request)).contains("nonempty parts"));
        assert_eq!(sb.config(), config);
    }
    assert_eq!(sb.workspace().list_areas().unwrap().len(), 2);
}

#[test]
fn legacy_project_retry_preserves_an_unbound_old_slug_and_its_existing_store() {
    let sb = Sandbox::new();
    let root = sb.dir("not-the-slug");
    let mut request = sb.request(&root);
    request.slug = Some("kaggle-pok-mon".into());
    request.git_init = false;
    let original = sb.init(&request).unwrap();
    fs::remove_file(&sb.paths.config_path).unwrap();
    let ws = sb.workspace();
    let mut area = ws.get_area("kaggle-pok-mon").unwrap().unwrap();
    area.name = "Kaggle/Pokémon".into();
    ws.upsert_area(area.clone()).unwrap();
    drop(ws);

    request.display_name = Some(area.name.clone());
    request.slug = None;
    request.create_parent = true;
    let repeated = sb.init(&request).unwrap();
    assert!(repeated.registered);
    assert_eq!(repeated.slug, "kaggle-pok-mon");
    assert_eq!(repeated.project, original.project);
    assert_eq!(repeated.store, original.store);
    assert_eq!(sb.workspace().list_areas().unwrap(), [area]);
    assert!(!sb.paths.store_dir.join("kaggle-pokemon.fls").exists());
    let blocks = sb.blocks();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0]["name"].as_str(), Some("kaggle-pok-mon"));

    // A different root is a new nested creation even with the old display spelling.
    request.path = sb.dir("other-root");
    assert!(matches!(
        sb.init(&request),
        Err(InitError::Topology(
            fl_store::director::DirectorEditError::ProjectOwnerRequired(_)
        ))
    ));
    assert!(!request.path.exists());
    let separate = crate::project_init::init_project_with_policy(
        &request,
        &sb.paths,
        crate::project_init::InitPolicy {
            owner_raise_format: Some(true),
            ..crate::project_init::InitPolicy::default()
        },
        || sb.open_ws(),
        |resolved| Sandbox::open_project(&resolved.store),
    )
    .unwrap();
    assert_eq!(separate.slug, "kaggle-pokemon");
    assert_ne!(separate.project, original.project);
}

#[test]
fn legacy_project_retry_requires_explicit_flat_recovery_when_only_the_old_store_exists() {
    let sb = Sandbox::new();
    let root = sb.dir("existing-work");
    fs::create_dir_all(&root).unwrap();
    let old_slug = "kaggle-pok-mon";
    let old_path = sb.paths.store_dir.join("kaggle-pok-mon.fls");
    let new_path = sb.paths.store_dir.join("kaggle-pokemon.fls");
    // The old init wrote the project row but stopped before publishing its area or config.
    let old_store = Sandbox::open_project(&old_path).unwrap();
    let original = old_store.add_project(root.to_str().unwrap()).unwrap();
    drop(old_store);
    let old_bytes = fs::read(&old_path).unwrap();
    let registry = sb.workspace().list_areas().unwrap();
    assert!(!sb.paths.config_path.exists());
    assert!(registry.is_empty());

    let mut request = sb.request(&root);
    request.display_name = Some("Kaggle/Pokémon".into());
    let refusal = conflict(sb.init(&request));
    assert!(
        refusal.contains("--resume-flat --slug kaggle-pok-mon"),
        "{refusal}"
    );
    assert!(refusal.contains("--slug kaggle-pokemon"), "{refusal}");
    assert!(!root.join(".git").exists());
    assert!(!root.join(".fl").exists());
    assert!(!new_path.exists());
    assert!(!sb.paths.config_path.exists());
    assert_eq!(sb.workspace().list_areas().unwrap(), registry);
    assert_eq!(fs::read(&old_path).unwrap(), old_bytes);

    request.slug = Some(old_slug.into());
    request.resume_flat = true;
    request.git_init = false;
    let mut wrong_root = request.clone();
    wrong_root.path = sb.dir("wrong-work");
    assert!(conflict(sb.init(&wrong_root)).contains("does not hold exactly the project"));
    assert_eq!(sb.workspace().list_areas().unwrap(), registry);
    assert!(!sb.paths.config_path.exists());
    assert!(!new_path.exists());

    let resumed = sb.init(&request).unwrap();
    assert_eq!(resumed.slug, old_slug);
    assert_eq!(resumed.project.as_deref(), Some(original.iri().as_str()));
    assert_eq!(resumed.store.as_deref(), old_path.to_str());
    let areas = sb.workspace().list_areas().unwrap();
    assert_eq!(areas.len(), 1);
    assert_eq!(areas[0].parent, None);
    assert_eq!(sb.blocks().len(), 1);
    assert!(!new_path.exists());
}

#[test]
fn legacy_project_retry_preserves_flat_virtual_groups_by_explicit_or_old_derived_slug() {
    let sb = Sandbox::new();
    let ws = sb.workspace();
    for (slug, name) in [("explicit", "Old//Group"), ("a-b-c-d-e", "A/B/C/D/E")] {
        ws.upsert_area(fl_core::agent::AreaRecord {
            area_key: slug.into(),
            name: name.into(),
            path: None,
            parent: None,
            purpose: "existing".into(),
            updated_at: fl_exec::stamp::now(),
            by: "tester".into(),
        })
        .unwrap();
    }
    drop(ws);

    let mut explicit = sb.vrequest(" Old//Group ");
    explicit.slug = Some("explicit".into());
    explicit.create_parent = true;
    let repeated = sb.virtual_group(&explicit).unwrap();
    assert_eq!(repeated.slug, "explicit");
    assert!(!repeated.registered);
    let mut derived = sb.vrequest("A/B/C/D/E");
    derived.create_parent = true;
    let repeated = sb.virtual_group(&derived).unwrap();
    assert_eq!(repeated.slug, "a-b-c-d-e");
    assert!(!repeated.registered);

    assert!(invalid(sb.virtual_group(&sb.vrequest("New//Group"))).contains("nonempty parts"));
    let mut different_slug = explicit.clone();
    different_slug.slug = Some("different".into());
    assert!(invalid(sb.virtual_group(&different_slug)).contains("nonempty parts"));
    let areas = sb.workspace().list_areas().unwrap();
    assert_eq!(areas.len(), 2);
    assert!(areas.iter().all(|area| area.parent.is_none()));
}

#[test]
fn legacy_project_retry_does_not_create_a_workspace_during_invalid_name_preflight() {
    let sb = Sandbox::new();
    let mut project = sb.request(&sb.dir("no-project"));
    project.display_name = Some("New//Project".into());
    assert!(invalid(sb.init(&project)).contains("nonempty parts"));
    assert!(invalid(sb.virtual_group(&sb.vrequest("New//Group"))).contains("nonempty parts"));
    assert!(!sb.paths.workspace_store.exists());
    assert!(!sb.paths.store_dir.exists());
    assert!(!project.path.exists());
    assert!(!sb.paths.config_path.exists());
}

#[test]
fn nested_hub_honors_the_config_lock_but_list_does_not_create_it() {
    let hub = Hub::new();
    let config = hub.config();
    let dir = config.parent().unwrap();
    let lock = dir.join("config.toml.projects.lock");
    assert_eq!(hub.get("/api/v1/projects").status, 200);
    assert!(!lock.exists());
    fs::create_dir_all(dir).unwrap();
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let held = options.open(lock).unwrap();
    held.try_lock().unwrap();
    let root = hub.work("busy");
    let request = json!({
        "name": "Kaggle/Pokémon", "path": root, "create_parent": true, "raise_format": true
    });
    let rejected = hub.post(OWNER, &request);
    assert_eq!(rejected.status, 409, "{}", error_of(&rejected));
    assert!(error_of(&rejected).contains("busy"));
    assert!(!root.exists());
    drop(held);
    assert_eq!(hub.post(OWNER, &request).status, 201);
}

#[cfg(unix)]
fn serve_project_fixture(hub: &Hub) -> fl_store::FerroStoreServer {
    let path = hub.state.config.store_path.with_extension("fls");
    let server = fl_store::FerroStoreServer::bind_unix(
        fl_store::default_socket_path_for_store(&path),
        fl_store::FerroStore::open(path).unwrap(),
    )
    .unwrap();
    assert!(hub.workspace().is_remote());
    server
}

#[cfg(unix)]
#[test]
fn linked_project_create_recovers_the_config_after_a_lost_ferrostore_reply() {
    use crate::project_delete::hooks::{self, Fault};

    let mut hub = Hub::new();
    let _server = serve_project_fixture(&hub);
    let request = json!({
        "name": "Lab/Child", "path": hub.work("child"), "create_parent": true,
        "raise_format": true, "create_only": true,
    });
    hooks::inject(Fault::LoseCommitReplyAndDisconnect);
    let uncertain = hub.post(OWNER, &request);
    hooks::reset();
    assert_eq!(uncertain.status, 500, "{}", text_of(&uncertain));
    assert!(error_of(&uncertain).contains("outcome unconfirmed"));
    assert!(!hub.config().exists());
    assert!(crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());

    let before = {
        let ws = hub.workspace();
        let area = ws.get_area("lab-child").unwrap().unwrap();
        assert_eq!(area.parent.as_deref(), Some("lab"));
        assert_eq!(
            ws.format_version().unwrap(),
            Some(fl_store::FORMAT_WITH_AREA_PARENT)
        );
        ws.registry_events_after(0).unwrap()
    };
    // A separate store can use the same config (as with an explicit CLI --db). It does
    // not share the first store's pending intent.
    let mut other = HubState::new(HubServerConfig {
        store_path: hub.base.join("data/other.fls"),
        ..hub.state.config.clone()
    });
    other.store_backend = Some(fl_store::BackendKind::Ferro);
    let response = handle_http_request(
        &other,
        &HttpRequest::new("POST", "/api/v1/projects")
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({ "path": hub.work("other") })),
    );
    assert_eq!(response.status, 201, "{}", text_of(&response));
    let changed = format!(
        "# independent project\n{}",
        fs::read_to_string(hub.config()).unwrap()
    );
    fs::write(hub.config(), &changed).unwrap();

    let config = hub.state.config.clone();
    hub.state = HubState::new(config);
    hub.state.store_backend = Some(fl_store::BackendKind::Ferro);
    let retried = hub.post(OWNER, &request);
    assert_eq!(retried.status, 200, "{}", text_of(&retried));
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    let config = fs::read_to_string(hub.config()).unwrap();
    assert!(config.starts_with(&changed));
    assert_eq!(config.matches("name = \"lab-child\"").count(), 1);
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn tracked_project_recovery_rechecks_the_repository_binding_before_publishing() {
    use crate::project_delete::hooks::{self, Fault};

    let hub = Hub::new();
    let _server = serve_project_fixture(&hub);
    let request = json!({
        "name": "Lab/Child", "path": hub.work("child"), "github": "Org/Team",
        "create_parent": true, "raise_format": true, "create_only": true,
    });
    hooks::inject(Fault::LoseCommitReplyAndDisconnect);
    let uncertain = hub.post(OWNER, &request);
    hooks::reset();
    assert_eq!(uncertain.status, 500, "{}", text_of(&uncertain));
    assert!(error_of(&uncertain).contains("outcome unconfirmed"));
    assert!(!hub.config().exists());
    let events = hub.workspace().registry_events_after(0).unwrap();

    // Another workspace can update the same config while the first has an unresolved receipt.
    let mut other = HubState::new(HubServerConfig {
        store_path: hub.base.join("data/other.fls"),
        ..hub.state.config.clone()
    });
    other.store_backend = Some(fl_store::BackendKind::Ferro);
    let response = handle_http_request(
        &other,
        &HttpRequest::new("POST", "/api/v1/projects")
            .with_header("Authorization", format!("Bearer {OWNER}"))
            .with_json_body(&json!({ "path": hub.work("other"), "github": "org/team" })),
    );
    assert_eq!(response.status, 201, "{}", text_of(&response));
    let config = fs::read_to_string(hub.config()).unwrap();

    let retry = hub.post(OWNER, &request);
    assert_eq!(retry.status, 409, "{}", text_of(&retry));
    let message = error_of(&retry);
    assert!(message.contains("`other`"), "{message}");
    assert!(message.contains("`lab-child`"), "{message}");
    assert!(message.contains("`Org/Team`"), "{message}");
    assert!(message.contains("has committed"), "{message}");
    assert!(
        message.contains("Manually remove or rebind the competing tracker"),
        "{message}"
    );
    assert!(
        message.contains(hub.config().to_str().unwrap()),
        "{message}"
    );
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), config);
    assert!(crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);

    let repaired = config.replace("org/team", "org/other");
    fs::write(hub.config(), &repaired).unwrap();
    let retry = hub.post(OWNER, &request);
    assert_eq!(retry.status, 200, "{}", text_of(&retry));
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    assert!(
        fs::read_to_string(hub.config())
            .unwrap()
            .starts_with(&repaired)
    );
    assert_eq!(hub.entry("lab-child")["tracker"]["repo"], "Org/Team");
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);
}

#[cfg(unix)]
#[test]
fn an_already_applied_tracker_intent_can_be_finished_before_a_safe_repair() {
    use crate::project_delete::hooks::{self, Fault};

    let hub = Hub::new();
    let _server = serve_project_fixture(&hub);
    let other = hub.post(
        OWNER,
        &json!({ "path": hub.work("other"), "github": "Org/Other" }),
    );
    assert_eq!(other.status, 201, "{}", text_of(&other));
    let original = fs::read_to_string(hub.config()).unwrap();
    let root = hub.work("child");
    let request = json!({ "path": root, "github": "Org/Team", "create_only": true });
    hooks::inject(Fault::LoseCommitReplyAndDisconnect);
    let uncertain = hub.post(OWNER, &request);
    hooks::reset();
    assert_eq!(uncertain.status, 500, "{}", text_of(&uncertain));
    assert!(error_of(&uncertain).contains("outcome unconfirmed"));
    let workspace = &hub.state.config.store_path;
    assert!(crate::project_config_edit::is_pending(workspace).unwrap());
    let area = hub.workspace().get_area("child").unwrap().unwrap();
    assert_eq!(area.path.as_deref(), root.to_str());
    let events = hub.workspace().registry_events_after(0).unwrap();
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), original);

    // Model a completed config publication under the old rules, with its journal still present.
    let applied = format!(
        "{}\n[[project]]\nname = \"child\"\nroot = {root:?}\nstore = {:?}\n\n\
         [project.tracker]\ngithub = \"Org/Team\"\ncredential = \"app\"\n",
        original.replace("Org/Other", "org/team"),
        hub.data_file("child.fls"),
    );
    fs::write(hub.config(), &applied).unwrap();

    let recovered = hub.patch(OWNER, "child", &json!({ "github": "Org/Team" }));
    assert_eq!(recovered.status, 200, "{}", text_of(&recovered));
    assert!(!crate::project_config_edit::is_pending(workspace).unwrap());
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), applied);
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);

    let repaired = hub.patch(OWNER, "other", &json!({ "github": "Org/Other" }));
    assert_eq!(repaired.status, 200, "{}", text_of(&repaired));
    assert_eq!(hub.entry("other")["tracker"]["repo"], "Org/Other");
    assert_eq!(hub.entry("child")["tracker"]["repo"], "Org/Team");
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);
}

#[cfg(unix)]
#[test]
fn linked_project_delete_recovers_the_config_after_a_lost_ferrostore_reply() {
    use crate::project_delete::hooks::{self, Fault};

    let mut hub = Hub::new();
    let _server = serve_project_fixture(&hub);
    let root = hub.work("child");
    let created = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": root, "create_parent": true, "raise_format": true
        }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let original = fs::read_to_string(hub.config()).unwrap();

    hooks::inject(Fault::LoseCommitReplyAndDisconnect);
    let uncertain = hub.delete(OWNER, "lab-child", Some(&json!({"delete_store": true})));
    hooks::reset();
    assert_eq!(uncertain.status, 500, "{}", text_of(&uncertain));
    assert!(error_of(&uncertain).contains("outcome unconfirmed"));
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), original);
    assert!(crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    let events = {
        let ws = hub.workspace();
        assert!(ws.get_area("lab-child").unwrap().is_none());
        ws.registry_events_after(0).unwrap()
    };
    let unrelated = "# keep this comment\nmanual_flag = true\n\n";
    let changed = format!("{unrelated}{original}");
    let conflicting = changed.replace(
        "name = \"lab-child\"",
        "name = \"lab-child\"\nowner_note = \"keep me\"",
    );
    fs::write(hub.config(), &conflicting).unwrap();
    let rejected = hub.patch(OWNER, "lab", &json!({"purpose": "Recover the config"}));
    assert_eq!(rejected.status, 409, "{}", text_of(&rejected));
    assert!(error_of(&rejected).contains("restore the original project block"));
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), conflicting);
    assert_eq!(hub.workspace().registry_events_after(0).unwrap(), events);
    assert!(crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());

    // Resolve the target conflict, retaining the independent setting. A fresh Hub can
    // finish the precise operation with the persisted receipt and intent.
    fs::write(hub.config(), &changed).unwrap();
    let config = hub.state.config.clone();
    hub.state = HubState::new(config);
    hub.state.store_backend = Some(fl_store::BackendKind::Ferro);
    let edit = hub.patch(OWNER, "lab", &json!({"purpose": "Recover the config"}));
    assert_eq!(edit.status, 200, "{}", text_of(&edit));
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    let recovered = fs::read_to_string(hub.config()).unwrap();
    assert!(recovered.starts_with(unrelated.trim_end()));
    assert!(!recovered.contains("lab-child"));
    let after = hub.workspace().registry_events_after(0).unwrap();
    assert_eq!(after.len(), events.len() + 1);
    assert_eq!(&after[..events.len()], &events);
    assert!(root.is_dir());
    assert!(hub.data_file("lab-child.fls").is_file());
}

#[test]
fn linked_project_delete_checks_the_config_snapshot_used_for_preflight() {
    use crate::project_delete::hooks;

    let hub = Hub::new();
    let created = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": hub.work("child"),
            "create_parent": true, "raise_format": true,
        }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let original = fs::read_to_string(hub.config()).unwrap();
    let conflicting = original.replace(
        "name = \"lab-child\"",
        "name = \"lab-child\"\nowner_note = \"edited after preflight\"",
    );
    let config = hub.config();
    let late_write = conflicting.clone();
    hooks::before_unregister(move || fs::write(config, late_write).unwrap());

    let response = hub.delete(OWNER, "lab-child", None);
    assert_eq!(response.status, 409, "{}", text_of(&response));
    assert_eq!(fs::read_to_string(hub.config()).unwrap(), conflicting);
    assert!(hub.workspace().get_area("lab-child").unwrap().is_some());
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());

    let config = hub.config();
    hooks::before_unregister(move || {
        fs::write(config, format!("# keep\nunrelated = 42\n\n{conflicting}")).unwrap();
    });
    let response = hub.delete(OWNER, "lab-child", None);
    assert_eq!(response.status, 200, "{}", text_of(&response));
    assert!(
        fs::read_to_string(hub.config())
            .unwrap()
            .starts_with("# keep\nunrelated = 42")
    );
    assert!(hub.workspace().get_area("lab-child").unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn linked_project_create_confirms_a_lost_reply_when_the_store_is_reachable() {
    use crate::project_delete::hooks::{self, Fault};

    let hub = Hub::new();
    let _server = serve_project_fixture(&hub);
    hooks::inject(Fault::LoseCommitReply);
    let created = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": hub.work("child"), "create_parent": true,
            "raise_format": true,
        }),
    );
    hooks::reset();
    assert_eq!(created.status, 201, "{}", text_of(&created));
    assert_eq!(body_of(&created)["parent"], "lab");
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    assert!(
        fs::read_to_string(hub.config())
            .unwrap()
            .contains("lab-child")
    );
}

#[test]
fn linked_delete_reports_new_active_membership_from_the_final_store_check() {
    use fl_core::agent::{AgentRole, RegisterAgentArgs};

    let hub = Hub::new();
    let created = hub.post(
        OWNER,
        &json!({
            "name": "Lab/Child", "path": hub.work("child"), "create_parent": true, "raise_format": true
        }),
    );
    assert_eq!(created.status, 201, "{}", text_of(&created));
    let original = fs::read(hub.config()).unwrap();
    let physical = hub.state.config.store_path.with_extension("fls");

    crate::project_delete::hooks::before_unregister(move || {
        let store = fl_store::open_store(&physical).unwrap();
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Late".into(),
                email: None,
                project: "lab".into(),
                role: AgentRole::Assistant,
                extra_areas: vec!["lab-child".into()],
                create_area: false,
                replace: false,
                at: fl_exec::stamp::now(),
                by: "tester".into(),
            })
            .unwrap();
    });
    let response = hub.delete(OWNER, "lab-child", None);
    assert_eq!(response.status, 409, "{}", text_of(&response));
    assert_eq!(body_of(&response)["active_agents"], json!(["Late"]));
    assert_eq!(body_of(&response)["active_agent_count"], 1);
    assert_eq!(fs::read(hub.config()).unwrap(), original);
    assert!(!crate::project_config_edit::is_pending(&hub.state.config.store_path).unwrap());
    assert!(hub.workspace().get_area("lab-child").unwrap().is_some());
}
