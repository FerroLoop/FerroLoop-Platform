//! Deleting a project: the shared flow (`project_delete`) and the runtime directory a virtual
//! scope's agents default to. Every path lives under a temporary directory the test made; the
//! flow is given its home and workspace root, so nothing here reaches a real config, data
//! directory, `$HOME` or route table.

use std::fs;
use std::path::{Path, PathBuf};

use fl_core::At;
use fl_core::agent::{AgentRole, AgentStatus, AreaRecord, RegisterAgentArgs};
use fl_core::store::{AgentRegistry, Catalog};
use fl_store::AnyStore;
use tempfile::TempDir;

use crate::lifecycle::{self, LifecycleEnv, SpinUpRequest};
use crate::project_delete::hooks::{self, Fault};
use crate::project_delete::{
    DeleteContext, DeleteError, DeleteOutcome, DeleteRequest, delete_project_in,
    locate_workspace_roots,
};
use crate::project_init::{InitError, InitPaths, InitRequest, init_project};
use crate::project_list::{ProjectSummary, StoreHint, list_projects};

struct Fx {
    _tmp: TempDir,
    base: PathBuf,
    paths: InitPaths,
    home: PathBuf,
    ws_root: PathBuf,
    _config_fixture: std::sync::MutexGuard<'static, ()>,
}

impl Fx {
    fn new() -> Self {
        let config_fixture = crate::project_init::CONFIG_FIXTURE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        hooks::reset();
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        for dir in ["home", "ws", "work", "data/fl", "cfg/fl"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }
        Self {
            _config_fixture: config_fixture,
            paths: InitPaths {
                config_path: base.join("cfg/fl/config.toml"),
                store_dir: base.join("data/fl"),
                workspace_store: base.join("data/fl/fl.fls"),
            },
            home: base.join("home"),
            ws_root: base.join("ws"),
            base,
            _tmp: tmp,
        }
    }

    fn open_ws(&self) -> Result<Box<AnyStore>, InitError> {
        fl_store::open_store(&self.paths.workspace_store)
            .map(Box::new)
            .map_err(|e| InitError::Failed(format!("workspace store: {e}")))
    }

    fn ws(&self) -> AnyStore {
        fl_store::open_store(&self.paths.workspace_store).unwrap()
    }

    /// A directory-backed project named `name` in `work/`, with its store.
    fn project(&self, name: &str) -> PathBuf {
        self.project_at(&self.base.join("work").join(name))
    }

    fn project_at(&self, root: &Path) -> PathBuf {
        let req = InitRequest {
            path: root.to_path_buf(),
            slug: None,
            create_parent: false,
            resume_flat: false,
            display_name: None,
            github: None,
            credential: None,
            purpose: None,
            git_init: false,
            by: "tester".into(),
        };
        let out = init_project(
            &req,
            &self.paths,
            || self.open_ws(),
            |r| {
                fl_store::open_store(&r.store)
                    .map(Box::new)
                    .map_err(|e| InitError::Failed(e.to_string()))
            },
        )
        .unwrap();
        PathBuf::from(out.root.unwrap())
    }

    fn virtual_group(&self, name: &str) {
        let req = crate::project_init::VirtualRequest {
            slug: None,
            display_name: name.into(),
            create_parent: false,
            purpose: None,
            by: "tester".into(),
        };
        crate::project_init::create_virtual(&req, &self.paths, || self.open_ws()).unwrap();
    }

    fn agent(&self, name: &str, project: &str, role: AgentRole, extra: &[&str]) {
        self.ws()
            .register_agent(RegisterAgentArgs {
                display_name: name.into(),
                email: None,
                project: project.into(),
                role,
                extra_areas: extra.iter().map(ToString::to_string).collect(),
                create_area: true,
                replace: false,
                at: At::from_unix_millis(5),
                by: "tester".into(),
            })
            .unwrap();
    }

    fn call(&self, slug: &str, req: &DeleteRequest) -> Result<DeleteOutcome, DeleteError> {
        self.call_with(slug, req, &self.home, &self.ws_root)
    }

    fn call_with(
        &self,
        slug: &str,
        req: &DeleteRequest,
        home: &Path,
        ws_root: &Path,
    ) -> Result<DeleteOutcome, DeleteError> {
        self.call_in(
            slug,
            req,
            Some(home),
            Some(home.to_path_buf()),
            &[ws_root.to_path_buf()],
        )
    }

    /// A deletion with the home directories and the known workspace roots named. Nothing here
    /// reads the process's `$HOME`.
    fn call_in(
        &self,
        slug: &str,
        req: &DeleteRequest,
        home: Option<&Path>,
        env_home: Option<PathBuf>,
        roots: &[PathBuf],
    ) -> Result<DeleteOutcome, DeleteError> {
        self.call_stores(slug, req, home, env_home, roots, &[])
    }

    /// [`Fx::call_in`] with the per-project stores the caller knows of (the Hub's data
    /// directory, or the CLI's).
    fn call_stores(
        &self,
        slug: &str,
        req: &DeleteRequest,
        home: Option<&Path>,
        env_home: Option<PathBuf>,
        roots: &[PathBuf],
        stores: &[StoreHint],
    ) -> Result<DeleteOutcome, DeleteError> {
        let env = LifecycleEnv::new(Some(&self.home));
        let ctx = DeleteContext {
            paths: &self.paths,
            stores,
            home,
            workspace_roots: roots,
            lifecycle: &env,
        };
        delete_project_in(
            slug,
            req,
            "tester",
            &ctx,
            env_home,
            || self.open_ws(),
            |_| {},
        )
    }

    fn list(&self) -> Vec<ProjectSummary> {
        let ws = self.ws();
        let held = ws.list_projects().unwrap();
        list_projects(&self.paths.config_path, &[], &held, &ws).unwrap()
    }

    fn slugs(&self) -> Vec<String> {
        self.list().into_iter().map(|p| p.slug).collect()
    }

    fn config(&self) -> String {
        fs::read_to_string(&self.paths.config_path).unwrap_or_default()
    }

    fn store_file(&self, slug: &str) -> PathBuf {
        self.paths.store_dir.join(format!("{slug}.fls"))
    }

    /// Everything a refused deletion must leave as it was: the config text, the areas, the
    /// agents, and which of the files exist.
    fn snapshot(&self, files: &[&Path]) -> String {
        let ws = self.ws();
        let areas: Vec<_> = ws
            .list_areas()
            .unwrap()
            .into_iter()
            .map(|a| (a.area_key, a.path))
            .collect();
        let agents: Vec<_> = ws
            .list_agents(None, true)
            .unwrap()
            .into_iter()
            .map(|a| (a.name_key, a.project, a.extra_areas, a.status))
            .collect();
        let exist: Vec<_> = files
            .iter()
            .map(|f| fs::symlink_metadata(f).is_ok())
            .collect();
        format!("{}\n{areas:?}\n{agents:?}\n{exist:?}", self.config())
    }

    /// Registers a `[[project]]` block by hand: a registration the flows would not write.
    fn hand_registered(&self, name: &str, root: &Path) {
        let mut text = self.config();
        text.push_str(&format!(
            "\n[[project]]\nname = \"{name}\"\nroot = \"{}\"\n",
            root.display()
        ));
        fs::write(&self.paths.config_path, text).unwrap();
    }
}

fn dir_req() -> DeleteRequest {
    DeleteRequest {
        delete_dir: true,
        ..DeleteRequest::default()
    }
}

fn refused(r: Result<DeleteOutcome, DeleteError>) -> String {
    match r {
        Err(DeleteError::Init(InitError::Invalid(m))) => m,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// --- the default: only the registration goes --------------------------------------------------

#[test]
fn the_default_removes_the_block_and_the_area_and_deletes_no_file() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    fx.project("beta");
    fs::write(root.join("keep.txt"), "mine").unwrap();
    let store = fx.store_file("alpha");
    assert!(store.is_file());

    let out = fx.call("alpha", &DeleteRequest::default()).unwrap();
    assert_eq!(
        out,
        DeleteOutcome {
            deleted: "alpha".into(),
            reassigned_agents: 0,
            decommissioned_agents: 0,
            store_deleted: false,
            dir_deleted: false,
            error: None,
        }
    );
    assert_eq!(fx.slugs(), ["beta"]);
    assert!(!fx.config().contains("alpha"), "{}", fx.config());
    assert!(fx.config().contains("beta"));
    assert!(fx.ws().get_area("alpha").unwrap().is_none());
    assert!(fx.ws().get_area("beta").unwrap().is_some());
    assert_eq!(fs::read_to_string(root.join("keep.txt")).unwrap(), "mine");
    assert!(root.join(".fl/mcp.toml").is_file());
    assert!(store.is_file(), "the store file stays");
    // The last block takes the `project` key with it.
    fx.call("beta", &DeleteRequest::default()).unwrap();
    assert!(!fx.config().contains("project"), "{}", fx.config());
    assert!(fx.slugs().is_empty());
}

#[test]
fn an_unknown_slug_is_not_found_and_a_repeat_is_not_found() {
    let fx = Fx::new();
    fx.project("alpha");
    let before = fx.snapshot(&[]);
    assert!(matches!(
        fx.call("nosuch", &DeleteRequest::default()),
        Err(DeleteError::Init(InitError::NotFound(_)))
    ));
    fx.call("alpha", &DeleteRequest::default()).unwrap();
    assert!(matches!(
        fx.call("alpha", &DeleteRequest::default()),
        Err(DeleteError::Init(InitError::NotFound(_)))
    ));
    assert_ne!(before, fx.snapshot(&[]));
}

#[test]
fn a_virtual_group_loses_only_its_area_and_refuses_store_and_dir() {
    let fx = Fx::new();
    fx.virtual_group("Council");
    assert_eq!(fx.slugs(), ["council"]);
    for req in [
        DeleteRequest {
            delete_store: true,
            ..DeleteRequest::default()
        },
        dir_req(),
    ] {
        let why = refused(fx.call("council", &req));
        assert!(why.contains("virtual group"), "{why}");
        assert_eq!(fx.slugs(), ["council"], "nothing changed");
    }
    let out = fx.call("council", &DeleteRequest::default()).unwrap();
    assert_eq!(out.deleted, "council");
    assert!(fx.slugs().is_empty());
    assert!(fx.ws().get_area("council").unwrap().is_none());
    assert!(
        !fx.paths.config_path.exists(),
        "a group never touches the config"
    );
}

// --- store and directory ----------------------------------------------------------------------

#[test]
fn delete_store_removes_the_store_and_its_siblings_and_nothing_else() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    fx.project("beta");
    let store = fx.store_file("alpha");
    let sock = fl_store::default_socket_path_for_store(&store);
    let lock = fl_store::MigrationLock::path_for(&store);
    fs::write(&sock, "").unwrap();
    fs::write(&lock, "").unwrap();
    let beta = fx.store_file("beta");

    let out = fx
        .call(
            "alpha",
            &DeleteRequest {
                delete_store: true,
                ..DeleteRequest::default()
            },
        )
        .unwrap();
    assert!(
        out.store_deleted && !out.dir_deleted && out.error.is_none(),
        "{out:?}"
    );
    for gone in [&store, &sock, &lock] {
        assert!(!gone.exists(), "{} should be gone", gone.display());
    }
    assert!(beta.is_file(), "another project's store stays");
    assert!(
        fx.paths.workspace_store.is_file(),
        "the workspace store stays"
    );
    assert!(root.join(".fl/mcp.toml").is_file(), "the directory stays");
}

#[test]
fn delete_store_refuses_the_workspace_store_and_another_projects_store() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    // alpha's block names the workspace store, then beta's store.
    for target in [fx.paths.workspace_store.clone(), fx.store_file("beta")] {
        let text = fx.config().replacen(
            &fx.store_file("alpha").display().to_string(),
            &target.display().to_string(),
            1,
        );
        fs::write(&fx.paths.config_path, text).unwrap();
        let before = fx.snapshot(&[&fx.paths.workspace_store, &fx.store_file("beta")]);
        let why = refused(fx.call(
            "alpha",
            &DeleteRequest {
                delete_store: true,
                ..DeleteRequest::default()
            },
        ));
        assert!(
            why.contains("workspace store") || why.contains("another project"),
            "{why}"
        );
        assert_eq!(
            before,
            fx.snapshot(&[&fx.paths.workspace_store, &fx.store_file("beta")])
        );
        let text = fx.config().replacen(
            &target.display().to_string(),
            &fx.store_file("alpha").display().to_string(),
            1,
        );
        fs::write(&fx.paths.config_path, text).unwrap();
    }
}

#[test]
fn delete_dir_removes_the_directory_after_the_unregistration() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    fs::create_dir_all(root.join("src/deep")).unwrap();
    fs::write(root.join("src/deep/f.rs"), "x").unwrap();
    let other = fx.project("beta");
    let store = fx.store_file("alpha");

    let out = fx.call("alpha", &dir_req()).unwrap();
    assert!(
        out.dir_deleted && !out.store_deleted && out.error.is_none(),
        "{out:?}"
    );
    assert!(!root.exists());
    assert!(other.is_dir() && fx.base.join("work").is_dir());
    assert!(store.is_file(), "the store stays without delete_store");
    assert_eq!(fx.slugs(), ["beta"]);
}

#[test]
fn a_directory_that_cannot_be_deleted_is_reported_without_undoing_the_unregistration() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let locked = fx.base.join("work/locked");
    fs::create_dir_all(&locked).unwrap();
    let root = fx.project_at(&locked.join("alpha"));
    // The parent is not writable, so the removal fails. A process that ignores permissions
    // (root) is made to fail the same removal on purpose: the test asserts either way.
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    let ignores_permissions = fs::write(locked.join("probe"), "").is_ok();
    if ignores_permissions {
        let _ = fs::remove_file(locked.join("probe"));
        hooks::inject(Fault::RemoveDir);
    }
    let out = fx.call("alpha", &dir_req());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let out = out.unwrap();
    assert!(!out.dir_deleted);
    assert!(
        out.error.as_deref().unwrap().contains("could not delete"),
        "{out:?}"
    );
    assert!(root.is_dir());
    assert!(
        fx.slugs().is_empty(),
        "the project is unregistered all the same"
    );
}

// --- the directory safety rules ---------------------------------------------------------------

/// A project is registered at `root` by hand (as an older or a hand-edited config would have
/// it), then a deletion of its directory is refused with `reason` in the message, and nothing
/// changed: config, area, store, agents and files.
fn assert_dir_refused(fx: &Fx, slug: &str, reason: &str, files: &[&Path]) {
    let before = fx.snapshot(files);
    let why = refused(fx.call(slug, &dir_req()));
    assert!(why.contains(reason), "expected `{reason}` in: {why}");
    assert_eq!(before, fx.snapshot(files), "a refusal changes nothing");
}

#[test]
fn it_refuses_the_filesystem_root() {
    let fx = Fx::new();
    fx.hand_registered("rootish", Path::new("/"));
    fx.agent("Ada", "other", AgentRole::Assistant, &[]);
    assert_dir_refused(&fx, "rootish", "filesystem root", &[Path::new("/")]);
}

#[test]
fn it_refuses_a_shallow_path() {
    let fx = Fx::new();
    // `/tmp` exists everywhere and has one component.
    fx.hand_registered("shallow", Path::new("/tmp"));
    assert_dir_refused(&fx, "shallow", "shallower than", &[Path::new("/tmp")]);
}

#[test]
fn it_refuses_an_empty_or_relative_registered_path() {
    let fx = Fx::new();
    fx.hand_registered("relative", Path::new("work/relative"));
    assert_dir_refused(&fx, "relative", "not absolute", &[]);
    fx.hand_registered("empty", Path::new(""));
    assert_dir_refused(&fx, "empty", "no registered directory", &[]);
}

#[test]
fn it_refuses_a_path_that_cannot_be_resolved() {
    let fx = Fx::new();
    fx.hand_registered("gone", &fx.base.join("work/never-made"));
    assert_dir_refused(&fx, "gone", "cannot be read", &[]);
}

#[test]
fn it_refuses_the_home_directory_and_a_parent_of_it() {
    let fx = Fx::new();
    fx.hand_registered("homeish", &fx.home);
    fs::write(fx.home.join("precious"), "x").unwrap();
    assert_dir_refused(
        &fx,
        "homeish",
        "home directory",
        &[&fx.home.join("precious")],
    );

    // A parent of the home directory: the project is `work`, the home is inside it.
    let parent = fx.base.join("work");
    let home = parent.join("me");
    fs::create_dir_all(&home).unwrap();
    fx.hand_registered("parentish", &parent);
    let why = refused(fx.call_with("parentish", &dir_req(), &home, &fx.ws_root));
    assert!(why.contains("home directory"), "{why}");
    assert!(home.is_dir());
}

#[test]
fn it_refuses_the_workspace_root_and_a_parent_of_it() {
    let fx = Fx::new();
    fs::write(fx.ws_root.join("precious"), "x").unwrap();
    fx.hand_registered("wsroot", &fx.ws_root);
    assert_dir_refused(
        &fx,
        "wsroot",
        "workspace root",
        &[&fx.ws_root.join("precious")],
    );

    let parent = fx.base.join("work");
    let deep_root = parent.join("a/ws");
    fs::create_dir_all(&deep_root).unwrap();
    fx.hand_registered("wsparent", &parent);
    let why = refused(fx.call_with("wsparent", &dir_req(), &fx.home, &deep_root));
    assert!(why.contains("workspace root"), "{why}");
    assert!(deep_root.is_dir());
}

#[test]
fn it_refuses_a_directory_holding_another_registered_project() {
    let fx = Fx::new();
    let outer = fx.project("outer");
    let inner = fx.project_at(&outer.join("inner"));
    fx.agent("Ada", "outer", AgentRole::Assistant, &[]);
    let files = [outer.as_path(), inner.as_path()];
    // Ada is an active agent, so the guard would answer 409 first; reassigning her away shows
    // the directory rule on its own.
    fx.project("elsewhere");
    let before = fx.snapshot(&files);
    let why = refused(fx.call(
        "outer",
        &DeleteRequest {
            delete_dir: true,
            reassign_to: Some("elsewhere".into()),
            ..DeleteRequest::default()
        },
    ));
    assert!(why.contains("another registered project"), "{why}");
    assert_eq!(
        before,
        fx.snapshot(&files),
        "the agent was not moved either"
    );
    assert!(inner.join(".fl/mcp.toml").is_file());
}

#[test]
fn it_refuses_a_directory_holding_or_inside_the_stores_or_config_directory() {
    let fx = Fx::new();
    // Holding the stores directory: the project root is `data`, which holds `data/fl`.
    fx.hand_registered("holder", &fx.base.join("data"));
    assert_dir_refused(
        &fx,
        "holder",
        "store or config directory",
        &[&fx.paths.workspace_store],
    );

    // Inside the stores directory.
    let inside = fx.paths.store_dir.join("sub");
    fs::create_dir_all(&inside).unwrap();
    fx.hand_registered("insider", &inside);
    assert_dir_refused(&fx, "insider", "store or config directory", &[&inside]);

    // Holding the config directory.
    fx.hand_registered("cfgholder", &fx.base.join("cfg"));
    assert_dir_refused(
        &fx,
        "cfgholder",
        "store or config directory",
        &[&fx.paths.config_path],
    );
}

#[test]
fn it_refuses_a_directory_holding_a_store_file() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    // A store outside the stores directory, inside alpha's own directory.
    let own = root.join("my.fls");
    fs::write(&own, "x").unwrap();
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &own.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    assert_dir_refused(&fx, "alpha", "store or config file", &[&own, &root]);
}

#[test]
fn it_refuses_a_symbolic_link_even_when_it_points_inside_the_workspace() {
    let fx = Fx::new();
    let outside = fx.base.join("outside/precious");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("f"), "x").unwrap();
    let link = fx.base.join("work/link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    fx.hand_registered("linked", &link);
    assert_dir_refused(&fx, "linked", "symbolic link", &[&outside.join("f"), &link]);
}

#[test]
fn it_refuses_when_the_registered_path_no_longer_matches() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let moved = fx.base.join("work/moved");
    fs::create_dir_all(&moved).unwrap();
    // The area was moved elsewhere by hand.
    fx.ws()
        .upsert_area(AreaRecord {
            area_key: "alpha".into(),
            name: "alpha".into(),
            path: Some(moved.display().to_string()),
            parent: None,
            purpose: "p".into(),
            updated_at: At::from_unix_millis(9),
            by: "tester".into(),
        })
        .unwrap();
    assert_dir_refused(&fx, "alpha", "no longer matches", &[&root, &moved]);
}

#[test]
fn it_refuses_a_project_with_no_directory() {
    let fx = Fx::new();
    // A store file in the data directory makes a project with no path.
    fs::write(fx.store_file("pathless"), "x").unwrap();
    let hints = vec![("pathless".to_string(), Some(fx.store_file("pathless")))];
    let env = LifecycleEnv::new(Some(&fx.home));
    let ctx = DeleteContext {
        paths: &fx.paths,
        stores: &hints,
        home: Some(&fx.home),
        workspace_roots: std::slice::from_ref(&fx.ws_root),
        lifecycle: &env,
    };
    let why = refused(delete_project_in(
        "pathless",
        &dir_req(),
        "tester",
        &ctx,
        Some(fx.home.clone()),
        || fx.open_ws(),
        |_| {},
    ));
    assert!(why.contains("no registered directory"), "{why}");
}

#[test]
fn it_refuses_a_directory_that_is_itself_a_workspace_root_wherever_the_caller_stands() {
    let fx = Fx::new();
    for (name, marker) in [("agentsy", ".agents/memory"), ("notesy", "Notes")] {
        let root = fx.project(name);
        fs::create_dir_all(root.join(marker)).unwrap();
        // The known roots name another directory: the candidate's own markers decide.
        let before = fx.snapshot(&[&root]);
        let why = refused(fx.call_in(
            name,
            &dir_req(),
            Some(&fx.home),
            Some(fx.home.clone()),
            std::slice::from_ref(&fx.ws_root),
        ));
        assert!(why.contains("is a workspace root"), "{marker}: {why}");
        assert_eq!(before, fx.snapshot(&[&root]));
    }
}

#[test]
fn it_fails_closed_when_no_workspace_root_is_known_anywhere() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let before = fx.snapshot(&[&root]);
    let why = refused(fx.call_in(
        "alpha",
        &dir_req(),
        Some(&fx.home),
        Some(fx.home.clone()),
        &[],
    ));
    assert!(why.contains("no workspace root could be found"), "{why}");
    assert_eq!(before, fx.snapshot(&[&root]), "nothing changed");
    // The same deletion goes through once a root is known.
    let out = fx.call("alpha", &dir_req()).unwrap();
    assert!(out.dir_deleted, "{out:?}");
}

#[test]
fn a_workspace_root_above_the_directory_is_found_without_one_given() {
    let fx = Fx::new();
    // The project lies inside a workspace: the marker above it satisfies the lookup.
    fs::create_dir_all(fx.base.join("work/Notes")).unwrap();
    let root = fx.project_at(&fx.base.join("work/inside/alpha"));
    let out = fx
        .call_in(
            "alpha",
            &dir_req(),
            Some(&fx.home),
            Some(fx.home.clone()),
            &[],
        )
        .unwrap();
    assert!(out.dir_deleted && !root.exists(), "{out:?}");
    assert!(fx.base.join("work/Notes").is_dir());
}

#[test]
fn locate_workspace_roots_looks_at_the_start_the_home_and_the_executable() {
    let fx = Fx::new();
    let nowhere = fx.base.join("work/none");
    fs::create_dir_all(&nowhere).unwrap();
    assert!(
        locate_workspace_roots(&[&nowhere], &[], None).is_empty(),
        "no marker anywhere: none"
    );
    let start = fx.base.join("ws/sub/deep");
    fs::create_dir_all(&start).unwrap();
    fs::create_dir_all(fx.base.join("ws/.agents/memory")).unwrap();
    assert_eq!(
        locate_workspace_roots(&[&start], &[], None),
        [fx.base.join("ws")]
    );
    // Below the home directory: `~/Projects/<name>`.
    let below = fx.home.join("Projects/mine/Notes");
    fs::create_dir_all(&below).unwrap();
    assert_eq!(
        locate_workspace_roots(&[&nowhere], &[&fx.home], None),
        [fx.home.join("Projects/mine")]
    );
    // Beside the executable.
    fs::create_dir_all(fx.base.join("ws/bin")).unwrap();
    let exe = fx.base.join("ws/bin/fl");
    assert_eq!(
        locate_workspace_roots(&[&nowhere], &[], Some(&exe)),
        [fx.base.join("ws")]
    );
    // Without duplicates.
    assert_eq!(
        locate_workspace_roots(&[&start, &start], &[], Some(&exe)),
        [fx.base.join("ws")]
    );
}

#[test]
fn it_refuses_the_directory_when_no_home_directory_is_known() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let before = fx.snapshot(&[&root]);
    let why = refused(fx.call_in(
        "alpha",
        &dir_req(),
        None,
        None,
        std::slice::from_ref(&fx.ws_root),
    ));
    assert!(why.contains("home directory is unknown"), "{why}");
    assert_eq!(before, fx.snapshot(&[&root]));
    // An empty `$HOME` is no home either.
    let why = refused(fx.call_in(
        "alpha",
        &dir_req(),
        None,
        Some(PathBuf::new()),
        std::slice::from_ref(&fx.ws_root),
    ));
    assert!(why.contains("home directory is unknown"), "{why}");
    // Either one is enough.
    assert!(
        fx.call_in(
            "alpha",
            &dir_req(),
            None,
            Some(fx.home.clone()),
            std::slice::from_ref(&fx.ws_root)
        )
        .unwrap()
        .dir_deleted
    );
}

#[test]
fn every_directory_check_runs_again_right_before_the_removal() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    fs::write(root.join("precious"), "x").unwrap();
    // After the unregistration, the directory becomes a workspace root: the first run of the
    // checks passed, the second does not.
    let marker = root.join("Notes");
    hooks::after_unregister(move || fs::create_dir_all(marker).unwrap());
    let out = fx.call("alpha", &dir_req()).unwrap();
    assert!(!out.dir_deleted, "{out:?}");
    let error = out.error.as_deref().unwrap();
    assert!(
        error.contains("changed after it was checked") && error.contains("workspace root"),
        "{error}"
    );
    assert!(root.join("precious").is_file());
    assert!(fx.slugs().is_empty(), "the unregistration stands");
}

#[test]
fn a_late_nested_project_protects_its_directory() {
    for before_unregister in [true, false] {
        let fx = Fx::new();
        let root = fx.project("alpha");
        let child = root.join("child");
        fs::create_dir(&child).unwrap();
        let data = child.join("precious");
        fs::write(&data, "keep").unwrap();
        let config = fx.paths.config_path.clone();
        let late_write = move || {
            let block = format!("\n[[project]]\nname = \"nested\"\nroot = {child:?}\n");
            let existing = fs::read_to_string(&config).unwrap();
            fs::write(config, existing + &block).unwrap();
        };
        let error = if before_unregister {
            hooks::before_unregister(late_write);
            refused(fx.call("alpha", &dir_req()))
        } else {
            hooks::after_unregister(late_write);
            let out = fx.call("alpha", &dir_req()).unwrap();
            assert!(!out.dir_deleted, "{out:?}");
            out.error.unwrap()
        };
        assert!(
            error.contains("contains another registered project"),
            "{error}"
        );
        assert_eq!(
            fx.ws().get_area("alpha").unwrap().is_some(),
            before_unregister
        );
        assert_eq!(fs::read_to_string(data).unwrap(), "keep");
        assert!(fx.config().contains("nested"));
    }
}

#[test]
fn a_workspace_project_registered_after_unregistration_protects_its_directory() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let child = root.join("child");
    fs::create_dir(&child).unwrap();
    let data = child.join("precious");
    fs::write(&data, "keep").unwrap();
    let workspace = fx.paths.workspace_store.clone();
    hooks::after_unregister(move || {
        fl_store::open_store(&workspace)
            .unwrap()
            .add_project(child.to_str().unwrap())
            .unwrap();
    });
    let out = fx.call("alpha", &dir_req()).unwrap();
    assert!(!out.dir_deleted, "{out:?}");
    let error = out.error.unwrap();
    assert!(
        error.contains("contains another registered project"),
        "{error}"
    );
    assert!(fx.ws().get_area("alpha").unwrap().is_none());
    assert_eq!(fs::read_to_string(data).unwrap(), "keep");
}

#[test]
fn a_late_registration_or_bad_config_blocks_destructive_cleanup() {
    for malformed in [false, true] {
        let fx = Fx::new();
        let root = fx.project("alpha");
        let store = fx.store_file("alpha");
        let data = root.join("precious");
        fs::write(&data, "keep").unwrap();
        let config = fx.paths.config_path.clone();
        let replacement = if malformed {
            "[[project".into()
        } else {
            fx.config()
        };
        hooks::after_unregister(move || fs::write(config, replacement).unwrap());
        let request = DeleteRequest {
            delete_dir: true,
            delete_store: true,
            ..DeleteRequest::default()
        };
        let out = fx.call("alpha", &request).unwrap();
        assert!(!out.dir_deleted && !out.store_deleted, "{out:?}");
        let error = out.error.unwrap();
        let expected = if malformed {
            "not valid TOML"
        } else {
            "registered again"
        };
        assert!(error.contains(expected), "{error}");
        assert!(store.is_file());
        assert_eq!(fs::read_to_string(data).unwrap(), "keep");
        assert!(fx.ws().get_area("alpha").unwrap().is_none());
    }
}

#[test]
fn it_refuses_a_registered_path_that_is_not_its_own_canonical_form() {
    let fx = Fx::new();
    let work = fx.base.join("work");
    // A `..` component.
    fs::create_dir_all(work.join("x")).unwrap();
    let real = fx.project("alpha");
    fx.hand_registered("dotdot", &work.join("x/../alpha"));
    assert_dir_refused(&fx, "dotdot", "`..` component", &[&real]);

    // A link in an ancestor.
    fs::create_dir_all(work.join("real")).unwrap();
    let under = fx.project_at(&work.join("real/beta"));
    std::os::unix::fs::symlink(work.join("real"), work.join("link")).unwrap();
    fx.hand_registered("viaLink", &work.join("link/beta"));
    assert_dir_refused(&fx, "vialink", "canonical path", &[&under]);
    assert!(under.join(".fl/mcp.toml").is_file());
}

#[test]
fn a_trailing_slash_on_the_registered_path_is_the_same_directory() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let text = fx.config().replacen(
        &root.display().to_string(),
        &format!("{}/", root.display()),
        1,
    );
    assert!(text.contains(&format!("{}/", root.display())), "{text}");
    fs::write(&fx.paths.config_path, text).unwrap();
    let out = fx.call("alpha", &dir_req()).unwrap();
    assert!(out.dir_deleted && !root.exists(), "{out:?}");
}

#[test]
fn delete_store_refuses_a_file_that_is_not_a_store_by_its_name() {
    let fx = Fx::new();
    fx.project("alpha");
    let victim = fx.paths.store_dir.join("alpha.txt");
    fs::write(&victim, "x").unwrap();
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &victim.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    let before = fx.snapshot(&[&victim]);
    let why = refused(fx.call(
        "alpha",
        &DeleteRequest {
            delete_store: true,
            ..DeleteRequest::default()
        },
    ));
    assert!(why.contains("not named like a store file"), "{why}");
    assert_eq!(before, fx.snapshot(&[&victim]));
    assert!(victim.is_file());
}

#[test]
fn delete_store_knows_another_projects_store_from_the_data_directory_hints() {
    let fx = Fx::new();
    fx.project("alpha");
    // `ghost` is a store file in the data directory and nothing else (no config block).
    let ghost = fx.store_file("ghost");
    fs::write(&ghost, "x").unwrap();
    let hints: Vec<StoreHint> = vec![("ghost".to_string(), Some(ghost.clone()))];
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &ghost.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    let req = DeleteRequest {
        delete_store: true,
        ..DeleteRequest::default()
    };
    let before = fx.snapshot(&[&ghost]);
    let why = refused(fx.call_stores(
        "alpha",
        &req,
        Some(&fx.home),
        Some(fx.home.clone()),
        std::slice::from_ref(&fx.ws_root),
        &hints,
    ));
    assert!(why.contains("another project's store"), "{why}");
    assert_eq!(before, fx.snapshot(&[&ghost]));
    assert!(ghost.is_file());
}

// --- the store the list reports is the file that is deleted ------------------------------------

fn store_req() -> DeleteRequest {
    DeleteRequest {
        delete_store: true,
        ..DeleteRequest::default()
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

impl Fx {
    /// Points `slug`'s config block at `<slug>.redb` (the legacy alias of its `.fls`).
    fn alias_to_redb(&self, slug: &str) -> PathBuf {
        let redb = self.paths.store_dir.join(format!("{slug}.redb"));
        let text = self.config().replacen(
            &self.store_file(slug).display().to_string(),
            &redb.display().to_string(),
            1,
        );
        fs::write(&self.paths.config_path, text).unwrap();
        redb
    }

    fn make_redb(&self, redb: &Path) {
        drop(fl_store::open_redb(redb).unwrap());
        assert!(redb.is_file());
    }

    fn listed_store(&self, slug: &str) -> Option<String> {
        self.list()
            .into_iter()
            .find(|p| p.slug == slug)
            .and_then(|p| p.store_path)
    }
}

/// `alpha` (and a `beta` and an unrelated `other.fls` beside it), with the store in the `.fls`
/// form the list reports, and the `.sock` and `.migrate.lock` beside it. `configured_redb`: the
/// config names the legacy `.redb` alias; `with_redb`: a `.redb` is left beside the `.fls`.
/// Deletes the store and returns what went from the stores' directory.
fn delete_alpha_store(configured_redb: bool, with_redb: bool) -> Vec<String> {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    let fls = fx.store_file("alpha");
    let redb = fx.paths.store_dir.join("alpha.redb");
    if configured_redb {
        fx.alias_to_redb("alpha");
    }
    if with_redb {
        fx.make_redb(&redb);
    }
    fs::write(fl_store::default_socket_path_for_store(&fls), "").unwrap();
    fs::write(fl_store::MigrationLock::path_for(&fls), "").unwrap();
    fs::write(fx.paths.store_dir.join("other.fls"), "x").unwrap();
    assert_eq!(
        fx.listed_store("alpha"),
        Some(fls.display().to_string()),
        "the list reports the physical file"
    );
    let before = names(&fx.paths.store_dir);

    let out = fx.call("alpha", &store_req()).unwrap();
    assert!(out.store_deleted && out.error.is_none(), "{out:?}");

    let after = names(&fx.paths.store_dir);
    for kept in ["beta.fls", "other.fls", "fl.fls"] {
        assert!(
            after.iter().any(|n| n == kept),
            "{kept} must stay: {after:?}"
        );
    }
    before.into_iter().filter(|n| !after.contains(n)).collect()
}

#[test]
fn deleting_the_store_of_a_redb_alias_removes_the_fls_and_its_siblings_only() {
    let removed = delete_alpha_store(true, false);
    assert!(removed.contains(&"alpha.fls".to_string()), "{removed:?}");
    assert_eq!(
        removed.len(),
        3,
        "the store, its socket and its lock: {removed:?}"
    );
    assert!(removed.iter().any(|n| n.ends_with(".sock")), "{removed:?}");
    assert!(
        removed.iter().any(|n| n.ends_with(".migrate.lock")),
        "{removed:?}"
    );
}

#[test]
fn deleting_the_store_of_a_redb_alias_also_removes_the_legacy_redb_left_beside_the_fls() {
    let removed = delete_alpha_store(true, true);
    assert!(removed.contains(&"alpha.fls".to_string()), "{removed:?}");
    assert!(removed.contains(&"alpha.redb".to_string()), "{removed:?}");
    assert_eq!(removed.len(), 4, "{removed:?}");
}

#[test]
fn deleting_the_store_named_by_its_fls_also_removes_the_legacy_redb_left_beside_it() {
    let removed = delete_alpha_store(false, true);
    assert!(removed.contains(&"alpha.fls".to_string()), "{removed:?}");
    assert!(removed.contains(&"alpha.redb".to_string()), "{removed:?}");
    assert_eq!(removed.len(), 4, "{removed:?}");
}

#[test]
fn deleting_the_store_named_by_its_fls_removes_just_the_fls_and_its_siblings_without_a_redb() {
    let removed = delete_alpha_store(false, false);
    assert_eq!(removed.len(), 3, "{removed:?}");
    assert!(!removed.contains(&"alpha.redb".to_string()));
}

#[test]
fn a_lone_unmigrated_redb_is_the_store_that_is_deleted() {
    let fx = Fx::new();
    fx.project("alpha");
    let redb = fx.alias_to_redb("alpha");
    fs::remove_file(fx.store_file("alpha")).unwrap();
    fx.make_redb(&redb);
    assert_eq!(fx.listed_store("alpha"), Some(redb.display().to_string()));
    let out = fx.call("alpha", &store_req()).unwrap();
    assert!(out.store_deleted && out.error.is_none(), "{out:?}");
    assert!(!redb.exists());
}

#[test]
fn a_symlinked_redb_beside_the_fls_is_refused_and_nothing_is_deleted() {
    for aliased in [false, true] {
        let fx = Fx::new();
        fx.project("alpha");
        if aliased {
            fx.alias_to_redb("alpha");
        }
        let fls = fx.store_file("alpha");
        let victim = fx.base.join("work/victim.txt");
        fs::write(&victim, "precious").unwrap();
        let link = fx.paths.store_dir.join("alpha.redb");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let before = fx.snapshot(&[&fls, &link, &victim]);
        let why = refused(fx.call("alpha", &store_req()));
        assert!(why.contains("link or a directory"), "{why}");
        assert_eq!(before, fx.snapshot(&[&fls, &link, &victim]));
        assert!(fls.is_file() && victim.is_file());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}

#[test]
fn another_projects_store_is_refused_in_either_form() {
    // alpha is pointed at beta's store by its legacy name: the list reports beta.fls.
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    let beta = fx.store_file("beta");
    let alias = fx.paths.store_dir.join("beta.redb");
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &alias.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    let before = fx.snapshot(&[&beta]);
    let why = refused(fx.call("alpha", &store_req()));
    assert!(why.contains("another project's store"), "{why}");
    assert_eq!(before, fx.snapshot(&[&beta]));
    assert!(beta.is_file());
}

#[test]
fn the_legacy_redb_of_another_projects_store_is_refused_even_when_that_project_names_the_fls() {
    // beta is configured by its `.fls` (which is gone) and a legacy `beta.redb` is left in the
    // stores' directory; alpha is pointed at that `.redb`. The `.redb` belongs to beta.
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    let beta_fls = fx.store_file("beta");
    fs::remove_file(&beta_fls).unwrap();
    let beta_redb = fx.paths.store_dir.join("beta.redb");
    fx.make_redb(&beta_redb);
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &beta_redb.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    assert_eq!(
        fx.listed_store("alpha"),
        Some(beta_redb.display().to_string())
    );
    let before = fx.snapshot(&[&beta_redb, &beta_fls]);
    let why = refused(fx.call("alpha", &store_req()));
    assert!(why.contains("another project's store"), "{why}");
    assert_eq!(before, fx.snapshot(&[&beta_redb, &beta_fls]));
    assert!(beta_redb.is_file());
}

#[test]
fn the_workspace_store_is_refused_when_named_in_either_form() {
    let fx = Fx::new();
    fx.project("alpha");
    let ws_redb = fx.paths.store_dir.join("fl.redb");
    for target in [fx.paths.workspace_store.clone(), ws_redb.clone()] {
        let text = fx.config().replacen(
            &fx.store_file("alpha").display().to_string(),
            &target.display().to_string(),
            1,
        );
        fs::write(&fx.paths.config_path, text).unwrap();
        let before = fx.snapshot(&[&fx.paths.workspace_store]);
        let why = refused(fx.call("alpha", &store_req()));
        assert!(why.contains("workspace store"), "{why}");
        assert_eq!(before, fx.snapshot(&[&fx.paths.workspace_store]));
        assert!(fx.paths.workspace_store.is_file());
        let text = fx.config().replacen(
            &target.display().to_string(),
            &fx.store_file("alpha").display().to_string(),
            1,
        );
        fs::write(&fx.paths.config_path, text).unwrap();
    }
}

#[test]
fn a_workspace_store_with_another_extension_is_still_refused_at_its_fls() {
    // FerroStore keeps a workspace store named `state.db` (or `fl`, with no extension) at
    // `state.fls` (`fl.fls`); a project whose store is that file is the workspace store.
    for ws_name in ["state.db", "fl"] {
        let mut fx = Fx::new();
        fx.paths.workspace_store = fx.paths.store_dir.join(ws_name);
        let fls = fx.paths.workspace_store.with_extension("fls");
        fs::write(&fls, "x").unwrap();
        let listed = [summary("alpha", &fls)];
        let why = crate::project_delete::check_store("alpha", &fls, &[], &listed, &fx.paths)
            .unwrap_err()
            .to_string();
        assert!(why.contains("is the workspace store"), "{ws_name}: {why}");
        assert!(fls.is_file(), "{ws_name}: nothing is deleted");
    }
}

#[test]
fn a_legacy_redb_beside_the_workspace_store_is_refused_as_the_workspace_store() {
    let fx = Fx::new();
    fx.project("alpha");
    let ws_redb = fx.paths.store_dir.join("fl.redb");
    fx.make_redb(&ws_redb);
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &ws_redb.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    let why = refused(fx.call("alpha", &store_req()));
    assert!(why.contains("workspace store"), "{why}");
    assert!(ws_redb.is_file() && fx.paths.workspace_store.is_file());
}

#[test]
fn a_late_project_sharing_an_explicit_store_protects_both_files() {
    for before_unregister in [true, false] {
        let fx = Fx::new();
        fx.project("alpha");
        let external = fx.base.join("external");
        fs::create_dir(&external).unwrap();
        let store = external.join("alpha.fls");
        let alias = external.join("alpha.redb");
        drop(fl_store::open_store(&store).unwrap());
        fx.make_redb(&alias);
        let config_text = fx.config().replacen(
            &fx.store_file("alpha").display().to_string(),
            &store.display().to_string(),
            1,
        );
        fs::write(&fx.paths.config_path, config_text).unwrap();
        let config = fx.paths.config_path.clone();
        let root = fx.base.join("work/other");
        let shared = alias.clone();
        let late_write = move || {
            let block =
                format!("\n[[project]]\nname = \"other\"\nroot = {root:?}\nstore = {shared:?}\n");
            let existing = fs::read_to_string(&config).unwrap();
            fs::write(config, existing + &block).unwrap();
        };
        let error = if before_unregister {
            hooks::before_unregister(late_write);
            refused(fx.call("alpha", &store_req()))
        } else {
            hooks::after_unregister(late_write);
            let out = fx.call("alpha", &store_req()).unwrap();
            assert!(!out.store_deleted, "{out:?}");
            out.error.unwrap()
        };
        assert!(error.contains("another project's store"), "{error}");
        assert_eq!(
            fx.ws().get_area("alpha").unwrap().is_some(),
            before_unregister
        );
        assert!(store.is_file() && alias.is_file());
        assert!(fx.config().contains("other"));
    }
}

#[test]
fn a_registered_store_outside_the_stores_directory_loses_both_forms() {
    let fx = Fx::new();
    fx.project("alpha");
    let outside = fx.base.join("elsewhere");
    fs::create_dir_all(&outside).unwrap();
    let fls = outside.join("alpha.fls");
    let redb = outside.join("alpha.redb");
    drop(fl_store::open_store(&fls).unwrap());
    fx.make_redb(&redb);
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &redb.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    assert_eq!(fx.listed_store("alpha"), Some(fls.display().to_string()));
    let out = fx.call("alpha", &store_req()).unwrap();
    assert!(out.store_deleted && out.error.is_none(), "{out:?}");
    assert!(!fls.exists() && !redb.exists());
    assert!(
        fx.store_file("alpha").is_file(),
        "the stores' directory file is not alpha's now"
    );
}

fn summary(slug: &str, store: &Path) -> ProjectSummary {
    ProjectSummary {
        slug: slug.into(),
        name: slug.into(),
        parent: None,
        ancestors: vec![],
        kind: crate::project_init::ProjectKind::Project,
        path: None,
        has_git: false,
        purpose: String::new(),
        tracker: None,
        store_path: Some(store.display().to_string()),
        active_agent_count: 0,
    }
}

#[test]
fn check_store_places_both_forms_of_the_registered_store_and_refuses_an_unregistered_one() {
    let fx = Fx::new();
    let outside = fx.base.join("elsewhere");
    fs::create_dir_all(&outside).unwrap();
    let fls = outside.join("alpha.fls");
    let redb = outside.join("alpha.redb");
    fs::write(&fls, "x").unwrap();
    fs::write(&redb, "x").unwrap();

    // Registered by its `.fls` only (the list's form): the `.redb` beside it is its pair.
    let listed = [summary("alpha", &fls)];
    let files = crate::project_delete::check_store("alpha", &fls, &[], &listed, &fx.paths).unwrap();
    assert!(files.contains(&fls) && files.contains(&redb), "{files:?}");
    // Registered by its `.redb` only: the `.fls` is its pair.
    let listed = [summary("alpha", &redb)];
    let files =
        crate::project_delete::check_store("alpha", &redb, &[], &listed, &fx.paths).unwrap();
    assert!(files.contains(&fls) && files.contains(&redb), "{files:?}");
    // Not registered for this project, and outside the stores' directory: refused, in the
    // form given and in the other.
    for given in [&fls, &redb] {
        let why = crate::project_delete::check_store("alpha", given, &[], &[], &fx.paths)
            .unwrap_err()
            .to_string();
        assert!(why.contains("neither in the stores' directory"), "{why}");
    }
    // Registered for another project: refused as that project's, whichever form it names.
    for other in [&fls, &redb] {
        let listed = [summary("beta", other)];
        let why = crate::project_delete::check_store("alpha", &fls, &[], &listed, &fx.paths)
            .unwrap_err()
            .to_string();
        assert!(
            why.contains("neither in the stores' directory") || why.contains("another project"),
            "{why}"
        );
    }
}

#[test]
fn it_refuses_a_directory_holding_the_legacy_alias_of_a_store() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    // A store inside alpha's own directory, configured by its `.redb` alias.
    let fls = root.join("my.fls");
    fs::write(&fls, "x").unwrap();
    let alias = root.join("my.redb");
    let text = fx.config().replacen(
        &fx.store_file("alpha").display().to_string(),
        &alias.display().to_string(),
        1,
    );
    fs::write(&fx.paths.config_path, text).unwrap();
    assert_dir_refused(&fx, "alpha", "store or config file", &[&fls, &root]);
}

// --- a failure in the middle -------------------------------------------------------------------

#[test]
fn a_config_that_cannot_be_written_puts_the_area_back() {
    let fx = Fx::new();
    let root = fx.project("alpha");
    let area = fx.ws().get_area("alpha").unwrap().unwrap();
    let config = fx.config();
    hooks::inject(Fault::WriteConfig);
    let err = fx.call("alpha", &DeleteRequest::default()).unwrap_err();
    assert!(
        matches!(&err, DeleteError::Init(InitError::Failed(m)) if m.contains("could not write the config")),
        "{err:?}"
    );
    let back = fx.ws().get_area("alpha").unwrap().unwrap();
    assert_eq!(back.path, area.path, "the area is back, with its path");
    assert_eq!(fx.config(), config, "the config is as it was");
    assert_eq!(fx.slugs(), ["alpha"], "the project is still registered");
    assert!(root.is_dir());
}

#[test]
fn an_area_that_cannot_be_deleted_after_the_agents_moved_says_so() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    hooks::inject(Fault::DeleteArea);
    let err = fx
        .call(
            "alpha",
            &DeleteRequest {
                reassign_to: Some("beta".into()),
                ..DeleteRequest::default()
            },
        )
        .unwrap_err();
    let DeleteError::Init(InitError::Failed(m)) = &err else {
        panic!("{err:?}");
    };
    assert!(
        m.contains("1 agents were reassigned") && m.contains("the project is still registered"),
        "{m}"
    );
    assert!(fx.slugs().contains(&"alpha".to_string()));
    assert!(fx.config().contains("alpha"));
    let ada = fx.ws().agent_by_name("ada").unwrap().unwrap();
    assert_eq!(ada.project, "beta", "the agent did move");
}

// --- agents -----------------------------------------------------------------------------------

#[test]
fn active_agents_refuse_the_deletion_and_are_named() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Bo", "other", AgentRole::Assistant, &["alpha"]);
    fx.agent("Cy", "other", AgentRole::Assistant, &[]);
    let before = fx.snapshot(&[&fx.store_file("alpha")]);
    match fx.call("ALPHA", &DeleteRequest::default()) {
        Err(DeleteError::ActiveAgents { agents }) => {
            let mut agents = agents;
            agents.sort();
            assert_eq!(agents, ["Ada", "Bo"]);
            assert_eq!(
                DeleteError::active_agents_body(&agents),
                serde_json::json!({
                    "error": "project has active agents",
                    "active_agent_count": 2,
                    "active_agents": ["Ada", "Bo"],
                })
            );
        }
        other => panic!("expected the agents guard, got {other:?}"),
    }
    assert_eq!(before, fx.snapshot(&[&fx.store_file("alpha")]));
    // A retired agent does not count.
    let ada = fx.ws().agent_by_name("ada").unwrap().unwrap();
    fx.ws()
        .retire_agent(&ada.id, At::from_unix_millis(6), "tester")
        .unwrap();
    let bo = fx.ws().agent_by_name("bo").unwrap().unwrap();
    fx.ws()
        .retire_agent(&bo.id, At::from_unix_millis(7), "tester")
        .unwrap();
    fx.call("alpha", &DeleteRequest::default()).unwrap();
}

#[test]
fn sibling_assignment_change_before_project_effect_preserves_the_agent() {
    use fl_core::agent::{RegistryEvent, RegistryEventKind};
    for decommission in [false, true] {
        let fx = Fx::new();
        fx.virtual_group("Source");
        fx.virtual_group("Sibling");
        fx.virtual_group("Destination");
        fx.agent("Ada", "source", AgentRole::Assistant, &[]);
        hooks::before_membership_effects(|store| {
            let mut ada = store.agent_by_name("ada").unwrap().unwrap();
            let at = At::from_unix_millis(30);
            ada.project = "sibling".into();
            ada.updated_at = at.clone();
            let events = [RegistryEvent {
                event_id: fl_core::ids::seq_iri(9),
                at,
                by: "sync-fixture".into(),
                kind: RegistryEventKind::AgentUpsert(ada),
            }];
            // Inject an already committed competing assignment between the snapshots.
            store.import_registry_events(&events).unwrap();
        });
        let error = fx
            .call(
                "source",
                &DeleteRequest {
                    reassign_to: (!decommission).then(|| "destination".into()),
                    decommission_agents: decommission,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(
            matches!(error, DeleteError::Init(InitError::Conflict(_))),
            "{error}"
        );
        assert!(error.to_string().contains("changed before"), "{error}");
        let store = fx.ws();
        let ada = store.agent_by_name("ada").unwrap().unwrap();
        assert_eq!(ada.project, "sibling");
        assert_eq!(ada.status, AgentStatus::Active);
        assert!(store.get_area("source").unwrap().is_some());
    }
}

#[test]
fn a_catalog_project_rebound_or_populated_after_selection_survives_deletion() {
    use fl_core::store::Tracker;
    for rename in [false, true] {
        let fx = Fx::new();
        let project = fx.ws().add_project("/work/notes").unwrap();
        let workspace = fx.paths.workspace_store.clone();
        let selected = project.clone();
        hooks::before_unregister(move || {
            let store = fl_store::open_store(&workspace).unwrap();
            if rename {
                store.set_project_root(&selected, "/work/sibling").unwrap();
            } else {
                store.add_record(&selected, "new record").unwrap();
            }
        });
        let error = fx.call("notes", &DeleteRequest::default()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(if rename { "changed" } else { "records" }),
            "{error}"
        );
        let store = fx.ws();
        let kept = store.get_project(&project).unwrap().unwrap();
        assert_eq!(
            kept.root,
            if rename {
                "/work/sibling"
            } else {
                "/work/notes"
            }
        );
        assert_eq!(
            store.list_records(&project).unwrap().len(),
            usize::from(!rename)
        );
    }
}

#[test]
fn an_ordinary_import_after_membership_selection_cannot_trigger_legacy_member_effects() {
    use fl_core::agent::{RegistryEvent, RegistryEventKind};

    let fx = Fx::new();
    fx.virtual_group("Team Journal");
    fx.virtual_group("Elsewhere");
    fx.agent("Ada", "team-journal", AgentRole::Assistant, &[]);
    let at = At::from_unix_millis(10);
    {
        let store = fx.ws();
        let mut ada = store.agent_by_name("ada").unwrap().unwrap();
        ada.extra_areas = vec![" TEAM Journal ".into()];
        store
            .import_registry_events(&[RegistryEvent {
                event_id: fl_core::ids::seq_iri(1),
                at: at.clone(),
                by: "legacy-fixture".into(),
                kind: RegistryEventKind::AgentUpsert(ada),
            }])
            .unwrap();
    }
    hooks::before_membership_effects(|store| {
        let at = At::from_unix_millis(20);
        let imported = store
            .import_ordinary_registry_events(&[RegistryEvent {
                event_id: fl_core::ids::seq_iri(2),
                at: at.clone(),
                by: "ordinary-import".into(),
                kind: RegistryEventKind::AreaUpsert(AreaRecord {
                    area_key: "another-journal".into(),
                    name: "team journal".into(),
                    path: None,
                    parent: None,
                    purpose: "Ordinary flat area".into(),
                    updated_at: at,
                    by: "ordinary-import".into(),
                }),
            }])
            .unwrap();
        assert!(imported.deferred_event_ids.is_empty());
    });
    let req = DeleteRequest {
        reassign_to: Some("elsewhere".into()),
        ..DeleteRequest::default()
    };
    let err = fx.call("team-journal", &req).unwrap_err();
    assert!(
        matches!(err, DeleteError::Init(InitError::Conflict(_))),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("Reassign it to an exact area slug")
    );
    {
        let store = fx.ws();
        assert!(store.get_area("another-journal").unwrap().is_some());
        assert!(store.get_area("team-journal").unwrap().is_some());
        let ada = store.agent_by_name("ada").unwrap().unwrap();
        assert_eq!(ada.project, "team-journal");
        assert_eq!(ada.extra_areas, [" TEAM Journal "]);
        assert_eq!(ada.status, AgentStatus::Active);
        store
            .register_agent(RegisterAgentArgs {
                display_name: "Ada".into(),
                email: None,
                project: "team-journal".into(),
                role: AgentRole::Assistant,
                extra_areas: vec!["another-journal".into()],
                create_area: false,
                replace: true,
                at,
                by: "tester".into(),
            })
            .unwrap();
    }
    assert_eq!(fx.call("team-journal", &req).unwrap().reassigned_agents, 1);
    let ada = fx.ws().agent_by_name("ada").unwrap().unwrap();
    assert_eq!(ada.project, "elsewhere");
    assert_eq!(ada.extra_areas, ["another-journal"]);
}

#[test]
fn reassign_moves_the_agents_and_the_target_counts_them() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    fx.virtual_group("Council");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Bo", "beta", AgentRole::Assistant, &["alpha"]);
    fx.agent("Cy", "alpha", AgentRole::Assistant, &["beta", "gamma"]);

    let out = fx
        .call(
            "alpha",
            &DeleteRequest {
                reassign_to: Some("beta".into()),
                ..DeleteRequest::default()
            },
        )
        .unwrap();
    assert_eq!((out.reassigned_agents, out.decommissioned_agents), (3, 0));
    let ws = fx.ws();
    let get = |n: &str| ws.agent_by_name(n).unwrap().unwrap();
    let ada = get("ada");
    assert_eq!(
        (ada.project.as_str(), ada.status),
        ("beta", AgentStatus::Active)
    );
    assert!(
        get("bo").extra_areas.is_empty(),
        "beta is already bo's project"
    );
    let cy = get("cy");
    assert_eq!(cy.project, "beta");
    assert_eq!(cy.extra_areas, ["gamma"]);
    let beta = fx.list().into_iter().find(|p| p.slug == "beta").unwrap();
    assert_eq!(beta.active_agent_count, 3);
    assert!(!fx.slugs().contains(&"alpha".to_string()));

    // A virtual group is a target too.
    fx.project("delta");
    fx.agent("Di", "delta", AgentRole::Assistant, &[]);
    fx.call(
        "delta",
        &DeleteRequest {
            reassign_to: Some("council".into()),
            ..DeleteRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        fx.ws().agent_by_name("di").unwrap().unwrap().project,
        "council"
    );
}

#[test]
fn reassign_refuses_an_unknown_or_same_target_and_a_second_lead() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Lea", "alpha", AgentRole::Lead, &[]);
    fx.agent("Lou", "beta", AgentRole::Lead, &[]);
    let before = fx.snapshot(&[&fx.store_file("alpha")]);
    let reassign = |t: &str| DeleteRequest {
        reassign_to: Some(t.into()),
        ..DeleteRequest::default()
    };
    assert!(matches!(
        fx.call("alpha", &reassign("nosuch")),
        Err(DeleteError::Init(InitError::NotFound(_)))
    ));
    assert!(matches!(
        fx.call("alpha", &reassign("alpha")),
        Err(DeleteError::Init(InitError::Invalid(_)))
    ));
    assert!(matches!(
        fx.call("alpha", &reassign("beta")),
        Err(DeleteError::Init(InitError::Conflict(m))) if m.contains("already leads")
    ));
    assert_eq!(before, fx.snapshot(&[&fx.store_file("alpha")]));
}

#[test]
fn reassign_and_decommission_together_are_refused() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    let before = fx.snapshot(&[]);
    let why = refused(fx.call(
        "alpha",
        &DeleteRequest {
            reassign_to: Some("beta".into()),
            decommission_agents: true,
            ..DeleteRequest::default()
        },
    ));
    assert!(why.contains("exclude each other"), "{why}");
    assert_eq!(before, fx.snapshot(&[]));
}

#[test]
fn round_one_protocol_project_delete_refuses_before_any_agent_teardown() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Zoe", "alpha", AgentRole::Assistant, &[]);
    lifecycle::save_unknown_protocol_test_row(
        &fx.ws(),
        "hosted-session-custom-vendor-zoe",
        serde_json::json!({"session_id":"custom-vendor:zoe", "status":"running"}),
    );
    let before = fx.snapshot(&[]);
    let error = fx
        .call(
            "alpha",
            &DeleteRequest {
                decommission_agents: true,
                ..DeleteRequest::default()
            },
        )
        .unwrap_err();
    let DeleteError::Init(error @ InitError::ProtocolConflict { .. }) = error else {
        panic!("expected protocol conflict, got {error:?}");
    };
    let response = crate::projects_api::init_error_response(&error);
    assert_eq!(response.status, 409);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["code"],
        "unknown_session_protocol"
    );
    assert_eq!(fx.snapshot(&[]), before);
}

#[test]
fn round_one_protocol_project_delete_checks_all_saved_routes_before_teardown() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Zoe", "alpha", AgentRole::Assistant, &[]);
    let path = fx.home.join(".cache/agent-bus/routes.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let bytes = serde_json::to_vec(&serde_json::json!({"entries": {
        "zoe": {
            "persona": "zoe",
            "route": {
                "kind": "codex",
                "thread_id": "fixture-quarantined-thread",
                "session_protocol": "future_v2",
            },
            "updated_at": fl_exec::stamp::now(),
        }
    }}))
    .unwrap();
    fs::write(&path, &bytes).unwrap();

    let before = fx.snapshot(&[]);
    let error = fx
        .call(
            "alpha",
            &DeleteRequest {
                decommission_agents: true,
                ..DeleteRequest::default()
            },
        )
        .unwrap_err();
    let DeleteError::Init(error @ InitError::ProtocolConflict { .. }) = error else {
        panic!("expected protocol conflict, got {error:?}");
    };
    let response = crate::projects_api::init_error_response(&error);
    assert_eq!(response.status, 409);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["code"],
        "unknown_session_protocol"
    );
    assert_eq!(fx.snapshot(&[]), before);
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn decommission_retires_the_agents_and_unregisters() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    fx.agent("Bo", "other", AgentRole::Assistant, &["alpha"]);
    fx.agent("Cy", "other", AgentRole::Assistant, &[]);
    let out = fx
        .call(
            "alpha",
            &DeleteRequest {
                decommission_agents: true,
                ..DeleteRequest::default()
            },
        )
        .unwrap();
    assert_eq!((out.reassigned_agents, out.decommissioned_agents), (0, 2));
    let ws = fx.ws();
    for (name, status) in [
        ("ada", AgentStatus::Retired),
        ("bo", AgentStatus::Retired),
        ("cy", AgentStatus::Active),
    ] {
        assert_eq!(
            ws.agent_by_name(name).unwrap().unwrap().status,
            status,
            "{name}"
        );
    }
    // `other` is a virtual group Bo and Cy made; alpha is gone.
    assert_eq!(fx.slugs(), ["other"]);
}

#[test]
fn nothing_is_deleted_when_the_agents_are_moved_but_the_directory_is_refused() {
    // The refusal happens in the validation step, before any agent moves.
    let fx = Fx::new();
    fx.hand_registered("homeish", &fx.home);
    fx.project("beta");
    fx.agent("Ada", "homeish", AgentRole::Assistant, &[]);
    let before = fx.snapshot(&[&fx.home]);
    let why = refused(fx.call(
        "homeish",
        &DeleteRequest {
            reassign_to: Some("beta".into()),
            delete_dir: true,
            ..DeleteRequest::default()
        },
    ));
    assert!(why.contains("home directory"), "{why}");
    assert_eq!(before, fx.snapshot(&[&fx.home]));
}

// --- the runtime directory of a virtual scope -------------------------------------------------

fn request(project: &str, cwd: Option<&str>) -> SpinUpRequest {
    SpinUpRequest {
        persona: "ada".into(),
        project: project.into(),
        role: "assistant".into(),
        vendor: "claude".into(),
        cwd: cwd.map(str::to_string),
        ..SpinUpRequest::default()
    }
}

#[test]
fn a_virtual_scope_defaults_to_the_workspace_root_and_a_directory_project_is_unchanged() {
    let fx = Fx::new();
    fx.virtual_group("Council");
    let dir_root = fx.project("alpha");
    let ws = fx.ws();
    let root = &fx.ws_root;

    let virt = request("council", None).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(virt.cwd.as_deref(), Some(root.to_str().unwrap()));
    // A name no area has yet: spin-up makes it as a virtual area.
    let fresh = request("brand-new", None).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(fresh.cwd.as_deref(), Some(root.to_str().unwrap()));
    // A virtual scope named like a directory under the workspace root starts in that directory.
    std::fs::create_dir_all(root.join("Studio")).unwrap();
    fx.virtual_group("studio");
    let named = request("studio", None).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(
        named.cwd.as_deref(),
        Some(root.join("Studio").to_str().unwrap())
    );
    // A directory-backed project: no default, and its path is not used.
    let dir = request("alpha", None).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(dir.cwd, None);
    let _ = dir_root;
    // An explicit cwd always wins.
    let explicit =
        request("council", Some("/somewhere")).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(explicit.cwd.as_deref(), Some("/somewhere"));
    let explicit_dir =
        request("alpha", Some("/elsewhere")).with_default_cwd_for_home(&ws, root, Some(&fx.home));
    assert_eq!(explicit_dir.cwd.as_deref(), Some("/elsewhere"));
    // A root that is not a directory on this host is not used.
    let missing = fx.base.join("no-such-dir");
    assert_eq!(
        request("council", None)
            .with_default_cwd_for_home(&ws, &missing, Some(&fx.home))
            .cwd,
        None
    );
}

#[test]
fn an_agent_spun_up_in_a_virtual_group_runs_in_the_workspace_root() {
    let fx = Fx::new();
    fx.virtual_group("Council");
    let ws = fx.ws();
    let env = LifecycleEnv::new(Some(&fx.home));
    let req = request("council", None).with_default_cwd_for_home(&ws, &fx.ws_root, Some(&fx.home));
    lifecycle::spin_up(&ws, &env, &req, "tester", lifecycle::Caller::Owner).unwrap();
    let record = lifecycle::find_hosted_session(&ws, &["claude:ada"])
        .unwrap()
        .unwrap();
    assert_eq!(record.cwd.as_deref(), fx.ws_root.to_str());
    let ada = ws.agent_by_name("ada").unwrap().unwrap();
    assert_eq!(ada.project, "council");
    assert_eq!(
        fx.list()
            .iter()
            .find(|p| p.slug == "council")
            .unwrap()
            .active_agent_count,
        1
    );
}

#[test]
fn decommission_delete_conflicts_before_effects_and_refuses_new_unfenced_persona() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    let before = fx.snapshot(&[]);
    let env = LifecycleEnv::new(Some(&fx.home));
    lifecycle::with_lifecycle_fence(&env, "ada", "fixture-holder", |_| {
        let error = fx
            .call(
                "alpha",
                &DeleteRequest {
                    decommission_agents: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(error, DeleteError::Init(InitError::Conflict(_))));
        Ok(())
    })
    .unwrap();
    assert_eq!(fx.snapshot(&[]), before);
    {
        let _config = crate::project_config_lock::acquire(&fx.paths.config_path, true).unwrap();
        let error = fx
            .call(
                "alpha",
                &DeleteRequest {
                    decommission_agents: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(error, DeleteError::Init(InitError::Conflict(_))));
    }
    assert_eq!(fx.snapshot(&[]), before);
    let ctx = DeleteContext {
        paths: &fx.paths,
        stores: &[],
        home: Some(&fx.home),
        workspace_roots: std::slice::from_ref(&fx.ws_root),
        lifecycle: &env,
    };
    let mut opens = 0;
    let error = delete_project_in(
        "alpha",
        &DeleteRequest {
            decommission_agents: true,
            ..Default::default()
        },
        "tester",
        &ctx,
        Some(fx.home.clone()),
        || {
            opens += 1;
            if opens == 2 {
                fx.agent("Bo", "alpha", AgentRole::Assistant, &[]);
            }
            fx.open_ws()
        },
        |_| panic!("refused deletion cleared a queue"),
    )
    .unwrap_err();
    assert_eq!(opens, 2, "must reach target revalidation after ownership");
    assert!(
        matches!(&error, DeleteError::Init(InitError::Conflict(reason))
            if reason == "project's active agents changed during lifecycle selection; retry"),
        "{error:?}"
    );
    assert!(fx.slugs().contains(&"alpha".to_string()));
    let store = fx.ws();
    for name in ["ada", "bo"] {
        assert_eq!(
            store.agent_by_name(name).unwrap().unwrap().status,
            AgentStatus::Active
        );
    }
}

#[test]
fn lead_review_reassign_delete_fences_source_and_refuses_new_persona() {
    let fx = Fx::new();
    fx.project("alpha");
    fx.project("beta");
    fx.agent("Ada", "alpha", AgentRole::Assistant, &[]);
    let before = fx.snapshot(&[]);
    let env = LifecycleEnv::new(Some(&fx.home));
    let request = DeleteRequest {
        reassign_to: Some("beta".into()),
        ..Default::default()
    };
    lifecycle::with_lifecycle_fence(&env, "ada", "cli-restart", |_| {
        assert!(matches!(
            fx.call("alpha", &request),
            Err(DeleteError::Init(InitError::Conflict(_)))
        ));
        Ok(())
    })
    .unwrap();
    assert_eq!(fx.snapshot(&[]), before);
    let ctx = DeleteContext {
        paths: &fx.paths,
        stores: &[],
        home: Some(&fx.home),
        workspace_roots: std::slice::from_ref(&fx.ws_root),
        lifecycle: &env,
    };
    let mut opens = 0;
    let result = delete_project_in(
        "alpha",
        &request,
        "tester",
        &ctx,
        Some(fx.home.clone()),
        || {
            opens += 1;
            if opens == 2 {
                fx.agent("Bo", "alpha", AgentRole::Assistant, &[]);
            }
            fx.open_ws()
        },
        |_| panic!("refusal cleared queue"),
    );
    assert!(matches!(
        result,
        Err(DeleteError::Init(InitError::Conflict(_)))
    ));
    for name in ["ada", "bo"] {
        assert_eq!(
            fx.ws().agent_by_name(name).unwrap().unwrap().project,
            "alpha"
        );
    }
    assert!(fx.slugs().contains(&"alpha".to_string()));
}
