//! Deleting a project: what `fl project delete` and `DELETE /api/v1/projects/:slug` run.
//!
//! The order is fixed: validate everything (the agents, the reassignment target, the safety of
//! the directory and the store files), then reassign or decommission the active agents, then
//! unregister (the `[[project]]` block and the area), then delete the store files, then delete
//! the directory. A refusal in the first step changes nothing. The last two steps never undo
//! the unregistration: a failure there is reported in the outcome (`error`, with the flag that
//! did not happen left `false`).
//!
//! By default nothing on disk is deleted: only the config block, the area and the workspace
//! store's own row for the project go. A project's store file is still in the Hub's data
//! directory then, and the Hub lists a project from a store file there, so the Hub keeps
//! listing the slug (with no path) until `delete_store` removes the file as well.
//!
//! Filesystem checks run at preflight, before unregistration, and immediately before removal.
//! FerroLoop's config and topology writers share cross-process guards. A process bypassing
//! those guards can race the last check and removal by editing config or renaming a path.
//! `fl` does not hold a handle to the directory, so a workspace where another process can
//! swap a directory ancestor for a symlink during removal is unsafe for this flow.

use std::ops::Deref;
use std::path::{Component, Path, PathBuf};

use fl_core::agent::{
    AgentRecord, AgentRole, AreaRecord, ProjectAssignmentMatcher, ProjectAssignments,
    RegisterAgentArgs,
};
use fl_core::store::{AgentRegistry, Catalog, StoreError, check_project_removable};
use fl_store::AnyStore;
use fl_store::director::{DirectorEditError, ProjectAreaEdit};
use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::lifecycle::{self, LifecycleEnv, SessionTarget};
use crate::project_config_edit::{ConfigMutation, ConfigSnapshot};
use crate::project_config_lock;
use crate::project_init::{
    ConfigEntry, InitError, InitPaths, ProjectKind, checked_slug, config_entries, conflict,
    default_purpose, failed, invalid, recover_project_configuration, same_root,
};
use crate::project_list::{
    ExternalBindings, ProjectSummary, StoreHint, held_slug, list_projects_from_entries,
};

/// The extension of a FerroStore file.
const FLS: &str = "fls";

/// The fewest path components a directory that is deleted may have (`/a/b/c` has three).
pub const MIN_DELETE_DEPTH: usize = 3;

/// What to delete besides the registration. Every field defaults, so `{}` is a request.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeleteRequest {
    /// Move the project's active agents to this project (it must exist and differ).
    pub reassign_to: Option<String>,
    /// Retire the project's active agents (tear their sessions down).
    pub decommission_agents: bool,
    /// Also delete the project's store file and its `.sock` and `.migrate.lock` siblings.
    pub delete_store: bool,
    /// Also delete the project's directory, after strict safety checks.
    pub delete_dir: bool,
}

/// What a deletion did. `error` is present only when the store files or the directory could not
/// be deleted after the project was unregistered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeleteOutcome {
    pub deleted: String,
    pub reassigned_agents: usize,
    pub decommissioned_agents: usize,
    pub store_deleted: bool,
    pub dir_deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DeleteOutcome {
    fn record_error(&mut self, error: String) {
        self.error = Some(match self.error.take() {
            Some(previous) => format!("{previous}; {error}"),
            None => error,
        });
    }
}

/// Why a deletion was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    #[error(transparent)]
    Init(#[from] InitError),
    /// Active agents are assigned to the project and the request says nothing about them.
    #[error("project has active agents")]
    ActiveAgents { agents: Vec<String> },
}

impl DeleteError {
    /// The `409` body for active agents: `{"error", "active_agent_count", "active_agents"}`.
    pub fn active_agents_body(agents: &[String]) -> serde_json::Value {
        serde_json::json!({
            "error": "project has active agents",
            "active_agent_count": agents.len(),
            "active_agents": agents,
        })
    }
}

/// The places and process facts a deletion checks a directory against.
pub struct DeleteContext<'a> {
    pub paths: &'a InitPaths,
    /// Per-project store files the caller knows of beyond the config (the Hub's data directory).
    pub stores: &'a [StoreHint],
    /// The home directory of whoever runs this (the Hub's home, or `$HOME`). `$HOME` of the
    /// process is checked too.
    pub home: Option<&'a Path>,
    /// Every workspace root known (see [`locate_workspace_roots`]); none of them may be inside
    /// the directory that is deleted. With none known (and none above the directory), the
    /// directory is not deleted: the check cannot tell whether it holds the workspace.
    pub workspace_roots: &'a [PathBuf],
    pub lifecycle: &'a LifecycleEnv<'a>,
}

/// `path` with its longest existing prefix resolved through links and the rest appended as
/// written, so a location that does not exist yet still compares with one that does.
fn resolve_loose(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(real) = cur.canonicalize() {
            let mut out = real;
            out.extend(tail.iter().rev());
            return out;
        }
        match cur.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                cur.pop();
            }
            None => return path.to_path_buf(),
        }
    }
}

/// Under test, nothing outside a directory made inside the system temporary directory is ever
/// deleted, whatever the checks above say: a test of a refusal that fails must not take a real
/// directory with it.
#[cfg(test)]
fn assert_deletable_in_test(path: &Path) {
    let tmp = std::env::temp_dir().canonicalize().unwrap();
    let real = resolve_loose(path);
    assert!(
        real != tmp && real.starts_with(&tmp),
        "a test would delete {}, outside the temporary directory",
        real.display()
    );
}

/// How far below the home directory [`locate_workspace_roots`] looks for a workspace.
const HOME_SCAN_DEPTH: usize = 2;
/// The most entries of one directory [`locate_workspace_roots`] reads.
const HOME_SCAN_ENTRIES: usize = 400;

/// The workspace roots near the places a deletion runs from, for [`DeleteContext`]:
///
/// - the first root at or above each of `starts` (the current directory, the Hub's repository),
/// - for each of `homes`: the first root at or above it, and every root up to two levels below
///   it (a workspace kept in `~/Projects/<name>`; hidden directories and links are not
///   entered),
/// - the first root at or above the directory of `exe` (the running `fl`).
///
/// Canonical, without duplicates. Empty when there is none anywhere: then no directory is
/// deleted, because nothing says where the workspace is.
pub fn locate_workspace_roots(
    starts: &[&Path],
    homes: &[&Path],
    exe: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut add = |root: PathBuf| {
        let root = resolve_loose(&root);
        if !found.contains(&root) {
            found.push(root);
        }
    };
    for start in starts {
        if let Some(root) = fl_core::find_workspace_root(start) {
            add(root);
        }
    }
    if let Some(exe) = exe.and_then(Path::parent)
        && let Some(root) = fl_core::find_workspace_root(exe)
    {
        add(root);
    }
    for home in homes.iter().filter(|h| !h.as_os_str().is_empty()) {
        if let Some(root) = fl_core::find_workspace_root(home) {
            add(root);
        }
        let mut level = vec![home.to_path_buf()];
        for _ in 0..HOME_SCAN_DEPTH {
            let mut next = Vec::new();
            for dir in &level {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.take(HOME_SCAN_ENTRIES).flatten() {
                    let hidden = entry.file_name().to_string_lossy().starts_with('.');
                    if hidden || !entry.file_type().is_ok_and(|t| t.is_dir()) {
                        continue;
                    }
                    let path = entry.path();
                    if fl_core::is_workspace_root(&path) {
                        add(path.clone());
                    }
                    next.push(path);
                }
            }
            level = next;
        }
    }
    found
}

/// The home directories a directory is checked against: the caller's, and `$HOME`. An error
/// when neither is known: the check that a directory is not the home directory or above it
/// cannot run then, so the directory is not deleted.
pub(crate) fn home_dirs(
    ctx_home: Option<&Path>,
    env_home: Option<PathBuf>,
) -> Result<Vec<PathBuf>, String> {
    let homes: Vec<PathBuf> = [ctx_home.map(Path::to_path_buf), env_home]
        .into_iter()
        .flatten()
        .filter(|h| !h.as_os_str().is_empty())
        .collect();
    if homes.is_empty() {
        return Err(
            "the home directory is unknown ($HOME is not set and none was given), so it cannot be checked that the directory is not the home directory or above it"
                .into(),
        );
    }
    Ok(homes)
}

fn depth(path: &Path) -> usize {
    path.components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count()
}

#[derive(Clone)]
struct DirCheck<'a> {
    slug: &'a str,
    current: &'a ProjectSummary,
    area: Option<&'a AreaRecord>,
    entries: &'a [ConfigEntry],
    listed: &'a [ProjectSummary],
    held: &'a [fl_core::model::Project],
    ctx: &'a DeleteContext<'a>,
    /// `$HOME` of this process.
    env_home: Option<PathBuf>,
}

impl DirCheck<'_> {
    fn validate_current(&self, bindings: &CurrentBindings) -> Result<PathBuf, InitError> {
        DirCheck {
            area: bindings.area.as_ref(),
            entries: &bindings.entries,
            listed: &bindings.listed,
            held: &bindings.held,
            ..self.clone()
        }
        .validate()
    }

    /// The canonical directory to delete, or why it is not safe to. Reads only.
    fn validate(&self) -> Result<PathBuf, InitError> {
        let slug = self.slug;
        let refuse = |why: String| {
            invalid(format!(
                "refusing to delete the directory of `{slug}`: {why}. Nothing was changed"
            ))
        };
        let registered = self.current.path.as_deref().unwrap_or("");
        if registered.trim().is_empty() {
            return Err(refuse("the project has no registered directory".into()));
        }
        let raw = Path::new(registered);
        if !raw.is_absolute() {
            return Err(refuse(format!(
                "the registered path `{registered}` is not absolute"
            )));
        }
        if raw.components().any(|c| c == Component::ParentDir) {
            return Err(refuse(format!(
                "the registered path `{registered}` has a `..` component"
            )));
        }
        // A symbolic link is not followed: it could point anywhere.
        let meta = std::fs::symlink_metadata(raw)
            .map_err(|e| refuse(format!("`{registered}` cannot be read: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(refuse(format!("`{registered}` is a symbolic link")));
        }
        if !meta.is_dir() {
            return Err(refuse(format!("`{registered}` is not a directory")));
        }
        let canon = raw
            .canonicalize()
            .map_err(|e| refuse(format!("`{registered}` cannot be resolved: {e}")))?;
        if canon.as_os_str().is_empty() || canon == Path::new("/") {
            return Err(refuse("it is the filesystem root".into()));
        }
        // What was registered is what is deleted: a path with a link in it (or a `.`/`..`
        // that moves it) would name one directory in the registration and delete another.
        if canon != raw {
            return Err(refuse(format!(
                "the registered path `{registered}` is not its own canonical path `{}` (a symbolic link in it, or a `.` or `..` component)",
                canon.display()
            )));
        }
        if depth(&canon) < MIN_DELETE_DEPTH {
            return Err(refuse(format!(
                "`{}` is shallower than {MIN_DELETE_DEPTH} path components",
                canon.display()
            )));
        }

        // Every record of where this project lives must name this directory.
        let agrees = |other: &str| same_root(other, &canon);
        if let Some(path) = self.area.and_then(|a| a.path.as_deref())
            && !agrees(path)
        {
            return Err(refuse(format!(
                "the area records `{path}` but the project is registered at `{registered}`; the \
                 path no longer matches its registration"
            )));
        }
        for e in self
            .entries
            .iter()
            .filter(|e| e.slug().as_deref() == Some(slug))
        {
            if !agrees(&e.root) {
                return Err(refuse(format!(
                    "the config registers `{}` but the project resolves to `{registered}`",
                    e.root
                )));
            }
        }
        for p in self
            .held
            .iter()
            .filter(|p| held_slug(&p.root).as_deref() == Some(slug))
        {
            if !agrees(&p.root) {
                return Err(refuse(format!(
                    "the workspace store holds `{}` for this project, not `{registered}`",
                    p.root
                )));
            }
        }

        // Not the home directory or one above it. With no home known the check cannot run.
        for home in home_dirs(self.ctx.home, self.env_home.clone()).map_err(refuse)? {
            if resolve_loose(&home).starts_with(&canon) {
                return Err(refuse(format!(
                    "it is the home directory `{}` or contains it",
                    home.display()
                )));
            }
        }
        // Not a workspace root, not one above a workspace root. The directory itself is looked
        // at first: its own markers do not depend on where the caller stands.
        if fl_core::is_workspace_root(&canon) {
            return Err(refuse(
                "it is a workspace root (it holds `.agents/memory` or `Notes`)".into(),
            ));
        }
        for root in self.ctx.workspace_roots {
            let root = resolve_loose(root);
            if root.starts_with(&canon) {
                return Err(refuse(format!(
                    "it is the workspace root `{}` or contains it",
                    root.display()
                )));
            }
        }
        // With no workspace root known anywhere, nothing says whether the directory holds the
        // workspace: fail closed.
        if self.ctx.workspace_roots.is_empty() && fl_core::find_workspace_root(&canon).is_none() {
            return Err(refuse(
                "no workspace root could be found (no `.agents/memory` or `Notes` directory at \
                 or above the current directory, at or above or just below the home directory, \
                 or at or above the `fl` executable), so it cannot be told whether the \
                 directory holds the workspace"
                    .into(),
            ));
        }
        // Not holding another registered project.
        let others = self
            .entries
            .iter()
            .filter(|e| e.slug().as_deref() != Some(slug))
            .map(|e| e.root.clone())
            .chain(
                self.listed
                    .iter()
                    .filter(|p| p.slug != slug)
                    .filter_map(|p| p.path.clone()),
            )
            .chain(
                self.held
                    .iter()
                    .filter(|p| held_slug(&p.root).as_deref() != Some(slug))
                    .map(|p| p.root.clone()),
            );
        for other in others {
            let other = Path::new(&other);
            if other.starts_with(&canon) || resolve_loose(other).starts_with(&canon) {
                return Err(refuse(format!(
                    "it contains another registered project, `{}`",
                    other.display()
                )));
            }
        }
        // Not holding, or held by, a store or config location.
        let paths = self.ctx.paths;
        let dirs = [
            Some(paths.store_dir.clone()),
            paths.config_path.parent().map(Path::to_path_buf),
        ];
        for dir in dirs.into_iter().flatten() {
            let dir = resolve_loose(&dir);
            if dir.starts_with(&canon) || canon.starts_with(&dir) {
                return Err(refuse(format!(
                    "it contains or lies inside the store or config directory `{}`",
                    dir.display()
                )));
            }
        }
        let files = std::iter::once(paths.workspace_store.clone())
            .chain(std::iter::once(paths.config_path.clone()))
            .chain(
                self.entries
                    .iter()
                    .filter_map(|e| e.store.as_deref().map(PathBuf::from)),
            )
            .chain(
                self.listed
                    .iter()
                    .filter_map(|p| p.store_path.as_deref().map(PathBuf::from)),
            )
            .chain(self.ctx.stores.iter().filter_map(|(_, f)| f.clone()))
            // A store is deleted with its pair, so a directory holding either name of one
            // holds the store.
            .flat_map(|f| {
                let mut forms = vec![f.clone()];
                forms.extend(both_forms(&f));
                forms
            });
        for file in files {
            if resolve_loose(&file).starts_with(&canon) {
                return Err(refuse(format!(
                    "it contains the store or config file `{}`",
                    file.display()
                )));
            }
        }
        Ok(canon)
    }
}

/// Both names of the store `path` names: the legacy `.redb` and the FerroStore `.fls`. A path
/// with any other extension is one name (an unlisted `x.txt` has no pair).
fn both_forms(path: &Path) -> Vec<PathBuf> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("redb" | FLS) => vec![path.with_extension("redb"), path.with_extension(FLS)],
        _ => vec![path.to_path_buf()],
    }
}

/// The store files to delete: the whole logical store, whichever name the project gives it. The
/// file as given comes first, then the `.redb` and the `.fls` of the same stem (a migration
/// leaves the `.redb` beside the `.fls`), with the `.sock` and `.migrate.lock` siblings of an
/// `.fls`. Only what exists.
fn store_files(store: &Path) -> Vec<PathBuf> {
    let mut main = vec![store.to_path_buf()];
    for form in both_forms(store) {
        if !main.contains(&form) {
            main.push(form);
        }
    }
    let mut out = Vec::new();
    for file in main {
        let is_fls = file.extension().and_then(|e| e.to_str()) == Some(FLS);
        let exists = std::fs::symlink_metadata(&file).is_ok();
        if exists {
            out.push(file.clone());
        }
        if is_fls {
            for sibling in [
                fl_store::default_socket_path_for_store(&file),
                fl_store::MigrationLock::path_for(&file),
            ] {
                if std::fs::symlink_metadata(&sibling).is_ok() {
                    out.push(sibling);
                }
            }
        }
    }
    out
}

fn registered_stores(
    slug: &str,
    entries: &[ConfigEntry],
    listed: &[ProjectSummary],
) -> Vec<PathBuf> {
    entries
        .iter()
        .filter(|e| e.slug().as_deref() == Some(slug))
        .filter_map(|e| e.store.as_deref().map(PathBuf::from))
        .chain(
            listed
                .iter()
                .filter(|p| p.slug == slug)
                .filter_map(|p| p.store_path.as_deref().map(PathBuf::from)),
        )
        .flat_map(|p| both_forms(&resolve_loose(&p)))
        .collect()
}

struct StoreRemoval {
    path: PathBuf,
    parent: PathBuf,
    registered_here: Vec<PathBuf>,
}

impl StoreRemoval {
    fn plan(path: PathBuf, slug: &str, entries: &[ConfigEntry], listed: &[ProjectSummary]) -> Self {
        Self {
            parent: store_parent(&path),
            path,
            registered_here: registered_stores(slug, entries, listed),
        }
    }

    fn validate(
        &self,
        slug: &str,
        entries: &[ConfigEntry],
        listed: &[ProjectSummary],
        paths: &InitPaths,
    ) -> Result<Vec<PathBuf>, InitError> {
        if store_parent(&self.path) != self.parent {
            return Err(conflict(format!(
                "the parent directory of {} changed after preflight",
                self.path.display()
            )));
        }
        check_store_files(
            slug,
            &self.path,
            &self.registered_here,
            entries,
            listed,
            paths,
        )
    }
}

fn store_parent(path: &Path) -> PathBuf {
    resolve_loose(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )
}

/// Refuses a store that is not this project's alone: one that is not a store file by its name
/// (`.fls`, or the older `.redb`), the workspace store, another project's store, a link or a
/// directory; and one that is neither in the stores' directory nor the store this project
/// itself registered before unregistration removed its binding.
fn check_store_files(
    slug: &str,
    store: &Path,
    registered_here: &[PathBuf],
    entries: &[ConfigEntry],
    listed: &[ProjectSummary],
    paths: &InitPaths,
) -> Result<Vec<PathBuf>, InitError> {
    let refuse = |why: String| {
        invalid(format!(
            "refusing to delete the store of `{slug}`: {why}. Nothing was changed"
        ))
    };
    let extension = store.extension().and_then(|e| e.to_str());
    if !matches!(extension, Some(FLS | "redb")) {
        return Err(refuse(format!(
            "`{}` is not named like a store file (`.fls`)",
            store.display()
        )));
    }
    let store_dir = resolve_loose(&paths.store_dir);
    let files = store_files(store);
    let ws = resolve_loose(&paths.workspace_store);
    // The workspace store as named, its `.fls` (where FerroStore keeps a store whose name has
    // another extension or none, `state.db` -> `state.fls`), and both forms of a store name.
    let mut ws_main: Vec<PathBuf> = vec![ws.clone(), ws.with_extension(FLS)];
    for form in both_forms(&ws) {
        if !ws_main.contains(&form) {
            ws_main.push(form);
        }
    }
    let others: Vec<PathBuf> = entries
        .iter()
        .filter(|e| e.slug().as_deref() != Some(slug))
        .filter_map(|e| e.store.as_deref().map(PathBuf::from))
        .chain(
            listed
                .iter()
                .filter(|p| p.slug != slug)
                .filter_map(|p| p.store_path.as_deref().map(PathBuf::from)),
        )
        .flat_map(|p| both_forms(&resolve_loose(&p)))
        .collect();
    for file in &files {
        let meta = std::fs::symlink_metadata(file)
            .map_err(|e| refuse(format!("`{}` cannot be read: {e}", file.display())))?;
        // The sockets beside a store are not plain files; a link or a directory is never one
        // of its files.
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(refuse(format!(
                "`{}` is a link or a directory, not a store file",
                file.display()
            )));
        }
        let real = resolve_loose(file);
        // The sockets and locks beside a store come from its name; only the store files
        // themselves are placed.
        let is_store_file = matches!(
            file.extension().and_then(|e| e.to_str()),
            Some(FLS | "redb")
        );
        let own = real.starts_with(&store_dir) || registered_here.contains(&real);
        if is_store_file && !own {
            return Err(refuse(format!(
                "`{}` is neither in the stores' directory `{}` nor the store this project \
                 registers",
                file.display(),
                store_dir.display()
            )));
        }
        if ws_main.contains(&real) {
            return Err(refuse(format!(
                "`{}` is the workspace store",
                file.display()
            )));
        }
        if others.contains(&real) {
            return Err(refuse(format!(
                "`{}` is another project's store",
                file.display()
            )));
        }
    }
    Ok(files)
}

#[cfg(test)]
pub(crate) fn check_store(
    slug: &str,
    store: &Path,
    entries: &[ConfigEntry],
    listed: &[ProjectSummary],
    paths: &InitPaths,
) -> Result<Vec<PathBuf>, InitError> {
    StoreRemoval::plan(store.to_path_buf(), slug, entries, listed)
        .validate(slug, entries, listed, paths)
}

struct CurrentBindings {
    entries: Vec<ConfigEntry>,
    held: Vec<fl_core::model::Project>,
    listed: Vec<ProjectSummary>,
    area: Option<AreaRecord>,
}

impl CurrentBindings {
    fn read(
        doc: &DocumentMut,
        ctx: &DeleteContext<'_>,
        ws: &AnyStore,
        slug: &str,
    ) -> Result<Self, InitError> {
        let st = |e: StoreError| failed(format!("workspace store: {e}"));
        let entries = config_entries(doc, &ctx.paths.config_path)?;
        let held = ws.list_projects().map_err(st)?;
        let listed =
            list_projects_from_entries(&ctx.paths.store_dir, &entries, ctx.stores, &held, ws)?;
        let area = ws.get_area(slug).map_err(st)?;
        Ok(Self {
            entries,
            held,
            listed,
            area,
        })
    }

    fn check_unregistered(&self, slug: &str) -> Result<(), InitError> {
        // A store hint for this slug can still be listed until the file is removed.
        if self.area.is_some()
            || self
                .entries
                .iter()
                .any(|e| e.slug().as_deref() == Some(slug))
            || self
                .held
                .iter()
                .any(|p| held_slug(&p.root).as_deref() == Some(slug))
        {
            return Err(conflict(format!(
                "project `{slug}` was registered again before cleanup"
            )));
        }
        Ok(())
    }
}

/// The agents moved to `target`: `project` becomes the target when it named this project, and an
/// extra area of this project becomes the target.
fn moved(
    agent: &AgentRecord,
    target: &str,
    membership: &ProjectAssignmentMatcher<'_>,
) -> (String, Vec<String>) {
    let project = if membership.matches_slug(&agent.project) {
        target.to_string()
    } else {
        agent.project.clone()
    };
    let mut extra: Vec<String> = agent
        .extra_areas
        .iter()
        .filter(|area| !membership.matches_slug(area))
        .cloned()
        .collect();
    if agent
        .extra_areas
        .iter()
        .any(|area| membership.matches_slug(area))
        && project != target
    {
        extra.push(target.to_string());
    }
    extra.retain(|a| *a != project);
    extra.sort();
    extra.dedup();
    (project, extra)
}

/// The store file a project keeps: the one it is listed with, else `<slug>.fls` in the stores'
/// directory.
fn store_of(slug: &str, current: &ProjectSummary, paths: &InitPaths) -> PathBuf {
    current
        .store_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.store_dir.join(format!("{slug}.fls")))
}

fn remove_dir(canon: &Path) -> Result<(), String> {
    #[cfg(test)]
    if hooks::fails(hooks::Fault::RemoveDir) {
        return Err(format!(
            "could not delete {}: injected failure",
            canon.display()
        ));
    }
    std::fs::remove_dir_all(canon).map_err(|e| format!("could not delete {}: {e}", canon.display()))
}

fn fault_delete_area() -> Result<(), fl_core::store::StoreError> {
    #[cfg(test)]
    if hooks::fails(hooks::Fault::DeleteArea) {
        return Err(fl_core::store::StoreError::InvalidState(
            "injected failure".into(),
        ));
    }
    Ok(())
}

pub(crate) fn fault_write_config() -> Result<(), InitError> {
    #[cfg(test)]
    if hooks::fails(hooks::Fault::WriteConfig) {
        return Err(failed("could not write the config: injected failure"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum DeleteActor<'a> {
    Local(&'a str),
    Owner(&'a str),
}

impl<'a> From<&'a str> for DeleteActor<'a> {
    fn from(value: &'a str) -> Self {
        Self::Local(value)
    }
}

/// Deletes the project `slug`, in the order the module describes. `clear_queue` is called with
/// each id a decommissioned session may be queued under.
///
/// Held for the whole call: the config lock, so no other config edit interleaves.
pub fn delete_project<W>(
    slug: &str,
    req: &DeleteRequest,
    by: &str,
    ctx: &DeleteContext<'_>,
    open_workspace: impl FnMut() -> Result<W, InitError>,
    clear_queue: impl FnMut(&str),
) -> Result<DeleteOutcome, DeleteError>
where
    W: Deref<Target = AnyStore>,
{
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    delete_project_in(slug, req, by, ctx, env_home, open_workspace, clear_queue)
}

/// [`delete_project`] with `$HOME` passed in, so a test can name it without changing the
/// process's.
pub(crate) fn delete_project_in<'a, W>(
    slug: &str,
    req: &DeleteRequest,
    actor: impl Into<DeleteActor<'a>>,
    ctx: &DeleteContext<'_>,
    env_home: Option<PathBuf>,
    mut open_workspace: impl FnMut() -> Result<W, InitError>,
    mut clear_queue: impl FnMut(&str),
) -> Result<DeleteOutcome, DeleteError>
where
    W: Deref<Target = AnyStore>,
{
    let actor = actor.into();
    if !req.decommission_agents && req.reassign_to.is_none() {
        let _one_at_a_time = project_config_lock::acquire(&ctx.paths.config_path, true)?;
        return delete_project_fenced(slug, req, actor, ctx, env_home, open_workspace, clear_queue);
    }
    // Candidate reads only: drop the workspace guard before any lifecycle file/local fence.
    let personas = {
        let ws = open_workspace()?;
        let slug = checked_slug(slug)?;
        let st = |e: StoreError| failed(format!("workspace store: {e}"));
        let config = ConfigSnapshot::read(&ctx.paths.config_path)?;
        let entries = config_entries(&config.document()?, &ctx.paths.config_path)?;
        let held = ws.list_projects().map_err(st)?;
        let areas = ws.list_areas().map_err(st)?;
        let bindings = ExternalBindings::read(
            &entries,
            ctx.stores,
            Some(&ctx.paths.store_dir),
            areas
                .iter()
                .filter(|area| {
                    area.area_key == slug && !area.name.trim().eq_ignore_ascii_case(&slug)
                })
                .map(|area| area.name.as_str()),
        );
        let agents = ws.list_agents(None, false).map_err(st)?;
        ProjectAssignments::new(&areas)
            .with_project_slugs(&bindings.slugs)
            .with_incomplete_store_scan(bindings.incomplete)
            .with_catalog_projects(&held)
            .for_project(&slug)
            .deletion_members(&agents)
            .map_err(DirectorEditError::from)
            .map_err(InitError::from)?
            .into_iter()
            .map(|a| a.name_key.clone())
            .collect::<Vec<_>>()
    };
    lifecycle::with_lifecycle_fences(ctx.lifecycle, &personas, "project-delete", |env| {
        // Take the configuration guard after every persona fence without queueing
        // behind another project mutation.
        let _config = match project_config_lock::acquire(&ctx.paths.config_path, false) {
            Ok(guard) => guard,
            Err(err) => return Ok(Err(err.into())),
        };
        let ctx = DeleteContext {
            lifecycle: env,
            ..*ctx
        };
        Ok(delete_project_fenced(
            slug,
            req,
            actor,
            &ctx,
            env_home,
            &mut open_workspace,
            &mut clear_queue,
        ))
    })
    .map_err(|error| delete_lifecycle_error(error, |error| failed(error.to_string())))?
}

fn delete_lifecycle_error(
    error: lifecycle::LifecycleError,
    fallback: impl FnOnce(lifecycle::LifecycleError) -> InitError,
) -> DeleteError {
    let init = match error {
        lifecycle::LifecycleError::Conflict(detail) => conflict(detail),
        lifecycle::LifecycleError::ProtocolConflict { code, detail } => {
            InitError::ProtocolConflict { code, detail }
        }
        other => fallback(other),
    };
    DeleteError::Init(init)
}

#[allow(clippy::too_many_arguments)]
fn delete_project_fenced<W>(
    slug: &str,
    req: &DeleteRequest,
    actor: DeleteActor<'_>,
    ctx: &DeleteContext<'_>,
    env_home: Option<PathBuf>,
    mut open_workspace: impl FnMut() -> Result<W, InitError>,
    mut clear_queue: impl FnMut(&str),
) -> Result<DeleteOutcome, DeleteError>
where
    W: Deref<Target = AnyStore>,
{
    let (by, caller) = match actor {
        DeleteActor::Local(by) => (by, lifecycle::Caller::Local),
        DeleteActor::Owner(by) => (by, lifecycle::Caller::Owner),
    };
    let registry_policy = caller.registry_policy();
    let paths = ctx.paths;
    let slug = checked_slug(slug)?;
    if by.trim().is_empty() {
        return Err(invalid("`by` is empty").into());
    }
    if req.reassign_to.is_some() && req.decommission_agents {
        return Err(invalid("`reassign_to` and `decommission_agents` exclude each other").into());
    }
    let st = |e: fl_core::store::StoreError| failed(format!("workspace store: {e}"));

    // Hold the topology guard across lifecycle and config effects. The same store checks
    // (including the setting and current parents) run again at the registry commit.
    let _topology = project_config_lock::acquire_topology(&paths.workspace_store)?;
    let ws = open_workspace()?;
    let _assignments = if req.reassign_to.is_some() || req.decommission_agents {
        Some(
            lifecycle::RegistryAuthorityGuard::acquire(&ws, true)
                .map_err(lifecycle::LifecycleError::from)
                .map_err(|error| {
                    if let lifecycle::LifecycleError::Conflict(detail) = error {
                        conflict(detail)
                    } else {
                        failed(error.to_string())
                    }
                })?,
        )
    } else {
        None
    };
    recover_project_configuration(&paths.workspace_store, &ws, Some(&paths.config_path))?;
    let config = ConfigSnapshot::read(&paths.config_path)?;
    let CurrentBindings {
        entries,
        held,
        listed,
        area,
    } = CurrentBindings::read(&config.document()?, ctx, &ws, &slug)?;
    let Some(current) = listed.iter().find(|p| p.slug == slug) else {
        return Err(InitError::NotFound(format!("no project `{slug}`")).into());
    };
    let at = fl_exec::stamp::now();
    let held_projects: Vec<_> = held
        .iter()
        .filter(|p| held_slug(&p.root).as_deref() == Some(slug.as_str()))
        .cloned()
        .collect();
    let display = area
        .as_ref()
        .map(|a| a.name.as_str())
        .filter(|name| !name.trim().eq_ignore_ascii_case(&slug));
    let bindings = ExternalBindings::read(&entries, ctx.stores, Some(&paths.store_dir), display);
    let edit = ProjectAreaEdit::Delete {
        key: &slug,
        before: area.as_ref(),
        owner: matches!(actor, DeleteActor::Owner(_)),
        at: &at,
        by,
    };
    ws.check_project_area_edit(&edit).map_err(InitError::from)?;
    if current.kind == ProjectKind::Virtual && (req.delete_store || req.delete_dir) {
        return Err(invalid(
            "a virtual group has no store and no directory: `delete_store` and `delete_dir` \
             do not apply",
        )
        .into());
    }
    let areas = ws.list_areas().map_err(st)?;
    let assignments = ProjectAssignments::new(&areas)
        .with_project_slugs(&bindings.slugs)
        .with_incomplete_store_scan(bindings.incomplete)
        .with_catalog_projects(&held);
    let membership = assignments.for_project(&slug);
    let everyone = ws.list_agents(None, false).map_err(st)?;
    let agents = membership
        .deletion_members(&everyone)
        .map_err(DirectorEditError::from)
        .map_err(InitError::from)?;
    // The candidate set is not authority: after all fences, repeat every original validation
    // and refuse a newly assigned persona before any decommission or unregister effect.
    if (req.decommission_agents || req.reassign_to.is_some())
        && agents.iter().any(|a| {
            !ctx.lifecycle
                .lifecycle_fence
                .is_some_and(|f| f.covers(&a.name_key))
        })
    {
        return Err(
            conflict("project's active agents changed during lifecycle selection; retry").into(),
        );
    }
    if !agents.is_empty() && req.reassign_to.is_none() && !req.decommission_agents {
        return Err(DeleteError::ActiveAgents {
            agents: agents.iter().map(|a| a.display_name.clone()).collect(),
        });
    }
    #[cfg(test)]
    hooks::run_before_membership_effects(&ws);
    // A registry import can introduce another meaning for a legacy name at any time.
    // Membership effects require canonical assignments, even when the alias resolves now.
    if let Some((agent, alias)) = agents.iter().find_map(|agent| {
        membership
            .legacy_assignment(agent)
            .map(|alias| (agent, alias))
    }) {
        return Err(conflict(format!(
            "cannot delete project `{slug}`: agent `{}` has legacy area assignment `{alias}`. \
             Reassign it to an exact area slug before requesting reassignment or decommission",
            agent.display_name
        ))
        .into());
    }

    let target: Option<&ProjectSummary> = match &req.reassign_to {
        Some(raw) => {
            let t = checked_slug(raw)?;
            if t == slug {
                return Err(invalid("`reassign_to` is the project being deleted").into());
            }
            let found = listed.iter().find(|p| p.slug == t);
            Some(found.ok_or_else(|| {
                InitError::NotFound(format!("no project `{t}` to reassign the agents to"))
            })?)
        }
        None => None,
    };
    if let Some(t) = target
        && let Some(lead) = agents.iter().find(|a| a.role == AgentRole::Lead)
        && let Some(sitting) = everyone.iter().find(|o| {
            o.project == t.slug
                && o.role == AgentRole::Lead
                && !agents.iter().any(|a| a.name_key == o.name_key)
        })
    {
        return Err(conflict(format!(
            "`{}` is the Lead of `{slug}` and `{}` already leads `{}`; retire one first",
            lead.display_name, sitting.display_name, t.slug
        ))
        .into());
    }

    // Validate every affected assignment before creating a destination or decommissioning
    // the first seat. The registry also checks each write against the current record.
    for agent in &agents {
        lifecycle::ensure_known_hosted_selector(&*ws, &agent.name_key)
            .map_err(|error| delete_lifecycle_error(error, |error| failed(error.to_string())))?;
        if ws.agent_by_name(&agent.name_key).map_err(st)?.as_ref() != Some(*agent) {
            return Err(conflict(format!(
                "agent `{}` changed before the project membership update; retry",
                agent.display_name
            ))
            .into());
        }
        if req.reassign_to.is_some() {
            registry_policy.check_registration(&agent.role, true, Some(agent))
        } else {
            registry_policy.check_retirement(agent)
        }
        .map_err(|err| failed(err.to_string()))?;
        if req.decommission_agents {
            lifecycle::ensure_known_lifecycle_route_protocol(
                ctx.lifecycle.route_files(),
                &agent.name_key,
            )
            .map_err(|error| delete_lifecycle_error(error, |error| failed(error.to_string())))?;
        }
    }

    // The workspace store's own rows for this project (`fl project add`, the Hub's records):
    // they go with it, or the list would keep it. A row that holds data stops the deletion.
    for project in &held_projects {
        check_project_removable(&*ws, &project.id).map_err(|e| {
            invalid(format!(
                "refusing to delete `{slug}`: the workspace store holds data for it ({e}). \
                 Nothing was changed"
            ))
        })?;
    }

    let dir_check = DirCheck {
        slug: &slug,
        current,
        area: area.as_ref(),
        entries: &entries,
        listed: &listed,
        held: &held,
        ctx,
        env_home,
    };
    let dir = if req.delete_dir {
        Some(dir_check.validate()?)
    } else {
        None
    };
    let store = req
        .delete_store
        .then(|| StoreRemoval::plan(store_of(&slug, current, paths), &slug, &entries, &listed));
    if let Some(store) = &store {
        store.validate(&slug, &entries, &listed, paths)?;
    }

    // --- agents --------------------------------------------------------------------------
    let mut outcome = DeleteOutcome {
        deleted: slug.clone(),
        reassigned_agents: 0,
        decommissioned_agents: 0,
        store_deleted: false,
        dir_deleted: false,
        error: None,
    };
    if let Some(t) = target {
        if ws.get_area(&t.slug).map_err(st)?.is_none() {
            let target = AreaRecord {
                area_key: t.slug.clone(),
                name: t.name.clone(),
                path: t.path.clone(),
                parent: None,
                purpose: if t.purpose.is_empty() {
                    default_purpose(ProjectKind::Project, &t.slug)
                } else {
                    t.purpose.clone()
                },
                updated_at: at.clone(),
                by: by.to_string(),
            };
            ws.edit_project_areas(&ProjectAreaEdit::Publish {
                area: &target,
                before: None,
                ancestors: &[],
                owner_raise_format: None,
            })
            .map_err(InitError::from)?;
        }
        for agent in &agents {
            let (project, extra_areas) = moved(agent, &t.slug, &membership);
            ws.register_agent_with_policy(
                RegisterAgentArgs {
                    display_name: agent.display_name.clone(),
                    email: Some(agent.email.clone()),
                    project,
                    role: agent.role.clone(),
                    extra_areas,
                    create_area: false,
                    replace: true,
                    at: at.clone(),
                    by: by.to_string(),
                },
                registry_policy,
            )
            .map_err(|e| {
                failed(format!(
                    "could not reassign {}: {e} ({} of {} agents were reassigned; the project is \
                     still registered)",
                    agent.display_name,
                    outcome.reassigned_agents,
                    agents.len()
                ))
            })?;
            outcome.reassigned_agents += 1;
        }
    } else if req.decommission_agents {
        for agent in &agents {
            let done = SessionTarget::resolve(&*ws, &agent.name_key, None).and_then(|target| {
                lifecycle::teardown_session(
                    &*ws,
                    ctx.lifecycle,
                    &target,
                    by,
                    caller,
                    &mut clear_queue,
                )
            });
            done.map_err(|error| {
                delete_lifecycle_error(error, |error| {
                    failed(format!(
                        "could not decommission {}: {error} ({} of {} agents were decommissioned; the \
                         project is still registered)",
                        agent.display_name,
                        outcome.decommissioned_agents,
                        agents.len()
                    ))
                })
            })?;
            outcome.decommissioned_agents += 1;
        }
    }

    // --- unregister ----------------------------------------------------------------------
    #[cfg(test)]
    hooks::run_before_unregister();
    let store_failure = |e| {
        failed(format!(
            "could not delete the area of `{slug}`: {e} ({} agents were reassigned and {} \
         decommissioned; the project is still registered)",
            outcome.reassigned_agents, outcome.decommissioned_agents
        ))
    };
    if let Err(error) = fault_delete_area() {
        return Err(store_failure(error).into());
    }
    match crate::project_config_edit::apply(
        &paths.workspace_store,
        &config,
        &ws,
        &edit,
        Some(ConfigMutation::Remove),
        fl_store::director::ProjectAreaBindings {
            slugs: &bindings.slugs,
            incomplete_store_scan: bindings.incomplete,
            catalog: Some(&held_projects),
        },
        |doc| {
            // Reconciliation may accept a change to another project. Its exact binding
            // can determine whether this project's display name is a member assignment.
            if let Some(name) = display.and_then(|n| fl_core::state::validate_slug(n.trim()).ok()) {
                let current_entries = config_entries(doc, &paths.config_path)?;
                let current = ExternalBindings::read(
                    &current_entries,
                    ctx.stores,
                    Some(&paths.store_dir),
                    display,
                );
                let known = bindings.slugs.contains(&name);
                if known != current.slugs.contains(&name)
                    || (!known && bindings.incomplete != current.incomplete)
                {
                    return Err(conflict(format!(
                        "project bindings for `{slug}` changed after preflight; retry"
                    )));
                }
            }
            if dir.is_none() && store.is_none() {
                return Ok(());
            }
            let bindings = CurrentBindings::read(doc, ctx, &ws, &slug)?;
            if let Some(canon) = &dir
                && dir_check.validate_current(&bindings)? != *canon
            {
                return Err(conflict(format!(
                    "the directory of `{slug}` changed after preflight"
                )));
            }
            if let Some(store) = &store {
                store.validate(&slug, &bindings.entries, &bindings.listed, paths)?;
            }
            Ok(())
        },
    )? {
        Ok(()) => {}
        Err(DirectorEditError::Store(error @ StoreError::Undelivered { .. })) => {
            outcome.error = Some(error.to_string());
        }
        Err(DirectorEditError::Store(error)) => return Err(store_failure(error).into()),
        Err(DirectorEditError::ProjectHasAgents(agents)) => {
            return Err(DeleteError::ActiveAgents { agents });
        }
        Err(error) => return Err(InitError::from(error).into()),
    }
    #[cfg(test)]
    hooks::run_after_unregister();

    // --- files ---------------------------------------------------------------------------
    let read_after_unregister = || {
        let bindings = CurrentBindings::read(&config.current_document()?, ctx, &ws, &slug)?;
        bindings.check_unregistered(&slug)?;
        Ok(bindings)
    };
    if let Some(store) = &store {
        let again = read_after_unregister()
            .and_then(|bindings| store.validate(&slug, &bindings.entries, &bindings.listed, paths));
        let mut error = None;
        match again {
            Ok(files) => {
                for file in &files {
                    #[cfg(test)]
                    assert_deletable_in_test(file);
                    if let Err(e) = std::fs::remove_file(file)
                        && e.kind() != std::io::ErrorKind::NotFound
                    {
                        error = Some(format!("could not delete {}: {e}", file.display()));
                        break;
                    }
                }
                outcome.store_deleted = error.is_none() && !files.is_empty();
            }
            Err(e) => error = Some(e.to_string()),
        }
        if let Some(error) = error {
            outcome.record_error(error);
        }
    }
    if let Some(canon) = dir {
        // Re-read independently of the store cleanup, even when both were requested.
        let result = match read_after_unregister()
            .and_then(|bindings| dir_check.validate_current(&bindings))
        {
            Ok(now) if now == canon => {
                #[cfg(test)]
                assert_deletable_in_test(&canon);
                remove_dir(&canon)
            }
            Ok(now) => Err(format!(
                "{} changed after it was checked (it is now {}); it was not deleted",
                canon.display(),
                now.display()
            )),
            Err(e) => Err(format!(
                "{} changed after it was checked, and it was not deleted: {e}",
                canon.display()
            )),
        };
        match result {
            Ok(()) => outcome.dir_deleted = true,
            Err(e) => outcome.record_error(e),
        }
    }
    Ok(outcome)
}

/// What a test can make go wrong or change at a given step of a deletion. The flow's own code
/// reaches none of these outside tests.
#[cfg(test)]
pub(crate) mod hooks {
    use std::cell::RefCell;

    use fl_store::AnyStore;

    type MembershipHook = Box<dyn FnOnce(&AnyStore)>;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum Fault {
        /// `delete_area` fails.
        DeleteArea,
        /// An acknowledged registry commit lost its reply to the project writer.
        LoseCommitReply,
        /// The reply was lost and the handle cannot read the receipt immediately.
        LoseCommitReplyAndDisconnect,
        /// Writing the edited config fails.
        WriteConfig,
        /// `remove_dir_all` fails.
        RemoveDir,
    }

    #[derive(Default)]
    pub(crate) struct Hooks {
        pub(crate) fault: Option<Fault>,
        pub(crate) before_membership_effects: Option<MembershipHook>,
        pub(crate) before_unregister: Option<Box<dyn FnOnce()>>,
        pub(crate) after_unregister: Option<Box<dyn FnOnce()>>,
    }

    thread_local! {
        pub(crate) static HOOKS: RefCell<Hooks> = RefCell::new(Hooks::default());
    }

    pub(crate) fn fails(which: Fault) -> bool {
        HOOKS.with(|h| h.borrow().fault == Some(which))
    }

    pub(crate) fn run_before_membership_effects(store: &AnyStore) {
        let hook = HOOKS.with(|h| h.borrow_mut().before_membership_effects.take());
        if let Some(hook) = hook {
            hook(store);
        }
    }

    pub(crate) fn run_before_unregister() {
        let hook = HOOKS.with(|h| h.borrow_mut().before_unregister.take());
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn run_after_unregister() {
        let hook = HOOKS.with(|h| h.borrow_mut().after_unregister.take());
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn inject(fault: Fault) {
        HOOKS.with(|h| h.borrow_mut().fault = Some(fault));
    }

    pub(crate) fn before_membership_effects(f: impl FnOnce(&AnyStore) + 'static) {
        HOOKS.with(|h| h.borrow_mut().before_membership_effects = Some(Box::new(f)));
    }

    pub(crate) fn before_unregister(f: impl FnOnce() + 'static) {
        HOOKS.with(|h| h.borrow_mut().before_unregister = Some(Box::new(f)));
    }

    pub(crate) fn after_unregister(f: impl FnOnce() + 'static) {
        HOOKS.with(|h| h.borrow_mut().after_unregister = Some(Box::new(f)));
    }

    pub(crate) fn reset() {
        HOOKS.with(|h| *h.borrow_mut() = Hooks::default());
    }
}
