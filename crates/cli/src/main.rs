mod cmd;
mod comment;
mod config;
mod ctx;
mod gate_signer;
mod preflight;
mod refs;
#[cfg(test)]
mod testing;
mod tiers;
mod vendor_keys;
mod version;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ctx::Ctx;
use fl_core::{CatalogChecked, Iri, KindRouted, StoreError};
use fl_store::AnyStore;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "fl",
    version = version::clap_version(),
    about = "Gate an action before it costs you"
)]
struct Cli {
    /// Path to the store. CONFINES the command to it: an IRI it does not
    /// hold is refused, not searched for elsewhere. Falls back to $FL_DB
    /// (same), then the project bound in $XDG_CONFIG_HOME/fl/config.toml
    /// (default ~/.config/fl/config.toml), then the XDG data directory.
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(subcommand)]
    Project(cmd::project::Cmd),
    #[command(subcommand)]
    Gate(cmd::gate::Cmd),
    #[command(subcommand)]
    Transition(cmd::transition::Cmd),
    #[command(subcommand)]
    Record(cmd::record::Cmd),
    /// Evaluate a transition's gates and exit per the check contract.
    Check(cmd::check::Cmd),
    #[command(subcommand)]
    Finding(cmd::finding::Cmd),
    /// Run one adapter attempt against a record and record the outcome.
    Attempt(cmd::attempt::Cmd),
    /// Report what a project's recorded attempts cost.
    Stats(cmd::stats::Cmd),
    /// Share a project's gates through a committed manifest.
    #[command(subcommand)]
    Manifest(cmd::manifest::Cmd),
    /// GitHub tracker: who fl writes as, and repair of a diverged issue.
    #[command(subcommand)]
    Github(cmd::github::Cmd),
    /// Route a project's new items between its local store and GitHub.
    #[command(subcommand)]
    Routing(cmd::routing::Cmd),
    /// A project's MCP servers: one committed catalog, written into each agent CLI's file.
    #[command(subcommand)]
    Mcp(cmd::mcp::Cmd),
    /// Manage the workspace agent and coverage-area registry.
    Agent {
        #[command(subcommand)]
        cmd: cmd::agent::AgentCmd,
    },
    /// Manage the configurable role registry (builtins plus custom roles).
    Role {
        #[command(subcommand)]
        cmd: cmd::role::RoleCmd,
    },
    /// Manage durable memories, handoffs, runtime state, and git state sync.
    State {
        #[command(subcommand)]
        cmd: cmd::state::StateCmd,
    },
    /// Send, read, acknowledge, and relay FerroWire agent messages.
    Wire {
        #[command(subcommand)]
        cmd: cmd::wire::WireCmd,
    },
    /// Author, inspect, and execute directed workflow graphs.
    #[command(subcommand)]
    Flow(cmd::flow::FlowCmd),
    /// Initialize, inspect, check, and export the declarative architecture model.
    Arch {
        #[command(subcommand)]
        cmd: cmd::arch::ArchCmd,
    },
    /// Run and manage the FerroLoop Hub daemon and FerroDeck command center.
    Hub {
        #[command(subcommand)]
        cmd: cmd::hub::HubCmd,
    },
    /// Run and manage the native FerroLoop Agent Host (`fl-host`) daemon and sessions.
    Host {
        #[command(subcommand)]
        cmd: cmd::host::HostCmd,
    },
    /// Look at, and tend, the engine file behind the bound store.
    Store {
        #[command(subcommand)]
        cmd: cmd::store::Cmd,
    },
    /// Inspect recovery metadata without opening stores.
    #[command(subcommand)]
    Recovery(cmd::recovery::Cmd),
    /// Manage FerroGate zero-knowledge secrets vault, credential proxy, and declarative MCP gateway.
    #[command(visible_alias = "gateway")]
    Vault {
        #[command(subcommand)]
        cmd: cmd::vault::VaultCmd,
    },
    /// Owner warrants: signed, scoped, expiring grants of Owner authority (`grant`, `verify`,
    /// `list`, `revoke`).
    Auth {
        #[command(subcommand)]
        cmd: cmd::auth::AuthCmd,
    },
    /// FerroWatch: telemetry rollups, agent liveness and alerts over the workspace store.
    Watch {
        #[command(subcommand)]
        cmd: cmd::watch::WatchCmd,
    },
    /// FerroBrowse: a token-efficient page snapshot and a UI and accessibility gate (no store).
    Browse(cmd::browse::BrowseArgs),
    /// Print how this build was made and the versions it speaks (same as `--version [--json]`).
    Version {
        /// One JSON object instead of the human line.
        #[arg(long)]
        json: bool,
    },
    /// Plan an install of the FerroLoop products (`--dry-run`), or apply it as a journaled transaction (`--yes`).
    Install(cmd::install::Cmd),
    /// Check this install's health and change nothing (exit 1 when a check fails)
    Doctor(cmd::doctor::Cmd),
}

impl Command {
    /// Every item the chosen subcommand names, dispatched to its own
    /// `iris()` (spec §2.6).
    fn iris(&self) -> Vec<Iri> {
        match self {
            Command::Project(c) => c.iris(),
            Command::Gate(c) => c.iris(),
            Command::Transition(c) => c.iris(),
            Command::Record(c) => c.iris(),
            Command::Check(c) => c.iris(),
            Command::Finding(c) => c.iris(),
            Command::Attempt(c) => c.iris(),
            Command::Stats(c) => c.iris(),
            Command::Manifest(c) => c.iris(),
            Command::Github(c) => c.iris(),
            Command::Routing(c) => c.iris(),
            Command::Flow(c) => c.iris(),
            Command::Mcp(_)
            | Command::Agent { .. }
            | Command::State { .. }
            | Command::Role { .. }
            | Command::Wire { .. }
            | Command::Arch { .. }
            | Command::Hub { .. }
            | Command::Host { .. }
            | Command::Store { .. }
            | Command::Recovery(_)
            | Command::Vault { .. }
            | Command::Auth { .. }
            | Command::Watch { .. }
            | Command::Browse(_)
            | Command::Version { .. }
            | Command::Install(_)
            | Command::Doctor(_) => Vec::new(),
        }
    }

    /// The directory whose binding in the config picks the store, when it
    /// is not the current directory: `project add <path>` registers `<path>`,
    /// so the store bound to `<path>` is the one it belongs in. Every other
    /// command works on the current project.
    fn project_root(&self) -> Option<&Path> {
        match self {
            Command::Project(c) => c.root(),
            Command::Manifest(c) => c.root(),
            _ => None,
        }
    }

    /// The project slug when `--project <slug>` was passed, so a command run
    /// from outside the project's directory still binds its config entry.
    fn project_slug(&self) -> Option<&str> {
        let project_ref = match self {
            Command::Gate(c) => c.project_ref(),
            Command::Transition(c) => c.project_ref(),
            Command::Record(c) => c.project_ref(),
            Command::Check(c) => c.project_ref(),
            Command::Finding(c) => c.project_ref(),
            Command::Stats(c) => c.project_ref(),
            Command::Manifest(c) => c.project_ref(),
            Command::Routing(c) => c.project_ref(),
            Command::Flow(c) => c.project_ref(),
            Command::Project(_)
            | Command::Attempt(_)
            | Command::Github(_)
            | Command::Mcp(_)
            | Command::Agent { .. }
            | Command::State { .. }
            | Command::Role { .. }
            | Command::Wire { .. }
            | Command::Arch { .. }
            | Command::Hub { .. }
            | Command::Host { .. }
            | Command::Store { .. }
            | Command::Recovery(_)
            | Command::Vault { .. }
            | Command::Auth { .. }
            | Command::Watch { .. }
            | Command::Browse(_)
            | Command::Version { .. }
            | Command::Install(_)
            | Command::Doctor(_) => None,
        };
        project_ref.and_then(|r| r.as_slug())
    }

    /// Whether the chosen subcommand names any item by handle rather than
    /// IRI, dispatched to its own `has_handle()`.
    fn has_handle(&self) -> bool {
        match self {
            Command::Project(c) => c.has_handle(),
            Command::Gate(c) => c.has_handle(),
            Command::Transition(c) => c.has_handle(),
            Command::Record(c) => c.has_handle(),
            Command::Check(c) => c.has_handle(),
            Command::Finding(c) => c.has_handle(),
            Command::Attempt(c) => c.has_handle(),
            Command::Stats(c) => c.has_handle(),
            Command::Manifest(c) => c.has_handle(),
            Command::Github(c) => c.has_handle(),
            Command::Routing(c) => c.has_handle(),
            Command::Flow(c) => c.has_handle(),
            Command::Mcp(_)
            | Command::Agent { .. }
            | Command::State { .. }
            | Command::Role { .. }
            | Command::Wire { .. }
            | Command::Arch { .. }
            | Command::Hub { .. }
            | Command::Host { .. }
            | Command::Store { .. }
            | Command::Recovery(_)
            | Command::Vault { .. }
            | Command::Auth { .. }
            | Command::Watch { .. }
            | Command::Browse(_)
            | Command::Version { .. }
            | Command::Install(_)
            | Command::Doctor(_) => false,
        }
    }

    /// Whether the command writes a routing map: decision 12's refusal
    /// reads the binding for it, routed or not yet.
    fn sets_routing(&self) -> bool {
        matches!(self, Command::Routing(c) if c.sets_routing())
    }

    /// Whether the command reads or writes records or findings. Only these
    /// open the tracker, so a catalog command never contacts GitHub.
    fn needs_tracker(&self) -> bool {
        match self {
            Command::Record(_) | Command::Finding(_) | Command::Attempt(_) => true,
            Command::Github(_) => true,
            Command::Routing(c) => c.needs_tracker(),
            Command::Flow(c) => c.needs_tracker(),
            // `check` is the CI gate: it touches the tracker only to resolve
            // `--record`, and must not need GitHub otherwise.
            Command::Check(c) => c.record.is_some(),
            Command::Project(_)
            | Command::Gate(_)
            | Command::Transition(_)
            | Command::Stats(_)
            | Command::Manifest(_)
            | Command::Mcp(_)
            | Command::Agent { .. }
            | Command::State { .. }
            | Command::Role { .. }
            | Command::Wire { .. }
            | Command::Arch { .. }
            | Command::Hub { .. }
            | Command::Host { .. }
            | Command::Store { .. }
            | Command::Recovery(_)
            | Command::Vault { .. }
            | Command::Auth { .. }
            | Command::Watch { .. }
            | Command::Browse(_)
            | Command::Version { .. }
            | Command::Install(_)
            | Command::Doctor(_) => false,
        }
    }
}

/// The host `$FL_GITHUB_API_URL` sends the GitHub credential to, if fl may
/// send it there: `https`, or `http` to this machine (`127.0.0.1`,
/// `localhost`, `[::1]`).
///
/// ⚠ Read with the parser the request itself uses (`http::Uri`, through
/// ureq), never by string prefix: `http://127.0.0.1:1@example.com` starts
/// like loopback, but its host is `example.com`. An authority carrying `@`
/// (a user name or password) is refused under any scheme, and so is
/// anything that does not parse.
fn api_override_host(url: &str) -> Result<String> {
    let refuse = |why: String| {
        anyhow::anyhow!(
            "$FL_GITHUB_API_URL is `{url}`: {why}. fl sends the GitHub credential there, so it \
             must be https://, or http:// to this machine (127.0.0.1, localhost or [::1]). \
             Unset it to use GitHub"
        )
    };
    let uri: ureq::http::Uri = url
        .parse()
        .map_err(|e| refuse(format!("it is not a URL ({e})")))?;
    let Some(authority) = uri.authority() else {
        return Err(refuse("it names no host".to_string()));
    };
    if authority.as_str().contains('@') {
        return Err(refuse(
            "it carries a user name or password before the host".to_string(),
        ));
    }
    let host = authority.host();
    // `host()` keeps the brackets on an IPv6 address: `[::1]`.
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if matches!(host, "127.0.0.1" | "localhost" | "[::1]") => {}
        _ => {
            return Err(refuse(format!(
                "its host `{host}` is not this machine, and it is not https"
            )));
        }
    }
    Ok(host.to_string())
}

/// Whether `$FL_GITHUB_PRIVATE_KEY_PATH` is set and not blank.
pub(crate) fn env_key_path_set() -> bool {
    std::env::var("FL_GITHUB_PRIVATE_KEY_PATH").is_ok_and(|v| !v.trim().is_empty())
}

fn open_github(
    b: &config::TrackerBinding,
    app: Option<&config::GithubApp>,
    store: &AnyStore,
) -> Result<fl_github::GithubTracker> {
    let api = match std::env::var("FL_GITHUB_API_URL") {
        Err(_) => fl_github::DEFAULT_API.to_string(),
        // ⚠ For tests. The credential goes wherever this points, so only
        // https, or plain http to this machine, is accepted — and said.
        Ok(url) => {
            let host = api_override_host(&url)?;
            eprintln!("notice: $FL_GITHUB_API_URL is set; talking to {host}, not GitHub");
            url
        }
    };
    let creds: Box<dyn fl_github::Credentials> = match b.credential {
        config::Credential::Env => Box::new(fl_github::EnvToken::from_env()?),
        config::Credential::App => {
            let Some(app) = app else {
                bail!(
                    "`credential = \"app\"` needs a `[github]` section with `app_id` and \
                     `private_key` (or `private_key_ref`) in the config"
                );
            };
            // `$FL_GITHUB_PRIVATE_KEY_PATH` is not read here, but a `private_key_ref` beside it
            // is ambiguous for the operator: refuse rather than pick.
            config::refuse_env_key_path_with_ref(Some(app), env_key_path_set())?;
            Box::new(fl_github::AppCredentials::with_signer(
                &api,
                app.app_id,
                gate_signer::signer_for(
                    app,
                    &gate_signer::cli_caller(),
                    &gate_signer::api_host(&api)?,
                )?,
                &b.github,
            ))
        }
    };
    let (tracker, notice) =
        fl_github::GithubTracker::open(fl_github::Client::new(&api, creds), &b.github, store)?;
    if let Some(n) = notice {
        eprintln!("notice: {n}");
    }
    Ok(tracker)
}

/// The store `--db`, then `$FL_DB`, names, if either does. Either one
/// CONFINES the command to that store (see [`db_path`]).
fn explicit_db(flag: Option<PathBuf>) -> Option<PathBuf> {
    explicit_db_from(flag, std::env::var_os("FL_DB"))
}

/// [`explicit_db`] with the environment value passed in. An empty `$FL_DB`
/// (CI templates often export one) is unset, not a store named "", and so is
/// an empty `--db`: it falls through to `$FL_DB`, then to the tiers below.
fn explicit_db_from(flag: Option<PathBuf>, env: Option<std::ffi::OsString>) -> Option<PathBuf> {
    flag.filter(|p| !p.as_os_str().is_empty())
        .or_else(|| env.filter(|v| !v.is_empty()).map(PathBuf::from))
}

/// Resolve the store path from `explicit` (`--db`, then `$FL_DB`), then
/// `configured` — the store the config binds to the project at the locus —
/// then the XDG data directory, then `~/.local/share`, and whether that tier
/// CONFINES the command to this one store. The locus is the current
/// directory, except for `project add`, where it is the directory being
/// registered.
///
/// `$XDG_DATA_HOME` follows the rule `config::path` applies to
/// `$XDG_CONFIG_HOME`: an empty or relative value is ignored, never used
/// as-is — used as-is, it would put the store relative to whatever
/// directory the command happened to run in.
///
/// ⚠ `--db` and `$FL_DB` CONFINE the command to exactly the store they
/// name. An IRI that store does not hold is `NotOwned` naming only that one
/// store — never a search across every store any project happens to be
/// bound to in the config. Only the config-binding and XDG-default tiers
/// search; `choose_store` reads this back to decide whether to expand its
/// candidate list at all.
///
/// ⚠ Every tier ends the same way: the parent directory of the resolved path
/// is created if it does not exist. Without that, naming a path whose
/// directory does not exist yet — via `--db` or `$FL_DB`, not only the
/// `$XDG_DATA_HOME`/`$HOME` fallback — would fall straight through to a raw
/// redb I/O error instead of a clear refusal from this function. `--db
/// path/to/db` and `$FL_DB=path/to/db` behave identically to each other and
/// to the XDG fallback.
/// Default XDG state store path (`$XDG_DATA_HOME/fl/fl.redb` or `$HOME/.local/share/fl/fl.redb`).
fn default_state_store_path() -> Result<PathBuf> {
    let base = config::data_dir(
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
    .context("neither --db, $FL_DB, a store configured in [state], an absolute $XDG_DATA_HOME nor $HOME is set, so there is nowhere to put the state store")?;
    Ok(base.join("fl").join("fl.redb"))
}

fn db_path(explicit: Option<PathBuf>, configured: Option<PathBuf>) -> Result<(PathBuf, bool)> {
    let (path, confined) = if let Some(p) = explicit {
        (p, true)
    } else if let Some(p) = configured {
        (p, false)
    } else {
        let base = config::data_dir(
            std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            std::env::var_os("HOME").map(PathBuf::from),
        )
        .context("neither --db, $FL_DB, a project bound in the config, an absolute $XDG_DATA_HOME nor $HOME is set, so there is nowhere to put the store")?;
        (base.join("fl").join("fl.redb"), false)
    };
    if let Some(dir) = path.parent() {
        fl_store::private::create_private_dir_all(dir)
            .with_context(|| format!("could not create {}", dir.display()))?;
    }
    Ok((path, confined))
}

/// A full IRI on the command line selects the store that holds it (spec
/// §2.6). Handles resolve only in the bound store, so a command with no IRI
/// uses the bound store. `confined` is true only for `--db`/`$FL_DB`: an
/// explicit store CONFINES the search to itself — the config's other stores
/// are never even considered — so an IRI it does not hold is `NotOwned`
/// naming only that one store.
fn choose_store(
    bound: &Path,
    entries: &[config::Entry],
    state_store: Option<&Path>,
    iris: &[Iri],
    confined: bool,
) -> Result<PathBuf> {
    if iris.is_empty() {
        return Ok(bound.to_path_buf());
    }
    if !confined {
        // Deduplicated by the store's identity (its physical file), so
        // `a.redb` and `a.fls` under FerroStore are one candidate.
        let mut candidates = vec![bound.to_path_buf()];
        if let Some(ws_store) = state_store
            && !candidates.iter().any(|c| same_store(c, ws_store))
        {
            candidates.push(ws_store.to_path_buf());
        }
        for e in entries {
            if !candidates.iter().any(|c| same_store(c, &e.store)) {
                candidates.push(e.store.clone());
            }
        }
        // Never create a store while searching: only files that exist are
        // stores.
        candidates.retain(|c| fl_store::store_exists(c));
        return choose_among(&candidates, iris);
    }

    // ⚠ Confined mode has exactly one candidate —
    // `bound` itself — but looking up an IRI must never create a store
    // (`open_store` creates the file if it is missing). If `bound`
    // does not exist yet, every id in `iris` is `NotOwned` by construction;
    // report the first one, naming `bound` as searched, without ever
    // opening it.
    if !fl_store::store_exists(bound) {
        return Err(StoreError::NotOwned {
            id: iris[0].clone(),
            searched: vec![bound.display().to_string()],
        }
        .into());
    }
    choose_among(&[bound.to_path_buf()], iris)
}

/// Whether the store at `bound` exists and holds a routing map. ⚠ Never
/// creates a store: only a file that exists is opened.
fn bound_is_routed(bound: &Path) -> Result<bool> {
    if !fl_store::store_exists(bound) {
        return Ok(false);
    }
    let store = fl_store::open_store(bound)
        .with_context(|| format!("could not open the store at {}", bound.display()))?;
    Ok(store.holds_routing()?)
}

/// Whether a configured store other than `bound` holds any of `iris`. ⚠
/// Never creates a store: only a file that exists is opened. A confined
/// command searches no other store, so none holds them.
fn held_elsewhere(
    bound: &Path,
    entries: &[config::Entry],
    state_store: Option<&Path>,
    iris: &[Iri],
    confined: bool,
) -> Result<bool> {
    if confined {
        return Ok(false);
    }
    if let Some(ws_store) = state_store
        && !same_store(ws_store, bound)
        && fl_store::store_exists(ws_store)
    {
        let s = fl_store::open_store_for_scan(ws_store)
            .with_context(|| format!("could not open the store at {}", ws_store.display()))?;
        for id in iris {
            if s.owns(id)? {
                return Ok(true);
            }
        }
    }
    for e in entries {
        if same_store(&e.store, bound) || !fl_store::store_exists(&e.store) {
            continue;
        }
        let s = fl_store::open_store_for_scan(&e.store)
            .with_context(|| format!("could not open the store at {}", e.store.display()))?;
        for id in iris {
            if s.owns(id)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn is_not_owned(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<StoreError>(),
        Some(StoreError::NotOwned { .. })
    )
}

/// The common search loop, over whatever candidate list the caller already
/// decided on (confined: `[bound]`, unconfined: `bound` plus every
/// configured store that exists).
fn choose_among(candidates: &[PathBuf], iris: &[Iri]) -> Result<PathBuf> {
    let mut chosen: Option<PathBuf> = None;
    for id in iris {
        let mut owners = Vec::new();
        for c in candidates {
            // ⚠ A store that cannot be opened is an ERROR here, not a
            // "doesn't have it": skipping it would search less than it says.
            let s = fl_store::open_store_for_scan(c)
                .with_context(|| format!("could not open the store at {}", c.display()))?;
            if s.owns(id)? {
                owners.push(c.clone());
            }
        }
        match owners.as_slice() {
            [] => {
                return Err(StoreError::NotOwned {
                    id: id.clone(),
                    searched: candidates.iter().map(|c| c.display().to_string()).collect(),
                }
                .into());
            }
            [one] => match &chosen {
                Some(prev) if prev != one => bail!(
                    "this command names items in two different stores ({} and {}); name items from one store",
                    prev.display(),
                    one.display()
                ),
                _ => chosen = Some(one.clone()),
            },
            many => bail!(
                "{id} is held by more than one store: {}. Refusing to pick one. Name the store \
                 to use with `--db <path>` (or `$FL_DB`).",
                many.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
    Ok(chosen.expect("iris is non-empty"))
}

/// Whether two store paths name the same store: the same path, or the same
/// physical file of the selected engine once symlinks are resolved (a
/// configured `x.redb` and `x.fls` are one store under FerroStore).
fn same_store(a: &Path, b: &Path) -> bool {
    a == b || fl_store::store_identity(a) == fl_store::store_identity(b)
}

/// How a config entry's tracker reads in a refusal.
fn tracker_name(t: Option<&config::TrackerBinding>) -> String {
    match t {
        Some(t) if t.github_ledger() => format!("GitHub `{}` with its GitHub ledger", t.github),
        Some(t) => format!("GitHub `{}`", t.github),
        None => "the store's own tracker".to_string(),
    }
}

/// The one tracker every config entry bound to `chosen`'s store agrees on
/// (`None` if none binds one), refusing when they disagree.
///
/// ⚠ Shared by every caller that trusts a config entry's tracker for a
/// store it did not itself pick by root alone: `tracker_for`, for the
/// tracker commands, and `manifest export`'s ledger-root binding — a store
/// bound to more than one tracker in the config is exactly the config state
/// in which trusting any one entry's tracker for that store can attribute
/// an item, or a ledger root, to the wrong repository.
fn store_tracker(
    chosen: &Path,
    entries: &[config::Entry],
) -> Result<Option<config::TrackerBinding>> {
    let owners: Vec<&config::Entry> = entries
        .iter()
        .filter(|e| same_store(&e.store, chosen))
        .collect();
    let mut trackers: Vec<Option<&config::TrackerBinding>> = Vec::new();
    for e in &owners {
        if !trackers.contains(&e.tracker.as_ref()) {
            trackers.push(e.tracker.as_ref());
        }
    }
    if trackers.len() > 1 {
        let names = owners
            .iter()
            .map(|e| {
                format!(
                    "{} -> {}",
                    e.root.display(),
                    tracker_name(e.tracker.as_ref())
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "the store at {} is bound to more than one tracker in the config: {names}. A store \
             has one tracker: give these entries the same `tracker`, or give each its own store",
            chosen.display()
        );
    }
    Ok(trackers.first().copied().flatten().cloned())
}

/// Why `fl stats` reads only the local store of a store that records a
/// GitHub ledger root (GitHub ledger spec §2.5): a count that silently
/// omitted GitHub would read as the total.
fn local_only_reason(explicit: bool, elsewhere: bool) -> String {
    if explicit {
        "--db (or $FL_DB) names the store, so fl reads neither the project's config entry nor \
         its GitHub ledger"
            .into()
    } else if elsewhere {
        "the project is held by another project's store, so fl does not read its GitHub \
         ledger from here"
            .into()
    } else {
        "this project's tracker binding names no `ledger = \"github\"`, though this store \
         records a GitHub ledger"
            .into()
    }
}

/// Routing spec decision 12, when a command starts.
fn refuse_routed_github_ledger(
    routed: bool,
    binding: Option<&config::TrackerBinding>,
) -> Result<()> {
    if let Some(b) = binding.filter(|b| routed && b.github_ledger()) {
        return Err(cmd::routing::github_ledger_refusal(&b.github));
    }
    Ok(())
}

/// The tracker for a command that reads or writes records or findings, and
/// works on the store at `chosen`.
///
/// ⚠ The binding is taken from the config entries whose `store` IS `chosen`
/// — the store holds the node binding and the catalog GitHub is paired with
/// — and entries naming the same store with different trackers are refused
/// ([`store_tracker`]). And when `chosen` is not the store of `here` (the
/// current directory's entry, if any) and EITHER side is bound to GitHub,
/// the command is refused: the store's own project could then be written
/// through the wrong tracker, or this directory's GitHub tracker paired
/// with another project's store. Unbound projects on both sides pass
/// exactly as before.
fn tracker_for(
    chosen: &Path,
    here: Option<&config::Entry>,
    entries: &[config::Entry],
    explicit: bool,
) -> Result<Option<config::TrackerBinding>> {
    let store_side = store_tracker(chosen, entries)?;
    let here_is_chosen = here.is_some_and(|e| same_store(&e.store, chosen));
    let here_side = here.and_then(|e| e.tracker.as_ref());
    if !here_is_chosen && (store_side.is_some() || here_side.is_some()) {
        let owners: Vec<&config::Entry> = entries
            .iter()
            .filter(|e| same_store(&e.store, chosen))
            .collect();
        let theirs = if owners.is_empty() {
            "no project in the config".to_string()
        } else {
            let roots = owners
                .iter()
                .map(|e| e.root.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "the project at {roots}, whose tracker is {}",
                tracker_name(store_side.as_ref())
            )
        };
        let ours = match here {
            Some(e) => format!(
                "the project at {} (store {}, tracker {})",
                e.root.display(),
                e.store.display(),
                tracker_name(here_side)
            ),
            None => "no project in the config".to_string(),
        };
        let without_db = if explicit {
            ", without --db (and with $FL_DB unset)"
        } else {
            ""
        };
        bail!(
            "this command works on the store at {}, which belongs to {theirs}; the current \
             directory belongs to {ours}. A project bound to GitHub keeps its records and \
             findings in its own tracker, paired with its own store, so fl will not mix the two. \
             Run the command from the root of the project that holds the item{without_db}",
            chosen.display()
        );
    }
    Ok(store_side)
}

fn composed_terminal_adapters() -> fl_wire::vendor_adapter::HostVendorAdapterRegistry {
    fl_wire::vendor_adapter::HostVendorAdapterRegistry::with_path_admitted_terminal_adapters(
        fl_vendor_adapters::default_terminal_adapters(),
    )
}

fn compose_project_mcp_adapters() {
    fl_mcp::vendor::install_claude_mcp_adapter(fl_vendor_adapters::default_claude_mcp_adapter())
        .expect("could not install the Claude MCP renderer before command dispatch");
    fl_mcp::vendor::install_antigravity_mcp_adapter(
        fl_vendor_adapters::default_antigravity_mcp_adapter(),
    )
    .expect("could not install the Antigravity MCP renderer before command dispatch");
    fl_mcp::vendor::install_codex_mcp_adapter(fl_vendor_adapters::default_codex_mcp_adapter())
        .expect("could not install the Codex MCP renderer before command dispatch");
    fl_mcp::vendor::install_grok_mcp_adapter(fl_vendor_adapters::default_grok_mcp_adapter())
        .expect("could not install the Grok MCP renderer before command dispatch");
    fl_mcp::vendor::install_muse_mcp_adapter(fl_vendor_adapters::default_muse_mcp_adapter())
        .expect("could not install the Muse MCP renderer before command dispatch");
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--session-supervisor") => {
            if let Err(err) = fl_host::session_supervisor() {
                eprintln!("fl-host: {err}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        Some("--containment-worker") => {
            if let Err(err) = fl_host::containment_worker() {
                eprintln!("fl-host: {err}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        _ => {}
    }

    compose_project_mcp_adapters();
    fl_exec::adapters::install_attempt_dialects(fl_vendor_adapters::default_attempt_dialects())
        .expect("attempt dialects already initialized before command dispatch");

    // Wire and Hub look up CLI adapters through the same registry. Compose it before
    // parsing either the normal command line or an alternate executable name.
    fl_wire::vendor_adapter::HostVendorAdapterRegistry::install_global(composed_terminal_adapters())
        .expect("CLI adapters already initialized before command dispatch");

    let argv0_stem = std::env::args_os()
        .next()
        .and_then(|s| PathBuf::from(s).file_stem().map(ToOwned::to_owned));
    let argv0_str = argv0_stem.as_deref().and_then(|s| s.to_str());

    let code = match argv0_str {
        Some("agent-msg") => {
            let cli = cmd::wire::AgentMsgCli::parse();
            match run_agent_msg_entry(cli.db.clone(), cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e:#}");
                    2
                }
            }
        }
        Some("agent-bus-claude-hook") => hook_exit_code(run_claude_hook_entry()),
        Some("agent-bus-mcp") => match run_mcp_entry() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: {e:#}");
                2
            }
        },
        _ => {
            if std::env::args_os()
                .nth(1)
                .and_then(|s| s.to_str().map(ToOwned::to_owned))
                .as_deref()
                == Some("agent-msg")
            {
                let shifted = std::iter::once(std::ffi::OsString::from("agent-msg"))
                    .chain(std::env::args_os().skip(2));
                let cli = cmd::wire::AgentMsgCli::parse_from(shifted);
                match run_agent_msg_entry(cli.db.clone(), cli) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("error: {e:#}");
                        2
                    }
                }
            } else if version::json_flag_request(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
                // `fl --version --json`; a bare `--version` is clap's, and prints the same
                // human line.
                print!("{}", version::render(true));
                0
            } else {
                let cli = Cli::parse();
                if let Command::Version { json } = cli.command {
                    // No config, no store: a version report must work on a broken setup.
                    print!("{}", version::render(json));
                    std::process::exit(0);
                }
                match run(cli) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("error: {e:#}");
                        2
                    }
                }
            }
        }
    };
    std::process::exit(code);
}

fn run_agent_msg_entry(flag_db: Option<PathBuf>, cli: cmd::wire::AgentMsgCli) -> Result<i32> {
    let cwd = std::env::current_dir().context("could not determine the current directory")?;
    let cfg = config::load(config::path().as_deref())?;
    let explicit = explicit_db(flag_db);
    let default_store = default_state_store_path()?;
    let state_env = cmd::state::StateEnv {
        explicit_db: explicit.as_deref(),
        default_store: &default_store,
        cfg: &cfg,
        cwd: &cwd,
    };
    match cmd::wire::run_agent_msg(&state_env, cli) {
        Ok(code) => Ok(code),
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            Ok(code)
        }
    }
}

/// The exit code of a hook entry point. ⚠ A hook that fails to START (an
/// unreadable config, no home directory) must not exit 2: for a Stop hook that
/// means "block, keep going", and the `stop_hook_active` guard that ends the
/// retry loop is only read once the hook has started. 1 is a non-blocking
/// error the vendor shows and moves past.
fn hook_exit_code(started: Result<i32>) -> i32 {
    match started {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    }
}

fn run_claude_hook_entry() -> Result<i32> {
    let cwd = std::env::current_dir().context("could not determine the current directory")?;
    let cfg = config::load(config::path().as_deref())?;
    let explicit = explicit_db(None);
    let default_store = default_state_store_path()?;
    let state_env = cmd::state::StateEnv {
        explicit_db: explicit.as_deref(),
        default_store: &default_store,
        cfg: &cfg,
        cwd: &cwd,
    };
    match cmd::wire::run_claude_hook(&state_env) {
        Ok(code) => Ok(code),
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            Ok(code)
        }
    }
}

fn run_mcp_entry() -> Result<i32> {
    let cwd = std::env::current_dir().context("could not determine the current directory")?;
    let cfg = config::load(config::path().as_deref())?;
    let explicit = explicit_db(None);
    let default_store = default_state_store_path()?;
    let state_env = cmd::state::StateEnv {
        explicit_db: explicit.as_deref(),
        default_store: &default_store,
        cfg: &cfg,
        cwd: &cwd,
    };
    match cmd::state_mcp::run(&state_env) {
        Ok(()) => Ok(0),
        Err(msg) => {
            eprintln!("error: {msg}");
            Ok(1)
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    // Inventory must validate metadata artifacts before even reading config.
    let cli = match cli {
        Cli {
            db,
            command: Command::Recovery(cmd),
        } => return cmd::recovery::run(cmd, db),
        other => other,
    };

    // `fl install` plans from a manifest and the install prefix alone: it opens no store and
    // reads no project config, so a broken config cannot stop it and it cannot touch one.
    let cli = match cli {
        Cli {
            db,
            command: Command::Install(c),
        } => {
            if db.is_some() {
                bail!(
                    "`fl install` opens no store, so `--db` names nothing here. Drop it; \
                     `--prefix` chooses where the install lives"
                );
            }
            return cmd::install::run(c);
        }
        other => other,
    };
    // `fl browse` fetches its one target and reports: no store, no project, no config, so it
    // returns before any of them is read and a broken setup cannot stop it.
    let cli = match cli {
        Cli {
            db,
            command: Command::Browse(a),
        } => {
            if db.is_some() {
                bail!(
                    "`fl browse` opens no store, so `--db` names nothing here. Drop it; the \
                     target is the one argument"
                );
            }
            return Ok(match cmd::browse::run(a) {
                Ok(code) => code,
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    code
                }
            });
        }
        other => other,
    };
    // `fl doctor` reads and reports: a broken config or store must not stop it, so it
    // resolves its own stores and returns before any store path is made or opened.
    let cli = match cli {
        Cli {
            db,
            command: Command::Doctor(c),
        } => return cmd::doctor::run(c, db),
        other => other,
    };
    let cli = match cli {
        Cli {
            db,
            command: Command::Host { cmd },
        } => {
            cmd::host::execute_with_db(cmd, db.as_deref())?;
            return Ok(0);
        }
        other => other,
    };
    let cwd = std::env::current_dir().context("could not determine the current directory")?;
    let cfg = config::load(config::path().as_deref())?;
    // MCP spec §1.1: `fl mcp` never opens a store, so it returns here, before
    // any store path is resolved or its directory created. `$FL_DB` is the
    // environment's, set for every command, so it is ignored here; `--db`
    // was given to this command, and is refused rather than ignored.
    let cli = match cli {
        Cli {
            db,
            command: Command::Mcp(c),
        } => {
            if db.is_some() {
                bail!(
                    "`fl mcp` opens no store, so `--db` names nothing here. Drop it; `fl mcp` \
                     works on the project the current directory is in"
                );
            }
            return cmd::mcp::run(c, &cfg.mcp, &cwd);
        }
        // `fl project create` registers a project that has no store yet, and `fl project list`
        // reads the config and the workspace registry, so both open the stores themselves:
        // the project's own and the workspace's, not the one the current directory is bound to.
        Cli {
            db,
            command: Command::Project(cmd::project::Cmd::Create(args)),
        } => {
            let default_store = default_state_store_path()?;
            return cmd::project::create(args, &cfg, &cwd, explicit_db(db), &default_store);
        }
        Cli {
            db,
            command: Command::Project(cmd::project::Cmd::Delete(args)),
        } => {
            let default_store = default_state_store_path()?;
            return cmd::project::delete(args, &cfg, &cwd, explicit_db(db), &default_store);
        }
        Cli {
            db,
            command: Command::Agent { cmd },
        } => {
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let store_path = match explicit {
                Some(p) => p,
                None if matches!(cmd, cmd::agent::AgentCmd::Liveness { .. }) => {
                    match config::bound_entry(&cfg.projects, &cwd)? {
                        Some(entry) if fl_store::store_exists(&entry.store) => entry.store,
                        _ => cfg.workspace_state_store(&default_store),
                    }
                }
                None => cfg.workspace_state_store(&default_store),
            };
            let project_config = match &cmd {
                cmd::agent::AgentCmd::Area {
                    cmd: cmd::agent::AreaCmd::Set { .. },
                } => config::path(),
                _ => None,
            };
            let _project_config = project_config
                .as_deref()
                .map(fl_hub::project_init::lock_project_configuration)
                .transpose()?;
            let project_topology = match &cmd {
                cmd::agent::AgentCmd::Area {
                    cmd: cmd::agent::AreaCmd::Set { .. },
                } => Some(fl_hub::project_init::lock_project_topology(&store_path)?),
                _ => None,
            };
            if let Some(dir) = store_path.parent()
                && !dir.as_os_str().is_empty()
            {
                fl_store::private::create_private_dir_all(dir)
                    .with_context(|| format!("could not create {}", dir.display()))?;
            }
            let store = fl_store::open_store(&store_path)
                .with_context(|| format!("could not open the store at {}", store_path.display()))?;
            if project_topology.is_some() {
                fl_hub::project_init::recover_project_configuration(
                    &store_path,
                    &store,
                    project_config.as_deref(),
                )?;
            }
            return match cmd::agent::run_for_workspace(&store, cmd) {
                Ok(()) => Ok(0),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db,
            command: Command::Role { cmd },
        } => {
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let state_env = cmd::state::StateEnv {
                explicit_db: explicit.as_deref(),
                default_store: &default_store,
                cfg: &cfg,
                cwd: &cwd,
            };
            return match cmd::role::run(&state_env, cmd) {
                Ok(()) => Ok(0),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    Ok(1)
                }
            };
        }
        Cli {
            db,
            command: Command::State { cmd },
        } => {
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let state_env = cmd::state::StateEnv {
                explicit_db: explicit.as_deref(),
                default_store: &default_store,
                cfg: &cfg,
                cwd: &cwd,
            };
            return match cmd::state::run(&state_env, cmd) {
                Ok(()) => Ok(0),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    Ok(1)
                }
            };
        }
        Cli {
            db,
            command: Command::Wire { cmd },
        } => {
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let state_env = cmd::state::StateEnv {
                explicit_db: explicit.as_deref(),
                default_store: &default_store,
                cfg: &cfg,
                cwd: &cwd,
            };
            return match cmd::wire::run(&state_env, cmd) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db: _,
            command: Command::Arch { cmd },
        } => {
            return match cmd::arch::run(&cwd, cmd) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db,
            command: Command::Hub { cmd },
        } => {
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let state_env = cmd::state::StateEnv {
                explicit_db: explicit.as_deref(),
                default_store: &default_store,
                cfg: &cfg,
                cwd: &cwd,
            };
            return match cmd::hub::run(&state_env, cmd) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db,
            command: Command::Store { cmd },
        } => {
            // The bound store, found without creating anything: `--db`, then
            // the store the current directory's config entry names, then the
            // default. No directory is made and no file is opened here.
            let path = match explicit_db(db) {
                Some(p) => p,
                None => match config::bound_entry(&cfg.projects, &cwd)? {
                    Some(entry) => entry.store,
                    None => default_state_store_path()?,
                },
            };
            return cmd::store::run(&path, cmd);
        }
        Cli {
            db,
            command: Command::Vault { cmd },
        } => {
            // Wire the governor into `fl vault mcp` by opening the CLI's
            // configured store the way other CLI state commands do.
            let explicit = explicit_db(db);
            let default_store = default_state_store_path()?;
            let state_env = cmd::state::StateEnv {
                explicit_db: explicit.as_deref(),
                default_store: &default_store,
                cfg: &cfg,
                cwd: &cwd,
            };
            return match cmd::vault::run_with_state_env(&cwd, cmd, &state_env) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db: _,
            command: Command::Auth { cmd },
        } => {
            return match cmd::auth::run(cmd) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db: _,
            command:
                Command::Watch {
                    cmd: cmd::watch::WatchCmd::Balance(args),
                },
        } => {
            // A client of the hub, which holds the live quota and runs the remodels: no store.
            let listen = cfg.hub.as_ref().and_then(|h| h.listen.clone());
            return match cmd::watch_balance::run(args, listen.as_deref()) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        Cli {
            db,
            command: Command::Watch { cmd },
        } => {
            // `--db`/`$FL_DB`, else the workspace state store the hub serves. A missing store
            // is refused rather than created, and the store is opened for a scan
            // (`open_store_for_scan`): a lone `.redb` under the ferro engine is read with the
            // redb engine, read-only, and never migrated or chmodded. (Only a `.redb` the
            // read-only open cannot read, one that needs repair, falls back to a writable open.)
            let path = match explicit_db(db) {
                Some(p) => p,
                None => cfg.workspace_state_store(&default_state_store_path()?),
            };
            if !fl_store::store_exists(&path) {
                bail!(
                    "there is no store at {}, so there is nothing to watch",
                    path.display()
                );
            }
            let store = fl_store::open_store_for_scan(&path)
                .with_context(|| format!("could not open the store at {}", path.display()))?;
            return match cmd::watch::run(&store, cmd) {
                Ok(code) => Ok(code),
                Err((code, msg)) => {
                    eprintln!("error: {msg}");
                    Ok(code)
                }
            };
        }
        cli => cli,
    };
    let entries = &cfg.projects;
    let slug_entry = match cli.command.project_slug() {
        Some(slug) => config::entry_by_slug(entries, slug)?,
        None => None,
    };
    let locus = match cli.command.project_root() {
        Some(root) => cwd.join(root),
        None => match &slug_entry {
            Some(e) => e.root.clone(),
            None => cwd.clone(),
        },
    };
    let needs_tracker = cli.command.needs_tracker();
    let is_stats = matches!(cli.command, Command::Stats(_));
    let explicit = explicit_db(cli.db);
    // The project's config entry, read once, and only when something needs
    // it: without `--db`/`$FL_DB` it picks the store; for a command that
    // needs the tracker it names the tracker. `--db`/`$FL_DB` with any other
    // command never reads it, so an ambiguous config cannot block that
    // escape hatch — but a tracker command with an ambiguous config is
    // refused, because it cannot know its tracker.
    let entry_read = explicit.is_none() || needs_tracker;
    let entry = if entry_read {
        match slug_entry {
            Some(e) => Some(e),
            None => config::bound_entry(entries, &locus)?,
        }
    } else {
        None
    };
    let configured = entry.as_ref().map(|e| e.store.clone());
    // The tracker the CURRENT DIRECTORY's entry names. Only the early
    // refusals below and the issue-URL filter read it; the tracker a command
    // opens is `binding`, taken from the store the command ends up in.
    let here_binding = entry.as_ref().and_then(|e| e.tracker.clone());
    // Before any store's directory is created, searched or opened: `fl
    // github` with `--db` still reads the entry (it needs the tracker), so
    // this fires there too.
    if matches!(cli.command, Command::Github(_)) && here_binding.is_none() {
        bail!(
            "`fl github` needs a tracker binding: add `tracker = {{ github = \"owner/repo\", \
             credential = \"env\" }}` to this project's entry in {}",
            config::path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "the config".into())
        );
    }
    // A bound project's node binding and catalog live in the store its
    // config entry names; `--db` would pair GitHub with another catalog.
    // ⚠ Before `db_path`, `choose_store` and any open: a refused command
    // must create no directory or store, and an IRI it names must not be
    // refused as not owned by the `--db` store first.
    if here_binding.is_some() && explicit.is_some() && needs_tracker {
        bail!(
            "this project's tracker is bound to GitHub in the config, so it uses the store its \
             config entry names. Drop --db (and unset $FL_DB) for this command"
        );
    }
    let explicit_given = explicit.is_some();
    let explicit_for_list = explicit.clone();
    let (bound, confined) = db_path(explicit, configured)?;
    let mut iris = cli.command.iris();
    // Whether the bound store is routed (routing spec §1.3), read only when
    // the command names an IRI: in a routed store an issue URL is the github
    // tier's, and an id no store holds is the router's to look for.
    let bound_routed = !iris.is_empty() && bound_is_routed(&bound)?;
    // A GitHub issue URL is the tracker's to resolve: no local store holds
    // one, and searching them would refuse it as NotOwned (spec §2.2).
    if here_binding.is_some() || bound_routed {
        iris.retain(|i| !fl_github::meta::is_issue_url(i));
    }
    let state_store = cfg.state.as_ref().and_then(|s| s.store.as_deref());
    let path = match choose_store(&bound, entries, state_store, &iris, confined) {
        // Routing spec §2.2: an id no local store holds may be an item
        // another machine moved to GitHub, or one on another machine's local
        // tier. The router says which; refusing here would say neither.
        // ⚠ Only when no id of the command is held by another store: the
        // command is then about that store's project, not the routed one's.
        Err(e)
            if bound_routed
                && is_not_owned(&e)
                && !held_elsewhere(&bound, entries, state_store, &iris, confined)? =>
        {
            bound.clone()
        }
        other => other?,
    };
    // ⚠ The tracker comes from the store the command
    // ends up in, never from the current directory alone — an IRI can send
    // `choose_store` to another project's store, and pairing that store with
    // this directory's tracker would write one project's records into the
    // other's tracker. Before the store is opened: a refused command writes
    // nothing to it.
    // `fl stats` reads the GitHub ledger when the store it runs on is this
    // directory's and the binding names the GitHub ledger (GitHub ledger
    // spec §2.5). Under `--db`/`$FL_DB` the entry is not read for `stats`,
    // so `here_binding` is `None` and this is false already.
    let stats_reads_github = is_stats
        && path == bound
        && here_binding
            .as_ref()
            .is_some_and(config::TrackerBinding::github_ledger);
    let binding = if needs_tracker {
        tracker_for(&path, entry.as_ref(), entries, explicit_given)?
    } else if stats_reads_github {
        store_tracker(&path, entries)?
    } else {
        None
    };
    // ⚠ A handle resolves only in the store it was
    // read from. If an IRI elsewhere in this same command sent the search
    // to a DIFFERENT store than the bound one, a handle alongside it would
    // silently resolve against that other store's numbering instead —
    // refuse rather than guess which store the person meant.
    if path != bound && cli.command.has_handle() {
        bail!(
            "this command names a handle as well as an IRI held by a different store ({}); \
             a handle resolves only in the bound store at {}. Name every item by its full \
             IRI instead of a handle.",
            path.display(),
            bound.display()
        );
    }
    let store = fl_store::open_store(&path)
        .with_context(|| format!("could not open the store at {}", path.display()))?;
    // A store in which any project routes its items between two tiers
    // (routing spec §1.3), whatever its maps hold.
    let routed = store.holds_routing()?;
    // The current directory's binding, when it was read and the command
    // runs on that entry's store — the same rule as `manifest_binding`
    // below. `None` when it says nothing of this store: one an IRI or
    // `--db` chose is never judged on this directory's binding.
    let here_for_store = (entry_read && path == bound).then_some(here_binding.as_ref());
    refuse_routed_github_ledger(
        routed || cli.command.sets_routing(),
        binding.as_ref().or(here_for_store.flatten()),
    )?;
    // Why `fl stats` could not read GitHub, when it could not reach it.
    let mut unread: Option<String> = None;
    let github = match &binding {
        // A routed store opens GitHub on the first call that needs it (routing spec §2.6),
        // through `lazy`.
        Some(_) if routed => None,
        // A routing command reads items only through a routed store's
        // router: in a store with no routing map it has none to read.
        Some(_) if matches!(cli.command, Command::Routing(_)) => None,
        Some(b) if needs_tracker => Some(open_github(b, cfg.github.as_ref(), &store)?),
        // ⚠ A report falls back to the local store, and says so, when
        // GitHub cannot be reached (§2.5); any other failure is an error.
        Some(b) => match open_github(b, cfg.github.as_ref(), &store) {
            Ok(gh) => Some(gh),
            Err(e)
                if e.downcast_ref::<StoreError>()
                    .is_some_and(StoreError::is_transient) =>
            {
                unread = Some(format!("GitHub could not be read: {e:#}"));
                None
            }
            Err(e) => return Err(e),
        },
        None => None,
    };
    // The GitHub ledger, when the binding names it (GitHub ledger spec
    // §1.5): over the tracker's client — one credential, one origin guard
    // (§1.1) — and the local store, which keeps its anchor, cut-over and
    // cache.
    let github_ledger = match (&github, &binding) {
        (Some(gh), Some(b)) if b.github_ledger() => Some(fl_github::GithubLedger::new(
            gh.client(),
            gh.repo().clone(),
            &store,
        )),
        _ => None,
    };
    // Mode B (GitHub ledger spec §1.2, §2.6): every entry goes to the local
    // store at once; each decision's flush publishes through `github_ledger`.
    let split = github_ledger.as_ref().map(|gl| fl_core::SplitLedger {
        local: &store,
        github: gl,
    });
    // Each decision this command flushes, remembered so its comment can be
    // posted once the state change is done (GitHub ledger spec §4.1).
    let witness = split.as_ref().map(|s| ctx::Witness::new(s));
    let ledger: &dyn fl_core::Ledger = match &witness {
        Some(w) => w,
        None => &store,
    };
    let config_path = config::path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "the config".into());
    let lazy = routed.then(|| {
        tiers::LazyGithub::new(
            binding.clone(),
            config_path,
            Box::new(|b: &config::TrackerBinding| open_github(b, cfg.github.as_ref(), &store)),
        )
    });
    let tiered = lazy.as_ref().map(|l| fl_core::TieredTracker {
        catalog: &store,
        local: &store,
        routes: &store,
        github: l,
        escalations: &store,
    });
    let tiers = match (&tiered, &lazy) {
        (Some(router), Some(github)) => Some(tiers::Tiers { router, github }),
        _ => None,
    };
    // `fl github …` names GitHub items only, so it opens GitHub now, routed
    // or not.
    let routed_github = match (&lazy, &cli.command) {
        (Some(l), Command::Github(_)) => Some(l.open()?),
        _ => None,
    };

    let (checked, numbered);
    let ctx = match (&tiers, &github) {
        (Some(t), _) => Ctx {
            store: &store,
            tracker: t.router,
            ledger,
            handles: &store,
            github: routed_github,
            github_ledger: None,
            witness: None,
            tracker_label: match &binding {
                Some(b) => format!("{} or GitHub `{}`", store.label(), b.github),
                None => store.label().to_string(),
            },
            tiers: Some(t),
        },
        (None, Some(gh)) => {
            checked = CatalogChecked {
                catalog: &store,
                tracker: gh,
            };
            numbered = KindRouted {
                catalog: &store,
                tracker: gh,
            };
            Ctx {
                store: &store,
                tracker: &checked,
                ledger,
                handles: &numbered,
                github: Some(gh),
                github_ledger: github_ledger.as_ref(),
                witness: witness.as_ref(),
                tracker_label: format!("github:{}", gh.repo().full_name),
                tiers: None,
            }
        }
        (None, None) => Ctx {
            store: &store,
            tracker: &store,
            ledger,
            handles: &store,
            github: None,
            github_ledger: None,
            witness: None,
            tracker_label: store.label().to_string(),
            tiers: None,
        },
    };
    // `manifest export` writes the ledger root of the repository the
    // project's ledger is in (GitHub ledger spec §6.1 step 4). Only the
    // config entry says which, so it is known only when the entry was read
    // and the command runs on that entry's store.
    let manifest_binding = if !entry_read || path != bound {
        cmd::manifest::Binding::Unread
    } else {
        // ⚠⚠ `manifest` never asks for a tracker (`needs_tracker` is
        // false), so `tracker_for`'s one-tracker-per-store check never runs
        // for it — unlike `record`, `finding`, `attempt`, `check --record`
        // and `fl github`. Once the store holds a ledger root, trusting
        // `here_binding` without that check could write one repository's
        // root into another project's manifest, from a config where two
        // entries share this store but disagree on its tracker. Run the same
        // check, and refuse the same way, before trusting it.
        if store.holds_a_ledger_root()? {
            store_tracker(&path, entries)?;
        }
        match &here_binding {
            Some(t) => cmd::manifest::Binding::Github {
                repo: t.github.clone(),
                github_ledger: t.github_ledger(),
            },
            None => cmd::manifest::Binding::Local,
        }
    };
    let stats_source = if !is_stats {
        cmd::stats::Source::Local
    } else if let Some(s) = &split {
        cmd::stats::Source::Split(s)
    } else if let Some(reason) = unread {
        cmd::stats::Source::LocalOnly(reason)
    } else if store.holds_a_ledger_root()? {
        cmd::stats::Source::LocalOnly(local_only_reason(explicit_given, path != bound))
    } else {
        cmd::stats::Source::Local
    };
    let result = match cli.command {
        // The list is the config's projects and the workspace's groups, and also the projects
        // of the store this directory is bound to.
        Command::Project(cmd::project::Cmd::List { json }) => {
            let default_store = default_state_store_path()?;
            cmd::project::list(
                json,
                &cfg,
                &cwd,
                explicit_for_list,
                &default_store,
                (&store, &path),
            )
        }
        Command::Project(c) => cmd::project::run(&store, c),
        Command::Gate(c) => cmd::gate::run(&store, c),
        Command::Transition(c) => cmd::transition::run(&store, c),
        Command::Record(c) => cmd::record::run(&ctx, c),
        Command::Check(c) => cmd::check::run(&ctx, c),
        Command::Finding(c) => cmd::finding::run(&ctx, c),
        Command::Attempt(c) => cmd::attempt::run(&ctx, &cfg.adapters, &cfg.vendors, c),
        Command::Stats(c) => cmd::stats::run(&store, c, stats_source),
        Command::Manifest(c) => cmd::manifest::run(&store, c, &manifest_binding),
        Command::Github(c) => {
            let separate_ws_store = if matches!(c, cmd::github::Cmd::Pr(_)) {
                let default_ws_store = default_state_store_path()?;
                let ws_store_path = cfg.workspace_state_store(&default_ws_store);
                if same_store(&path, &ws_store_path) {
                    None
                } else {
                    if let Some(dir) = ws_store_path.parent()
                        && !dir.as_os_str().is_empty()
                    {
                        fl_store::private::create_private_dir_all(dir)
                            .with_context(|| format!("could not create {}", dir.display()))?;
                    }
                    Some(fl_store::open_store(&ws_store_path).with_context(|| {
                        format!("could not open the store at {}", ws_store_path.display())
                    })?)
                }
            } else {
                None
            };
            let ws_store = separate_ws_store.as_ref().unwrap_or(&store);
            let default_project = entry.as_ref().and_then(|e| e.inferred_slug());
            cmd::github::run(
                &ctx,
                c,
                entry.as_ref().map(|e| e.root.as_path()),
                ws_store,
                binding.as_ref(),
                cfg.github.as_ref(),
                default_project.as_deref(),
            )
        }
        Command::Routing(c) => cmd::routing::run(&ctx, c, here_for_store.map(|b| b.is_some())),
        Command::Flow(c) => {
            let separate_ws_store = if explicit_given {
                None
            } else {
                let default_ws_store = default_state_store_path()?;
                let ws_store_path = cfg.workspace_state_store(&default_ws_store);
                if same_store(&path, &ws_store_path) {
                    None
                } else {
                    if let Some(dir) = ws_store_path.parent()
                        && !dir.as_os_str().is_empty()
                    {
                        fl_store::private::create_private_dir_all(dir)
                            .with_context(|| format!("could not create {}", dir.display()))?;
                    }
                    Some(fl_store::open_store(&ws_store_path).with_context(|| {
                        format!("could not open the store at {}", ws_store_path.display())
                    })?)
                }
            };
            let ws_store = separate_ws_store.as_ref().unwrap_or(&store);
            cmd::flow::run(&ctx, &cfg.adapters, &cfg.vendors, ws_store, &cwd, c)
        }
        Command::Mcp(_)
        | Command::Agent { .. }
        | Command::State { .. }
        | Command::Role { .. }
        | Command::Wire { .. }
        | Command::Arch { .. }
        | Command::Hub { .. }
        | Command::Store { .. }
        | Command::Recovery(_)
        | Command::Vault { .. }
        | Command::Auth { .. }
        | Command::Watch { .. }
        | Command::Browse(_)
        | Command::Version { .. }
        | Command::Install(_)
        | Command::Doctor(_)
        | Command::Host { .. } => {
            unreachable!("dispatched before opening catalog/tracker store")
        }
    };
    // What the GitHub ledger's reads noted without refusing — a quarantined
    // line skipped (spec §3.3, §3.6) — once each, whatever became of the
    // command.
    if let Some(gl) = &github_ledger {
        for note in gl.take_notes() {
            eprintln!("note: {note}");
        }
    }
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn composed_claude_terminal_preserves_bound_launch_and_resume() {
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        for registry in [
            composed_terminal_adapters(),
            HostVendorAdapterRegistry::default(),
        ] {
            let claude = registry.lookup("claude").unwrap();
            let options = VendorLaunchOptions {
                permission_args: Some(vec!["--add-dir".into(), "a directory".into()]),
                ..VendorLaunchOptions::default()
            };
            let id = "01384920-8123-4345-8956-ef82d763ae38";
            let launch = claude
                .build_launch_spec_with_session_options(
                    "ada",
                    Some(&format!(" {id} ")),
                    Some(" opus[1m] "),
                    Some(" XHigh "),
                    "--fixture prompt",
                    None,
                    options.clone(),
                )
                .unwrap();
            for invalid in ["fixture-session", &format!(" {id} ")] {
                assert!(
                    claude
                        .build_resume_spec_with_options(
                            "ada",
                            invalid,
                            None,
                            None,
                            None,
                            options.clone(),
                        )
                        .is_err(),
                    "resume must use an exact UUID: {invalid:?}"
                );
            }
            let resume = claude
                .build_resume_spec_with_options(
                    "ada",
                    id,
                    Some(" opus[1m] "),
                    Some(" XHigh "),
                    None,
                    options,
                )
                .unwrap();
            assert_eq!(
                &launch.argv[1..],
                [
                    "--remote-control",
                    "--add-dir",
                    "a directory",
                    "--session-id",
                    id,
                    "--name",
                    "Ada",
                    "--model",
                    "opus[1m]",
                    "--effort",
                    "XHigh",
                    "Prompt: --fixture prompt",
                ],
            );
            assert_eq!(
                &resume.argv[1..],
                [
                    "--remote-control",
                    "--add-dir",
                    "a directory",
                    "--resume",
                    id,
                    "--name",
                    "Ada",
                    "--model",
                    "opus[1m]",
                    "--effort",
                    "xhigh",
                ],
            );
        }
    }

    #[test]
    fn composed_codex_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::At;
        use fl_core::permissions::{AutoApproval, Posture};
        use fl_wire::identity::{RouteEntry, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let native = composed_terminal_adapters().lookup(" CODEX ").unwrap();
        let embedded = HostVendorAdapterRegistry::default()
            .lookup("codex")
            .unwrap();
        assert!(format!("{native:?}").contains("CodexTerminalAdapter"));
        assert_eq!(format!("{embedded:?}"), "CodexCliAdapter");
        let entry = RouteEntry {
            persona: "ada".into(),
            route: VendorRoute::Codex {
                thread_id: "fixture-thread".into(),
                cwd: None,
            },
            updated_at: At::from_unix_millis(1),
            identity_at: Some(At::from_unix_millis(1)),
            explicit: true,
            hosted_id: Some("codex:ada".into()),
            hydration_generation: Some("fixture-generation".into()),
            registered_hosted_native_id: Some("fixture-thread".into()),
            external_rebind_from: None,
            pid_start_time: Some(1),
        };
        for adapter in [&native, &embedded] {
            assert!(!adapter.tool_processes_descend_from_cli());
            assert_eq!(adapter.binary_env_var(), Some("FL_WIRE_CODEX_BIN"));
            assert_eq!(adapter.default_binary(), "codex");
            assert!(adapter.supports_remote_control());
            assert_eq!(adapter.remote_control_args("ada"), ["--remote", "unix://"]);
            assert!(adapter.startup_prompt_rules().is_empty());
            assert_eq!(
                adapter.check_thinking_level(None, " Future_effort-2.0 "),
                Ok(())
            );
            assert_eq!(adapter.registration_native_id(&entry.route), None);
            assert!(!adapter.validate_registration(&entry, "ada", "fixture-thread"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "fixture-thread",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `codex` does not support CLI resume launch specs",
            );
        }

        let home = tempfile::tempdir().unwrap();
        let local_bin = home.path().join(".local/bin");
        std::fs::create_dir_all(&local_bin).unwrap();
        let local_codex = local_bin.join("codex");
        std::fs::write(&local_codex, "").unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let launch = |model, effort, prompt, options: VendorLaunchOptions| {
            let build = |adapter: &dyn fl_wire::vendor_adapter::VendorCliAdapter| {
                adapter.build_launch_spec_with_session_options(
                    "ada",
                    Some("fixture-thread"),
                    model,
                    effort,
                    prompt,
                    Some(home.path()),
                    options.clone(),
                )
            };
            let actual = build(native.as_ref()).unwrap();
            assert_eq!(actual, build(embedded.as_ref()).unwrap());
            assert_eq!(actual.argv[0], native.resolve_binary(Some(home.path())));
            if std::env::var_os("FL_WIRE_CODEX_BIN").is_none_or(|bin| bin.is_empty()) {
                assert_eq!(actual.argv[0], local_codex.to_string_lossy());
            }
            assert_eq!(
                actual.env,
                [(
                    "PATH".into(),
                    fl_wire::vendor_adapter::with_local_bin(&local_bin, &path)
                )]
            );
            actual.argv
        };

        let options = VendorLaunchOptions {
            posture: Posture::Auto,
            remote_control: true,
            ..VendorLaunchOptions::default()
        };
        let model = Some(" GPT-custom_5.4 ");
        let effort = Some(" XHigh \n");
        let prompt = "--fixture prompt\nsecond line";
        let compiled = launch(model, effort, prompt, options.clone());
        assert_eq!(
            &compiled[1..],
            [
                "--approve-for-me",
                "--remote",
                "unix://",
                "--model",
                "GPT-custom_5.4",
                "-c",
                "model_reasoning_effort=\"XHigh\"",
                "Prompt: --fixture prompt\nsecond line",
            ],
        );
        let precompiled = launch(
            model,
            effort,
            prompt,
            VendorLaunchOptions {
                permission_args: Some(vec!["-c".into(), "fixture=\"with spaces\"".into()]),
                ..options.clone()
            },
        );
        assert_eq!(&precompiled[1..3], ["-c", "fixture=\"with spaces\""]);
        assert_eq!(&precompiled[3..], &compiled[2..]);
        let local = launch(
            Some("gpt-5[1m]"),
            Some("high low"),
            prompt,
            VendorLaunchOptions {
                remote_control: false,
                permission_args: Some(vec![]),
                ..options.clone()
            },
        );
        assert_eq!(&local[1..], ["Prompt: --fixture prompt\nsecond line"]);

        let longest_effort = format!("{}.0", "e".repeat(62));
        let blank_prompt = " \t\n";
        let inherited = launch(
            None,
            Some(&longest_effort),
            blank_prompt,
            VendorLaunchOptions {
                remote_control: false,
                auto_approval: Some(AutoApproval::AskHuman),
                ..options
            },
        );
        assert_eq!(
            &inherited[1..],
            [
                "-a",
                "on-request",
                "-s",
                "workspace-write",
                "-c",
                r#"approvals_reviewer="user""#,
                "-c",
                &format!("model_reasoning_effort=\"{longest_effort}\""),
                blank_prompt,
            ],
        );
    }

    #[test]
    fn composed_antigravity_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::At;
        use fl_core::permissions::Posture;
        use fl_wire::identity::{RouteEntry, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let registry = composed_terminal_adapters();
        let native = registry.lookup(" ANTIGRAVITY ").unwrap();
        let embedded = HostVendorAdapterRegistry::default()
            .lookup("antigravity")
            .unwrap();
        // Launch output is intentionally equal, so also check which implementation was selected.
        assert!(format!("{native:?}").contains("AntigravityTerminalAdapter"));
        assert_eq!(native.binary_env_var(), Some("FL_WIRE_AGY_BIN"));
        assert_eq!(
            native.normalize_model(Some("Argon-4.0")),
            embedded.normalize_model(Some("Argon-4.0"))
        );
        assert!(native.supports_remote_control());
        assert_eq!(
            native.remote_control_args("ada"),
            embedded.remote_control_args("ada")
        );
        assert_eq!(
            native.startup_prompt_rules(),
            embedded.startup_prompt_rules()
        );
        assert_eq!(
            native.check_thinking_level(Some("gpt-oss-120b"), "high"),
            embedded.check_thinking_level(Some("gpt-oss-120b"), "high"),
        );
        assert!(native.tool_processes_descend_from_cli());
        let route = VendorRoute::Agy {
            conversation_id: "native-id".into(),
            ls_pid: None,
            ls_address: None,
            csrf_token: None,
            agentapi_exe: None,
        };
        for adapter in [&native, &embedded] {
            assert_eq!(adapter.registration_native_id(&route), None);
        }
        let entry = RouteEntry {
            persona: "ada".into(),
            route,
            updated_at: At::from_unix_millis(1),
            identity_at: Some(At::from_unix_millis(1)),
            explicit: true,
            hosted_id: Some("antigravity:ada".into()),
            hydration_generation: Some("fixture-generation".into()),
            registered_hosted_native_id: Some("native-id".into()),
            external_rebind_from: None,
            pid_start_time: Some(1),
        };
        for adapter in [&native, &embedded] {
            assert!(!adapter.validate_registration(&entry, "ada", "native-id"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "native-id",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `antigravity` does not support CLI resume launch specs",
            );
        }

        let launch = |options: VendorLaunchOptions| {
            let model = Some("Argon-4.0-low");
            let level = Some(" HIGH ");
            let prompt = "--a prompt";
            let actual = native.build_launch_spec_with_options(
                "ada",
                model,
                level,
                prompt,
                None,
                options.clone(),
            );
            let expected =
                embedded.build_launch_spec_with_options("ada", model, level, prompt, None, options);
            assert_eq!(actual, expected);
            actual
        };
        let options = VendorLaunchOptions {
            remote_control: true,
            posture: Posture::Plan,
            ..VendorLaunchOptions::default()
        };
        let compiled = launch(options.clone()).unwrap();
        assert_eq!(
            &compiled.argv[1..],
            [
                "--mode",
                "plan",
                "--remote-control",
                "--model",
                "gemini-4-argon-high",
                "--prompt-interactive",
                "Prompt: --a prompt"
            ],
        );
        assert_eq!(compiled.env, [("AGENT_PERSONA".into(), "ada".into())]);
        let ask = VendorLaunchOptions {
            posture: Posture::Ask,
            ..options
        };
        assert!(
            launch(ask.clone())
                .unwrap_err()
                .contains("no explicit ask mode")
        );
        let empty = launch(VendorLaunchOptions {
            permission_args: Some(vec![]),
            ..ask.clone()
        })
        .unwrap();
        assert_eq!(&empty.argv[1..], &compiled.argv[3..]);
        let explicit = launch(VendorLaunchOptions {
            permission_args: Some(vec!["--fixture-flag".into(), "fixture value".into()]),
            ..ask
        })
        .unwrap();
        assert_eq!(&explicit.argv[1..3], ["--fixture-flag", "fixture value"]);
        assert_eq!(&explicit.argv[3..], &empty.argv[1..]);
        let default = launch(VendorLaunchOptions::default()).unwrap();
        assert!(default.argv.iter().any(|arg| arg == "--remote-control"));
        let no_remote = launch(VendorLaunchOptions {
            remote_control: false,
            ..VendorLaunchOptions::default()
        })
        .unwrap();
        let mut expected = default.argv;
        expected.retain(|arg| arg != "--remote-control");
        assert_eq!(no_remote.argv, expected);
    }

    #[test]
    fn composed_grok_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::At;
        use fl_core::permissions::Posture;
        use fl_wire::identity::{RouteEntry, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let registry = composed_terminal_adapters();
        let native = registry.lookup(" GROK ").unwrap();
        let embedded = HostVendorAdapterRegistry::default().lookup("grok").unwrap();
        assert!(format!("{native:?}").contains("GrokTerminalAdapter"));
        assert_eq!(format!("{embedded:?}"), "GrokCliAdapter");
        assert_eq!(native.default_binary(), embedded.default_binary());
        assert_eq!(native.binary_env_var(), Some("FL_WIRE_GROK_BIN"));
        assert!(!native.supports_remote_control());
        assert!(native.remote_control_args("ada").is_empty());
        assert!(native.tool_processes_descend_from_cli());
        assert_eq!(
            native.startup_prompt_rules(),
            embedded.startup_prompt_rules()
        );
        assert_eq!(
            native.check_thinking_level(Some("grok-fixture"), "high"),
            embedded.check_thinking_level(Some("grok-fixture"), "high")
        );
        let route = VendorRoute::Grok {
            session_id: "fixture-native".into(),
            cwd: None,
            tmux_target: None,
            tmux_pane: None,
        };
        let entry = RouteEntry {
            persona: "ada".into(),
            route,
            updated_at: At::from_unix_millis(1),
            identity_at: Some(At::from_unix_millis(1)),
            explicit: true,
            hosted_id: Some("grok:ada".into()),
            hydration_generation: Some("fixture-generation".into()),
            registered_hosted_native_id: Some("fixture-native".into()),
            external_rebind_from: None,
            pid_start_time: Some(1),
        };
        for adapter in [&native, &embedded] {
            assert_eq!(adapter.registration_native_id(&entry.route), None);
            assert!(!adapter.validate_registration(&entry, "ada", "fixture-native"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "fixture-native",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `grok` does not support CLI resume launch specs",
            );
        }

        let launch = |model: &str, options: VendorLaunchOptions| {
            let prompt = "--fixture prompt\nsecond line";
            let actual = native
                .build_launch_spec_with_options(
                    "ada",
                    Some(model),
                    None,
                    prompt,
                    None,
                    options.clone(),
                )
                .unwrap();
            let expected = embedded
                .build_launch_spec_with_options("ada", Some(model), None, prompt, None, options)
                .unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual.env, [("AGENT_PERSONA".into(), "ada".into())]);
            actual.argv
        };
        let options = VendorLaunchOptions {
            posture: Posture::Plan,
            remote_control: true,
            ..VendorLaunchOptions::default()
        };
        assert_eq!(
            &launch(" Grok-fixture_4.7 ", options.clone())[1..],
            [
                "--permission-mode",
                "plan",
                "--model",
                "Grok-fixture_4.7",
                "Prompt: --fixture prompt\nsecond line"
            ]
        );
        let plan = launch(" Grok-fixture_4.7 ", options.clone());
        assert_eq!(
            launch(
                " Grok-fixture_4.7 ",
                VendorLaunchOptions {
                    remote_control: false,
                    ..options.clone()
                }
            ),
            plan
        );
        assert_eq!(
            &launch(
                "grok-fixture[1m]",
                VendorLaunchOptions {
                    permission_args: Some(vec![]),
                    ..options.clone()
                }
            )[1..],
            ["Prompt: --fixture prompt\nsecond line"]
        );
        assert_eq!(
            &launch(
                "grok-fixture[1m]",
                VendorLaunchOptions {
                    permission_args: Some(vec!["--fixture-flag".into(), "fixture value".into()]),
                    ..options
                }
            )[1..],
            [
                "--fixture-flag",
                "fixture value",
                "Prompt: --fixture prompt\nsecond line"
            ]
        );
    }

    #[test]
    fn composed_muse_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::permissions::Posture;
        use fl_wire::identity::{RouteTable, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let registry = composed_terminal_adapters();
        let native = registry.lookup(" MUSE ").unwrap();
        let embedded = HostVendorAdapterRegistry::default().lookup("muse").unwrap();
        assert!(format!("{native:?}").contains("MuseTerminalAdapter"));
        assert_eq!(format!("{embedded:?}"), "MuseCliAdapter");
        assert_eq!(native.default_binary(), embedded.default_binary());
        assert_eq!(native.binary_env_var(), Some("FL_WIRE_MUSE_BIN"));
        assert!(!native.supports_remote_control());
        assert!(native.remote_control_args("ada").is_empty());
        assert!(native.startup_prompt_rules().is_empty());
        assert!(native.tool_processes_descend_from_cli());
        assert_eq!(native.check_thinking_level(None, " HIGH "), Ok(()));
        assert_eq!(
            native.check_thinking_level(None, " extreme "),
            embedded.check_thinking_level(None, " extreme ")
        );
        let route = VendorRoute::Muse {
            session_id: "fixture-native".into(),
            cwd: None,
            tmux_target: Some("muse:ada".into()),
            tmux_pane: None,
        };
        let mut routes = RouteTable::default();
        routes.upsert("ada", route, fl_core::at::At::from_unix_millis(1));
        let entry = routes.get("ada").unwrap();
        for adapter in [&native, &embedded] {
            assert_eq!(adapter.registration_native_id(&entry.route), None);
            assert!(!adapter.validate_registration(entry, "ada", "fixture-native"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "fixture-native",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `muse` does not support CLI resume launch specs",
            );
        }

        let launch = |posture, permission_args: Option<&[&str]>| {
            let options = VendorLaunchOptions {
                posture,
                remote_control: true,
                permission_args: permission_args
                    .map(|args| args.iter().map(|&arg| arg.into()).collect()),
                ..VendorLaunchOptions::default()
            };
            let build = |adapter: &dyn fl_wire::vendor_adapter::VendorCliAdapter| {
                adapter.build_launch_spec_with_options(
                    "ada",
                    Some(" Muse-Spark "),
                    Some(" HIGH "),
                    "--fixture prompt\nsecond line",
                    None,
                    options.clone(),
                )
            };
            let actual = build(&*native);
            assert_eq!(actual, build(&*embedded));
            actual
        };
        let compiled = ["--approval-mode", "on-request", "--approval-judge", "on"];
        let mut sandbox_off = compiled.to_vec();
        sandbox_off.push("--disable-sandbox");
        let mut sandbox_on = compiled.to_vec();
        sandbox_on.extend(["--sandbox-network", "enabled"]);
        for (given, expected) in [
            (None, sandbox_off.as_slice()),
            (Some(sandbox_off.as_slice()), sandbox_off.as_slice()),
            (Some(sandbox_on.as_slice()), sandbox_on.as_slice()),
            (Some([].as_slice()), [].as_slice()),
        ] {
            let spec = launch(Posture::Auto, given).unwrap();
            assert_eq!(
                &spec.argv[1..5],
                ["--model", "muse-spark-1.3", "--reasoning-effort", "high"]
            );
            assert_eq!(&spec.argv[5..spec.argv.len() - 1], expected);
            assert_eq!(
                spec.argv.last().unwrap(),
                "Prompt: --fixture prompt\nsecond line"
            );
            assert_eq!(
                spec.env,
                [
                    ("AGENT_PERSONA".into(), "ada".into()),
                    ("MUSE_NO_AUTO_UPDATE".into(), "1".into())
                ]
            );
        }
        assert!(
            launch(Posture::Plan, None)
                .unwrap_err()
                .contains("plan needs a caller-verified read-only permission profile")
        );
    }

    #[test]
    fn composed_ollama_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::permissions::Posture;
        use fl_wire::identity::{RouteTable, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let vendor_alias = " OLLAMA ";
        let native = composed_terminal_adapters().lookup(vendor_alias).unwrap();
        let embedded = HostVendorAdapterRegistry::default()
            .lookup(vendor_alias)
            .unwrap();
        assert!(format!("{native:?}").contains("OllamaTerminalAdapter"));
        assert_eq!(format!("{embedded:?}"), "OllamaCliAdapter");
        assert_eq!(native.default_binary(), "ollama");
        assert_eq!(native.binary_env_var(), Some("FL_WIRE_OLLAMA_BIN"));
        assert!(!native.supports_remote_control());
        assert!(native.remote_control_args("ada").is_empty());
        assert!(native.startup_prompt_rules().is_empty());
        assert!(native.tool_processes_descend_from_cli());
        let effort = native.check_thinking_level(None, "high");
        assert_eq!(effort, embedded.check_thinking_level(None, "high"));
        assert!(
            effort
                .unwrap_err()
                .contains("does not support thinking_level")
        );

        let route = VendorRoute::HostCli {
            vendor: "ollama".into(),
            session_id: "fixture-native".into(),
            cwd: None,
            tmux_target: Some("Ada:ollama".into()),
            tmux_pane: None,
        };
        let mut routes = RouteTable::default();
        routes.upsert("ada", route, fl_core::at::At::from_unix_millis(1));
        let entry = routes.get("ada").unwrap();
        for adapter in [&native, &embedded] {
            assert_eq!(adapter.registration_native_id(&entry.route), None);
            assert!(!adapter.validate_registration(entry, "ada", "fixture-native"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "fixture-native",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `ollama` does not support CLI resume launch specs",
            );
        }

        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let local_binary = home.join(".local/bin/ollama");
        std::fs::create_dir_all(local_binary.parent().unwrap()).unwrap();
        std::fs::write(&local_binary, "").unwrap();
        let binary = embedded.resolve_binary(Some(home));
        assert_eq!(native.resolve_binary(Some(home)), binary);
        if std::env::var_os("FL_WIRE_OLLAMA_BIN").is_none_or(|path| path.is_empty()) {
            assert_eq!(binary, local_binary.to_string_lossy());
            assert_eq!(native.resolve_binary(None), "ollama");
        }
        let launch = |model, prompt, options: VendorLaunchOptions| {
            let actual = native.build_launch_spec_with_options(
                "ada",
                model,
                None,
                prompt,
                Some(home),
                options.clone(),
            );
            let expected = embedded.build_launch_spec_with_options(
                "ada",
                model,
                None,
                prompt,
                Some(home),
                options,
            );
            assert_eq!(actual, expected);
            actual
        };
        let check = |model, prompt, options, expected_args: &[&str]| {
            let spec = launch(model, prompt, options).unwrap();
            assert_eq!(spec.argv[0], binary);
            assert_eq!(&spec.argv[1..], expected_args);
            assert_eq!(
                spec.env,
                [
                    ("AGENT_PERSONA".into(), "ada".into()),
                    (
                        "PATH".into(),
                        fl_wire::vendor_adapter::with_local_bin(
                            local_binary.parent().unwrap(),
                            &std::env::var("PATH").unwrap_or_default(),
                        )
                    )
                ]
            );
        };
        let auto = VendorLaunchOptions {
            remote_control: true,
            ..VendorLaunchOptions::default()
        };
        let model = Some(" hf.co/org/model:Q4_K_M ");
        check(
            model,
            "--fixture prompt\nsecond line  ",
            auto.clone(),
            &[
                "run",
                "hf.co/org/model:Q4_K_M",
                "Prompt: --fixture prompt\nsecond line  ",
            ],
        );
        for model in [None, Some("  "), Some("-invalid")] {
            assert_eq!(native.normalize_model(model).as_deref(), Some("llama3.2"));
            check(model, " \n\t", auto.clone(), &["run", "llama3.2"]);
        }
        let plan = VendorLaunchOptions {
            posture: Posture::Plan,
            ..auto
        };
        assert!(
            launch(model, "", plan.clone())
                .unwrap_err()
                .contains("no permission flags exist for it")
        );
        check(
            model,
            "",
            VendorLaunchOptions {
                permission_args: Some(vec![]),
                ..plan.clone()
            },
            &["run", "hf.co/org/model:Q4_K_M"],
        );
        check(
            model,
            "  fixture prompt  ",
            VendorLaunchOptions {
                permission_args: Some(vec!["--fixture-flag".into(), "fixture value".into()]),
                ..plan
            },
            &[
                "run",
                "hf.co/org/model:Q4_K_M",
                "--fixture-flag",
                "fixture value",
                "  fixture prompt  ",
            ],
        );
    }

    #[test]
    fn composed_lemonade_terminal_keeps_wire_launch_and_admission_behavior() {
        use fl_core::permissions::Posture;
        use fl_wire::identity::{RouteTable, VendorRoute};
        use fl_wire::vendor_adapter::{HostVendorAdapterRegistry, VendorLaunchOptions};

        let vendor_alias = " LEMONADE ";
        let native = composed_terminal_adapters().lookup(vendor_alias).unwrap();
        let embedded = HostVendorAdapterRegistry::default()
            .lookup(vendor_alias)
            .unwrap();
        assert!(format!("{native:?}").contains("LemonadeTerminalAdapter"));
        assert_eq!(format!("{embedded:?}"), "LemonadeCliAdapter");
        assert_eq!(native.default_binary(), "lemonade");
        assert_eq!(native.binary_env_var(), Some("FL_WIRE_LEMONADE_BIN"));
        assert!(!native.supports_remote_control());
        assert!(native.remote_control_args("ada").is_empty());
        assert!(native.startup_prompt_rules().is_empty());
        assert!(native.tool_processes_descend_from_cli());
        let effort = native.check_thinking_level(None, "high");
        assert_eq!(effort, embedded.check_thinking_level(None, "high"));
        assert!(
            effort
                .unwrap_err()
                .contains("does not support thinking_level")
        );

        let route = VendorRoute::HostCli {
            vendor: "lemonade".into(),
            session_id: "fixture-native".into(),
            cwd: None,
            tmux_target: Some("Ada:lemonade".into()),
            tmux_pane: None,
        };
        let mut routes = RouteTable::default();
        routes.upsert("ada", route, fl_core::at::At::from_unix_millis(1));
        let entry = routes.get("ada").unwrap();
        for adapter in [&native, &embedded] {
            assert_eq!(adapter.registration_native_id(&entry.route), None);
            assert!(!adapter.validate_registration(entry, "ada", "fixture-native"));
            assert_eq!(
                adapter
                    .build_resume_spec_with_options(
                        "ada",
                        "fixture-native",
                        None,
                        None,
                        None,
                        VendorLaunchOptions::default(),
                    )
                    .unwrap_err(),
                "vendor `lemonade` does not support CLI resume launch specs",
            );
        }

        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let local_bin = home.join(".local/bin");
        let local_binary = local_bin.join("lemonade");
        std::fs::create_dir_all(&local_bin).unwrap();
        std::fs::write(&local_binary, "").unwrap();
        let binary = embedded.resolve_binary(Some(home));
        assert_eq!(native.resolve_binary(Some(home)), binary);
        if std::env::var_os("FL_WIRE_LEMONADE_BIN").is_none_or(|path| path.is_empty()) {
            assert_eq!(binary, local_binary.to_string_lossy());
            assert_eq!(native.resolve_binary(None), "lemonade");
        }

        let launch = |model, prompt, options: VendorLaunchOptions| {
            let actual = native.build_launch_spec_with_options(
                "ada",
                model,
                None,
                prompt,
                Some(home),
                options.clone(),
            );
            let expected = embedded.build_launch_spec_with_options(
                "ada",
                model,
                None,
                prompt,
                Some(home),
                options,
            );
            assert_eq!(actual, expected);
            actual
        };
        let check = |model, prompt, options, expected_args: &[&str]| {
            let spec = launch(model, prompt, options).unwrap();
            assert_eq!(spec.argv[0], binary);
            assert_eq!(&spec.argv[1..3], ["--no-discovery", "--host"]);
            assert_eq!(spec.argv[4], "--port");
            assert_eq!(spec.argv[6], "chat");
            assert_eq!(&spec.argv[7..], expected_args);
            assert_eq!(
                spec.env,
                [
                    ("AGENT_PERSONA".into(), "ada".into()),
                    (
                        "PATH".into(),
                        fl_wire::vendor_adapter::with_local_bin(
                            &local_bin,
                            &std::env::var("PATH").unwrap_or_default(),
                        )
                    )
                ]
            );
        };
        let auto = VendorLaunchOptions {
            remote_control: true,
            ..VendorLaunchOptions::default()
        };
        let model = Some(" qwen3.5_9b ");
        let prompt = " --system fixture prompt\nsecond line  ";
        check(
            model,
            prompt,
            auto.clone(),
            &["--system", prompt, "qwen3.5_9b"],
        );
        let long_model = "a".repeat(65);
        for invalid in [
            None,
            Some("  "),
            Some("-invalid"),
            Some("org/model"),
            Some("model[1m]"),
            Some(long_model.as_str()),
        ] {
            assert_eq!(
                native.normalize_model(invalid).as_deref(),
                Some("Gemma-4-26B-A4B-it-GGUF")
            );
            check(invalid, " \n\t", auto.clone(), &["Gemma-4-26B-A4B-it-GGUF"]);
        }
        let plan = VendorLaunchOptions {
            posture: Posture::Plan,
            ..auto
        };
        assert!(
            launch(model, "", plan.clone())
                .unwrap_err()
                .contains("no permission flags exist for it")
        );
        check(
            model,
            "",
            VendorLaunchOptions {
                permission_args: Some(vec![]),
                ..plan.clone()
            },
            &["qwen3.5_9b"],
        );
        check(
            model,
            prompt,
            VendorLaunchOptions {
                permission_args: Some(vec!["--fixture-flag".into(), "fixture value".into()]),
                ..plan
            },
            &[
                "--fixture-flag",
                "fixture value",
                "--system",
                prompt,
                "qwen3.5_9b",
            ],
        );
    }

    #[test]
    fn a_hook_that_cannot_start_does_not_block_the_agent() {
        assert_eq!(hook_exit_code(Err(anyhow::anyhow!("bad config"))), 1);
        assert_eq!(hook_exit_code(Ok(0)), 0);
    }

    #[test]
    fn empty_fl_db_is_unset() {
        assert_eq!(explicit_db_from(None, Some("".into())), None);
        assert_eq!(
            explicit_db_from(None, Some("/x/y.redb".into())),
            Some(PathBuf::from("/x/y.redb"))
        );
        assert_eq!(
            explicit_db_from(Some("/f.redb".into()), Some("/x".into())),
            Some(PathBuf::from("/f.redb"))
        );
        // An empty `--db` is unset too: `$FL_DB`, if set, takes over.
        assert_eq!(explicit_db_from(Some("".into()), None), None);
        assert_eq!(explicit_db_from(Some("".into()), Some("".into())), None);
        assert_eq!(
            explicit_db_from(Some("".into()), Some("/x/y.redb".into())),
            Some(PathBuf::from("/x/y.redb"))
        );
    }

    use super::*;

    #[test]
    fn an_api_override_is_refused_unless_https_or_this_machine() {
        for url in [
            "http://127.0.0.1:1@example.com",
            "http://localhost:x@example.com/",
            "https://user@ghe.example/api/v3",
            "http://127.0.0.1.example.com",
            "http://example.com",
            "ftp://127.0.0.1/",
            "127.0.0.1:8080",
            "",
        ] {
            let err = api_override_host(url).expect_err(url);
            assert!(format!("{err:#}").contains("https://"), "{url}: {err:#}");
        }
    }

    fn entry(root: &str, store: &str, github: Option<&str>) -> config::Entry {
        config::Entry {
            name: None,
            root: PathBuf::from(root),
            store: PathBuf::from(store),
            tracker: github.map(|g| config::TrackerBinding {
                github: g.into(),
                credential: config::Credential::Env,
                ledger: None,
            }),
            state: None,
            cwd: None,
        }
    }

    /// Two entries naming one store with different
    /// trackers leave the store's tracker unknown, from either root.
    #[test]
    fn entries_sharing_a_store_but_not_a_tracker_are_refused() {
        let a = entry("/a", "/s/shared.redb", Some("acme/widgets"));
        let b = entry("/b", "/s/shared.redb", None);
        let entries = [a.clone(), b.clone()];
        for here in [&a, &b] {
            let err = tracker_for(Path::new("/s/shared.redb"), Some(here), &entries, false)
                .expect_err("the store's tracker is ambiguous");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("more than one tracker")
                    && msg.contains("/a -> GitHub `acme/widgets`")
                    && msg.contains("/b -> the store's own tracker"),
                "{msg}"
            );
        }
    }

    // The ledger is part of a store's one tracker: two entries naming one
    // store and one repository, one with the GitHub ledger and one
    // without, are refused, naming which is which.
    #[test]
    fn entries_sharing_a_store_but_not_a_ledger_are_refused_naming_each() {
        let mut a = entry("/a", "/s/shared.redb", Some("acme/widgets"));
        a.tracker.as_mut().unwrap().ledger = Some(config::LedgerChoice::Github);
        let b = entry("/b", "/s/shared.redb", Some("acme/widgets"));
        let entries = [a.clone(), b];
        let msg = format!(
            "{:#}",
            tracker_for(Path::new("/s/shared.redb"), Some(&a), &entries, false).unwrap_err()
        );
        assert!(msg.contains("more than one tracker"), "{msg}");
        assert!(
            msg.contains("/a -> GitHub `acme/widgets` with its GitHub ledger"),
            "{msg}"
        );
        assert!(msg.contains("/b -> GitHub `acme/widgets`"), "{msg}");
        assert!(!msg.contains("/b -> GitHub `acme/widgets` with"), "{msg}");
    }

    #[test]
    fn the_tracker_is_the_chosen_stores_and_unbound_stores_mix_as_before() {
        let p = entry("/p", "/s/p.redb", Some("acme/widgets"));
        let q = entry("/q", "/s/q.redb", None);
        let r = entry("/r", "/s/r.redb", None);
        let entries = [p.clone(), q.clone(), r.clone()];
        let got = tracker_for(Path::new("/s/p.redb"), Some(&p), &entries, false).unwrap();
        assert_eq!(got.map(|t| t.github).as_deref(), Some("acme/widgets"));
        // Two local projects: an IRI may send one's command to the other's
        // store, as it always could.
        assert_eq!(
            tracker_for(Path::new("/s/r.redb"), Some(&q), &entries, false).unwrap(),
            None
        );
        assert_eq!(
            tracker_for(Path::new("/s/r.redb"), None, &entries, false).unwrap(),
            None
        );
        // `--db` naming a GitHub-bound store from elsewhere says to drop it.
        let msg = format!(
            "{:#}",
            tracker_for(Path::new("/s/p.redb"), Some(&q), &entries, true).unwrap_err()
        );
        assert!(msg.contains("without --db"), "{msg}");
    }

    #[test]
    fn an_api_override_to_https_or_this_machine_is_accepted_naming_the_host() {
        for (url, host) in [
            ("http://127.0.0.1:43227", "127.0.0.1"),
            ("http://localhost:43227", "localhost"),
            ("http://[::1]:43227/", "[::1]"),
            ("https://ghe.example/api/v3", "ghe.example"),
        ] {
            assert_eq!(api_override_host(url).unwrap(), host, "{url}");
        }
    }

    // Routing spec decision 12: a routed project uses the local ledger.
    #[test]
    fn a_routed_store_whose_binding_names_the_github_ledger_is_refused() {
        let mut b = entry("/a", "/s.redb", Some("acme/widgets"))
            .tracker
            .unwrap();
        assert!(
            refuse_routed_github_ledger(true, Some(&b)).is_ok(),
            "the local ledger is fine"
        );
        b.ledger = Some(config::LedgerChoice::Github);
        let msg = format!(
            "{:#}",
            refuse_routed_github_ledger(true, Some(&b)).unwrap_err()
        );
        assert!(
            msg.contains("a routed project keeps its runs and decisions in the local ledger"),
            "{msg}"
        );
        assert!(
            refuse_routed_github_ledger(false, Some(&b)).is_ok(),
            "unrouted: as before"
        );
        assert!(refuse_routed_github_ledger(true, None).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn db_path_creates_a_private_directory_and_leaves_an_existing_one_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let tmp = tempfile::TempDir::new().unwrap();

        // A directory the user made keeps whatever mode it has.
        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (path, confined) = db_path(Some(shared.join("fl.redb")), None).unwrap();
        assert!(confined);
        assert_eq!(path, shared.join("fl.redb"));
        assert_eq!(
            mode(&shared),
            0o755,
            "an existing directory is not chmodded"
        );

        // A directory db_path creates is private; the parent it sat in is untouched.
        let (path, _) = db_path(Some(shared.join("fl/fl.redb")), None).unwrap();
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(mode(&shared), 0o755);

        // The configured and default routes create it the same way.
        let (path, confined) = db_path(None, Some(shared.join("cfg/app.redb"))).unwrap();
        assert!(!confined);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn ambiguous_project_slug_entries_in_config_are_refused() {
        let a = entry("/work/alpha/widgets", "/s/a.redb", None);
        let b = entry("/work/beta/widgets", "/s/b.redb", Some("acme/widgets"));
        let err = config::entry_by_slug(&[a, b], "widgets").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("widgets"), "{msg}");
        assert!(msg.contains("/work/alpha/widgets -> /s/a.redb"), "{msg}");
        assert!(msg.contains("/work/beta/widgets -> /s/b.redb"), "{msg}");
    }
}
