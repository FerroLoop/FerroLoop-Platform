# FerroLoop Platform

<p align="center">
  <img src="docs/assets/ferroloop-hero.jpg" alt="Agent Orchestration Platform" width="100%" />
</p>

**FerroLoop Platform** by [FerroLoop](https://ferroloop.ai) gates the actions that
cost you. You declare what has to be true before a step may happen. The `fl` command checks
those conditions against your working tree and refuses the step when a check fails.

---

## What fl does

Self-hosted and local-first: the store is one file on your machine, and the GitHub tracker and
ledger are options you turn on per project.

* **Executable gates.** A gate names a population to examine (a glob, the files changed since a
  git ref, or the output of a program) and a program to run over it. A gate that examined
  nothing fails; it does not pass. `fl check` evaluates gates without moving anything and exits
  `0` (pass), `1` (a gate failed) or `2` (the check could not run).
* **Records and transitions.** A record is a unit of work in one of the states `todo`, `doing`,
  `review`, `done` or `needs_human`. A transition names the states it moves between, the gates
  that must pass first, and a regret level (`low` or `high`). `fl record move` refuses a move
  whose gates fail. Findings follow the same rule: `fl finding reproduce` is refused unless a
  gate currently fails.
* **DAG workflows (`fl flow`).** Author, import and execute multi-step workflow graphs, with
  gate checks, review loops, and human sign-off (`approve` / `reject`) on steps that need it.
* **Execution harnesses (`fl attempt`).** Run one attempt against a record through a vendor
  CLI adapter (`claude`, `codex`, `antigravity`, `muse` or `grok`) under a time limit and spend
  ceiling, and record the outcome, duration, tokens and cost. `fl stats` aggregates them.
* **MCP catalog (`fl mcp`).** One committed catalog of a project's MCP servers,
  `.fl/mcp.toml`, written into each of those five CLIs' own config files
  ([docs/mcp.md](docs/mcp.md)).
* **Architecture conformance (`fl arch`).** Validates `.fl/architecture.toml`, checks Cargo
  workspace dependencies and source imports against it, and exports LikeC4 DSL.
* **And more.** `fl wire` (agent messaging), `fl state` (agent memory), `fl github` (issue
  tracker, ledger and pull-request policy), `fl vault` (secrets vault and MCP gateway), `fl auth`
  (signed, scoped, expiring Owner warrants), `fl hub` (HTTP/WebSocket daemon behind the FerroDeck
  web app), `fl agent`, `fl routing` and `fl manifest`. `fl --help` lists every command.

---

## The Ferro Suite

The seven components live in the monorepo under `components/`. The platform build uses
FerroHost directly through Cargo path dependencies and builds the other six subsystems from
the integrated sources listed below. Those six also have independent Cargo workspaces under
`components/`. FerroDeck also has a standalone UI package in `components/FerroDeck/ui/`.

| Part | Website | What it is | Source used by the platform build |
| --- | --- | --- | --- |
| [FerroDeck](components/FerroDeck/) | [ferroloop.ai/ferrodeck](https://ferroloop.ai/ferrodeck) | The command-center web app (React PWA) for supervising coding agents, and the hub daemon that serves it. | `ui/`, `crates/hub` |
| [FerroHost](components/FerroHost/) | [ferroloop.ai/ferrohost](https://ferroloop.ai/ferrohost) | Runs and supervises local agent sessions. Its host daemon, local protocol, and native runtime adapters support session launch, terminal control, and vendor discovery. | `components/FerroHost` |
| [FerroStore](components/FerroStore/) | [ferroloop.ai/ferrostore](https://ferroloop.ai/ferrostore) | The embedded store: the redb-backed local store and the single-file `.fls` store (documents, queue, tables, vectors). | `crates/store` |
| [FerroState](components/FerroState/) | [ferroloop.ai/ferrostate](https://ferroloop.ai/ferrostate) | Durable agent memory. The `fl-state` crate re-exports the state model and code index from `fl-core` and the redb backend from `fl-store`, and adds ranked recall and sensitivity redaction. | `crates/core` (state modules), `crates/store`, `fl state` in `crates/cli`, redaction in `crates/hub` |
| [FerroWire](components/FerroWire/) | [ferroloop.ai/ferrowire](https://ferroloop.ai/ferrowire) | Agent-to-agent messaging transport: the local daemon, peer relay, route table and push to vendor CLIs. Its message model and mailbox traits come from `fl-core`. | `crates/wire` |
| [FerroTrack](components/FerroTrack/) | [ferroloop.ai/ferrotrack](https://ferroloop.ai/ferrotrack) | Two-tier tracking: GitHub Issues as a tier, the `fl/ledger` branch, and the pull-request client. | `crates/github` |
| [FerroGate](components/FerroGate/) | [ferroloop.ai/ferrogate](https://ferroloop.ai/ferrogate) | The zero-knowledge secrets vault, credential proxy and API-to-MCP gateway. | `crates/gate` |
| [FerroWatch](https://github.com/Artificial-Humanity/FerroWatch) | [ferroloop.ai/ferrowatch](https://ferroloop.ai/ferrowatch) | Observability and monitoring. The `fl-watch` crate computes telemetry rollups, agent liveness and alerts, and balances subscription usage; the `fl watch` CLI (`status`, `rollups`, `liveness`, `alerts`, `balance`) and the hub's `/api/v1/watch/*` routes serve them. The move to the standalone repository is in progress. | `crates/watch`, `fl watch` in `crates/cli`, `crates/hub` (`watch_api.rs`, `balance_api.rs`) |

See [Repository layout](docs/getting-started.md#repository-layout) for the build entry points.

---

## Installation

The goal is to install, uninstall, or install component by component. Today the only route is
building from source.

* Rust 1.98+ (edition 2024) and Cargo
* git: a project is any directory, a repository or not. Gates, flows and manifests stamp a
  commit, so they need the project to be a git working tree with at least one commit
* Optional: an execution CLI (`claude`, `codex`, `agy`, `muse` or `grok`), for `fl attempt` and
  `fl flow`
* Optional: Node.js and npm, to build the FerroDeck bundle in `ui/` (the `Dockerfile` builds it
  with Node.js 22)
* Optional: a GitHub repository and a token or GitHub App, for the tracker, ledger and
  `fl github pr`

```console
git clone https://github.com/FerroLoop/FerroLoop-Platform.git
cd FerroLoop-Platform
cargo build --release          # the binary is target/release/fl
(cd ui && npm install && npm run build)   # optional: FerroDeck bundle, ui/dist/
```

A standard clone contains everything needed from this repository for a source build.

---

## Quick start

Run these at the root of a git repository with at least one commit, with `fl` on your `PATH`
(otherwise use `target/release/fl`). The handles `1` below assume a fresh store; otherwise use
the handles `fl project add` and `fl gate add` print.

```console
fl project add .
fl gate add --project 1 --name config-parses --kind command --glob "config/*.json" \
    --program python3 --arg=-c --arg="import json,sys;[json.load(open(p)) for p in sys.argv[1:]]"
fl transition add --project 1 --name launch --from review --to done --regret high --gate 1
fl check launch --project 1
```

[docs/getting-started.md](docs/getting-started.md) walks through this end to end, with real
output and a refusal. A store `fl` creates is private to your Unix user: file mode `0600`,
directory `0700`. `FL_QUIET_STORE_PERMS=1` silences the warning about an existing store that
others can reach. Which store `fl` opens, and the permission details, are in
[Where the store lives](docs/getting-started.md#where-the-store-lives).

---

## Roadmap

* Native desktop and mobile packaging for FerroDeck (Tauri 2), next to the PWA that
  `fl hub serve` serves.
* Multi-hub federation across tailnets for `fl wire` and `fl hub`.
* A cherry-pick installer: install `fl` and optional components without building from source.
* FerroWatch: extraction into its own repository.

---

## Documentation

* [docs/getting-started.md](docs/getting-started.md) — build the CLI and gate a real action; where the store lives; the monorepo layout.
* [docs/installer.md](docs/installer.md) — install a source revision, including older revisions with a pinned FerroHost submodule.
* [docs/sharing-gates.md](docs/sharing-gates.md) — share a project's gates with other machines through a committed manifest.
* [docs/github-tracker.md](docs/github-tracker.md) — keep a project's records and findings in a GitHub repository's Issues.
* [docs/github-ledger.md](docs/github-ledger.md) — publish each decision's evidence to the tracker's repository.
* [docs/routing.md](docs/routing.md) — keep developer-level items in the local store and human-level items in GitHub.
* [docs/mcp.md](docs/mcp.md) — one committed catalog of a project's MCP servers, written into each agent CLI's own file.
* [docs/hub-home-and-artifacts.md](docs/hub-home-and-artifacts.md) — where the Hub keeps its data and artifact registry, per-project artifact directories, and relocating them.
* [docs/vendor-runtimes.md](docs/vendor-runtimes.md) — on-disk session, transcript and prompt-delivery shapes of the five vendor CLIs.
* [docs/README.md](docs/README.md) — index of the public documentation directory.
* [AGENTS.md](AGENTS.md) — working rules, core stack matrix, and file-naming conventions for agents and contributors.
* [WORKFLOW.md](WORKFLOW.md) — development workflow, review requirements, and commit conventions.
* [PERSONA.md](PERSONA.md) — developer persona and domain expertise.

---

## License

Licensed under [Apache-2.0](LICENSE).
