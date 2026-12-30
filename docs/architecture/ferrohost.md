# FerroHost vendor adapter architecture

FerroHost lives in the Agent Orchestration Platform monorepo. The layout and deployment
sections describe the current checkout. The original decisions for #635 date to 2026-11-28,
including the submodule phase recorded in sections 8 and 9.

## 1. Goals

The owner gave these goals (2026-11-26 and 2026-11-28):

1. **FerroLoop knows no vendors.** Outside the adapters, FerroLoop and the systems connected to it know as little about vendors as possible. Example: the model list in FerroDeck's spin-up dialog comes from the adapter, and the adapter asks the vendor (its CLI, a web API, an inference server). This is a pattern for every vendor touchpoint, not only for the model list.
2. **One repository for the adapters.** A single GitHub repository holds the host adapters, with one directory for each vendor: Claude, Codex, Antigravity, Muse, Grok and locally hosted models.
3. **Inside each vendor, a split by touchpoint.** The code that touches FerroWire, FerroStore, FerroHost, the Hub and the other systems is kept apart. Some overlap inside one vendor's directory is acceptable.
4. **Cleaner development.** A vendor CLI update, or an inference engine update, changes one directory. Tests find the defect in that directory.
5. **Cleaner deployment.** A vendor fix can ship without a broad FerroLoop change.

## 2. Baseline before the adapter split

Survey of `main` at `a24ad898` (2026-11-28).

* **The host is already vendor-neutral.** `crates/host` and `crates/host-proto` (about 42,500 lines with tests) host and supervise a child process. They contain no vendor logic.
* **There are four adapter mechanisms, and most vendor logic uses none of them.**

  | Mechanism | Place | Used for |
  |---|---|---|
  | `VendorHostAdapter` | `crates/core/src/vendor_adapter.rs` | Launch, auth probe, Claude transcripts. Only Claude and Codex implement it. Most of its methods (turn delivery, readiness, catalog, teardown) have no caller. |
  | `VendorVersionAdapter` | `crates/core/src/vendor_adapter.rs` (moved to `ferrohost/contracts/src/doctor.rs` as `Doctor` in #651) | Versions, update policy, Doctor. All five CLIs. Fully trait-driven. |
  | `VendorCliAdapter` | `crates/wire/src/vendor_adapter.rs` | Launch specs for seven vendors. Its interrupt, reset and paste methods disagree with what the dispatcher does. |
  | `VendorDescriptor` | `crates/core/src/vendor.rs` | Display names, MCP paths, environment prefixes. FerroDeck never receives it. |

  The table shows `main` at the time of the survey. The `VendorHostAdapter` contract now
  lives with `Launch` and `Session` in FerroHost's contracts crate. Core re-exports it and
  owns the hosted registry and `RuntimePort`. Wire owns `VendorCliAdapter` and composes it
  with the native terminal contracts.

* **A closed enum carries vendor identity.** `VendorRoute` (`crates/wire/src/identity.rs`) has one variant for each vendor. It is saved in `routes.json`. `git grep VendorRoute -- crates` finds it on 1,043 lines, tests included. 835 of those lines name a variant (`VendorRoute::Claude` and the others). Outside separate test files, Wire has 507 such lines, the Hub 184 and the CLI 86. Those figures still include test modules inside source files.
* **Vendor logic outside any adapter** (approximate lines of production code):

  | Area | Vendor-specific content | Lines |
  |---|---|---|
  | Wire discovery | Reads `~/.claude`, `~/.codex`, `~/.gemini`, `~/.muse`, `~/.grok` | 2,300 |
  | Wire delivery | Claude socket and bound host, Codex queue and app-server control, Antigravity RPC, Muse, Grok | 3,300 |
  | Wire screen and paste | Ready, busy and sign-in detection; paste engine with Claude and Muse branches | 2,300 |
  | Hub discovery | Model lists, quota, context windows, transcript parsing for every vendor | 4,800 |
  | Hub lifecycle | Codex home and trust, Claude resume, Muse windows, startup-prompt answers, remodel | 2,800 |
  | Hub quota and usage | Claude OAuth usage, Antigravity language server, usage log scanners | 1,850 |
  | Core | Permission compilers for five vendors, local and cloud provider enums | 3,500 |
  | CLI | Hook payload sniffing, MCP config paths | 1,100 |
  | FerroDeck | Vendor picker, model lists, effort lists, permission previews, labels, colours | about 1,000 |

* **FerroDeck has no live catalog.** The spin-up dialog uses model lists written in the UI. Three effort lists disagree (UI, Hub, adapters). No endpoint returns a vendor's models, efforts, context windows or permission modes.
* **Useful groundwork exists.** `crates/core/src/install/arch_check.rs` already stops the Hub, Wire and the host from depending on `fl-vendor-adapters`, and keeps a legacy allowlist that must not grow. Version and Doctor logic shows that a fully trait-driven vendor area works.
* **Deployment assumes one repository.** One `fl` binary runs the Hub, Wire and the host (`fl host serve`), and seat supervisors run that same binary again. The installer builds one commit offline and leaves submodules empty. The build stamp (`crates/core/build/stamp.rs`) assumes one repository. The six existing submodules are snapshots that have drifted since 2026-11-01. FerroHost must not repeat that.

## 3. Principles

1. **Vendor ignorance.** Outside FerroHost, a vendor is an opaque `VendorId` plus the data its adapter returns. Shared code has no vendor names, no vendor paths and no vendor variants. A CI check enforces this (section 7).
2. **Adapters describe themselves.** Each adapter returns a descriptor (name, label, icon and colour token) and live catalogs (models, efforts, context windows, permission modes, launch options). FerroLoop shows what it receives. FerroDeck builds its menus and forms from it.
3. **One contract for each touchpoint** (interface segregation). FerroLoop defines small contracts, one for each system it owns: catalog, launch, session, Wire delivery, screen, usage, state, Doctor and MCP. An adapter implements the contracts it supports. An unsupported contract returns `Unsupported`, and FerroLoop handles that in one generic way.
4. **Dependencies point at the contracts** (dependency inversion). Adapters depend on the contracts crate. FerroLoop depends on the contracts crate. Only the composition root (`fl-cli`, as today) links the concrete adapters.
5. **Overlap stays inside the vendor.** Code that two touchpoints of one vendor share (paths, transcript format, session-id rules, version parsing) goes in that vendor's `common/` module. It never moves into FerroLoop.
6. **Authority stays with FerroLoop.** Where FerroLoop must prove an action is allowed (for example the paste authority that `HostedPastePolicy` protects today), FerroLoop creates a token, and the adapter can use it but not create one.

### Vendor settings

Every adapter must obtain the settings it offers directly from the vendor CLI on the
target host wherever the CLI exposes them. This includes models, reasoning effort,
context windows, permission modes and launch options. Use the CLI's supported commands
or native protocol for the selected version, account and provider profile. For an
engine without a CLI, query the engine's supported interface.

* **Preserve valid combinations.** Use the same native identifiers, defaults and constraints
  for discovery, launch, resume and live changes. A model that exposes no effort selector
  must keep its exact identifier. Never invent an effort suffix or silently substitute a
  different model. Platform policy can restrict the choices and always governs authorization.
* **Keep the choices current.** Refresh after CLI or profile changes and periodically to
  catch vendor rollouts between releases. Keep vendor-specific discovery and translation
  inside the adapter. The Hub and FerroDeck consume the adapter's catalog.
* **Make gaps visible.** If direct discovery is unavailable, prefer a vendor-maintained
  cache or a last successful result for the same configuration. Identify the source and
  freshness of each list. If a built-in fallback is necessary, document which settings
  need it and why. Adapter maintainers must check official CLI release notes and vendor
  rollout announcements on each CLI upgrade and periodically between releases. When
  supported choices change, they must update the fallback and its versioned fixtures.
  Never present fallback data as live or infer permission grants from it.

[Vendor runtimes](../vendor-runtimes.md#vendor-catalogs) describes current implementation
coverage. A built-in list there can still need migration to meet this requirement.

## 4. Repository layout

The platform uses the FerroHost workspace at
[`components/FerroHost`](../../components/FerroHost/). The tree below describes the target
adapter layout.

```
components/FerroHost/
  contracts/            ferrohost-contracts: the contracts and their data types
  host/                 fl-host daemon                      (from crates/host)
  proto/                host protocol and client            (from crates/host-proto)
  registry/             ferrohost-adapter-registry: native default factories
  testkit/              fake host, PTY harness, capture replay, contract conformance suite
  adapters/
    claude/
      src/
        lib.rs          the adapter: implements each contract by calling the modules below
        common/         Claude internals shared by the modules below
        catalog.rs      models, efforts, permission modes, launch options      (Hub, FerroDeck)
        launch.rs       launch and resume plans, permission compile, update switch (Hub, host)
        session.rs      resume eligibility, transcripts, teardown               (Hub)
        wire.rs         route payload, discovery, delivery, confirmation, interrupt, reset (FerroWire)
        screen.rs       screen profile and classifier, startup prompts        (FerroWire, host)
        usage.rs        quota, usage sources, context usage                    (Hub, FerroWatch)
        state.rs        versioned schema of Claude data that FerroStore keeps  (FerroStore)
        doctor.rs       versions and update policy                             (Doctor)
        mcp.rs          MCP configuration writer                               (FerroGate, MCP)
      fixtures/         real screen captures, transcripts, CLI output; one folder per CLI version
      tests/
    codex/              the same, plus app_server/ (app-server control)
    antigravity/
    muse/
    grok/
    local/              locally hosted models: one module for each engine (Ollama, Lemonade, OpenAI-compatible)
```

Each `adapters/<vendor>` is one crate (`ferrohost-<vendor>`). Each module file matches one contract, so the split follows the FerroLoop system the code touches. Code shared by two modules of one vendor goes in `common/`.

## 5. Contracts

All contracts are in `ferrohost-contracts`. That crate depends on no FerroLoop crate. It holds the data types the contracts use, so adapters never need `fl-core`.

| Contract | FerroLoop caller | Methods (summary) | Replaces |
|---|---|---|---|
| `Adapter` | registry | `vendor_id`. `Catalog`, `Launch`, `Session` and `Screen` extend `Adapter`. `Doctor` keeps its own `vendor_id`. The Hub computes the capabilities of an adapter (which contracts it implements). The adapter does not declare them. | `VendorDescriptor`, UI label and colour tables |
| `Catalog` | Hub, FerroDeck | `descriptor` (label and colour token), `built_in`, and `catalog(cx)`. `catalog(cx)` returns one `VendorCatalog` snapshot: the models with their efforts and context windows, and the permission modes. The model list and the permission-mode list each carry a provenance: where it came from (live, cache, built-in) and how long it is valid. Efforts and context windows share the provenance of the model list. `descriptor` stays on `Catalog` until phase 4 merges the launch tiers. `launch_options` come later, with their first consumer. | UI model and effort lists, Hub `discovery.rs` model functions |
| `Launch` | Hub, host | `preflight`, `probe_auth`, `prepare_launch`, `prepare_resume` (argv, environment, working directory), `compile_permissions`, `apply_update_policy` | `VendorHostAdapter` launch methods, `VendorCliAdapter`, `core/permissions/compile/*` |
| `Session` | Hub | `resume_eligibility`, `find_transcript`, `normalize_transcript`, `repair_transcript`, `archive`, `delete` | Claude transcript functions in core, Hub resume code |
| `Wire` | FerroWire | `decode_route`, `discover`, `capture_env_route`, `persona_hint`, `route_is_dead`, `deliver`, `deliver_operator_prompt`, `confirm_delivery`, `plan_interrupt`, `reset` | `VendorRoute` matches, dispatcher and identity vendor branches, `codex_control` |
| `Screen` | FerroWire, host | `screen_profile` (composer style, placeholder rules, bracketed paste), `classify` (Ready, Busy, Blocked with prompt, SignIn, Unknown), `startup_prompts` | `classify_hosted_screen_blocker`, startup-prompt code in the Hub |
| `Usage` | Hub, FerroWatch | `quota`, `usage_sources`, `context_usage` | `direct_quota.rs`, `usage/*`, `context_window.rs` |
| `State` | FerroStore (through the Hub and Wire) | `schema_version`, `migrate` for the vendor payload that FerroLoop stores without reading it | Claude resume state, vendor fields in hosted-session records |
| `Doctor` | Doctor | versions, update policy, daemon facts | `VendorVersionAdapter` (kept, moved) |
| `Mcp` | FerroGate, MCP | `config_targets`, `write_config` | `crates/mcp/src/vendor/*`, CLI vault MCP paths |

**What FerroLoop keeps, now generic:**

* `GET /api/v1/vendors` returns each descriptor and its capabilities. `GET /api/v1/vendors/{id}/catalog` returns the catalog. FerroDeck builds the spin-up dialog, the model and effort menus and the permission preview from these answers.
* `routes.json` stores `{ vendor, native_id, payload }`. The payload belongs to the adapter. FerroLoop does not read it.
* The hosted-session record stores `vendor`, `model` and `effort` as opaque values, plus a vendor payload with a schema version.
* Generic engines stay in FerroLoop: the paste engine, delivery fences, the queue, respawn and remodel. They call the contracts and receive values such as a `ScreenProfile`. They have no vendor branches.

## 6. Deployment and versioning

### One binary and a shared checkout

* The platform consumes crates in `components/FerroHost` through path dependencies and
  builds with the root `Cargo.lock`. FerroHost retains its own workspace and lockfile
  for standalone checks.
* `fl` stays one binary. The host runs as `fl host serve`, and supervisors start the same
  binary again. The platform commit identifies the Host sources in an integrated build.
* `fl install --from-git` reads Host sources from the selected monorepo commit. An older
  revision that pins `submodules/FerroHost` needs the [local objects for that pin](../installer.md#installing-older-revisions-with-a-pinned-ferrohost-submodule).
  The [test sandbox](../test-sandbox.md) uses the tracked Host files in a current checkout.
* `ferrohost-contracts` uses semantic versions. A change that breaks a contract is a major version.
  The host protocol keeps its own major and minor handshake and feature bits.
* CI runs full workspace tests, Clippy, and formatting checks for the root workspace on Linux.
  It runs the same checks for the FerroHost workspace on Linux, macOS, and Windows.
  The macOS and Windows jobs also check root formatting, and Windows runs targeted
  `fl-browse` checks.

### Alternative: adapters as separate processes

Each adapter would be its own executable, and FerroLoop would talk to it over JSON-RPC, as editors talk to language servers. A vendor fix would then ship as one new adapter executable with no `fl` rebuild. The cost: a protocol for every contract, a process to supervise for each vendor, and latency on screen classification, which runs often during delivery. This design keeps it as a later option, because the in-process contracts can be put behind that protocol without changing an adapter.

## 7. Enforcement and tests

* **Vendor-literal check.** A CI check refuses vendor names, vendor home paths (`~/.claude` and the others) and vendor environment variable names in FerroLoop code outside the composition root and test fixtures. It starts with an allowlist of today's files and fails when the allowlist grows. The allowlist must reach zero before the adapter split is complete.
* **Dependency check.** It extends `arch_check.rs`:
  * FerroHost has no dependency on FerroLoop, including in its tests. Check both Cargo workspaces and build, normal and target-specific dependencies.
  * Individual adapters use the contracts instead of pulling in FerroLoop crates. Only `fl-cli` links the registry.
  * `fl arch check` scans `components/FerroHost`. The existing layer checks keep the host, Hub and Wire from depending on vendor adapter implementations.
* **Each adapter tests alone.** Select its package in the FerroHost workspace, such as
  `ferrohost-adapter-claude`. Fixtures are real captures, kept in one folder for each CLI
  version. A vendor update adds a fixture folder, and a failing test names the classifier
  or parser that broke.
* **Vendor settings review.** For each new or changed setting, identify its source and
  test that an offered choice reaches the CLI unchanged in meaning. Include a changed
  catalog and a failed refresh. Verify that removed choices cannot silently change a
  saved selection and that the fallback is identifiable.
* **Conformance suite.** `testkit` runs the same contract tests against every adapter. Examples: the catalog has a default model, a launch plan has no secrets in argv, the screen classifier answers each captured state, and every stored payload migrates.
* **Fake adapter.** `testkit` has a fake vendor with a made-up name. FerroLoop's own tests use it, which proves the generic code works for a vendor it has never seen.
* **Mutation testing.** Contract call sites get mutation checks, as the Lab Manager uses in reviews today.

## 8. Migration

The first submodule slice moved the vendor-neutral daemon, protocol and contracts. Existing
adapters stayed in the platform while they depended on `fl-core`. Decoupled adapters now
live under `components/FerroHost/adapters/`.

| Phase | Content | Result |
|---|---|---|
| 1 | Create `ferrohost-contracts` in the workspace. Merge the four adapter mechanisms into the contracts. Existing adapters implement them, with no behaviour change. | One adapter model |
| 2 | **Catalog first.** `Catalog` contract, `GET /api/v1/vendors` and `/catalog`, FerroDeck spin-up and model menus from the catalog. Remove the UI lists. | The owner's example works; the first visible result |
| Submodule | Move `fl-host`, `fl-host-proto` and `ferrohost-contracts` to FerroHost. Update source builds, the installer, CI and architecture checks for the exact gitlink. | Independent FerroHost workspace, one `fl` binary |
| 3 | **Opaque identity.** Replace the `VendorRoute` variants with `{ vendor, native_id, payload }`. Read both formats of `routes.json` for one release, then write the new one only. Same for vendor fields in hosted-session records. | FerroLoop no longer matches on vendors |
| 4 | **Move one vendor and one touchpoint at a time**, smallest first (Grok, Muse, Antigravity, local, Codex, Claude). Each PR moves one cluster (for example Grok discovery) behind its contract, with the real captures as fixtures. | The allowlist shrinks with each PR |
| 5 | Vendor-literal allowlist at zero. Dependency rules on. | The boundary is enforced |
| 6 | **Adapter split complete.** Put each decoupled adapter and its fixtures in the FerroHost workspace. Complete registry, conformance and release identity work (section 6). | FerroLoop composes independently testable vendor adapters |

Phases 1 to 3 change shared files (dispatcher, identity, lifecycle). Each one needs a short pause on other PRs in those files. Phase 4 PRs are small and can run in parallel, one vendor each. During the submodule phase, cross-repository changes published the child commit before updating the parent pin.

The Phase 3 reader release accepts a wrapped route snapshot with
`"route_format": "ferrowire-route-envelope-v1"` alongside `entries` and the
usual optional registration diagnostics. Each entry retains its registration
metadata and carries a `route` envelope. The six route kinds that carry an
identity require a string `native_id`. An explicit empty string preserves a
provisional identity. Webhook routes omit that field. Generic CLI routes use
`host_cli` as the envelope vendor and retain their actual vendor in the payload.
The pinned registration reader and the route file readers require a complete
valid snapshot with unique keys before they use the envelopes. This release
continues to write the tagged legacy representation.

### Native terminal composition

`fl-cli` selects FerroHost's native Antigravity, Codex, Grok, Lemonade, Muse, and Ollama
`TerminalLaunch` implementations before dispatching the normal command line or an alternate
executable name. Wire's facade resolves the binary, compiles permission arguments, sets the launch environment, and applies the existing route
admission. The facade adds native posture-only flags when the caller supplies no precompiled
arguments. Wire and Hub use the same registry for launch, effort checks, and startup prompt rules.

Library callers retain the compatibility adapters and their entries in
`HostVendorAdapterRegistry::default()`. Wire and the executable use the same contracts-only
terminal crates for Claude, Codex, Grok, Lemonade, Muse, and Ollama. The default Claude entry
delegates its fresh and resumed terminal arguments and its startup prompt rule to its native
terminal crate. Wire keeps Claude registration and transcript operations in that entry. Wire
uses the native terminal crates to recognize Claude footer and paste markers, the Grok busy
screen, and the Muse hook-trust dialog. The Muse catalog uses the model IDs and native effort
order from the Muse terminal crate. The Lemonade and Ollama catalogs share model validation with their
terminal crates, and Lemonade shares endpoint setting selection. An application that embeds Wire
or Hub can select the native adapter from
`fl-vendor-adapters` by constructing its registry with
`HostVendorAdapterRegistry::with_terminal_adapters` and installing it with
`HostVendorAdapterRegistry::install_global` before any global lookup or binary probe. Once either
a caller installs the registry or a lookup initializes the default, that registry is fixed for
the process.

The CLI facade, `fl-vendor-adapters`, re-exports the native terminal defaults, project MCP
renderers and standalone attempt dialects from FerroHost's `ferrohost-adapter-registry`.
The facade also exports catalog, hosted launch and Doctor defaults from FerroLoop's
`fl-vendor-adapter-compat`, which supplies Core policy. Only the CLI depends on the facade.
The hosted registry installs FerroHost's Claude and Codex hosted adapters directly.
FerroLoop injects its posture compiler for legacy requests. The adapters use any explicit
permission argument vector verbatim, including an empty one. Hub tests exercise the
default hosted registry and the built-in MCP renderers.

Hub discovery uses FerroHost model-evidence crates for native model IDs, context windows,
and session observations.

### Native Claude catalog and Doctor

FerroHost's Claude adapter supplies the built-in model IDs, context windows, effort choices,
and catalog descriptor. FerroLoop adds its compiled permission choices to the composed catalog.
The native Doctor reads Claude's version and update settings and selects the hosted update
policy. FerroLoop supplies the merger for that policy and any compiled launch settings.
The hosted Claude Session delegates exact active and archived transcript lookup, bounded tail
repair, and post-compaction context to the vendor's session maintenance crate. FerroLoop's
public transcript helpers use the same crate for embedded Wire callers. The hosted Session
archives the selected session. The Hub keeps resume eligibility, teardown authorization, and
tombstone handling.

The native terminal crate interprets context-window tags and versioned Claude model IDs from the
hosted record and transcript. The Hub applies a positive stored window first, then uses the model
evidence to select its catalog default or fallback. Resume eligibility and token ceilings remain
Hub policy.

### Native Codex catalog and passive Doctor

FerroHost's Codex adapter supplies the built-in model catalog and reads the bounded CLI model
cache. FerroLoop logs parse diagnostics and compiles the permission choices when composing the
executable's catalog. Hub discovery keeps its separate current-session observations.

FerroHost owns startup update policy, settings reads, and passive installed-version evidence.
FerroLoop's Codex host adapter still runs active app-server version observations and matches the
observed peer to the launched process.

For a new managed supervisor, the adapter supplies the selected approval policy, reviewer,
and sandbox to `thread/start` and reads those fields back at start and fresh resume. The
Work in the project and Read only presets request native live and disabled web search,
respectively. The adapter checks the pinned daemon's managed requirements before requesting
either mode. The native startup responses omit effective web search, so the receipt identifies
it as a request. A daemon that cannot report managed requirements refuses an explicit web mode
before thread allocation.

### Native project MCP renderers

FerroHost renders fields for each of the five built-in vendors' MCP project servers. FerroLoop
selects servers, serializes the fields, edits TOML or JSON, and manages target checks and ownership
records.

The CLI, embedded Hub, and direct `fl-mcp` users can render all five built-in project targets
without additional setup. The `fl` executable still installs the native registry's renderers
during startup. An embedding application can install its own renderer once per vendor with the
corresponding `fl_mcp::vendor::install_*_mcp_adapter` function. Its vendor ID and project target
path must match the built-in target.

### Native standalone CLI attempts

FerroHost attempt crates own the arguments and output formats for the five standalone CLI
vendors. FerroLoop Exec supervises the child and applies environment, timeout, budget, and
telemetry rules. Workflow selection, admission and gates stay in FerroLoop.

The `fl` executable composes these dialects at startup. The same native dialects are available
to applications that use Exec or Hub as libraries, including callers of the typed runners
and the public `CliDialect` implementations. Plugin runner registration is independent.

## 9. Decisions

The owner accepted the original decisions on 2026-11-28. D4 records the revised submodule sequence.

| # | Decision | Accepted |
|---|---|---|
| D1 | Repository name | `FerroHost` |
| D2 | Do the host daemon and protocol (`host/`, `proto/`) go into FerroHost, or stay in FerroLoop? They are vendor-neutral. | Into FerroHost, as separate crates from the adapters. The host and the adapters are tested together on real PTY captures, and #635 already places the host there. |
| D3 | Adapters in process (pinned dependency, one binary) or as separate processes | In process now. Keep separate processes as a later option (section 6). |
| D4 | Separate in the repository first and split last, or split first | Move the vendor-neutral crates first. Move adapters as they are decoupled (section 8). |
| D5 | Locally hosted models: one `local` adapter with a module for each engine, or one adapter for each engine | One `local` adapter. Ollama, Lemonade and OpenAI-compatible servers share most of their API. |
| D6 | Crate names | `ferrohost-contracts`, `ferrohost-<vendor>`, `ferrohost-adapters`; `fl-host` and `fl-host-proto` keep their names |
| D7 | FerroHost visibility | Public, like FerroLoop. A private FerroHost needs credentials in every build and blocks outside adopters (section 6). |

The owner created the public `Artificial-Humanity/FerroHost` repository on 2026-11-28. FerroLoop recorded the reviewed bootstrap commit as the first gitlink under `submodules/FerroHost`.

## 10. Related

#635 (this design), #646 (FerroLoop under a machine account), #497 (the name FerroHost), #217 (direct hosting of vendor CLIs), `docs/vendor-runtimes.md`, `docs/host-foundation.md`.
