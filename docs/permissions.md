# Permissions

One canonical permission policy per agent, compiled into each vendor's native launch arguments
and files by a pure, deterministic, fail-closed compiler. The module is `fl_core::permissions`.
The design is
[the universal permissions spec](superpowers/specs/2026-11-03-universal-permissions-design.md)
(sections 0 to 2).

The compiler reads three arguments (a vendor, the caller's facts, a policy) and returns a
`CompiledPlan` or a typed `CompileRefusal`. It does no I/O, reads no clock or environment, and
never runs or probes a vendor. The same arguments give the same bytes.

## The policy

```json
{
  "schema_version": 1,
  "posture": "ask",
  "sandbox": "vendor-default",
  "require_fs_enforcement": false,
  "unenforced_defaults": "refuse",
  "rules": [
    {"capability": "fs_read_workspace", "effect": "allow"},
    {"capability": "shell_exec", "effect": "deny",
     "pattern": {"kind": "argv_prefix", "argv": ["git", "push"]}}
  ]
}
```

Every input type refuses unknown fields. `schema_version` is required and is `1`.

Three separate axes:

| Field | Values | Meaning |
|---|---|---|
| `posture` | `ask`, `accept-edits`, `auto`, `plan`, `bypass` | How an "ask" is resolved. Never compiled into rules. |
| `sandbox` | `off`, `vendor-default` | The OS sandbox under the rules. |
| `rules` | up to 256 | Per-capability `allow`, `deny` or `ask`. |

Two switches on the policy:

* `require_fs_enforcement` (default `false`): see the fail-closed rules.
* `unenforced_defaults` (`refuse`, the default, or `acknowledge`): what a compile does when a
  canonical default deny, or a requested deny, has no native enforcement on the vendor. `refuse`
  returns `UnenforcedRequest` naming the capability and vendor. `acknowledge` emits the plan with
  its `unsupported` receipt line and lists the capability in `plan.unenforced` (kind `deny`). The compiler
  never decides to acknowledge: the Hub's spin-up UI must collect the Owner's explicit
  acknowledgement before it sets `acknowledge`, and must show `plan.unenforced` wherever it shows
  the plan.

`bypass` is the only posture that produces a bypass flag (`--yolo`, `--disable-approval`,
`--dangerously-skip-permissions`, `bypassPermissions`, approval `never`); `sandbox: off` is the
only source of a sandbox-off flag (`--disable-sandbox`, `danger-full-access`). Rules never
produce either. A final audit refuses a plan that carries one without its axis.

### Capabilities and pattern grammars

A rule's `pattern` is typed. Omitting it addresses the whole capability (for the external
capabilities, every path outside the workspace; for `network_web`, every domain).

| Capability | Pattern `kind` | Grammar |
|---|---|---|
| `fs_read_workspace`, `fs_write_workspace` | `path_glob` | Relative to the workspace. No `..`, `.`, empty segment, trailing `/`, leading `/` or `~`, backslash, `?` (a wildcard in some vendors and a literal in others), `[ ] { } ( )`, leading `!` or `#`, partial `**`. |
| `fs_read_external`, `fs_write_external` | `abs_path_glob` | Absolute. The same rules. |
| `fs_write_protected` | `path_class` | `settings`, `git` or `tool-config`. |
| `shell_exec` | `argv_prefix` | 1 to 32 tokens compared exactly; the command name does not start with `-`. |
| `shell_exec` | `shell_glob` | A string glob; `*` is the only wildcard (at most 8); no `\ ( ) ? [ ] { }` or `**`; it does not end in `:*`, which Claude reads as the legacy prefix form. |
| `network_web` | `domain` | A lowercase ASCII host, or `*.host`. `*` means every domain. |
| `mcp_tool_call` | `mcp` | `server`, or `server` and `tool`. A server name has no `__`. |

All patterns refuse control characters, NUL, empty values, and values over 512 bytes (256 per
argv token). `**` and `/**` collapse to "the whole capability".

### Normalisation and validation

`PermissionPolicy::normalized` validates, canonicalises, removes duplicates and sorts rules by
capability, then deny before ask before allow, then pattern. Precedence is deny over ask over
allow. It refuses:

* the same capability and pattern with two different effects;
* `bypass` with any `deny` or `ask` rule (bypass makes both meaningless);
* `auto` with any `ask` rule, and `accept-edits` with an `ask` rule on a write capability;
* `require_fs_enforcement` with `sandbox: off` or `bypass`.

### Canonical defaults

A capability no rule mentions takes the canonical default, never an unknown vendor default:
`deny` for `fs_write_protected`, `ask` for the other seven. `ask` means "defer to the posture's
approval path". Defaults are not applied under `bypass`. A default is compiled where the vendor
can state it (the protected-path denies on Claude and Grok) and is otherwise reported in a
receipt line (`origin: default`) that says whether the vendor enforces it. A default *deny* that
a vendor cannot enforce follows `unenforced_defaults`. Codex's read-only sandbox and Muse's
read-only profile block every write, so they count as enforcing the protected-path default.
The protected-path default is judged per path class: a rule that names one class (an allow of
`git`, say) leaves the other classes at the default, and they are refused or listed as above.

### Presets

Every preset ships with `unenforced_defaults: refuse`. With the default Antigravity facts, the
writable presets are refused there (the protected-path default has no native form), as are Codex
and Muse when the plan needs a writable sandbox or profile, until the policy acknowledges it.

| Preset | Posture | Rules |
|---|---|---|
| `read-only` | `plan` | allow workspace reads; deny workspace writes; deny the web |
| `workspace` | `ask` | allow workspace reads and writes; deny the web |
| `workspace-web` | `ask` | allow workspace reads and writes; allow the web |
| `custom` | `ask` | none |

Every preset uses `sandbox: vendor-default`. `Preset::policy()` builds each one, and it is the
only definition of the rule sets: FerroDeck keeps no copy.

These rule-set presets are not the vendor catalog's permission presets (`permission_presets`
of `GET /api/v1/vendors/{id}/catalog`), which the spin-up dialog offers. Two ids are the same
and mean different things: the rule set `workspace` above (posture `ask`, web denied) is a
choice of FerroDeck's Advanced controls, and the catalog preset `workspace` ("Work in the
project") is posture `auto` with the rule set `workspace-web` (web allowed).

`GET /api/v1/permissions/rule-sets` serves the rule sets, derived from `Preset::policy()`. Any
authenticated caller may read it, as for `GET /api/v1/vendors`.

```json
{"capabilities":[{"default":"ask","id":"fs_read_workspace"}, ...,
                 {"default":"deny","id":"fs_write_protected"}, ...],
 "rule_sets":[{"effects":{"fs_read_external":"ask","fs_read_workspace":"allow",
                          "fs_write_workspace":"deny","network_web":"deny", ...},
               "id":"read-only","pattern_rules":[]}, ...]}
```

* `capabilities`: every capability in wire order, with its canonical default.
* `rule_sets`: the presets in display order. `effects` holds every capability's effect: the
  preset's whole-capability rule, or the canonical default. `pattern_rules` holds the rules
  with a pattern, as a policy serializes them (no preset has one today). The preset's policy is
  the `effects` that differ from the default, as whole-capability rules, then `pattern_rules`.
  The posture and sandbox are not served: a launch takes them from the catalog preset or the
  request.

FerroDeck's spin-up Advanced controls and agent settings rule controls read this endpoint.
While it loads, after it fails, when its answer is malformed, or when it does not serve the
selected preset, FerroDeck has no rule sets: the controls are disabled and a spin-up sends the
posture alone, never a policy. Neither the spin-up nor the agent settings then offer the
`bypass` posture: the Hub checks Owner authority on a bypass policy, not on the plain posture
(#684).

FerroDeck reads the answer as untrusted input (`ui/src/api/ruleSets.ts`). It rejects the whole
answer, and so has no rule sets, when:

* a value has the wrong type;
* `capabilities` is empty, does not list every capability FerroDeck knows, lists an id twice, or
  has an id that is not a capability wire id (`[a-z][a-z0-9_]*`; never `constructor` or
  `prototype`), or no capability has a default FerroDeck can read;
* `rule_sets` is empty, lists an id twice, or has a rule set without an effect for every listed
  capability, or no rule set is one FerroDeck can use;
* a list or a string is over its limit: 64 capabilities, 32 rule sets, 256 pattern rules in a
  rule set (`MAX_RULES`), 128 bytes for an id, a default or an effect (`MAX_ID_BYTES`, as for the
  vendor catalog), 512 bytes for a glob, domain, or MCP server or tool name
  (`MAX_PATTERN_BYTES`), and 32 argv tokens of at most 256 bytes each (`MAX_ARGV_TOKENS`,
  `MAX_TOKEN_BYTES`).

What a newer Hub can add is not fatal. FerroDeck keeps a capability it does not know as a plain
id and sends its served effect back. It leaves out a capability whose default it cannot read,
and every rule set that changes that capability. It leaves out a rule set with an id it does not
know, with an effect it does not know, or with a pattern rule it cannot read: it never shows or
sends part of a rule set. The number of rule sets is not fixed. Before
#667 FerroDeck had its own matrices, which differed in nine places (for example, `workspace`
asked for the web and allowed MCP tools); the served values are the Rust ones.

## The compile contract

```rust
compile(vendor: Vendor, facts: &VendorFacts, policy: &PermissionPolicy)
    -> Result<CompiledPlan, CompileRefusal>
```

`VendorFacts` is everything the caller knows: the `transport` (`pty`, `print`, `app_server`,
`msp`), the `installed_version`, a set of `capabilities_proven`, vendor-specific inputs
(`muse_profiles` for Muse and `sandbox_profile` for Grok),
and `remote_app_server` for Codex (the launch is a `codex --remote` client of the shared
app-server; absent means `false`).
A proven fact is one of: `interactive_ask`, `fs_enforcement_coverage`, `hard_deny(capability)`,
`hot_edit(field)`, `runtime_proven(surface)`, `execpolicy_allow_keeps_sandbox` (Codex) and
`profile_confines_external` (Muse). Nothing is assumed. Profile and sandbox ids may not start
with `-`.

A `CompiledPlan` holds `launch_args`, `config_files` (each a symbolic `ConfigTarget`, a format
and content; no `~` is resolved), `env` (always empty today; never a secret), `receipts`,
`change_classes`, `requires_respawn` (true when a field this plan actually sets has the
`respawn` class), `unenforced` (the acknowledged unenforceable denies, kind `deny`, and the ask defaults the vendor does not gate, kind `ask`, which are listed under either setting and never refuse; an older plan without the field reads as empty) and the `key` (vendor,
transport, version) it was compiled for.

`transport` gates `Vendor::supports` and is part of the change key; it does not change what is
compiled. Codex `app_server`/`print`, Muse `msp` and Claude `print` get the same CLI flags as
`pty`, although an app-server takes policy per thread. Until the wiring PR, `launch_args` are
meaningful only for the `pty` transport.

### Native forms

| Vendor | Posture and sandbox | Rules |
|---|---|---|
| Claude Code | `--permission-mode manual\|acceptEdits\|auto\|plan\|bypassPermissions`; bypass adds `--allow-dangerously-skip-permissions`; the skip flag is never emitted | `.claude/settings.local.json` `permissions.{allow,ask,deny}`: `Read(./glob)` and `Edit(./glob)` (workspace globs are `./`-anchored: a bare `*.rs` or `Makefile` matches at the workspace root only, so to deny or allow at any depth write `**/*.rs`), `Bash(prefix)` with `Bash(prefix *)`, `WebFetch(domain:d)`, `WebSearch`, `mcp__server[__tool]`; absolute globs as `//path`; protected paths as `Edit` denies. File writes are `Edit` rules only: Claude matches `Edit(path)` for every file-editing tool and ignores a `Write(path)` rule (#691) |
| Codex | `-a` approval policy and `-s` sandbox mode, kept split; `danger-full-access` only for `sandbox: off` | execpolicy `prefix_rule(pattern=[...], decision=allow\|prompt\|forbidden)`; `config.toml` for `writable_roots`, `network_access`, `web_search`; `-c sandbox_permissions=["disk-full-read-access"]` and `--search` |
| Muse | `--approval-mode`, `--approval-judge off`; bypass is `--disable-approval`, or `--yolo` when the sandbox is also off; `--disable-sandbox` for `sandbox: off` | `--permission-profile` (a caller-verified profile) and `--sandbox-network restricted\|proxy-only\|enabled` |
| Grok | `--permission-mode default\|acceptEdits\|auto\|plan\|bypassPermissions`; `--sandbox <profile>` from the facts | the Claude rule strings as `--allow` and `--deny`, plus a `Write(path)` beside each `Edit(path)` (not shown to be redundant on Grok); `--disable-web-search`; `--add-dir` |
| Antigravity | `--mode accept-edits\|auto\|plan` (none for `ask`); `--dangerously-skip-permissions` for bypass | inline `--settings` JSON: `allowNonWorkspaceAccess` |

Notes on what degrades:

* **Claude and Grok.** A deny or ask on a filesystem or network capability is a tool rule: it
  does not bind the shell, MCP or plugins (`tool_scoped_emulation`). "Every external path" has
  no tool-rule form, so a deny of it is refused. An argv token that needs quoting or holds a
  wildcard cannot be stated exactly: an allow with one is not granted; a deny or ask is cut at
  the first such token (matches more, so stricter), and refused if the command name itself is
  affected. A wildcard-domain deny widens to every `WebFetch`. Grok has no ask list: the
  workspace root is not known to the compiler, so an ask on any write capability withdraws every
  allow of all three write capabilities (workspace, protected, external) and every `--add-dir`
  root, and falls back to the default protected-path deny; an ask on an external read likewise
  withdraws the read allows; an ask on workspace reads is refused.
* **Codex.** Extra writable directories are explicit `writable_roots`, and only for a pattern
  that is exactly a directory subtree under the workspace-write sandbox. With no such root a
  local launch still writes `writable_roots = []`: Codex 0.172.0 keeps the roots of the user's
  `config.toml` when the key is left out, and an explicit empty list clears them. A hosted launch
  (`remote_app_server`) leaves the key out, and the shared app-server sets the extra writable
  roots (see [Launch](#launch)). A narrower workspace
  write rule never widens the sandbox: a scoped write deny selects `read-only`. A coarse grant
  never satisfies a narrower policy. Shell rules are argv prefixes only; a string glob loses its
  wildcard part (stricter) or is not granted; only plain tokens become pattern elements, and a
  glob is cut at the first token that is not plain (refused if the command name is not plain).
  An execpolicy `allow` may run the command outside the sandbox (unverified), so an allow of a
  shell rule compiles to `prompt` unless the facts prove `execpolicy_allow_keeps_sandbox`, and is
  never emitted under the read-only sandbox. `network_web` has three receipt lines (sandbox
  transport, host approvals, WebSearch tool). Arbitrary MCP servers have no proven per-tool
  control, so an MCP deny is refused unless the facts prove `hard_deny(mcp_tool_call)`, and an
  MCP ask is refused (`UnenforceableAsk`): the approval policy does not gate MCP calls. A shell
  ask tightens `-a` to `untrusted`. In `workspace-write`, `/tmp` and `$TMPDIR` stay writable by
  default, so an external write deny or ask also emits `exclude_slash_tmp = true` and
  `exclude_tmpdir_env_var = true` in `[sandbox_workspace_write]` and lists both in the receipt.
  A domain allow under `sandbox: off` is `unsupported` (the network is open to every host) and
  lists the network ask default in `plan.unenforced`.
  *Assumption:* an external-read deny or ask relies on the sandbox read scope excluding
  external paths. That is unverified against a live Codex.
* **Muse.** A profile carries no glob grammar. The compiler picks the strongest verified profile
  that does not exceed the policy and reports the rest as a downgrade. A deny or ask on an
  external path needs a selected verified profile plus `profile_confines_external`, or a proven
  `hard_deny`, and is refused otherwise or under sandbox off. Under `sandbox: off` the read-only
  profile is no boundary either: a workspace or protected-path write deny or ask is refused
  unless the facts prove `hard_deny`, and the protected-path default is `unsupported`. A shell
  ask tightens `--approval-mode` to `untrusted` (`on-request` would run sandboxed commands
  unprompted); an MCP ask is refused, since the approval mode does not gate MCP calls. A domain
  allow degrades to `proxy-only`; the proxy's own allowlist governs and may be broader than the
  domains. Under `sandbox: off` no `--sandbox-network` is emitted: a domain allow is
  `unsupported` and the network ask default is listed in `plan.unenforced`. `--yolo` and `--disable-approval` come only from `bypass`.
* **Antigravity.** Startup flags request Accept Edits, Auto, or Plan. Auto availability and
  behavior depend on the account, terminal sandbox, and native settings. Plan carries no
  read-only guarantee. Discovered sessions report no effective mode from the global
  `toolPermission` setting. Explicit asks are refused because FerroLoop has no qualified
  per-session prompt rule. Explicit denies require a `hard_deny` fact. Native `command(...)`
  patterns match prefixes, so the legacy `exact_commands` field is still accepted and grants
  no permissions. The shared external-access setting is `true` only when the policy allows
  both external read and external write without a pattern. The receipt reports a tool-scoped
  setting whose effect depends on the native mode, tool permission preset, sandbox, and rules.
  The compiler requests `false` for one-sided or patterned allows and for omitted external
  rules. Auto can still approve external reads and some writes without asking. The vendor
  default mode and sandbox govern when there is no flag. `artifactReviewPolicy` stays
  vendor-managed. [Antigravity CLI reference](https://antigravity.google/docs/cli/reference/)

## The fail-closed rules

1. A native **allow** must stay within the requested scope. The receipt identifies any
   narrower native form and its limits. When the compiler emits no allow, the receipt describes
   the fallback, which may depend on the vendor's mode and settings.
2. A **deny** with no native enforcement is refused (`CompileRefusal::UnenforceableDeny`), unless
   a strictly stronger native form exists; that form is used and receipted as
   `stricter_downgrade`. A deny never becomes an ask.
3. An **ask** with no native form falls to the vendor's prompt path, and every allow of the same
   capability is withdrawn, since an allow would outrank it. Where the fallback would run the
   action without a prompt, the plan is refused (`UnenforceableAsk`).
4. A posture that cannot be enforced is refused (`PostureNotEnforceable`), as is a posture and
   sandbox the vendor cannot combine (`SandboxConflict`).
5. `require_fs_enforcement: true` refuses the plan if any filesystem restriction is a
   `tool_scoped_emulation` or `unsupported`, unless the facts prove
   `fs_enforcement_coverage` (`FsEnforcementRequired`).
6. A receipt or an operator prompt is never enforcement.

## Receipts, evidence and change classes

Every rule and every omitted capability has at least one receipt line: the request, the native
form, a `class` (`exact`, `stricter_downgrade`, `tool_scoped_emulation`, `unsupported`), an
`evidence` class and a note.

Evidence is `documented` (help text or docs), `schema_defined` (an exported vendor schema;
presence is not proof), `runtime_proven` or `unsupported`. The table is
`evidence_for(vendor, surface, facts)`. A surface is `runtime_proven` only when the facts say so.

Each plan lists a change class for the posture, the sandbox and each capability's rules:

| Class | Meaning |
|---|---|
| `hot` | Applied at once. Only when the facts prove `hot_edit` for that field. |
| `session` | Applies to the running session. Only when proven (posture). |
| `pending_next_start` | A file the vendor reads at start. A write proves submitted state only. |
| `respawn` | The process must be replaced. |

Without a proof, rules in a file are `pending_next_start` and everything else, including every
sandbox change, is `respawn`. `requires_respawn` is true when a field the plan actually sets has the `respawn` class.

## Refusals

`CompileRefusal` is one of: `InvalidPolicy`, `InvalidFacts`, `UnsupportedTransport`,
`UnenforceableDeny`, `UnenforceableAsk`, `PostureNotEnforceable`, `SandboxConflict` (plan with
sandbox off on Codex and Muse), `FsEnforcementRequired`, `UnenforcedRequest`,
`InternalInvariant`, `NoPerSessionForm` (a launch only). A refusal emits nothing.

## Launch

A launch writes no file. `compile_launch` compiles a `LaunchPermission` (the posture axes, or a
full policy) and turns each native file into per-session arguments: Claude settings become one
`--settings <json>`, a Codex `config.toml` key becomes `-c key=value`. A file with no such form
refuses the launch (`NoPerSessionForm`): a Codex execpolicy rules file (shell rules), a Codex
`mcp_servers.<server>.enabled` key, which aborts Codex at startup when the server is not
defined, and, on a hosted Codex launch (`remote_app_server`: a `codex --remote unix://` client
of the shared app-server), a `sandbox_workspace_write.writable_roots` key. Codex 0.172.0 exits
at startup with "writable_roots overrides are not supported with --remote. Configure additional
workspace roots on the server.", so a policy whose external write allow compiles to an explicit
root is refused with that reason; add the directory to the app-server's own configuration
instead (#697). The other `[sandbox_workspace_write]` keys (`network_access`,
`exclude_slash_tmp`, `exclude_tmpdir_env_var`) are still passed as `-c` overrides: the 0.172.0
binary has no other `--remote` override refusal, and a live `network_access=true` launch did not
fail. Whether the shared server applies a client's sandbox overrides is not runtime-proven. The
Hub sets `remote_app_server` for a Codex launch exactly when it launches with remote control
(`FL_WIRE_REMOTE_CONTROL`, on by default), the switch that makes both launch tiers add
`--remote unix://`. In a policy launch every rule field changes by `respawn` (no channel edits a running
process's arguments), except the Codex shell rules.

Writable roots on Codex, local and hosted (#697):

| Launch | `writable_roots` argument | Extra writable roots in effect |
| --- | --- | --- |
| Local (`remote_app_server` false) | `-c sandbox_workspace_write.writable_roots=[...]`, the empty list when no root is allowed | Exactly the compiled list; the empty list clears the roots of the user's config file |
| Hosted (`remote_app_server` true) | None; an explicit root refuses the launch (`NoPerSessionForm`) | The shared app-server's own roots, which FerroLoop does not know |

On a hosted launch in the `workspace-write` sandbox, external writes are therefore not fully
enforced: writes inside the server's roots run without a prompt. The compiler reports this:

* The canonical external-write default (`ask fs_write_external`, a policy that names no
  external-write rule, such as "Work in the project") gets an `unsupported` receipt line that says
  the server sets the roots, and `plan.unenforced` lists it as an ungated ask. The launch goes
  ahead, disclosed. The catalog text of the Codex `workspace` preset says "Hosted: server
  adds writable folders."
* An explicit external-write deny or ask is refused before spawn (`UnenforceableDeny` or
  `UnenforceableAsk`), with a reason that names the server-set roots: FerroLoop cannot see or
  exclude them, so the rule would not hold inside them.
* The `read-only` sandbox (`plan`, or a policy that a workspace-write restriction tightens to
  read-only) writes nowhere, so the server's roots do not apply and nothing changes. The client
  sends its sandbox mode with the thread start (Codex 0.172.0 `thread_start_params`), and only the
  workspace roots are left to the server.

A hosted Codex restart starts a fresh thread, so this covers every hosted Codex launch;
FerroLoop's thread resume is Claude-only today.

### Antigravity Remote Control

Google's `--remote-control` flag is disabled by default for hosted Antigravity launches (both
through the Hub and direct CLI launch commands). Set `FL_ANTIGRAVITY_REMOTE_CONTROL=1` while
`FL_WIRE_REMOTE_CONTROL` is enabled to opt in for bound resumes; fresh hosted launches carrying
`--prompt-interactive` omit `--remote-control` so startup hydration cannot race conversation
creation. FerroDeck stays available for hosted Antigravity sessions, and the Spin Up dialog shows
the Hub's setting under the vendor picker.

Either variable treats `0`, `false`, `off` and `no` as disabled, regardless of letter case.
Disabling the global setting (`FL_WIRE_REMOTE_CONTROL=0`) disables Remote Control for all vendors.
The Antigravity override does not change Codex's use of the shared app-server or the permissions
chosen for a session.

### Launch request

`POST /api/v1/sessions/spin-up` takes one of:

* `posture` alone (or nothing): the posture axes, as before.
* `permission_preset`: the id of a preset in the vendor's catalog (the Hub's cached catalog
  answer, else the built-in one). An unknown id is a 400. A preset with `requires_confirmation`
  also needs `confirm_permission_preset: true`.
* `permission_policy`: a full canonical policy.

Both a preset and a policy is a 400, and so is a `posture` other than `auto` that disagrees with
the preset's or policy's posture. An unknown field is a 400, so a misspelled
`permision_preset` does not launch with the posture alone. FerroDeck's `worktree_policy`,
`allocated_port` and `allocated_vite_port` are accepted and not applied yet (#682).

### The spin-up dialog

FerroDeck's spin-up dialog shows the chosen vendor's catalog presets (`permission_presets` of
`GET /api/v1/vendors/{id}/catalog`) as a radio group, in catalog order, with each preset's
label and description, and an "Advanced…" choice after them. The dialog does not know preset
ids; it shows what the catalog lists.

* The catalog's default preset is chosen when the dialog opens and when the vendor changes;
  without a default, the first preset. A preset that needs confirmation is never chosen by
  default. The dialog does not remember a preset between opens. A choice belongs to one vendor:
  when a refresh of the catalog no longer lists the chosen preset, or a refresh of the vendor
  list drops the chosen vendor, the dialog goes back to the default preset of the vendor it
  shows.
* A preset sends `permission_preset: <id>` and no `posture` and no `permission_policy`: the Hub
  uses the preset's posture. Its receipt is the catalog description and the preset's posture,
  sandbox and rules; the dialog compiles no preview for a preset. The adapter writes the
  description. For the `auto` preset ("Work in the project") it derives the description from
  the compiled plan: it claims changes and web use only where the plan grants them exactly, and
  it says when commands can reach any host. The other presets have a fixed text, to which the
  adapter adds notes from the compiled plan (for example a default that the vendor cannot
  enforce).
* A preset that needs confirmation shows a confirm step (for full access: "Full access: no
  limits. The agent can change any file and run any command."). Until the user ticks it, the
  dialog cannot spin up. Unticking it or loading a new catalog clears the confirmation, even if
  the preset ID stays the same. With it ticked, the dialog also sends
  `confirm_permission_preset: true`, which only the Owner may send. A preset needs
  confirmation when its catalog entry has `requires_confirmation`, and also when its posture is
  `bypass` or its sandbox is `off`, whatever the flag says: the dialog does not trust a catalog
  that leaves the flag off them.
* "Advanced…" shows the posture, sandbox, rule set and capability controls and the compiled
  preview. It sends `posture`, and `permission_policy` once the user changes a control, as
  before presets, and no `permission_preset`. A return to a preset drops them from the request.
* Advanced only: when the catalog has no preset, or every preset needs confirmation, the dialog
  shows only the Advanced controls. An empty list is legitimate: a vendor can offer no preset,
  and when every preset of a vendor would need confirmation, the Hub serves an empty list. The
  dialog also applies the rule to a list where every preset needs confirmation, in case a Hub
  serves one.
* FerroDeck reads a list with two presets of one id as empty (fail closed), so the dialog shows
  only the Advanced controls for that vendor: a preset is sent by id, and FerroDeck cannot tell
  which of the two the Hub would launch.
* While the catalog loads, or after it fails, the presets area shows that state, no preset is
  chosen, and the dialog cannot spin up.

What a spin-up from the untouched dialog does: it sends the catalog's default preset, which for
every vendor today is `workspace` ("Work in the project": posture `auto`, rule set
`workspace-web`, so the web is allowed). Before presets, the untouched dialog sent posture
`auto` alone. The preset changes the launch per vendor:

* Claude: `--settings` with allow rules for edits and reads in the project, `WebFetch` and
  `WebSearch`, and deny rules for edits of `.claude/**`, `.claude/settings*.json`, `.git/**`
  and `.mcp.json`. Grok gets the matching `--allow` and `--deny` flags.
* Codex: `--search` and the workspace-write sandbox with `network_access = true`. A local
  launch passes an empty `writable_roots` list, and commands can reach any host. A hosted launch
  passes no `writable_roots` override. The shared app-server sets the extra writable roots, and
  whether it applies the network override is unproven. The preset also acknowledges that Codex
  cannot block writes to `.git`.
* Muse: posture `on-request` with its judge as before, but no `--disable-sandbox` (the sandbox
  stays on) and `--sandbox-network enabled`. Its description says that commands can reach any
  host.
* Antigravity: requests Auto when supported and `allowNonWorkspaceAccess=false`. Native Auto
  can still approve reads and some writes outside the project without asking.

The hosted record of each such agent stores the resolved permission (`launch_permission`, see
below).

Only the Owner may choose a permission past the catalog's unconfirmed presets. Any other caller
gets a 403, as for a chosen `context_window`, when the request has
`confirm_permission_preset: true`, a preset whose catalog entry has `requires_confirmation`, a
`permission_policy` with posture `bypass`, sandbox `off` or `unenforced_defaults: acknowledge`,
or a plain `posture: bypass` with no preset or policy (#684). A Peer keeps every other catalog
preset (including a Codex or Muse workspace preset that acknowledges unenforced defaults in its
catalog entry), any other policy and any other plain posture. A remodel or balance switch takes
no permission from its request: it uses the stored one. Remodel is Owner-only; a balance
switch, which a Peer may run with an Owner warrant, is not refused for an agent whose stored
permission is `bypass`. The Hub uses the vendor's auto-approval setting when the preset or
policy leaves the reviewer unspecified. A refusal is a 400 with the compiler's reason, before
anything starts. The hosted record stores the resolved permission (`launch_permission`) whenever
the request named a preset or policy, even one that resolves to a posture alone (the `ask` preset).
A remodel or balance switch that omits the posture keeps it. The field is absent for requests
with a posture alone and for older records, which launch with their `posture`. A preset is stored as what it resolved to, so
a later catalog change does not change a running agent. Restart, respawn, Claude `--resume` and
a remodel to the same vendor compile the stored permission; a remodel to another vendor follows
the preset by id or compiles the policy (see below). A remodel `posture` may only repeat it.

The Hub compiles once and hands the arguments to the launch tier (`permission_args`), which puts
them where its permission flags go and adds none of its own: no posture flag, and no Muse
`--disable-sandbox`. A permission that is only a posture passes no arguments, and the tier
compiles that posture as before (Muse `auto` still turns its sandbox off). For Claude, the hosted
update settings (`env.DISABLE_AUTOUPDATER`) merge into the permission's one `--settings`; a value
that disagrees with them is a 400.

### Remodel and balance switch to another vendor

A preset follows the agent by its id. The record also stores the id of the catalog preset that
the agent was spun up with (`permission_preset`). A remodel or balance switch to another vendor
resolves the same id from the target vendor's catalog (the Hub's cached catalog answer, else the
built-in one, as at spin-up) and launches with that preset. The target's own tailoring applies:
a Claude or Grok agent spun up with `workspace` moves to Codex, Muse or Antigravity with that
vendor's `workspace`, which acknowledges the protected-path deny that the vendor cannot enforce.
The new record keeps the id and stores the target's resolved preset.

When the target vendor's catalog has no preset with that id (for example `ask` on Codex), the
remodel is refused (400) with an error that names the id and the target vendor, before the old
session stops. The Hub never selects a different preset. A balance plan skips that switch
(`not_remodelable`).

A preset that needs confirmation on the target (`full-access`) follows only when the target
preset defines the permission that the Owner confirmed at spin-up. When the Owner confirms a
preset that needs confirmation, the record stores `permission_preset_confirmed: true` and the
confirmed preset's definition (`confirmed_permission`: its `posture`, `sandbox`, `rules`,
`unenforced_defaults` and any explicit reviewer). The same id can define a different permission
on another vendor or in a later catalog. When the target preset's
definition is not equal to the stored one, the remodel is refused (400) before the old session
stops, with an error that names the id and the target vendor and says that its permissions
differ from what the Owner confirmed. The built-in `full-access` (posture `bypass`, sandbox off,
the vendor's default rules, unenforced defaults refused) is the same on every vendor, so it
follows. Every move carries the definition from the original spin-up unchanged, so each move of
a chain is compared with what the Owner confirmed, not with the previous vendor's preset.

Only the Owner can send `confirm_permission_preset`, so a balance switch by a Peer with a
warrant cannot get a permission that needs confirmation unless the Owner confirmed it for that
agent. When the target preset needs confirmation and the spin-up did not confirm it, the
remodel is refused (400) for every caller, also the Owner. A record that has
`permission_preset_confirmed: true` but no `confirmed_permission` (written before that field)
is refused in the same way, and the error says that the confirmation cannot be compared. A
target preset that needs no confirmation follows without a stored confirmation. Following a
preset never confirms it.

A record without a preset id keeps the earlier behaviour: the remodel compiles the stored
permission for the new vendor, and fails before the old session stops when that vendor refuses
it. Such a record is one spun up with a `permission_policy`, with a posture alone, or by a Hub
older than this field. A posture change after spin-up also removes the preset id, because the
permission is then not the preset's permission.

### Rolling the Hub back

A Hub older than this launch support ignores the hosted record's `launch_permission` field. It
relaunches each agent (restart, crash respawn, Claude `--resume`, remodel) from the record's
`posture` alone: the preset's or policy's rules and sandbox choice are dropped, and a Muse
workspace preset relaunches with the legacy `--disable-sandbox` of posture `auto` (its sandbox
goes off).

The spin-up dialog sends a preset by default, so this applies to essentially every agent spun
up from the dialog since presets came to it, not only to agents for which someone chose a
permission. Before you roll the Hub back, stop every agent that was spun up with a
`permission_preset` or `permission_policy` (its record shows `launch_permission`), or respawn it
with a posture alone.

A Hub older than the preset id ignores `permission_preset`, `permission_preset_confirmed` and
`confirmed_permission`. It compiles the stored permission on a remodel to another vendor, so a
remodel of a `workspace` agent to Codex, Muse or Antigravity is refused again. When it writes a
session record again (for example on a restart, a respawn or a posture change), it drops the
preset id and the confirmation from that record. After you upgrade the Hub again, those records
have no preset id, so a remodel uses the earlier behaviour with the stored resolved permission
(see above). Records that the older Hub did not write again keep the preset id.

## What this does not do

* Live interception and remote resolution of approvals (spec section 3), the PTY bridge, and
  drift or sync-back from native files.
* The settings editor, the compile receipt in the UI, and applying a plan to a running
  session.
* Reading a vendor's installed version, schema or settings; the caller supplies facts.
* The open decisions D6 (Always Allow writes vendor-native rules) and D7 (Antigravity remote
  resolution).
