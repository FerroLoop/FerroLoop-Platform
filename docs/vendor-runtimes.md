# Vendor runtimes

On-disk shapes for the five host runtimes the platform discovers and FerroDeck displays.
Hub reads these files. It also asks the local `muse` and `claude` CLIs for account
allowance at most once every 60 seconds. A cold probe waits at most 3 seconds, outside
the store lock. A home override, as in unit tests, does not run the host binaries
unless `FL_HUB_MUSE_BIN` or `FL_HUB_CLAUDE_BIN` is set.

Versions seen on a live host: Claude Code 2.1.312, OpenAI Codex 0.165.0, xAI Grok CLI 1.0.70.
The native Muse launcher records its selected release in the install directory's
`.muse-version` marker.

Paths below are under the user's home directory. Do not copy live tokens, CSRF values,
peer credentials, or request ids into this document or into tests.

## What Hub exposes

`SessionContextUsage` is `used_tokens` and `max_tokens`, plus `source` (`reported`, `catalog` or
`assumed`: how the window was found; absent in older reports) and `offered_windows` (the sizes the
model offers, when the vendor lists them).

`SessionQuotaUsage` is optional on each discovered route session and on
`GET /api/v1/sessions/:id/transcript` next to `context_usage`:

| Field | Meaning |
| --- | --- |
| `tier` | Vendor plan name, when the file has one. |
| `primary_window` | Shorter window. Codex and Claude use 300 minutes. A Muse CLI `window` uses `windowDurationMins`. A Muse quota-exhausted reset also uses this field. |
| `secondary_window` | Longer window. Codex and Grok use 10080 minutes (7 days). |
| `exhausted_reason` | Vendor string when the account is out of quota. |
| `QuotaWindowUsage.used_percent` | Vendor number, copied as written. Not rescaled. |
| `window_minutes` | Length of the window, when Hub knows it. |
| `resets_at_ms` | Unix milliseconds when the window resets. |

Attempt rows from the store have no `quota_usage`. Claude Code, Antigravity, and Muse
fill `quota_usage` from a direct probe, an override JSON value, or a rate-limit error
in the transcript.

### Vendor catalogs

The [vendor settings requirement](architecture/ferrohost.md#vendor-settings) governs all
adapters. The sources below describe what each adapter uses today, including built-in
lists that still need direct CLI discovery where supported.

These endpoints show what each vendor offers. FerroDeck uses them to build its vendor, model
and effort menus. The vendors are the adapters that implement the `Catalog` contract in
`ferrohost-contracts`. The Hub code has no vendor names.

`GET /api/v1/vendors` returns `{"vendors":[{"id","label","colour","capabilities"}]}`, in
order of `id`. `colour` is a neutral colour token. The Hub sets `capabilities` from the
registries that hold the `id`, in this order: `catalog` (always), `doctor` (the version
registry) and `launch` (the host or CLI adapter registry). When the adapter of a vendor
panics while it gives its label and colour, the list does not show that vendor, and the Hub
writes the panic to its log.
The Antigravity entry also includes an optional `google_remote_control` boolean with the Hub's
effective startup setting.

`GET /api/v1/vendors/{id}/catalog` returns the `VendorCatalog` JSON (`models`,
`models_source`, `permission_modes`, `permission_presets` and `permission_source`) and three
more fields:

| Field | Meaning |
| --- | --- |
| `vendor` | The canonical vendor id. The `{id}` in the path can use any case. |
| `stale` | `true` when the answer is a fallback or is past its maximum age. |
| `error` | `null`, or `{"kind","message"}` when the last adapter call failed. |

Only a 200 answer has `error` as `{"kind","message"}` or `null`. A Hub error with a non-2xx
status (400, 403, 404, 405 or 500) has the usual string `error`. A 404 shows only the first
128 bytes of an unknown vendor id.

The Hub keeps the last good answer for each vendor and returns it at once:

* When the answer is past its maximum age, the Hub calls the adapter in the background.
  A provenance with no `max_age_ms` does not expire. An `observed_at_ms` that is later than
  the Hub clock counts as expired.
* Some answers come from a cache file that the vendor's own tools write. These answers have
  `models_source.source` or `permission_source.source` set to `cache`. The vendor can write the
  file again at any time. Thus the Hub reads these answers again. The Hub does not use a timer.
  The first request 30 seconds or more after the last good call starts the read in the
  background. That request does not wait. It gets the old list. When the vendor wrote the file
  again, the next request gets the new list. The Hub does not mark these answers `stale`
  because of their age.
* An adapter can set `reads_vendor_files()` to `true`. This tells the Hub that the adapter
  reads files that the vendor CLI writes. The Hub then reads all answers of that adapter again
  on the same rule. This includes a `built_in` answer. For example, the vendor CLI did not
  write its file yet when the Hub started.
* Other `built_in` answers are not read again on this rule. A `live` answer
  (`models_source.source` or `permission_source.source` set to `live`) is read again when it
  is past its maximum age. Exception: when the adapter sets `reads_vendor_files()` to `true`,
  the Hub reads its `live` answers again each 30 seconds too. A failed read of a `live` answer
  is never quiet: the response shows `stale: true` and the error at once.
* When one of these background reads fails for the first time, the Hub keeps the last good
  answer. If that answer is not past its maximum age, the response shows `stale: false` and
  `error: null`. For example, the read can occur while the vendor writes the file. The Hub does
  not call the adapter again for 30 seconds. When the next read also fails, the response shows
  `stale: true` and the error. A good read resets this count. This rule does not apply to a
  `live` answer, to a forced refresh, or to a request with no good answer yet.
* With no answer yet, a request waits 1 second at most. Then it gets the built-in catalog
  with `stale: true`, and the call continues.
* The Hub runs one adapter call at a time for each vendor, on its own thread.
* After a failed call, the Hub does not call that adapter again for 30 seconds. After a good
  call, it does not call again for 30 seconds. When the Hub cannot start the thread for a
  call, it records the error kind `spawn`, and this is a failed call.
* Thus the shortest refresh interval is 30 seconds. An answer with a `max_age_ms` of less than
  30 seconds comes back with `stale: true` until the Hub can call the adapter again.
* When a call does not return in 30 seconds, the Hub stops waiting for it and records the
  error kind `timeout`. The Hub starts no new call for that vendor until the old call returns,
  and it discards the answer of the old call. Until then, requests get the last good answer
  or the built-in catalog, with `stale: true`.
* Thus an adapter call that never returns keeps one thread for that vendor until the Hub
  restarts. The vendor gets no new answer until the restart. `?refresh=1` from the Owner does
  not start a new call.
* Each answer must pass `VendorCatalog::validate`. An answer that fails is an adapter error.
  The Hub then returns the last good answer, or the built-in catalog, with `stale: true`.
  If the built-in catalog fails, or the adapter panics while it gives the built-in catalog,
  that vendor's endpoint returns 500.

The adapter reads the Hub's home: `home_override`, or else `$HOME`. A Hub with a home
override gives the adapter no environment variables.

The live model switch (`POST /api/v1/sessions/{id}/model`) uses the catalog to check an
effort (`thinking_level`). First, the Hub trims the effort and makes it lowercase. The switch
accepts the effort when one of these conditions is true:

* The effort is `low`, `medium` or `high`. This is the rule from before, for every vendor and
  model.
* The vendor's catalog lists the model with that effort, and the vendor's CLI adapter also
  accepts the effort. Thus the catalog cannot add an effort that the launch drops or refuses
  (for example, a Muse tier that the CLI does not apply).

A different effort, or a value that is not a plain token, gets a 400. When the catalog lists the
model, the error lists the efforts that the switch accepts for it. Otherwise the error is the
text from before. A route with no CLI adapter (for example a webhook) accepts only `low`,
`medium` and `high`, as before. The catalog is the last good answer in the Hub's cache. When
the cache has no answer, it is the adapter's built-in catalog (no I/O; a panic means no
catalog). The check does not call the adapter's `catalog()` and does not wait. The model id
matches without a context-window tag (`[1m]`) and in any case.

In this phase, spin-up, remodel and the restore after a failed remodel do not change: only the
vendor's CLI adapter checks the effort there.

An adapter that reads a vendor cache file (for example Grok's `~/.grok/models_cache.json`)
uses one reader with these rules. An adapter that reads a directory of cache files (Muse) uses
the same rules for each file, but it skips and counts an entry that is not usable. One bad
entry does not stop the read of the other files:

* The reader never reads through a symbolic link as the final part of the path. For a single
  cache file (Codex, Grok), it refuses the link with the error kind `invalid_config` and a fixed
  message, so the Hub serves the built-in catalog. This is the Doctor's rule for files that the
  user owns. In a directory of cache files, the reader skips a link (to anything) and counts it.
  It does not open the link or read the file that the link points to.
* A directory on the path can be a link. The directory that holds the file must resolve to a
  location in the home directory. Thus a `~/.grok` link to another directory in the home is
  read, and a `~/.grok` link to a location outside the home is refused (`invalid_config`).
* The reader does not wait on a FIFO and does not read a device, a socket or a directory. The
  path must be a regular file, else a single cache file is an `invalid_config` error. In a
  directory of cache files, the reader skips and counts a FIFO, a device, a socket and a
  directory (for example `old.json/`). It does not open them.
* The limit is 1 MiB, the same limit as the Hub's model discovery (`MODEL_FILE_MAX_BYTES`).
  A larger single cache file is an `invalid_config` error. In a directory of cache files, the
  reader skips a larger file, counts it and reads the other files, as the Hub's discovery does.
* `VendorCatalog::validate` refuses a control character in a model or effort id or label.
* The error messages of the reader and of the parsers are fixed text with a cause, for
  example "is not valid JSON" or "has the wrong shape". They never contain text from the file.
  A directory error does not name a file.
* A parser can remove or change a bad entry, for example an empty id or a repeated id. When
  it does, the adapter writes one line to the Hub log. The line gives only counts, for
  example "2 skipped rows". It never gives an id, a file name or file text. The line does not
  count rows that the vendor or an owner rule hides. Entries that the directory reader does not
  read (a directory, a file that is too large, a file past the budget or past the file limit)
  count as "skipped files". Links, FIFOs, devices and sockets that it refuses count as
  "refused links or special files".
* The adapter writes this line only when the counts change. The Hub reads the files again
  each 30 seconds, but a fault that stays in the file gives one line. When the next read is
  clean again, the adapter writes one line that says "the cache parse is clean again". A
  first clean read writes no line.

Notes about the adapters:

* Claude: the catalog is built in. No model has a `default_effort`, and this is intentional.
  A launch sends no effort unless the user chooses one, so the CLI uses its own default.
  The catalog does not copy the old "High — Default" label from FerroDeck. `claude-haiku-4-5`
  offers only `low`, `medium` and `high`, because there is no evidence that it accepts `xhigh`
  or `max`.
* Grok: the models come from `~/.grok/models_cache.json`. A model entry that is not correct
  (an empty or too long id, an id with a control character, too many models or windows, or a
  window that is too large) is removed or shortened, and the other models stay. The Codex and
  Muse cache parsers use the same rules. The Grok answer has no maximum age. When the cache
  file is missing, the adapter gives its built-in list, and that answer has no maximum age
  too. The Grok adapter reports `reads_vendor_files() == true`, so the Hub reads the cache
  file again each 30 seconds, also after a built-in answer. Thus a cache file that the Grok
  CLI writes later is seen without a Hub restart or `?refresh=1`.
* Codex: the models come from `~/.codex/models_cache.json`. The Hub's model discovery reads
  the same file. The adapter does not read `CODEX_HOME`, because discovery does not read it
  for models. The adapter shows only the rows with `visibility` set to `list`, in the cache
  order. No model is the default. The answer is observed at the `fetched_at` time in the file.
  When the file has no correct `fetched_at`, the answer is observed at the file modification
  time. The answer has no maximum age. When the file is missing or lists no model, the adapter
  gives its built-in list. This list is the FerroDeck and Hub list of today:
  `gpt-6.1-terra`, `gpt-6.1-sol`, `gpt-6-astra`, `gpt-6-sol` and `gpt-6-luna`. Each built-in
  model offers `low`, `medium`, `high` and `xhigh`. Codex does not offer the `ask` posture.
* Muse: the models come from the `*.json` files in `$XDG_DATA_HOME/muse/model-catalog`. When
  `XDG_DATA_HOME` is not set, is empty or is not an absolute path, the directory is
  `~/.local/share/muse/model-catalog`. The adapter reads the variable only from the Hub
  environment. A Hub with a home override gives no variables, so it reads the default
  directory.
* Muse and `XDG_DATA_HOME`: the variable can point to a location outside the home directory.
  The adapter reads that location, because the user set the variable and the Muse CLI writes
  its files there. The catalog directory must resolve to a location in `$XDG_DATA_HOME`. A
  `muse` link to a location outside it is refused (`invalid_config`). An error message shows
  the name `$XDG_DATA_HOME`, not its value. With no home, the adapter reads no files.
  Note: the catalog uses an absolute `$XDG_DATA_HOME`, but the Hub's session discovery finds
  Muse sessions only under `~/.local/share/muse`.
* Muse limits: the adapter reads at most 64 JSON files and at most 4 MiB from all files
  together. When there are more than 64 JSON entries, it reads the first 64 names in byte order
  and skips the others. It skips a file that does not fit in the bytes that are left (a smaller
  file after it can still fit). It also skips a file larger than 1 MiB, a directory with a
  `.json` name, a link, a FIFO, a device and a socket. The adapter counts each skipped entry
  in the log line and never reads through a link. The adapter ignores names that do not end in
  `.json`. It reads the files in name order and merges their rows. A file that is not correct
  is skipped. When every entry is skipped, the adapter gives its built-in list. When files are
  read but no file is correct, the result is a `protocol` error.
* Muse default model: a launch with no model sends `muse-wonder-full-1.0`
  (`MUSE_DEFAULT_MODEL`). Thus the catalog marks this model as the default when the list has
  it. The adapter ignores the `is_default` flags in the files, so the log line does not count
  a second flag as an "extra default model". When the list does not have
  this model, no model is the default. The built-in list is the FerroDeck and Hub list of
  today: `muse-wonder-full-1.0` (the default), `muse-wonder-1.0` and `muse-spark-1.3`. Each
  built-in model offers `low`, `medium`, `high` and `xhigh`. Muse does not offer the `plan`
  posture.
* Codex and Muse report `reads_vendor_files() == true`, as Grok does. The Hub reads their
  files again each 30 seconds.
* Local models (`local`): one vendor for the Ollama and Lemonade engines (owner decision
  D-d), with one module for each engine. A model id is `<engine>:<model>`, for example
  `ollama:llama3.2:latest` or `lemonade:Qwen3-8B-GGUF`. The label shows the engine, for
  example `llama3.2:latest (Ollama)`. The adapter asks each engine for its model list over
  HTTP: Ollama at `GET /api/tags`, Lemonade at `GET /v1/models`. The engine addresses are the
  addresses that a launch uses. Ollama uses `OLLAMA_HOST`, else `127.0.0.1:11434`. Lemonade
  uses `FL_LEMONADE_HOST` or `LEMONADE_HOST`, else `127.0.0.1`, and `FL_LEMONADE_PORT` or
  `LEMONADE_PORT`, else `13305`. A Hub with a home override reads no settings, so it uses
  the defaults. The engines need no authentication.
  * Each request has 500 ms at most, and the two requests run at the same time. A request
    uses only `http` or `https`. It does not follow a redirect and does not use a proxy.
    An answer of more than 1 MiB is an error.
  * Not running is different from not answering. An engine is not running only when the network
    says "no": the connection is refused, or the host or network is unreachable. The adapter
    leaves that engine out. An engine that accepts the connection and then does not answer in
    500 ms, or that breaks the connection, has failed. A connect or name lookup that does not
    finish in time also counts as a failure, because ureq does not tell which step timed out. A
    host name that does not resolve is a failure too, not "not running": the default addresses
    are loopback names that always resolve, so a lookup error means that a host name in a
    setting is wrong or that DNS is down. A temporary lookup error (for example `EAI_AGAIN`)
    cannot be told apart from an unknown name, so both are failures. The error says, for
    example, "the Ollama engine host name does not resolve" and does not show the host name.
    When at least one engine answers (also with no models), the catalog is a `live` list of its
    models, and the Hub log counts the engines that failed, for example "the live probe left out
    or changed entries: 1 engine without a usable answer". When no engine fails again, one line
    says "the live probe is clean again". When every engine is not running, the catalog is an
    empty `live` list. FerroDeck then shows that no local model is running. When no engine
    answers and one has failed, the call is an error, so the Hub serves the last good answer (or
    the built-in list) as stale, with the error.
  * When no engine gives a good answer, an engine setting that is not a usable address is an
    `invalid_config` error. Else an answer that is not usable (a redirect, an error status, too
    large, or JSON of the wrong shape) is a `protocol` error. Else an engine whose host name
    does not resolve, that did not answer in time or that broke the connection is a `transport`
    error. The messages name the engine or the setting. They never contain the value of the
    setting or text from the answer.
  * The adapter removes these models: a model with an id that is not correct (as for the
    cache files), a model that the launch adapter would replace with its default model, and
    a Lemonade model that is not downloaded or that has only labels for models that do not
    chat (for example `image`, `tts` or `embeddings`).
  * A `live` answer has a maximum age of 60 seconds, because the engines can add and remove
    models at any time. The Hub then asks the engines again. `reads_vendor_files()` is
    `false`. The built-in catalog has no models.
  * There are no efforts: the Hub refuses a `thinking_level` for Ollama and Lemonade. The
    permission compiler has no rules for these engines, so a launch accepts only `auto`, and
    the catalog shows only `auto`.
  * No launch adapter has the id `local` yet, so `GET /api/v1/vendors` shows `local` with
    only the `catalog` capability. Launches with the vendor ids `ollama` and `lemonade` work
    as before. A later change adds the launch from `local`.

Effort labels come from the adapters. They share one table: `minimal` is "Minimal", `low` is
"Low", `medium` is "Medium", `high` is "High", `xhigh` is "Extra high" and `max` is "Maximum".
An effort id that is not in the table has no label, and FerroDeck shows the id. A label never
marks the default effort; `default_effort` does that.

#### Permission presets

A permission preset groups a posture, sandbox choice, optional rule set and optional reviewer
under a plain name. Each adapter starts its catalog with the same four shared presets
(owner decisions on #668 and of 2026-11-29). It can add tailored presets for its own working
modes, as described below. The table lists the shared presets in catalog order.

| Preset | Posture | Sandbox | Rule set |
| --- | --- | --- | --- |
| Read only | `plan` | on (vendor default) | `read-only` |
| Ask before changes | `ask` | on (vendor default) | none (`null`): the vendor's default rules |
| Work in the project (the default) | `auto` | on (vendor default) | `workspace-web` |
| Full access (needs a confirm step) | `bypass` | off | none (`null`): the vendor's default rules |

The rule sets are the spin-up form's rule presets: `read-only` allows workspace reads and
denies workspace writes and the web; `workspace-web` allows workspace reads and writes and the
web. Work in the project allows the web, as the default spin-up does. The other capabilities
keep their canonical defaults. Ask before changes has no rule set ("Really ask", owner decision
of 2026-11-29). With the `workspace` rule set it compiled an allow of workspace writes, so
project edits could skip the prompt:

- Claude: documented. The plan put `Edit(./**)` in `permissions.allow`, and Claude Code
  documents that an allow rule lets a tool run without manual approval.
- Grok: inferred, not observed. The plan passed `--allow Edit(./**)` (and `Write(./**)`), and the
  compiler treats an allow as outranking an ask (`compile/mod.rs`: "an allow would outrank the
  ask"). No run has shown Grok skipping the prompt.

With the vendor's default rules the preset allows nothing, so edits, commands and the web all
ask first. Like Full access, it compiles only the posture and sandbox axes and always has
`"unenforced_defaults": "refuse"`.

The adapter keeps a preset only when its posture is in `permission_modes` and the full
permission compiler accepts the preset's posture, sandbox and rule set together (PTY
transport, no proven facts, the vendor's default automatic approval). The adapter never drops
the rule set to keep a preset.

The compiler first runs with `unenforced_defaults: refuse`. When that is refused, it runs
again with `acknowledge` ("accept the gap", owner decision on #668). The adapter keeps the
preset only when that second compile succeeds and each deny it leaves unenforced is a canonical
default, that is, a capability that the rule set does not name. The preset then has
`"unenforced_defaults": "acknowledge"`, and its description gets one fixed sentence for each
such capability. For `fs_write_protected` the sentence is "Cannot block writes to protected
paths like .git." A preset that compiles with `refuse` always has `refuse`. A
preset that is refused for any other reason is hidden for that vendor.

Separately from the acknowledgement, the description gets one fixed sentence for each canonical
ask that the compiled plan lists as not gated by the vendor, that is, an action the vendor runs
without asking. For `mcp_tool_call` the sentence is "Does not ask before MCP tool calls."
Codex and Antigravity do not gate MCP tool calls, so their kept rule-set presets
(Codex: Read only and Work in the project; Antigravity: Work in the project) say so.
Hosted Codex's Work in the project also discloses that the server adds writable folders.

The description also gets one fixed sentence for each allow of the rule set that the compiled
plan does not grant (a receipt line for the allow is a stricter downgrade or unsupported), so
the vendor's own setting or prompt decides. For `network_web` the sentence is "This vendor
cannot be told to allow the web; its own setting or prompt decides." For `fs_write_workspace`
it is "This vendor cannot be told to allow changes in the project; its own setting or prompt
decides." The notes come in this order: acknowledged denies, allows not granted, ungated asks.

Every built-in preset description stays within 256 UTF-8 bytes. Readers accept up to 512
(`MAX_DESCRIPTION_BYTES`), but FerroDeck clients deployed before #699 cap a description at 256
and reject the whole catalog response when one is longer, which blocks spin-up for that vendor
until the page is reloaded. A registry test checks every vendor's built-in presets against 256,
so the sentences are terse.

When the compiled plan shows that the vendor cannot turn its own sandbox off for Full access,
the description says so. On a vendor whose automatic approval at `auto` is the vendor's
automatic reviewer, Work in the project says that a reviewer approves each action. The base text
of Work in the project claims only what the compiled plan grants exactly (every receipt line of
the allow is exact). It says "Edits the project" only when the plan grants the
workspace-write allow; otherwise it says "Works in the project" and adds "The vendor's own
settings decide which changes it can make" (with "without asking" when nobody reviews), and the
workspace-write note is left out because it would repeat that. It says that it "uses the web"
only when the plan grants the web allow; otherwise it makes no web claim and has the web note
above. When the web allow opens the sandbox network rather than only web tools, it adds
"Commands can reach any host on the network." ("Open the network", owner decision of
2026-11-29). The plan has no typed field for this, since a receipt line does not keep its
surface, so the adapter reads the native form on the web allow's exact receipt lines:
`network_access=true` (Codex, workspace-write sandbox) and `--sandbox-network enabled` (Muse)
open the sandbox network; `WebFetch` and `WebSearch` tool rules (Claude, Grok) do not. The
sentence is fail-safe: any one exact line that opens the network adds it, even when another line
of the web allow is downgraded and the description makes no web claim. When the open network
is Codex's `network_access=true`, which a hosted seat passes to the shared app-server, the
sentence is "Commands can reach any host (unproven if hosted)." instead (#697): it still states
the open network and marks only the hosted case unproven. Ask before changes says
"Asks before each change or command." Its plan grants no allow. When the compiled plan does not
pin the `ask` posture exactly (a posture receipt line is not exact), it adds "The vendor's own
settings may let some actions run without asking." When the default preset is not kept, the
first kept preset with the vendor's default posture becomes the default, but never a preset that
needs a confirm step.

Advanced only (owner decision on #668): when every kept preset needs a confirm step, that is,
when Full access would be the only preset, the adapter offers no presets. The client then shows
the advanced permission controls directly.

Today the presets are:

| Vendor | Presets | Why the others are hidden |
| --- | --- | --- |
| Claude | all four (default: Work in the project) | |
| Grok | all four (default: Work in the project) | |
| Codex | Read only, Use Codex approval settings (tailored), Work in the project (default, acknowledged), Ask for approval (tailored), Approve for me (tailored), Full access | Ask before changes: no `ask` posture |
| Muse | Ask before changes (notes that the vendor's own settings may let some actions run without asking: the vendor default profile governs, which the plan does not pin); Work in the project (default, acknowledged; says commands can reach any host on the network; workspace writes not granted, so the base text says "Works in the project" and that the vendor's settings decide the changes); Full access | Read only: Muse cannot enforce the `plan` posture without a caller-verified read-only profile, so `plan` is not listed |
| Antigravity | Plan first (tailored); Accept edits (tailored); Work in the project (default, acknowledged; requests Auto and discloses its outside-project access); Full access | Ask before changes: no `ask` posture. Read only: the `read-only` rules deny workspace writes, which the compiler refuses (`UnenforceableDeny`) under both `refuse` and `acknowledge` |
| `local` | none | no permission compiler, so no rule set can apply |

On Codex, Muse and Antigravity, the acknowledged presets accept one gap: the `workspace-web`
rules leave the canonical default deny of `fs_write_protected`, which the vendor cannot enforce
under a writable sandbox. Because `workspace-web` names no deny, Antigravity can offer Work in
the project. Its description says that Auto may approve outside-project reads and some writes,
and that native settings govern permissions, including MCP tool approvals. Muse does not grant
the workspace-write allow without a verified workspace profile. Its Work in the project reads
"Works in the project and uses the web; an automatic
reviewer approves each action. Commands can reach any host on the network. The vendor's own
settings decide which changes it can make." with the protected-path note. Codex's Work in the
project, compiled as a hosted launch, is the longest built-in description (253 bytes): "Edits
the project and uses the web; an automatic reviewer approves each action. Commands can reach any
host (unproven if hosted). Cannot block writes to protected paths like .git. Hosted: server adds
writable folders. Does not ask before MCP tool calls."
Muse's Ask before changes reads "Asks before each change or command. The vendor's own settings
may let some actions run without asking."

**Tailored presets.** An adapter can add presets for its own working modes to the four shared presets (owner decision
of 2026-11-30). The shared ids `read-only`, `ask`, `workspace` and `full-access` keep the same
meaning on every vendor, so a tailored preset never uses one. Its id starts with the vendor id
(`antigravity-plan-first`), so a shared preset added later cannot collide with it. A tailored
preset:

- sets the posture and sandbox and can pin an `auto_approval` reviewer. The vendor's default
  rules apply (`"rules": null`), so a launch compiles only the axes (`LaunchPermission::Axes`),
  with `"unenforced_defaults": "refuse"`;
- compiles with the same facts as the shared presets (PTY transport, no proven facts, and a
  hosted launch for Codex) and the chosen reviewer, using the vendor's default automatic
  approval when no reviewer is specified;
- is offered only when its posture is in `permission_modes`, its axes compile, it describes at
  least one receipt line, and the compiled plan has an exact receipt line for each native form
  that its description describes; the description therefore always matches what a launch emits;
- is never the default, not even when the shared default is left out and the fallback picks a
  preset with the vendor's default posture: the fallback considers only the shared presets.

The presets are listed by posture, from the one that changes least on its own to the one that
changes most: `plan`, `ask`, `accept-edits`, `auto`, `bypass`. The shared presets are already in
this order. A tailored preset comes after a shared preset with the same posture.

**Working modes are not blocks.** A permission boundary is an enforced deny or a sandbox. A
working mode (plan, accept-edits, auto) is only the mode the session starts in: the user or the
agent can change it in the chat. A tailored preset's description never claims that something is
blocked. A tailored `plan` preset says that it is a starting mode, that the user or the agent can
leave it in the chat, and that FerroLoop cannot stop writes.

| Vendor | Id | Label | Posture | Compiled plan | Description |
| --- | --- | --- | --- | --- | --- |
| Antigravity | `antigravity-plan-first` | Plan first | `plan` | `--mode plan` (exact); no sandbox flag | Starts in plan mode, so the agent plans before it acts. This is a starting mode: you or the agent can leave it in the chat, and FerroLoop cannot stop writes. Does not ask before MCP tool calls. |
| Antigravity | `antigravity-accept-edits` | Accept edits | `accept-edits` | `--mode accept-edits` (exact); no sandbox flag | Starts in accept-edits mode, so file edits run without asking. This is a starting mode: you or the agent can change it in the chat. Does not ask before MCP tool calls. The vendor's own settings decide the rest. |
| Codex | `codex-accept-edits` | Use Codex approval settings | `accept-edits` | `-a on-request -s workspace-write` | Applies the workspace sandbox and inherits the reviewer from Codex settings. |
| Codex | `codex-ask-for-approval` | Ask for approval | `auto` | `-a on-request -s workspace-write -c 'approvals_reviewer="user"'` | Applies the workspace sandbox and routes eligible approval requests to you. |
| Codex | `codex-approve-for-me` | Approve for me | `auto` | `--approve-for-me` | Applies the workspace sandbox and routes eligible approval requests to Codex's automatic reviewer. |

A preset promises no more than the plan enforces. With no rule set the compiled plan has no
canonical defaults, so it records none of the default receipt lines behind the shared presets'
notes. A tailored preset therefore carries fixed notes. Both Antigravity presets say the preset
does not ask before MCP tool calls. With no rule set, the Antigravity plan sets no
`allowNonWorkspaceAccess`, so its descriptions leave outside-project access unspecified. The
tailored Codex choices disclose the hosted server's extra writable folders and leave MCP
approvals to Codex settings. They do not set `network_access`, `writable_roots` or command
rules. The two native reviewer choices keep their selection across FerroHost relaunches,
including when the Hub defaults to a different reviewer. Codex Full access is the shared
`full-access` preset and requires Owner confirmation.

`VendorCatalog::validate` limits a catalog to 8 presets, and refuses a catalog where a preset
with the `bypass` posture or the sandbox off does not need a confirm step or is the default, or
where a preset acknowledges unenforced defaults without a rule set or under `bypass`.

A launch that uses a preset sends its id (`permission_preset` in the spin-up request). The Hub
resolves the posture, sandbox, rule set, `unenforced_defaults`, and any explicit
`auto_approval` from that catalog and compiles them for launch (see `docs/permissions.md`, Launch).

Any authenticated caller can read the two endpoints. `?refresh=1` makes the Hub call the
adapter now, and only the Owner can use it (a Peer gets 403). An error message can contain
file paths, so a Peer gets the error `kind` and a fixed message. An unknown vendor gets 404.

Only the error message is different for a Peer. A Peer gets all the other fields that the
Owner gets. These include the model and effort ids and labels from the adapter, and an
adapter can read them from the cache files of the vendor.

### Hosted launch versions

`GET /api/v1/hosted-sessions` and `fl host list --json` expose `vendor_versions` when
an observation has been recorded for the launch. It includes the CLI version (`cli`),
whether a daemon version is expected (`daemon_expected`), the daemon version
(`daemon`), and any `changes` with the component, previous version and current
version. A null version means the observation had insufficient evidence. Direct
`fl agent` launches record passive evidence after the persona fence is released.

Most evidence is passive: the Hub reads the running process image and install
metadata and starts no process. Automatic recovery launches and direct `fl agent`
launches use only passive evidence. For a manual launch that the Hub observes, when
the passive evidence is unknown, the Hub can run two active probes:

* Codex daemon: one `initialize` RPC to the running `codex app-server` daemon over the
  local control socket in the configuration directory of the launch. If the launch
  recorded the daemon PID, the connection must reach that PID. The socket must be the
  same file as at launch. The deadline is 500 ms. This probe never starts a daemon.
* Antigravity CLI: one `agy --version` exec of the exact running image, pinned through
  an open file descriptor. The image must be a non-setuid ELF file. The environment is
  empty except `AGY_CLI_DISABLE_AUTO_UPDATE=true`, with a temporary `HOME` and an empty
  `PATH`. The limit is 500 ms, after which the process group is killed. Linux only.

The Hub runs both probes outside every launch lock, commit lock, store transaction and
persona fence. On a Ferro store it holds only the observer's own single-worker lock.

The Hub keeps only the receipts of the newest observed launch for each session.
When a newer launch is recorded, the Hub deletes the older ones. Decommission deletes
all receipts of the session. The per-host baseline that detects drift is kept.
By default, `fl host list` looks up each exact Host stream in the configured Hub
store and then in the workspace store. `--db` or `FL_DB` confines the lookup to
the named store.

FerroDeck and `fl host list` show the observed versions and flag any changes. A change
warns the operator while allowing the launch to proceed.

## Clear and Reforge

Clear and Reforge resolve targets only from saved/registered routes. A single request for
an unknown or unsaved session returns HTTP 404 with guidance to refresh or register the
session first; it does not actively discover that target. Bulk Clear/Reforge includes only
saved routes. Compact keeps its existing discovery behavior. Supported saved reset routes
retain their normal validation and dispatch checks.

Codex, Muse, Grok and every generic `HostCli` route refuse both actions before reset
commands, startup prompts, queue/model changes or discovery invalidation. FerroLoop cannot
confirm a changed native session identity bound to the exact terminal for these routes.
This also applies to a `HostCli` route whose vendor label is Claude or Codex.

Single-session requests return HTTP 409 with `code: reset_unsupported`, the canonical
`vendor`, `reason: identity_unconfirmable`, `alternative: remodel_same_vendor` and a plain
`error` message. Bulk actions retain those fields with `session_id`, `ok: false` and
`status: 409` per refused session. The alternative is an explicit remodel to the same
vendor to start a fresh session; FerroLoop does not run it automatically.

Claude Reforge requires a native `sessionId` from its session record before sending
`/clear`. If that identity is unavailable, it refuses before sending keys or a startup
prompt. After `/clear`, it waits up to 20 seconds for a changed `sessionId`; timeout returns
an error without sending the startup prompt or broadcasting `session.cleared`.

Antigravity keeps its in-place cascade rewind described below. It does not establish a new
native session identity and remains outside this confirmation contract, pending a separate
audit. Webhook routes remain a deterministic test transport, not evidence of native reset
confirmation.

## Host reboot behaviour

A host boot can restore tmux sessions (tmux-resurrect with continuum restore). Hub keeps three
rules for what comes back.

**A decommission leaves nothing to restore.** A teardown removes what it stopped from the newest
tmux-resurrect save (the file the `last` link names, else the newest `tmux_resurrect_*.txt`). A
`last` link that points outside the directory is not followed. What goes matches what is gone:

- A session that is gone: its `pane`, `window` and `grouped_session` lines. A `state` line (the
  client's session and last session) is kept; only the field that names the session is emptied.
- One window of a session that stays (a window of the shared `muse` session): its `window` line
  and the `pane` lines of that window. A `pane` line carries only the window index, so Hub maps the
  window name to the index first. The session's other windows, its `state` lines and its
  `grouped_session` lines stay. The shared `muse` session itself is pruned only when it is gone.

The directory is `FL_TMUX_RESURRECT_DIR` when set, else `~/.tmux/resurrect` when it exists, else
`$XDG_DATA_HOME/tmux/resurrect`. A hub that runs with a home override ignores
`FL_TMUX_RESURRECT_DIR`. Hub edits the file itself (a temp file with the permissions of the save,
flushed to disk, then a rename) and does not run the plugin's `save.sh`. The first prune of a save
keeps the old content as `<save>.bak`; a later prune keeps that first backup. A backup that cannot
be written stops the prune. The directory keeps the newest five `tmux_resurrect_*.txt.bak` files;
older ones are removed, and files of other names are never touched. A save that does not name the
session or window is not touched. A continuum save that started before the runtime was killed can
still write it back after the prune.

The result is the `restore_source` field of the teardown response: `pruned`, `clean`, `no_save`,
`running` or `failed`. It is absent when the teardown made no runtime call. `failed` and `no_save`
never fail the teardown. Hub prunes only what is not running after the teardown: a runtime that
Hub started is killed and then pruned, and a runtime that Hub did not start is pruned only if it
is already gone. A session found without a hosted record (a hand-started one) is addressed by the
target a spin-up of its vendor would use (`<Display>` for a session, `muse:<persona>` for Muse)
and follows the same rule. A runtime that still runs and that Hub did not start is neither killed
nor pruned; the result is `running`.

**A restored pane of a retired persona loses its routes; one of an unknown persona is reported.**
When `fl hub serve` starts, Hub lists the tmux panes. For each pane that runs a vendor CLI, the
persona is the pane's tmux session name; an inherited `AGENT_PERSONA` is never used. In the shared
`muse` session the persona is the pane's window name, and a pane with no window name is skipped.
If the persona is not an active agent, Hub leaves the pane running and sends one
`session.restore_orphan` event on the `sessions` channel (`session`, `window`, `pane_id`,
`persona`, `reason` of `retired` or `unknown`, `command`, `boot_id`) and one line to the service
log. The same pane is reported once per boot. The pane check runs on every pass, so a pane that
tmux restores late is still found.

Routes are removed for a `retired` persona only. Hub drops the route keyed by the persona's name,
and every route, whatever persona it is keyed to, that names the retired pane (`tmux_pane`) or its
window (`tmux_target`, `session:window`). Only Grok and Muse routes carry a pane or target. A Codex
or Claude route cannot be matched to a pane, so it is dropped only by its persona key. An
`unknown` persona keeps its routes: Hub's agent registry is not the agent bus's registry, so a live
agent that Hub never registered (a lead, the workspace manager) looks unknown, and its routes must
stay. The route removal is best effort: a later route scan (`RouteTable::discover_routes`) can
find a retired route again from the running vendor transcript. Once #336 is on main, boot
reconcile uses its tombstones, so a scan cannot bring the route back.

**Each expected agent is told once per boot.** The boot is the host `boot_id`
(`/proc/sys/kernel/random/boot_id`). The workspace runtime state entry `host-boot-epoch` holds the
boot, the `expected` agents and the `notified` ones. Who is expected:

- A saved record with a different `boot_id` proves a reboot. A new record opens whatever the
  uptime, and `expected` is the active agents at that moment.
- With no record, the uptime decides: a host up for at most one hour is a reboot, and `expected`
  is the active agents now. An older host expects nobody. The host uptime and `boot_id` must both
  be known, or nobody is expected.
- A record with the same `boot_id` keeps its `expected` list. An agent registered after the record
  was made is never told, and a Hub restart in the same boot tells nobody who was told already.

Hub sends an expected agent that is still active one `system` message with the subject
`Host restarted`, after it registers the routes the sessions prove from their own identity. The
agent's route must pass the delivery check and must be live: it was found after the host booted
(its `updated_at` is at or after the boot time), or a restored vendor-CLI pane of the persona
exists (for Muse, a window of that name). A route saved before the reboot is not enough. No
message goes to a retired agent or an agent that is decommissioning.

The notice is at most once. Hub saves the name in the record before it sends; if the save fails
the notice is not sent, and if the send fails (including a store that cannot be opened for the
send) the name is removed again and the other agents are still told. A name that Hub sent in
this process is also kept in memory. Hub makes passes every 15 seconds. It stops when no expected
agent is pending, tmux has answered and 60 seconds have passed, and it makes at most 20 passes. The
passes also stop when the hub shuts down.

## Runtime matrix: quotas and CLI updates

`GET /api/v1/runtimes/matrix` and `POST /api/v1/runtimes/probe` (owner only) list the CLI
runtimes `claude`, `codex`, `grok`, `agy` and `muse`. Each row carries `update_supported` and
`update_command` (for example `claude update`). The matrix also carries `vendor_quotas`, a map
from adapter id (`claude`, `codex`, `grok`, `antigravity`, `muse`) to a `SessionQuotaUsage`.
For each selected vendor the reading is the one with the most data among its newest route
sessions (four at most are read from disk), else the account probe above. A vendor whose
allowance is unknown has no entry. A hub with a home override never reads the real home.

### Hosted startup updates

FerroLoop sets the vendor's update control on fresh and resumed hosted CLI launches. The
runtime matrix's version and CLI account probes use the same control. Explicit updates run
the vendor's update command.

| CLI | What FerroLoop passes | Vendor reference |
| --- | --- | --- |
| Claude Code | `DISABLE_AUTOUPDATER=1`, and `--settings '{"env":{"DISABLE_AUTOUPDATER":"1"}}'` | [Claude Code setup](https://code.claude.com/docs/en/setup#disable-auto-updates), [settings precedence](https://code.claude.com/docs/en/settings#settings-precedence) |
| Antigravity (`agy`) | `AGY_CLI_DISABLE_AUTO_UPDATE=true` | [Antigravity CLI troubleshooting](https://antigravity.google/docs/cli/troubleshooting) |
| Grok | `GROK_DISABLE_AUTOUPDATER=1` | [Grok update check suppression](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/14-headless-mode.md#update-check-suppression) |
| Muse | `MUSE_NO_AUTO_UPDATE=1` | The Muse installer launcher in `~/.local/bin/muse` checks this before both background and synchronous updates. |
| Codex client | `-c check_for_update_on_startup=false` | [Codex configuration reference](https://developers.openai.com/codex/config-reference) |

A Claude settings file `env` value replaces the same variable from the environment. A project,
local or user settings file that sets `DISABLE_AUTOUPDATER` to `0` would undo the environment
switch alone. `--settings` outranks those files, so only managed settings can override it.
FerroLoop inserts it after the executable. If a command already has its own `--settings` before
any `--`, FerroLoop leaves it alone and does not add a second one, because Claude Code does not
document how two such flags combine. That command then relies on the environment switch only.

For unhosted interactive commands, add these lines to the shell startup file for the account
that runs them, typically `~/.zshrc` or `~/.bashrc`. For other services, set the corresponding
environment values in the service that starts the CLI.

```sh
export DISABLE_AUTOUPDATER=1
export AGY_CLI_DISABLE_AUTO_UPDATE=true
export GROK_DISABLE_AUTOUPDATER=1
export MUSE_NO_AUTO_UPDATE=1
```

For Claude Code, a settings file can still replace the exported value. To keep updates off
in every project, set `DISABLE_AUTOUPDATER` to `"1"` in the `env` block of the user
`settings.json` as well, and do not set it to `"0"` in a project or local file.

For unhosted Codex clients, add `check_for_update_on_startup = false` at the top level of
`~/.codex/config.toml` (or `$CODEX_HOME/config.toml`). Codex exposes this as a configuration
setting. Its shared daemon has [its own updater configuration](#codex-daemon-updater).

### Explicit updates

`POST /api/v1/runtimes/update` (owner only) runs a CLI's own update command. The body is
`{"runtime": "claude" | "codex" | "grok" | "agy" | "muse" | "all"}`; any other body is `400`.
The command is fixed in the hub and runs without a shell and without caller arguments:

| Runtime | Command | Source |
| --- | --- | --- |
| `claude` | `claude update` | `claude --help` lists `update\|upgrade` |
| `codex` | `codex update` | `codex --help` lists `update` |
| `grok` | `grok update` | `grok --help` lists `update` (no flag installs the latest) |
| `agy` | `agy update` | `agy --help` lists `update` ("Update CLI") |
| `muse` | none | no update subcommand; its launcher updates itself in the background |

Each command is stopped after 300 seconds (its process group is killed) and its output is kept
as the last 4 KiB without terminal escapes. One update runs at a time: a second request gets
`409`. One runtime answers with one object, `all` with an array in the order above (`all` holds
the request for as long as the updates take, up to several minutes):
`{runtime, ok, version_before, version_after, status, output_tail}`, where `status` is
`updated`, `unchanged` (both versions known and equal), `unknown_version` (the command succeeded
but the version after it cannot be read; `ok` is true), `failed`, `unsupported`, `not_installed`
or `timeout`. After a run the cached probe is dropped, so the next matrix read shows the new
version.

An update command runs in the hub's effective home with a cleared environment: only `PATH` (the
absolute directories the binary was found in), `HOME`, locale, terminal, user, temp and XDG
directory variables, proxy and CA-certificate variables, `NPM_CONFIG_PREFIX`, `NPM_CONFIG_CACHE`,
`CARGO_HOME` and `RUSTUP_HOME` are passed on. A variable starting with `FL_` or ending in
`_TOKEN`, `_KEY`, `_SECRET` or `_PASSWORD` is never passed. A relative `PATH` entry is not searched.

The matrix reads the vendor quotas within 4 seconds in all; a vendor not read by then has no entry
in `vendor_quotas`. Each reading is kept for 30 seconds.

## Antigravity

Home: `~/.gemini/antigravity-cli/`.

### Session discovery and liveness

* Transcript: `brain/<conversation-uuid>/.system_generated/logs/transcript.jsonl`.
* `conversations/<uuid>.db` stores blob steps. Hub does not read it as the transcript.
* `conversation_summaries.db` is an index.
* `presence/*.lock` files are empty. They are not a PID.

### Transcript

JSONL `type` values include `USER_INPUT`, `PLANNER_RESPONSE`, `GENERIC`, `SYSTEM_MESSAGE`,
`CHECKPOINT`, and `ERROR_MESSAGE`.

`PLANNER_RESPONSE` carries `input_tokens`, `cache_read_tokens`, `output_tokens`, optional
`thinking`, and `tool_calls` with `name` and `args`. `ERROR_MESSAGE.error` is a string.

### Context usage

The file has per-turn token counts and no context-window field. Hub scans for the latest
`PLANNER_RESPONSE` whose `input_tokens + cache_read_tokens + output_tokens` is greater than
zero, and reports `max_tokens` `1000000`. A line with a zero sum is skipped. A transcript
with no positive sum reports no context usage.

### Account quota

`ERROR_MESSAGE.error` is `exhausted_reason` when the text contains `429`, `quota`, or a
rate-limit phrase. The latest matching line wins.

Hub does not call `RetrieveUserQuotaSummary`. When `FL_AGY_QUOTA_JSON` is a JSON object
or a path to one, Hub maps `tier`, `window` (`usedPercent`, `windowDurationMins`,
`resetsAtMs`), and `weekly` (`usedPercent`, `resetsAtMs`, 10080 minutes). That result is
cached for 60 seconds and merged with the transcript reason. The transcript reason wins
when both are set.

### Delivery

FerroLoop sends with `agy agentapi send-message --title=<title> <conversation_id> <content>` to
the language-server HTTP endpoint, using the CSRF token and listen address from the route. A
failed send reports the first 300 characters of what `agy` printed.

For `Clear` and `Reforge`, FerroLoop calls
`POST /exa.language_server_pb.LanguageServerService/RevertToCascadeStep` with `stepIndex` `0`,
`conversationOnly` `true`, and `overrideConfig.plannerConfig.planModel`
(`MODEL_PLACEHOLDER_M418`, or `defaultOverrideModelConfig.modelOrAlias.model` from
`GetCascadeModelConfigData` if the language server rejects the default placeholder), then
truncates `transcript.jsonl` and `transcript_full.jsonl` to retain only line 1 when its
`step_index` is `0`.

## Claude Code 2.1.312

Home: `~/.claude/`.

### Session discovery and liveness

* `sessions/<pid>.json` holds `pid`, `pidDomain`, `procStart`, `sessionId`,
  `messagingSocketPath`, `cwd`, `kind`, `status`, `version`, and `peerProtocol`.
* `messagingSocketPath` is a user socket such as `/run/user/<uid>/cc-socks/<pid>.sock`.
* `sessions/<pid>.<sha256>.key` holds the peer credential for that socket. Hub reads it for
  delivery and does not return it on the API.
* Transcript: `projects/<encoded-cwd>/<sessionId>.jsonl`.

### Transcript

Assistant lines use `message.content` blocks: `text`, `thinking`, `tool_use`, `tool_result`.
`message.usage` has `input_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`,
and `output_tokens`.

### Context usage

Hub sums those four usage fields on the latest non-sidechain line with a positive total.
`max_tokens` is `1000000`. Sidechain lines (`isSidechain: true`) are skipped.

### Account quota

`claude auth status --json` supplies `tier` from `subscriptionType` (for example `pro`
or `max`). Hub runs `claude` on `PATH`, or else `~/.local/bin/claude`. The timeout is
3 seconds. The result is cached for 60 seconds.

`primary_window` is `five_hour` (300 minutes). `secondary_window` is `seven_day`
(10080 minutes). `utilization` or `used_percentage` is copied as written. `resets_at`
is an ISO-8601 timestamp converted to Unix milliseconds.

Those windows come from `FL_CLAUDE_USAGE_JSON` (JSON text or a file path), or from
`five_hour` and `seven_day` on `claudeAiOauth`. When neither is present, `rateLimitTier`
is set, and Hub is using the real home directory, Hub sends one request to
`https://api.anthropic.com/api/oauth/usage`. The access token is not logged and is not
returned on the API.

A `system` or `api-request` transcript row, or an assistant `error` field, sets
`exhausted_reason` when the text contains a rate-limit phrase. The latest matching row
wins. Hub merges that reason with the account windows.

### Delivery

FerroLoop writes an auth frame and a user frame to the session Unix socket.

## OpenAI Codex 0.165.0

Home: `~/.codex/`.


### Hosted launch prerequisite

Hosted Codex uses `codex --remote unix://` and requires the shared Codex app-server daemon
before launch. FerroLoop checks that its Unix control socket accepts a connection, with a
250 ms deadline; it sends no RPC or thread request. The socket is
`app-server-control/app-server-control.sock` under the effective `CODEX_HOME` pinned into
the child. `FL_WIRE_CODEX_CONTROL_SOCK` selects delivery traffic, not this launch endpoint.
Non-Unix remote launches refuse because this transport requires Unix sockets.

A `--remote` client does not configure its own sandbox roots: Codex 0.172.0 refuses a
`-c sandbox_workspace_write.writable_roots=…` override with `--remote` ("Configure additional
workspace roots on the server."). The permission compile knows the launch form
(`VendorFacts::remote_app_server`). A hosted launch carries no `writable_roots` list, and a
permission policy that needs an explicit writable root (an external write allow) is refused
before launch (`NoPerSessionForm`, HTTP 400) rather than started as a session that exits at once.
Add such a directory to the shared app-server's configuration. A local launch (remote control
off) still passes `writable_roots=[]` when no root is allowed: Codex keeps the roots of the
user's `config.toml` when the key is left out, and the empty list clears them.

The shared app-server sets the extra writable roots of a hosted thread, and FerroLoop does not
know them. In the `workspace-write` sandbox, writes inside those roots run without a prompt. So
the receipt of the canonical external-write default is `unsupported` and listed as an ungated ask
(disclosed; the launch goes ahead), and the Codex `workspace` preset text says "Hosted: server
adds writable folders." A policy with an explicit external-write
deny or ask is refused before launch (`UnenforceableDeny` or `UnenforceableAsk`, HTTP 400),
because it cannot hold inside the server's roots. The `read-only` sandbox writes nowhere and is
not affected. The catalog compiles Codex as a hosted launch, the Hub's default; see
[permissions.md](permissions.md#launch) for the local and hosted arguments. The
`network_access` override of "Work in the project" is still passed (#697), and the launch does
not fail on it, but the shared app-server runs the sandbox and it is not yet verified that the
server applies this network setting. The receipt line stays `Exact`, so the open network is
still disclosed, but its note says the key is passed to the server and not runtime-proven
there; the catalog text says "Commands can reach any host (unproven if hosted)."

Spin-up, restart and remodel return HTTP 409 with `code: codex_app_server_unavailable`
when this prerequisite is unavailable. Automatic recovery emits a
`session.prerequisite_unavailable` event. An automatically recoverable stopped record has
`stop_reason: prerequisite_unavailable` and
`launch_prerequisite_detail` containing a bounded socket path and probe result. After a
refusal before any spawn, automatic `on-failure` recovery checks again at most once per
60 seconds per session; its next deadline is saved across Hub restarts. Such refusals spend
no automatic respawn attempts. A successful connection is readiness evidence only; the
launched process must still survive normally.
A refused manual restart preserves a prior `clean_exit`, `crash_loop` or other intentional
stop reason and its recovery state; it does not arm automatic recovery. Only an automatic
restart, or a record already stopped for `runtime_gone` or `prerequisite_unavailable`,
receives the prerequisite retry reason and deadline. If the daemon disappears during initial
startup, an immediate re-probe records the unavailable prerequisite. Once a process really
spawns, its attempt stays charged with the normal deadline of its phase, even if it dies
immediately. Only a refusal before any spawn is free.

FerroLoop does not start the vendor daemon. Start it through a clean systemd user service,
not from an agent command shell: a shared daemon and its updater propagate inherited
`AGENT_PERSONA`, `FL_HOSTED_ID`, `AGENT_HYDRATION_GENERATION` and `CLAUDE_CODE_*` values into
other agents' command shells. Keep those variables out of the user manager's environment too.
The reference service orders itself before Hub (adapt the binary path to the installation):

```ini
# ~/.config/systemd/user/codex-app-server-daemon.service
[Unit]
Description=Shared Codex app-server daemon
Before=ferroloop-hub.service

[Service]
Type=oneshot
RemainAfterExit=yes
UnsetEnvironment=AGENT_PERSONA FL_HOSTED_ID AGENT_HYDRATION_GENERATION
ExecStart=%h/.local/bin/codex app-server daemon start

[Install]
WantedBy=default.target
```

Enable both services for boot; ordering applies when both units are started. Ensure the user
manager supplies no `CLAUDE_CODE_*` identity variables; `UnsetEnvironment` does not accept
wildcards. On a configured host, `systemctl --user restart codex-app-server-daemon.service` is
the reference manual recovery command: `start` is a no-op after daemon death while this
oneshot unit remains active. Avoid starting another daemon from an agent shell. Restarting a
shared daemon can interrupt active clients and requires coordinated workload handling.

### Codex daemon updater

The client startup setting controls the Codex client's startup update check. The shared
daemon schedules its own updates through `pid-update-loop`.

The host operator sets `updater.autoUpdateEnabled` to `false` in
`~/.codex/app-server-daemon/settings.json`, or in
`$CODEX_HOME/app-server-daemon/settings.json` for the home used by the daemon service.
Merge this field into the existing JSON and preserve the other settings.

```json
{
  "updater": {
    "autoUpdateEnabled": false
  }
}
```

Codex 0.172.0 defaults this setting to enabled and rereads it on the scheduled update cycle.
Explicit daemon updates remain available. The setting belongs to the daemon's JSON file
when using the [systemd unit above](#hosted-launch-prerequisite).
[Daemon setting](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/app-server-daemon/src/settings.rs) ·
[Update loop](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/app-server-daemon/src/update_loop.rs)

### Session discovery and liveness

* Rollout: `sessions/YYYY/MM/DD/rollout-<timestamp>-<thread-id>.jsonl`.
* `session_meta.payload.cli_version` is the CLI version. `session_meta.payload.id` is the thread id.
* `session_index.jsonl` is `{id, thread_name, updated_at}`. It is not liveness.
* `state_5.sqlite` has `threads.tokens_used`. It has no rate-limit windows.
* Queued prompts live in `queue_1.sqlite` table `queued_items`.

### Transcript

Lines are `type: event_msg`. Context and quota both use `payload.type == token_count`.
Hub also normalizes user, assistant, and tool events from the same file.

### Context usage

Hub takes `payload.info.last_token_usage.total_tokens`, or else
`payload.info.total_token_usage.total_tokens`, from the latest positive `token_count` line.
`max_tokens` is `model_context_window` from `config.toml` when that file sets it, else
`payload.info.model_context_window`, else `500000`.

### Account quota

The same `token_count` line carries `payload.rate_limits` when the CLI persisted it.
Hub keeps the latest such line:

| Hub field | Source |
| --- | --- |
| `tier` | `plan_type` |
| `primary_window.used_percent` | `primary.used_percent` |
| `primary_window.window_minutes` | `300` |
| `primary_window.resets_at_ms` | `primary.resets_at` (Unix seconds) times 1000 |
| `secondary_window.used_percent` | `secondary.used_percent` |
| `secondary_window.window_minutes` | `10080` |
| `secondary_window.resets_at_ms` | `secondary.resets_at` times 1000 |
| `exhausted_reason` | `rate_limit_reached_type`, omitted when null or empty |

The on-disk objects also store `window_minutes` (300 and 10080). Hub still writes the
constants above. A null `rate_limit_reached_type` is omitted.

### Delivery

FerroLoop runs `codex queue --thread`, which inserts into `queue_1.sqlite`. App-server
sockets may exist. Hub does not use them for operator prompts.

## xAI Grok 1.0.70

Home: `~/.grok/`. CLI version is `version.json`. A live session model id looks like
`grok-4.7-build`. The catalog lists `grok-4.7` with context windows 256000 and 500000.

### Session discovery and liveness

* `active_sessions.json`: `{session_id, pid, pid_start, cwd, opened_at}`.
* `pid_start` is process start ticks, not a Unix timestamp.
* Session directory: `sessions/<url-encoded-cwd>/<session_id>/`.
* Files there: `chat_history.jsonl`, `summary.json`, `signals.json`, `usage.json`.

### Transcript

`chat_history.jsonl` lines use `type` `system`, `user`, `assistant`, `reasoning`, and
`tool_result`. Assistant `tool_calls` have `id`, `name`, and `arguments`. Tool results
point back with `tool_call_id`.

### Context usage

Hub prefers `signals.json` `contextTokensUsed` and `contextWindowTokens`.
`contextWindowUsage` is an integer percent and is not the Hub percent field.
If signals have no used count, Hub reads `usage.json` at `/session/totalTokens`.
`summary.json` on current builds has no `context_window`. When used tokens exist and no
window was stored, `max_tokens` is `500000`. `usage.json` also has per-model token and cost
fields. Those are session cost, not the account allowance.

### Account quota

The only account allowance on disk is `logs/unified.jsonl`, message
`billing: fetched credits config`. Hub uses the latest line. It is account-level, so every
Grok session on that home shares it.

| Hub field | Source |
| --- | --- |
| `tier` | `ctx.subscriptionTier` (for example `SuperGrok`) |
| `primary_window` | omitted |
| `secondary_window.used_percent` | `ctx.config.creditUsagePercent`, verbatim |
| `secondary_window.window_minutes` | `10080` |
| `secondary_window.resets_at_ms` | `ctx.config.currentPeriod.end`, or else `ctx.config.billingPeriodEnd` |

`currentPeriod.type` is `USAGE_PERIOD_TYPE_WEEKLY`. There is no 5-hour window in this log.
Timestamps may be `Z` or a numeric offset such as `+00:00`. Hub converts them to Unix
milliseconds.

### Delivery

FerroLoop pastes into the session tmux pane (`load-buffer`, `paste-buffer`, `send-keys Enter`).
The CLI fallback is `grok -r <session_id> -p`, which resumes the session. When grok reports that
the session is not found (its file is not on disk yet), FerroLoop runs `grok -s <session_id> -p`
once, which creates it. `-s` alone fails on a session id that is already in use.

## Meta Muse

Home: `~/.local/share/muse/`. The native launcher normally reads `~/.local/bin/.muse-version`
and selects the sibling `muse-bin-<version>` executable. The catalog context limit is about
1007997 tokens. A default model id is `muse-wonder-1.0`.

### Session discovery and liveness

* Transcript: `sessions/YYYY/MM/DD/<session-id>/session.jsonl`.
  A direct `sessions/<session-id>/session.jsonl` is also recognized.
* Envelope fields: `schema_version`, `id`, `stream`, `sequence`, `recorded_at` (microseconds),
  `record_type`, `payload_type`, `payload`.
* `session-index.db` indexes sessions. Hub discovers the JSONL files.
* Runtime metadata has `endpoint_hint` and `process_generation_hint`, not a PID file.
* Command sockets live at `runtime/muse/ms-*.sock`. FerroLoop does not speak that protocol.

### Transcript

Session events use `payload_type: runtime.session` and `payload.event.kind`.
`model_completed` carries `usage` (`input_tokens`, `output_tokens`, and related counters)
plus `estimated_prompt_tokens`.

### Context usage

Hub uses `input_tokens + output_tokens` from the latest `model_completed` line when that sum
is positive, otherwise `estimated_prompt_tokens`. `max_tokens` is `1000000`.

### Account quota

No allowance counter file. A `runtime.session` event with `kind`
`model_failure_terminal_intent` or `failed`, whose `reason` contains
`Subscription quota exhausted`, sets:

* `exhausted_reason` to that reason string
* `primary_window.used_percent` to `100`
* `primary_window.window_minutes` omitted
* `primary_window.resets_at_ms` parsed from `Your usage window resets at <ISO-8601>.`

A later `model_completed` event clears the exhaustion. Hub then omits `quota_usage`
unless the CLI probe still has an allowance. The reset instant comes from the reason
text, not from `recorded_at`.

Hub also runs `muse usage --json` (`muse` on `PATH`, or else `~/.local/bin/muse`) with
the same 3-second timeout and 60-second cache. `allowance.tier` is `tier`.
`allowance.window` is `primary_window` (`usedPercent`, `windowDurationMins`, `resetsAtMs`).
`allowance.weekly` is `secondary_window` (`usedPercent`, `resetsAtMs`, 10080 minutes).
A null `allowance` leaves the on-disk result unchanged. When both exist, the CLI `tier`
and windows are kept, a missing CLI window falls back to the file, and the transcript
`exhausted_reason` is kept.

### Delivery

FerroLoop pastes into the session tmux pane. The CLI fallback is
`muse exec --session-id <id> --json`.

### Hosting

A hosted Muse agent runs as a window named `<persona>` (lowercase) in the one shared tmux
session `muse`; its target is `muse:<persona>`. Spin-up uses `new-window` when the session
exists and `new-session` when not. A window of that name that already exists (for example from
`muse-sessions`) is not touched: the prompt is delivered to it.

Spin-up marks the window it creates. It adds `-P -F '#{window_id}'` to `new-window` or
`new-session`, reads back the window id (`@12`), and runs
`set-option -w -t @12 @fl_hosted <session_id>` (the hosted record id, `muse:<persona>`). If the
id cannot be read, or the mark cannot be set, it removes the new window by id and the spawn
fails. A window is ours only when it carries the mark with our id; the name alone cannot tell
it from a window that someone opened under the same name after ours died.

* Teardown lists the windows with `#{window_id}`, `#{window_name}` and `#{@fl_hosted}`. It runs
  `kill-window -t @id` only when exactly one window has the name and its mark equals the record
  id. A window of the name without the mark, or with another mark, is not killed and not
  reported as stopped. The session is never killed.
* Restart and spin-up clear `runtime_spawned` when no window of the name carries our mark.
  A foreign window of the same name then gives `runtime_spawned=false`; the prompt goes through
  delivery and teardown does not kill it. The launch survival check also asks for the marked
  window, not any window of the name.
* Remodel refuses (409) to leave a Muse window that the record claims but that carries no mark
  of its own, because the teardown would not stop it.
* Read-only checks (`exists`, the adoption of a window that is already there) accept any window
  of the name and never claim ownership.

Discovery also accepts a `<Session>:muse` window and prefers `muse:<persona>` when both exist.

## Store guard

HTTP authentication opens the store only long enough to resolve a session token, then drops
it. Owner and peer bearer tokens are compared in memory and do not need a store open.
Each route opens the store again only around B-tree reads and writes.

Session discovery, transcript parsing, `git` and `gh` subprocesses, quota CLI probes, and
prompt delivery run after that guard is dropped. `GET /api/v1/worktrees` and
`GET /api/v1/architecture` do not open the store. Queue drain returns before it opens the
store when no prompt is queued. When a prompt is queued, drain snapshots attempt rows,
drops the guard, then reads transcripts and dispatches prompts.

`GET /api/v1/prs` reads workspace runtime state keys `pr-*`. This tree has no `gh pr` handler
and no `list_pr_reviews` call in the hub crate. Those commands are not inserted here.

### Hosted restart and bounded crash-loop recovery

For a manual switchover, set `FL_HUB_AUTO_RESPAWN=0` in the `fl hub serve` process
environment. This pauses Hub's automatic hosted restarts during boot and periodic
reconciliation. Hub still checks session liveness and records verified running
evidence. The Owner can use `fl agent restart` or Hub's hosted-session restart endpoint.
Start Hub with the variable unset to restore the default automatic recovery behavior.

`fl agent restart <persona-or-session-id> [--by owner] [--json]` restarts a hosted
record from its saved settings, including vendor, model, thinking level, permission
posture, working directory, node and context. It accepts no launch-setting overrides.
An exact session id wins; a persona must name one eligible saved record. Retired,
non-hosted and decommissioning/decommissioned targets are refused. The command uses
the Owner caller model of `fl agent spin-up` and revalidates selection under the
session lifecycle fence. Explicit spin-up, restart, prepare, teardown and the entire
remodel (including rollback) share a nonblocking OS advisory fence between the CLI
and hub. Its namespace is the canonical host endpoint and normalized persona, so
aliases, different HOME values and workspace stores sharing that endpoint conflict.
Legacy tmux fallback also fences its actual server socket; both runtime endpoints
remain pinned through the operation. A busy persona fence refuses immediately with
HTTP 409 / CLI exit 2 and diagnostic holder pid, operation and start time. The
metadata never permits stealing a lock. Private 0700 directories contain user-owned
0600 lock files that are never removed. Normal fence drop explicitly unlocks the file,
including any descriptor copy inherited by a fork. An abrupt owner exit before drop
can leave ownership briefly in a forked child until exec; a contender may receive a
transient conflict and retry later. Close-on-exec prevents inheritance after exec.
Unsafe or unsupported lock setup fails closed. Ordinary same-hub store contention
waits under owned persona fences, including the post-launch survival-watch reopen.
Different endpoint discoveries accessing one store do not serialize each other;
use the same actual endpoint identity for every participant.

Balance apply acquires its planned persona fences as one sorted group through the
history and audit commit. Its nonblocking admission gate serializes applies within
one hub; `fl watch balance --apply` uses HTTP and has no local apply path. Running
multiple hubs on one runtime is unsupported: global `min_interval_ms` is not
serialized across separate hubs applying disjoint persona batches ([#599](https://github.com/FerroLoop/Agent-Orchestration-Platform/issues/599)).

Background dead-session reconciliation, recovery health observation, automatic
classification/restart and PID refresh use the same file fence and normalized persona
mutex. The GET sessions sweep follows that order too. Candidate snapshots only locate
records: each sweep releases the store before trying ownership, reopens it under the
fence, and validates the current record and recovery state before effects. A busy or
unreadable record is skipped with rate-limited diagnostics so other personas can
progress. Automatic restart keeps ownership through its survival watch, store reopen,
recovery notices and final events. Prepare/remodel do not invoke a global sweep while
holding their transaction. This completes the shared-path implementation of
[#592](https://github.com/FerroLoop/Agent-Orchestration-Platform/issues/592); no deployment is
authorized by this change. The command prints `runtime_spawned`,
`runtime_live`, `hydration_dispatched` and `hydration_status`; it exits non-zero when no
live runtime resulted. `runtime_live` is a serde-default field on the restart response
and reports current-operation evidence rather than a saved ownership flag.

The fast automatic guard remains three respawns in ten minutes, with the existing
30/60/120-second backoff. A fourth failure enters a durable recovery incident. The
first slow launch is due ten minutes later; at most six launches are attempted,
each at least ten minutes after the previous one. A late reconcile pass attempts
one launch rather than catching up. When an old `crash_loop` record has no incident
state at upgrade, its first launch is due about ten minutes after the new hub first
reconciles it; existing stopped records are eligible automatically.
After six unsuccessful recoveries the session stays stopped until manual action.

A successful spawn does not refill the incident budget. The incident resets after
ten minutes of observed healthy running (a proven live process route or an Alive
runtime observation), or after an explicit manual restart persists a live result.
Gone or Unknown runtime observations break the healthy interval. Refused or failed
manual launches retain recovery state. Missing vendor prerequisites before any spawn spend
neither fast nor slow attempts; their persisted readiness deadline never shortens an
existing slow deadline. A real spawn stays charged in both phases, including when a
second readiness probe shows the daemon disappeared during startup, and keeps the normal
phase deadline (fast backoff or ten-minute slow spacing). Other preparation failures
consume an attempt and the current phase's backoff, except `Conflict` errors, which are
not charged. FerroLoop does not start a vendor daemon automatically.

Crash-loop notices go to the active project Lead, using registry project coverage.
If the stopped persona is a Lead, or the project has no Lead, active Lab Managers
also receive the notice. No notice goes to the stopped persona itself. Initial
incident and final exhaustion notices have separate per-recipient delivery state;
failed recipients and newly registered recipients are retried. Notices include the
next due time as UTC text or final-stop status and the saved-settings restart command.
The hub logs fast-guard entry and final exhaustion, emits `session.crash_loop` and
`session.recovery_exhausted` events, and rate-limits warnings when no eligible recipient
can be notified. Unchanged reconcile ticks append no recovery or session revisions.
A recovery-state read or decode error skips that record for the tick rather than resetting
its budget; a health-state write error likewise leaves other records eligible for inspection.

The disjoint runtime record adds serde-default fields `recovery_started_at_ms`,
`recovery_attempts`, `recovery_healthy_since_ms` and
`crash_loop_notified_recipients`. Empty fields are omitted. The existing
`next_allowed_at_ms` stores the phase deadline, and `crash_loop_notified` is retained
for old readers. New delivery decisions use recipient keys `recovery:<name>` and
`exhausted:<name>`, so the legacy aggregate flag cannot suppress required fallback
or exhaustion delivery.

The seven Codex records affected by the 2026-11-17 reboot were already recovered
by hand. This policy bounds future recovery incidents; it does not dispatch a
restart of those sessions during installation or deployment.
