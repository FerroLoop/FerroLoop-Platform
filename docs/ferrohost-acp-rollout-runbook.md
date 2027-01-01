# FerroHost ACP Operator Rollout & Rollback Runbook

Operational runbook for qualifying, opting into, triaging, and rolling back experimental
Antigravity ACP (`SessionProtocolKind::AcpV1Stdio`) hosted sessions in FerroLoop Hub.

---

## 1. Current Status & Safety Invariants

- **Direct PTY remains the default:** `SessionProtocolKind::default()` is `SessionProtocolKind::Native`.
  Any spin-up request without an explicit `session_protocol: "acp_v1_stdio"` runs Direct PTY.
- **Opt-in gate defaults to `false`:** Hub `Settings::acp_opt_in` defaults to `false`. While disabled,
  `POST /api/v1/sessions/spin-up` with `session_protocol: "acp_v1_stdio"` fails closed with
  `409 acp_opt_in_disabled` and spawns zero ACP subprocesses.
- **Production admission is `false` on `agy acp 1.6.5`:** `GET /api/v1/vendors`,
  `POST /api/v1/runtimes/probe` (`{"target": "vendors"}`), and `GET /api/v1/sessions` all report
  `acp_production_admitted: false` for Antigravity because `Reset` and `Compact` are classified
  `Unsupported` under `crates/core/src/session_protocol.rs` (no `AcpProfileProofRecord` can admit
  an unproven or unsupported required operation).
- **No production cutover:** Live production seats remain on Direct PTY and PR `#766` stays frozen
  until explicit Owner / Lab Manager qualification sign-off.
- **No silent escalation or fallback:** `Posture::Auto` maps to ACP `default` mode (never
  `--dangerously-skip-permissions`), permission prompts accept only `allow_once` or `deny`, and
  exact-session `session/load` / `session/resume` failures never silently fall back to `session/new`.

---

## 2. Disposable-Session Qualification Checklist

Run **both** deterministic black-box qualification and an isolated disposable live `agy acp` pass
before signing off any host or CLI upgrade.

### 2.1 Deterministic Black-Box Qualification Suite

Run the end-to-end qualification test binary twice to verify zero flake across the full production
stack (`AntigravityInteractiveSessionFactory` -> `AcpSession` -> `SupervisedStdioChild` ->
`HubState` -> `QueueJournal` -> `AcpWireIngress` -> `fl_wire::dispatcher`):

```bash
cargo test --locked -p fl-cli --test acp_qualification
cargo test --locked -p fl-cli --test acp_qualification
```

### 2.2 Isolated Disposable Live `agy acp` Verification

> **WARNING:** Never qualify against a live production Hub, store, Wire route table, Host socket,
> vault, local inference engine, or `$HOME`. Use one dedicated disposable Hub URL
> (`QUAL_HUB="http://127.0.0.1:18429"`), a private `fl-host` daemon bound inside `"$QUAL_DIR"`, and
> an **allowlisted `env -i`** environment (never an `env -u` denylist) before launching either
> daemon.

> **Parent directory permission requirement:** `workspace_journal` / `fl-store` refuses
> non-sticky group-writable ancestor directories (such as a `0775` custom `$TMPDIR` or shared
> workspace directory). Always create `QUAL_DIR` under `/tmp` (sticky `1777`) or another
> non-group-writable owner-private parent!

Create the isolated disposable directory, mint **two distinct random tokens** (Owner and Peer),
start a private `fl-host` daemon + readiness check, and start the disposable Hub using an
allowlisted `env -i` environment (keep `PATH` minimal with `fl`, `agy`, and standard utilities):

```bash
QUAL_HUB="http://127.0.0.1:18429"
QUAL_DIR=$(mktemp -d /tmp/ferrohost-acp-qual.XXXXXX)
QUAL_HOST_PID=""
QUAL_HUB_PID=""

cleanup_qual_launch() {
  for pid in "$QUAL_HUB_PID" "$QUAL_HOST_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$QUAL_HUB_PID" "$QUAL_HOST_PID"; do
    if [ -n "$pid" ]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [ -n "$QUAL_DIR" ] && [ -d "$QUAL_DIR" ]; then
    rm -rf "$QUAL_DIR"
  fi
}

mkdir -p \
  "$QUAL_DIR/run" \
  "$QUAL_DIR/tmp" \
  "$QUAL_DIR/.config" \
  "$QUAL_DIR/.local/share" \
  "$QUAL_DIR/.local/state" \
  "$QUAL_DIR/.cache/agent-bus"
chmod 700 "$QUAL_DIR" "$QUAL_DIR/run" "$QUAL_DIR/tmp"

# Mint two fresh, distinct random tokens: Owner for admin mutations, Peer for 403 checks.
QUAL_OWNER_TOKEN=$(openssl rand -hex 32)
QUAL_PEER_TOKEN=$(openssl rand -hex 32)
(umask 077 && printf '%s\n' "$QUAL_OWNER_TOKEN" > "$QUAL_DIR/owner-token")
chmod 600 "$QUAL_DIR/owner-token"

# 1. Start the private fl-host daemon on "$QUAL_DIR/run/host.sock" (standalone
#    `fl-host --socket "$QUAL_DIR/run/host.sock"` is equivalent) so Native PTY spin-up preflight
#    succeeds during rollback without touching any production host socket.
env -i \
  PATH="$PATH" \
  USER="${USER:-$(id -un)}" \
  LANG="${LANG:-C.UTF-8}" \
  TERM="${TERM:-xterm-256color}" \
  TMPDIR="$QUAL_DIR/tmp" \
  HOME="$QUAL_DIR" \
  XDG_CONFIG_HOME="$QUAL_DIR/.config" \
  XDG_DATA_HOME="$QUAL_DIR/.local/share" \
  XDG_STATE_HOME="$QUAL_DIR/.local/state" \
  XDG_CACHE_HOME="$QUAL_DIR/.cache" \
  XDG_RUNTIME_DIR="$QUAL_DIR/run" \
  FL_DB="$QUAL_DIR/store.fls" \
  FL_VAULT_PATH="$QUAL_DIR/.local/share/fl/vault.enc" \
  FL_VAULT_KEY_PATH="$QUAL_DIR/.config/fl/vault.key" \
  FL_WIRE_ROUTES="$QUAL_DIR/.cache/agent-bus/routes.json" \
  FL_WIRE_SOCKET="$QUAL_DIR/run/wire.sock" \
  FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
  FL_WIRE_DISABLE_HOST_DISCOVERY=1 \
  OLLAMA_HOST="disabled://off" \
  FL_LEMONADE_HOST="disabled" \
  FL_LEMONADE_PORT="disabled" \
  fl host serve --socket "$QUAL_DIR/run/host.sock" \
  >"$QUAL_DIR/host.log" 2>&1 &
QUAL_HOST_PID=$!

# Wait for private fl-host readiness; abort and clean up ONLY this launch on failure.
HOST_READY=0
for _ in $(seq 1 50); do
  if ! kill -0 "$QUAL_HOST_PID" 2>/dev/null; then
    break
  fi
  if env -i \
    PATH="$PATH" \
    HOME="$QUAL_DIR" \
    XDG_RUNTIME_DIR="$QUAL_DIR/run" \
    FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
    fl host status >/dev/null 2>&1; then
    HOST_READY=1
    break
  fi
  sleep 0.1
done
if [ "$HOST_READY" -ne 1 ] || ! kill -0 "$QUAL_HOST_PID" 2>/dev/null; then
  cat "$QUAL_DIR/host.log" >&2 || true
  cleanup_qual_launch
  exit 1
fi

# 2. Start the disposable Hub with the same allowlisted `env -i` environment plus
#    FL_WIRE_TOKEN="$QUAL_PEER_TOKEN" (distinct from Owner for 403 owner_required checks).
#    Because `env -i` clears ambient variables, FL_HUB_OWNER_TOKEN, TMUX*, GitHub tokens, and
#    inherited OLLAMA_HOST / LEMONADE_* settings can never leak into the disposable Hub.
env -i \
  PATH="$PATH" \
  USER="${USER:-$(id -un)}" \
  LANG="${LANG:-C.UTF-8}" \
  TERM="${TERM:-xterm-256color}" \
  TMPDIR="$QUAL_DIR/tmp" \
  HOME="$QUAL_DIR" \
  XDG_CONFIG_HOME="$QUAL_DIR/.config" \
  XDG_DATA_HOME="$QUAL_DIR/.local/share" \
  XDG_STATE_HOME="$QUAL_DIR/.local/state" \
  XDG_CACHE_HOME="$QUAL_DIR/.cache" \
  XDG_RUNTIME_DIR="$QUAL_DIR/run" \
  FL_DB="$QUAL_DIR/store.fls" \
  FL_VAULT_PATH="$QUAL_DIR/.local/share/fl/vault.enc" \
  FL_VAULT_KEY_PATH="$QUAL_DIR/.config/fl/vault.key" \
  FL_WIRE_ROUTES="$QUAL_DIR/.cache/agent-bus/routes.json" \
  FL_WIRE_SOCKET="$QUAL_DIR/run/wire.sock" \
  FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
  FL_WIRE_DISABLE_HOST_DISCOVERY=1 \
  OLLAMA_HOST="disabled://off" \
  FL_LEMONADE_HOST="disabled" \
  FL_LEMONADE_PORT="disabled" \
  FL_WIRE_TOKEN="$QUAL_PEER_TOKEN" \
  fl hub serve \
    --listen 127.0.0.1:18429 \
    --repo-root "$QUAL_DIR" \
    --owner-token-file "$QUAL_DIR/owner-token" \
  >"$QUAL_DIR/hub.log" 2>&1 &
QUAL_HUB_PID=$!

# Confirm THIS launched Hub actually bound "$QUAL_HUB" BEFORE sending any HTTP or bearer
# request (so a port collision exits immediately without touching a pre-existing Hub or
# sending "$QUAL_OWNER_TOKEN" to another listener).
HUB_BOUND=0
for _ in $(seq 1 50); do
  if ! kill -0 "$QUAL_HUB_PID" 2>/dev/null || ! kill -0 "$QUAL_HOST_PID" 2>/dev/null; then
    break
  fi
  if grep -Fxq "ferroloop-hub listening on $QUAL_HUB" "$QUAL_DIR/hub.log" 2>/dev/null; then
    HUB_BOUND=1
    break
  fi
  sleep 0.1
done
if [ "$HUB_BOUND" -ne 1 ] \
  || ! kill -0 "$QUAL_HUB_PID" 2>/dev/null \
  || ! kill -0 "$QUAL_HOST_PID" 2>/dev/null; then
  cat "$QUAL_DIR/hub.log" >&2 || true
  cleanup_qual_launch
  exit 1
fi

# Reconfirm the private fl-host is still healthy, then run the first authenticated check.
if ! env -i \
  PATH="$PATH" \
  HOME="$QUAL_DIR" \
  XDG_RUNTIME_DIR="$QUAL_DIR/run" \
  FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
  fl host status >/dev/null 2>&1; then
  cat "$QUAL_DIR/host.log" >&2 || true
  cleanup_qual_launch
  exit 1
fi

if ! curl -fsS "$QUAL_HUB/api/v1/settings" \
  -H "Authorization: Bearer $QUAL_OWNER_TOKEN" >/dev/null; then
  cat "$QUAL_DIR/hub.log" >&2 || true
  cleanup_qual_launch
  exit 1
fi
```

Why the allowlisted `env -i` environment and private `fl-host` are mandatory:

- **Bind-line readiness before any HTTP / bearer request:** Waiting for
  `ferroloop-hub listening on $QUAL_HUB` in `"$QUAL_DIR/hub.log"` while verifying both
  `$QUAL_HUB_PID` and `$QUAL_HOST_PID` remain alive guarantees that an occupied port fails fast
  (printing `"$QUAL_DIR/hub.log"` and calling `cleanup_qual_launch`) without ever sending
  `QUAL_OWNER_TOKEN` or any HTTP request to a pre-existing listener.
- **Allowlisted `env -i` (no ambient inheritance):** Clears `FL_HUB_OWNER_TOKEN` (which otherwise
  overrides `--owner-token-file` in `crates/hub/src/auth.rs`), `FL_CONFIG`, `FL_STORE_BACKEND`,
  `TMUX`/`TMUX_TMPDIR`/`FL_WIRE_TMUX_BIN` (preventing boot pane reconciliation and lifecycle fences
  from touching an ambient tmux server), and all ambient GitHub credentials/overrides
  (`FL_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `FL_GITHUB_APP_ID`,
  `FL_GITHUB_PRIVATE_KEY_PATH`, `FL_GITHUB_API_URL`) automatically.
- **Private `fl-host` on `FL_HOST_SOCK="$QUAL_DIR/run/host.sock"` + `XDG_RUNTIME_DIR="$QUAL_DIR/run"`:**
  Isolates FerroHost socket discovery and per-persona lifecycle fence locks (`.fl-lifecycle-<uid>`)
  from any live host daemon while keeping a healthy Host service available for Native Direct PTY
  spin-up preflight during rollback.
- **`FL_WIRE_ROUTES` + `FL_WIRE_DISABLE_HOST_DISCOVERY=1` + `FL_WIRE_SOCKET`:** Hub boot
  reconciles retired personas into the discovered Wire decommission sidecar
  (`decommissioned-sessions.json`) and scans host routes unless pointed strictly inside
  `"$QUAL_DIR"` with host discovery disabled.
- **`FL_VAULT_PATH` + `FL_VAULT_KEY_PATH` + `HOME` + `XDG_*` + `TMPDIR` + `FL_DB`:** Confines
  vault metadata/key lookups, config/cache paths, temporary files, and the workspace store strictly
  inside `"$QUAL_DIR"`.
- **`OLLAMA_HOST="disabled://off"`, `FL_LEMONADE_HOST="disabled"`, `FL_LEMONADE_PORT="disabled"`:**
  Disables Hub boot / local catalog probes against inherited `OLLAMA_HOST` / `FL_LEMONADE_*`
  endpoints and default loopback ports `11434` / `13305`; calling `POST /api/v1/runtimes/probe`
  with `{"target": "vendors"}` (rather than `GET /api/v1/runtimes/matrix`) is what avoids the
  runtime matrix's default loopback engine probes (`11434`, `8000`, `8097`, `13305`).
- **`FL_WIRE_TOKEN="$QUAL_PEER_TOKEN"`:** Supplies a distinct random Peer bearer identity so the
  disposable Hub immediately enforces `403 owner_required` checks without touching any ambient Wire
  token.

Query vendor capabilities using **`POST "$QUAL_HUB/api/v1/runtimes/probe"` with
`{"target": "vendors"}`** alongside `GET "$QUAL_HUB/api/v1/vendors"` (never
`GET /api/v1/runtimes/matrix` during isolated qualification, so local inference engine ports are
never probed):

```bash
curl -fsS "$QUAL_HUB/api/v1/vendors" \
  -H "Authorization: Bearer $QUAL_OWNER_TOKEN"

curl -fsS -X POST "$QUAL_HUB/api/v1/runtimes/probe" \
  -H "Authorization: Bearer $QUAL_OWNER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target": "vendors"}'
```

Verify each qualification gate against `"$QUAL_HUB"` (using `"$QUAL_OWNER_TOKEN"` for Owner calls
and `"$QUAL_PEER_TOKEN"` for Peer `403` checks) before sign-off:

- [ ] **Opt-in gate & Native default:** `GET "$QUAL_HUB/api/v1/settings"` shows `acp_opt_in: false`;
      ACP spin-up returns `409 acp_opt_in_disabled`; `GET "$QUAL_HUB/api/v1/vendors"` and
      `POST "$QUAL_HUB/api/v1/runtimes/probe"` (`{"target": "vendors"}`) report
      `acp_supported: true`, `acp_production_admitted: false`, and `local_engines: []`.
- [ ] **Restart & exact-session resume:** Restart the disposable Hub (using the same allowlisted
      `env -i` command above); verify boot reconciliation calls `session/load` with the exact
      persisted `acp_session_id` (no silent `session/new`), transitions to `stopped`
      (`acp_resume_failed`) if the session is missing (`-32002`), and confirm teardown of that
      stopped seat returns `200` with `"status": "decommissioned"`, `"unregistered": true`, and
      `"runtime_stopped": false` (because no live ACP driver remained).
- [ ] **Pending permissions (`Approve Once` / `Deny`):** Trigger a gated tool call; confirm live
      WS `acp.permission_requested`, refusal of `allow_always` (`400 permission_decision_refused`)
      and Peer calls using `"$QUAL_PEER_TOKEN"` (`403 owner_required`), and clean completion on
      Owner `allow_once` and `deny`.
- [ ] **Single durable FIFO (Operator + Wire) & active-tool guard:** Enqueue an Operator prompt
      and a `VendorRoute::HubManaged` Wire push while a tool is active (including after premature
      `end_turn`); confirm zero `agentapi` traffic and strict FIFO draining only after all active
      tools reach terminal state.
- [ ] **Explicit interrupt separate from FIFO & busy-teardown recovery:** Call
      `POST "$QUAL_HUB/api/v1/sessions/:id/interrupt"` while a follow-up turn is queued (confirming
      immediate `session/cancel` followed by clean drain of the queued turn), and verify that
      teardown during an active turn or pending permission returns `409 acp_queue_busy` and
      recovers cleanly via the interrupt -> settle -> retry sequence in §5.
- [ ] **Lost reply reconciliation without blind retry:** Induce EOF mid-turn; confirm the head
      prompt becomes `unconfirmed`, fences auto-drain for queued follow-ups, never blindly resends
      `session/prompt`, and clears only via exact-session `session/load` causal correlation.
- [ ] **Unsupported Reset/Compact & live config/usage:** Confirm `409 unsupported_operation` on
      `/clear` (`clear`/`reforge`) and `/sessions/bulk-action` (`clear`/`reforge`/`compact`),
      advertised model/thought-level switching (`400` on unadvertised values), mode escalation
      gating (`409 escalation_confirmation_required` unless `confirm_escalation: true`), and
      nullable context occupancy (`None` vs `Some(0)`) + `cached_write_tokens`.
- [ ] **Rollback to Direct PTY:** Disable `acp_opt_in`, teardown the experimental ACP session on
      `"$QUAL_HUB"`, verify the private `fl-host` is healthy, and verify a Direct PTY seat for the
      same persona spins up and delivers both Operator prompts and Wire messages cleanly.

When disposable qualification finishes, stop both background daemons and remove `"$QUAL_DIR"`:

```bash
cleanup_qual_launch
```

---

## 3. Opt-In Enablement (Experimental Only)

Only enable ACP on an explicitly approved experimental Hub and seat.

> **WARNING:** During qualification, ALWAYS keep `TARGET_HUB` and `TARGET_OWNER_TOKEN` pinned to
> `"$QUAL_HUB"` and `"$QUAL_OWNER_TOKEN"`. NEVER target a live production Hub or reuse an ambient
> production owner token while qualifying.

Set explicit target variables before running any mutation command:

```bash
# Qualification default (disposable Hub only):
TARGET_HUB="$QUAL_HUB"
TARGET_OWNER_TOKEN="$QUAL_OWNER_TOKEN"
```

1. **Enable the Hub opt-in setting (Owner only):**
   ```bash
   curl -fsS -X PUT "$TARGET_HUB/api/v1/settings" \
     -H "Authorization: Bearer $TARGET_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"acp_opt_in": true}'
   ```
   (In FerroDeck connected to `"$TARGET_HUB"`: open **Settings** and toggle **Experimental ACP
   (`acp_opt_in`)** on.)
2. **Spin up an explicit ACP session:** In FerroDeck's spin-up dialog select **Experimental ACP
   (`acp_v1_stdio`)**, or call `POST "$TARGET_HUB/api/v1/sessions/spin-up"` with
   `"session_protocol": "acp_v1_stdio"` and `"vendor": "antigravity"`.
3. **Verify experimental projection:** Query `GET "$TARGET_HUB/api/v1/sessions"` and confirm the
   new row reports:
   - `"session_protocol": "acp_v1_stdio"`
   - `"acp_session_id": "<canonical-uuid>"`
   - `"acp_production_admitted": false`
   - `"acp_operation_support": { "reset": "unsupported", "compact": "unsupported", ... }`

---

## 4. Operational Triage

### 4.1 `Unconfirmed` Queue Items (Never Blindly Retry)

If a transport EOF or reply timeout occurs after `session/prompt` bytes are written, Hub marks the
head item `delivery_state: "unconfirmed"`, sets `in_flight_unconfirmed: true`, and **fences**
automatic draining of all queued follow-up prompts:

- Inspect `GET "$TARGET_HUB/api/v1/sessions/:id/queue"` or FerroDeck's **PromptQueueObservatory**.
- **Never** blindly resubmit the same prompt while an `unconfirmed` item is fenced; Hub runs
  read-only exact-session `session/load` reconciliation to check causal `clientRequestId` evidence.
- Pending items queued *behind* an `unconfirmed` head may be cancelled individually via
  `DELETE "$TARGET_HUB/api/v1/sessions/:id/queue/:prompt_id"` (Owner only); `sending` and
  `unconfirmed` heads return `409 acp_prompt_not_cancellable` to preserve audit evidence.
- If the session stays inconclusive (the server replay lacks causal `clientRequestId`), inspect
  the session state manually and teardown/replace the session rather than retrying blindly.

### 4.2 Pending Permission Prompts

- List pending approvals via `GET "$TARGET_HUB/api/v1/sessions/:id/permissions"` (or watch WS
  `acp.permission_requested`).
- Respond as **Owner** via
  `POST "$TARGET_HUB/api/v1/sessions/:id/permissions/:permission_id/respond"` with
  `{"decision": "allow_once"}` or `{"decision": "deny"}` only. Any persistent-grant decision
  (`allow_always`, `reject_always`) is refused with `400 permission_decision_refused`.
- **Uncertain-decision handling (`"outcome": "outcome_unknown"`):** Inspect the specific
  `permission_id`, the response `detail`, `GET "$TARGET_HUB/api/v1/sessions/:id/permissions"`, and
  `GET "$TARGET_HUB/api/v1/sessions/:id/queue"` before acting. An empty `GET /permissions` list or
  a timeout alone **cannot prove how many bytes were sent on stdin**; distinguish the exact state
  below rather than assuming a single recovery action fits every case:
  - **Permission-only S5 fence (`in_flight_unconfirmed: false`, active turn already completed with
    `end_turn` or unrequested `cancelled` before post-write publication could prove causality, for
    `allow_once` or `deny`):** The permission decision **was written on the wire**. Do **not**
    assume the tool was blocked and do **not** blindly retry. The specific `permission_id` is no
    longer listed in `GET "$TARGET_HUB/api/v1/sessions/:id/permissions"`, the durable permission
    fence keeps the session fenced (`is_busy: true`, `uncertain_permission_fences` populated in
    `GET "$TARGET_HUB/api/v1/sessions/:id/queue"` and `acp_permission_fenced: true` /
    `acp_uncertain_permission_fences` in `GET "$TARGET_HUB/api/v1/sessions"`), and queued
    `pending` Operator and Wire follow-ups stay held without auto-draining.
    - **Explicit recovery (Owner only):**
      1. Inspect tool side effects, `uncertain_permission_fences` in
         `GET "$TARGET_HUB/api/v1/sessions/:id/queue"`, and `acp_uncertain_permission_fences` in
         `GET "$TARGET_HUB/api/v1/sessions"`.
      2. Optionally cancel unwanted queued `pending` items via
         `DELETE "$TARGET_HUB/api/v1/sessions/:id/queue/:prompt_id"`.
      3. Either call `POST "$TARGET_HUB/api/v1/hosted-sessions/:id/restart"` (Owner only — cleanly
         closes the fenced driver, resumes the exact `acp_session_id` via `session/resume`, and
         clears matching durable permission fences only after exact-session activation and route
         publication succeed so retained or new prompts proceed) or tear down the seat via
         `POST "$TARGET_HUB/api/v1/sessions/:id/decommission"` with `{"mode": "teardown"}`.
  - **Post-write EOF / lost turn reply (`in_flight_unconfirmed: true`, queue head is
    `unconfirmed`):** See **§4.1**. Calling `POST "$TARGET_HUB/api/v1/hosted-sessions/:id/restart"`
    reattaches the process via `session/resume`, **but a fresh driver does not hold the prior
    delivery fence**—the queue remains safely fenced as `[unconfirmed, pending]` with zero blind
    retries and zero unsafe unblocking. Do **not** force-unblock; when reconciliation is
    inconclusive, recover explicitly via `POST "$TARGET_HUB/api/v1/sessions/:id/decommission"`
    (`{"mode": "teardown"}`) and replace the seat or roll back to Direct PTY per §5.
  - **Partial stdin writes and ambiguous/colliding permission requests:** A partial write (`>= 1`
    byte written before a write error or flush failure) immediately tears down stdin and shuts down
    the ACP process (`Exited`), while colliding or corrupt permission IDs latch
    `protocol_integrity_fence` (`observe() == Unknown`), blocking all follow-up prompts until
    explicit teardown and replacement.
  - **Proved zero-byte stdin write failures:** Only when the write error proves `0` bytes hit stdin
    before transmission: if the prompt is still active, that specific `permission_id` remains
    pending and actionable in `GET "$TARGET_HUB/api/v1/sessions/:id/permissions"`; if the prompt
    already ended or cancelled, the deferred fence clears cleanly.
  - **Transient `409 acp_queue_busy` on restart or teardown:** When
    `POST "$TARGET_HUB/api/v1/hosted-sessions/:id/restart"` or
    `POST "$TARGET_HUB/api/v1/sessions/:id/decommission"` returns `409 acp_queue_busy` while a
    transient queue drain or reconciliation claim finishes, perform bounded retries against that
    same endpoint. Do **not** issue an impossible
    `POST "$TARGET_HUB/api/v1/sessions/:id/interrupt"` when no turn is active (it returns
    `409 no_active_turn`, or `409 interrupt_rejected` if racing turn completion), and do **not**
    require the `pending` queue to be empty before retrying restart or teardown.
  - **Durable cross-reboot retention (`HostedSessionRecord`):**
    - **Write-ahead latching (fail closed before transmission):** Before transmitting any
      permission reply on stdin, Hub persists a bounded write-ahead fence entry on
      `HostedSessionRecord.acp_uncertain_permission_fences` — keyed by exact
      `(hosted_session_id, vendor_session_id, agent_id, generation, turn_id, permission_id,
      attempt_id)`, capped at 64 entries, with sanitized `detail` truncated to `<= 512` bytes. If
      pre-send persistence fails or the 64-entry capacity cap is exhausted, Hub fails closed with
      `503` (`permission_fence_unavailable` / `permission_fence_capacity_exceeded`) before calling
      the driver (`0` bytes written).
    - **Authoritative clearing only (fail closed on cleanup failure):** Hub clears that exact
      attempt's durable fence automatically **only** on authoritative confirmation (`confirmed`) or
      explicit transport `ProvedZeroBytesWritten` evidence — never inferred from `ReadyIdle`, an
      empty `GET "$TARGET_HUB/api/v1/sessions/:id/permissions"`, or error message strings. If
      post-send cleanup persistence fails, Hub fails closed with
      `503 permission_fence_cleanup_failed` and keeps the fence latched.
    - **Automatic Hub reboot (`reconcile_acp_sessions_at_boot` -> `session/load`):** Durable
      permission fences survive Hub daemon restarts, seed the live driver mirror before activation
      becomes visible, project `is_busy: true` and `uncertain_permission_fences` on
      `GET "$TARGET_HUB/api/v1/sessions/:id/queue"` (`acp_permission_fenced: true` and
      `uncertain_permission_fences_count` / `acp_uncertain_permission_fences` on
      `GET "$TARGET_HUB/api/v1/sessions"`), and hold queued Operator and Wire `pending` prompts
      (`0` auto-drains, fenced at both queue claim and pre-dispatch) while still permitting
      `DELETE "$TARGET_HUB/api/v1/sessions/:id/queue/:prompt_id"` and read-only `unconfirmed`
      reconciliation.
    - **Explicit Owner recovery:** `POST "$TARGET_HUB/api/v1/hosted-sessions/:id/restart"`
      (`session/resume`) clears matching permission-only fences **only** after exact-session
      activation and route publication succeed (preserving durable fences on any failed restart
      and preserving post-EOF `[unconfirmed, pending]` heads per **§4.1**);
      `POST "$TARGET_HUB/api/v1/sessions/:id/decommission"` (`{"mode": "teardown"}`) clears fences
      on the decommissioned record while retiring queued items as `retired_acp: true` audit
      history.

### 4.3 Expected `409 unsupported_operation` Refusals

`POST "$TARGET_HUB/api/v1/sessions/:id/clear"` (`clear` / `reforge`) and
`POST "$TARGET_HUB/api/v1/sessions/bulk-action"` (`clear` / `reforge` / `compact`) intentionally
return `409` with `"code": "unsupported_operation"` for ACP sessions because `agy acp 1.6.5` does
not implement verified reset or compaction. Hub never silently restarts or replaces the
conversation behind these endpoints.

---

## 5. Explicit Rollback to Direct PTY

Roll back immediately if an experimental ACP session misbehaves or after qualification finishes.
Live Native Direct PTY seats are untouched throughout.

> **WARNING:** Confirm `TARGET_HUB` and `TARGET_OWNER_TOKEN` point strictly to the intended Hub
> (during qualification, `"$QUAL_HUB"` and `"$QUAL_OWNER_TOKEN"`). Never run teardown commands
> against an unverified URL or ambient token.

```bash
# Qualification default (disposable Hub only):
TARGET_HUB="$QUAL_HUB"
TARGET_OWNER_TOKEN="$QUAL_OWNER_TOKEN"
ACP_ID="antigravity:<persona>"
```

1. **Block all new ACP launches immediately (Owner only):**
   ```bash
   curl -fsS -X PUT "$TARGET_HUB/api/v1/settings" \
     -H "Authorization: Bearer $TARGET_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"acp_opt_in": false}'
   ```
2. **Mandatory pre-teardown identity verification:** Query `GET "$TARGET_HUB/api/v1/sessions"`
   and verify the exact target row BEFORE posting `/decommission`:
   ```bash
   curl -fsS "$TARGET_HUB/api/v1/sessions" \
     -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
   ```
   Confirm the target row matches ALL THREE fields:
   - exact `"id"` equal to `"$ACP_ID"`
   - `"session_protocol": "acp_v1_stdio"` (NEVER decommission a `"session_protocol": "native"` row)
   - expected `"acp_session_id"` (canonical UUID of the experimental ACP session)
3. **Decommission the verified experimental ACP session cleanly (`teardown`) while preserving the
   JSON response body:**
   Never pass `-f` to `curl` before reading the JSON `.code` field (otherwise `curl -f` discards
   the `409` JSON body before you can distinguish `acp_queue_busy` from other `409` conflicts):
   ```bash
   DECOMM_BODY=$(mktemp)
   DECOMM_STATUS=$(
     curl -sS -o "$DECOMM_BODY" -w '%{http_code}' \
       -X POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/decommission" \
       -H "Authorization: Bearer $TARGET_OWNER_TOKEN" \
       -H "Content-Type: application/json" \
       -d '{"mode": "teardown"}'
   )
   DECOMM_CODE=$(jq -r '.code // empty' "$DECOMM_BODY")
   printf 'decommission status=%s code=%s\n' "$DECOMM_STATUS" "$DECOMM_CODE"
   cat "$DECOMM_BODY"
   ```
   Handle the result strictly by status and `.code`:
   - **`200`:** Confirm `"status": "decommissioned"`, `"unregistered": true`, and:
     - `"runtime_stopped": true` when tearing down an **active** ACP seat (closing and reaping the
       supervised ACP child process), OR
     - `"runtime_stopped": false` when tearing down a **previously stopped** ACP seat (for example,
       after `acp_resume_failed`, when no live ACP driver remained).
     Teardown removes only the exact `VendorRoute::HubManaged` entry, archives any unresolved queue
     items as `retired_acp: true` audit history, and retires the experimental agent assignment.
   - **`409` with `DECOMM_CODE == "acp_queue_busy"`:** Inspect `/queue` and `/permissions` first
     to distinguish an **active turn** from a **transient queue drain or reconciliation claim with
     no active turn** (see **§4.1** and **§4.2**):
     ```bash
     curl -fsS "$TARGET_HUB/api/v1/sessions/$ACP_ID/queue" \
       -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
     curl -fsS "$TARGET_HUB/api/v1/sessions/$ACP_ID/permissions" \
       -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
     ```
     - **If a turn (or pending permission approval) is actively running:**
       1. **Interrupt the active turn (Owner bearer):**
          ```bash
          curl -fsS -X POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/interrupt" \
            -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
          ```
       2. **Wait for settlement:** Re-query `/queue` and `/permissions` until the active turn has
          settled and `/permissions` returns `{"permissions": []}` (confirming WS
          `acp.permission_resolved` with `"outcome": "cancelled_or_expired"` for any cancelled
          approval; when no fenced or queued items remain, `/queue` reports `"queue": []` and
          `"is_busy": false`).
       3. **Retry teardown (preserving status and JSON body):** Re-run the `DECOMM_STATUS` /
          `DECOMM_BODY` `curl -sS -o "$DECOMM_BODY" -w '%{http_code}'` request above and confirm
          `200` (`"status": "decommissioned"`, `"unregistered": true`, and `"runtime_stopped": true`
          for a live driver or `false` if already stopped).
     - **If no turn is active (transient queue drain or reconciliation claim — e.g., an
       `unconfirmed` EOF head per §4.1 or a fenced S5 uncertain permission per §4.2):**
       `POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/interrupt"` intentionally fails with
       `409 no_active_turn` (or `409 interrupt_rejected` if racing turn completion), and queued
       `pending` or `unconfirmed` items intentionally keep `"is_busy": true` and `"queue"`
       non-empty. Do **not** issue `/interrupt` and do **not** wait for `"queue": []` or
       `"is_busy": false`; instead perform bounded retries of the same `DECOMM_STATUS` /
       `DECOMM_BODY` `POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/decommission"` (`{"mode": "teardown"}`)
       request once the transient claim clears until it returns `200` (`"status": "decommissioned"`,
       `"unregistered": true`, `"runtime_stopped": true` for a live driver or `false` if already
       stopped; remaining queue items are archived as `retired_acp: true` audit history).
     - **Verify removal before Direct PTY restore:** Confirm `GET "$TARGET_HUB/api/v1/sessions"` no
       longer lists `"$ACP_ID"` before starting or reattaching the Direct PTY seat.
   - **Any other HTTP status or `409` `.code`:** Stop and inspect `"$DECOMM_BODY"` rather than
     blindly issuing `/interrupt`. Remove the temporary response file (`rm -f "$DECOMM_BODY"`) once
     inspection finishes.
4. **Verify target Host service health & return to Direct PTY:**
   - Verify the target `fl-host` daemon is healthy against the target `FL_HOST_SOCK` so Native PTY
     spin-up preflight succeeds (during isolated qualification, target `"$QUAL_DIR/run/host.sock"`):
     ```bash
     # Qualification example (private fl-host):
     env -i \
       PATH="$PATH" \
       HOME="$QUAL_DIR" \
       XDG_RUNTIME_DIR="$QUAL_DIR/run" \
       FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
       fl host status
     ```
     (On a non-disposable Hub, run `fl host status` against that Hub's configured `FL_HOST_SOCK`.)
   - Confirm `GET "$TARGET_HUB/api/v1/sessions"` no longer lists the retired ACP row.
   - Spin up (or reattach) the persona on the default `SessionProtocolKind::Native` Direct PTY path
     and verify normal prompting and Wire routing with zero impact on existing Native seats.

---

## 6. Phase 3 Gate (Codex App-Server)

Phase 3 applies these same vendor-neutral `InteractiveSessionDriver` and `InteractiveSessionFactory`
contracts to Codex app-server **only after** Antigravity disposable-session qualification receives
explicit Owner / Lab Manager sign-off. Do not begin Phase 3 production cutover work ahead of that
gate.
