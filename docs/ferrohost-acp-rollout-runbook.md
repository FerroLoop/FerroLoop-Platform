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
  `GET /api/v1/runtimes/matrix`, and `GET /api/v1/sessions` all report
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
> or `$HOME`. Use one dedicated disposable Hub URL (`QUAL_HUB="http://127.0.0.1:18429"`) and scrub
> every ambient Hub/Wire/Host/tmux/XDG/GitHub environment variable before launching `fl hub serve`.

> **Parent directory permission requirement:** `workspace_journal` / `fl-store` refuses
> non-sticky group-writable ancestor directories (such as a `0775` custom `$TMPDIR` or shared
> workspace directory). Always create `QUAL_DIR` under `/tmp` (sticky `1777`) or another
> non-group-writable owner-private parent!

Create the isolated disposable directory, mint **two distinct random tokens** (Owner and Peer),
and start the disposable Hub with all ambient variables scrubbed:

```bash
QUAL_HUB="http://127.0.0.1:18429"
QUAL_DIR=$(mktemp -d /tmp/ferrohost-acp-qual.XXXXXX)
mkdir -p \
  "$QUAL_DIR/run" \
  "$QUAL_DIR/.config" \
  "$QUAL_DIR/.local/share" \
  "$QUAL_DIR/.local/state" \
  "$QUAL_DIR/.cache/agent-bus"
chmod 700 "$QUAL_DIR" "$QUAL_DIR/run"

# Mint two fresh, distinct random tokens: Owner for admin mutations, Peer for 403 checks.
QUAL_OWNER_TOKEN=$(openssl rand -hex 32)
QUAL_PEER_TOKEN=$(openssl rand -hex 32)
(umask 077 && printf '%s\n' "$QUAL_OWNER_TOKEN" > "$QUAL_DIR/owner-token")
chmod 600 "$QUAL_DIR/owner-token"

# NOTE: FL_HUB_OWNER_TOKEN overrides --owner-token-file (crates/hub/src/auth.rs), so it MUST be
# unset via `env -u` below. Pass FL_WIRE_TOKEN="$QUAL_PEER_TOKEN" (distinct from Owner) so the
# disposable Hub immediately enforces the Peer tier for `403 owner_required` checks.
env \
  -u FL_HUB_OWNER_TOKEN \
  -u FL_WIRE_TOKEN \
  -u FL_WIRE_ROUTES \
  -u FL_WIRE_SOCKET \
  -u FL_WIRE_DISABLE_HOST_DISCOVERY \
  -u FL_WIRE_TMUX_BIN \
  -u TMUX \
  -u TMUX_TMPDIR \
  -u FL_HOST_SOCK \
  -u FL_DB \
  -u FL_CONFIG \
  -u FL_STORE_BACKEND \
  -u FL_GITHUB_TOKEN \
  -u GITHUB_TOKEN \
  -u GH_TOKEN \
  -u FL_GITHUB_APP_ID \
  -u FL_GITHUB_PRIVATE_KEY_PATH \
  -u FL_GITHUB_API_URL \
  -u XDG_RUNTIME_DIR \
  -u XDG_CONFIG_HOME \
  -u XDG_DATA_HOME \
  -u XDG_STATE_HOME \
  -u XDG_CACHE_HOME \
  HOME="$QUAL_DIR" \
  XDG_CONFIG_HOME="$QUAL_DIR/.config" \
  XDG_DATA_HOME="$QUAL_DIR/.local/share" \
  XDG_STATE_HOME="$QUAL_DIR/.local/state" \
  XDG_CACHE_HOME="$QUAL_DIR/.cache" \
  XDG_RUNTIME_DIR="$QUAL_DIR/run" \
  FL_DB="$QUAL_DIR/store.fls" \
  FL_WIRE_ROUTES="$QUAL_DIR/.cache/agent-bus/routes.json" \
  FL_WIRE_SOCKET="$QUAL_DIR/run/wire.sock" \
  FL_HOST_SOCK="$QUAL_DIR/run/host.sock" \
  FL_WIRE_DISABLE_HOST_DISCOVERY=1 \
  FL_WIRE_TOKEN="$QUAL_PEER_TOKEN" \
  fl hub serve \
    --listen 127.0.0.1:18429 \
    --repo-root "$QUAL_DIR" \
    --owner-token-file "$QUAL_DIR/owner-token"
```

Why each isolation variable is mandatory:

- **`FL_WIRE_ROUTES` + `FL_WIRE_DISABLE_HOST_DISCOVERY=1` (+ `FL_WIRE_SOCKET`):** Hub boot
  reconciles retired personas into the discovered Wire decommission sidecar
  (`decommissioned-sessions.json`) and scans host routes unless pointed strictly inside
  `"$QUAL_DIR"` with host discovery disabled.
- **`FL_HOST_SOCK` + `XDG_RUNTIME_DIR`:** Isolates FerroHost socket discovery and per-persona
  lifecycle fence locks (`.fl-lifecycle-<uid>`) from any live host daemon.
- **`-u FL_WIRE_TMUX_BIN`, `-u TMUX`, `-u TMUX_TMPDIR`:** Prevents boot pane reconciliation
  (`crates/hub/src/boot_reconcile.rs`) and lifecycle fences (`crates/hub/src/lifecycle/lock.rs`)
  from querying or locking an ambient tmux server.
- **`-u FL_HUB_OWNER_TOKEN`:** `FL_HUB_OWNER_TOKEN` takes precedence over `--owner-token-file`
  (`crates/hub/src/auth.rs`); unsetting it ensures the disposable Hub never inherits a live Hub's
  owner token.
- **`FL_WIRE_TOKEN="$QUAL_PEER_TOKEN"`:** Supplies a distinct random Peer bearer identity so the
  disposable Hub immediately supports the `403 owner_required` authorization check without touching
  any ambient Wire token.
- **`HOME`, `XDG_*`, `FL_DB`, `FL_CONFIG`, `FL_STORE_BACKEND`, and GitHub env vars (`FL_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `FL_GITHUB_APP_ID`, `FL_GITHUB_PRIVATE_KEY_PATH`, `FL_GITHUB_API_URL`):**
  Prevents reading or writing host config, production stores, caches, or GitHub user/App
  credentials and API overrides (`crates/cli/src/cmd/hub.rs`).

Verify each qualification gate against `"$QUAL_HUB"` (using `"$QUAL_OWNER_TOKEN"` for Owner calls
and `"$QUAL_PEER_TOKEN"` for Peer `403` checks) before sign-off:

- [ ] **Opt-in gate & Native default:** `GET "$QUAL_HUB/api/v1/settings"` shows `acp_opt_in: false`;
      ACP spin-up returns `409 acp_opt_in_disabled`; `/api/v1/vendors` and
      `/api/v1/runtimes/matrix` report `acp_supported: true` and `acp_production_admitted: false`.
- [ ] **Restart & exact-session resume:** Restart the disposable Hub (using the same isolated `env`
      command above); verify boot reconciliation calls `session/load` with the exact persisted
      `acp_session_id` (no silent `session/new`) and transitions to `stopped` (`acp_resume_failed`)
      if the session is missing (`-32002`).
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
      `"$QUAL_HUB"`, and verify a Direct PTY seat for the same persona spins up and delivers both
      Operator prompts and Wire messages cleanly.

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
- If the response returns `"outcome": "outcome_unknown"`, the permission frame may have been
  written before stdout closed or timed out: do **not** assume the tool was blocked—inspect tool
  side effects and session status before issuing follow-up work.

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
3. **Decommission the verified experimental ACP session cleanly (`teardown`):**
   ```bash
   curl -fsS -X POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/decommission" \
     -H "Authorization: Bearer $TARGET_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"mode": "teardown"}'
   ```
   On success (`200`), confirm `"status": "decommissioned"`, `"runtime_stopped": true`, and
   `"unregistered": true`. This closes and reaps the supervised ACP child process, removes only the
   exact `VendorRoute::HubManaged` entry, archives any unresolved queue items as `retired_acp: true`
   audit history, and retires the experimental agent assignment.

   **Busy teardown (`409 acp_queue_busy`) recovery:** `POST /api/v1/sessions/$ACP_ID/decommission`
   returns `409` with `"code": "acp_queue_busy"` while a turn or pending permission approval is
   active. Recover cleanly in order:
   1. **Interrupt the active turn (Owner bearer):**
      ```bash
      curl -fsS -X POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/interrupt" \
        -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
      ```
   2. **Wait for settlement:** Query BOTH endpoints and confirm the session is completely idle:
      ```bash
      curl -fsS "$TARGET_HUB/api/v1/sessions/$ACP_ID/queue" \
        -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
      curl -fsS "$TARGET_HUB/api/v1/sessions/$ACP_ID/permissions" \
        -H "Authorization: Bearer $TARGET_OWNER_TOKEN"
      ```
      Verify `/queue` reports `"queue": []` and `"is_busy": false`, AND `/permissions` returns
      `{"permissions": []}` (confirming WS `acp.permission_resolved` with
      `"outcome": "cancelled_or_expired"` for any cancelled approval).
   3. **Retry teardown:** Re-run `POST "$TARGET_HUB/api/v1/sessions/$ACP_ID/decommission"` with
      `{"mode": "teardown"}` and confirm `200` (`"status": "decommissioned"`,
      `"runtime_stopped": true`, `"unregistered": true`).
   4. **Verify removal before Direct PTY restore:** Confirm `GET "$TARGET_HUB/api/v1/sessions"` no
      longer lists `"$ACP_ID"` before starting or reattaching the Direct PTY seat.
4. **Verify return to Direct PTY:**
   - Confirm `GET "$TARGET_HUB/api/v1/sessions"` no longer lists the retired ACP row.
   - Spin up (or reattach) the persona on the default `SessionProtocolKind::Native` Direct PTY path
     and verify normal prompting and Wire routing with zero impact on existing Native seats.

---

## 6. Phase 3 Gate (Codex App-Server)

Phase 3 applies these same vendor-neutral `InteractiveSessionDriver` and `InteractiveSessionFactory`
contracts to Codex app-server **only after** Antigravity disposable-session qualification receives
explicit Owner / Lab Manager sign-off. Do not begin Phase 3 production cutover work ahead of that
gate.
