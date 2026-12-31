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

Never qualify against a live production Hub, store, or `$HOME`. Launch a throwaway Hub with an
isolated `HOME`, `XDG_CONFIG_HOME`, `FL_DB`, owner-token file, and ephemeral port:

```bash
QUAL_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ferrohost-acp-qual.XXXXXX")
chmod 700 "$QUAL_DIR"
printf '%s\n' 'qual-owner-secret' > "$QUAL_DIR/owner-token"
chmod 600 "$QUAL_DIR/owner-token"
HOME="$QUAL_DIR" XDG_CONFIG_HOME="$QUAL_DIR/.config" FL_DB="$QUAL_DIR/store.fls" \
  fl hub serve --listen 127.0.0.1:18429 --repo-root "$QUAL_DIR" \
  --owner-token-file "$QUAL_DIR/owner-token"
```

Verify each qualification gate against the disposable Hub (`http://127.0.0.1:18429`) before sign-off:

- [ ] **Opt-in gate & Native default:** `GET /api/v1/settings` shows `acp_opt_in: false`; ACP
      spin-up returns `409 acp_opt_in_disabled`; `/api/v1/vendors` and `/api/v1/runtimes/matrix`
      report `acp_supported: true` and `acp_production_admitted: false`.
- [ ] **Restart & exact-session resume:** Restart the disposable Hub; verify boot reconciliation
      calls `session/load` with the exact persisted `acp_session_id` (no silent `session/new`) and
      transitions to `stopped` (`acp_resume_failed`) if the session is missing (`-32002`).
- [ ] **Pending permissions (`Approve Once` / `Deny`):** Trigger a gated tool call; confirm live
      WS `acp.permission_requested`, refusal of `allow_always` (`400 permission_decision_refused`)
      and Peer calls (`403 owner_required`), and clean completion on Owner `allow_once` and `deny`.
- [ ] **Single durable FIFO (Operator + Wire) & active-tool guard:** Enqueue an Operator prompt
      and a `VendorRoute::HubManaged` Wire push while a tool is active (including after premature
      `end_turn`); confirm zero `agentapi` traffic and strict FIFO draining only after all active
      tools reach terminal state.
- [ ] **Explicit interrupt separate from FIFO:** Call `POST /api/v1/sessions/:id/interrupt` while
      a follow-up turn is queued; confirm immediate `session/cancel` for the active turn, followed
      by clean drain of the queued turn.
- [ ] **Lost reply reconciliation without blind retry:** Induce EOF mid-turn; confirm the head
      prompt becomes `unconfirmed`, fences auto-drain for queued follow-ups, never blindly resends
      `session/prompt`, and clears only via exact-session `session/load` causal correlation.
- [ ] **Unsupported Reset/Compact & live config/usage:** Confirm `409 unsupported_operation` on
      `/clear` (`clear`/`reforge`) and `/sessions/bulk-action` (`clear`/`reforge`/`compact`),
      advertised model/thought-level switching (`400` on unadvertised values), mode escalation
      gating (`409 escalation_confirmation_required` unless `confirm_escalation: true`), and
      nullable context occupancy (`None` vs `Some(0)`) + `cached_write_tokens`.
- [ ] **Rollback to Direct PTY:** Disable `acp_opt_in`, teardown the experimental ACP session, and
      verify a Direct PTY seat for the same persona spins up and routes cleanly.

---

## 3. Opt-In Enablement (Experimental Only)

Only enable ACP on an explicitly approved experimental seat:

1. **Enable the Hub opt-in setting (Owner only):**
   ```bash
   curl -fsS -X PUT http://127.0.0.1:8420/api/v1/settings \
     -H "Authorization: Bearer $FL_HUB_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"acp_opt_in": true}'
   ```
   (In FerroDeck: open **Settings** and toggle **Experimental ACP (`acp_opt_in`)** on.)
2. **Spin up an explicit ACP session:** In FerroDeck's spin-up dialog select **Experimental ACP
   (`acp_v1_stdio`)**, or call `POST /api/v1/sessions/spin-up` with
   `"session_protocol": "acp_v1_stdio"` and `"vendor": "antigravity"`.
3. **Verify experimental projection:** Query `GET /api/v1/sessions` and confirm the new row reports:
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

- Inspect `GET /api/v1/sessions/:id/queue` or FerroDeck's **PromptQueueObservatory**.
- **Never** blindly resubmit the same prompt while an `unconfirmed` item is fenced; Hub runs
  read-only exact-session `session/load` reconciliation to check causal `clientRequestId` evidence.
- Pending items queued *behind* an `unconfirmed` head may be cancelled individually via
  `DELETE /api/v1/sessions/:id/queue/:prompt_id` (Owner only); `sending` and `unconfirmed` heads
  return `409 acp_prompt_not_cancellable` to preserve audit evidence.
- If the session stays inconclusive (the server replay lacks causal `clientRequestId`), inspect
  the session state manually and teardown/replace the session rather than retrying blindly.

### 4.2 Pending Permission Prompts

- List pending approvals via `GET /api/v1/sessions/:id/permissions` (or watch WS
  `acp.permission_requested`).
- Respond as **Owner** via `POST /api/v1/sessions/:id/permissions/:permission_id/respond` with
  `{"decision": "allow_once"}` or `{"decision": "deny"}` only. Any persistent-grant decision
  (`allow_always`, `reject_always`) is refused with `400 permission_decision_refused`.
- If the response returns `"outcome": "outcome_unknown"`, the permission frame may have been
  written before stdout closed or timed out: do **not** assume the tool was blocked—inspect tool
  side effects and session status before issuing follow-up work.

### 4.3 Expected `409 unsupported_operation` Refusals

`POST /api/v1/sessions/:id/clear` (`clear` / `reforge`) and `POST /api/v1/sessions/bulk-action`
(`clear` / `reforge` / `compact`) intentionally return `409` with `"code": "unsupported_operation"`
for ACP sessions because `agy acp 1.6.5` does not implement verified reset or compaction. Hub never
silently restarts or replaces the conversation behind these endpoints.

---

## 5. Explicit Rollback to Direct PTY

Roll back immediately if an experimental ACP session misbehaves or after qualification finishes.
Live Native Direct PTY seats are untouched throughout:

1. **Block all new ACP launches immediately (Owner only):**
   ```bash
   curl -fsS -X PUT http://127.0.0.1:8420/api/v1/settings \
     -H "Authorization: Bearer $FL_HUB_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"acp_opt_in": false}'
   ```
2. **Decommission each experimental ACP session cleanly (`teardown`):**
   ```bash
   curl -fsS -X POST "http://127.0.0.1:8420/api/v1/sessions/antigravity:<persona>/decommission" \
     -H "Authorization: Bearer $FL_HUB_OWNER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"mode": "teardown"}'
   ```
   This closes and reaps the supervised ACP child process, removes only the exact
   `VendorRoute::HubManaged` entry, archives any unresolved queue items as `retired_acp: true`
   audit history, and retires the experimental agent assignment.
3. **Verify return to Direct PTY:**
   - Confirm `GET /api/v1/sessions` no longer lists the retired ACP row.
   - Spin up (or reattach) the persona on the default `SessionProtocolKind::Native` Direct PTY path
     and verify normal prompting and Wire routing with zero impact on existing Native seats.

---

## 6. Phase 3 Gate (Codex App-Server)

Phase 3 applies these same vendor-neutral `InteractiveSessionDriver` and `InteractiveSessionFactory`
contracts to Codex app-server **only after** Antigravity disposable-session qualification receives
explicit Owner / Lab Manager sign-off. Do not begin Phase 3 production cutover work ahead of that
gate.
