import React, { useEffect, useState } from "react";
import type {
  AcpConfigMutationResponse,
  AcpPermissionDecision,
  AcpPermissionOutcome,
  AcpPermissionRespondResponse,
  AcpSetModeRequest,
  AcpSetModelRequest,
  HubAuthority,
  InteractiveOperationSupport,
  InteractivePendingPermission,
  InteractiveSessionConfig,
  InteractiveUsageSnapshot,
} from "../types/api";
import { HubApiError } from "../api/client";

const MODE_PRIVILEGE_RANK: Readonly<Record<string, number>> = {
  plan: 0,
  default: 1,
  ask: 1,
  "accept-edits": 2,
  accept_edits: 2,
  auto: 3,
  bypass: 4,
  yolo: 4,
};

/**
 * Returns `true` when switching from `currentMode` to `targetMode` raises privilege according to
 * the canonical non-escalation order (`plan < default < accept-edits < auto < bypass`).
 */
export function isAcpModeEscalation(
  currentMode: string | null | undefined,
  targetMode: string,
): boolean {
  const fromKey = (currentMode ?? "").trim().toLowerCase();
  const toKey = targetMode.trim().toLowerCase();
  if (!fromKey || !toKey || fromKey === toKey) {
    return false;
  }
  const fromRank = MODE_PRIVILEGE_RANK[fromKey];
  const toRank = MODE_PRIVILEGE_RANK[toKey];
  if (fromRank === undefined || toRank === undefined) {
    return false;
  }
  return toRank > fromRank;
}

function formatCompactTokens(value: number): string {
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(value % 1_000_000 === 0 ? 0 : 1)}M`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(value >= 10_000 ? 0 : 1)}k`;
  }
  return String(value);
}

export interface FormattedAcpUsage {
  contextSummary: string;
  contextMeasured: boolean;
  turnParts: string[];
}

/**
 * Format an [`InteractiveUsageSnapshot`] honestly:
 * - Distinguishes unmeasured context (`null`/`undefined`) from measured `0`.
 * - Never fabricates context window usage from `total_tokens` or `input_tokens`.
 * - Surfaces per-turn breakdown counters separately, including `cached_write_tokens`.
 */
export function formatAcpUsage(
  usage: InteractiveUsageSnapshot | null | undefined,
): FormattedAcpUsage {
  if (!usage) {
    return {
      contextSummary: "Context: unmeasured",
      contextMeasured: false,
      turnParts: [],
    };
  }
  const used =
    typeof usage.used_tokens === "number" && Number.isFinite(usage.used_tokens)
      ? usage.used_tokens
      : null;
  const windowTokens =
    typeof usage.context_window_tokens === "number" &&
    Number.isFinite(usage.context_window_tokens) &&
    usage.context_window_tokens > 0
      ? usage.context_window_tokens
      : null;

  let contextSummary: string;
  let contextMeasured = false;
  if (used !== null && windowTokens !== null) {
    contextMeasured = true;
    const pct = Math.min(100, Math.round((used / windowTokens) * 100));
    contextSummary = `Context: ${formatCompactTokens(used)} / ${formatCompactTokens(windowTokens)} (${pct}%)`;
  } else if (used !== null) {
    contextMeasured = true;
    contextSummary = `Context: ${formatCompactTokens(used)} tokens (window unmeasured)`;
  } else if (windowTokens !== null) {
    contextSummary = `Context: unmeasured / ${formatCompactTokens(windowTokens)}`;
  } else {
    contextSummary = "Context: unmeasured";
  }

  const turnParts: string[] = [];
  if (typeof usage.input_tokens === "number" && Number.isFinite(usage.input_tokens)) {
    turnParts.push(`in ${formatCompactTokens(usage.input_tokens)}`);
  }
  if (typeof usage.output_tokens === "number" && Number.isFinite(usage.output_tokens)) {
    turnParts.push(`out ${formatCompactTokens(usage.output_tokens)}`);
  }
  if (
    typeof usage.cached_read_tokens === "number" &&
    Number.isFinite(usage.cached_read_tokens)
  ) {
    turnParts.push(`cached read ${formatCompactTokens(usage.cached_read_tokens)}`);
  }
  if (
    typeof usage.cached_write_tokens === "number" &&
    Number.isFinite(usage.cached_write_tokens)
  ) {
    turnParts.push(`cached write ${formatCompactTokens(usage.cached_write_tokens)}`);
  }
  if (typeof usage.thought_tokens === "number" && Number.isFinite(usage.thought_tokens)) {
    turnParts.push(`thought ${formatCompactTokens(usage.thought_tokens)}`);
  }
  if (typeof usage.total_tokens === "number" && Number.isFinite(usage.total_tokens)) {
    turnParts.push(`turn total ${formatCompactTokens(usage.total_tokens)}`);
  }

  return { contextSummary, contextMeasured, turnParts };
}

export interface AcpPermissionOutcomeNotice {
  permissionId: string;
  outcome: AcpPermissionOutcome;
  detail?: string | null;
}

export interface AcpPermissionBannerProps {
  permissions: readonly InteractivePendingPermission[];
  authority?: HubAuthority | null;
  lastOutcome?: AcpPermissionOutcomeNotice | null;
  onRespond: (
    permissionId: string,
    decision: AcpPermissionDecision,
  ) => Promise<AcpPermissionRespondResponse | void>;
}

/**
 * Structured Pending Permission Approval banner for live ACP sessions.
 * Renders ONLY "Approve Once" and "Deny" (NEVER "Always Allow"), respects each option's
 * availability flag, and surfaces `outcome_unknown` honestly without claiming confirmed.
 */
export const AcpPermissionBanner: React.FC<AcpPermissionBannerProps> = ({
  permissions,
  authority,
  lastOutcome = null,
  onRespond,
}) => {
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [localOutcome, setLocalOutcome] = useState<AcpPermissionOutcomeNotice | null>(
    null,
  );

  const effectiveOutcome = lastOutcome ?? localOutcome;
  const isOwner = authority?.tier === "owner";

  if (permissions.length === 0 && !effectiveOutcome && !errorMsg) {
    return null;
  }

  const handleDecision = async (
    permissionId: string,
    decision: AcpPermissionDecision,
  ) => {
    if (submittingId) return;
    setSubmittingId(permissionId);
    setErrorMsg(null);
    try {
      const res = await onRespond(permissionId, decision);
      if (res && res.outcome) {
        setLocalOutcome({
          permissionId: res.permission_id || permissionId,
          outcome: res.outcome,
          detail: res.detail ?? null,
        });
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to submit permission decision",
      );
    } finally {
      setSubmittingId(null);
    }
  };

  return (
    <div
      data-testid="acp-permission-banner"
      style={{
        padding: "8px clamp(8px, 1.4vw, 14px)",
        borderBottom: "1px solid var(--border-subtle)",
        backgroundColor: "var(--bg-elevated)",
        display: "flex",
        flexDirection: "column",
        gap: "6px",
        flexShrink: 0,
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "8px",
          flexWrap: "wrap",
        }}
      >
        <span
          style={{
            fontSize: "11px",
            fontWeight: 700,
            textTransform: "uppercase",
            color: "#FBBF24",
          }}
        >
          ACP Pending Permission Approval
        </span>
        <span
          className="fd-badge fd-mono"
          data-testid="acp-permission-pending-count"
          style={{
            fontSize: "10px",
            backgroundColor:
              permissions.length > 0
                ? "rgba(245, 158, 11, 0.18)"
                : "rgba(148, 163, 184, 0.16)",
            color: permissions.length > 0 ? "#FBBF24" : "var(--text-secondary)",
          }}
        >
          {permissions.length} pending
        </span>
      </div>

      {errorMsg && (
        <div
          role="alert"
          data-testid="acp-permission-error"
          style={{
            fontSize: "11px",
            padding: "4px 8px",
            borderRadius: "4px",
            backgroundColor: "rgba(239, 68, 68, 0.14)",
            color: "#FCA5A5",
          }}
        >
          {errorMsg}
        </div>
      )}

      {effectiveOutcome && (
        <div
          role="status"
          data-testid="acp-permission-outcome-status"
          data-outcome={effectiveOutcome.outcome}
          className="fd-mono"
          style={{
            fontSize: "11px",
            padding: "5px 8px",
            borderRadius: "4px",
            backgroundColor:
              effectiveOutcome.outcome === "outcome_unknown"
                ? "rgba(245, 158, 11, 0.16)"
                : effectiveOutcome.outcome === "confirmed"
                  ? "rgba(16, 185, 129, 0.14)"
                  : "rgba(148, 163, 184, 0.14)",
            color:
              effectiveOutcome.outcome === "outcome_unknown"
                ? "#FBBF24"
                : effectiveOutcome.outcome === "confirmed"
                  ? "#34D399"
                  : "var(--text-secondary)",
          }}
        >
          {effectiveOutcome.outcome === "outcome_unknown"
            ? `Outcome unknown for ${effectiveOutcome.permissionId} — delivery unverified; check session state before taking further action.${effectiveOutcome.detail ? ` (${effectiveOutcome.detail})` : ""}`
            : effectiveOutcome.outcome === "cancelled_or_expired"
              ? `Permission ${effectiveOutcome.permissionId} was cancelled or expired.`
              : `Permission ${effectiveOutcome.permissionId} confirmed.`}
        </div>
      )}

      {permissions.map((perm) => {
        const reqId = perm.request.request_id;
        const busy = submittingId === reqId;
        return (
          <div
            key={reqId}
            data-testid={`acp-permission-card-${reqId}`}
            style={{
              padding: "8px 10px",
              borderRadius: "6px",
              backgroundColor: "var(--bg-surface)",
              border: "1px solid rgba(245, 158, 11, 0.45)",
              display: "flex",
              flexDirection: "column",
              gap: "6px",
              fontSize: "11.5px",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                {perm.tool_name && (
                  <code
                    data-testid={`acp-perm-tool-${reqId}`}
                    className="fd-mono"
                    style={{ fontWeight: 700 }}
                  >
                    {perm.tool_name}
                  </code>
                )}
                {perm.title && (
                  <span data-testid={`acp-perm-title-${reqId}`}>{perm.title}</span>
                )}
              </div>
              <span
                data-testid={`acp-perm-call-id-${reqId}`}
                className="fd-badge fd-mono"
                style={{ fontSize: "10px" }}
              >
                call: {perm.tool_call_id}
              </span>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
              <button
                type="button"
                className="fd-btn fd-btn-primary"
                data-testid={`acp-perm-allow-once-${reqId}`}
                disabled={!isOwner || !perm.allow_once_available || busy}
                title={
                  !isOwner
                    ? "Owner authority required to approve permissions"
                    : !perm.allow_once_available
                      ? "Approve Once is not offered for this permission prompt"
                      : "Approve this single tool invocation once"
                }
                style={{ fontSize: "11px", padding: "3px 10px" }}
                onClick={() => void handleDecision(reqId, "allow_once")}
              >
                Approve Once
              </button>
              <button
                type="button"
                className="fd-btn"
                data-testid={`acp-perm-deny-${reqId}`}
                disabled={!isOwner || !perm.deny_available || busy}
                title={
                  !isOwner
                    ? "Owner authority required to deny permissions"
                    : !perm.deny_available
                      ? "Deny is not offered for this permission prompt"
                      : "Deny this tool invocation"
                }
                style={{ fontSize: "11px", padding: "3px 10px", color: "#F87171" }}
                onClick={() => void handleDecision(reqId, "deny")}
              >
                Deny
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
};

export interface AcpLiveControlsBarProps {
  config: InteractiveSessionConfig | null | undefined;
  operationSupport: InteractiveOperationSupport | null | undefined;
  usage: InteractiveUsageSnapshot | null | undefined;
  authority?: HubAuthority | null;
  onSetModel?: (
    body: AcpSetModelRequest,
  ) => Promise<AcpConfigMutationResponse | void>;
  onSetMode?: (
    body: AcpSetModeRequest,
  ) => Promise<AcpConfigMutationResponse | void>;
  testIdPrefix?: string;
}

/**
 * Live ACP session bar exposing advertised-only model/thought/mode selectors, explicit escalation
 * confirmation before `confirm_escalation: true`, honest context/turn usage, and capability gates.
 */
export const AcpLiveControlsBar: React.FC<AcpLiveControlsBarProps> = ({
  config,
  operationSupport,
  usage,
  authority,
  onSetModel,
  onSetMode,
  testIdPrefix = "acp",
}) => {
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [pendingEscalationMode, setPendingEscalationMode] = useState<string | null>(
    null,
  );

  const currentModel = config?.model?.current_value ?? "";
  const currentThought = config?.thought_level?.current_value ?? "";
  const currentMode = config?.mode?.current_value ?? "";

  useEffect(() => {
    setPendingEscalationMode((prev) =>
      prev && (prev === currentMode || !isAcpModeEscalation(currentMode, prev))
        ? null
        : prev,
    );
  }, [currentMode]);

  const isOwner = authority?.tier === "owner";
  const formattedUsage = formatAcpUsage(usage);

  const modelOptions = config?.model?.options ?? [];
  const thoughtOptions = config?.thought_level?.options ?? [];
  const modeOptions = config?.mode?.options ?? [];

  const handleModelChange = async (nextModel: string) => {
    if (!onSetModel || !nextModel || nextModel === currentModel) return;
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      await onSetModel({ model: nextModel });
      setFeedback(`Model updated to ${nextModel}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update ACP model");
    } finally {
      setBusy(false);
    }
  };

  const handleThoughtChange = async (nextLevel: string) => {
    if (!onSetModel || !nextLevel || nextLevel === currentThought) return;
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      await onSetModel({ thinking_level: nextLevel });
      setFeedback(`Thought level updated to ${nextLevel}`);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Failed to update ACP thought level",
      );
    } finally {
      setBusy(false);
    }
  };

  const submitModeChange = async (targetMode: string, confirmEscalation: boolean) => {
    if (!onSetMode || !targetMode) return;
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      await onSetMode({ mode: targetMode, confirm_escalation: confirmEscalation });
      setPendingEscalationMode(null);
      setFeedback(`Mode updated to ${targetMode}`);
    } catch (err) {
      if (
        !confirmEscalation &&
        err instanceof HubApiError &&
        err.status === 409 &&
        (err.details?.code === "escalation_confirmation_required" ||
          err.details?.requires_escalation_confirmation === true)
      ) {
        setPendingEscalationMode(targetMode);
        setErrorMsg(null);
      } else {
        setErrorMsg(err instanceof Error ? err.message : "Failed to update ACP mode");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleModeSelect = (nextMode: string) => {
    if (!nextMode || nextMode === currentMode) return;
    if (isAcpModeEscalation(currentMode, nextMode)) {
      setPendingEscalationMode(nextMode);
      setErrorMsg(null);
      setFeedback(null);
      return;
    }
    setPendingEscalationMode(null);
    void submitModeChange(nextMode, false);
  };

  const resetUnsupported =
    operationSupport !== undefined &&
    operationSupport !== null &&
    operationSupport.reset !== "supported";
  const compactUnsupported =
    operationSupport !== undefined &&
    operationSupport !== null &&
    operationSupport.compact !== "supported";

  return (
    <div
      data-testid={`${testIdPrefix}-controls-bar`}
      style={{
        padding: "6px clamp(8px, 1.4vw, 14px)",
        borderBottom: "1px solid var(--border-subtle)",
        backgroundColor: "var(--bg-surface)",
        display: "flex",
        flexDirection: "column",
        gap: "6px",
        flexShrink: 0,
        fontSize: "11.5px",
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "8px",
          flexWrap: "wrap",
        }}
      >
        <div
          data-testid={`${testIdPrefix}-usage-summary`}
          data-context-measured={formattedUsage.contextMeasured ? "true" : "false"}
          className="fd-mono"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            flexWrap: "wrap",
            fontSize: "11px",
            color: "var(--text-secondary)",
          }}
        >
          <span data-testid={`${testIdPrefix}-usage-context`}>
            {formattedUsage.contextSummary}
          </span>
          {formattedUsage.turnParts.length > 0 && (
            <span data-testid={`${testIdPrefix}-usage-turn-breakdown`}>
              · Turn: {formattedUsage.turnParts.join(" · ")}
            </span>
          )}
        </div>

        {(resetUnsupported || compactUnsupported) && (
          <div
            data-testid={`${testIdPrefix}-unsupported-ops`}
            style={{ display: "flex", alignItems: "center", gap: "4px", flexWrap: "wrap" }}
          >
            {resetUnsupported && (
              <span
                className="fd-badge fd-mono"
                title={`Reset is ${operationSupport?.reset ?? "unsupported"} on this ACP transport`}
                style={{ fontSize: "10px", color: "var(--text-muted)" }}
              >
                Reset: {operationSupport?.reset}
              </span>
            )}
            {compactUnsupported && (
              <span
                className="fd-badge fd-mono"
                title={`Compact is ${operationSupport?.compact ?? "unsupported"} on this ACP transport`}
                style={{ fontSize: "10px", color: "var(--text-muted)" }}
              >
                Compact: {operationSupport?.compact}
              </span>
            )}
          </div>
        )}
      </div>

      {(modelOptions.length > 0 || thoughtOptions.length > 0 || modeOptions.length > 0) && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            flexWrap: "wrap",
          }}
        >
          {modelOptions.length > 0 && (
            <label style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
              <span style={{ color: "var(--text-muted)", fontSize: "10.5px" }}>Model</span>
              <select
                aria-label="ACP Session Model"
                data-testid={`${testIdPrefix}-model-select`}
                className="fd-select fd-mono"
                disabled={!isOwner || busy || !onSetModel}
                value={currentModel}
                onChange={(e) => void handleModelChange(e.target.value)}
                style={{ fontSize: "11px", padding: "2px 6px" }}
              >
                {modelOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.name || opt.value}
                  </option>
                ))}
              </select>
            </label>
          )}

          {thoughtOptions.length > 0 && (
            <label style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
              <span style={{ color: "var(--text-muted)", fontSize: "10.5px" }}>Thought</span>
              <select
                aria-label="ACP Thought Level"
                data-testid={`${testIdPrefix}-thought-select`}
                className="fd-select fd-mono"
                disabled={!isOwner || busy || !onSetModel}
                value={currentThought}
                onChange={(e) => void handleThoughtChange(e.target.value)}
                style={{ fontSize: "11px", padding: "2px 6px" }}
              >
                {thoughtOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.name || opt.value}
                  </option>
                ))}
              </select>
            </label>
          )}

          {modeOptions.length > 0 && (
            <label style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
              <span style={{ color: "var(--text-muted)", fontSize: "10.5px" }}>Mode</span>
              <select
                aria-label="ACP Execution Mode"
                data-testid={`${testIdPrefix}-mode-select`}
                className="fd-select fd-mono"
                disabled={!isOwner || busy || !onSetMode}
                value={pendingEscalationMode ?? currentMode}
                onChange={(e) => handleModeSelect(e.target.value)}
                style={{ fontSize: "11px", padding: "2px 6px" }}
              >
                {modeOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.name || opt.value}
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>
      )}

      {pendingEscalationMode && (
        <div
          role="alertdialog"
          aria-label="Confirm ACP mode escalation"
          data-testid={`${testIdPrefix}-mode-escalation-confirm`}
          style={{
            padding: "6px 8px",
            borderRadius: "6px",
            border: "1px solid rgba(245, 158, 11, 0.5)",
            backgroundColor: "rgba(245, 158, 11, 0.14)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            flexWrap: "wrap",
            fontSize: "11px",
          }}
        >
          <span>
            Confirm privilege escalation from <code>{currentMode || "current"}</code> to{" "}
            <code>{pendingEscalationMode}</code>?
          </span>
          <div style={{ display: "inline-flex", gap: "6px" }}>
            <button
              type="button"
              className="fd-btn"
              data-testid={`${testIdPrefix}-mode-escalation-cancel-btn`}
              disabled={busy}
              style={{ fontSize: "10.5px", padding: "2px 8px" }}
              onClick={() => setPendingEscalationMode(null)}
            >
              Cancel
            </button>
            <button
              type="button"
              className="fd-btn fd-btn-primary"
              data-testid={`${testIdPrefix}-mode-escalation-confirm-btn`}
              disabled={!isOwner || busy}
              style={{ fontSize: "10.5px", padding: "2px 8px" }}
              onClick={() => void submitModeChange(pendingEscalationMode, true)}
            >
              Confirm Escalation
            </button>
          </div>
        </div>
      )}

      {feedback && (
        <div role="status" data-testid={`${testIdPrefix}-controls-feedback`} style={{ color: "#34D399", fontSize: "11px" }}>
          {feedback}
        </div>
      )}
      {errorMsg && (
        <div role="alert" data-testid={`${testIdPrefix}-controls-error`} style={{ color: "#FCA5A5", fontSize: "11px" }}>
          {errorMsg}
        </div>
      )}
    </div>
  );
};
