import { NativeMenu, type NativeMenuTarget } from "./NativeMenu";
import { QueueAge } from "./QueueAge";
import React from "react";
import { HubApiError, type HubApiClient } from "../api/client";
import type { HubWsClient } from "../api/ws";
import {
  DEFAULT_SLASH_COMMANDS,
  codexSendNowReceipt,
  composerHoldDetail,
  isPromptDeliveryFailure,
  normalizeHydrationStatus,
  normalizeHydrationWarnings,
  promptDeliveryStatus,
  type AcpConfigMutationResponse,
  type AcpPermissionDecision,
  type AcpPermissionOutcome,
  type AcpPermissionRespondResponse,
  type AcpSetModeRequest,
  type AcpSetModelRequest,
  type AcpTranscriptAvailability,
  type AcpUncertainPermissionFence,
  type ClearSessionMode,
  type DecommissionMode,
  type HubAuthority,
  type HostedVendorVersions,
  type HydrationStatus,
  type InteractiveOperationSupport,
  type InteractivePendingPermission,
  type InteractiveSessionConfig,
  type InteractiveUsageSnapshot,
  type DecommissionSessionResponse,
  type InterruptSessionResponse,
  type PromptAttachment,
  type PromptRequest,
  type ProjectSummary,
  type AreaRecord,
  type PromptResponse,
  type QueuedOperatorPrompt,
  type QuotaWindowUsage,
  type ContextWindowSource,
  type SessionContextUsage,
  type SessionProtocolKind,
  type SessionQuotaUsage,
  type SetSessionModelResponse,
  type SlashCommandEntry,
  type TranscriptTurn,
} from "../types/api";
import {
  AcpLiveControlsBar,
  AcpPermissionBanner,
  type AcpPermissionOutcomeNotice,
} from "./AcpSessionControls";
import {
  createTranscriptReadGuard,
  extractTranscriptUnavailableReason,
  isNonRetainableTranscriptUnavailableError,
  isObservedTranscriptTurns,
  isTransientTranscriptReadError,
  type TranscriptReadOwner,
} from "../lib/transcriptReadGuard";
import {
  buildTranscriptTurnKeys,
  createAcpIncarnationTracker,
  evaluateAcpTranscriptError,
  evaluateAcpTranscriptResponse,
  extractUncertainPermissionFencesCount,
  formatTranscriptUnavailableReason,
  getTranscriptTurnKey,
  observeSessionIncarnation,
  parseUncertainPermissionFences,
  resetAcpIncarnationTracker,
} from "../lib/acpTranscriptState";
import { formatTimestamp, useActiveTimeZone } from "../lib/datetime";
import {
  FILE_ONLY_PROMPT,
  matchesQueuedPrompt,
  parkedPromptDraftScope,
  readParkedPromptDrafts,
  sameParkedPrompt,
  writeParkedPromptDraft,
  type ParkedPromptDraft,
} from "../lib/parkedPromptDrafts";
import { AgentSettingsModal } from "./AgentSettingsModal";
import { dispatchOpenHelp, type HelpTopicId } from "./HelpDrawer";
import {
  DEFAULT_PENDING_PERMISSION_PROMPTS,
  type PendingPermissionPromptItem,
  type PermissionChannelKind,
  type PermissionResponseDecision,
} from "./TriageQueuePane";
import { PHONE_MAX_VIEWPORT_PX } from "../hooks/useDeviceLayout";
import { ThinkingBlock } from "./ThinkingBlock";

export {
  DEFAULT_PENDING_PERMISSION_PROMPTS,
  type PendingPermissionPromptItem,
  type PermissionChannelKind,
  type PermissionResponseDecision,
};
import {
  EXPAND_TURN_EVENT,
  extractTurnAttachments,
  isOperatorUserTurn,
  isPureToolOutputTurn,
  isWireTurn,
  summarizeWireContent,
  TurnCard,
} from "./TurnCard";

export interface SinceLastPromptStep {
  id: string;
  turnIndex: number;
  kind: "reply" | "tool" | "file" | "wire";
  label: string;
}

export interface SinceLastPromptSummary {
  promptTurnIndex: number;
  promptCreatedAt?: string | null;
  promptText: string;
  assistantRepliesCount: number;
  toolCallsCount: number;
  toolSummaries: Array<{ name: string; count: number; turnIndex: number }>;
  wireMessagesCount: number;
  touchedFiles: Array<{ path: string; basename: string; turnIndex: number }>;
  steps: SinceLastPromptStep[];
}

const FILE_MODIFYING_TOOL_REGEX =
  /^(?:edit_file|write_file|replace_in_file|create_file|multi_edit|patch|notebook_edit)$/i;

export function computeSinceLastPromptSummary(
  turns: TranscriptTurn[],
): SinceLastPromptSummary | null {
  let lastUserPos = -1;
  for (let i = turns.length - 1; i >= 0; i--) {
    if (isOperatorUserTurn(turns[i])) {
      lastUserPos = i;
      break;
    }
  }
  if (lastUserPos < 0) {
    return null;
  }

  const lastUserTurn = turns[lastUserPos];
  const { cleanedContent } = extractTurnAttachments(lastUserTurn.content || "", {
    stripAgyWrapper: true,
  });
  const promptText =
    (cleanedContent || lastUserTurn.content || "").trim() || "(empty prompt)";

  let assistantRepliesCount = 0;
  let toolCallsCount = 0;
  let wireMessagesCount = 0;
  const toolMap = new Map<string, { count: number; turnIndex: number }>();
  const fileMap = new Map<string, { path: string; basename: string; turnIndex: number }>();
  const steps: SinceLastPromptStep[] = [];

  const subsequentTurns = turns.slice(lastUserPos + 1);
  for (const t of subsequentTurns) {
    if (isWireTurn(t)) {
      wireMessagesCount++;
      const roleNormalized = (t.role || "").toLowerCase();
      const sender = roleNormalized.startsWith("wire:")
        ? t.role.slice(5)
        : "subagent";
      steps.push({
        id: `wire-${t.index}`,
        turnIndex: t.index,
        kind: "wire",
        label: summarizeWireContent(t.content || "", sender),
      });
      continue;
    }

    const roleNormalized = (t.role || "assistant").toLowerCase();
    if (roleNormalized === "assistant" && !isPureToolOutputTurn(t)) {
      const toolCalls = t.tool_calls ?? [];
      toolCalls.forEach((tc, idx) => {
        toolCallsCount++;
        const name = tc.name || "tool";
        const existingTool = toolMap.get(name);
        if (existingTool) {
          existingTool.count += 1;
          existingTool.turnIndex = t.index;
        } else {
          toolMap.set(name, { count: 1, turnIndex: t.index });
        }

        const args =
          tc.arguments && typeof tc.arguments === "object"
            ? (tc.arguments as Record<string, unknown>)
            : {};
        const rawPath =
          args.Path ?? args.path ?? args.file_path ?? args.TargetFile;
        if (
          typeof rawPath === "string" &&
          rawPath.trim().length > 0 &&
          FILE_MODIFYING_TOOL_REGEX.test(name)
        ) {
          const cleanPath = rawPath.trim();
          const basename = cleanPath.split("/").pop() || cleanPath;
          fileMap.set(cleanPath, {
            path: cleanPath,
            basename,
            turnIndex: t.index,
          });
          steps.push({
            id: `file-${t.index}-${idx}`,
            turnIndex: t.index,
            kind: "file",
            label: `${name}: ${basename}`,
          });
        } else {
          steps.push({
            id: `tool-${t.index}-${idx}`,
            turnIndex: t.index,
            kind: "tool",
            label: `Tool: ${name}`,
          });
        }
      });

      const { cleanedContent: replyClean } = extractTurnAttachments(
        t.content || "",
        { stripAgyWrapper: false },
      );
      const replyTrimmed = replyClean.trim();
      if (replyTrimmed.length > 0) {
        assistantRepliesCount++;
        const firstLine =
          replyTrimmed
            .split("\n")
            .find((line) => line.trim().length > 0)
            ?.trim() ?? replyTrimmed;
        const snippet =
          firstLine.length > 76 ? `${firstLine.slice(0, 76)}…` : firstLine;
        steps.push({
          id: `reply-${t.index}`,
          turnIndex: t.index,
          kind: "reply",
          label: `Reply (#${t.index}): ${snippet}`,
        });
      }
    }
  }

  return {
    promptTurnIndex: lastUserTurn.index,
    promptCreatedAt: lastUserTurn.created_at ?? null,
    promptText,
    assistantRepliesCount,
    toolCallsCount,
    toolSummaries: Array.from(toolMap.entries()).map(([name, info]) => ({
      name,
      count: info.count,
      turnIndex: info.turnIndex,
    })),
    wireMessagesCount,
    touchedFiles: Array.from(fileMap.values()),
    steps,
  };
}

export interface CoalescedTurnGroup {
  turn: TranscriptTurn;
  attachedToolOutputs: TranscriptTurn[];
}

export function coalesceTurnsWithToolOutputs(
  turns: TranscriptTurn[],
): CoalescedTurnGroup[] {
  const groups: CoalescedTurnGroup[] = [];
  for (const turn of turns) {
    if (isPureToolOutputTurn(turn) && groups.length > 0) {
      const prev = groups[groups.length - 1];
      const prevRole = (prev.turn.role || "assistant").toLowerCase();
      const prevHasToolCalls = Boolean(
        prev.turn.tool_calls && prev.turn.tool_calls.length > 0,
      );
      if (
        prevRole === "assistant" &&
        !isPureToolOutputTurn(prev.turn) &&
        (prevHasToolCalls || prev.attachedToolOutputs.length > 0)
      ) {
        prev.attachedToolOutputs.push(turn);
        continue;
      }
    }
    groups.push({ turn, attachedToolOutputs: [] });
  }
  return groups;
}

export function isIntermediateAssistantWorkGroup(
  group: CoalescedTurnGroup,
): boolean {
  const roleNormalized = (group.turn.role || "assistant").toLowerCase();
  if (roleNormalized !== "assistant") {
    return false;
  }
  if (isPureToolOutputTurn(group.turn) || isWireTurn(group.turn)) {
    return false;
  }
  const { cleanedContent, attachments } = extractTurnAttachments(
    group.turn.content || "",
    { stripAgyWrapper: false },
  );
  if (cleanedContent.trim().length > 0 || attachments.length > 0) {
    return false;
  }
  const hasThinking = Boolean(
    group.turn.thinking && group.turn.thinking.trim().length > 0,
  );
  const hasToolCalls = (group.turn.tool_calls?.length ?? 0) > 0;
  const hasAttachedOutputs = group.attachedToolOutputs.length > 0;
  return hasThinking || hasToolCalls || hasAttachedOutputs;
}

export type StreamRenderItem =
  | { kind: "single"; group: CoalescedTurnGroup }
  | { kind: "work-run"; groups: CoalescedTurnGroup[] };

export function groupConsecutiveWorkRuns(
  groups: CoalescedTurnGroup[],
): StreamRenderItem[] {
  const items: StreamRenderItem[] = [];
  for (const group of groups) {
    if (isIntermediateAssistantWorkGroup(group)) {
      const prev = items[items.length - 1];
      if (prev && prev.kind === "work-run") {
        prev.groups.push(group);
      } else {
        items.push({ kind: "work-run", groups: [group] });
      }
    } else {
      items.push({ kind: "single", group });
    }
  }
  return items;
}

export interface EncapsulatedWorkBlockProps {
  groups: CoalescedTurnGroup[];
  agentDisplayName?: string;
  isLastActive?: boolean;
  getTurnKey?: (turn: TranscriptTurn) => string;
  onOpenArtifact?: (pathOrUrl: string) => void;
}

export const EncapsulatedWorkBlock: React.FC<EncapsulatedWorkBlockProps> = ({
  groups,
  agentDisplayName,
  isLastActive = false,
  getTurnKey,
  onOpenArtifact,
}) => {
  const [expanded, setExpanded] = React.useState(false);
  const activeTimeZone = useActiveTimeZone();

  const allTurnIndices = React.useMemo(() => {
    const indices: number[] = [];
    for (const g of groups) {
      indices.push(g.turn.index);
      for (const out of g.attachedToolOutputs) {
        indices.push(out.index);
      }
    }
    return indices;
  }, [groups]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const handler = (event: Event) => {
      const custom = event as CustomEvent<{ turnIndex?: number }>;
      const targetIdx = custom.detail?.turnIndex;
      if (targetIdx !== undefined && allTurnIndices.includes(targetIdx)) {
        setExpanded(true);
      }
    };
    window.addEventListener(EXPAND_TURN_EVENT, handler);
    return () => window.removeEventListener(EXPAND_TURN_EVENT, handler);
  }, [allTurnIndices]);

  const firstIndex = groups[0]?.turn.index ?? 0;
  const lastIndex = groups[groups.length - 1]?.turn.index ?? firstIndex;
  const rangeLabel =
    firstIndex === lastIndex ? `#${firstIndex}` : `#${firstIndex}–#${lastIndex}`;

  const latestCreatedAt = React.useMemo(() => {
    for (let i = groups.length - 1; i >= 0; i--) {
      const g = groups[i];
      for (let j = g.attachedToolOutputs.length - 1; j >= 0; j--) {
        if (g.attachedToolOutputs[j].created_at) {
          return g.attachedToolOutputs[j].created_at;
        }
      }
      if (g.turn.created_at) {
        return g.turn.created_at;
      }
    }
    return undefined;
  }, [groups]);

  const {
    stepCount,
    thinkingCount,
    totalToolCalls,
    uniqueToolNames,
    totalOutputs,
    summaryText,
  } = React.useMemo(() => {
    const stepCnt = groups.length;
    let thinkCnt = 0;
    let toolCnt = 0;
    let outCnt = 0;
    const names: string[] = [];
    for (const g of groups) {
      if (g.turn.thinking && g.turn.thinking.trim().length > 0) {
        thinkCnt += 1;
      }
      for (const tc of g.turn.tool_calls ?? []) {
        toolCnt += 1;
        const name = tc.name || "tool";
        if (!names.includes(name)) {
          names.push(name);
        }
      }
      outCnt += g.attachedToolOutputs.length;
    }

    const parts: string[] = [
      `${stepCnt} ${stepCnt === 1 ? "step" : "steps"}`,
    ];
    if (thinkCnt > 0 && toolCnt === 0 && outCnt === 0) {
      parts.push(`${thinkCnt} thinking`);
    }
    if (toolCnt > 0) {
      const shown = names.slice(0, 3).join(", ");
      const extra = names.length > 3 ? `, +${names.length - 3}` : "";
      parts.push(
        `${toolCnt} ${toolCnt === 1 ? "tool call" : "tool calls"}${
          shown ? ` (${shown}${extra})` : ""
        }`,
      );
    }
    if (outCnt > 0) {
      parts.push(`${outCnt} ${outCnt === 1 ? "output" : "outputs"}`);
    }
    return {
      stepCount: stepCnt,
      thinkingCount: thinkCnt,
      totalToolCalls: toolCnt,
      uniqueToolNames: names,
      totalOutputs: outCnt,
      summaryText: parts.join(" · "),
    };
  }, [groups]);

  const lastGroupHasThinking = Boolean(
    groups[groups.length - 1]?.turn.thinking?.trim(),
  );

  return (
    <article
      className="fd-card"
      data-testid="encapsulated-work-block"
      data-turn-indices={allTurnIndices.join(",")}
      style={{
        borderColor: "var(--border-subtle)",
        backgroundColor: "var(--bg-surface)",
        display: "flex",
        flexDirection: "column",
        gap: expanded ? "8px" : "0",
        padding: expanded ? undefined : "6px 12px",
        overflow: "hidden",
        flexShrink: 0,
      }}
    >
      <button
        type="button"
        data-testid="encapsulated-work-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
        style={{
          width: "100%",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "8px",
          padding: "2px 0",
          background: "transparent",
          border: "none",
          color: "var(--text-secondary)",
          cursor: "pointer",
          fontSize: "11.5px",
          textAlign: "left",
          flexWrap: "wrap",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            minWidth: 0,
            flex: 1,
          }}
        >
          <span
            className="fd-mono"
            style={{ color: "var(--accent-primary)", flexShrink: 0 }}
          >
            {expanded ? "▾" : "▸"}
          </span>
          {isLastActive && lastGroupHasThinking && !expanded && (
            <span
              className="fd-thinking-dot"
              data-testid="thinking-activity-dot"
              aria-hidden="true"
            />
          )}
          <span
            className="fd-badge"
            style={{
              backgroundColor: "var(--bg-elevated)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-primary)",
              flexShrink: 0,
            }}
          >
            {agentDisplayName || "Assistant"}
          </span>
          <span
            className="fd-mono"
            data-testid="encapsulated-work-range"
            style={{ fontSize: "11px", color: "var(--text-dim)", flexShrink: 0 }}
          >
            {rangeLabel}
          </span>
          <span
            className="fd-mono"
            data-testid="encapsulated-work-summary"
            style={{
              fontSize: "11px",
              color: "var(--text-secondary)",
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
            title={
              uniqueToolNames.length > 0
                ? `${stepCount} steps · tools: ${uniqueToolNames.join(", ")}`
                : undefined
            }
          >
            {summaryText}
          </span>
        </div>

        <div
          data-testid="encapsulated-work-meta"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            flexWrap: "wrap",
            minWidth: 0,
            maxWidth: "100%",
          }}
        >
          {thinkingCount > 0 && (
            <span
              className="fd-badge fd-mono"
              style={{ fontSize: "10px", padding: "1px 6px" }}
            >
              {thinkingCount} thinking
            </span>
          )}
          {totalToolCalls > 0 && (
            <span
              className="fd-badge fd-mono"
              style={{
                fontSize: "10px",
                padding: "1px 6px",
                color: "var(--status-warn, #F59E0B)",
              }}
            >
              {totalToolCalls} {totalToolCalls === 1 ? "tool" : "tools"}
            </span>
          )}
          {totalOutputs > 0 && (
            <span
              className="fd-badge fd-mono"
              style={{ fontSize: "10px", padding: "1px 6px" }}
            >
              {totalOutputs} {totalOutputs === 1 ? "output" : "outputs"}
            </span>
          )}
          {latestCreatedAt && (
            <time
              dateTime={latestCreatedAt}
              title={latestCreatedAt}
              className="fd-mono"
              style={{ fontSize: "11px", color: "var(--text-dim)" }}
            >
              {formatTimestamp(latestCreatedAt, activeTimeZone)}
            </time>
          )}
          <span style={{ color: "var(--text-dim)", fontSize: "11px" }}>
            {expanded ? "Hide steps" : "Show steps"}
          </span>
        </div>
      </button>

      {expanded && (
        <div
          data-testid="encapsulated-work-body"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "8px",
            paddingTop: "6px",
            borderTop: "1px solid var(--border-subtle)",
          }}
        >
          {groups.map((group, gIdx) => (
            <TurnCard
              key={getTurnKey ? getTurnKey(group.turn) : getTranscriptTurnKey(group.turn)}
              turn={group.turn}
              attachedToolOutputs={group.attachedToolOutputs}
              agentDisplayName={agentDisplayName}
              encapsulateInternalWork={false}
              isActive={
                isLastActive &&
                gIdx === groups.length - 1 &&
                group.attachedToolOutputs.length === 0
              }
              onOpenArtifact={onOpenArtifact}
            />
          ))}
        </div>
      )}
    </article>
  );
};

export const MUSE_MODEL_OPTIONS: ReadonlyArray<{
  value: string;
  label: string;
}> = [
  {
    value: "muse-wonder-full-1.0",
    label: "Muse Wonder Full (muse-wonder-full-1.0)",
  },
  {
    value: "muse-wonder-1.0",
    label: "Muse Wonder (muse-wonder-1.0)",
  },
  {
    value: "muse-spark-1.3",
    label: "Muse Spark (muse-spark-1.3)",
  },
];

export const CODEX_MODEL_OPTIONS: ReadonlyArray<{
  value: string;
  label: string;
}> = [
  {
    value: "gpt-6.1-terra",
    label: "Codex Terra 6.1 (gpt-6.1-terra)",
  },
  {
    value: "gpt-6.1-sol",
    label: "Codex Sol 6.1 (gpt-6.1-sol)",
  },
  {
    value: "gpt-6-astra",
    label: "gpt-6-astra",
  },
  {
    value: "gpt-6-sol",
    label: "gpt-6-sol",
  },
  {
    value: "gpt-6-luna",
    label: "gpt-6-luna",
  },
];

export function formatModelOptionLabel(modelId: string): string {
  const trimmed = (modelId ?? "").trim();
  const museMatch = MUSE_MODEL_OPTIONS.find((m) => m.value === trimmed);
  if (museMatch) return museMatch.label;
  const codexMatch = CODEX_MODEL_OPTIONS.find((m) => m.value === trimmed);
  if (codexMatch) return codexMatch.label;
  return trimmed;
}

export function isAntigravityAdapter(adapter?: string | null): boolean {
  const normalized = (adapter ?? "").trim().toLowerCase();
  return (
    normalized === "antigravity" ||
    normalized === "agy" ||
    normalized === "argon" ||
    normalized === "gemini"
  );
}

/**
 * True when an Antigravity model id requires an explicit thinking level (`low`, `medium`, `high`)
 * rather than already carrying an effort suffix or having only a single effort variant in
 * `availableModels`.
 */
export function agyModelRequiresThinkingLevel(
  modelId?: string | null,
  availableModels?: string[] | null,
): boolean {
  const lower = (modelId ?? "").trim().toLowerCase();
  if (!lower) return true;
  for (const suffix of ["-low", "-medium", "-high", "-xhigh"]) {
    if (lower.endsWith(suffix) && lower.length > suffix.length) {
      return false;
    }
  }
  if (Array.isArray(availableModels) && availableModels.length > 0) {
    const variants = availableModels
      .map((m) => (m ?? "").trim().toLowerCase())
      .filter((m) =>
        ["-low", "-medium", "-high", "-xhigh"].some((s) => m === `${lower}${s}`),
      );
    if (variants.length === 1) {
      return false;
    }
  }
  return true;
}

/** Lower-cased, trimmed adapter name with the antigravity aliases folded into "antigravity". */
export function canonicalAdapter(adapter?: string | null): string {
  return isAntigravityAdapter(adapter) ? "antigravity" : (adapter ?? "").trim().toLowerCase();
}

export function inferVendorFromModel(modelId?: string | null): string | null {
  const lower = (modelId ?? "").trim().toLowerCase();
  if (!lower) return null;
  if (lower.startsWith("muse-")) return "muse";
  if (lower.startsWith("claude-")) return "claude";
  if (lower.startsWith("gpt-oss-")) return null;
  if (lower.startsWith("gpt-") || lower.startsWith("codex-")) return "codex";
  if (lower.startsWith("grok-")) return "grok";
  return null;
}

/**
 * Decide the vendor of a session. A known adapter always wins: Antigravity
 * hosts `claude-*` and `gpt-oss-*` models too, so the model id only decides
 * when the adapter is missing or `unknown`.
 */
export function resolveSessionVendor(
  adapter?: string | null,
  modelId?: string | null,
): string {
  const rawAdapter = (adapter ?? "").trim();
  if (rawAdapter && rawAdapter.toLowerCase() !== "unknown") return rawAdapter;
  return inferVendorFromModel(modelId) ?? "";
}

export function getVendorModelOptions(
  adapter?: string | null,
  currentModel?: string | null,
  availableModels?: string[] | null,
): string[] {
  const trimmedCurrent = (currentModel ?? "").trim();
  const normalized = resolveSessionVendor(adapter, trimmedCurrent).toLowerCase();

  let base: string[];
  if (Array.isArray(availableModels) && availableModels.length > 0) {
    base = [...availableModels];
    if (normalized === "codex" || normalized.startsWith("codex-")) {
      const topCodex = ["gpt-6.1-terra", "gpt-6.1-sol"].filter(
        (id) => !base.includes(id),
      );
      if (topCodex.length > 0) {
        base = [...topCodex, ...base];
      }
    }
  } else if (isAntigravityAdapter(normalized)) {
    // Antigravity's selectable models are server/account-driven; never fabricate obsolete
    // built-in IDs when live discovery or the vendor catalog has not supplied them yet.
    base = [];
  } else if (normalized === "claude" || normalized.startsWith("claude-")) {
    base = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-4-5"];
  } else if (normalized === "codex" || normalized.startsWith("codex-")) {
    base = CODEX_MODEL_OPTIONS.map((m) => m.value);
  } else if (normalized === "grok" || normalized.startsWith("grok-")) {
    base = ["grok-4.7", "grok-4.7-build-fast", "grok-4.6", "grok-4.5"];
  } else if (normalized === "muse" || normalized.startsWith("muse-")) {
    base = MUSE_MODEL_OPTIONS.map((m) => m.value);
  } else {
    base = [];
  }

  const isStaleAntigravityFallback =
    !isAntigravityAdapter(normalized) &&
    trimmedCurrent.toLowerCase().startsWith("gemini-") &&
    (!Array.isArray(availableModels) || !availableModels.includes(trimmedCurrent));

  if (
    trimmedCurrent &&
    !isStaleAntigravityFallback &&
    !base.includes(trimmedCurrent)
  ) {
    return [trimmedCurrent, ...base];
  }
  return base;
}

/** Rough fixed cost of system prompt plus tool definitions per session. */
export const BASE_SYSTEM_OVERHEAD_TOKENS = 12_000;

export interface EstimatedContextUsage {
  /** Tokens in use; `null` when the hub reported nothing and there is no transcript to estimate from. */
  usedTokens: number | null;
  /** The window the hub reported; `null` when it named none (this code never invents one). */
  maxTokens: number | null;
  /** `usedTokens / maxTokens` in percent; `null` whenever there is no maximum. */
  percent: number | null;
  /** How the hub found `maxTokens`; `null` when unknown (no usage, or an older hub). */
  source?: ContextWindowSource | null;
  /** Sizes the model offers, ascending; empty or absent when the hub listed none. */
  offeredWindows?: number[];
  /** True when `usedTokens` is a local estimate from the loaded transcript, not a hub report. */
  estimated?: boolean;
}

/**
 * Context usage for the meter. The maximum comes only from the hub's `context_usage`; with none,
 * this returns what the loaded transcript allows (a rough used-tokens estimate) and no maximum
 * and no percent. The hub returns a sliding transcript window, so that estimate is approximate.
 */
export function estimateSessionContextUsage(
  turns: TranscriptTurn[],
  serverUsage?: SessionContextUsage | null,
): EstimatedContextUsage {
  if (serverUsage) {
    const usedTokens = Math.max(0, serverUsage.used_tokens);
    const hasMax = serverUsage.max_tokens > 0;
    return {
      usedTokens,
      maxTokens: hasMax ? serverUsage.max_tokens : null,
      percent: hasMax
        ? Math.min(100, Math.round((usedTokens / serverUsage.max_tokens) * 100))
        : null,
      source: hasMax ? (serverUsage.source ?? null) : null,
      offeredWindows: hasMax ? (serverUsage.offered_windows ?? []) : [],
      estimated: false,
    };
  }
  const none = {
    maxTokens: null,
    percent: null,
    source: null,
    offeredWindows: [],
  };
  if (!turns || turns.length === 0) {
    return { ...none, usedTokens: null, estimated: false };
  }
  let boundaryIndex = -1;
  for (let i = turns.length - 1; i >= 0; i -= 1) {
    const content = turns[i].content || "";
    if (content.includes("<CONTEXT_SUMMARY>") || content.includes("[Compacted context]")) {
      boundaryIndex = i;
      break;
    }
  }
  const activeTurns = boundaryIndex >= 0 ? turns.slice(boundaryIndex) : turns;
  let usedTokens = BASE_SYSTEM_OVERHEAD_TOKENS;
  for (const turn of activeTurns) {
    const chars =
      (turn.content?.length ?? 0) +
      (turn.thinking?.length ?? 0) +
      JSON.stringify(turn.tool_calls ?? []).length;
    usedTokens += Math.ceil(chars / 4);
  }
  return { ...none, usedTokens, estimated: true };
}

/**
 * Compact token count rounded to three significant digits, trailing zeros trimmed ("1m", "262k",
 * "828k", "12.3k", "1.01m"). Three digits keep 1,007,997 ("1.01m") apart from 1,000,000 ("1m"); a
 * value that rounds up to 1000k reads "1m".
 */
export function formatTokenCount(value: number): string {
  const round3 = (n: number) => Number(n.toPrecision(3));
  if (value >= 1_000) {
    const thousands = round3(value / 1_000);
    if (thousands < 1_000) {
      return `${thousands}k`;
    }
    return `${round3(value / 1_000_000)}m`;
  }
  return String(value);
}

/**
 * True when the window is known and at least half used. Compares tokens, not the rounded percent,
 * so 499,999 of 1,000,000 stays below the threshold.
 */
export function contextAtCompactThreshold(estimate: EstimatedContextUsage): boolean {
  return (
    estimate.maxTokens !== null &&
    estimate.maxTokens > 0 &&
    (estimate.usedTokens ?? 0) * 2 >= estimate.maxTokens
  );
}

/** Tooltip for a context window's source; an unknown source (older hub) makes no claim. */
export function contextWindowSourceTitle(
  source: ContextWindowSource | null | undefined,
): string | undefined {
  switch (source) {
    case "assumed":
      return "No vendor file or setting names this session's window; this is a default";
    case "reported":
      return "Window reported by the session";
    case "catalog":
      return "Window from the vendor's model catalog";
    default:
      return undefined;
  }
}

/** The maximum as shown to the operator: an assumed window reads "about 1m, assumed". */
export function formatContextMax(
  maxTokens: number,
  source: ContextWindowSource | null | undefined,
): string {
  const text = formatTokenCount(maxTokens);
  return source === "assumed" ? `about ${text}, assumed` : text;
}

export function hasQuotaUsageData(quota?: SessionQuotaUsage | null): boolean {
  if (!quota) {
    return false;
  }
  return (
    Boolean(quota.tier && quota.tier.trim().length > 0) ||
    quota.primary_window != null ||
    quota.secondary_window != null ||
    Boolean(quota.exhausted_reason && quota.exhausted_reason.trim().length > 0)
  );
}

export function formatQuotaResetCountdown(
  resetsAtMs?: number | null,
  nowMs: number = Date.now(),
): string | null {
  if (resetsAtMs == null || !Number.isFinite(resetsAtMs)) {
    return null;
  }
  const diffMs = resetsAtMs - nowMs;
  if (diffMs <= 0) {
    return "renews soon";
  }
  const totalMinutes = Math.max(1, Math.round(diffMs / 60_000));
  if (totalMinutes >= 24 * 60) {
    const days = Math.floor(totalMinutes / (24 * 60));
    const hours = Math.floor((totalMinutes % (24 * 60)) / 60);
    return hours > 0 ? `renews in ${days}d ${hours}h` : `renews in ${days}d`;
  }
  if (totalMinutes >= 60) {
    const hours = Math.floor(totalMinutes / 60);
    const mins = totalMinutes % 60;
    return mins > 0 ? `renews in ${hours}h ${mins}m` : `renews in ${hours}h`;
  }
  return `renews in ${totalMinutes}m`;
}

export function formatQuotaWindowRemaining(window: QuotaWindowUsage): number {
  return Math.max(0, Math.min(100, Math.round(100 - window.used_percent)));
}

/**
 * Identity of the transcript tail. The hub returns a fixed-size sliding
 * window, so turn *count* stays flat while new turns arrive; the tail key
 * still changes on every new or streamed turn.
 */
export function computeLastTurnKey(turns: TranscriptTurn[]): string {
  if (!turns || turns.length === 0) {
    return "";
  }
  const last = turns[turns.length - 1];
  const entryKey = typeof last.entry_key === "string" ? last.entry_key.trim() : "";
  const streamingFlag = last.streaming === true ? "1" : "0";
  return `${entryKey}:${last.index}:${last.role}:${last.content?.length ?? 0}:${last.thinking?.length ?? 0}:${streamingFlag}`;
}

export function hasNewTurnActivity(
  prevCount: number,
  prevLastTurnKey: string,
  turns: TranscriptTurn[],
): boolean {
  const lastTurnKey = computeLastTurnKey(turns);
  return (
    turns.length > prevCount ||
    (lastTurnKey !== "" && lastTurnKey !== prevLastTurnKey)
  );
}

export const ALWAYS_SEND_NOW_STORAGE_KEY = "ferrodeck.always_send_now";

function readInitialAlwaysSendNow(): boolean {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage.getItem(ALWAYS_SEND_NOW_STORAGE_KEY) === "true";
    }
  } catch {
    // Ignore storage errors
  }
  return false;
}

export interface SessionScrollState {
  scrollTop: number;
  pinnedToBottom: boolean;
}

export const sessionScrollMemory = new Map<string, SessionScrollState>();

export interface SessionDraft {
  promptText: string;
  attachments: PromptAttachment[];
}

interface PendingPrompt {
  content: string;
  attachments: PromptAttachment[];
  matchingBefore: number;
  draftKey: string;
}

// A send can outlive the pane that started it. Keep its identity shared so a
// remount displays the same pending turn and cannot start a duplicate send.
const pendingPrompts = new Map<string, PendingPrompt>();
const pendingPromptListeners = new Set<() => void>();
function notifyPendingPrompts() {
  for (const listener of pendingPromptListeners) listener();
}

/** In-progress composer drafts survive tab switches and agent switches. */
export const sessionDraftMemory = new Map<string, SessionDraft>();
export const sessionSendErrors = new Map<string, string>();
// Receipts can arrive after selection changes or the submitting pane unmounts.
// Retain their stage with the submitted target, just like drafts and pending sends.
export const sessionDeliveryReceipts = new Map<string, {
  stage: PromptResponse["delivery_stage"];
  text: string;
  promptId?: string;
  diagnosticScope?: string;
  unconfirmedPromptId?: string;
  recordedAtSeq?: number;
  attemptSeq?: number;
  apiClient?: HubApiClient;
}>();
/** A prompt held because the vendor composer holds non-wire input or a dialog (#496). Zero keys were sent, so it is known not to have landed and stays retryable. */
export function isComposerHeldPrompt(item: QueuedOperatorPrompt): boolean {
  return item.hold_reason === "composer_occupied"
    || item.hold_reason === "composer_unlocated"
    || item.hold_reason === "composer_suggestion"
    || item.hold_reason === "session_busy";
}
/** A pending prompt held transiently while session registration or the delivery journal is busy. Zero keys were sent, so it stays retryable. */
export function isTransientBusyHold(item: QueuedOperatorPrompt): boolean {
  return (!item.delivery_state || item.delivery_state === "pending")
    && (item.hold_reason === "route_registration_busy"
      || item.hold_reason === "workspace_busy");
}
function isRetryableHeldPrompt(item: QueuedOperatorPrompt): boolean {
  return isComposerHeldPrompt(item) || isTransientBusyHold(item);
}
export function composerHoldText(item: QueuedOperatorPrompt): string {
  const reason = composerHoldDetail(item.hold_reason);
  return item.retries_exhausted
    ? `Held: ${reason}, so nothing was sent. Automatic retries have stopped. You can use Send Now or remove this item.`
    : `Held: ${reason}, so nothing was sent. It will retry automatically when the session is ready.`;
}
export function transientBusyHoldText(item: QueuedOperatorPrompt): string {
  const reason = composerHoldDetail(item.hold_reason);
  return `Held: ${reason}, so nothing was sent. It will retry automatically when ready, or you can use Send Now.`;
}

function codexThreadUnavailableMessage(reason: PromptResponse["codex_thread_unavailable"]): string {
  switch (reason) {
    case "archived":
      return "The target Codex chat is archived.";
    case "unloaded":
      return "The target Codex chat is currently unloaded or unavailable.";
    default:
      return "";
  }
}

// Mirror HubAuthority::actor_name and queued_prompt_refusal. Only the Hub can
// authorize cancellation. Owner recovery stays in its separate draft scope.
function canRemoveRecoveredPrompt(item: QueuedOperatorPrompt, authority: HubAuthority | null): boolean {
  if (authority?.tier !== "peer" || item.claude_terminal || item.delivery_state !== "refused" ||
    item.refusal_reason !== "hub_restarted") return false;
  const name = authority.agent;
  const sender = !name || /^(owner|lmcfarlin)$/i.test(name.trim()) ? "peer" : name;
  return item.by === sender;
}

function queuedPromptStatus(item: QueuedOperatorPrompt, hasUnconfirmedReceipt: boolean): string | null {
  switch (item.delivery_state) {
    case "sending":
      return "Sending…";
    case "refused": {
      if (item.refusal_reason === "hub_restarted") return "The Hub restarted. Remove this item before submitting a new prompt.";
      if (item.refusal_reason === "session_replaced") return "Delivery refused.";
      const detail = codexThreadUnavailableMessage(item.codex_thread_unavailable);
      return ["Delivery refused.", detail, "Remove this item before submitting a new prompt."]
        .filter(Boolean).join(" ");
    }
    case "unconfirmed":
      return hasUnconfirmedReceipt
        ? "Unconfirmed."
        : "Delivery unconfirmed. Check the session before removing this item.";
    default:
      if (isComposerHeldPrompt(item)) return composerHoldText(item);
      if (isTransientBusyHold(item)) return transientBusyHoldText(item);
      if (item.hold_reason) return "Held by the Hub. Wait reason unavailable.";
      if (item.delivery_error) return "Queued with a delivery issue.";
      if (item.admission_wait_reason === "awaiting_confirmed_idle") {
        return "Last observed admission: waiting for the Hub to confirm the session is idle.";
      }
      return null;
  }
}

function PromptQueueDiagnostics({
  item, epoch, observed, hasUnconfirmedReceipt,
}: {
  item: QueuedOperatorPrompt;
  epoch?: string;
  observed: boolean;
  hasUnconfirmedReceipt: boolean;
}) {
  const status = observed ? queuedPromptStatus(item, hasUnconfirmedReceipt) : null;
  const [last, setLast] = React.useState<{ epoch?: string; status: string } | null>(null);
  const epochChanged = Boolean(last && epoch && epoch !== last.epoch);
  React.useEffect(() => {
    if (status) {
      setLast((previous) => ({ epoch: epoch ?? previous?.epoch, status }));
    } else if (epochChanged) {
      setLast(null);
    }
  }, [epoch, epochChanged, status]);
  const isHeld = observed && isRetryableHeldPrompt(item);

  return (
    <div
      data-testid={`queued-diagnostics-${item.id}`}
      style={{ display: "flex", flexWrap: "wrap", columnGap: "8px", color: "var(--text-muted)", fontSize: "11px", paddingLeft: "34px" }}
    >
      <span style={{ overflowWrap: "anywhere" }}>Prompt queue ID <code>{item.id}</code></span>
      <QueueAge createdAt={item.created_at} />
      <span
        role="status"
        data-testid={isHeld ? `queued-hold-reason-${item.id}` : undefined}
        style={isHeld ? { color: "#FBBF24" } : undefined}
      >
        {status ?? (last && !epochChanged ? `Last known: ${last.status}` : "Wait reason unavailable.")}
      </span>
    </div>
  );
}

interface UnconfirmedQueuedPromptGuard {
  apiClient?: HubApiClient;
  attemptSeq?: number;
  recordedAtSeq: number;
}

function sendNowInFlightKey(target: string, promptId: string): string {
  return JSON.stringify([target, promptId]);
}

interface AuthoritativeQueueObservation {
  owner: TranscriptReadOwner;
  target: string;
  startedSeq: number;
  completedSeq: number;
}

type GuardResolution = "active" | "retire" | "retire_and_clear_receipt";

// A lost Send Now reply must also hold its queue item against another click
// until fresh post-attempt authoritative Hub evidence resolves it. Isolate
// guards per apiClient so a stale client's late failure can never overwrite or
// collide with a replacement client's newer guard.
type TargetUnconfirmedGuardMap = Map<string, Map<string, UnconfirmedQueuedPromptGuard>>;
let unconfirmedQueuedPromptsByClient = new WeakMap<HubApiClient, TargetUnconfirmedGuardMap>();
const unconfirmedQueuedPromptsWithoutClient: TargetUnconfirmedGuardMap = new Map();
let queueTimelineSeq = 0;
export function allocateQueueTimelineSeq(): number {
  return ++queueTimelineSeq;
}
const deliveryReceiptListeners = new Set<() => void>();
function notifyDeliveryReceipts() {
  for (const listener of deliveryReceiptListeners) listener();
}
function getClientUnconfirmedTargets(
  client: HubApiClient | undefined,
  create = false,
): TargetUnconfirmedGuardMap | undefined {
  if (!client) return unconfirmedQueuedPromptsWithoutClient;
  let byTarget = unconfirmedQueuedPromptsByClient.get(client);
  if (!byTarget && create) {
    byTarget = new Map();
    unconfirmedQueuedPromptsByClient.set(client, byTarget);
  }
  return byTarget;
}
function getUnconfirmedGuards(
  target: string,
  client: HubApiClient | undefined,
  create = false,
): Map<string, UnconfirmedQueuedPromptGuard> | undefined {
  const byTarget = getClientUnconfirmedTargets(client, create);
  if (!byTarget) return undefined;
  let guards = byTarget.get(target);
  if (!guards && create) {
    guards = new Map();
    byTarget.set(target, guards);
  }
  return guards;
}
export function clearUnconfirmedQueuedPrompts(): void {
  unconfirmedQueuedPromptsByClient = new WeakMap<HubApiClient, TargetUnconfirmedGuardMap>();
  unconfirmedQueuedPromptsWithoutClient.clear();
}
function recordUnconfirmedDelivery(
  target: string,
  promptId?: string,
  guardMeta?: Omit<UnconfirmedQueuedPromptGuard, "recordedAtSeq">,
) {
  const client = guardMeta?.apiClient;
  const attemptSeq = guardMeta?.attemptSeq;
  if (promptId) {
    const guards = getUnconfirmedGuards(target, client, true)!;
    const existing = guards.get(promptId);
    if (
      existing &&
      attemptSeq !== undefined &&
      existing.attemptSeq !== undefined &&
      attemptSeq < existing.attemptSeq
    ) {
      return;
    }
    const recordedAtSeq = allocateQueueTimelineSeq();
    guards.set(promptId, { ...guardMeta, recordedAtSeq });
    const updatedReceipt = recordPromptDelivery(
      target,
      { session_id: target, delivery_stage: "unconfirmed" },
      undefined,
      promptId,
      attemptSeq,
      recordedAtSeq,
      client,
    );
    if (!updatedReceipt) notifyDeliveryReceipts();
    return;
  }
  const recordedAtSeq = allocateQueueTimelineSeq();
  recordPromptDelivery(
    target,
    { session_id: target, delivery_stage: "unconfirmed" },
    undefined,
    undefined,
    attemptSeq,
    recordedAtSeq,
    client,
  );
}
function retireUnconfirmedGuard(
  target: string,
  promptId: string,
  clearReceipt: boolean,
  client?: HubApiClient,
  matchClient = false,
  observationSeq?: number,
): boolean {
  let changed = false;
  const guards = getUnconfirmedGuards(target, client);
  const existing = guards?.get(promptId);
  if (existing && observationSeq !== undefined && observationSeq <= existing.recordedAtSeq) {
    return false;
  }
  if (existing && (!matchClient || existing.apiClient === client)) {
    guards!.delete(promptId);
    if (guards!.size === 0) {
      const byTarget = getClientUnconfirmedTargets(client);
      byTarget?.delete(target);
      if (client && byTarget && byTarget.size === 0) {
        unconfirmedQueuedPromptsByClient.delete(client);
      }
    }
    changed = true;
  }
  if (clearReceipt) {
    const receipt = sessionDeliveryReceipts.get(target);
    if (
      receipt?.stage === "unconfirmed" &&
      receipt.unconfirmedPromptId === promptId &&
      (!matchClient || receipt.apiClient === client) &&
      (observationSeq === undefined || receipt.recordedAtSeq === undefined || observationSeq > receipt.recordedAtSeq)
    ) {
      const remainingGuards = getUnconfirmedGuards(target, client);
      const remainingPromptId = remainingGuards
        ? Array.from(remainingGuards.entries()).find(([, guard]) => !matchClient || guard.apiClient === client)?.[0]
        : undefined;
      if (remainingPromptId) {
        const remainingGuard = remainingGuards!.get(remainingPromptId);
        sessionDeliveryReceipts.set(target, {
          ...receipt,
          unconfirmedPromptId: remainingPromptId,
          recordedAtSeq: remainingGuard?.recordedAtSeq ?? receipt.recordedAtSeq,
          attemptSeq: remainingGuard?.attemptSeq ?? receipt.attemptSeq,
          apiClient: remainingGuard?.apiClient,
        });
      } else {
        sessionDeliveryReceipts.delete(target);
      }
      changed = true;
    }
  }
  return changed;
}
function resolveUnconfirmedGuard(
  guard: UnconfirmedQueuedPromptGuard,
  item: QueuedOperatorPrompt | undefined,
  opts: {
    controlled: boolean;
    observationCurrent: boolean;
    observationStartedSeq?: number;
    internalObservation: AuthoritativeQueueObservation | null;
    owner: TranscriptReadOwner;
    target: string;
  },
): GuardResolution {
  // Require positive evidence of a current observation started strictly after
  // the lost attempt before retiring any lost-reply guard (including refusal,
  // absence, or transient busy holds).
  const isFreshObservation = opts.controlled
    ? opts.observationCurrent &&
      opts.observationStartedSeq !== undefined &&
      opts.observationStartedSeq > guard.recordedAtSeq
    : Boolean(
        opts.internalObservation &&
          sameTranscriptOwner(opts.internalObservation.owner, opts.owner) &&
          opts.internalObservation.target === opts.target &&
          opts.internalObservation.startedSeq > guard.recordedAtSeq &&
          opts.internalObservation.completedSeq > guard.recordedAtSeq,
      );
  if (!isFreshObservation) {
    return "active";
  }
  if (item?.delivery_state === "refused") {
    return "retire_and_clear_receipt";
  }
  if (!item) {
    return "retire";
  }
  if (isTransientBusyHold(item)) {
    return "retire_and_clear_receipt";
  }
  return "active";
}
function reconcileApiUnconfirmedGuards(
  target: string,
  nextQueue: QueuedOperatorPrompt[],
  client: HubApiClient | undefined,
  startedSeq: number,
  completedSeq: number,
) {
  const guards = getUnconfirmedGuards(target, client);
  if (!guards || guards.size === 0) return;
  let changed = false;
  for (const [promptId, guard] of Array.from(guards.entries())) {
    if (guard.apiClient !== client) continue;
    const isFresh = startedSeq > guard.recordedAtSeq && completedSeq > guard.recordedAtSeq;
    if (!isFresh) continue;
    const item = nextQueue.find((row) => row.id === promptId);
    if (item?.delivery_state === "refused") {
      if (retireUnconfirmedGuard(target, promptId, true, client, true, startedSeq)) changed = true;
    } else if (!item) {
      if (retireUnconfirmedGuard(target, promptId, false, client, true, startedSeq)) changed = true;
    } else if (isTransientBusyHold(item)) {
      if (retireUnconfirmedGuard(target, promptId, true, client, true, startedSeq)) changed = true;
    }
  }
  if (changed) notifyDeliveryReceipts();
}

function isKnownPromptRefusal(error: unknown): boolean {
  // These endpoint statuses reject before dispatch. Other errors (including 5xx
  // and plain callback exceptions) cannot establish whether steering occurred.
  return error instanceof HubApiError &&
    [400, 401, 403, 404, 409, 413, 415].includes(error.status);
}
function maxDefinedSeq(a?: number, b?: number): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return Math.max(a, b);
}
function recordPromptDelivery(
  target: string,
  response?: PromptResponse,
  diagnosticScope?: string,
  unconfirmedPromptId?: string,
  attemptSeq?: number,
  recordedAtSeqOverride?: number,
  client?: HubApiClient,
): boolean {
  const text = promptDeliveryStatus(response);
  const promptId = diagnosticScope && !response?.queued ? response?.prompt_id : undefined;
  const existing = sessionDeliveryReceipts.get(target);
  const isUnconfirmed = response?.delivery_stage === "unconfirmed";
  const promoteQueuedToNonQueuedUnconfirmed = isUnconfirmed &&
    !unconfirmedPromptId &&
    existing?.stage === "unconfirmed" &&
    existing.apiClient === client &&
    Boolean(existing.unconfirmedPromptId);
  if (
    existing &&
    attemptSeq !== undefined &&
    existing.attemptSeq !== undefined &&
    attemptSeq < existing.attemptSeq &&
    (!isUnconfirmed || existing.stage === "unconfirmed" || existing.apiClient !== client) &&
    !promoteQueuedToNonQueuedUnconfirmed
  ) {
    return false;
  }
  if (attemptSeq !== undefined && !isUnconfirmed) {
    if (
      existing?.stage === "unconfirmed" &&
      existing.apiClient === client &&
      existing.recordedAtSeq !== undefined &&
      attemptSeq <= existing.recordedAtSeq
    ) {
      return false;
    }
    const targetGuards = getUnconfirmedGuards(target, client);
    if (targetGuards) {
      for (const guard of targetGuards.values()) {
        if (guard.recordedAtSeq >= attemptSeq) {
          return false;
        }
      }
    }
  }
  const preserveNonQueuedUnconfirmed = isUnconfirmed &&
    existing?.stage === "unconfirmed" &&
    existing.apiClient === client &&
    !existing.unconfirmedPromptId;
  const effectiveUnconfirmedPromptId =
    isUnconfirmed && !preserveNonQueuedUnconfirmed
      ? unconfirmedPromptId : undefined;
  const sameClientUnconfirmedMerge =
    promoteQueuedToNonQueuedUnconfirmed || preserveNonQueuedUnconfirmed;
  const incomingRecordedAtSeq = isUnconfirmed
    ? (recordedAtSeqOverride ?? allocateQueueTimelineSeq())
    : undefined;
  const recordedAtSeq = sameClientUnconfirmedMerge
    ? maxDefinedSeq(existing?.recordedAtSeq, incomingRecordedAtSeq)
    : incomingRecordedAtSeq;
  const effectiveAttemptSeq = isUnconfirmed && existing && existing.apiClient === client
    ? maxDefinedSeq(existing.attemptSeq, attemptSeq)
    : attemptSeq;
  if (text || promptId) sessionDeliveryReceipts.set(target, {
    stage: response?.delivery_stage,
    text: text ?? "",
    ...(promptId ? { promptId, diagnosticScope } : {}),
    ...(effectiveUnconfirmedPromptId ? { unconfirmedPromptId: effectiveUnconfirmedPromptId } : {}),
    ...(recordedAtSeq !== undefined ? { recordedAtSeq } : {}),
    ...(effectiveAttemptSeq !== undefined ? { attemptSeq: effectiveAttemptSeq } : {}),
    ...(client !== undefined ? { apiClient: client } : {}),
  });
  else sessionDeliveryReceipts.delete(target);
  notifyDeliveryReceipts();
  return true;
}
function recordPromptRefusal(target: string, client?: HubApiClient, attemptSeq?: number) {
  // A later refusal supersedes acceptance, but cannot resolve an earlier lost reply
  // or erase a newer attempt's receipt.
  const existing = sessionDeliveryReceipts.get(target);
  if (existing?.stage === "unconfirmed") return;
  if (
    existing &&
    attemptSeq !== undefined &&
    existing.attemptSeq !== undefined &&
    attemptSeq < existing.attemptSeq
  ) {
    return;
  }
  if (existing && existing.apiClient !== client) return;
  recordPromptDelivery(target, undefined, undefined, undefined, attemptSeq, undefined, client);
}
const pendingAttachmentReads = new Map<string, number>();
const draftListeners = new Set<
  (target: string, draft: SessionDraft | null, error?: string) => void
>();
function notifyDraft(target: string, draft: SessionDraft | null, error?: string) {
  for (const listener of draftListeners) listener(target, draft, error);
}
function saveSessionDraft(target: string, draft: SessionDraft) {
  sessionDraftMemory.set(target, draft);
  try {
    window.localStorage.setItem(DRAFT_STORAGE_PREFIX + target, draft.promptText);
  } catch {
    // Storage is optional; the in-memory draft still survives target switches.
  }
}

export const DRAFT_STORAGE_PREFIX = "ferrodeck.draft.";

function loadSessionDraft(targetKey: string): SessionDraft {
  const cached = targetKey ? sessionDraftMemory.get(targetKey) : undefined;
  if (cached) {
    return cached;
  }
  let storedText = "";
  try {
    if (targetKey && typeof window !== "undefined" && window.localStorage) {
      storedText = window.localStorage.getItem(DRAFT_STORAGE_PREFIX + targetKey) ?? "";
    }
  } catch {
    // Ignore storage errors.
  }
  return { promptText: storedText, attachments: [] };
}

function clearSessionDraft(targetKey: string): void {
  if (!targetKey) {
    return;
  }
  sessionDraftMemory.delete(targetKey);
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(DRAFT_STORAGE_PREFIX + targetKey);
    }
  } catch {
    // Ignore storage errors.
  }
}

function selectSessionDraft(target: string, restoredKey: string | null): { key: string; draft: SessionDraft } {
  if (restoredKey) {
    const draft = loadSessionDraft(restoredKey);
    if (draft.promptText || draft.attachments.length) return { key: restoredKey, draft };
  }
  return { key: target, draft: loadSessionDraft(target) };
}

let submissionDraftSequence = 0;

type TranscriptRefreshState = "loading" | "ready" | "stale" | "unavailable" | "denied";
interface TranscriptSnapshot {
  turns: TranscriptTurn[];
  owner: TranscriptReadOwner;
  concreteSessionId: string | null;
  availability?: AcpTranscriptAvailability | null;
  truncated?: boolean;
  totalTurns?: number | null;
}
function sameTranscriptOwner(a: TranscriptReadOwner | null, b: TranscriptReadOwner): boolean {
  return Boolean(
    a &&
      a.authEpoch === b.authEpoch &&
      a.selectionEpoch === b.selectionEpoch &&
      a.agentKey === b.agentKey &&
      a.sessionId === b.sessionId &&
      a.resetEpoch === b.resetEpoch &&
      (a.sessionProtocol ?? null) === (b.sessionProtocol ?? null) &&
      (a.acpSessionId ?? null) === (b.acpSessionId ?? null) &&
      (a.acpTranscriptEpoch ?? null) === (b.acpTranscriptEpoch ?? null),
  );
}

export interface ChatPaneProps {
  /** The shared project list, passed on to the agent settings modal. */
  projects?: readonly ProjectSummary[];
  agentName?: string | null;
  agentDisplayName?: string | null;
  agentRole?: string | null;
  agentProject?: string | null;
  agentExtraAreas?: string[];
  areas?: readonly AreaRecord[];
  adapter?: string | null;
  model?: string | null;
  thinkingLevel?: string | null;
  availableModels?: string[] | null;
  /** Effective execution mode reported for the session (`auto`, `yolo`, `plan`, `default`, `accept-edits`, or a vendor value). */
  executionMode?: string | null;
  /** Hydration acceptance status for hosted/spun-up/remodeled sessions (`confirmed` | `unconfirmed` | `failed`). */
  hydrationStatus?: HydrationStatus | null;
  /** Whether the startup/remodel hydration prompt was handed to the vendor adapter. */
  hydrationDispatched?: boolean;
  /** Ephemeral hydration guidance warnings from the most recent spin-up, restart, or remodel response. */
  hydrationWarnings?: string[];
  /** A null observation means the hosted launch version is unknown. */
  hostedVendorVersions?: HostedVendorVersions | null;
  terminalTarget?: NativeMenuTarget;
  sessionId?: string | null;
  turns?: TranscriptTurn[];
  /** Server-measured context usage; estimates apply when absent. */
  contextUsage?: SessionContextUsage | null;
  /** Vendor account quota/allowance usage when reported by the adapter/hub. */
  quotaUsage?: SessionQuotaUsage | null;
  /** Process liveness state (`alive`, `stale`, `dead`) passed on to the agent settings modal. */
  livenessState?: "alive" | "stale" | "dead" | null;
  isBusy?: boolean;
  /** Active work observed by the transcript owner, independently of queue admission. */
  isWorking?: boolean;
  inFlightUnconfirmed?: boolean;
  queue?: QueuedOperatorPrompt[];
  queueEpoch?: string;
  queueUnavailable?: boolean;
  queueObservationCurrent?: boolean;
  queueObservationStartedSeq?: number;
  queueDiagnosticScope?: string;
  transcriptRefreshState?: TranscriptRefreshState;
  transcriptAvailability?: AcpTranscriptAvailability | null;
  transcriptTruncated?: boolean;
  transcriptTotalTurns?: number | null;
  transcriptUnavailableReason?: string | null;
  uncertainPermissionFences?: readonly AcpUncertainPermissionFence[];
  uncertainPermissionFencesCount?: number;
  onResetSession?: (targetId: string, mode: ClearSessionMode) => Promise<unknown>;
  loading?: boolean;
  error?: string | null;
  wsConnected?: boolean;
  slashCommands?: SlashCommandEntry[];
  agentSettingsOpen?: boolean;
  onOpenAgentSettings?: () => void;
  onCloseAgentSettings?: () => void;
  returnToSettingsLabel?: string | null;
  onReturnToSettings?: () => void;
  /** Who is operating FerroDeck; passed on to the agent settings modal. */
  authority?: HubAuthority | null;
  splitView?: boolean;
  onToggleSplitView?: () => void;
  onOpenMobileRoster?: () => void;
  mobileSidebarOpen?: boolean;
  onRefresh?: () => void;
  /** Live App auth epoch, or null once sign-out begins. Available after unmount. */
  getPromptAuthEpoch?: () => number | null;
  onSendPrompt?: (
    targetSessionOrAgentId: string,
    payload: PromptRequest,
  ) => Promise<unknown> | void;
  onSendQueuedNow?: (promptId: string) => Promise<unknown> | void;
  onCancelQueued?: (promptId: string) => Promise<unknown> | void;
  onUpdateQueued?: (promptId: string, prompt: string) => Promise<unknown> | void;
  onDecommissionSession?: (
    mode: DecommissionMode,
  ) => Promise<DecommissionSessionResponse | unknown> | void;
  onInterruptSession?: () => Promise<InterruptSessionResponse | unknown> | void;
  onSetSessionModel?: (
    model: string,
    thinkingLevel?: string | null,
  ) => Promise<SetSessionModelResponse | unknown> | void;
  onOpenArtifact?: (pathOrUrl: string) => void;
  onOpenHelpTopic?: (topic: HelpTopicId) => void;
  /** Record #103: Live permission-prompt interception & channel-honest remote approval cards. */
  pendingPermissionPrompts?: PendingPermissionPromptItem[];
  onRespondPermissionPrompt?: (
    item: PendingPermissionPromptItem,
    decision: PermissionResponseDecision,
  ) => Promise<void> | void;
  /** Phase 2C: Opt-in experimental ACP transport metadata & live controls. */
  sessionProtocol?: SessionProtocolKind | null;
  acpSessionId?: string | null;
  acpTranscriptEpoch?: string | null;
  acpConfig?: InteractiveSessionConfig | null;
  acpOperationSupport?: InteractiveOperationSupport | null;
  acpUsage?: InteractiveUsageSnapshot | null;
  acpPendingPermissions?: InteractivePendingPermission[];
  onRespondAcpPermission?: (
    permissionId: string,
    decision: AcpPermissionDecision,
  ) => Promise<AcpPermissionRespondResponse | void>;
  onSetAcpModel?: (
    body: AcpSetModelRequest,
  ) => Promise<AcpConfigMutationResponse | void>;
  onSetAcpMode?: (
    body: AcpSetModeRequest,
  ) => Promise<AcpConfigMutationResponse | void>;
  wsClient?: Pick<HubWsClient, "subscribe">;
  apiClient?: HubApiClient;
}

function fileToPromptAttachment(file: File): Promise<PromptAttachment> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const commaIdx = result.indexOf(",");
      const data_base64 = commaIdx >= 0 ? result.slice(commaIdx + 1) : result;
      resolve({
        name: file.name || "attachment",
        media_type: file.type || "application/octet-stream",
        data_base64,
      });
    };
    reader.onerror = () => {
      reject(new Error(`Failed to read file ${file.name}`));
    };
    reader.readAsDataURL(file);
  });
}

export const COMPOSER_MIN_HEIGHT_PX = 36;
export const COMPOSER_MAX_HEIGHT_PX = 420;

export const ChatPane: React.FC<ChatPaneProps> = ({
  projects,
  agentName,
  agentDisplayName,
  agentRole = null,
  agentProject = null,
  agentExtraAreas,
  areas,
  adapter,
  model = null,
  thinkingLevel = null,
  availableModels = null,
  executionMode,
  hydrationStatus,
  hydrationDispatched,
  hydrationWarnings,
  hostedVendorVersions,
  terminalTarget,
  sessionId,
  turns,
  contextUsage = null,
  quotaUsage = null,
  livenessState = null,
  isBusy,
  isWorking,
  inFlightUnconfirmed,
  queue,
  queueEpoch,
  queueUnavailable,
  queueObservationCurrent,
  queueObservationStartedSeq,
  queueDiagnosticScope,
  transcriptRefreshState,
  transcriptAvailability,
  transcriptTruncated,
  transcriptTotalTurns,
  transcriptUnavailableReason,
  uncertainPermissionFences,
  uncertainPermissionFencesCount,
  onResetSession,
  loading = false,
  error = null,
  wsConnected = false,
  slashCommands,
  agentSettingsOpen,
  onOpenAgentSettings,
  onCloseAgentSettings,
  returnToSettingsLabel = null,
  onReturnToSettings,
  authority = null,
  splitView = false,
  onToggleSplitView,
  onOpenMobileRoster,
  mobileSidebarOpen = false,
  onRefresh,
  getPromptAuthEpoch,
  onSendPrompt,
  onSendQueuedNow,
  onCancelQueued,
  onUpdateQueued,
  onDecommissionSession,
  onInterruptSession,
  onSetSessionModel,
  onOpenArtifact,
  onOpenHelpTopic,
  pendingPermissionPrompts,
  onRespondPermissionPrompt,
  sessionProtocol = null,
  acpSessionId = null,
  acpTranscriptEpoch,
  acpConfig = null,
  acpOperationSupport = null,
  acpUsage = null,
  acpPendingPermissions,
  onRespondAcpPermission,
  onSetAcpModel,
  onSetAcpMode,
  wsClient,
  apiClient,
}) => {
  const readGuard = React.useRef(createTranscriptReadGuard()).current;
  const acpTracker = React.useRef(createAcpIncarnationTracker()).current;
  const token = apiClient?.getToken();
  const principal = authority?.tier === "owner" ? authority.login : authority?.agent;
  const identityRef = React.useRef({
    apiClient,
    token,
    tier: authority?.tier,
    principal,
    agentName,
    sessionId,
    sessionProtocol,
    acpSessionId,
    acpTranscriptEpoch,
  });
  const getAuthEpochRef = React.useRef(getPromptAuthEpoch);
  getAuthEpochRef.current = getPromptAuthEpoch;
  const ownerRef = React.useRef<TranscriptReadOwner>({
    authEpoch: 0,
    selectionEpoch: 0,
    agentKey: agentName || "",
    sessionId: sessionId || null,
    resetEpoch: 0,
    sessionProtocol: sessionProtocol ?? null,
    acpSessionId: acpSessionId ?? null,
    acpTranscriptEpoch: acpTranscriptEpoch ?? null,
  });
  const resetPendingRef = React.useRef(false);
  const previousIdentity = identityRef.current;
  const authChanged = previousIdentity.apiClient !== apiClient || previousIdentity.token !== token ||
    previousIdentity.tier !== authority?.tier || previousIdentity.principal !== principal;
  if (authChanged) {
    resetAcpIncarnationTracker(acpTracker);
  }
  const incarnationObs = observeSessionIncarnation(acpTracker, {
    sessionId: sessionId || null,
    sessionProtocol,
    acpSessionId,
    acpTranscriptEpoch,
  });
  const trimmedSessionId = sessionId ? sessionId.trim() : "";
  const trackedState = trimmedSessionId ? acpTracker.sessions.get(trimmedSessionId) : undefined;
  const effectiveProtocol = sessionProtocol ?? trackedState?.sessionProtocol ?? null;
  const effectiveAcpSessionId = acpSessionId ?? trackedState?.acpSessionId ?? null;
  const selectionChanged =
    previousIdentity.agentName !== agentName ||
    previousIdentity.sessionId !== sessionId ||
    incarnationObs.changed ||
    (ownerRef.current.sessionProtocol ?? null) !== effectiveProtocol ||
    (ownerRef.current.acpSessionId ?? null) !== effectiveAcpSessionId ||
    (ownerRef.current.acpTranscriptEpoch ?? null) !== (incarnationObs.effectiveEpoch ?? null);
  if (authChanged || selectionChanged) {
    resetPendingRef.current = false;
    readGuard.invalidate();
    ownerRef.current = {
      ...ownerRef.current,
      authEpoch: ownerRef.current.authEpoch + Number(authChanged),
      selectionEpoch: ownerRef.current.selectionEpoch + Number(selectionChanged),
      agentKey: agentName || "",
      sessionId: sessionId || null,
      sessionProtocol: effectiveProtocol,
      acpSessionId: effectiveAcpSessionId,
      acpTranscriptEpoch: incarnationObs.effectiveEpoch,
    };
    identityRef.current = {
      apiClient,
      token,
      tier: authority?.tier,
      principal,
      agentName,
      sessionId,
      sessionProtocol,
      acpSessionId,
      acpTranscriptEpoch,
    };
  }
  const owner = ownerRef.current;
  const [snapshot, setSnapshotState] = React.useState<TranscriptSnapshot | null>(null);
  const snapshotRef = React.useRef(snapshot);
  const setSnapshot = (next: TranscriptSnapshot | null) => {
    snapshotRef.current = next;
    setSnapshotState(next);
  };
  const [metadataOwner, setMetadataOwnerState] = React.useState<TranscriptReadOwner | null>(null);
  const metadataOwnerRef = React.useRef(metadataOwner);
  const setMetadataOwner = (next: TranscriptReadOwner | null) => {
    metadataOwnerRef.current = next;
    setMetadataOwnerState(next);
  };
  const [readState, setReadState] = React.useState<{
    owner: TranscriptReadOwner;
    status: TranscriptRefreshState;
    unavailableReason?: string | null;
  } | null>(null);
  const [confirmedPrompts, setConfirmedPrompts] = React.useState<{
    owner: TranscriptReadOwner; turns: TranscriptTurn[];
  } | null>(null);
  const [resetReadEpoch, setResetReadEpoch] = React.useState<number | null>(null);
  const [permPromptOverrides, setPermPromptOverrides] = React.useState<
    Record<string, PendingPermissionPromptItem["status"]>
  >({});
  const [permResolutionStatus, setPermResolutionStatus] = React.useState<
    string | null
  >(null);

  const isAcpSession = sessionProtocol === "acp_v1_stdio";
  const [liveAcpState, setLiveAcpState] = React.useState<{
    sessionId: string | null;
    config: InteractiveSessionConfig | null;
    operationSupport: InteractiveOperationSupport | null;
    usage: InteractiveUsageSnapshot | null;
    permissions: InteractivePendingPermission[] | null;
    lastOutcome: AcpPermissionOutcomeNotice | null;
  }>({
    sessionId: sessionId ?? null,
    config: null,
    operationSupport: null,
    usage: null,
    permissions: null,
    lastOutcome: null,
  });

  React.useEffect(() => {
    setLiveAcpState({
      sessionId: sessionId ?? null,
      config: null,
      operationSupport: null,
      usage: null,
      permissions: null,
      lastOutcome: null,
    });
  }, [sessionId, sessionProtocol]);

  React.useEffect(() => {
    if (!isAcpSession || !sessionId || !apiClient) return;
    let cancelled = false;
    const targetId = sessionId;
    if (typeof apiClient.getAcpSessionConfig === "function") {
      apiClient
        .getAcpSessionConfig(targetId)
        .then((res) => {
          if (cancelled) return;
          setLiveAcpState((prev) =>
            prev.sessionId === targetId
              ? {
                  ...prev,
                  config: res.config ?? prev.config,
                  operationSupport: res.operation_support ?? prev.operationSupport,
                  usage: res.usage ?? prev.usage,
                }
              : prev,
          );
        })
        .catch(() => {
          // Leave prop/fallback ACP state untouched on transient read failures.
        });
    }
    if (typeof apiClient.getSessionPermissions === "function") {
      apiClient
        .getSessionPermissions(targetId)
        .then((res) => {
          if (cancelled) return;
          if (Array.isArray(res.permissions)) {
            setLiveAcpState((prev) =>
              prev.sessionId === targetId
                ? { ...prev, permissions: res.permissions }
                : prev,
            );
          }
        })
        .catch(() => {
          // Leave prop/fallback permissions untouched on transient read failures.
        });
    }
    return () => {
      cancelled = true;
    };
  }, [isAcpSession, sessionId, apiClient]);

  React.useEffect(() => {
    if (!isAcpSession || !sessionId || !wsClient) return;
    const targetId = sessionId;
    const handleAcpFrame = (frame: { event?: string; data?: unknown }) => {
      if (!frame || typeof frame.event !== "string" || !frame.data || typeof frame.data !== "object") {
        return;
      }
      const data = frame.data as Record<string, unknown>;
      if (data.session_id !== targetId) return;
      if (frame.event === "acp.permission_requested" && data.permission && typeof data.permission === "object") {
        const perm = data.permission as InteractivePendingPermission;
        const reqId = perm.request?.request_id;
        if (!reqId) return;
        setLiveAcpState((prev) => {
          if (prev.sessionId !== targetId) return prev;
          const base = prev.permissions ?? acpPendingPermissions ?? [];
          const next = [
            ...base.filter((item) => item.request.request_id !== reqId),
            perm,
          ];
          return { ...prev, permissions: next };
        });
      } else if (frame.event === "acp.permission_resolved" && typeof data.permission_id === "string") {
        const permId = data.permission_id;
        const outcomeRaw = data.outcome;
        const outcome: AcpPermissionOutcome =
          outcomeRaw === "confirmed" ||
          outcomeRaw === "cancelled_or_expired" ||
          outcomeRaw === "outcome_unknown"
            ? outcomeRaw
            : "outcome_unknown";
        const frameDetail =
          typeof data.detail === "string" && data.detail ? data.detail : null;
        setLiveAcpState((prev) => {
          if (prev.sessionId !== targetId) return prev;
          const base = prev.permissions ?? acpPendingPermissions ?? [];
          const nextPermissions =
            outcome === "outcome_unknown"
              ? base
              : base.filter((item) => item.request.request_id !== permId);
          const preservedDetail =
            prev.lastOutcome?.permissionId === permId &&
            prev.lastOutcome.outcome === outcome
              ? (prev.lastOutcome.detail ?? null)
              : null;
          return {
            ...prev,
            permissions: nextPermissions,
            lastOutcome: {
              permissionId: permId,
              outcome,
              detail: frameDetail ?? preservedDetail,
            },
          };
        });
      } else if (frame.event === "acp.config_updated" && data.config && typeof data.config === "object") {
        const nextConfig = data.config as InteractiveSessionConfig;
        setLiveAcpState((prev) =>
          prev.sessionId === targetId ? { ...prev, config: nextConfig } : prev,
        );
      } else if (frame.event === "acp.usage_updated" && data.usage && typeof data.usage === "object") {
        const nextUsage = data.usage as InteractiveUsageSnapshot;
        setLiveAcpState((prev) =>
          prev.sessionId === targetId ? { ...prev, usage: nextUsage } : prev,
        );
      }
    };
    const unsubAcp = wsClient.subscribe("acp", handleAcpFrame);
    const unsubSessions = wsClient.subscribe("sessions", handleAcpFrame);
    const unsubSession = wsClient.subscribe("session", handleAcpFrame);
    return () => {
      unsubAcp();
      unsubSessions();
      unsubSession();
    };
  }, [isAcpSession, sessionId, wsClient, acpPendingPermissions]);

  const liveMatchesSession = liveAcpState.sessionId === (sessionId ?? null);
  const effectiveAcpConfig =
    (liveMatchesSession ? liveAcpState.config : null) ?? acpConfig ?? null;
  const effectiveAcpOperationSupport =
    (liveMatchesSession ? liveAcpState.operationSupport : null) ??
    acpOperationSupport ??
    null;
  const effectiveAcpUsage =
    (liveMatchesSession ? liveAcpState.usage : null) ?? acpUsage ?? null;
  const effectiveAcpPermissions =
    (liveMatchesSession ? liveAcpState.permissions : null) ??
    acpPendingPermissions ??
    [];
  const effectiveAcpLastOutcome = liveMatchesSession
    ? liveAcpState.lastOutcome
    : null;
  const [internalIsBusy, setInternalIsBusy] = React.useState<boolean>(false);
  const [internalIsWorking, setInternalIsWorking] = React.useState<boolean | undefined>(undefined);
  const [internalInFlightUnconfirmed, setInternalInFlightUnconfirmed] = React.useState(false);
  const [internalQueue, setInternalQueue] = React.useState<QueuedOperatorPrompt[]>([]);
  const [internalQueueEpoch, setInternalQueueEpoch] = React.useState<string>();
  const [internalQueueUnavailable, setInternalQueueUnavailable] = React.useState<boolean>(false);
  const [internalUncertainPermissionFences, setInternalUncertainPermissionFences] =
    React.useState<AcpUncertainPermissionFence[]>([]);
  const [internalUncertainPermissionFencesCount, setInternalUncertainPermissionFencesCount] =
    React.useState<number>(0);
  const [internalQueueObservation, setInternalQueueObservation] =
    React.useState<AuthoritativeQueueObservation | null>(null);
  const inFlightSendNowRef = React.useRef<Set<string>>(new Set());
  const [inFlightSendNowKeys, setInFlightSendNowKeys] = React.useState<Set<string>>(() => new Set());
  const [editingQueueId, setEditingQueueId] = React.useState<string | null>(null);
  const [editingQueueText, setEditingQueueText] = React.useState<string>("");
  const [internalLoading, setInternalLoading] = React.useState<boolean>(false);
  const [internalError, setInternalError] = React.useState<string | null>(null);
  const [internalContextUsage, setInternalContextUsage] =
    React.useState<SessionContextUsage | null>(null);
  const [internalQuotaUsage, setInternalQuotaUsage] =
    React.useState<SessionQuotaUsage | null>(null);
  const [compacting, setCompacting] = React.useState<boolean>(false);
  const [compactFeedback, setCompactFeedback] = React.useState<string | null>(null);
  const [modelSwitchFeedback, setModelSwitchFeedback] = React.useState<string | null>(null);
  const [internalAgentSettingsOpen, setInternalAgentSettingsOpen] =
    React.useState<boolean>(false);
  const [clearModalOpen, setClearModalOpen] = React.useState<boolean>(false);
  const [clearHelpVisible, setClearHelpVisible] = React.useState<boolean>(false);
  const [clearing, setClearing] = React.useState<boolean>(false);
  const clearHelpTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const [decommissionModalOpen, setDecommissionModalOpen] = React.useState<boolean>(false);
  const [decommissionHelpVisible, setDecommissionHelpVisible] = React.useState<boolean>(false);
  // Second step of "Decommission" (teardown): the operator confirms before the session stops.
  const [decommissionConfirmOpen, setDecommissionConfirmOpen] = React.useState<boolean>(false);
  const [decommissioning, setDecommissioning] = React.useState<boolean>(false);
  const decommissionHelpTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const [interruptArmed, setInterruptArmed] = React.useState<boolean>(false);
  const [interrupting, setInterrupting] = React.useState<boolean>(false);
  const interruptTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const [switchingModel, setSwitchingModel] = React.useState<boolean>(false);
  const [composerHeight, setComposerHeight] = React.useState<number>(() =>
    typeof window !== "undefined" && window.innerWidth < PHONE_MAX_VIEWPORT_PX ? 48 : 80,
  );
  const [isMobileComposer, setIsMobileComposer] = React.useState<boolean>(() => {
    if (typeof window === "undefined") return false;
    if (window.innerWidth < PHONE_MAX_VIEWPORT_PX) return true;
    if (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0) return true;
    if (
      typeof window.matchMedia === "function" &&
      window.matchMedia("(pointer: coarse)").matches
    ) {
      return true;
    }
    return false;
  });
  React.useEffect(() => {
    const syncMobileComposer = () => {
      if (typeof window === "undefined") return;
      const touchOrMobile =
        window.innerWidth < PHONE_MAX_VIEWPORT_PX ||
        (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0) ||
        (typeof window.matchMedia === "function" &&
          window.matchMedia("(pointer: coarse)").matches);
      setIsMobileComposer(touchOrMobile);
    };
    syncMobileComposer();
    window.addEventListener("resize", syncMobileComposer);
    return () => window.removeEventListener("resize", syncMobileComposer);
  }, []);
  const resizeCleanupRef = React.useRef<(() => void) | null>(null);
  const [internalSlashCommands, setInternalSlashCommands] =
    React.useState<SlashCommandEntry[]>(DEFAULT_SLASH_COMMANDS);
  const [slashMenuDismissed, setSlashMenuDismissed] = React.useState<boolean>(false);
  const [slashActiveIndex, setSlashActiveIndex] = React.useState<number>(0);

  const [filterQuery, setFilterQuery] = React.useState<string>("");
  const [visibleTurnLimit, setVisibleTurnLimit] = React.useState<number>(100);
  const [sinceLastPromptExpanded, setSinceLastPromptExpanded] =
    React.useState<boolean>(false);
  const [sinceLastPromptCategory, setSinceLastPromptCategory] = React.useState<
    "all" | "replies" | "tools" | "wire"
  >("all");
  useActiveTimeZone();
  const targetSessionOrAgent = sessionId || agentName || "";
  // A raw target is external data. Reserve a distinct namespace for restored drafts.
  const defaultDraftKey = targetSessionOrAgent.startsWith("\0") ? `\0session.${targetSessionOrAgent}` : targetSessionOrAgent;
  const recoveryScope = authority?.tier === "owner" && apiClient && targetSessionOrAgent
    ? parkedPromptDraftScope(apiClient.getBaseUrl(), authority.login, agentName?.trim().toLowerCase() || targetSessionOrAgent)
    : null;
  const restoredDraftKey = recoveryScope ? `\0restored.${recoveryScope}${encodeURIComponent(targetSessionOrAgent)}` : null;
  const [draftKey, setDraftKey] = React.useState(() => selectSessionDraft(defaultDraftKey, restoredDraftKey).key);
  const [promptText, setPromptText] = React.useState(() => loadSessionDraft(draftKey).promptText);
  const [alwaysSendNow, setAlwaysSendNow] = React.useState<boolean>(() =>
    readInitialAlwaysSendNow(),
  );
  const [attachments, setAttachments] = React.useState(() => loadSessionDraft(draftKey).attachments);
  // Load the next draft before commit so no effect can persist it under the
  // wrong owner or session during a selection or authentication change.
  const draftIdentity = restoredDraftKey ?? defaultDraftKey;
  const [previousDraftIdentity, setPreviousDraftIdentity] = React.useState(draftIdentity);
  if (previousDraftIdentity !== draftIdentity) {
    const { key, draft } = selectSessionDraft(defaultDraftKey, restoredDraftKey);
    setPreviousDraftIdentity(draftIdentity);
    setDraftKey(key);
    setPromptText(draft.promptText);
    setAttachments(draft.attachments);
  }
  const currentDraftKeyRef = React.useRef(draftKey);
  currentDraftKeyRef.current = draftKey;
  // Tracks the live target so async completions can tell whether the composer
  // still belongs to the agent/session they were started for.
  const currentTargetRef = React.useRef<string>(targetSessionOrAgent);
  currentTargetRef.current = targetSessionOrAgent;
  const modelTargetGeneration = React.useRef(0);
  const modelTargetRef = React.useRef(targetSessionOrAgent);
  if (modelTargetRef.current !== targetSessionOrAgent) {
    modelTargetRef.current = targetSessionOrAgent;
    modelTargetGeneration.current += 1;
  }
  React.useEffect(() => {
    setSwitchingModel(false);
    setModelSwitchFeedback(null);
    setCompactFeedback(null);
    setSubmitError(null);
  }, [targetSessionOrAgent]);
  const [promptUpdates, refreshPendingPrompts] = React.useReducer((n: number) => n + 1, 0);
  React.useEffect(() => {
    pendingPromptListeners.add(refreshPendingPrompts);
    deliveryReceiptListeners.add(refreshPendingPrompts);
    // A send could have begun between render and subscription.
    refreshPendingPrompts();
    return () => {
      pendingPromptListeners.delete(refreshPendingPrompts);
      deliveryReceiptListeners.delete(refreshPendingPrompts);
    };
  }, []);
  const submitting = Boolean(targetSessionOrAgent && pendingPrompts.has(targetSessionOrAgent));
  const rawDeliveryReceipt = sessionDeliveryReceipts.get(targetSessionOrAgent);
  const deliveryReceipt = rawDeliveryReceipt?.apiClient === apiClient ? rawDeliveryReceipt : undefined;
  const promptDiagnosticScope = JSON.stringify([queueDiagnosticScope ?? owner, apiClient?.getPrincipalKey?.()]);
  const [submitError, setSubmitError] = React.useState<string | null>(null);
  const [sendErrorsByTarget, setSendErrorsByTarget] = React.useState<Record<string, string>>(
    () => Object.fromEntries(sessionSendErrors),
  );
  const mountedRef = React.useRef(false);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const draftRef = React.useRef({ promptText, attachments });
  draftRef.current = { promptText, attachments };

  React.useEffect(() => {
    const listener = (target: string, draft: SessionDraft | null, error?: string) => {
      if (error) setSendErrorsByTarget((prev) => ({ ...prev, [target]: error }));
      if (draft && currentDraftKeyRef.current === target) {
        draftRef.current = draft;
        setPromptText(draft.promptText);
        setAttachments(draft.attachments);
      }
    };
    draftListeners.add(listener);
    return () => { draftListeners.delete(listener); };
  }, []);

  const scrollContainerRef = React.useRef<HTMLDivElement | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const textareaRef = React.useRef<HTMLTextAreaElement | null>(null);
  const prevTargetRef = React.useRef<string>("");
  const prevWsConnectedRef = React.useRef<boolean>(Boolean(wsConnected));
  const prevTurnCountRef = React.useRef<number>(0);
  const prevLastTurnKeyRef = React.useRef<string>("");
  const isNearBottomRef = React.useRef<boolean>(true);

  const snapshotMatches = sameTranscriptOwner(snapshot?.owner ?? null, owner);
  const readStateMatches = sameTranscriptOwner(readState?.owner ?? null, owner);
  const effectiveRefreshState = transcriptRefreshState ?? (
    turns !== undefined ? "ready" : readStateMatches ? readState!.status : "loading"
  );
  const observedTurns = snapshotMatches ? snapshot!.turns : [];
  const optimisticTurns = sameTranscriptOwner(confirmedPrompts?.owner ?? null, owner) ? confirmedPrompts!.turns : [];
  const effectiveTurns = turns ?? [...observedTurns, ...optimisticTurns];
  const metadataMatches = sameTranscriptOwner(metadataOwner, owner);
  const effectiveIsBusy = isBusy ?? (metadataMatches ? internalIsBusy : false);
  const effectiveInFlightUnconfirmed = inFlightUnconfirmed ?? (metadataMatches && internalInFlightUnconfirmed);
  const effectiveIsWorkingProp = isWorking ?? (metadataMatches ? internalIsWorking : undefined);
  const observedQueue = queue ?? (metadataMatches ? internalQueue : []);
  const queueEpochEvidence = queueEpoch ?? (metadataMatches ? internalQueueEpoch : undefined);
  const effectiveQueueUnavailable =
    queueUnavailable ?? (metadataMatches ? internalQueueUnavailable : false);
  const effectiveUncertainPermissionFences =
    uncertainPermissionFences ?? (metadataMatches ? internalUncertainPermissionFences : []);
  const effectiveUncertainPermissionFencesCount = Math.max(
    uncertainPermissionFencesCount ??
      (metadataMatches ? internalUncertainPermissionFencesCount : 0),
    effectiveUncertainPermissionFences.length,
  );
  const isAcpEffective = isAcpSession || owner.sessionProtocol === "acp_v1_stdio";
  const isActivelyWorking =
    effectiveIsWorkingProp ??
    (effectiveIsBusy &&
      !effectiveInFlightUnconfirmed &&
      effectiveUncertainPermissionFencesCount === 0 &&
      !effectiveQueueUnavailable &&
      !(isAcpEffective && effectiveRefreshState === "unavailable"));
  const activityLabel = isActivelyWorking
    ? "Busy · Working"
    : effectiveIsBusy
      ? "Busy · Waiting for confirmation"
      : effectiveQueueUnavailable
        ? "Queue status unavailable"
        : "Idle";
  const effectiveTranscriptAvailability: AcpTranscriptAvailability | null =
    transcriptAvailability !== undefined
      ? transcriptAvailability
      : snapshotMatches
        ? (snapshot?.availability ?? null)
        : null;
  const effectiveTranscriptTruncated =
    transcriptTruncated !== undefined
      ? Boolean(transcriptTruncated)
      : snapshotMatches
        ? Boolean(snapshot?.truncated)
        : false;
  const effectiveTranscriptTotalTurns =
    transcriptTotalTurns !== undefined
      ? transcriptTotalTurns
      : snapshotMatches
        ? (snapshot?.totalTurns ?? null)
        : null;
  const effectiveUnavailableReason =
    transcriptUnavailableReason !== undefined
      ? transcriptUnavailableReason
      : readStateMatches
        ? (readState?.unavailableReason ?? null)
        : null;
  const isPartialHistory = effectiveTranscriptAvailability === "partial";
  const observedTurnCountForTruncation = turns !== undefined ? turns.length : observedTurns.length;
  const isWindowTruncated =
    effectiveTranscriptTotalTurns !== null &&
    effectiveTranscriptTotalTurns > observedTurnCountForTruncation;
  const isHistoryTruncated = effectiveTranscriptTruncated || isWindowTruncated;
  const isQueueObserved =
    !effectiveQueueUnavailable &&
    (queueObservationCurrent ?? (queue !== undefined || effectiveRefreshState === "ready"));
  const targetUnconfirmedGuards = targetSessionOrAgent ? getUnconfirmedGuards(targetSessionOrAgent, apiClient) : undefined;
  const activeUnconfirmedIds = new Set<string>();
  const guardsToRetire: Array<[string, boolean, number | undefined]> = [];
  if (targetSessionOrAgent && targetUnconfirmedGuards) {
    for (const [promptId, guard] of targetUnconfirmedGuards) {
      if (guard.apiClient !== apiClient) continue;
      const item = observedQueue.find((row) => row.id === promptId);
      const resolution = resolveUnconfirmedGuard(guard, item, {
        controlled: queue !== undefined,
        observationCurrent: queueObservationCurrent === true,
        observationStartedSeq: queueObservationStartedSeq,
        internalObservation: internalQueueObservation,
        owner,
        target: targetSessionOrAgent,
      });
      if (resolution === "active") {
        activeUnconfirmedIds.add(promptId);
      } else {
        const observationSeq = queue !== undefined
          ? queueObservationStartedSeq
          : internalQueueObservation?.startedSeq;
        guardsToRetire.push([promptId, resolution === "retire_and_clear_receipt", observationSeq]);
      }
    }
  }
  const retireKey = guardsToRetire.length > 0 ? JSON.stringify(guardsToRetire) : "";
  React.useEffect(() => {
    if (!targetSessionOrAgent || !retireKey) return;
    const plan = JSON.parse(retireKey) as Array<[string, boolean, number | undefined]>;
    let changed = false;
    for (const [promptId, clearReceipt, observationSeq] of plan) {
      if (retireUnconfirmedGuard(targetSessionOrAgent, promptId, clearReceipt, apiClient, true, observationSeq)) {
        changed = true;
      }
    }
    if (changed) notifyDeliveryReceipts();
  }, [retireKey, targetSessionOrAgent, apiClient]);
  const clearingCurrentUnconfirmedReceipt = Boolean(
    deliveryReceipt?.stage === "unconfirmed" &&
    deliveryReceipt.unconfirmedPromptId &&
    guardsToRetire.some(([promptId, clearReceipt, observationSeq]) =>
      clearReceipt &&
      promptId === deliveryReceipt.unconfirmedPromptId &&
      (observationSeq === undefined || deliveryReceipt.recordedAtSeq === undefined || observationSeq > deliveryReceipt.recordedAtSeq),
    ) &&
    activeUnconfirmedIds.size === 0,
  );
  const effectiveDeliveryReceipt = clearingCurrentUnconfirmedReceipt ? undefined : deliveryReceipt;
  const deliveryStatus = effectiveDeliveryReceipt?.text;
  const receiptPromptId = effectiveDeliveryReceipt?.diagnosticScope === promptDiagnosticScope
    ? effectiveDeliveryReceipt?.promptId : undefined;
  const effectiveQueue = observedQueue.filter((item) =>
    !item.retained_as_draft || canRemoveRecoveredPrompt(item, authority),
  ).map((item) =>
    // A composer-held prompt is known not to have landed, so a lost-reply fence must not mask it as unconfirmed (#496).
    item.retained_as_draft || isComposerHeldPrompt(item) ? item :
    activeUnconfirmedIds.has(item.id)
      ? { ...item, delivery_state: "unconfirmed" as const } : item,
  );
  const effectiveLoading = loading || (turns === undefined && (!readStateMatches || internalLoading));
  const effectiveError = error ?? (readStateMatches ? internalError : null);

  // Async callbacks retain their dispatch owner; they cannot borrow a later render's authority.
  const isCurrentOperation = () => mountedRef.current && !resetPendingRef.current &&
    sameTranscriptOwner(owner, ownerRef.current) && identityRef.current.apiClient === apiClient &&
    apiClient?.getToken() === token;

  const parkedDrafts = React.useMemo(() => recoveryScope ? readParkedPromptDrafts(recoveryScope) : [], [recoveryScope, promptUpdates]);
  const retainedDrafts: ParkedPromptDraft[] = !recoveryScope || !queueEpochEvidence ? [] : observedQueue
    .filter((item) => item.retained_as_draft && item.delivery_state === "refused")
    .map((item) => ({
      id: item.id, sessionId: item.session_id, epoch: queueEpochEvidence,
      text: item.prompt, queuedText: item.prompt,
      files: (item.attachments ?? []).map(({ name, media_type, url }) => ({ name, media_type, url })),
      recovery: item.refusal_reason === "session_replaced" ? "session_replaced" : "refused",
      retainedByHub: true,
    }));
  const recoverableDrafts = [...retainedDrafts];
  for (const draft of parkedDrafts) {
    if (!draft.recovery || recoverableDrafts.some((item) => sameParkedPrompt(item, draft))) continue;
    // A durable pending or unconfirmed row is still actionable in the queue.
    const beforeRestart = draft.recovery === "hub_restarted" && queueEpochEvidence === draft.epoch;
    if (!beforeRestart && effectiveQueue.some((item) =>
      item.delivery_state !== "refused" && matchesQueuedPrompt(draft, item))) continue;
    recoverableDrafts.push(draft);
  }
  const waitingDrafts = parkedDrafts.filter((draft) => !draft.recovery);
  const waitingDraftKey = JSON.stringify(waitingDrafts.map((draft) => [draft.epoch, draft.id]));
  const queueEvidence = JSON.stringify(waitingDrafts.map((draft) => {
    const item = observedQueue.find((row) => row.id === draft.id);
    return item ? [item.delivery_state, item.prompt] : null;
  }));
  const [recovering, setRecovering] = React.useState(false);
  React.useEffect(() => {
    if (!apiClient || !recoveryScope) return;
    const drafts = readParkedPromptDrafts(recoveryScope).filter((draft) => !draft.recovery);
    const appAuthEpoch = getAuthEpochRef.current?.();
    if (appAuthEpoch === null) return;
    let cancelled = false;
    for (const nativeId of new Set(drafts.map((draft) => draft.sessionId))) {
      // Read after the admission receipt. Transcript snapshots may have been
      // requested before this item entered the queue or under a different alias.
      const requestStartedSeq = ++queueTimelineSeq;
      void apiClient.getSessionQueue(nativeId).then((response) => {
        if (cancelled || apiClient.getToken() !== token || appAuthEpoch !== getAuthEpochRef.current?.() ||
          response.session_id !== nativeId || !response.queue_epoch || !Array.isArray(response.queue)) return;
        reconcileApiUnconfirmedGuards(nativeId, response.queue, apiClient, requestStartedSeq, ++queueTimelineSeq);
        let changed = false;
        const currentDrafts = readParkedPromptDrafts(recoveryScope);
        for (const draft of drafts.filter((entry) => entry.sessionId === nativeId)) {
          const current = currentDrafts.find((entry) => entry.id === draft.id && entry.epoch === draft.epoch);
          if (!current || current.recovery || current.queuedText !== draft.queuedText) continue;
          const item = response.queue.find((row) => row.id === draft.id && row.session_id === nativeId);
          if (!item || item.retained_as_draft || (response.queue_epoch !== draft.epoch && item.prompt !== draft.queuedText)) {
            // Absence is not a delivery receipt. A recovered queue can also contain an older edit.
            const recovery = response.queue_epoch !== draft.epoch ? "hub_restarted" : "submission_unconfirmed";
            writeParkedPromptDraft(recoveryScope, { ...draft, recovery });
          } else if ((item.delivery_state === "refused" && !item.retained_as_draft) || item.prompt !== draft.queuedText) {
            const refusal = item.refusal_reason === "session_replaced" ? "session_replaced" : "refused";
            writeParkedPromptDraft(recoveryScope, {
              ...draft, queuedText: item.prompt,
              text: item.prompt === draft.queuedText ? draft.text : item.prompt,
              recovery: item.delivery_state === "refused" && !item.retained_as_draft ? refusal : undefined,
            });
          } else continue;
          changed = true;
        }
        if (changed) refreshPendingPrompts();
      }).catch(() => { /* Keep the draft until a fresh queue read succeeds. */ });
    }
    return () => { cancelled = true; };
  }, [apiClient, recoveryScope, token, owner.authEpoch, owner.resetEpoch, targetSessionOrAgent,
    waitingDraftKey, queueEvidence, queueEpochEvidence, wsConnected]);

  // Confirmed local sends are independent of whether any transcript has been observed.
  // A successful transcript (including empty) replaces this optimistic view as before.
  const appendConfirmedPrompt = (content: string, matchingBefore?: number, submittedContent = content) => {
    if (!isCurrentOperation()) return;
    setConfirmedPrompts((previous) => {
      const local = sameTranscriptOwner(previous?.owner ?? null, owner) ? previous!.turns : [];
      const observed = sameTranscriptOwner(snapshotRef.current?.owner ?? null, owner) ? snapshotRef.current!.turns : [];
      if (matchingBefore !== undefined) {
        const matches = [...observed, ...local].filter((turn) =>
          turn.role.toLowerCase() === "user" &&
          extractTurnAttachments(turn.content || "", { stripAgyWrapper: true }).cleanedContent.trim() === submittedContent,
        ).length;
        if (matches > matchingBefore) return previous;
      }
      return { owner: { ...owner }, turns: [...local, {
        index: observed.length + local.length, role: "user", content,
        thinking: null, tool_calls: [], created_at: new Date().toISOString(),
      }] };
    });
  };

  // Prompt/queue replies are independent observations, even before a transcript is readable.
  const adoptPromptMetadata = (response: { queue?: unknown; is_busy?: unknown; queue_epoch?: string }) => {
    if (!isCurrentOperation() || (!Array.isArray(response.queue) && typeof response.is_busy !== "boolean")) return;
    readGuard.invalidate();
    setInternalLoading(false);
    setReadState((previous) => {
      if (sameTranscriptOwner(previous?.owner ?? null, owner) && previous!.status !== "loading") return previous;
      return { owner: { ...owner }, status: sameTranscriptOwner(snapshotRef.current?.owner ?? null, owner) ? "ready" : "unavailable" };
    });
    if (!sameTranscriptOwner(metadataOwnerRef.current, owner)) {
      // Hidden values belonging to a previous owner must not reappear with this reply.
      setInternalQueue([]);
      setInternalQueueEpoch(undefined);
      setInternalQueueObservation(null);
      setInternalQueueUnavailable(false);
      setInternalUncertainPermissionFences([]);
      setInternalUncertainPermissionFencesCount(0);
      setInternalIsBusy(false);
      setInternalIsWorking(undefined);
      setInternalInFlightUnconfirmed(false);
      setInternalContextUsage(null);
      setInternalQuotaUsage(null);
    }
    setMetadataOwner({ ...owner });
    if (response.queue_epoch) setInternalQueueEpoch(response.queue_epoch);
  };

  const applyAuthoritativeInternalQueue = (
    target: string,
    nextQueue: QueuedOperatorPrompt[],
    obsOwner: TranscriptReadOwner,
    startedSeq: number,
  ) => {
    const completedSeq = ++queueTimelineSeq;
    setInternalQueue(nextQueue);
    setInternalQueueObservation({ owner: obsOwner, target, startedSeq, completedSeq });
    reconcileApiUnconfirmedGuards(target, nextQueue, apiClient, startedSeq, completedSeq);
  };

  const displayTarget = agentDisplayName || agentName || sessionId || "Agent";

  React.useEffect(() => {
    if (!draftKey) return;
    if (promptText.length === 0 && attachments.length === 0) {
      clearSessionDraft(draftKey);
      return;
    }
    saveSessionDraft(draftKey, { promptText, attachments });
  }, [promptText, attachments, draftKey]);

  const acpMeasuredContextUsage: SessionContextUsage | null = React.useMemo(() => {
    if (
      !isAcpSession ||
      !effectiveAcpUsage ||
      typeof effectiveAcpUsage.used_tokens !== "number" ||
      !Number.isFinite(effectiveAcpUsage.used_tokens) ||
      typeof effectiveAcpUsage.context_window_tokens !== "number" ||
      !Number.isFinite(effectiveAcpUsage.context_window_tokens) ||
      effectiveAcpUsage.context_window_tokens <= 0
    ) {
      return null;
    }
    return {
      used_tokens: effectiveAcpUsage.used_tokens,
      max_tokens: effectiveAcpUsage.context_window_tokens,
      source: "reported",
    };
  }, [isAcpSession, effectiveAcpUsage]);

  const contextEstimate = React.useMemo(
    () =>
      estimateSessionContextUsage(
        effectiveTurns,
        acpMeasuredContextUsage ??
          contextUsage ??
          (metadataMatches ? internalContextUsage : null),
      ),
    [
      effectiveTurns,
      acpMeasuredContextUsage,
      contextUsage,
      internalContextUsage,
      metadataMatches,
    ],
  );
  const effectiveQuotaUsage = quotaUsage ?? (metadataMatches ? internalQuotaUsage : null);
  const showQuotaBadge = hasQuotaUsageData(effectiveQuotaUsage);
  const quotaExhausted = Boolean(
    effectiveQuotaUsage &&
      ((effectiveQuotaUsage.exhausted_reason &&
        effectiveQuotaUsage.exhausted_reason.trim().length > 0) ||
        (effectiveQuotaUsage.primary_window?.used_percent ?? 0) >= 100 ||
        (effectiveQuotaUsage.secondary_window?.used_percent ?? 0) >= 100),
  );
  const acpCompactSupported =
    !isAcpSession || effectiveAcpOperationSupport?.compact === "supported";
  const acpResetSupported =
    !isAcpSession || effectiveAcpOperationSupport?.reset === "supported";
  const acpCompactDisabledTooltip = !acpCompactSupported
    ? `Compact is ${effectiveAcpOperationSupport?.compact ?? "unsupported"} on this experimental ACP transport`
    : null;
  const acpResetDisabledTooltip = !acpResetSupported
    ? `Reset / Clear is ${effectiveAcpOperationSupport?.reset ?? "unsupported"} on this experimental ACP transport`
    : null;
  // With no known window there is no percent to compare, so the 50% rule does not gate Compact.
  const canCompact =
    acpCompactSupported &&
    (contextEstimate.percent === null || contextAtCompactThreshold(contextEstimate)) &&
    Boolean(targetSessionOrAgent) &&
    !compacting &&
    !clearing &&
    !decommissioning &&
    !submitting;
  const canClear =
    acpResetSupported &&
    Boolean(targetSessionOrAgent) &&
    !clearing &&
    !decommissioning &&
    !compacting &&
    !submitting;
  const canDecommission =
    Boolean(targetSessionOrAgent) && !decommissioning && !clearing && !compacting && !submitting;
  const canInterrupt =
    Boolean(targetSessionOrAgent) && !interrupting && !decommissioning && !clearing;

  const effectiveAgentSettingsOpen = agentSettingsOpen ?? internalAgentSettingsOpen;
  const handleOpenAgentSettings = React.useCallback(() => {
    setInternalAgentSettingsOpen(true);
    onOpenAgentSettings?.();
  }, [onOpenAgentSettings]);
  const handleCloseAgentSettings = React.useCallback(() => {
    setInternalAgentSettingsOpen(false);
    onCloseAgentSettings?.();
  }, [onCloseAgentSettings]);

  const [selectedModel, setSelectedModel] = React.useState<string>(
    () =>
      (model && model.trim()) ||
      getVendorModelOptions(adapter, model, availableModels)[0] ||
      "",
  );
  const [selectedThinkingLevel, setSelectedThinkingLevel] = React.useState<string>(
    () => (thinkingLevel && thinkingLevel.trim().toLowerCase()) || "",
  );

  React.useEffect(() => {
    const trimmed = (model ?? "").trim();
    if (trimmed) {
      setSelectedModel(trimmed);
    } else {
      const opts = getVendorModelOptions(adapter, model, availableModels);
      setSelectedModel(opts[0] ?? "");
    }
  }, [model, adapter, availableModels, targetSessionOrAgent]);

  React.useEffect(() => {
    const trimmedThinking = (thinkingLevel ?? "").trim().toLowerCase();
    setSelectedThinkingLevel(trimmedThinking);
  }, [thinkingLevel, targetSessionOrAgent]);

  React.useEffect(() => {
    if (slashCommands) {
      return;
    }
    if (!apiClient) {
      return;
    }
    let cancelled = false;
    apiClient
      .listSlashCommands()
      .then((res) => {
        if (!cancelled && Array.isArray(res.commands) && res.commands.length > 0) {
          setInternalSlashCommands(res.commands);
        }
      })
      .catch(() => {
        // Fallback to DEFAULT_SLASH_COMMANDS
      });
    return () => {
      cancelled = true;
    };
  }, [apiClient, slashCommands]);

  const availableSlashCommands = slashCommands ?? internalSlashCommands;

  const slashQuery = React.useMemo(() => {
    if (!promptText.startsWith("/")) {
      return null;
    }
    const afterSlash = promptText.slice(1);
    if (/\s/.test(afterSlash)) {
      return null;
    }
    return afterSlash.toLowerCase();
  }, [promptText]);

  const matchingSlashCommands = React.useMemo(() => {
    if (slashQuery === null) {
      return [];
    }
    return availableSlashCommands.filter((cmd) => {
      const cleanName = cmd.name.replace(/^\/+/, "").toLowerCase();
      if (!acpCompactSupported && cleanName === "compact") return false;
      if (!acpResetSupported && cleanName === "clear") return false;
      return (
        cleanName.startsWith(slashQuery) ||
        cleanName.includes(slashQuery)
      );
    });
  }, [availableSlashCommands, slashQuery, acpCompactSupported, acpResetSupported]);

  const showSlashMenu =
    slashQuery !== null && !slashMenuDismissed && matchingSlashCommands.length > 0;

  React.useEffect(() => {
    setSlashMenuDismissed(false);
    setSlashActiveIndex(0);
  }, [promptText]);

  const handleSelectSlashCommand = (cmd: SlashCommandEntry) => {
    const cleanName = cmd.name.replace(/^\/+/, "");
    setPromptText(`/${cleanName} `);
    setSlashMenuDismissed(true);
    setSlashActiveIndex(0);
  };

  React.useEffect(() => {
    return () => {
      if (clearHelpTimerRef.current !== null) {
        clearTimeout(clearHelpTimerRef.current);
      }
      if (decommissionHelpTimerRef.current !== null) {
        clearTimeout(decommissionHelpTimerRef.current);
      }
      if (interruptTimerRef.current !== null) {
        clearTimeout(interruptTimerRef.current);
      }
      resizeCleanupRef.current?.();
    };
  }, []);

  const handleComposerResizeStart = React.useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      e.preventDefault();
      resizeCleanupRef.current?.();
      const startY = e.clientY;
      const startHeight = textareaRef.current?.offsetHeight || composerHeight;
      const handleMouseMove = (moveEvent: MouseEvent) => {
        const delta = startY - moveEvent.clientY;
        const nextHeight = Math.max(
          COMPOSER_MIN_HEIGHT_PX,
          Math.min(COMPOSER_MAX_HEIGHT_PX, startHeight + delta),
        );
        setComposerHeight(nextHeight);
      };
      const handleMouseUp = () => {
        window.removeEventListener("mousemove", handleMouseMove);
        window.removeEventListener("mouseup", handleMouseUp);
        resizeCleanupRef.current = null;
      };
      window.addEventListener("mousemove", handleMouseMove);
      window.addEventListener("mouseup", handleMouseUp);
      resizeCleanupRef.current = handleMouseUp;
    },
    [composerHeight],
  );

  const handleComposerTouchResizeStart = React.useCallback(
    (e: React.TouchEvent<HTMLDivElement>) => {
      if (!e.touches || e.touches.length === 0) return;
      e.preventDefault();
      resizeCleanupRef.current?.();
      const startY = e.touches[0].clientY;
      const startHeight = textareaRef.current?.offsetHeight || composerHeight;
      const handleTouchMove = (moveEvent: TouchEvent) => {
        if (!moveEvent.touches || moveEvent.touches.length === 0) return;
        if (moveEvent.cancelable) {
          moveEvent.preventDefault();
        }
        const delta = startY - moveEvent.touches[0].clientY;
        const nextHeight = Math.max(
          COMPOSER_MIN_HEIGHT_PX,
          Math.min(COMPOSER_MAX_HEIGHT_PX, startHeight + delta),
        );
        setComposerHeight(nextHeight);
      };
      const handleTouchEnd = () => {
        window.removeEventListener("touchmove", handleTouchMove);
        window.removeEventListener("touchend", handleTouchEnd);
        window.removeEventListener("touchcancel", handleTouchEnd);
        resizeCleanupRef.current = null;
      };
      window.addEventListener("touchmove", handleTouchMove, { passive: false });
      window.addEventListener("touchend", handleTouchEnd);
      window.addEventListener("touchcancel", handleTouchEnd);
      resizeCleanupRef.current = handleTouchEnd;
    },
    [composerHeight],
  );

  const disarmInterrupt = React.useCallback(() => {
    if (interruptTimerRef.current !== null) {
      clearTimeout(interruptTimerRef.current);
      interruptTimerRef.current = null;
    }
    setInterruptArmed(false);
  }, []);

  React.useEffect(() => {
    disarmInterrupt();
  }, [targetSessionOrAgent, disarmInterrupt]);

  const handleArmInterrupt = () => {
    if (!canInterrupt) return;
    if (interruptTimerRef.current !== null) {
      clearTimeout(interruptTimerRef.current);
    }
    setInterruptArmed(true);
    interruptTimerRef.current = setTimeout(() => {
      setInterruptArmed(false);
      interruptTimerRef.current = null;
    }, 3_000);
  };

  const handleConfirmInterrupt = async () => {
    if (!targetSessionOrAgent || interrupting) {
      return;
    }
    const submittedTarget = targetSessionOrAgent;
    disarmInterrupt();
    setInterrupting(true);
    setCompactFeedback(null);
    setSubmitError(null);
    try {
      if (onInterruptSession) {
        await onInterruptSession();
      } else if (apiClient) {
        await apiClient.interruptSession(submittedTarget);
        if (!isAcpSession && currentTargetRef.current === submittedTarget) {
          setInternalIsBusy(false);
        }
        if (onRefresh) {
          onRefresh();
        } else if (isAcpSession) {
          void fetchTranscriptRef.current();
        }
      } else {
        throw new Error("No session route is configured for interrupt.");
      }
      if (currentTargetRef.current === submittedTarget) {
        setCompactFeedback("Stopped session");
      }
    } catch (err) {
      if (currentTargetRef.current === submittedTarget) {
        setSubmitError(
          err instanceof Error ? err.message : "Failed to interrupt session",
        );
      }
    } finally {
      setInterrupting(false);
    }
  };

  const handleChangeModelAndThinking = async (
    nextModel: string,
    nextThinkingLevel?: string,
  ) => {
    const requestTarget = targetSessionOrAgent;
    const requestGeneration = modelTargetGeneration.current;
    const isCurrent = () => currentTargetRef.current === requestTarget && modelTargetGeneration.current === requestGeneration;
    const showModelFeedback = (message: string | null) => {
      setCompactFeedback(message);
      setModelSwitchFeedback(message);
    };
    const prevModel = selectedModel;
    const prevThinking = selectedThinkingLevel;
    const rawThinking =
      nextThinkingLevel !== undefined ? nextThinkingLevel : selectedThinkingLevel;
    const effectiveThinking = (rawThinking ?? "").trim().toLowerCase();
    const thinkingArg = effectiveThinking || undefined;
    if (
      isAntigravityAdapter(resolveSessionVendor(adapter, nextModel)) &&
      !effectiveThinking &&
      agyModelRequiresThinkingLevel(nextModel, availableModels)
    ) {
      setSelectedModel(nextModel);
      const message = "Choose a thinking level to switch this Antigravity model.";
      showModelFeedback(message);
      setSubmitError(message);
      return;
    }
    setSelectedModel(nextModel);
    setSelectedThinkingLevel(effectiveThinking);
    if (!targetSessionOrAgent || !nextModel || switchingModel) {
      return;
    }
    setSwitchingModel(true);
    showModelFeedback(null);
    setSubmitError(null);
    try {
      let result: unknown;
      if (onSetSessionModel) {
        result = await onSetSessionModel(nextModel, thinkingArg);
      } else if (apiClient) {
        result = await apiClient.setSessionModel(
          targetSessionOrAgent,
          nextModel,
          thinkingArg,
        );
        if (!isCurrent()) return;
        // Refreshing the view must not turn a saved change into a failed save.
        try {
          onRefresh?.();
        } catch {
          // A later refresh can reconcile the view.
        }
      } else {
        throw new Error("No session route is configured for switching model.");
      }
      if (!isCurrent()) return;
      const response = result as Partial<SetSessionModelResponse> | null | undefined;
      if (
        typeof response?.persisted !== "boolean" ||
        !response.live ||
        !["applied", "deferred", "held", "failed"].includes(response.live.status)
      ) {
        setSelectedModel(prevModel);
        setSelectedThinkingLevel(prevThinking);
        showModelFeedback("Model change status unavailable.");
      } else {
        const { persisted, live } = response;
        if (!persisted && live.status !== "applied") {
          if (!live.model_applied) setSelectedModel(prevModel);
          setSelectedThinkingLevel(prevThinking);
        }
        if (live.status === "held" || live.status === "failed") {
          const saved = persisted ? "Model saved." : "The choice was not saved.";
          const partial = live.model_applied ? " Model applied live, but the effort change" : " Live delivery";
          const retry = live.status === "held"
            ? ` The command was not queued. Retry${persisted && response.restart_applies ? " or restart" : ""}.`
            : "";
          showModelFeedback(`${saved}${partial} ${live.status}.${retry}`);
        } else if (!persisted) {
          showModelFeedback(live.status === "applied"
            ? "Model changed for this session; the choice was not saved."
            : "Model change was not applied; the choice was not saved.");
        } else if (live.status === "deferred") {
          showModelFeedback(response.restart_applies
            ? "Model saved. Applies on next restart."
            : "Model saved. Live change deferred.");
        } else {
          showModelFeedback(effectiveThinking
            ? `Model: ${nextModel} (${effectiveThinking})`
            : `Model: ${nextModel}`);
        }
      }
    } catch (err) {
      if (!isCurrent()) return;
      setSelectedModel(prevModel);
      setSelectedThinkingLevel(prevThinking);
      const message = err instanceof Error ? err.message : "Failed to switch model";
      setSubmitError(message);
      setModelSwitchFeedback(message);
    } finally {
      if (isCurrent()) setSwitchingModel(false);
    }
  };

  const handleOpenClearModal = () => {
    if (!canClear) return;
    if (clearHelpTimerRef.current !== null) {
      clearTimeout(clearHelpTimerRef.current);
      clearHelpTimerRef.current = null;
    }
    setClearHelpVisible(false);
    setClearModalOpen(true);
  };

  const handleCloseClearModal = React.useCallback(() => {
    if (clearHelpTimerRef.current !== null) {
      clearTimeout(clearHelpTimerRef.current);
      clearHelpTimerRef.current = null;
    }
    setClearHelpVisible(false);
    setClearModalOpen(false);
  }, []);

  React.useEffect(() => {
    handleCloseClearModal();
  }, [targetSessionOrAgent, handleCloseClearModal]);

  React.useEffect(() => {
    if (!clearModalOpen) return;
    const handleKeyDownEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !clearing) {
        handleCloseClearModal();
      }
    };
    window.addEventListener("keydown", handleKeyDownEscape);
    return () => window.removeEventListener("keydown", handleKeyDownEscape);
  }, [clearModalOpen, clearing, handleCloseClearModal]);

  const handleShowClearHelp = () => {
    if (clearHelpTimerRef.current !== null) {
      clearTimeout(clearHelpTimerRef.current);
    }
    setClearHelpVisible(true);
    clearHelpTimerRef.current = setTimeout(() => {
      setClearHelpVisible(false);
      clearHelpTimerRef.current = null;
    }, 5_000);
  };

  const handleClearOrReforge = async (mode: ClearSessionMode) => {
    if (!targetSessionOrAgent || clearing) {
      return;
    }
    const submittedTarget = targetSessionOrAgent;
    readGuard.invalidate();
    ownerRef.current = { ...ownerRef.current, resetEpoch: ownerRef.current.resetEpoch + 1 };
    const resetOwner = { ...ownerRef.current };
    const lastGood = snapshotMatches && snapshot?.concreteSessionId ? snapshot : null;
    resetPendingRef.current = true;
    if (lastGood) setSnapshot({ ...lastGood, owner: resetOwner });
    if (metadataMatches) setMetadataOwner(resetOwner);
    setConfirmedPrompts((previous) => sameTranscriptOwner(previous?.owner ?? null, owner)
      ? { ...previous!, owner: resetOwner } : null);
    setReadState({ owner: resetOwner, status: "loading" });
    setInternalLoading(true);
    setClearing(true);
    setCompactFeedback(null);
    setSubmitError(null);
    try {
      if (onResetSession) {
        await onResetSession(submittedTarget, mode);
      } else if (apiClient) {
        await apiClient.clearSession(submittedTarget, mode);
      } else if (onSendPrompt) {
        await onSendPrompt(submittedTarget, {
          prompt: "/clear",
          subject: mode === "reforge" ? "Reforge Context" : "Clear Context",
          urgency: "normal",
          send_now: true,
        });
      } else {
        throw new Error("No session route is configured for clearing.");
      }
      if (sameTranscriptOwner(resetOwner, ownerRef.current) && mountedRef.current) {
        setSnapshot(null);
        setConfirmedPrompts(null);
        resetPendingRef.current = false;
        setInternalLoading(false);
        if (turns === undefined) setResetReadEpoch(resetOwner.resetEpoch);
        if (!onResetSession) onRefresh?.();
        setCompactFeedback(mode === "reforge" ? "Reforged session" : "Cleared context");
      }
      handleCloseClearModal();
    } catch (err) {
      if (sameTranscriptOwner(resetOwner, ownerRef.current) && mountedRef.current) {
        setReadState({ owner: resetOwner, status: lastGood ? "ready" : "unavailable" });
        setInternalLoading(false);
        setSubmitError(err instanceof Error ? err.message : `Failed to ${mode} session`);
      }
      handleCloseClearModal();
    } finally {
      if (sameTranscriptOwner(resetOwner, ownerRef.current)) resetPendingRef.current = false;
      setClearing(false);
    }
  };

  const handleOpenDecommissionModal = () => {
    if (!canDecommission) return;
    if (decommissionHelpTimerRef.current !== null) {
      clearTimeout(decommissionHelpTimerRef.current);
      decommissionHelpTimerRef.current = null;
    }
    setDecommissionHelpVisible(false);
    setDecommissionConfirmOpen(false);
    setDecommissionModalOpen(true);
  };

  const handleCloseDecommissionModal = React.useCallback(() => {
    if (decommissionHelpTimerRef.current !== null) {
      clearTimeout(decommissionHelpTimerRef.current);
      decommissionHelpTimerRef.current = null;
    }
    setDecommissionHelpVisible(false);
    setDecommissionConfirmOpen(false);
    setDecommissionModalOpen(false);
  }, []);

  React.useEffect(() => {
    handleCloseDecommissionModal();
  }, [targetSessionOrAgent, handleCloseDecommissionModal]);

  React.useEffect(() => {
    if (!decommissionModalOpen) return;
    const handleKeyDownEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !decommissioning) {
        // From the confirmation step Escape goes back one step; from the choices it closes.
        if (decommissionConfirmOpen) {
          setDecommissionConfirmOpen(false);
        } else {
          handleCloseDecommissionModal();
        }
      }
    };
    window.addEventListener("keydown", handleKeyDownEscape);
    return () => window.removeEventListener("keydown", handleKeyDownEscape);
  }, [
    decommissionModalOpen,
    decommissionConfirmOpen,
    decommissioning,
    handleCloseDecommissionModal,
  ]);

  const handleShowDecommissionHelp = () => {
    if (decommissionHelpTimerRef.current !== null) {
      clearTimeout(decommissionHelpTimerRef.current);
    }
    setDecommissionHelpVisible(true);
    decommissionHelpTimerRef.current = setTimeout(() => {
      setDecommissionHelpVisible(false);
      decommissionHelpTimerRef.current = null;
    }, 6_000);
  };

  const handleDecommission = async (mode: DecommissionMode) => {
    if (!targetSessionOrAgent || decommissioning) {
      return;
    }
    const submittedTarget = targetSessionOrAgent;
    let teardownOwner: TranscriptReadOwner | null = null;
    const lastGood = snapshotMatches && snapshot?.concreteSessionId ? snapshot : null;
    if (mode === "teardown") {
      readGuard.invalidate();
      ownerRef.current = { ...ownerRef.current, resetEpoch: ownerRef.current.resetEpoch + 1 };
      teardownOwner = { ...ownerRef.current };
      resetPendingRef.current = true;
      if (lastGood) setSnapshot({ ...lastGood, owner: teardownOwner });
      if (metadataMatches) setMetadataOwner(teardownOwner);
      const nextOwner = teardownOwner;
      setConfirmedPrompts((previous) => sameTranscriptOwner(previous?.owner ?? null, owner)
        ? { ...previous!, owner: nextOwner } : null);
      setReadState({ owner: teardownOwner, status: "loading" });
      setInternalLoading(true);
    }
    setDecommissioning(true);
    setCompactFeedback(null);
    setSubmitError(null);
    try {
      if (onDecommissionSession) {
        await onDecommissionSession(mode);
      } else if (apiClient) {
        await apiClient.decommissionSession(submittedTarget, mode);
        if (currentTargetRef.current === submittedTarget && (!teardownOwner || sameTranscriptOwner(teardownOwner, ownerRef.current))) {
          if (mode === "teardown") {
            setConfirmedPrompts(null);
            setInternalQueue([]);
            setInternalQueueObservation(null);
            setInternalIsBusy(false);
          } else if (turns === undefined) {
            void fetchTranscript();
          }
        }
        if (onRefresh) {
          onRefresh();
        }
      } else {
        throw new Error("No session route is configured for decommissioning.");
      }
      if (teardownOwner && sameTranscriptOwner(teardownOwner, ownerRef.current) && mountedRef.current) {
        setSnapshot(null);
        setConfirmedPrompts(null);
        setReadState({ owner: teardownOwner, status: "unavailable" });
        setInternalLoading(false);
      }
      handleCloseDecommissionModal();
      if (currentTargetRef.current === submittedTarget) {
        setCompactFeedback(
          mode === "prepare" ? "Prepared for decommission" : "Decommissioned session",
        );
      }
    } catch (err) {
      if (currentTargetRef.current === submittedTarget && (!teardownOwner || sameTranscriptOwner(teardownOwner, ownerRef.current))) {
        if (teardownOwner) {
          setReadState({ owner: teardownOwner, status: lastGood ? "ready" : "unavailable" });
          setInternalLoading(false);
        }
        setSubmitError(
          err instanceof Error ? err.message : `Failed to ${mode} session`,
        );
      }
      handleCloseDecommissionModal();
    } finally {
      if (teardownOwner && sameTranscriptOwner(teardownOwner, ownerRef.current)) resetPendingRef.current = false;
      setDecommissioning(false);
    }
  };

  const handleRespondAcpPermission = async (
    permissionId: string,
    decision: AcpPermissionDecision,
  ): Promise<AcpPermissionRespondResponse | void> => {
    const targetId = sessionId ?? targetSessionOrAgent;
    let res: AcpPermissionRespondResponse | void;
    if (onRespondAcpPermission) {
      res = await onRespondAcpPermission(permissionId, decision);
    } else if (apiClient && targetId && typeof apiClient.respondSessionPermission === "function") {
      res = await apiClient.respondSessionPermission(targetId, permissionId, decision);
    } else {
      throw new Error("No ACP session route is configured to respond to permissions.");
    }
    if (res && res.outcome) {
      setLiveAcpState((prev) => {
        if (prev.sessionId !== (sessionId ?? null)) return prev;
        const base = prev.permissions ?? acpPendingPermissions ?? [];
        const nextPermissions =
          res.outcome === "outcome_unknown"
            ? base
            : base.filter((item) => item.request.request_id !== permissionId);
        return {
          ...prev,
          permissions: nextPermissions,
          lastOutcome: {
            permissionId: res.permission_id || permissionId,
            outcome: res.outcome,
            detail: res.detail ?? null,
          },
        };
      });
    }
    return res;
  };

  const handleSetAcpModel = async (
    body: AcpSetModelRequest,
  ): Promise<AcpConfigMutationResponse | void> => {
    const targetId = sessionId ?? targetSessionOrAgent;
    let res: AcpConfigMutationResponse | void;
    if (onSetAcpModel) {
      res = await onSetAcpModel(body);
    } else if (apiClient && targetId && typeof apiClient.setAcpSessionModel === "function") {
      res = await apiClient.setAcpSessionModel(targetId, body);
    } else {
      throw new Error("No ACP session route is configured to update model or thought level.");
    }
    if (res && res.config) {
      setLiveAcpState((prev) =>
        prev.sessionId === (sessionId ?? null) ? { ...prev, config: res.config } : prev,
      );
    }
    return res;
  };

  const handleSetAcpMode = async (
    body: AcpSetModeRequest,
  ): Promise<AcpConfigMutationResponse | void> => {
    const targetId = sessionId ?? targetSessionOrAgent;
    let res: AcpConfigMutationResponse | void;
    if (onSetAcpMode) {
      res = await onSetAcpMode(body);
    } else if (apiClient && targetId && typeof apiClient.setAcpSessionMode === "function") {
      res = await apiClient.setAcpSessionMode(targetId, body);
    } else {
      throw new Error("No ACP session route is configured to update execution mode.");
    }
    if (res && res.config) {
      setLiveAcpState((prev) =>
        prev.sessionId === (sessionId ?? null) ? { ...prev, config: res.config } : prev,
      );
    }
    return res;
  };

  const handleCompactContext = async () => {
    if (!canCompact) {
      return;
    }
    const submittedTarget = targetSessionOrAgent;
    setCompacting(true);
    setCompactFeedback(null);
    setSubmitError(null);
    // Best effort only: a missing checkpoint must not block compaction.
    if (apiClient) {
      try {
        await apiClient.createStateCheckpoint({
          summary: "Pre-compaction automatic checkpoint from FerroDeck",
        });
      } catch {
        // Ignore checkpoint failures.
      }
    }
    const payload: PromptRequest = { prompt: "/compact", send_now: true };
    try {
      if (onSendPrompt) {
        await onSendPrompt(submittedTarget, payload);
      } else if (apiClient) {
        const requestStartedSeq = ++queueTimelineSeq;
        const res = await apiClient.sendSessionPrompt(submittedTarget, payload);
        if (isCurrentOperation()) {
          adoptPromptMetadata(res);
          if (Array.isArray(res.queue)) {
            applyAuthoritativeInternalQueue(submittedTarget, res.queue, owner, requestStartedSeq);
          }
          if (typeof res.is_busy === "boolean") {
            setInternalIsBusy(res.is_busy);
          }
          if (!res.queued && res.status !== "queued") {
            const content = res.effective_body || payload.prompt;
            appendConfirmedPrompt(content);
          }
          void fetchTranscript();
        }
      } else {
        throw new Error("No message route is configured for this session.");
      }
      if (isCurrentOperation()) {
        setCompactFeedback("Sent /compact");
        scrollToBottom("smooth");
        requestAnimationFrame(() => scrollToBottom("smooth"));
      }
    } catch (err) {
      if (isCurrentOperation()) {
        setSubmitError(err instanceof Error ? err.message : "Failed to send /compact");
      }
    } finally {
      setCompacting(false);
    }
  };

  const scrollToBottom = React.useCallback(
    (behavior: ScrollBehavior = "auto") => {
      const el = scrollContainerRef.current;
      if (!el) return;
      el.scrollTop = el.scrollHeight;
      if (typeof el.scrollTo === "function") {
        el.scrollTo({ top: el.scrollHeight, behavior });
      }
      isNearBottomRef.current = true;
      if (targetSessionOrAgent) {
        sessionScrollMemory.set(targetSessionOrAgent, {
          scrollTop: el.scrollHeight,
          pinnedToBottom: true,
        });
      }
    },
    [targetSessionOrAgent],
  );

  const restoreOrScrollSession = React.useCallback(
    (behavior: ScrollBehavior = "auto") => {
      const el = scrollContainerRef.current;
      if (!el) return;
      const saved = targetSessionOrAgent
        ? sessionScrollMemory.get(targetSessionOrAgent)
        : undefined;
      if (saved && !saved.pinnedToBottom) {
        el.scrollTop = saved.scrollTop;
        if (typeof el.scrollTo === "function") {
          el.scrollTo({ top: saved.scrollTop, behavior: "auto" });
        }
        isNearBottomRef.current = false;
      } else {
        scrollToBottom(behavior);
      }
    },
    [targetSessionOrAgent, scrollToBottom],
  );

  const handleScroll = () => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    const pinnedToBottom = distanceFromBottom <= 120;
    isNearBottomRef.current = pinnedToBottom;
    if (targetSessionOrAgent) {
      sessionScrollMemory.set(targetSessionOrAgent, {
        scrollTop: el.scrollTop,
        pinnedToBottom,
      });
    }
  };

  const fetchTranscript = React.useCallback(async () => {
    if (!apiClient || turns !== undefined || !mountedRef.current || resetPendingRef.current ||
      !sameTranscriptOwner(owner, ownerRef.current) || identityRef.current.apiClient !== apiClient ||
      apiClient.getToken() !== token) return;
    const targetId = sessionId || agentName;
    if (!targetId) return;
    const readOwner = { ...owner };
    const requestToken = apiClient.getToken();
    const ticket = readGuard.begin(readOwner);
    const accepts = () => mountedRef.current && !resetPendingRef.current &&
      apiClient.getToken() === requestToken && readGuard.accepts(ticket, ownerRef.current);
    setReadState({ owner: readOwner, status: "loading" });
    setInternalLoading(true);
    setInternalError(null);
    const requestStartedSeq = ++queueTimelineSeq;
    let effectiveOwner = readOwner;
    let ownerPromoted = false;
    try {
      const response = await apiClient.getSessionTranscript(targetId);
      if (!accepts()) return;
      if (!isObservedTranscriptTurns(response.turns) ||
        (sessionId && response.resolved_session_id && response.resolved_session_id !== sessionId)) {
        throw new Error("Transcript response could not be read");
      }
      const acpEval = evaluateAcpTranscriptResponse(
        acpTracker,
        {
          sessionId: readOwner.sessionId,
          sessionProtocol: readOwner.sessionProtocol,
          acpSessionId: readOwner.acpSessionId,
          acpTranscriptEpoch: readOwner.acpTranscriptEpoch ?? undefined,
        },
        response,
      );
      if (!acpEval.accepted) return;
      if (readOwner.sessionId !== null && acpEval.isAcpResponse) {
        const nextProtocol: SessionProtocolKind = "acp_v1_stdio";
        const nextAcpSessionId = acpEval.acpSessionId ?? readOwner.acpSessionId ?? null;
        const nextAcpEpoch = acpEval.transcriptEpoch ?? readOwner.acpTranscriptEpoch ?? null;
        if (
          (readOwner.sessionProtocol ?? null) !== nextProtocol ||
          (readOwner.acpSessionId ?? null) !== nextAcpSessionId ||
          (readOwner.acpTranscriptEpoch ?? null) !== nextAcpEpoch
        ) {
          effectiveOwner = {
            ...readOwner,
            sessionProtocol: nextProtocol,
            acpSessionId: nextAcpSessionId,
            acpTranscriptEpoch: nextAcpEpoch,
          };
          ownerRef.current = effectiveOwner;
          readGuard.invalidate();
          ownerPromoted = true;
        }
      }
      const resolvedId = typeof response.resolved_session_id === "string" && response.resolved_session_id.trim()
        ? response.resolved_session_id : null;
      setConfirmedPrompts(null);
      setSnapshot({
        owner: effectiveOwner,
        concreteSessionId: sessionId || resolvedId,
        turns: response.turns,
        availability: acpEval.availability,
        truncated: acpEval.truncated,
        totalTurns: acpEval.totalTurns,
      });
      setReadState({ owner: effectiveOwner, status: "ready", unavailableReason: null });
      const prevMetaMatches = sameTranscriptOwner(metadataOwnerRef.current, effectiveOwner);
      setMetadataOwner(effectiveOwner);
      if (response.queue_unavailable === true) {
        const hasStreamingTurn = response.turns.some((turn) => turn.streaming === true);
        setInternalQueueUnavailable(true);
        setInternalQueueObservation(null);
        if (!prevMetaMatches) {
          setInternalQueue([]);
          setInternalQueueEpoch(undefined);
          setInternalIsBusy(false);
          setInternalIsWorking(hasStreamingTurn ? true : undefined);
          setInternalInFlightUnconfirmed(false);
          setInternalUncertainPermissionFences([]);
          setInternalUncertainPermissionFencesCount(0);
        } else if (hasStreamingTurn) {
          setInternalIsWorking(true);
        }
      } else {
        setInternalQueueUnavailable(false);
        if (typeof response.is_busy === "boolean") {
          setInternalIsBusy(response.is_busy);
        } else if (!prevMetaMatches) {
          setInternalIsBusy(false);
        }
        if (typeof response.is_working === "boolean") {
          setInternalIsWorking(response.is_working);
        } else if (response.turns.some((turn) => turn.streaming === true)) {
          setInternalIsWorking(true);
        } else {
          setInternalIsWorking(undefined);
        }
        if (typeof response.in_flight_unconfirmed === "boolean") {
          setInternalInFlightUnconfirmed(response.in_flight_unconfirmed);
        } else if (!prevMetaMatches) {
          setInternalInFlightUnconfirmed(false);
        }
        const fences = parseUncertainPermissionFences(response.uncertain_permission_fences);
        const fenceCount = extractUncertainPermissionFencesCount(
          response.uncertain_permission_fences_count,
          fences,
        );
        if (
          response.uncertain_permission_fences !== undefined ||
          response.uncertain_permission_fences_count !== undefined
        ) {
          setInternalUncertainPermissionFences(fences);
          setInternalUncertainPermissionFencesCount(fenceCount);
        } else if (!prevMetaMatches) {
          setInternalUncertainPermissionFences([]);
          setInternalUncertainPermissionFencesCount(0);
        }
        if (Array.isArray(response.queue)) {
          const completedSeq = ++queueTimelineSeq;
          setInternalQueue(response.queue);
          setInternalQueueObservation({ owner: effectiveOwner, target: targetId, startedSeq: requestStartedSeq, completedSeq });
          reconcileApiUnconfirmedGuards(targetId, response.queue, apiClient, requestStartedSeq, completedSeq);
        } else {
          setInternalQueue([]);
          setInternalQueueObservation(null);
        }
        setInternalQueueEpoch(response.queue_epoch);
      }
      setInternalContextUsage(response.context_usage ?? null);
      setInternalQuotaUsage(response.quota_usage ?? null);
    } catch (err) {
      if (!accepts()) return;
      let errEpochChanged = false;
      let isAcpError = isAcpSession;
      if (err instanceof HubApiError && err.details?.code === "transcript_unavailable") {
        const errEval = evaluateAcpTranscriptError(
          acpTracker,
          {
            sessionId: readOwner.sessionId,
            sessionProtocol: readOwner.sessionProtocol,
            acpSessionId: readOwner.acpSessionId,
            acpTranscriptEpoch: readOwner.acpTranscriptEpoch ?? undefined,
          },
          err.details,
        );
        if (!errEval.accepted) return;
        errEpochChanged = errEval.epochChanged;
        if (errEval.acpSessionId || errEval.transcriptEpoch) {
          isAcpError = true;
        }
        if (readOwner.sessionId !== null && (errEval.acpSessionId || errEval.transcriptEpoch)) {
          const nextProtocol: SessionProtocolKind = "acp_v1_stdio";
          const nextAcpSessionId = errEval.acpSessionId ?? readOwner.acpSessionId ?? null;
          const nextAcpEpoch = errEval.transcriptEpoch ?? readOwner.acpTranscriptEpoch ?? null;
          if (
            (readOwner.sessionProtocol ?? null) !== nextProtocol ||
            (readOwner.acpSessionId ?? null) !== nextAcpSessionId ||
            (readOwner.acpTranscriptEpoch ?? null) !== nextAcpEpoch
          ) {
            effectiveOwner = {
              ...readOwner,
              sessionProtocol: nextProtocol,
              acpSessionId: nextAcpSessionId,
              acpTranscriptEpoch: nextAcpEpoch,
            };
            ownerRef.current = effectiveOwner;
            readGuard.invalidate();
            ownerPromoted = true;
          }
        }
      }
      const denied = err instanceof HubApiError && (err.status === 401 || err.status === 403);
      if (denied) setMetadataOwner(null);
      if (err instanceof HubApiError && err.details?.code === "transcript_unavailable") {
        const prevMetaMatches = sameTranscriptOwner(metadataOwnerRef.current, effectiveOwner);
        if (err.details.queue_unavailable === true) {
          setMetadataOwner(effectiveOwner);
          setInternalQueueUnavailable(true);
          setInternalQueueObservation(null);
          if (!prevMetaMatches) {
            setInternalQueue([]);
            setInternalQueueEpoch(undefined);
            setInternalIsBusy(false);
            setInternalIsWorking(false);
            setInternalInFlightUnconfirmed(false);
            setInternalUncertainPermissionFences([]);
            setInternalUncertainPermissionFencesCount(0);
          } else {
            setInternalIsWorking(false);
          }
        } else {
          const queue = err.details.queue;
          const hasQueue = Array.isArray(queue);
          const hasIsBusy = typeof err.details.is_busy === "boolean";
          const hasIsWorking = typeof err.details.is_working === "boolean";
          const hasInFlightUnconfirmed = typeof err.details.in_flight_unconfirmed === "boolean";
          const hasFences =
            err.details.uncertain_permission_fences !== undefined ||
            err.details.uncertain_permission_fences_count !== undefined;
          if (hasQueue || hasIsBusy || hasIsWorking || hasInFlightUnconfirmed || hasFences) {
            setMetadataOwner(effectiveOwner);
            setInternalQueueUnavailable(false);
            if (hasQueue) {
              const completedSeq = ++queueTimelineSeq;
              setInternalQueue(queue);
              setInternalQueueObservation({ owner: effectiveOwner, target: targetId, startedSeq: requestStartedSeq, completedSeq });
              reconcileApiUnconfirmedGuards(targetId, queue, apiClient, requestStartedSeq, completedSeq);
              setInternalQueueEpoch(typeof err.details.queue_epoch === "string" ? err.details.queue_epoch : undefined);
            } else if (!prevMetaMatches) {
              setInternalQueue([]);
              setInternalQueueObservation(null);
              setInternalQueueEpoch(typeof err.details.queue_epoch === "string" ? err.details.queue_epoch : undefined);
            } else {
              setInternalQueueObservation(null);
              if (typeof err.details.queue_epoch === "string") {
                setInternalQueueEpoch(err.details.queue_epoch);
              }
            }
            if (hasIsBusy) {
              setInternalIsBusy(err.details.is_busy as boolean);
            } else if (!prevMetaMatches) {
              setInternalIsBusy(false);
            }
            if (isAcpError && hasIsWorking) {
              setInternalIsWorking(err.details.is_working as boolean);
            } else {
              setInternalIsWorking(false);
            }
            if (hasInFlightUnconfirmed) {
              setInternalInFlightUnconfirmed(err.details.in_flight_unconfirmed as boolean);
            } else if (!prevMetaMatches) {
              setInternalInFlightUnconfirmed(false);
            }
            if (hasFences) {
              const fences = parseUncertainPermissionFences(err.details.uncertain_permission_fences);
              const fenceCount = extractUncertainPermissionFencesCount(
                err.details.uncertain_permission_fences_count,
                fences,
              );
              setInternalUncertainPermissionFences(fences);
              setInternalUncertainPermissionFencesCount(fenceCount);
            } else if (!prevMetaMatches) {
              setInternalUncertainPermissionFences([]);
              setInternalUncertainPermissionFencesCount(0);
            }
          }
        }
      }
      const nonRetainable =
        errEpochChanged || isNonRetainableTranscriptUnavailableError(err, isAcpError);
      const canRetain = !nonRetainable && isTransientTranscriptReadError(err) &&
        sameTranscriptOwner(snapshotRef.current?.owner ?? null, effectiveOwner) && Boolean(snapshotRef.current?.concreteSessionId);
      if (!canRetain) {
        setSnapshot(null);
        if (!isTransientTranscriptReadError(err) || nonRetainable) setConfirmedPrompts(null);
      }
      setReadState({
        owner: effectiveOwner,
        status: denied ? "denied" : canRetain ? "stale" : "unavailable",
        unavailableReason: extractTranscriptUnavailableReason(err),
      });
      setInternalError(err instanceof Error ? err.message : "Failed to load transcript");
    } finally {
      if (
        accepts() ||
        (ownerPromoted &&
          mountedRef.current &&
          !resetPendingRef.current &&
          apiClient.getToken() === requestToken &&
          sameTranscriptOwner(effectiveOwner, ownerRef.current))
      ) {
        setInternalLoading(false);
      }
    }
  }, [apiClient, turns, sessionId, agentName, sessionProtocol, acpSessionId, acpTranscriptEpoch, isAcpSession, owner.authEpoch, owner.selectionEpoch, owner.resetEpoch, owner.sessionProtocol, owner.acpSessionId, owner.acpTranscriptEpoch, token, readGuard, acpTracker]);

  // Snapshot changes must not schedule another read; selection/auth changes do.
  const fetchTranscriptRef = React.useRef(fetchTranscript);
  fetchTranscriptRef.current = fetchTranscript;
  React.useEffect(() => {
    void fetchTranscriptRef.current();
    return () => readGuard.invalidate();
  }, [apiClient, turns, sessionId, agentName, owner.authEpoch, owner.selectionEpoch, resetReadEpoch, readGuard]);

  const pending = pendingPrompts.get(targetSessionOrAgent);
  const pendingPrompt = pending?.draftKey === defaultDraftKey || pending?.draftKey === restoredDraftKey ? pending : undefined;
  const filteredTurns = React.useMemo(() => {
    let visible = effectiveTurns;
    if (pendingPrompt) {
      const matches = effectiveTurns.reduce<number[]>((indices, turn, index) => {
        const body = extractTurnAttachments(turn.content || "", {
          stripAgyWrapper: true,
        }).cleanedContent.trim();
        if (turn.role.toLowerCase() === "user" && body === pendingPrompt.content) {
          indices.push(index);
        }
        return indices;
      }, []);
      if (matches.length > pendingPrompt.matchingBefore) {
        const duplicate = matches[matches.length - 1];
        visible = effectiveTurns.filter((_, index) => index !== duplicate);
      }
    }
    const q = filterQuery.trim().toLowerCase();
    if (!q) {
      return visible;
    }
    return visible.filter((t) => {
      if (t.content.toLowerCase().includes(q)) return true;
      if (t.thinking && t.thinking.toLowerCase().includes(q)) return true;
      if (t.role.toLowerCase().includes(q)) return true;
      return (t.tool_calls ?? []).some(
        (tc) =>
          tc.name.toLowerCase().includes(q) ||
          JSON.stringify(tc.arguments ?? "").toLowerCase().includes(q),
      );
    });
  }, [effectiveTurns, filterQuery, pendingPrompt]);

  const { displayedTurns, hiddenTurnCount } = React.useMemo(() => {
    if (filterQuery.trim() || filteredTurns.length <= visibleTurnLimit) {
      return { displayedTurns: filteredTurns, hiddenTurnCount: 0 };
    }
    const hidden = filteredTurns.length - visibleTurnLimit;
    return {
      displayedTurns: filteredTurns.slice(hidden),
      hiddenTurnCount: hidden,
    };
  }, [filteredTurns, filterQuery, visibleTurnLimit]);
  const effectiveAcpTranscriptEpoch = owner.acpTranscriptEpoch ?? null;
  const turnKeyOptions = React.useMemo(
    () => ({
      isAcp: isAcpEffective,
      acpTranscriptEpoch: effectiveAcpTranscriptEpoch,
    }),
    [isAcpEffective, effectiveAcpTranscriptEpoch],
  );
  const displayedTurnKeys = React.useMemo(
    () => buildTranscriptTurnKeys(displayedTurns, turnKeyOptions),
    [displayedTurns, turnKeyOptions],
  );
  const resolveTurnKey = (turn: TranscriptTurn): string =>
    displayedTurnKeys.get(turn) ?? getTranscriptTurnKey(turn, turnKeyOptions);

  React.useEffect(() => {
    setVisibleTurnLimit(100);
    setSinceLastPromptExpanded(false);
  }, [targetSessionOrAgent]);

  const sinceLastPrompt = React.useMemo(
    () => computeSinceLastPromptSummary(effectiveTurns),
    [effectiveTurns],
  );

  const scrollToTurnIndex = React.useCallback(
    (turnIndex: number) => {
      if (typeof window !== "undefined") {
        window.dispatchEvent(
          new CustomEvent(EXPAND_TURN_EVENT, { detail: { turnIndex } }),
        );
      }
      const container = scrollContainerRef.current;
      const tryScroll = () => {
        const root = container ?? document;
        const card =
          root.querySelector<HTMLElement>(
            `[data-testid="turn-card-${turnIndex}"]`,
          ) ??
          Array.from(
            root.querySelectorAll<HTMLElement>("[data-turn-indices]"),
          ).find((el) =>
            (el.getAttribute("data-turn-indices") || "")
              .split(",")
              .includes(String(turnIndex)),
          ) ??
          null;
        if (card) {
          if (typeof card.scrollIntoView === "function") {
            card.scrollIntoView({ behavior: "smooth", block: "center" });
          }
          return true;
        }
        return false;
      };
      if (tryScroll()) {
        return;
      }
      // If the turn is inside hidden older history, expand the visible window first.
      if (filteredTurns.length > visibleTurnLimit) {
        setVisibleTurnLimit(filteredTurns.length);
        requestAnimationFrame(() => {
          tryScroll();
        });
      }
    },
    [filteredTurns.length, visibleTurnLimit],
  );

  const lastTurnKey = React.useMemo(
    () => computeLastTurnKey(filteredTurns),
    [filteredTurns],
  );

  React.useEffect(() => {
    const targetChanged = prevTargetRef.current !== targetSessionOrAgent;
    const reconnected = !prevWsConnectedRef.current && Boolean(wsConnected);
    const initialLoad = prevTurnCountRef.current === 0 && filteredTurns.length > 0;
    // Count alone misses new turns in a full sliding window; the tail key
    // changes on every new or streamed turn.
    const newTurnsArrived = hasNewTurnActivity(
      prevTurnCountRef.current,
      prevLastTurnKeyRef.current,
      filteredTurns,
    );

    if (targetChanged) {
      prevTargetRef.current = targetSessionOrAgent;
      if (filteredTurns.length > 0) {
        restoreOrScrollSession("auto");
      } else {
        const saved = targetSessionOrAgent
          ? sessionScrollMemory.get(targetSessionOrAgent)
          : undefined;
        isNearBottomRef.current = saved ? saved.pinnedToBottom : true;
      }
    } else if (reconnected || initialLoad) {
      restoreOrScrollSession("auto");
    } else if (newTurnsArrived && isNearBottomRef.current) {
      scrollToBottom("auto");
    }

    prevWsConnectedRef.current = Boolean(wsConnected);
    prevTurnCountRef.current = filteredTurns.length;
    prevLastTurnKeyRef.current = lastTurnKey;
  }, [
    targetSessionOrAgent,
    filteredTurns.length,
    lastTurnKey,
    filteredTurns,
    wsConnected,
    scrollToBottom,
    restoreOrScrollSession,
  ]);

  const handleJumpToBottom = () => {
    scrollToBottom("smooth");
  };

  const readFilesAsAttachments = React.useCallback(async (files: FileList | File[]) => {
    const fileArray = Array.from(files);
    const target = currentDraftKeyRef.current;
    if (fileArray.length === 0 || !target) return;
    pendingAttachmentReads.set(target, (pendingAttachmentReads.get(target) ?? 0) + 1);
    try {
      const loaded = await Promise.all(fileArray.map((f) => fileToPromptAttachment(f)));
      const previous = mountedRef.current && currentDraftKeyRef.current === target
        ? draftRef.current : loadSessionDraft(target);
      const draft = { ...previous, attachments: [...previous.attachments, ...loaded] };
      saveSessionDraft(target, draft);
      notifyDraft(target, draft);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Failed to read attachment";
      sessionSendErrors.set(target, message);
      notifyDraft(target, null, message);
    } finally {
      const remaining = (pendingAttachmentReads.get(target) ?? 1) - 1;
      if (remaining > 0) pendingAttachmentReads.set(target, remaining);
      else pendingAttachmentReads.delete(target);
    }
  }, []);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      void readFilesAsAttachments(e.target.files);
      e.target.value = "";
    }
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    if (e.clipboardData?.files && e.clipboardData.files.length > 0) {
      e.preventDefault();
      void readFilesAsAttachments(e.clipboardData.files);
    }
  };

  const handleToggleAlwaysSendNow = (next: boolean) => {
    setAlwaysSendNow(next);
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        window.localStorage.setItem(ALWAYS_SEND_NOW_STORAGE_KEY, String(next));
      }
    } catch {
      // Ignore storage errors
    }
  };

  const handleRecoverParkedPrompt = async (draft: ParkedPromptDraft, restore: boolean) => {
    const authEpoch = getAuthEpochRef.current?.();
    const accepts = () => authEpoch !== null && authEpoch === getAuthEpochRef.current?.() && isCurrentOperation();
    if (!apiClient || !recoveryScope || !restoredDraftKey || recovering || !accepts()) return;
    const composerAvailable = () => !draftRef.current.promptText && !draftRef.current.attachments.length &&
      !pendingPrompts.has(targetSessionOrAgent) && !pendingAttachmentReads.has(draftKey);
    if (restore && ((!sessionId && draft.epoch !== "local") || !composerAvailable())) return;
    setRecovering(true);
    try {
      const backups = readParkedPromptDrafts(recoveryScope);
      const staged = backups.find((item) => sameParkedPrompt(item, draft));
      const savedAttachments = draft.attachments ?? staged?.attachments;
      let files = savedAttachments ?? [];
      if (restore && !savedAttachments) {
        const restored = await Promise.allSettled(draft.files.map(async (file) => {
          const blob = await apiClient.getQueuedPromptAttachment(file.url);
          return fileToPromptAttachment(new File([blob], file.name, { type: file.media_type }));
        }));
        files = restored.flatMap((result) => result.status === "fulfilled" ? [result.value] : []);
      }
      if (!accepts() || (restore && !composerAvailable())) return;
      if (restore && draft.retainedByHub) {
        // A DELETE can succeed even if its reply is lost or the composer changes while waiting.
        // Reuse a matching backup. Never overwrite a different edit in the same epoch.
        const collision = backups.some((item) => item.id === draft.id && item.epoch === draft.epoch);
        const epoch = staged?.epoch ?? (collision ? "restore-" + Date.now() + "-" + ++submissionDraftSequence : draft.epoch);
        writeParkedPromptDraft(recoveryScope, { ...draft, epoch, attachments: files, retainedByHub: undefined });
        refreshPendingPrompts();
      }
      if (draft.recovery === "session_replaced" || draft.recovery === "refused") {
        try {
          // A staged browser copy may survive a lost DELETE reply. Its ID alone
          // cannot authorize removing a different edit, even on the old session.
          const matchesRefusal = (row: QueuedOperatorPrompt) =>
            row.delivery_state === "refused" && matchesQueuedPrompt(draft, row);
          let shouldCancel = draft.retainedByHub === true;
          if (!shouldCancel && !observedQueue.some((row) => row.id === draft.id && !matchesRefusal(row))) {
            const current = await apiClient.getSessionQueue(draft.sessionId);
            if (!accepts() || (restore && !composerAvailable())) return;
            shouldCancel = current.session_id === draft.sessionId && current.queue.some(matchesRefusal);
          }
          if (draft.retainedByHub && onCancelQueued) {
            await onCancelQueued(draft.id);
          } else if (shouldCancel) {
            const target = draft.retainedByHub ? targetSessionOrAgent : draft.sessionId;
            const requestStartedSeq = ++queueTimelineSeq;
            const response = await apiClient.cancelQueuedPrompt(target, draft.id);
            if (accepts() && !onCancelQueued && target === targetSessionOrAgent) {
              adoptPromptMetadata(response);
              if (Array.isArray(response.queue)) {
                applyAuthoritativeInternalQueue(target, response.queue, owner, requestStartedSeq);
              }
            }
          }
        } catch (error) {
          if (!(error instanceof HubApiError && error.status === 404)) throw error;
        }
      }
      if (!accepts() || (restore && !composerAvailable())) return;
      if (restore) {
        const restored = { promptText: draft.text, attachments: files };
        saveSessionDraft(restoredDraftKey, restored);
        draftRef.current = restored;
        currentDraftKeyRef.current = restoredDraftKey;
        setDraftKey(restoredDraftKey);
        notifyDraft(restoredDraftKey, restored);
        if (files.length !== (draft.attachmentCount ?? draft.files.length)) {
          setSubmitError("Reattach any unavailable files before sending this draft.");
        }
      }
      for (const copy of readParkedPromptDrafts(recoveryScope)) {
        if (sameParkedPrompt(copy, draft)) writeParkedPromptDraft(recoveryScope, copy, true);
      }
      refreshPendingPrompts();
      onRefresh?.();
    } catch (error) {
      if (accepts()) setSubmitError(error instanceof Error ? error.message : "Could not recover the queued prompt.");
    } finally {
      if (mountedRef.current) setRecovering(false);
    }
  };

  const updateParkedBackup = (promptId: string, authEpoch: number | null | undefined, edited?: string) => {
    if (!recoveryScope || authEpoch === null || authEpoch !== getAuthEpochRef.current?.() ||
      owner.authEpoch !== ownerRef.current.authEpoch || apiClient?.getToken() !== token) return;
    const item = effectiveQueue.find((row) => row.id === promptId);
    if (!item) return;
    for (const draft of readParkedPromptDrafts(recoveryScope)) {
      if (!matchesQueuedPrompt(draft, item)) continue;
      if (edited === undefined) writeParkedPromptDraft(recoveryScope, draft, true);
      else writeParkedPromptDraft(recoveryScope, { ...draft, text: edited, queuedText: edited });
    }
    refreshPendingPrompts();
  };

  const handleSendQueuedNow = async (promptId: string) => {
    if (!targetSessionOrAgent) return;
    const submittedTarget = targetSessionOrAgent;
    const sendKey = sendNowInFlightKey(submittedTarget, promptId);
    if (inFlightSendNowRef.current.has(sendKey)) return;
    const authEpoch = getAuthEpochRef.current?.();
    // Composer-held prompts are known not to have landed; Send Now goes through the hub send-now endpoint, which re-runs composer checks safely (#496).
    const observedItem = observedQueue.find((queued) => queued.id === promptId);
    const effectiveItem = effectiveQueue.find((queued) => queued.id === promptId);
    if (!observedItem || !isComposerHeldPrompt(observedItem)) {
      if (activeUnconfirmedIds.has(promptId) || effectiveItem?.delivery_state === "unconfirmed") return;
    }
    inFlightSendNowRef.current.add(sendKey);
    setInFlightSendNowKeys((prev) => {
      if (prev.has(sendKey)) return prev;
      const next = new Set(prev);
      next.add(sendKey);
      return next;
    });
    const attemptSeq = allocateQueueTimelineSeq();
    const codexSendNow = adapter === "codex" && authority?.tier !== "peer";
    let response: PromptResponse | undefined;
    let attempted = false;
    try {
      setSubmitError(null);
      sessionSendErrors.delete(submittedTarget);
      setSendErrorsByTarget((prev) => {
        const next = { ...prev };
        delete next[submittedTarget];
        return next;
      });
      if (onSendQueuedNow) {
        attempted = true;
        response = (await onSendQueuedNow(promptId)) as PromptResponse | undefined;
        const res = codexSendNow ? codexSendNowReceipt(submittedTarget, response) : response;
        if (isPromptDeliveryFailure(res)) {
          if (res?.delivery_stage === "refused" && retireUnconfirmedGuard(submittedTarget, promptId, true, apiClient, true, attemptSeq)) {
            notifyDeliveryReceipts();
          }
          throw new Error(res?.delivery_error || "Queued message delivery could not be confirmed");
        }
        if (codexSendNow && res?.delivery_stage === "unconfirmed") {
          recordUnconfirmedDelivery(submittedTarget, promptId, { apiClient, attemptSeq });
        } else {
          if (res?.delivery_stage === "held" || res?.delivered === true) {
            retireUnconfirmedGuard(submittedTarget, promptId, true, apiClient, true, attemptSeq);
          }
          recordPromptDelivery(submittedTarget, res, undefined, undefined, attemptSeq, undefined, apiClient);
        }
      } else if (apiClient) {
        attempted = true;
        response = await apiClient.sendQueuedPromptNow(submittedTarget, promptId);
        const res = codexSendNow ? codexSendNowReceipt(submittedTarget, response) : response;
        if (isCurrentOperation()) {
          adoptPromptMetadata(res);
          if (Array.isArray(res.queue)) {
            applyAuthoritativeInternalQueue(submittedTarget, res.queue, owner, attemptSeq);
          }
          if (typeof res.is_busy === "boolean") {
            setInternalIsBusy(res.is_busy);
          }
        }
        if (isPromptDeliveryFailure(res)) {
          if (res.delivery_stage === "refused" && retireUnconfirmedGuard(submittedTarget, promptId, true, apiClient, true, attemptSeq)) {
            notifyDeliveryReceipts();
          }
          throw new Error(res.delivery_error || "Queued message delivery could not be confirmed");
        }
        if (codexSendNow && res.delivery_stage === "unconfirmed") {
          recordUnconfirmedDelivery(submittedTarget, promptId, { apiClient, attemptSeq });
        } else {
          if (res.delivery_stage === "held" || res.delivered === true) {
            retireUnconfirmedGuard(submittedTarget, promptId, true, apiClient, true, attemptSeq);
          }
          recordPromptDelivery(submittedTarget, res, undefined, undefined, attemptSeq, undefined, apiClient);
        }
        if (isCurrentOperation()) {
          const content = res.effective_body || res.prompt;
          if (content && res.delivery_stage !== "unconfirmed" && res.delivery_stage !== "held") {
            appendConfirmedPrompt(content);
          }
        }
      }
      if (response?.delivered === true && response.delivery_stage === "transport_accepted") updateParkedBackup(promptId, authEpoch);
      if (isCurrentOperation()) {
        scrollToBottom("smooth");
      }
    } catch (err) {
      if (codexSendNow && attempted && !isPromptDeliveryFailure(response) && !isKnownPromptRefusal(err)) {
        recordUnconfirmedDelivery(submittedTarget, promptId, { apiClient, attemptSeq });
        return;
      }
      if (codexSendNow && attempted) recordPromptRefusal(submittedTarget, apiClient, attemptSeq);
      const message = err instanceof Error ? err.message : "Failed to send queued message";
      sessionSendErrors.set(defaultDraftKey, message);
      notifyDraft(defaultDraftKey, null, message);
    } finally {
      inFlightSendNowRef.current.delete(sendKey);
      if (mountedRef.current) {
        setInFlightSendNowKeys((prev) => {
          if (!prev.has(sendKey)) return prev;
          const next = new Set(prev);
          next.delete(sendKey);
          return next;
        });
      }
    }
  };

  const handleCancelQueued = async (promptId: string) => {
    if (!targetSessionOrAgent) return;
    const authEpoch = getAuthEpochRef.current?.();
    const item = effectiveQueue.find((queued) => queued.id === promptId);
    if (item?.delivery_state === "unconfirmed" && !(item && isComposerHeldPrompt(item)) && !window.confirm(
      "Delivery may have succeeded. Check the session before removing this record. Remove it anyway?",
    )) return;
    const submittedTarget = targetSessionOrAgent;
    if (editingQueueId === promptId) {
      setEditingQueueId(null);
      setEditingQueueText("");
    }
    try {
      if (onCancelQueued) {
        await onCancelQueued(promptId);
      } else if (apiClient) {
        const requestStartedSeq = ++queueTimelineSeq;
        const res = await apiClient.cancelQueuedPrompt(submittedTarget, promptId);
        if (isCurrentOperation()) {
          adoptPromptMetadata(res);
          if (Array.isArray(res.queue)) {
            applyAuthoritativeInternalQueue(submittedTarget, res.queue, owner, requestStartedSeq);
          }
          if (typeof res.is_busy === "boolean") {
            setInternalIsBusy(res.is_busy);
          }
        }
      }
      if (retireUnconfirmedGuard(submittedTarget, promptId, false, apiClient, true)) {
        notifyDeliveryReceipts();
      }
      updateParkedBackup(promptId, authEpoch);
    } catch (err) {
      if (isCurrentOperation()) {
        setSubmitError(
          err instanceof Error ? err.message : "Failed to cancel queued message",
        );
      }
    }
  };

  const handleSaveEditedQueued = async (promptId: string) => {
    const trimmed = editingQueueText.trim();
    if (!targetSessionOrAgent || !trimmed) return;
    const submittedTarget = targetSessionOrAgent;
    const authEpoch = getAuthEpochRef.current?.();
    try {
      if (onUpdateQueued) {
        await onUpdateQueued(promptId, trimmed);
      } else if (apiClient) {
        const requestStartedSeq = ++queueTimelineSeq;
        const res = await apiClient.updateQueuedPrompt(
          submittedTarget,
          promptId,
          trimmed,
        );
        if (isCurrentOperation()) {
          adoptPromptMetadata(res);
          if (Array.isArray(res.queue)) {
            applyAuthoritativeInternalQueue(submittedTarget, res.queue, owner, requestStartedSeq);
          }
          if (typeof res.is_busy === "boolean") {
            setInternalIsBusy(res.is_busy);
          }
        }
      } else {
        setInternalQueue((prev) =>
          prev.map((item) =>
            item.id === promptId
              ? { ...item, prompt: trimmed, effective_body: trimmed }
              : item,
          ),
        );
      }
      updateParkedBackup(promptId, authEpoch, trimmed);
      if (isCurrentOperation()) {
        setEditingQueueId(null);
        setEditingQueueText("");
      }
    } catch (err) {
      if (isCurrentOperation()) {
        setSubmitError(
          err instanceof Error ? err.message : "Failed to update queued message",
        );
      }
    }
  };

  const canSend =
    (promptText.trim().length > 0 || attachments.length > 0) &&
    !submitting &&
    Boolean(targetSessionOrAgent);

  const submitPrompt = async () => {
    const trimmedPrompt = promptText.trim();
    if (
      (!trimmedPrompt && attachments.length === 0) ||
      submitting ||
      !targetSessionOrAgent ||
      pendingPrompts.has(targetSessionOrAgent)
    ) {
      return;
    }
    const submittedTarget = targetSessionOrAgent;
    const submittedDraftKey = draftKey;
    const submittedAuthEpoch = getAuthEpochRef.current?.();
    if (submittedAuthEpoch === null) return;
    const submittedToken = apiClient?.getToken();
    const sameSubmissionAuth = () => submittedAuthEpoch === getAuthEpochRef.current?.() &&
      owner.authEpoch === ownerRef.current.authEpoch && submittedToken === apiClient?.getToken();
    const submittedDraft = { promptText, attachments: [...attachments] };
    const content = trimmedPrompt || FILE_ONLY_PROMPT;
    const backUpSubmission = (scope: string, recovery: "submission_refused" | "submission_unconfirmed") => {
      writeParkedPromptDraft(scope, {
        id: globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${++submissionDraftSequence}`,
        sessionId: submittedTarget, epoch: "local", text: submittedDraft.promptText, queuedText: content,
        files: [], recovery, attachmentCount: submittedDraft.attachments.length,
        attachments: submittedDraft.attachments,
      });
    };
    const matchingBefore = effectiveTurns.filter((turn) =>
      turn.role.toLowerCase() === "user" &&
      extractTurnAttachments(turn.content || "", { stripAgyWrapper: true })
        .cleanedContent.trim() === content,
    ).length;
    const payload: PromptRequest = {
      prompt: content,
      urgency: "normal",
      subject: undefined,
      ...(submittedDraft.attachments.length > 0
        ? { attachments: submittedDraft.attachments }
        : {}),
      ...(alwaysSendNow ? { send_now: true } : {}),
    };

    const pending: PendingPrompt = { content, attachments: submittedDraft.attachments, matchingBefore, draftKey: submittedDraftKey };
    pendingPrompts.set(submittedTarget, pending);
    notifyPendingPrompts();
    setSubmitError(null);
    sessionSendErrors.delete(defaultDraftKey);
    sessionSendErrors.delete(submittedDraftKey);
    setSendErrorsByTarget((prev) => {
      const next = { ...prev };
      delete next[defaultDraftKey];
      delete next[submittedDraftKey];
      return next;
    });
    clearSessionDraft(submittedDraftKey);
    draftRef.current = { promptText: "", attachments: [] };
    setPromptText("");
    setAttachments([]);
    scrollToBottom("smooth");
    const codexSendNow = adapter === "codex" && authority?.tier !== "peer" && payload.send_now === true;
    const attemptSeq = allocateQueueTimelineSeq();
    let res: PromptResponse | undefined;
    let attempted = false;
    try {
      if (onSendPrompt) {
        attempted = true;
        res = (await onSendPrompt(submittedTarget, payload)) as
          | PromptResponse
          | undefined;
      } else if (apiClient) {
        attempted = true;
        res = await apiClient.sendSessionPrompt(submittedTarget, payload);
      } else {
        throw new Error("No prompt connection is available");
      }
      if (codexSendNow) res = codexSendNowReceipt(submittedTarget, res);
      if (res?.delivery_stage === "held" && !sameSubmissionAuth()) return;
      const wasQueued = Boolean(res && (res.queued || res.status === "queued"));
      const deliveryFailed = !wasQueued && isPromptDeliveryFailure(res);
      const queuedItem = res?.queued_prompt;
      const epoch = res?.queue_epoch;
      const backupParked = wasQueued && Boolean(recoveryScope && epoch && queuedItem?.claude_terminal && queuedItem.session_id === res?.session_id) &&
        sameSubmissionAuth();
      if (backupParked && recoveryScope && epoch && queuedItem &&
        !readParkedPromptDrafts(recoveryScope).some((draft) => draft.epoch === epoch && draft.id === queuedItem.id)) {
        writeParkedPromptDraft(recoveryScope, {
          id: queuedItem.id, sessionId: queuedItem.session_id, epoch,
          text: submittedDraft.promptText, queuedText: queuedItem.prompt,
          files: (queuedItem.attachments ?? []).map(({ name, media_type, url }) => ({ name, media_type, url })),
        });
      }
      if (
        isCurrentOperation() && !onSendPrompt && apiClient && res &&
        (!deliveryFailed || res.delivery_stage === "held")
      ) {
        adoptPromptMetadata(res);
        if (Array.isArray(res.queue)) {
          applyAuthoritativeInternalQueue(submittedTarget, res.queue, owner, attemptSeq);
        }
        if (typeof res.is_busy === "boolean") setInternalIsBusy(res.is_busy);
        if (!wasQueued && res.delivery_stage !== "unconfirmed" && res.delivery_stage !== "held") {
          const body = res.effective_body || payload.prompt;
          appendConfirmedPrompt(body, matchingBefore, content);
        }
        void fetchTranscript();
      }
      if (deliveryFailed) {
        const message = promptDeliveryStatus(res) || res?.delivery_error || "Message delivery failed";
        const detail = res?.delivery_stage === "refused" && res.failure_stage === "QueueSpawn"
          ? codexThreadUnavailableMessage(res.codex_thread_unavailable)
          : "";
        throw new Error(detail ? `${message} ${detail}` : message);
      }
      recordPromptDelivery(submittedTarget, backupParked ? undefined : res, sameSubmissionAuth() ? promptDiagnosticScope : undefined, undefined, attemptSeq, undefined, apiClient);
      if (mountedRef.current && currentTargetRef.current === submittedTarget && !wasQueued) {
        scrollToBottom("smooth");
        requestAnimationFrame(() => scrollToBottom("smooth"));
      }
    } catch (err) {
      if (recoveryScope && !sameSubmissionAuth()) return;
      if (recoveryScope && adapter === "claude" && !payload.send_now && attempted &&
        !res && !isKnownPromptRefusal(err)) {
        backUpSubmission(recoveryScope, "submission_unconfirmed");
        return;
      }
      if (codexSendNow && attempted && !isPromptDeliveryFailure(res) && !isKnownPromptRefusal(err)) {
        recordUnconfirmedDelivery(submittedTarget, undefined, { apiClient, attemptSeq });
        return;
      }
      if ((codexSendNow && attempted) || res?.delivery_stage === "held") {
        recordPromptRefusal(submittedTarget, apiClient, attemptSeq);
      }
      const message = err instanceof Error ? err.message : "Failed to send message";
      sessionSendErrors.set(submittedDraftKey, message);
      const currentDraft = mountedRef.current && currentDraftKeyRef.current === submittedDraftKey
        ? draftRef.current : loadSessionDraft(submittedDraftKey);
      let restored: SessionDraft | null = null;
      if (currentDraft.promptText.length === 0 && currentDraft.attachments.length === 0 &&
          !pendingAttachmentReads.has(submittedDraftKey)) {
        restored = submittedDraft;
        saveSessionDraft(submittedDraftKey, restored);
      } else if (recoveryScope && (adapter === "claude" || submittedDraftKey === restoredDraftKey) &&
        (isKnownPromptRefusal(err) || res?.delivery_stage === "refused" ||
          res?.delivery_stage === "not_connected" || res?.delivery_stage === "held")) {
        backUpSubmission(recoveryScope, "submission_refused");
      }
      notifyDraft(submittedDraftKey, restored, message);

    } finally {
      if (pendingPrompts.get(submittedTarget) === pending) {
        pendingPrompts.delete(submittedTarget);
        notifyPendingPrompts();
      }
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (showSlashMenu) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setSlashActiveIndex((prev) => (prev + 1) % matchingSlashCommands.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setSlashActiveIndex(
          (prev) =>
            (prev - 1 + matchingSlashCommands.length) %
            matchingSlashCommands.length,
        );
        return;
      }
      if (
        (e.key === "Enter" && !e.metaKey && !e.ctrlKey && !e.shiftKey) ||
        e.key === "Tab"
      ) {
        const chosen =
          matchingSlashCommands[slashActiveIndex] ?? matchingSlashCommands[0];
        if (chosen) {
          e.preventDefault();
          handleSelectSlashCommand(chosen);
          return;
        }
      }
      if (e.key === "Escape") {
        e.preventDefault();
        setSlashMenuDismissed(true);
        return;
      }
    }
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void submitPrompt();
    }
  };

  return (
    <section
      className="fd-pane"
      data-testid="chat-pane"
      style={{
        minWidth: 0,
        width: "100%",
        maxWidth: "100%",
        overflowX: "hidden",
      }}
    >
      {/* Toolbar */}
      <div
        className="fd-chat-toolbar"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "6px",
          padding: "5px clamp(8px, 1.4vw, 14px)",
          borderBottom: "1px solid var(--border-subtle)",
          backgroundColor: "var(--bg-surface)",
          flexWrap: "nowrap",
          width: "100%",
          maxWidth: "100%",
          boxSizing: "border-box",
          flexShrink: 0,
        }}
      >
        <div
          className="chat-header-meta"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "4px",
            flex: 1,
            flexWrap: "nowrap",
            width: "100%",
            minWidth: 0,
          }}
        >
          <input
            type="search"
            name="fd-transcript-filter"
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck={false}
            data-1p-ignore="true"
            data-lpignore="true"
            data-form-type="other"
            className="fd-input fd-transcript-filter-input"
            placeholder="Filter transcript turns, tools, or reasoning..."
            aria-label="Filter transcript"
            value={filterQuery}
            onChange={(e) => setFilterQuery(e.target.value)}
            style={{
              width: "100%",
              maxWidth: "420px",
              flex: "1 1 0%",
              minWidth: 0,
              fontSize: "16px",
              padding: "4px 8px",
            }}
          />
          <span
            data-testid="session-busy-badge"
            title={activityLabel}
            style={{
              position: "absolute",
              width: "1px",
              height: "1px",
              padding: 0,
              margin: "-1px",
              overflow: "hidden",
              clip: "rect(0, 0, 0, 0)",
              whiteSpace: "nowrap",
              border: 0,
            }}
          >
            {activityLabel}
          </span>
          {isAcpSession && (
            <span
              className="fd-badge fd-mono"
              data-testid="session-acp-transport-badge"
              title="Experimental ACP (stdio) session transport — not production-admitted"
              style={{
                display: "inline-flex",
                alignItems: "center",
                padding: "2px 8px",
                whiteSpace: "nowrap",
                flexShrink: 0,
                fontSize: "10px",
                backgroundColor: "rgba(245, 158, 11, 0.16)",
                borderColor: "rgba(245, 158, 11, 0.45)",
                color: "#FBBF24",
                fontWeight: 600,
              }}
            >
              ACP Experimental
            </span>
          )}
          {showQuotaBadge && effectiveQuotaUsage && quotaExhausted && (
            <button
              type="button"
              data-testid="quota-exhausted-toolbar-pill"
              className="fd-badge fd-quota-badge is-exhausted"
              title={
                effectiveQuotaUsage.exhausted_reason?.trim() ||
                "Vendor account quota exhausted — click to open Agent Settings"
              }
              onClick={handleOpenAgentSettings}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "4px",
                padding: "2px 8px",
                cursor: "pointer",
                whiteSpace: "nowrap",
                borderColor: "var(--diff-del-border, rgba(239, 68, 68, 0.45))",
                backgroundColor: "var(--diff-del-bg, rgba(239, 68, 68, 0.14))",
                color: "var(--diff-del-text, #FCA5A5)",
                fontWeight: 600,
                flexShrink: 0,
              }}
            >
              {effectiveQuotaUsage.exhausted_reason?.trim() || "Quota exhausted"}
            </button>
          )}
          {(hydrationStatus !== undefined && hydrationStatus !== null) ||
          hydrationDispatched !== undefined ? (
            (() => {
              const effectiveHydrationStatus =
                normalizeHydrationStatus(hydrationStatus);
              const isFailed = effectiveHydrationStatus === "failed";
              const isConfirmed = effectiveHydrationStatus === "confirmed";
              const titleText = isFailed
                ? "Hydration failed (no route or launch died before hydration)"
                : isConfirmed
                  ? "Hydration confirmed by session"
                  : hydrationDispatched
                    ? "Hydration prompt dispatched (unconfirmed acceptance — normal for fresh launches)"
                    : "Hydration unconfirmed";
              return (
                <span
                  role={isFailed ? "status" : undefined}
                  data-testid="session-hydration-status-badge"
                  data-hydration-status={effectiveHydrationStatus}
                  data-hydration-dispatched={
                    hydrationDispatched !== undefined
                      ? String(Boolean(hydrationDispatched))
                      : undefined
                  }
                  className="fd-badge fd-mono"
                  title={titleText}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "4px",
                    padding: "2px 8px",
                    whiteSpace: "nowrap",
                    flexShrink: 0,
                    fontSize: "10px",
                    borderColor: isFailed
                      ? "rgba(245, 158, 11, 0.5)"
                      : isConfirmed
                        ? "rgba(16, 185, 129, 0.5)"
                        : "var(--border-subtle)",
                    backgroundColor: isFailed
                      ? "rgba(245, 158, 11, 0.14)"
                      : isConfirmed
                        ? "rgba(16, 185, 129, 0.14)"
                        : "var(--bg-surface)",
                    color: isFailed
                      ? "#FBBF24"
                      : isConfirmed
                        ? "#34D399"
                        : "var(--text-secondary)",
                    fontWeight: isFailed ? 600 : 500,
                  }}
                >
                  Hydration: {effectiveHydrationStatus}
                </span>
              );
            })()
          ) : null}
          {compactFeedback && (
            <span
              role="status"
              data-testid="compact-feedback"
              className="fd-badge"
              style={{ color: "var(--diff-add-text)", whiteSpace: "nowrap", flexShrink: 0 }}
            >
              {compactFeedback}
            </span>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "4px", flexShrink: 0 }}>
          {(onRefresh || apiClient) && (
            <button
              type="button"
              className="fd-btn"
              data-testid="chat-refresh-btn"
              aria-label={effectiveLoading ? "Syncing..." : "Refresh"}
              title={effectiveLoading ? "Syncing..." : "Refresh"}
              onClick={() => {
                if (onRefresh) {
                  onRefresh();
                } else {
                  void fetchTranscript();
                }
              }}
              disabled={effectiveLoading}
              style={{ flexShrink: 0, padding: "4px 8px" }}
            >
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M13.5 8A5.5 5.5 0 0 1 3.7 11.45"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                />
                <path
                  d="M2.5 8A5.5 5.5 0 0 1 12.3 4.55"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                />
                <polyline
                  points="10.2 4.8 12.5 4.7 12.2 2.4"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <polyline
                  points="5.8 11.2 3.5 11.3 3.8 13.6"
                  stroke="currentColor"
                  strokeWidth="1.45"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </button>
          )}
          <button
            type="button"
            className="fd-btn"
            onClick={handleJumpToBottom}
            title="Scroll to latest turn"
            style={{ flexShrink: 0, whiteSpace: "nowrap", padding: "4px 8px" }}
          >
            ↓ Latest
          </button>
        </div>
      </div>

      {hostedVendorVersions !== undefined && (
        <div className="fd-hosted-vendor-versions fd-mono">
          {terminalTarget && authority?.tier === "owner" && apiClient && (
            <NativeMenu key={JSON.stringify([owner, terminalTarget])} target={terminalTarget} apiClient={apiClient} />
          )}
          <span>CLI version {hostedVendorVersions?.cli ?? "unknown"}</span>
          {hostedVendorVersions?.daemon_expected && (
            <span>Daemon version {hostedVendorVersions.daemon ?? "unknown"}</span>
          )}
          {Boolean(hostedVendorVersions?.changes.length) && (
            <span role="status" className="fd-hosted-vendor-version-warning">
              <span aria-hidden="true">⚠ </span>
              {hostedVendorVersions?.changes
                .map(({ component, previous, current }) =>
                  `${component === "cli" ? "CLI" : "Daemon"} version changed from ${previous} to ${current}`,
                )
                .join(" · ")}
            </span>
          )}
        </div>
      )}

      {(() => {
        const normalizedHydrationWarnings =
          normalizeHydrationWarnings(hydrationWarnings);
        if (normalizedHydrationWarnings.length === 0) {
          return null;
        }
        return (
          <div
            role="status"
            data-testid="session-hydration-warnings"
            className="fd-mono"
            style={{
              backgroundColor: "rgba(245, 158, 11, 0.14)",
              borderBottom: "1px solid rgba(245, 158, 11, 0.45)",
              color: "#FBBF24",
              padding: "6px clamp(8px, 1.4vw, 14px)",
              fontSize: "11px",
              flexShrink: 0,
            }}
          >
            <ul
              style={{
                margin: 0,
                paddingLeft: "18px",
                display: "flex",
                flexDirection: "column",
                gap: "2px",
              }}
            >
              {normalizedHydrationWarnings.map((warning, idx) => (
                <li key={idx} data-testid="session-hydration-warning-item">
                  {warning}
                </li>
              ))}
            </ul>
          </div>
        );
      })()}

      {/* Docked "Since Your Last Prompt" Activity Bar */}
      {sinceLastPrompt && (
        <div
          data-testid="since-last-prompt-bar"
          style={{
            display: "flex",
            flexDirection: "column",
            backgroundColor: "var(--bg-surface)",
            borderBottom: "1px solid var(--border-subtle)",
            padding: "4px clamp(8px, 1.4vw, 14px)",
            gap: "4px",
            flexShrink: 0,
            width: "100%",
            maxWidth: "100%",
            boxSizing: "border-box",
            overflowX: "hidden",
            zIndex: 2,
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "6px",
              flexWrap: sinceLastPromptExpanded ? "wrap" : "nowrap",
              overflow: "hidden",
              minWidth: 0,
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "6px",
                flex: "1 1 0%",
                minWidth: 0,
                overflow: "hidden",
              }}
            >
              <button
                type="button"
                data-testid="since-last-prompt-toggle"
                aria-expanded={sinceLastPromptExpanded}
                onClick={() => {
                  if (sinceLastPromptExpanded && sinceLastPromptCategory === "all") {
                    setSinceLastPromptExpanded(false);
                  } else {
                    setSinceLastPromptCategory("all");
                    setSinceLastPromptExpanded(true);
                  }
                }}
                style={{
                  background: "transparent",
                  border: "none",
                  padding: "2px 4px",
                  color: "var(--accent-primary, #F59E0B)",
                  fontSize: "11px",
                  cursor: "pointer",
                  flexShrink: 0,
                }}
                title="Click to expand or collapse activity since your last prompt"
              >
                {sinceLastPromptExpanded ? "▾" : "▸"}
              </button>
              <button
                type="button"
                data-testid="since-last-prompt-jump-btn"
                className="fd-badge"
                onClick={() => scrollToTurnIndex(sinceLastPrompt.promptTurnIndex)}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = "var(--border-accent)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = "var(--border-subtle)";
                }}
                onFocus={(e) => {
                  e.currentTarget.style.borderColor = "var(--border-accent)";
                }}
                onBlur={(e) => {
                  e.currentTarget.style.borderColor = "var(--border-subtle)";
                }}
                style={{
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "var(--radius-sm, 4px)",
                  padding: "2px 8px",
                  cursor: "pointer",
                  textAlign: "left",
                  fontFamily: "inherit",
                  maxWidth: "100%",
                  minWidth: 0,
                  overflow: "hidden",
                }}
                title={displayedTurns.find((turn) => turn.index === sinceLastPrompt.promptTurnIndex)?.optimistic
                  ? "Jump to your pending prompt"
                  : `Jump to your prompt at turn #${sinceLastPrompt.promptTurnIndex}`}
              >
                <span
                  data-testid="since-last-prompt-text"
                  style={
                    sinceLastPromptExpanded
                      ? {
                          fontSize: "12px",
                          fontWeight: 500,
                          color: "var(--accent-primary, #F59E0B)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          display: "-webkit-box",
                          WebkitLineClamp: 4,
                          WebkitBoxOrient: "vertical",
                          lineHeight: 1.35,
                        }
                      : {
                          fontSize: "12px",
                          fontWeight: 500,
                          color: "var(--accent-primary, #F59E0B)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                          display: "block",
                          lineHeight: 1.35,
                        }
                  }
                >
                  {sinceLastPrompt.promptText || "(attachment / empty prompt)"}
                </span>
              </button>
            </div>

            <div
              data-testid="since-last-prompt-counts"
              style={{
                display: "flex",
                alignItems: "center",
                gap: "4px",
                flexWrap: sinceLastPromptExpanded ? "wrap" : "nowrap",
                flexShrink: 0,
                minWidth: 0,
              }}
            >
              <button
                type="button"
                data-testid="since-last-prompt-replies-btn"
                aria-pressed={
                  sinceLastPromptExpanded && sinceLastPromptCategory === "replies"
                }
                className="fd-badge fd-mono"
                onClick={() => {
                  if (sinceLastPromptExpanded && sinceLastPromptCategory === "replies") {
                    setSinceLastPromptExpanded(false);
                    setSinceLastPromptCategory("all");
                  } else {
                    setSinceLastPromptCategory("replies");
                    setSinceLastPromptExpanded(true);
                  }
                }}
                style={{
                  fontSize: "10px",
                  padding: "1px 6px",
                  cursor: "pointer",
                  borderColor:
                    sinceLastPromptExpanded && sinceLastPromptCategory === "replies"
                      ? "var(--border-accent)"
                      : undefined,
                }}
                title="Click to filter assistant replies since your last prompt"
              >
                {sinceLastPrompt.assistantRepliesCount}{" "}
                {sinceLastPrompt.assistantRepliesCount === 1 ? "reply" : "replies"}
              </button>
              <button
                type="button"
                data-testid="since-last-prompt-tools-btn"
                aria-pressed={
                  sinceLastPromptExpanded && sinceLastPromptCategory === "tools"
                }
                className="fd-badge fd-mono"
                onClick={() => {
                  if (sinceLastPromptExpanded && sinceLastPromptCategory === "tools") {
                    setSinceLastPromptExpanded(false);
                    setSinceLastPromptCategory("all");
                  } else {
                    setSinceLastPromptCategory("tools");
                    setSinceLastPromptExpanded(true);
                  }
                }}
                style={{
                  fontSize: "10px",
                  padding: "1px 6px",
                  cursor: "pointer",
                  color:
                    sinceLastPrompt.toolCallsCount > 0
                      ? "var(--status-warn, #F59E0B)"
                      : "var(--text-muted)",
                  borderColor:
                    sinceLastPromptExpanded && sinceLastPromptCategory === "tools"
                      ? "var(--border-accent)"
                      : undefined,
                }}
                title={
                  sinceLastPrompt.toolSummaries.length > 0
                    ? sinceLastPrompt.toolSummaries
                        .map((t) => (t.count > 1 ? `${t.name} ×${t.count}` : t.name))
                        .join(", ")
                    : "Click to filter tool calls since your last prompt"
                }
              >
                {sinceLastPrompt.toolCallsCount}{" "}
                {sinceLastPrompt.toolCallsCount === 1 ? "tool call" : "tool calls"}
              </button>
              {sinceLastPrompt.touchedFiles.length > 0 && (
                <span
                  className="fd-badge fd-mono"
                  data-testid="since-last-prompt-files-badge"
                  style={{
                    fontSize: "10px",
                    padding: "1px 6px",
                    color: "var(--diff-add-text, #10B981)",
                  }}
                  title={sinceLastPrompt.touchedFiles.map((f) => f.path).join("\n")}
                >
                  {sinceLastPrompt.touchedFiles.length}{" "}
                  {sinceLastPrompt.touchedFiles.length === 1
                    ? "file touched"
                    : "files touched"}
                </span>
              )}
              {sinceLastPrompt.wireMessagesCount > 0 && (
                <button
                  type="button"
                  data-testid="since-last-prompt-wire-btn"
                  aria-pressed={
                    sinceLastPromptExpanded && sinceLastPromptCategory === "wire"
                  }
                  className="fd-badge fd-mono"
                  onClick={() => {
                    if (sinceLastPromptExpanded && sinceLastPromptCategory === "wire") {
                      setSinceLastPromptExpanded(false);
                      setSinceLastPromptCategory("all");
                    } else {
                      setSinceLastPromptCategory("wire");
                      setSinceLastPromptExpanded(true);
                    }
                  }}
                  style={{
                    fontSize: "10px",
                    padding: "1px 6px",
                    cursor: "pointer",
                    borderColor:
                      sinceLastPromptExpanded && sinceLastPromptCategory === "wire"
                        ? "var(--border-accent)"
                        : undefined,
                  }}
                  title="Click to filter wire messages since your last prompt"
                >
                  {sinceLastPrompt.wireMessagesCount} wire
                </button>
              )}
            </div>
          </div>

          {sinceLastPromptExpanded && (() => {
            const visibleSteps = sinceLastPrompt.steps.filter((step) => {
              if (sinceLastPromptCategory === "replies") {
                return step.kind === "reply";
              }
              if (sinceLastPromptCategory === "tools") {
                return step.kind === "tool" || step.kind === "file";
              }
              if (sinceLastPromptCategory === "wire") {
                return step.kind === "wire";
              }
              return true;
            });

            return (
              <div
                data-testid="since-last-prompt-details"
                data-filter-category={sinceLastPromptCategory}
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                  paddingTop: "6px",
                  borderTop: "1px solid var(--border-subtle)",
                  maxHeight: "180px",
                  overflowY: "auto",
                }}
              >
                {sinceLastPrompt.touchedFiles.length > 0 &&
                  (sinceLastPromptCategory === "all" ||
                    sinceLastPromptCategory === "tools") && (
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                        flexWrap: "wrap",
                      }}
                    >
                      <span
                        className="fd-mono"
                        style={{
                          fontSize: "10px",
                          fontWeight: 600,
                          color: "var(--text-muted)",
                          textTransform: "uppercase",
                        }}
                      >
                        Files touched:
                      </span>
                      {sinceLastPrompt.touchedFiles.map((file) => (
                        <button
                          key={file.path}
                          type="button"
                          className="fd-badge fd-mono"
                          data-testid={`since-last-prompt-file-${file.basename}`}
                          onClick={() => scrollToTurnIndex(file.turnIndex)}
                          title={`${file.path} (turn #${file.turnIndex})`}
                          style={{
                            fontSize: "10px",
                            padding: "1px 6px",
                            cursor: "pointer",
                            color: "var(--diff-add-text, #10B981)",
                          }}
                        >
                          {file.basename} · #{file.turnIndex}
                        </button>
                      ))}
                    </div>
                  )}

                {visibleSteps.length === 0 ? (
                  <div style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                    {sinceLastPrompt.steps.length === 0
                      ? "Waiting for agent activity after this prompt…"
                      : `No ${sinceLastPromptCategory} recorded since this prompt.`}
                  </div>
                ) : (
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "3px",
                    }}
                  >
                    {visibleSteps.map((step) => (
                      <button
                        key={step.id}
                        type="button"
                        data-testid={`since-last-prompt-step-${step.id}`}
                        onClick={() => scrollToTurnIndex(step.turnIndex)}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: "8px",
                          background: "transparent",
                          border: "none",
                          padding: "2px 6px",
                          borderRadius: "4px",
                          color: "var(--text-secondary)",
                          fontSize: "11px",
                          cursor: "pointer",
                          textAlign: "left",
                          fontFamily: "inherit",
                        }}
                      >
                        <span
                          style={{
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          <span
                            className="fd-mono"
                            style={{
                              color:
                                step.kind === "tool"
                                  ? "var(--status-warn, #F59E0B)"
                                  : step.kind === "file"
                                    ? "var(--diff-add-text, #10B981)"
                                    : step.kind === "wire"
                                      ? "var(--accent-primary, #3B82F6)"
                                      : "var(--text-muted)",
                              marginRight: "6px",
                            }}
                          >
                            [{step.kind}]
                          </span>
                          {step.label}
                        </span>
                        <span
                          className="fd-mono"
                          style={{
                            fontSize: "10px",
                            color: "var(--text-muted)",
                            flexShrink: 0,
                          }}
                        >
                          #{step.turnIndex}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}
        </div>
      )}

      {isAcpSession && (
        <AcpLiveControlsBar
          key={`acp-controls-${sessionId ?? ""}`}
          config={effectiveAcpConfig}
          operationSupport={effectiveAcpOperationSupport}
          usage={effectiveAcpUsage}
          authority={authority}
          onSetModel={handleSetAcpModel}
          onSetMode={handleSetAcpMode}
          testIdPrefix="acp"
        />
      )}

      {isAcpSession && (
        <AcpPermissionBanner
          key={`acp-permissions-${sessionId ?? ""}`}
          permissions={effectiveAcpPermissions}
          authority={authority}
          lastOutcome={effectiveAcpLastOutcome}
          onRespond={handleRespondAcpPermission}
        />
      )}

      {/* Record #103: Live Permission-Prompt Interception & Remote Approval Banner */}
      {(() => {
        // Transcript text is not a permission channel. Only explicit structured
        // requests supplied by the caller can populate the approval panel.
        const basePrompts = pendingPermissionPrompts ?? [];
        const resolvedPrompts = basePrompts.map((p) =>
          permPromptOverrides[p.id]
            ? { ...p, status: permPromptOverrides[p.id] }
            : p,
        );
        if (resolvedPrompts.length === 0) {
          return null;
        }
        const pendingCount = resolvedPrompts.filter(
          (p) => p.status === "pending",
        ).length;

        const handlePromptDecision = async (
          item: PendingPermissionPromptItem,
          decision: PermissionResponseDecision,
        ) => {
          setPermPromptOverrides((prev) => ({
            ...prev,
            [item.id]: decision,
          }));
          const label =
            decision === "approve_once"
              ? "Approved Once"
              : decision === "approve_session"
                ? "Approved for Session"
                : decision === "always_allow_rule"
                  ? "Added Always Allow Rule"
                  : decision === "deny"
                    ? "Denied"
                    : "Sent unverified PTY keys";
          setPermResolutionStatus(
            `${label} for ${item.agent} (${item.capability}: ${item.request_kind || "request"}) via ${item.transport}.`,
          );
          await onRespondPermissionPrompt?.(item, decision);
        };

        return (
          <div
            data-testid="chat-permission-prompt-banner"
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
                Live Permission-Prompt Interception &amp; Remote Approval
              </span>
              <span
                className="fd-badge fd-mono"
                data-testid="chat-permission-pending-count"
                style={{
                  backgroundColor:
                    pendingCount > 0
                      ? "rgba(245, 158, 11, 0.18)"
                      : "rgba(16, 185, 129, 0.14)",
                  color: pendingCount > 0 ? "#FBBF24" : "#34D399",
                  fontSize: "10px",
                }}
              >
                {pendingCount} pending
              </span>
            </div>

            {permResolutionStatus && (
              <div
                role="status"
                data-testid="chat-permission-resolution-status"
                className="fd-mono"
                style={{
                  fontSize: "11px",
                  padding: "4px 8px",
                  borderRadius: "4px",
                  backgroundColor: "rgba(16, 185, 129, 0.14)",
                  color: "#34D399",
                }}
              >
                {permResolutionStatus}
              </div>
            )}

            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: "6px",
              }}
            >
              {resolvedPrompts.map((item) => {
                const isPending = item.status === "pending";
                const isRpc = item.channel_kind === "rpc";
                return (
                  <div
                    key={item.id}
                    data-testid={`chat-perm-prompt-card-${item.id}`}
                    data-status={item.status}
                    data-channel-kind={item.channel_kind}
                    style={{
                      padding: "6px 8px",
                      borderRadius: "6px",
                      backgroundColor: "var(--bg-surface)",
                      border: isPending
                        ? "1px solid rgba(245, 158, 11, 0.45)"
                        : "1px solid var(--border-subtle)",
                      display: "flex",
                      flexDirection: "column",
                      gap: "5px",
                      fontSize: "11px",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: "6px",
                        flexWrap: "wrap",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: "6px",
                          flexWrap: "wrap",
                        }}
                      >
                        <code className="fd-mono" style={{ fontWeight: 700 }}>
                          {item.capability}
                        </code>
                        <span
                          className="fd-badge fd-mono"
                          style={{ fontSize: "9.5px" }}
                        >
                          {item.vendor} · {item.transport}
                        </span>
                        {isRpc ? (
                          <span
                            className="fd-badge fd-mono"
                            style={{
                              fontSize: "9.5px",
                              backgroundColor: "rgba(16, 185, 129, 0.14)",
                              color: "#34D399",
                            }}
                          >
                            Verified RPC Channel
                          </span>
                        ) : (
                          <span
                            className="fd-badge fd-mono"
                            data-testid={`chat-perm-notification-only-badge-${item.id}`}
                            style={{
                              fontSize: "9.5px",
                              backgroundColor: "rgba(245, 158, 11, 0.18)",
                              color: "#FBBF24",
                            }}
                          >
                            Notification Only (No Verified Approval RPC)
                          </span>
                        )}
                      </div>
                      <span
                        className="fd-badge fd-mono"
                        data-testid={`chat-perm-status-badge-${item.id}`}
                        style={{ fontSize: "9.5px" }}
                      >
                        {item.status}
                      </span>
                    </div>

                    <div
                      className="fd-mono"
                      data-testid={`chat-perm-command-${item.id}`}
                      style={{
                        fontSize: "10.5px",
                        padding: "3px 6px",
                        borderRadius: "4px",
                        backgroundColor: "var(--bg-elevated)",
                        color: "var(--text-primary)",
                      }}
                    >
                      [{item.request_kind || item.capability}]{" "}
                      {item.command_or_target}
                    </div>

                    {isPending && (
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: "6px",
                          flexWrap: "wrap",
                        }}
                      >
                        {isRpc ? (
                          <>
                            <button
                              type="button"
                              className="fd-btn fd-btn-primary"
                              data-testid={`chat-perm-approve-once-btn-${item.id}`}
                              style={{ fontSize: "10.5px", padding: "3px 8px" }}
                              onClick={() =>
                                void handlePromptDecision(item, "approve_once")
                              }
                            >
                              Approve Once
                            </button>
                            <button
                              type="button"
                              className="fd-btn"
                              data-testid={`chat-perm-approve-session-btn-${item.id}`}
                              style={{ fontSize: "10.5px", padding: "3px 8px" }}
                              onClick={() =>
                                void handlePromptDecision(
                                  item,
                                  "approve_session",
                                )
                              }
                            >
                              Approve for Session
                            </button>
                            <button
                              type="button"
                              className="fd-btn"
                              data-testid={`chat-perm-always-allow-btn-${item.id}`}
                              disabled={item.always_allow_supported === false}
                              title={
                                item.always_allow_supported === false
                                  ? "Vendor does not support durable rule writeback on this RPC"
                                  : "Persist durable allow rule"
                              }
                              style={{ fontSize: "10.5px", padding: "3px 8px" }}
                              onClick={() =>
                                void handlePromptDecision(
                                  item,
                                  "always_allow_rule",
                                )
                              }
                            >
                              Always Allow Rule
                            </button>
                            <button
                              type="button"
                              className="fd-btn"
                              data-testid={`chat-perm-deny-btn-${item.id}`}
                              style={{
                                fontSize: "10.5px",
                                padding: "3px 8px",
                                color: "#F87171",
                              }}
                              onClick={() =>
                                void handlePromptDecision(item, "deny")
                              }
                            >
                              Deny
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="fd-btn"
                            data-testid={`chat-perm-send-keys-unverified-btn-${item.id}`}
                            style={{
                              fontSize: "10.5px",
                              padding: "3px 8px",
                              borderColor: "rgba(245, 158, 11, 0.55)",
                              color: "#FBBF24",
                            }}
                            onClick={() =>
                              void handlePromptDecision(
                                item,
                                "send_keys_unverified",
                              )
                            }
                          >
                            Send keys — unverified
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        );
      })()}

      {/* Transcript Stream */}
      <div
        ref={scrollContainerRef}
        onScroll={handleScroll}
        className="fd-scroll"
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "12px",
        }}
      >
        {effectiveError && (
          <div
            role="alert"
            className="fd-card"
            style={{
              borderColor: "rgba(239, 68, 68, 0.45)",
              backgroundColor: "rgba(239, 68, 68, 0.12)",
              color: "#FCA5A5",
              fontSize: "12px",
            }}
          >
            {effectiveError}
          </div>
        )}

        {effectiveRefreshState === "stale" && (
          <div role="status" data-testid="chat-history-stale">
            History refresh unavailable; showing last loaded history
          </div>
        )}
        {effectiveRefreshState === "unavailable" && (
          <div
            role="status"
            className="fd-card"
            data-testid="chat-history-unavailable"
            data-unavailable-reason={effectiveUnavailableReason ?? undefined}
            style={{
              padding: "12px 14px",
              borderColor: "rgba(245, 158, 11, 0.45)",
              backgroundColor: "rgba(245, 158, 11, 0.1)",
              color: "var(--text-primary)",
              fontSize: "12px",
            }}
          >
            {formatTranscriptUnavailableReason(effectiveUnavailableReason)}
          </div>
        )}
        {effectiveRefreshState === "denied" && <div role="status">History access denied</div>}
        {effectiveRefreshState === "loading" && effectiveTurns.length === 0 && (
          <div role="status" data-testid="chat-loading-state">Loading history…</div>
        )}

        {(effectiveRefreshState === "ready" || effectiveRefreshState === "stale") &&
          isPartialHistory &&
          (effectiveTurns.length > 0 || Boolean(pendingPrompt)) && (
          <div
            role="status"
            className="fd-card"
            data-testid="chat-partial-history-banner"
            style={{
              padding: "8px 12px",
              borderColor: "rgba(56, 189, 248, 0.4)",
              backgroundColor: "rgba(56, 189, 248, 0.08)",
              color: "var(--text-secondary)",
              fontSize: "12px",
            }}
          >
            Partial history — earlier turns from before this live session reattached are not included.
          </div>
        )}

        {(effectiveRefreshState === "ready" || effectiveRefreshState === "stale") &&
          isHistoryTruncated && (
          <div
            role="status"
            className="fd-card"
            data-testid="chat-truncated-history-banner"
            style={{
              padding: "8px 12px",
              borderColor: "rgba(245, 158, 11, 0.4)",
              backgroundColor: "rgba(245, 158, 11, 0.08)",
              color: "var(--text-secondary)",
              fontSize: "12px",
            }}
          >
            {effectiveTranscriptTruncated
              ? "Truncated history — older turns were evicted from the live session buffer; showing the most recent turns."
              : `Truncated history — showing the most recent ${observedTurnCountForTruncation} of ${effectiveTranscriptTotalTurns} turns.`}
          </div>
        )}

        {(effectiveRefreshState === "ready" || effectiveRefreshState === "stale") &&
        isPartialHistory &&
        effectiveTurns.length === 0 &&
        !pendingPrompt ? (
          <div
            role="status"
            className="fd-card"
            data-testid="chat-partial-history-empty"
            style={{
              textAlign: "center",
              padding: "28px 20px",
              color: "var(--text-secondary)",
              borderColor: "rgba(56, 189, 248, 0.4)",
              backgroundColor: "rgba(56, 189, 248, 0.08)",
              margin: "auto 0",
            }}
          >
            <div
              style={{
                fontWeight: 600,
                fontSize: "14px",
                color: "var(--text-primary)",
                marginBottom: "6px",
              }}
            >
              Partial session history (no turns observed since reattach)
            </div>
            <div style={{ fontSize: "12px", maxWidth: "480px", margin: "0 auto" }}>
              Earlier turns from before this live session resumed are not replayed here. New messages will appear as they arrive.
            </div>
          </div>
        ) : filteredTurns.length === 0 &&
          !pendingPrompt &&
          effectiveRefreshState === "ready" &&
          (!isHistoryTruncated || effectiveTurns.length > 0) ? (
          <div
            className="fd-card"
            data-testid="chat-empty-state"
            style={{
              textAlign: "center",
              padding: "32px 20px",
              color: "var(--text-muted)",
              margin: "auto 0",
            }}
          >
            <div
              style={{
                fontWeight: 600,
                fontSize: "14px",
                color: "var(--text-primary)",
                marginBottom: "6px",
              }}
            >
              {effectiveTurns.length === 0
                ? `No transcript turns recorded for ${displayTarget}`
                : "No turns match the current filter"}
            </div>
            <div style={{ fontSize: "12px", maxWidth: "460px", margin: "0 auto" }}>
              {effectiveTurns.length === 0
                ? `Send a message below to dispatch directly to ${displayTarget}${
                    adapter ? ` (${adapter})` : ""
                  } over FerroWire and active session routes.`
                : "Clear the search filter above to view all session turns."}
            </div>
          </div>
        ) : (
          <>
            {hiddenTurnCount > 0 && (
              <div style={{ display: "flex", justifyContent: "center", padding: "4px 0" }}>
                <button
                  type="button"
                  className="fd-btn"
                  data-testid="load-earlier-turns-btn"
                  onClick={() => setVisibleTurnLimit((prev) => prev + 100)}
                  style={{ fontSize: "11px", padding: "4px 12px" }}
                >
                  Show earlier turns ({hiddenTurnCount} older)
                </button>
              </div>
            )}
            {groupConsecutiveWorkRuns(coalesceTurnsWithToolOutputs(displayedTurns)).map(
              (item, idx, arr) => {
                const isLastItem = idx === arr.length - 1;
                if (item.kind === "work-run") {
                  return (
                    <EncapsulatedWorkBlock
                      key={`work-run:${resolveTurnKey(item.groups[0].turn)}`}
                      groups={item.groups}
                      agentDisplayName={agentDisplayName ?? agentName ?? undefined}
                      isLastActive={isActivelyWorking && isLastItem}
                      getTurnKey={resolveTurnKey}
                      onOpenArtifact={onOpenArtifact}
                    />
                  );
                }
                const group = item.group;
                return (
                  <TurnCard
                    key={resolveTurnKey(group.turn)}
                    turn={group.turn}
                    attachedToolOutputs={group.attachedToolOutputs}
                    agentDisplayName={agentDisplayName ?? agentName ?? undefined}
                    isActive={
                      isActivelyWorking &&
                      isLastItem &&
                      group.attachedToolOutputs.length === 0
                    }
                    onOpenArtifact={onOpenArtifact}
                  />
                );
              },
            )}
          </>
        )}

        {pendingPrompt && (
          <div data-testid="optimistic-user-turn" aria-live="polite">
            <TurnCard turn={{
              index: -1,
              role: "user",
              content: pendingPrompt.content,
              thinking: null,
              tool_calls: [],
              created_at: null,
            }} />
            {pendingPrompt.attachments.map((attachment, index) => (
              <span key={`${attachment.name}-${index}`}>{attachment.name}</span>
            ))}
            <span>Sending...</span>
          </div>
        )}

        {isActivelyWorking &&
          !displayedTurns[displayedTurns.length - 1]?.thinking?.trim() && (
            <div data-testid="live-thinking-indicator">
              <ThinkingBlock
                thinking="Agent is reasoning and processing the current step..."
                isActive
              />
            </div>
          )}
      </div>

      {/* Unified Message Composer */}
      <div
        role="region"
        aria-label="Message Composer"
        data-testid="prompt-composer"
        className="fd-composer"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          if (e.dataTransfer?.files?.length) {
            e.preventDefault();
            void readFilesAsAttachments(e.dataTransfer.files);
          }
        }}
        style={{
          borderTop: "1px solid var(--border-subtle)",
          backgroundColor: "var(--bg-surface)",
          padding: "8px clamp(8px, 1.4vw, 14px)",
          display: "flex",
          flexDirection: "column",
          gap: "8px",
        }}
      >
        <div
          data-testid="composer-resize-handle"
          role="separator"
          aria-orientation="horizontal"
          aria-label="Resize message composer"
          title="Drag up or down to resize prompt composer"
          onMouseDown={handleComposerResizeStart}
          onTouchStart={handleComposerTouchResizeStart}
          style={{
            height: "16px",
            margin: "-8px 0 0 0",
            cursor: "ns-resize",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            userSelect: "none",
            touchAction: "none",
          }}
        >
          <div
            style={{
              width: "36px",
              height: "3px",
              borderRadius: "2px",
              backgroundColor: "var(--border-subtle)",
            }}
          />
        </div>
        {(deliveryStatus || receiptPromptId) && (
          <div role="status" className="fd-composer-delivery-receipt">
            {deliveryStatus}{receiptPromptId && <span> Prompt ID <code>{receiptPromptId}</code></span>}
          </div>
        )}
        {recoverableDrafts.map((draft) => (
          <div role="status" className="fd-composer-delivery-receipt" key={JSON.stringify([draft.epoch, draft.id, draft.retainedByHub])}>
            <div>{draft.recovery === "hub_restarted"
              ? "The Hub restarted before FerroDeck could verify this queued prompt. Check the session before resending."
              : draft.recovery === "session_replaced"
                ? "The original conversation changed. Its queued prompt is available as a draft."
                : draft.recovery === "submission_refused"
                  ? "The submitted prompt was refused. Its draft is available to restore."
                  : draft.recovery === "submission_unconfirmed"
                    ? "Delivery unconfirmed. Check the session and queue before resending."
                    : "The original session refused this queued prompt. Its draft is available to restore."}</div>
            <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={draft.text}>{draft.text || "Attached files"}</div>
            <div style={{ overflowWrap: "anywhere" }}>
              {(draft.files.length ? draft.files : draft.attachments ?? []).map((file) => file.name).join(", ")}
            </div>
            <button type="button" className="fd-btn" disabled={(!sessionId && draft.epoch !== "local") || recovering || Boolean(promptText || attachments.length) || submitting}
              onClick={() => void handleRecoverParkedPrompt(draft, true)}>
              Restore draft
            </button>{" "}
            <button type="button" className="fd-btn" disabled={recovering}
              onClick={() => void handleRecoverParkedPrompt(draft, false)}>
              Discard draft
            </button>
          </div>
        ))}
        {(submitError || sendErrorsByTarget[draftKey] || sendErrorsByTarget[defaultDraftKey]) && (
          <div
            role="alert"
            style={{
              fontSize: "12px",
              color: "#FCA5A5",
            }}
          >
            {submitError || sendErrorsByTarget[draftKey] || sendErrorsByTarget[defaultDraftKey]}
          </div>
        )}

        {effectiveInFlightUnconfirmed && (
          <div role="status" className="fd-composer-unconfirmed-warning">Previous send could not be confirmed. Check the session before sending queued messages.{effectiveQueue.some((item) => !item.delivery_state || item.delivery_state === "pending") && (onSendQueuedNow || apiClient) && " Send Now sends that item immediately and may overlap the previous turn."}</div>
        )}

        {effectiveUncertainPermissionFencesCount > 0 && (
          <div
            role="status"
            data-testid="acp-uncertain-permission-fence-banner"
            data-fence-count={effectiveUncertainPermissionFencesCount}
            className="fd-card"
            style={{
              padding: "8px 10px",
              display: "flex",
              flexDirection: "column",
              gap: "4px",
              backgroundColor: "rgba(245, 158, 11, 0.12)",
              borderColor: "rgba(245, 158, 11, 0.45)",
              color: "var(--text-primary)",
              fontSize: "11.5px",
            }}
          >
            <div style={{ fontWeight: 600 }}>
              Uncertain permission outcome fence ({effectiveUncertainPermissionFencesCount} active) — automatic queue dispatch is paused until verified or the session restarts.
            </div>
            {effectiveUncertainPermissionFences.map((fence) => (
              <div
                key={`${fence.key.permission_id}:${fence.key.attempt_id}:${fence.latched_at_ms}`}
                data-testid={`acp-uncertain-fence-${fence.key.permission_id}`}
                className="fd-mono"
                style={{ fontSize: "11px", color: "var(--text-secondary)" }}
              >
                {fence.key.permission_id}
                {fence.decision ? ` (${fence.decision})` : ""}
                {fence.detail ? ` — ${fence.detail}` : ""}
              </div>
            ))}
          </div>
        )}

        {effectiveQueueUnavailable && (
          <div
            role="status"
            data-testid="queue-unavailable-banner"
            className="fd-card"
            style={{
              padding: "8px 10px",
              backgroundColor: "rgba(245, 158, 11, 0.1)",
              borderColor: "rgba(245, 158, 11, 0.4)",
              color: "var(--text-primary)",
              fontSize: "11.5px",
            }}
          >
            Prompt queue status unavailable — the Hub cannot verify pending or unconfirmed queued prompts right now.
          </div>
        )}

        {effectiveQueue.length > 0 && (
          <div
            data-testid="prompt-queue-bar"
            className="fd-card"
            style={{
              padding: "8px 10px",
              display: "flex",
              flexDirection: "column",
              gap: "6px",
              backgroundColor: "rgba(245, 158, 11, 0.08)",
              borderColor: "rgba(245, 158, 11, 0.3)",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: "11px",
                fontWeight: 600,
                color: "#FBBF24",
              }}
            >
              Queued Messages ({effectiveQueue.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
              {effectiveQueue.map((item, idx) => {
                const isEditing = !item.retained_as_draft && editingQueueId === item.id;
                const isHeld = isRetryableHeldPrompt(item);
                const sendNowKey = targetSessionOrAgent ? sendNowInFlightKey(targetSessionOrAgent, item.id) : "";
                const isSendingNow = Boolean(sendNowKey && inFlightSendNowKeys.has(sendNowKey));
                const sendNowDisabled = isSendingNow || (isHeld
                  ? item.delivery_state === "sending"
                  : Boolean(item.delivery_state && item.delivery_state !== "pending"));
                const deleteDisabled = isHeld ? false : item.delivery_state === "sending";
                return (
                  <div
                    key={item.id}
                    data-testid={`queued-prompt-item-${item.id}`}
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: "4px",
                      padding: "4px 8px",
                      borderRadius: "4px",
                      backgroundColor: "var(--bg-surface)",
                      border: "1px solid var(--border-subtle)",
                      fontSize: "12px",
                    }}
                  >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span
                      className="fd-badge"
                      data-testid={`queued-prompt-pos-${idx}`}
                      style={{ fontSize: "11px", padding: "1px 6px" }}
                    >
                      #{idx + 1}
                    </span>
                    {(item.source === "wire" || item.source === "operator") && (
                      <span
                        className="fd-badge fd-mono"
                        data-testid={`queued-prompt-source-${item.id}`}
                        data-source={item.source}
                        style={{
                          fontSize: "10px",
                          padding: "1px 6px",
                          backgroundColor:
                            item.source === "wire"
                              ? "rgba(59, 130, 246, 0.16)"
                              : "rgba(148, 163, 184, 0.14)",
                          color: item.source === "wire" ? "#93C5FD" : "var(--text-secondary)",
                        }}
                      >
                        {item.source === "wire" ? "Wire" : "Operator"}
                      </span>
                    )}
                    {item.delivery_state === "unconfirmed" && (
                      <span
                        className="fd-badge fd-mono"
                        data-testid={`queued-prompt-unconfirmed-${item.id}`}
                        style={{
                          fontSize: "10px",
                          padding: "1px 6px",
                          backgroundColor: "rgba(245, 158, 11, 0.16)",
                          borderColor: "rgba(245, 158, 11, 0.45)",
                          color: "#FBBF24",
                        }}
                      >
                        Unconfirmed · no auto-retry
                      </span>
                    )}
                    {isEditing ? (
                      <>
                        <input
                          type="text"
                          className="fd-input"
                          data-testid={`queued-edit-input-${item.id}`}
                          aria-label="Edit queued message"
                          value={editingQueueText}
                          onChange={(e) => setEditingQueueText(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              e.preventDefault();
                              void handleSaveEditedQueued(item.id);
                            } else if (e.key === "Escape") {
                              setEditingQueueId(null);
                              setEditingQueueText("");
                            }
                          }}
                          style={{
                            flex: 1,
                            height: "24px",
                            padding: "2px 8px",
                            fontSize: "12px",
                          }}
                        />
                        <button
                          type="button"
                          className="fd-btn fd-btn-primary"
                          data-testid={`queued-save-${item.id}`}
                          disabled={!editingQueueText.trim()}
                          onClick={() => void handleSaveEditedQueued(item.id)}
                          style={{ fontSize: "11px", padding: "2px 8px", height: "24px" }}
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          className="fd-btn"
                          data-testid={`queued-edit-cancel-${item.id}`}
                          onClick={() => {
                            setEditingQueueId(null);
                            setEditingQueueText("");
                          }}
                          style={{ fontSize: "11px", padding: "2px 8px", height: "24px" }}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <>
                        <span
                          style={{
                            flex: 1,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color: "var(--text-primary)",
                          }}
                          title={item.prompt}
                        >
                          {item.prompt}
                        </span>
                        {isHeld && item.by && (
                          <span data-testid={`queued-prompt-sender-${item.id}`} style={{ color: "var(--text-muted)", fontSize: "11px", whiteSpace: "nowrap" }}>
                            by {item.by}
                          </span>
                        )}
                        {item.attachments && item.attachments.length > 0 && (
                          <span className="fd-badge" style={{ fontSize: "10px" }}>
                            {item.attachments.length} file{item.attachments.length === 1 ? "" : "s"}
                          </span>
                        )}
                        {!item.retained_as_draft && (<>
                          <button
                            type="button"
                            className="fd-btn"
                            data-testid={`queued-edit-${item.id}`}
                            disabled={Boolean(item.delivery_state && item.delivery_state !== "pending")}
                            onClick={() => {
                              setEditingQueueId(item.id);
                              setEditingQueueText(item.prompt);
                            }}
                            style={{ fontSize: "11px", padding: "2px 8px", height: "24px" }}
                            title="Edit queued message"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="fd-btn fd-btn-primary"
                            data-testid={`queued-send-now-${item.id}`}
                            disabled={sendNowDisabled}
                            onClick={() => void handleSendQueuedNow(item.id)}
                            style={{ fontSize: "11px", padding: "2px 8px", height: "24px" }}
                          >
                            Send Now
                          </button>
                        </>)}
                        <button
                          type="button"
                          className="fd-btn"
                          aria-label="Remove"
                          data-testid={`queued-cancel-${item.id}`}
                          disabled={deleteDisabled}
                          onClick={() => void handleCancelQueued(item.id)}
                          style={{ fontSize: "11px", padding: "2px 6px", height: "24px" }}
                          title="Remove from queue"
                        >
                          ✕
                        </button>
                      </>
                    )}
                  </div>
                  <PromptQueueDiagnostics
                    key={JSON.stringify([queueDiagnosticScope ?? owner, item.session_id, item.id])}
                    item={item}
                    epoch={queueEpochEvidence}
                    observed={isQueueObserved}
                    hasUnconfirmedReceipt={effectiveDeliveryReceipt?.stage === "unconfirmed"}
                  />
                  {effectiveQueue.some((q) => q.retries_exhausted) && idx === 0 && (
                    <div role="status" data-testid="queued-retries-exhausted" style={{ color: "#FBBF24", fontSize: "11px", paddingLeft: "34px" }}>
                      Automatic retries stopped for the first queued item; the rest of the queue is blocked behind it.
                    </div>
                  )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {showSlashMenu && (
          <div
            role="listbox"
            aria-label="Slash Commands"
            data-testid="slash-command-menu"
            className="fd-card"
            style={{
              padding: "6px",
              display: "flex",
              flexDirection: "column",
              gap: "2px",
              maxHeight: "220px",
              overflowY: "auto",
              backgroundColor: "var(--bg-elevated)",
              borderColor: "var(--border-accent)",
            }}
          >
            {matchingSlashCommands.map((cmd, idx) => {
              const cleanName = cmd.name.replace(/^\/+/, "");
              const isSelected = idx === slashActiveIndex;
              return (
                <button
                  key={cleanName}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  data-testid={`slash-command-item-${cleanName}`}
                  onClick={() => handleSelectSlashCommand(cmd)}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "10px",
                    width: "100%",
                    textAlign: "left",
                    padding: "6px 10px",
                    borderRadius: "6px",
                    border: "none",
                    cursor: "pointer",
                    backgroundColor: isSelected
                      ? "var(--accent-subtle)"
                      : "transparent",
                    color: "var(--text-primary)",
                    fontSize: "12px",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <span className="fd-mono" style={{ fontWeight: 600 }}>
                      /{cleanName}
                    </span>
                    <span
                      style={{
                        color: "var(--text-secondary)",
                        fontSize: "11.5px",
                      }}
                    >
                      {cmd.description}
                    </span>
                  </div>
                  <span
                    className="fd-badge"
                    style={{ fontSize: "10px", textTransform: "uppercase" }}
                  >
                    {cmd.kind}
                  </span>
                </button>
              );
            })}
          </div>
        )}

        <div
          data-testid="composer-card"
          style={{
            borderRadius: "16px",
            border: "1px solid var(--border-subtle)",
            backgroundColor: "var(--bg-surface)",
            padding: "10px 12px",
            display: "flex",
            flexDirection: "column",
            gap: "8px",
          }}
        >
          {attachments.length > 0 && (
            <div
              data-testid="attachment-chip-list"
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: "6px",
                alignItems: "center",
              }}
            >
              {attachments.map((att, idx) => (
                <div
                  key={`${att.name}-${idx}`}
                  className="fd-badge"
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    padding: "4px 8px",
                  }}
                >
                  {att.media_type.startsWith("image/") && (
                    <img
                      src={`data:${att.media_type};base64,${att.data_base64}`}
                      alt={att.name}
                      style={{
                        width: "20px",
                        height: "20px",
                        objectFit: "cover",
                        borderRadius: "2px",
                      }}
                    />
                  )}
                  <span>{att.name}</span>
                  <button
                    type="button"
                    data-testid={`remove-attachment-${idx}`}
                    aria-label={`Remove ${att.name}`}
                    onClick={() =>
                      setAttachments((prev) => prev.filter((_, i) => i !== idx))
                    }
                    style={{
                      background: "none",
                      border: "none",
                      color: "var(--text-muted)",
                      cursor: "pointer",
                      padding: 0,
                      fontSize: "11px",
                    }}
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>
          )}

          <form
            autoComplete="off"
            onSubmit={(e) => e.preventDefault()}
            style={{ margin: 0, width: "100%" }}
          >
            <textarea
              ref={textareaRef}
              rows={1}
              role="searchbox"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="sentences"
              spellCheck={true}
              enterKeyHint="enter"
              data-1p-ignore="true"
              data-lpignore="true"
              data-bwignore="true"
              data-form-type="other"
              aria-autocomplete="none"
              aria-label="Message"
              placeholder={
                isMobileComposer
                  ? `Send a message to ${displayTarget}...`
                  : `Send a message to ${displayTarget}... (Ctrl+Enter to submit, paste or attach files)`
              }
              className="fd-textarea fd-prompt-input"
              value={promptText}
              onChange={(e) => setPromptText(e.target.value)}
              onKeyDown={handleKeyDown}
              onPaste={handlePaste}
              style={{
                width: "100%",
                resize: "vertical",
                height: `${composerHeight}px`,
                minHeight: `${COMPOSER_MIN_HEIGHT_PX}px`,
                maxHeight: `${COMPOSER_MAX_HEIGHT_PX}px`,
                border: "none",
                outline: "none",
                backgroundColor: "transparent",
                padding: "2px 0",
                fontFamily: "var(--font-sans)",
              }}
            />
          </form>

          <div
            data-testid="composer-action-bar"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "8px",
              flexWrap: "wrap",
              paddingTop: "6px",
              borderTop: "1px solid var(--border-subtle)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*,.png,.jpg,.jpeg,.webp,.gif,.pdf,.txt,.md,.json,.log"
                multiple
                style={{ display: "none" }}
                data-testid="prompt-file-input"
                onChange={handleFileChange}
              />
              <button
                type="button"
                className="fd-btn"
                data-testid="prompt-attach-btn"
                onClick={() => fileInputRef.current?.click()}
                style={{ fontSize: "12px", padding: "5px 10px" }}
              >
                + Attach
              </button>

              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  fontSize: "12px",
                  color: "var(--text-muted)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  aria-label="Always send now"
                  data-testid="always-send-now-toggle"
                  checked={alwaysSendNow}
                  onChange={(e) => handleToggleAlwaysSendNow(e.target.checked)}
                />
                <span>Always send now</span>
              </label>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              {interruptArmed ? (
                <div style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}>
                  <button
                    type="button"
                    className="fd-btn fd-btn-danger"
                    data-testid="interrupt-confirm-btn"
                    disabled={interrupting}
                    onClick={() => void handleConfirmInterrupt()}
                    style={{ height: "34px", padding: "0 12px", whiteSpace: "nowrap" }}
                  >
                    {interrupting ? "Stopping..." : "Confirm Stop"}
                  </button>
                  <button
                    type="button"
                    className="fd-btn"
                    data-testid="interrupt-cancel-btn"
                    disabled={interrupting}
                    onClick={disarmInterrupt}
                    style={{ height: "34px", padding: "0 10px", whiteSpace: "nowrap" }}
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="fd-btn fd-btn-danger"
                  data-testid="interrupt-session-btn"
                  disabled={!canInterrupt}
                  title="Stop active session execution (requires confirmation click)"
                  onClick={handleArmInterrupt}
                  style={{ height: "34px", padding: "0 12px", whiteSpace: "nowrap" }}
                >
                  {interrupting ? "Stopping..." : "Stop"}
                </button>
              )}

              <button
                type="button"
                className="fd-btn fd-btn-primary"
                data-testid="send-prompt-btn"
                disabled={!canSend}
                onClick={() => void submitPrompt()}
                style={{ height: "34px", padding: "0 16px" }}
              >
                {submitting ? "Sending..." : "Send Message"}
              </button>
            </div>
          </div>
        </div>
      </div>

      {clearModalOpen && (
        <div
          className="fd-modal-backdrop"
          onClick={handleCloseClearModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="clear-session-modal-title"
            data-testid="clear-session-modal"
            className="fd-modal"
            onClick={(e) => e.stopPropagation()}
            style={{ position: "relative", maxWidth: "420px" }}
          >
            <div
              className="fd-modal-header"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                marginBottom: "10px",
              }}
            >
              <h3
                id="clear-session-modal-title"
                style={{
                  margin: 0,
                  fontSize: "15px",
                  fontWeight: 600,
                  color: "var(--text-primary)",
                  flex: 1,
                  minWidth: 0,
                }}
              >
                Clear Session Context
              </h3>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", flexShrink: 0 }}>
                <button
                  type="button"
                  data-testid="clear-modal-help-btn"
                  aria-label="Help"
                  title="Explain Clear vs. Reforge"
                  className="fd-btn fd-help-icon-btn"
                  onClick={handleShowClearHelp}
                >
                  ?
                </button>
                <button
                  type="button"
                  data-testid="clear-modal-close-btn"
                  aria-label="Close Clear Session Modal"
                  className="fd-btn"
                  style={{ flexShrink: 0 }}
                  disabled={clearing}
                  onClick={handleCloseClearModal}
                >
                  ✕
                </button>
              </div>
            </div>

            {clearHelpVisible && (
              <div
                role="note"
                data-testid="clear-modal-help-popover"
                className="fd-ephemeral-help-popover"
              >
                <div style={{ marginBottom: "6px" }}>
                  <strong style={{ color: "var(--text-primary)" }}>Clear:</strong>{" "}
                  Clears the agent&apos;s conversation context and leaves the session blank.
                </div>
                <div>
                  <strong style={{ color: "var(--accent-hover)" }}>Reforge:</strong>{" "}
                  Clears the agent&apos;s context and immediately re-primes the agent with its
                  registered identity, project, and role prompt.
                </div>
                <div style={{ marginTop: "8px" }}>
                  <button
                    type="button"
                    data-testid="open-full-help-btn"
                    className="fd-btn"
                    style={{ fontSize: "11px", padding: "3px 8px" }}
                    onClick={() => {
                      onOpenHelpTopic?.("lifecycle");
                      dispatchOpenHelp("lifecycle");
                    }}
                  >
                    Open Full Documentation
                  </button>
                </div>
              </div>
            )}

            <p
              style={{
                margin: "0 0 16px 0",
                fontSize: "13px",
                color: "var(--text-secondary)",
                lineHeight: 1.5,
              }}
            >
              Choose how to reset context for{" "}
              <strong style={{ color: "var(--text-primary)" }}>{displayTarget}</strong>:
            </p>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "flex-end",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                className="fd-btn"
                data-testid="clear-modal-cancel-btn"
                disabled={clearing}
                onClick={handleCloseClearModal}
              >
                Cancel
              </button>
              <button
                type="button"
                className="fd-btn fd-btn-danger"
                data-testid="clear-modal-clear-btn"
                disabled={clearing}
                onClick={() => void handleClearOrReforge("clear")}
              >
                Clear
              </button>
              <button
                type="button"
                className="fd-btn fd-btn-primary"
                data-testid="clear-modal-reforge-btn"
                disabled={clearing}
                onClick={() => void handleClearOrReforge("reforge")}
              >
                Reforge
              </button>
            </div>
          </div>
        </div>
      )}

      {decommissionModalOpen && decommissionConfirmOpen && (
        <div
          className="fd-modal-backdrop"
          onClick={() => {
            if (!decommissioning) setDecommissionConfirmOpen(false);
          }}
        >
          <div
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="decommission-confirm-title"
            aria-describedby="decommission-confirm-description"
            data-testid="decommission-confirm-dialog"
            className="fd-modal"
            onClick={(e) => e.stopPropagation()}
            style={{ position: "relative", maxWidth: "460px" }}
          >
            <h3
              id="decommission-confirm-title"
              style={{
                margin: "0 0 10px 0",
                fontSize: "15px",
                fontWeight: 600,
                color: "var(--text-primary)",
              }}
            >
              Confirm Decommission
            </h3>
            <p
              id="decommission-confirm-description"
              style={{
                margin: "0 0 16px 0",
                fontSize: "13px",
                color: "var(--text-secondary)",
                lineHeight: 1.5,
              }}
            >
              Are you sure you want to decommission{" "}
              <strong style={{ color: "var(--text-primary)" }}>{displayTarget}</strong>? This
              immediately stops the runtime session, clears queues and routes, and unregisters
              the persona.
            </p>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "flex-end",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                className="fd-btn"
                data-testid="decommission-confirm-cancel-btn"
                autoFocus
                disabled={decommissioning}
                onClick={() => setDecommissionConfirmOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="fd-btn fd-btn-danger"
                data-testid="decommission-confirm-submit-btn"
                disabled={decommissioning}
                onClick={() => void handleDecommission("teardown")}
              >
                Yes, Decommission
              </button>
            </div>
          </div>
        </div>
      )}

      {decommissionModalOpen && !decommissionConfirmOpen && (
        <div
          className="fd-modal-backdrop"
          onClick={handleCloseDecommissionModal}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="decommission-session-modal-title"
            data-testid="decommission-modal"
            className="fd-modal"
            onClick={(e) => e.stopPropagation()}
            style={{ position: "relative", maxWidth: "460px" }}
          >
            <div
              className="fd-modal-header"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                marginBottom: "10px",
              }}
            >
              <h3
                id="decommission-session-modal-title"
                style={{
                  margin: 0,
                  fontSize: "15px",
                  fontWeight: 600,
                  color: "var(--text-primary)",
                  flex: 1,
                  minWidth: 0,
                }}
              >
                Decommission Agent Session
              </h3>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", flexShrink: 0 }}>
                <button
                  type="button"
                  data-testid="decommission-help-btn"
                  aria-label="Help"
                  title="Explain Prepare for Decommission vs. Decommission"
                  className="fd-btn fd-help-icon-btn"
                  onClick={handleShowDecommissionHelp}
                >
                  ?
                </button>
                <button
                  type="button"
                  data-testid="decommission-modal-close-btn"
                  aria-label="Close Decommission Modal"
                  className="fd-btn"
                  style={{ flexShrink: 0 }}
                  disabled={decommissioning}
                  onClick={handleCloseDecommissionModal}
                >
                  ✕
                </button>
              </div>
            </div>

            {decommissionHelpVisible && (
              <div
                role="note"
                data-testid="decommission-help-popover"
                className="fd-ephemeral-help-popover"
              >
                <div style={{ marginBottom: "6px" }}>
                  <strong style={{ color: "var(--accent-hover)" }}>
                    Prepare for Decommission:
                  </strong>{" "}
                  Sends a pre-decommission state and worktree hygiene handshake prompt so the
                  agent saves STATE.md/FerroState, cleans up worktrees, and messages its Lead.
                </div>
                <div>
                  <strong style={{ color: "var(--text-primary)" }}>Decommission:</strong>{" "}
                  Immediately stops the runtime session, clears queues and routes, and
                  unregisters the persona.
                </div>
              </div>
            )}

            <p
              style={{
                margin: "0 0 16px 0",
                fontSize: "13px",
                color: "var(--text-secondary)",
                lineHeight: 1.5,
              }}
            >
              Choose how to decommission{" "}
              <strong style={{ color: "var(--text-primary)" }}>{displayTarget}</strong>:
            </p>

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "flex-end",
                gap: "8px",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                className="fd-btn"
                data-testid="decommission-cancel-btn"
                autoFocus
                disabled={decommissioning}
                onClick={handleCloseDecommissionModal}
              >
                Cancel
              </button>
              <button
                type="button"
                className="fd-btn fd-btn-danger"
                data-testid="decommission-teardown-btn"
                disabled={decommissioning}
                onClick={() => setDecommissionConfirmOpen(true)}
              >
                Decommission
              </button>
              <button
                type="button"
                className="fd-btn fd-btn-primary"
                data-testid="decommission-prepare-btn"
                disabled={decommissioning}
                onClick={() => void handleDecommission("prepare")}
              >
                Prepare for Decommission
              </button>
            </div>
          </div>
        </div>
      )}

      <AgentSettingsModal
        projects={projects}
        isOpen={effectiveAgentSettingsOpen}
        onClose={handleCloseAgentSettings}
        agentName={agentName}
        agentDisplayName={agentDisplayName}
        agentRole={agentRole}
        agentProject={agentProject}
        agentExtraAreas={agentExtraAreas}
        areas={areas}
        adapter={adapter}
        sessionId={sessionId}
        selectedModel={selectedModel}
        selectedThinkingLevel={selectedThinkingLevel}
        availableModels={availableModels}
        switchingModel={switchingModel}
        modelSwitchFeedback={modelSwitchFeedback}
        onModelValidation={(message) => {
          setCompactFeedback(null);
          setSubmitError(null);
          setModelSwitchFeedback(message);
        }}
        onChangeModelAndThinking={(nextModel, nextThinking) =>
          void handleChangeModelAndThinking(nextModel, nextThinking)
        }
        contextEstimate={contextEstimate}
        quotaUsage={effectiveQuotaUsage}
        livenessState={livenessState}
        executionMode={executionMode}
        turnCount={filteredTurns.length}
        canCompact={canCompact}
        compacting={compacting}
        onCompactContext={() => void handleCompactContext()}
        canClear={canClear}
        clearing={clearing}
        onOpenClearModal={handleOpenClearModal}
        canDecommission={canDecommission}
        decommissioning={decommissioning}
        onOpenDecommissionModal={handleOpenDecommissionModal}
        apiClient={apiClient}
        onAgentsUpdated={onRefresh}
        returnToSettingsLabel={returnToSettingsLabel}
        onReturnToSettings={onReturnToSettings}
        authority={authority}
        sessionProtocol={sessionProtocol}
        acpConfig={effectiveAcpConfig}
        acpOperationSupport={effectiveAcpOperationSupport}
        acpUsage={effectiveAcpUsage}
        onSetAcpModel={handleSetAcpModel}
        onSetAcpMode={handleSetAcpMode}
        compactDisabledTooltip={acpCompactDisabledTooltip}
        clearDisabledTooltip={acpResetDisabledTooltip}
      />
    </section>
  );
};
