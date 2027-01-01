import { useRoles } from "./hooks/useRoles";
import {
  codexSendNowReceipt,
  isPromptDeliveryFailure,
  resolveLivenessState,
} from "./types/api";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./styles/tokens.css";
import { HubApiClient, HubApiError, normalizeHubSettings } from "./api/client";
import { HubWsClient } from "./api/ws";
import { clearParkedPromptDrafts } from "./lib/parkedPromptDrafts";
import {
  createTranscriptReadGuard,
  extractTranscriptUnavailableReason,
  isNonRetainableTranscriptUnavailableError,
  isObservedTranscriptTurns,
  isTransientTranscriptReadError,
  type TranscriptReadOwner,
  type TranscriptReadTicket,
} from "./lib/transcriptReadGuard";
import {
  clearSessionIncarnation,
  createAcpIncarnationTracker,
  evaluateAcpTranscriptError,
  evaluateAcpTranscriptResponse,
  extractUncertainPermissionFencesCount,
  getUnseenAcpAssistantTurns,
  hasAcpEntryKeys,
  isSessionSummaryRetired,
  markAcpTurnsSeen,
  observeSessionIncarnation,
  parseUncertainPermissionFences,
  resetAcpIncarnationTracker,
  sameAcpSeenCursor,
  sameAcpSeenIdentity,
  type AcpIncarnationTracker,
  type AcpSeenCursor,
  type AcpSeenIdentity,
} from "./lib/acpTranscriptState";
import {
  clearDecommissionMarkersForTarget,
  clearRetiredDecommissionMarkersForTarget,
  createDecommissionReconcileStore,
  hasAcpIdentity,
  hasPendingDecommissionInEpoch,
  hasRetiredDecommissionInEpoch,
  isReplacementForCaptured,
  isSameIncarnationAsCaptured,
  isTargetPendingDecommission,
  isTargetPendingOrRetiredDecommission,
  isTargetRetiredDecommission,
  markTargetRetiredDecommission,
  reconcileSessionsSnapshot,
  registerPendingDecommission,
  resetDecommissionReconcileStore,
  sameOwnerIncarnation,
  sessionHasAcpIdentity,
  type CapturedSessionIdentity,
} from "./lib/decommissionReconcile";
import { ArtifactPreviewPane } from "./components/ArtifactPreviewPane";
import { ChatPane, allocateQueueTimelineSeq, canonicalAdapter, coalesceTurnsWithToolOutputs, isAntigravityAdapter } from "./components/ChatPane";
import { ContextHeader, RightPanelHeader } from "./components/ContextHeader";
import { GitPrPane } from "./components/GitPrPane";
import {
  HelpDrawer,
  OPEN_HELP_EVENT,
  type HelpTopicId,
} from "./components/HelpDrawer";
import { HubDrawer } from "./components/HubDrawer";
import { NodesModal } from "./components/NodesModal";
import { PairingModal } from "./components/PairingModal";
import { RecoveryEvidenceDialog } from "./components/RecoveryEvidenceDialog";
import { PHONE_MAX_VIEWPORT_PX, useDeviceLayout } from "./hooks/useDeviceLayout";
import { useProjects } from "./hooks/useProjects";
import { PhoneShell } from "./components/phone/PhoneShell";
import { mapToPhoneView, type PhoneView } from "./components/phone/phoneNavigation";
import { RecordsBoardPane } from "./components/RecordsBoardPane";
import { OPEN_ARTIFACT_EVENT, normalizeArtifactTarget } from "./components/RichMarkdown";
import {
  RosterSidebar,
  classifyTurnUnreadSeverity,
  classifyWireUnreadSeverity,
  hasTrailingIncompleteWork,
  isLiveSessionStatus,
  mergeUnreadSeverity,
  type LeftPanelTab,
  type UnreadSeverity,
} from "./components/RosterSidebar";
import {
  SAFE_AREA_MARGINS_EVENT,
  SettingsModal,
  executeScopedBulkSessionAction,
  persistShowSafeAreaMargins,
  readInitialShowSafeAreaMargins,
  type AgentsSubTabId,
  type ProjectSettingsSubTabId,
  type SettingsOriginMemento,
  type SettingsTabId,
} from "./components/SettingsModal";
import { SpinUpAgentModal } from "./components/SpinUpAgentModal";
import { TerminalPane } from "./components/TerminalPane";
import { VaultGatePane } from "./components/VaultGatePane";
import { FerroStatePane } from "./components/FerroStatePane";
import { FerroWatchPane } from "./components/FerroWatchPane";
import { TriageQueuePane } from "./components/TriageQueuePane";
import {
  normalizeOperatorPromptForMatch,
} from "./components/TurnCard";
import { WireMailPane } from "./components/WireMailPane";
import {
  setActiveTimeZone,
  useActiveTimeZone,
} from "./lib/datetime";
import {
  FONT_SCALE_MAX_PCT,
  FONT_SCALE_MIN_PCT,
  FONT_SCALE_PRESETS,
  FONT_SCALE_STEP_PCT,
  FONT_SCALE_STORAGE_KEY,
  THEME_STORAGE_KEY,
  applyFontScalePct,
  applyFontScaleToElementTree,
  applyThemeMode,
  clampFontScalePct,
  getInitialFontScalePct,
  getInitialThemeMode,
  persistFontScalePct,
  persistThemeMode,
  resolveEffectiveTheme,
  resolveSystemTheme,
  type ThemeMode,
} from "./lib/accessibility";
import {
  normalizeHydrationStatus,
  normalizeHydrationWarnings,
  type AcpTranscriptAvailability,
  type AcpUncertainPermissionFence,
  type AgentLivenessItem,
  type AgentsResponse,
  type LivenessResponse,
  type AgentRecord,
  type AreaRecord,
  type AuthSessionResponse,
  type ArchitectureResponse,
  type BulkSessionAction,
  type CockpitTab,
  type ClearSessionMode,
  type SessionTranscriptResponse,
  type DecommissionMode,
  type DiscoveredSessionSummary,
  type EnrolledNode,
  type HostedRecoveryAttentionTarget,
  type HostedSessionSummary,
  type HubAuthority,
  type HubStatsResponse,
  type HydrationStatus,
  type InteractiveOperationSupport,
  type InteractivePendingPermission,
  type InteractiveSessionConfig,
  type InteractiveUsageSnapshot,
  type PrMergeRequest,
  type PromptRequest,
  type PrReviewRequest,
  type ProjectSummary,
  type PullRequestItem,
  type RemodelSessionResponse,
  type SessionContextUsage,
  type SessionProtocolKind,
  type SessionQuotaUsage,
  type SpinUpSessionRequest,
  type QueuedOperatorPrompt,
  type TranscriptTurn,
  type WireInboxItem,
  type WireSendRequest,
  type WorkflowDef,
  type WorkflowRun,
  type WorktreeDiff,
  type WorktreeSummary,
} from "./types/api";

const sameTranscriptOwner = (a: TranscriptReadOwner, b: TranscriptReadOwner) =>
  a.authEpoch === b.authEpoch && a.selectionEpoch === b.selectionEpoch &&
  a.agentKey === b.agentKey && a.sessionId === b.sessionId && a.resetEpoch === b.resetEpoch &&
  (a.sessionProtocol ?? null) === (b.sessionProtocol ?? null) &&
  (a.acpSessionId ?? null) === (b.acpSessionId ?? null) &&
  (a.acpTranscriptEpoch ?? null) === (b.acpTranscriptEpoch ?? null);
const sameTranscriptTarget = (a: TranscriptReadOwner, b: TranscriptReadOwner) =>
  a.authEpoch === b.authEpoch && a.agentKey === b.agentKey && a.sessionId === b.sessionId;
// Discovery can promote an unresolved persona to the exact target confirmed by its mutation.
const ownsQueueRefreshSelection = (submitted: TranscriptReadOwner, current: TranscriptReadOwner, exactTarget: string) =>
  sameTranscriptOwner(submitted, current) ||
  (submitted.sessionId === null && current.sessionId !== null && current.sessionId === exactTarget &&
    current.authEpoch === submitted.authEpoch && current.agentKey === submitted.agentKey &&
    current.resetEpoch === submitted.resetEpoch && current.selectionEpoch === submitted.selectionEpoch + 1);
type TranscriptRefreshState = "loading" | "ready" | "stale" | "unavailable" | "denied";
const CODEX_ADAPTER = "codex";
const BACKGROUND_ACP_ACTIVE_POLL_MS = 4_000;

export interface AppProps {
  apiClient?: HubApiClient;
  wsClient?: HubWsClient;
  initialSelectedAgentName?: string | null;
}

export const PANEL_MIN_WIDTH_PX = 360;
export const TWO_PANEL_MIN_VIEWPORT_PX = PHONE_MAX_VIEWPORT_PX;
export const THREE_PANEL_MIN_VIEWPORT_PX = 1080;

export type ViewportPanelMode = "single" | "two-panel" | "three-panel";

export type TabletMaster = "docked" | "overlay";
/** Docked tablet master (roster / console) width limits, in px. */
export const TABLET_MASTER_MIN_WIDTH_PX = 320;
export const TABLET_MASTER_MAX_WIDTH_PX = 360;

/**
 * True when two context usage reports say the same thing, so a re-render can be skipped. The
 * window's source and offered sizes count: a change in either at the same `max_tokens` must not
 * be dropped.
 */
export function sameContextUsage(
  a: SessionContextUsage | null | undefined,
  b: SessionContextUsage | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  const aw = a.offered_windows ?? [];
  const bw = b.offered_windows ?? [];
  return (
    a.used_tokens === b.used_tokens &&
    a.max_tokens === b.max_tokens &&
    a.source === b.source &&
    aw.length === bw.length &&
    aw.every((w, i) => w === bw[i])
  );
}

function sameQuotaWindow(
  a: SessionQuotaUsage["primary_window"],
  b: SessionQuotaUsage["primary_window"],
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.used_percent === b.used_percent &&
    a.window_minutes === b.window_minutes &&
    a.resets_at_ms === b.resets_at_ms
  );
}

export function sameQuotaUsage(
  a: SessionQuotaUsage | null | undefined,
  b: SessionQuotaUsage | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.tier === b.tier &&
    a.observed_at_ms === b.observed_at_ms &&
    a.exhausted_reason === b.exhausted_reason &&
    sameQuotaWindow(a.primary_window, b.primary_window) &&
    sameQuotaWindow(a.secondary_window, b.secondary_window)
  );
}

export function resolveTabletDockedWidth(viewportWidth: number): number {
  return Math.min(
    TABLET_MASTER_MAX_WIDTH_PX,
    Math.max(TABLET_MASTER_MIN_WIDTH_PX, Math.round(viewportWidth * 0.38)),
  );
}

export function resolveViewportPanelMode(width: number): ViewportPanelMode {
  if (width < TWO_PANEL_MIN_VIEWPORT_PX) {
    return "single";
  }
  if (width < THREE_PANEL_MIN_VIEWPORT_PX) {
    return "two-panel";
  }
  return "three-panel";
}

function readStoredPanelWidth(
  key: string,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof window === "undefined") return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
    return Math.round(Math.max(min, Math.min(max, parsed)));
  } catch {
    return fallback;
  }
}

function persistPanelWidth(key: string, width: number): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, String(Math.round(width)));
  } catch {
    // Ignore storage write errors
  }
}

export {
  FONT_SCALE_MAX_PCT,
  FONT_SCALE_MIN_PCT,
  FONT_SCALE_PRESETS,
  FONT_SCALE_STEP_PCT,
  FONT_SCALE_STORAGE_KEY,
  THEME_STORAGE_KEY,
  applyFontScalePct,
  applyFontScaleToElementTree,
  applyThemeMode,
  clampFontScalePct,
  getInitialFontScalePct,
  getInitialThemeMode,
  persistFontScalePct,
  persistThemeMode,
  resolveEffectiveTheme,
  resolveSystemTheme,
  type ThemeMode,
};

function visibleHostedSessions(records: HostedSessionSummary[], tornDown?: Set<string>) {
  return records.filter((hs) => {
    const pKey = (hs.persona ?? "").trim().toLowerCase();
    const sessionKey = (hs.session_id ?? "").trim().toLowerCase();
    const status = (hs.status ?? "").trim().toLowerCase();
    return Boolean(pKey && status !== "decommissioned" &&
      !tornDown?.has(pKey) && !tornDown?.has(sessionKey));
  });
}

export function selectPreferredHostedSessions(
  records: HostedSessionSummary[],
  tornDown?: Set<string>,
): Record<string, HostedSessionSummary> {
  const nextHosted: Record<string, HostedSessionSummary> = {};
  for (const hs of visibleHostedSessions(records, tornDown)) {
    const pKey = hs.persona.trim().toLowerCase();
    const status = (hs.status ?? "").trim().toLowerCase();
    const candidate: HostedSessionSummary = {
      ...hs,
      hydration_status: normalizeHydrationStatus(hs.hydration_status),
    };
    const existing = nextHosted[pKey];
    if (!existing) {
      nextHosted[pKey] = candidate;
      continue;
    }
    const existingIsRunning =
      (existing.status ?? "").trim().toLowerCase() === "running";
    const candidateIsRunning = status === "running";
    if (
      (candidateIsRunning && !existingIsRunning) ||
      (candidateIsRunning === existingIsRunning &&
        (candidate.updated_at_ms ?? 0) >= (existing.updated_at_ms ?? 0))
    ) {
      nextHosted[pKey] = candidate;
    }
  }
  return nextHosted;
}

export interface OptimisticPrompt {
  content: string;
  sentAt: number;
  sentAtAnchored?: boolean;
  agentKey?: string;
  sessionId?: string;
  authEpoch?: number;
}

export const OPTIMISTIC_PROMPT_TTL_MS = 300_000;
/** Hard ceiling for an optimistic prompt kept alive only because its session is still busy. */
export const OPTIMISTIC_PROMPT_BUSY_MAX_MS = 1_800_000;

function transcriptShowsWork({
  is_working,
  is_busy,
  queue_unavailable,
  turns,
}: SessionTranscriptResponse): boolean {
  if (queue_unavailable === true) {
    return turns.some((turn) => turn.streaming === true);
  }
  if (typeof is_working === "boolean") return is_working;
  if (turns.some((turn) => turn.streaming === true)) return true;
  return is_busy !== false && hasTrailingIncompleteWork(turns);
}

/** `claude-felix-2027881`: the placeholder id used before a session's canonical id resolves. */
function isSyntheticSessionId(id: string): boolean {
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return false;
  }
  return /^[a-z]+-[a-z0-9_.]+(?:-[a-z0-9_.]+)*-\d+$/i.test(id);
}

/**
 * Whether a send that began with `submitted` as the active session may still record its result
 * once the POST returns. The active id can resolve for the same agent while the request is in
 * flight (no id or a synthetic placeholder to the canonical id), which is not a switch; a move
 * between canonical ids, or a send aimed at another session, is.
 */
export function activeSessionStillCurrent(
  submitted: string | null,
  current: string | null,
  targetId: string,
): boolean {
  if (submitted === null || isSyntheticSessionId(submitted)) return true;
  return current === submitted && submitted === targetId;
}

function preserveNonRetiredSessionSummaries(
  tracker: AcpIncarnationTracker,
  previous: DiscoveredSessionSummary[],
  incomingList: DiscoveredSessionSummary[],
): DiscoveredSessionSummary[] {
  return incomingList.map((incoming) =>
    isSessionSummaryRetired(tracker, incoming.id, incoming.acp_transcript_epoch)
      ? (previous.find((row) => row.id === incoming.id) ?? incoming)
      : incoming,
  );
}

export interface ActiveSessionAcpProps {
  sessionProtocol: SessionProtocolKind | null;
  acpSessionId: string | null;
  acpTranscriptEpoch: string | null | undefined;
  acpConfig: InteractiveSessionConfig | null;
  acpOperationSupport: InteractiveOperationSupport | null;
  acpUsage: InteractiveUsageSnapshot | null;
  acpPendingPermissions: InteractivePendingPermission[] | undefined;
  acpUncertainPermissionFences: AcpUncertainPermissionFence[];
  acpUncertainPermissionFencesCount: number;
}

/**
 * Resolves the active session's ACP transport metadata and pending permissions without leaking
 * fields from a sibling ACP route or hosted session onto a different selected session.
 */
export function resolveActiveSessionAcpProps(
  activeSession: DiscoveredSessionSummary | null | undefined,
  activeRoute: DiscoveredSessionSummary | null | undefined,
  activeHostedSession: HostedSessionSummary | null | undefined,
): ActiveSessionAcpProps {
  const routeMatchesActiveSession =
    !activeSession || activeRoute?.id === activeSession.id;
  const hostedMatchesActiveSession =
    !activeSession ||
    activeHostedSession?.session_id === activeSession.id ||
    (Boolean(activeHostedSession?.vendor_session_id) &&
      activeHostedSession?.vendor_session_id === activeSession.id);

  const matchedRoute = routeMatchesActiveSession ? activeRoute : null;
  const matchedHosted = hostedMatchesActiveSession ? activeHostedSession : null;
  const rawFences =
    activeSession?.acp_uncertain_permission_fences ??
    matchedRoute?.acp_uncertain_permission_fences;
  const fences = parseUncertainPermissionFences(rawFences);
  const rawFenceCount =
    activeSession?.uncertain_permission_fences_count ??
    matchedRoute?.uncertain_permission_fences_count;

  return {
    sessionProtocol:
      activeSession?.session_protocol ??
      matchedRoute?.session_protocol ??
      matchedHosted?.session_protocol ??
      null,
    acpSessionId:
      activeSession?.acp_session_id ??
      matchedRoute?.acp_session_id ??
      null,
    acpTranscriptEpoch:
      activeSession?.acp_transcript_epoch !== undefined
        ? activeSession.acp_transcript_epoch
        : matchedRoute?.acp_transcript_epoch,
    acpConfig: activeSession?.acp_config ?? matchedRoute?.acp_config ?? null,
    acpOperationSupport:
      activeSession?.acp_operation_support ??
      matchedRoute?.acp_operation_support ??
      null,
    acpUsage: activeSession?.acp_usage ?? matchedRoute?.acp_usage ?? null,
    acpPendingPermissions:
      activeSession?.acp_pending_permissions ??
      matchedRoute?.acp_pending_permissions,
    acpUncertainPermissionFences: fences,
    acpUncertainPermissionFencesCount: extractUncertainPermissionFencesCount(
      rawFenceCount,
      fences,
    ),
  };
}

function optimisticPromptExpired(sentAt: number, nowMs: number, sessionBusy: boolean): boolean {
  const age = nowMs - sentAt;
  if (age <= OPTIMISTIC_PROMPT_TTL_MS) return false;
  return !(sessionBusy && age <= OPTIMISTIC_PROMPT_BUSY_MAX_MS);
}

/**
 * Whether a prompt recorded under `itemSessionId` belongs to `currentSessionId`. An exact match
 * does. So does a prompt recorded before the agent's session id resolved (no id, or a synthetic
 * placeholder) once the same agent's id is known. A prompt recorded under one canonical id never
 * follows the agent to another: that is an explicit session switch.
 */
function optimisticSessionMatches(
  itemSessionId: string | null | undefined,
  currentSessionId: string | null | undefined,
  sameAgent: boolean,
): boolean {
  if (currentSessionId === undefined) return true;
  if ((itemSessionId ?? null) === currentSessionId) return true;
  return sameAgent && (!itemSessionId || isSyntheticSessionId(itemSessionId));
}

const PROMPT_DISK_CLOCK_SKEW_MS = 30_000;
const PROMPT_DISK_ANCHORED_SKEW_MS = 2_000;

function parseAcceptedAtMs(acceptedAt?: unknown): number | null {
  if (typeof acceptedAt === "string" && acceptedAt.trim()) {
    const parsed = Date.parse(acceptedAt);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return null;
}

export function resolvePromptSentAtMs(
  acceptedAt?: unknown,
  fallbackMs: number = Date.now(),
): number {
  return parseAcceptedAtMs(acceptedAt) ?? fallbackMs;
}

function isPromptOnDisk(
  turns: TranscriptTurn[],
  content: string,
  sentAt?: number,
  sentAtAnchored?: boolean,
): boolean {
  const trimmed = content.trim();
  if (!trimmed) return true;
  const collapsedTrimmed = trimmed.replace(/\s+/g, " ");
  const normTarget = normalizeOperatorPromptForMatch(content);
  if (!normTarget) return true;
  const skewMs = sentAtAnchored
    ? PROMPT_DISK_ANCHORED_SKEW_MS
    : PROMPT_DISK_CLOCK_SKEW_MS;
  let startIdx = 0;
  if (sentAt !== undefined) {
    for (let i = turns.length - 1; i >= 0; i--) {
      const rawTs = turns[i].created_at;
      if (!rawTs) continue;
      const ms = Date.parse(rawTs);
      if (Number.isFinite(ms) && ms < sentAt - skewMs) {
        startIdx = i + 1;
        break;
      }
    }
  }
  for (let i = startIdx; i < turns.length; i++) {
    const turn = turns[i];
    if ((turn.role || "").toLowerCase() !== "user" || !turn.content) {
      continue;
    }
    if (sentAt !== undefined && turn.created_at) {
      const turnMs = Date.parse(turn.created_at);
      if (Number.isFinite(turnMs) && turnMs < sentAt - skewMs) {
        continue;
      }
    }
    if (turn.content.trim() === trimmed || turn.content.includes(trimmed)) {
      return true;
    }
    const normTurn = normalizeOperatorPromptForMatch(turn.content);
    if (!normTurn) {
      continue;
    }
    if (
      normTurn === normTarget ||
      normTurn === collapsedTrimmed ||
      normTurn.includes(normTarget) ||
      normTurn.includes(collapsedTrimmed)
    ) {
      return true;
    }
  }
  return false;
}

export function pruneOptimisticPrompts(
  prompts: OptimisticPrompt[],
  turns: TranscriptTurn[],
  nowMs: number = Date.now(),
  currentAgentKey?: string | null,
  currentSessionId?: string | null,
  sessionBusy: boolean = false,
): OptimisticPrompt[] {
  const activeKey = (currentAgentKey ?? "").trim().toLowerCase();
  const kept = prompts.filter((p) => {
    if (!p || !p.content?.trim()) return false;
    const promptKey = (p.agentKey ?? "").trim().toLowerCase();
    const matchesActive = (!activeKey || !promptKey || promptKey === activeKey) &&
      optimisticSessionMatches(p.sessionId, currentSessionId, !!activeKey && promptKey === activeKey);
    if (optimisticPromptExpired(p.sentAt, nowMs, sessionBusy && matchesActive)) return false;
    if (matchesActive && isPromptOnDisk(turns, p.content, p.sentAt, p.sentAtAnchored)) {
      return false;
    }
    return true;
  });
  // A prompt recorded before the session id resolved now belongs to the resolved id.
  return kept.map((p) =>
    typeof currentSessionId === "string" && (p.sessionId ?? null) !== currentSessionId
      && !!activeKey && (p.agentKey ?? "").trim().toLowerCase() === activeKey
      && optimisticSessionMatches(p.sessionId, currentSessionId, true)
      ? { ...p, sessionId: currentSessionId }
      : p,
  );
}

/**
 * Keep just-sent user turns visible in chronological order until the vendor CLI
 * flushes them to the on-disk transcript. Without this, an immediate transcript
 * refresh replaces the optimistic turns with a stale disk snapshot and the
 * outbound prompts vanish while in FerroWire transit or queue buffer.
 */
export function preserveOptimisticTurn(
  turns: TranscriptTurn[],
  optimistic: OptimisticPrompt | OptimisticPrompt[] | null | undefined,
  nowMs: number = Date.now(),
  currentAgentKey?: string | null,
  currentSessionId?: string | null,
  sessionBusy: boolean = false,
): TranscriptTurn[] {
  const rawList: OptimisticPrompt[] = Array.isArray(optimistic)
    ? optimistic
    : optimistic
      ? [optimistic]
      : [];
  if (rawList.length === 0) {
    return turns;
  }
  const activeKey = (currentAgentKey ?? "").trim().toLowerCase();
  const pending: OptimisticPrompt[] = [];
  for (const item of rawList) {
    if (!item || !item.content?.trim()) continue;
    if (optimisticPromptExpired(item.sentAt, nowMs, sessionBusy)) continue;
    const itemKey = (item.agentKey ?? "").trim().toLowerCase();
    if (!optimisticSessionMatches(item.sessionId, currentSessionId, !!activeKey && itemKey === activeKey)) continue;
    if (activeKey && itemKey && itemKey !== activeKey) {
      continue;
    }
    if (isPromptOnDisk(turns, item.content, item.sentAt, item.sentAtAnchored)) {
      continue;
    }
    // Only suppress when a disk user turn is later even after allowing for the
    // same clock skew as prompt matching. Keep the pending prompt for matching.
    const skewMs = item.sentAtAnchored
      ? PROMPT_DISK_ANCHORED_SKEW_MS
      : PROMPT_DISK_CLOCK_SKEW_MS;
    if (turns.some((turn) => {
      if ((turn.role || "").toLowerCase() !== "user" || !turn.created_at) return false;
      const createdAt = Date.parse(turn.created_at);
      return Number.isFinite(createdAt) && createdAt > item.sentAt + skewMs;
    })) {
      continue;
    }
    pending.push(item);
  }
  if (pending.length === 0) {
    return turns;
  }
  pending.sort((a, b) => a.sentAt - b.sentAt);
  const out = [...turns];
  for (const item of pending) {
    if (isPromptOnDisk(out, item.content, item.sentAt, item.sentAtAnchored)) {
      continue;
    }
    const maxIndex = out.reduce((max, t) => Math.max(max, t.index), -1);
    const nextTurn: TranscriptTurn = {
      index: maxIndex + 1,
      optimistic: true,
      role: "user",
      content: item.content,
      thinking: null,
      tool_calls: [],
      created_at: new Date(item.sentAt).toISOString(),
    };
    // Insert only between display groups so a tool result stays attached to
    // its assistant call, while preserving disk order and indices.
    const laterGroup = coalesceTurnsWithToolOutputs(out).find(({ turn }) => {
      if (!turn.created_at) return false;
      const createdAt = Date.parse(turn.created_at);
      return Number.isFinite(createdAt) && createdAt > item.sentAt;
    });
    if (!laterGroup) out.push(nextTurn);
    else out.splice(out.indexOf(laterGroup.turn), 0, nextTurn);
  }
  return out.length === turns.length ? turns : out;
}

/** Live transcript poll cadence: tighter while the agent works. */
export function transcriptPollIntervalMs(isSessionBusy: boolean): number {
  return isSessionBusy ? 2_000 : 3_500;
}

/** Background roster and liveness poll cadence while authenticated. */
export const ROSTER_POLL_INTERVAL_MS = 12_000;

export const LAST_SEEN_ASSISTANT_TURN_STORAGE_KEY =
  "ferrodeck.last_seen_assistant_turn";

/**
 * Only prose assistant output addressed to the operator counts toward a
 * roster unread badge: no wire turns, no tool output, no thinking-only.
 */
export function isUserDirectedAssistantTurn(turn: TranscriptTurn): boolean {
  if ((turn.role || "").toLowerCase() !== "assistant") {
    return false;
  }
  const content = turn.content || "";
  if (content.trim().length === 0) {
    return false;
  }
  return !content.trimStart().startsWith("Created At:");
}

export function maxUserDirectedTurnIndex(turns: TranscriptTurn[]): number {
  let max = -1;
  for (const turn of turns) {
    if (isUserDirectedAssistantTurn(turn) && turn.index > max) {
      max = turn.index;
    }
  }
  return max;
}

/**
 * Unseen user-directed assistant turns past `lastSeenIndex`. A missing
 * baseline counts as zero: first observation establishes the baseline so
 * history never badges on first load.
 */
export function countUnseenAssistantTurns(
  turns: TranscriptTurn[],
  lastSeenIndex?: number,
): number {
  if (lastSeenIndex === undefined) {
    return 0;
  }
  return turns.filter(
    (turn) => isUserDirectedAssistantTurn(turn) && turn.index > lastSeenIndex,
  ).length;
}

export function computeUnreadByAgent(
  transcriptsByAgent: Record<string, TranscriptTurn[]>,
  lastSeenAssistantTurnIndex: Record<string, number>,
  acpSeenCursors?: Record<string, AcpSeenCursor>,
  acpTranscriptIdentities?: Record<string, AcpSeenIdentity>,
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const [agentKey, turns] of Object.entries(transcriptsByAgent)) {
    const acpIdentity = acpTranscriptIdentities?.[agentKey];
    const acpCursor = acpSeenCursors?.[agentKey];
    const useAcpCursor =
      acpIdentity !== undefined ||
      hasAcpEntryKeys(turns) ||
      (turns.length === 0 && acpCursor !== undefined);
    const effectiveAcpCursor =
      acpIdentity !== undefined
        ? acpCursor && sameAcpSeenIdentity(acpCursor, acpIdentity)
          ? acpCursor
          : undefined
        : acpCursor;
    const count = useAcpCursor
      ? getUnseenAcpAssistantTurns(turns, effectiveAcpCursor, isUserDirectedAssistantTurn).length
      : countUnseenAssistantTurns(turns, lastSeenAssistantTurnIndex[agentKey]);
    if (count > 0) {
      counts[agentKey] = count;
    }
  }
  return counts;
}

export function computeUnreadSeverityByAgent(
  transcriptsByAgent: Record<string, TranscriptTurn[]>,
  lastSeenAssistantTurnIndex: Record<string, number>,
  wireMessages?: WireInboxItem[],
  acpSeenCursors?: Record<string, AcpSeenCursor>,
  acpTranscriptIdentities?: Record<string, AcpSeenIdentity>,
): Record<string, UnreadSeverity> {
  const severities: Record<string, UnreadSeverity> = {};
  for (const [agentKey, turns] of Object.entries(transcriptsByAgent)) {
    const acpIdentity = acpTranscriptIdentities?.[agentKey];
    const acpCursor = acpSeenCursors?.[agentKey];
    const useAcpCursor =
      acpIdentity !== undefined ||
      hasAcpEntryKeys(turns) ||
      (turns.length === 0 && acpCursor !== undefined);
    const effectiveAcpCursor =
      acpIdentity !== undefined
        ? acpCursor && sameAcpSeenIdentity(acpCursor, acpIdentity)
          ? acpCursor
          : undefined
        : acpCursor;
    let unseen: TranscriptTurn[];
    if (useAcpCursor) {
      unseen = getUnseenAcpAssistantTurns(turns, effectiveAcpCursor, isUserDirectedAssistantTurn);
    } else {
      const lastSeen = lastSeenAssistantTurnIndex[agentKey];
      if (lastSeen === undefined) continue;
      unseen = turns.filter(
        (turn) => isUserDirectedAssistantTurn(turn) && turn.index > lastSeen,
      );
    }
    if (unseen.length > 0) {
      let sev: UnreadSeverity = "normal";
      for (const turn of unseen) {
        sev = mergeUnreadSeverity(sev, classifyTurnUnreadSeverity(turn));
        if (sev === "important") break;
      }
      severities[agentKey.toLowerCase()] = sev;
    }
  }
  if (Array.isArray(wireMessages)) {
    for (const item of wireMessages) {
      const receiptStatus = (item.receipt?.status || "").toLowerCase();
      const allAcked =
        receiptStatus === "acked" ||
        Boolean(item.receipt?.acked_at) ||
        (Array.isArray(item.receipts) &&
          item.receipts.length > 0 &&
          item.receipts.every(
            (r) => (r.status || "").toLowerCase() === "acked" || Boolean(r.acked_at),
          ));
      if (allAcked) continue;
      const recipient = (item.message?.to || "").trim().toLowerCase();
      if (!recipient || recipient === "all") continue;
      const msgSev = classifyWireUnreadSeverity(item);
      severities[recipient] = mergeUnreadSeverity(
        severities[recipient] ?? "normal",
        msgSev,
      );
    }
  }
  return severities;
}

function readInitialLastSeenAssistantTurn(): Record<string, number> {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const raw = window.localStorage.getItem(
        LAST_SEEN_ASSISTANT_TURN_STORAGE_KEY,
      );
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const out: Record<string, number> = {};
          for (const [key, value] of Object.entries(
            parsed as Record<string, unknown>,
          )) {
            if (typeof value === "number" && Number.isFinite(value)) {
              out[key.toLowerCase()] = value;
            }
          }
          return out;
        }
      }
    }
  } catch {
    // Ignore storage access errors in private/sandboxed contexts.
  }
  return {};
}

export const App: React.FC<AppProps> = ({
  apiClient: propApiClient,
  wsClient: propWsClient,
  initialSelectedAgentName,
}) => {
  const apiClient = useMemo(() => propApiClient ?? new HubApiClient(), [propApiClient]);
  // One project list for the switcher, the roster, Spin-Up and the settings dropdowns.
  const {
    projects,
    fromHub: projectsFromHub,
    loaded: projectsLoaded,
    error: projectsError,
    projectManagement,
    refresh: refreshProjects,
    clear: clearProjects,
  } = useProjects(apiClient);
  const wsClientRef = useRef<HubWsClient | null>(null);
  if (!wsClientRef.current) {
    wsClientRef.current =
      propWsClient ??
      new HubWsClient({
        token: apiClient.getToken(),
        autoReconnect: true,
      });
  }
  const wsClient = propWsClient ?? wsClientRef.current;

  // Auth & Pairing State
  const [authority, setAuthority] = useState<HubAuthority | null>(null);
  const [authRequired, setAuthRequired] = useState<boolean>(false);
  const [pairingOpen, setPairingOpen] = useState<boolean>(false);
  const [pairingError, setPairingError] = useState<string | null>(null);
  const [nodesModalOpen, setNodesModalOpen] = useState<boolean>(false);
  const [settingsModalOpen, setSettingsModalOpen] = useState<boolean>(false);
  const { roles: rosterRoles } = useRoles(Boolean(authority) && !settingsModalOpen, apiClient);
  const [settingsInitialProject, setSettingsInitialProject] = useState<string | null>(null);
  const [settingsInitialProjectFilter, setSettingsInitialProjectFilter] =
    useState<{ label?: string; slug?: string } | null>(null);
  const [settingsInitialTab, setSettingsInitialTab] =
    useState<SettingsTabId | undefined>(undefined);
  const [settingsInitialProjectSubTab, setSettingsInitialProjectSubTab] =
    useState<ProjectSettingsSubTabId | undefined>(undefined);
  const [settingsInitialAgentsSubTab, setSettingsInitialAgentsSubTab] =
    useState<AgentsSubTabId | undefined>(undefined);
  const [settingsOriginMemento, setSettingsOriginMemento] =
    useState<SettingsOriginMemento | null>(null);
  const [helpDrawerOpen, setHelpDrawerOpen] = useState<boolean>(false);
  const [helpTopic, setHelpTopic] = useState<HelpTopicId>("chat");
  const [spinUpModalOpen, setSpinUpModalOpen] = useState<boolean>(false);
  const [spinUpInitialProject, setSpinUpInitialProject] = useState<Pick<ProjectSummary, "slug"> | null>(null);
  const [acpOptIn, setAcpOptIn] = useState<boolean>(false);
  const [agentSettingsOpen, setAgentSettingsOpen] = useState<boolean>(false);
  const [nodes, setNodes] = useState<EnrolledNode[]>([]);
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [wireStatusRefresh, setWireStatusRefresh] = useState(0);

  // Navigation & Layout State
  const [activeTab, setActiveTab] = useState<CockpitTab>("chat");
  const [secondaryTab, setSecondaryTab] = useState<Exclude<CockpitTab, "chat">>("git");
  const [splitView, setSplitView] = useState<boolean>(false);
  const [leftPanelTab, setLeftPanelTab] = useState<LeftPanelTab>("roster");
  const [leftRosterWidth, setLeftRosterWidth] = useState<number>(() =>
    readStoredPanelWidth("fd_left_roster_width", PANEL_MIN_WIDTH_PX, PANEL_MIN_WIDTH_PX, 720),
  );
  const [leftConsoleWidth, setLeftConsoleWidth] = useState<number>(() =>
    readStoredPanelWidth("fd_left_console_width", 440, PANEL_MIN_WIDTH_PX, 720),
  );
  const [rightPanelWidth, setRightPanelWidth] = useState<number>(() =>
    readStoredPanelWidth("fd_right_panel_width", 460, PANEL_MIN_WIDTH_PX, 800),
  );
  const panelResizeCleanupRef = useRef<(() => void) | null>(null);
  const [mobileRosterOpen, setMobileRosterOpen] = useState<boolean>(false);
  const [desktopSidebarCollapsed, setDesktopSidebarCollapsed] = useState<boolean>(false);
  const { layout: deviceLayout, orientation: deviceOrientation } = useDeviceLayout();
  const deviceLayoutRef = useRef(deviceLayout);
  deviceLayoutRef.current = deviceLayout;
  // Tablet master-detail: the roster is docked in landscape and an overlay drawer in portrait.
  const tabletMaster: TabletMaster | undefined =
    deviceLayout === "tablet"
      ? deviceOrientation === "portrait"
        ? "overlay"
        : "docked"
      : undefined;
  const tabletMasterRef = useRef(tabletMaster);
  tabletMasterRef.current = tabletMaster;
  // Phone navigation state. Lives apart from the desktop arrangement (splitView, leftPanelTab,
  // mobileRosterOpen, desktopSidebarCollapsed) so rotating or resizing restores the desktop view.
  const [phoneView, setPhoneView] = useState<PhoneView>("chat");
  const navigatePhone = useCallback((tab: CockpitTab | LeftPanelTab) => {
    setPhoneView(mapToPhoneView(tab));
  }, []);
  const [viewportWidth, setViewportWidth] = useState<number>(() =>
    typeof window !== "undefined" ? window.innerWidth : 1200,
  );
  const [themeMode, setThemeMode] = useState<ThemeMode>(getInitialThemeMode);
  const [fontScalePct, setFontScalePct] = useState<number>(getInitialFontScalePct);
  const [showSafeAreaMargins, setShowSafeAreaMargins] = useState<boolean>(
    readInitialShowSafeAreaMargins,
  );
  const safeAreaProbeRef = useRef<HTMLDivElement | null>(null);
  const [safeAreaMetrics, setSafeAreaMetrics] = useState(() => ({
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    width: typeof window !== "undefined" ? window.innerWidth : 1200,
    height: typeof window !== "undefined" ? window.innerHeight : 800,
    visualHeight:
      typeof window !== "undefined"
        ? Math.round(window.visualViewport?.height ?? window.innerHeight)
        : 800,
    dpr:
      typeof window !== "undefined"
        ? Number((window.devicePixelRatio || 1).toFixed(2))
        : 1,
  }));
  useActiveTimeZone();
  const [activeArtifactPath, setActiveArtifactPath] = useState<string | null>(null);
  const [recentArtifacts, setRecentArtifacts] = useState<string[]>([]);

  useEffect(() => {
    return () => {
      panelResizeCleanupRef.current?.();
    };
  }, []);

  const lastResizeWidthRef = useRef<number>(
    typeof window !== "undefined" ? window.innerWidth : 1200,
  );
  useEffect(() => {
    if (typeof window === "undefined") return;
    const handleResize = () => {
      const vw = window.innerWidth;
      setViewportWidth(vw);
      // Height-only resizes (soft keyboard, collapsing address bar) must not rearrange panels.
      const widthChanged = vw !== lastResizeWidthRef.current;
      lastResizeWidthRef.current = vw;
      if (!widthChanged) {
        return;
      }
      // The phone shell keeps its own navigation state and never edits the desktop arrangement,
      // so a phone-width resize leaves split view and the left panel exactly as they were.
      if (vw < TWO_PANEL_MIN_VIEWPORT_PX) {
        return;
      }
      if (vw < THREE_PANEL_MIN_VIEWPORT_PX) {
        setSplitView((currentSplit) => {
          if (currentSplit) {
            setDesktopSidebarCollapsed(true);
            setMobileRosterOpen(false);
          }
          return currentSplit;
        });
      }
    };
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const handleSafeMarginsEvent = (event: Event) => {
      const custom = event as CustomEvent<{ enabled?: boolean }>;
      if (typeof custom.detail?.enabled === "boolean") {
        setShowSafeAreaMargins(custom.detail.enabled);
      } else {
        setShowSafeAreaMargins(readInitialShowSafeAreaMargins());
      }
    };
    window.addEventListener(SAFE_AREA_MARGINS_EVENT, handleSafeMarginsEvent);
    return () =>
      window.removeEventListener(
        SAFE_AREA_MARGINS_EVENT,
        handleSafeMarginsEvent,
      );
  }, []);

  useEffect(() => {
    if (!showSafeAreaMargins || typeof window === "undefined") return;
    const measureSafeArea = () => {
      const probe = safeAreaProbeRef.current;
      let top = 0;
      let right = 0;
      let bottom = 0;
      let left = 0;
      if (probe && typeof window.getComputedStyle === "function") {
        const computed = window.getComputedStyle(probe);
        top = Math.round( parseFloat(computed.paddingTop || "0") || 0 );
        right = Math.round( parseFloat(computed.paddingRight || "0") || 0 );
        bottom = Math.round( parseFloat(computed.paddingBottom || "0") || 0 );
        left = Math.round( parseFloat(computed.paddingLeft || "0") || 0 );
      }
      setSafeAreaMetrics({
        top,
        right,
        bottom,
        left,
        width: window.innerWidth,
        height: window.innerHeight,
        visualHeight: Math.round(
          window.visualViewport?.height ?? window.innerHeight,
        ),
        dpr: Number((window.devicePixelRatio || 1).toFixed(2)),
      });
    };
    measureSafeArea();
    window.addEventListener("resize", measureSafeArea);
    const vv = window.visualViewport;
    vv?.addEventListener("resize", measureSafeArea);
    vv?.addEventListener("scroll", measureSafeArea);
    return () => {
      window.removeEventListener("resize", measureSafeArea);
      vv?.removeEventListener("resize", measureSafeArea);
      vv?.removeEventListener("scroll", measureSafeArea);
    };
  }, [showSafeAreaMargins]);

  const effectiveLeftWidth = Math.max(
    PANEL_MIN_WIDTH_PX,
    leftPanelTab === "roster" ? leftRosterWidth : leftConsoleWidth,
  );

  const applyLeftResizeDelta = useCallback(
    (startWidth: number, delta: number, isRoster: boolean) => {
      const vw = typeof window !== "undefined" ? window.innerWidth : 1200;
      const mode = resolveViewportPanelMode(vw);
      const maxAllowed =
        mode === "three-panel"
          ? Math.max(
              PANEL_MIN_WIDTH_PX,
              Math.min(
                720,
                vw - PANEL_MIN_WIDTH_PX - (splitView ? rightPanelWidth : 0),
              ),
            )
          : mode === "two-panel"
            ? Math.max(PANEL_MIN_WIDTH_PX, Math.min(720, vw - PANEL_MIN_WIDTH_PX))
            : 720;
      const nextWidth = Math.round(
        Math.max(PANEL_MIN_WIDTH_PX, Math.min(maxAllowed, startWidth + delta)),
      );
      if (isRoster) {
        setLeftRosterWidth(nextWidth);
        persistPanelWidth("fd_left_roster_width", nextWidth);
      } else {
        setLeftConsoleWidth(nextWidth);
        persistPanelWidth("fd_left_console_width", nextWidth);
      }
    },
    [splitView, rightPanelWidth],
  );

  const handleLeftResizeStart = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      e.preventDefault();
      panelResizeCleanupRef.current?.();
      const startX = e.clientX;
      const isRoster = leftPanelTab === "roster";
      const startWidth = isRoster ? leftRosterWidth : leftConsoleWidth;
      const handleMouseMove = (moveEvent: MouseEvent) => {
        applyLeftResizeDelta(startWidth, moveEvent.clientX - startX, isRoster);
      };
      const handleMouseUp = () => {
        window.removeEventListener("mousemove", handleMouseMove);
        window.removeEventListener("mouseup", handleMouseUp);
        panelResizeCleanupRef.current = null;
      };
      window.addEventListener("mousemove", handleMouseMove);
      window.addEventListener("mouseup", handleMouseUp);
      panelResizeCleanupRef.current = handleMouseUp;
    },
    [leftPanelTab, leftRosterWidth, leftConsoleWidth, applyLeftResizeDelta],
  );

  const handleLeftTouchResizeStart = useCallback(
    (e: React.TouchEvent<HTMLDivElement>) => {
      if (!e.touches || e.touches.length === 0) return;
      e.preventDefault();
      panelResizeCleanupRef.current?.();
      const startX = e.touches[0].clientX;
      const isRoster = leftPanelTab === "roster";
      const startWidth = isRoster ? leftRosterWidth : leftConsoleWidth;
      const handleTouchMove = (moveEvent: TouchEvent) => {
        if (!moveEvent.touches || moveEvent.touches.length === 0) return;
        if (moveEvent.cancelable) {
          moveEvent.preventDefault();
        }
        applyLeftResizeDelta(
          startWidth,
          moveEvent.touches[0].clientX - startX,
          isRoster,
        );
      };
      const handleTouchEnd = () => {
        window.removeEventListener("touchmove", handleTouchMove);
        window.removeEventListener("touchend", handleTouchEnd);
        window.removeEventListener("touchcancel", handleTouchEnd);
        panelResizeCleanupRef.current = null;
      };
      window.addEventListener("touchmove", handleTouchMove, { passive: false });
      window.addEventListener("touchend", handleTouchEnd);
      window.addEventListener("touchcancel", handleTouchEnd);
      panelResizeCleanupRef.current = handleTouchEnd;
    },
    [leftPanelTab, leftRosterWidth, leftConsoleWidth, applyLeftResizeDelta],
  );

  const applyRightResizeDelta = useCallback(
    (startWidth: number, delta: number) => {
      const vw = typeof window !== "undefined" ? window.innerWidth : 1200;
      const mode = resolveViewportPanelMode(vw);
      const maxAllowed =
        mode === "three-panel"
          ? Math.max(
              PANEL_MIN_WIDTH_PX,
              Math.min(
                800,
                vw -
                  PANEL_MIN_WIDTH_PX -
                  (desktopSidebarCollapsed ? 0 : effectiveLeftWidth),
              ),
            )
          : mode === "two-panel"
            ? Math.max(PANEL_MIN_WIDTH_PX, Math.min(800, vw - PANEL_MIN_WIDTH_PX))
            : 800;
      const nextWidth = Math.round(
        Math.max(PANEL_MIN_WIDTH_PX, Math.min(maxAllowed, startWidth + delta)),
      );
      setRightPanelWidth(nextWidth);
      persistPanelWidth("fd_right_panel_width", nextWidth);
    },
    [desktopSidebarCollapsed, effectiveLeftWidth],
  );

  const handleRightResizeStart = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      e.preventDefault();
      panelResizeCleanupRef.current?.();
      const startX = e.clientX;
      const startWidth = rightPanelWidth;
      const handleMouseMove = (moveEvent: MouseEvent) => {
        applyRightResizeDelta(startWidth, startX - moveEvent.clientX);
      };
      const handleMouseUp = () => {
        window.removeEventListener("mousemove", handleMouseMove);
        window.removeEventListener("mouseup", handleMouseUp);
        panelResizeCleanupRef.current = null;
      };
      window.addEventListener("mousemove", handleMouseMove);
      window.addEventListener("mouseup", handleMouseUp);
      panelResizeCleanupRef.current = handleMouseUp;
    },
    [rightPanelWidth, applyRightResizeDelta],
  );

  const handleRightTouchResizeStart = useCallback(
    (e: React.TouchEvent<HTMLDivElement>) => {
      if (!e.touches || e.touches.length === 0) return;
      e.preventDefault();
      panelResizeCleanupRef.current?.();
      const startX = e.touches[0].clientX;
      const startWidth = rightPanelWidth;
      const handleTouchMove = (moveEvent: TouchEvent) => {
        if (!moveEvent.touches || moveEvent.touches.length === 0) return;
        if (moveEvent.cancelable) {
          moveEvent.preventDefault();
        }
        applyRightResizeDelta(startWidth, startX - moveEvent.touches[0].clientX);
      };
      const handleTouchEnd = () => {
        window.removeEventListener("touchmove", handleTouchMove);
        window.removeEventListener("touchend", handleTouchEnd);
        window.removeEventListener("touchcancel", handleTouchEnd);
        panelResizeCleanupRef.current = null;
      };
      window.addEventListener("touchmove", handleTouchMove, { passive: false });
      window.addEventListener("touchend", handleTouchEnd);
      window.addEventListener("touchcancel", handleTouchEnd);
      panelResizeCleanupRef.current = handleTouchEnd;
    },
    [rightPanelWidth, applyRightResizeDelta],
  );

  const handleOpenArtifact = useCallback((rawPathOrUrl: string) => {
    const trimmed = (rawPathOrUrl || "").trim();
    if (!trimmed) return;
    const normalized = trimmed.startsWith("mermaid://")
      ? trimmed
      : normalizeArtifactTarget(trimmed);
    if (!normalized) return;
    setActiveArtifactPath(normalized);
    setRecentArtifacts((prev) => {
      const filtered = prev.filter((item) => item !== normalized);
      return [normalized, ...filtered].slice(0, 20);
    });
    if (deviceLayoutRef.current === "phone") {
      navigatePhone("artifacts");
      return;
    }
    setSplitView(true);
    if (
      typeof window !== "undefined" &&
      window.innerWidth < THREE_PANEL_MIN_VIEWPORT_PX
    ) {
      setDesktopSidebarCollapsed(true);
    }
    setMobileRosterOpen(false);
    setSecondaryTab("artifacts");
    setActiveTab("artifacts");
  }, [navigatePhone]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const handler = (event: Event) => {
      const custom = event as CustomEvent<{ path?: string }>;
      if (custom.detail?.path) {
        handleOpenArtifact(custom.detail.path);
      }
    };
    window.addEventListener(OPEN_ARTIFACT_EVENT, handler);
    return () => window.removeEventListener(OPEN_ARTIFACT_EVENT, handler);
  }, [handleOpenArtifact]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const handler = (event: Event) => {
      const custom = event as CustomEvent<{ topic?: HelpTopicId }>;
      if (custom.detail?.topic) {
        setHelpTopic(custom.detail.topic);
      }
      setHelpDrawerOpen(true);
    };
    window.addEventListener(OPEN_HELP_EVENT, handler);
    return () => window.removeEventListener(OPEN_HELP_EVENT, handler);
  }, []);

  useEffect(() => {
    applyThemeMode(themeMode);
    if (
      themeMode !== "system" ||
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return;
    }
    const mql = window.matchMedia("(prefers-color-scheme: light)");
    const handleChange = (event?: MediaQueryListEvent) => {
      if (typeof document !== "undefined") {
        const isLight =
          typeof event?.matches === "boolean" ? event.matches : mql.matches;
        document.documentElement.setAttribute(
          "data-theme",
          isLight ? "light" : "dark",
        );
      }
    };
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", handleChange);
      return () => mql.removeEventListener("change", handleChange);
    }
    if (typeof mql.addListener === "function") {
      mql.addListener(handleChange);
      return () => mql.removeListener(handleChange);
    }
  }, [themeMode]);

  useEffect(() => {
    applyFontScalePct(fontScalePct);
    if (
      fontScalePct === 100 ||
      typeof document === "undefined" ||
      typeof MutationObserver === "undefined"
    ) {
      return;
    }
    const cockpit = document.querySelector(".fd-cockpit");
    if (!cockpit) {
      return;
    }
    let applying = false;
    const observer = new MutationObserver(() => {
      if (applying) return;
      applying = true;
      try {
        applyFontScaleToElementTree(cockpit, fontScalePct);
      } finally {
        applying = false;
      }
    });
    observer.observe(cockpit, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [fontScalePct]);

  const handleToggleTheme = useCallback(() => {
    const effective = resolveEffectiveTheme(themeMode);
    const next: ThemeMode = effective === "dark" ? "light" : "dark";
    persistThemeMode(next);
    setThemeMode(next);
  }, [themeMode]);

  const handleChangeThemeMode = useCallback((next: ThemeMode) => {
    persistThemeMode(next);
    applyThemeMode(next);
    setThemeMode(next);
  }, []);

  const handleChangeFontScalePct = useCallback((nextPct: number) => {
    const clamped = clampFontScalePct(nextPct);
    persistFontScalePct(clamped);
    applyFontScalePct(clamped);
    setFontScalePct(clamped);
  }, []);

  // Data State
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [wireMessages, setWireMessages] = useState<WireInboxItem[]>([]);
  const [areas, setAreas] = useState<AreaRecord[]>([]);
  const [routes, setRoutes] = useState<DiscoveredSessionSummary[]>([]);
  const [liveness, setLiveness] = useState<AgentLivenessItem[]>([]);
  const [sessions, setSessions] = useState<DiscoveredSessionSummary[]>([]);
  const [selectedAgentName, setSelectedAgentName] = useState<string>(
    initialSelectedAgentName === undefined ? "ferris" : (initialSelectedAgentName ?? ""),
  );
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const selectedAgentNameRef = useRef<string>(selectedAgentName);
  selectedAgentNameRef.current = selectedAgentName;
  const selectedSessionIdRef = useRef<string | null>(selectedSessionId);
  selectedSessionIdRef.current = selectedSessionId;
  const transcriptGuard = useRef(createTranscriptReadGuard()).current;
  const acpTrackerRef = useRef<AcpIncarnationTracker>(createAcpIncarnationTracker());
  const backgroundAcpActivityRef = useRef<Record<string, { isBusy?: boolean; isWorking?: boolean }>>({});
  const knownAcpSessionStatusRef = useRef<
    Record<
      string,
      {
        acpSessionId: string | null;
        epoch: string | null;
        isBusy?: boolean;
        inFlightUnconfirmed?: boolean;
      }
    >
  >({});
  const backgroundTranscriptIdentitiesRef = useRef<Record<string, AcpSeenIdentity>>({});
  const ownerRef = useRef<TranscriptReadOwner>({
    authEpoch: 0,
    selectionEpoch: 0,
    agentKey: selectedAgentName.trim().toLowerCase(),
    sessionId: null,
    resetEpoch: 0,
    sessionProtocol: null,
    acpSessionId: null,
    acpTranscriptEpoch: null,
  });
  // A successful persona read can identify the session before roster discovery.
  const resolvedPersonaTranscriptRef = useRef<{ owner: TranscriptReadOwner; sessionId: string } | null>(null);
  const mountedRef = useRef(true);
  // Entries live only while their authenticated target mutation is in flight.
  const pendingTranscriptResetsRef = useRef(new Set<TranscriptReadOwner>());
  const isTranscriptResetPending = useCallback((owner: TranscriptReadOwner) =>
    Array.from(pendingTranscriptResetsRef.current).some((reset) => sameOwnerIncarnation(reset, owner)), []);
  const [transcriptSnapshot, setTranscriptSnapshot] = useState<{
    owner: TranscriptReadOwner;
    turns: TranscriptTurn[];
    status: TranscriptRefreshState;
    isWorking?: boolean;
    availability?: AcpTranscriptAvailability | null;
    truncated?: boolean;
    totalTurns?: number | null;
    unavailableReason?: string | null;
  } | null>(null);
  const snapshotRef = useRef(transcriptSnapshot);
  snapshotRef.current = transcriptSnapshot;
  const authIdentityRef = useRef({ apiClient, token: apiClient.getToken() });
  const wireSocketOpenedRef = useRef(false);
  const confirmedAuthEpochRef = useRef<number | null>(null);
  const pairingSnapshotRef = useRef<{ authEpoch: number; refreshWire: boolean } | null>(null);
  const ownsSnapshot = useCallback((authEpoch: number) =>
    mountedRef.current && !loggedOutRef.current && ownerRef.current.authEpoch === authEpoch &&
    pairingSnapshotRef.current?.authEpoch !== authEpoch && authIdentityRef.current.apiClient === apiClient &&
    authIdentityRef.current.token === apiClient.getToken(), [apiClient]);
  const [, refreshOptimisticView] = useState(0);
  const setTranscriptTurns = useCallback((turns: TranscriptTurn[]) => {
    const owner = { ...ownerRef.current };
    setTranscriptSnapshot((previous) => ({ owner, turns,
      status: previous && sameTranscriptOwner(previous.owner, owner) ? previous.status : "loading",
    }));
  }, []);
  const [unconfirmedBySession, setUnconfirmedBySession] = useState<Record<string, boolean>>({});
  const clearUnconfirmedForSession = useCallback((sessionId: string) => {
    setUnconfirmedBySession((prev) => {
      if (!(sessionId in prev)) return prev;
      const next = { ...prev };
      delete next[sessionId];
      return next;
    });
  }, []);
  const advanceTranscriptSelection = useCallback((
    agentKey: string,
    sessionId: string | null,
    incarnation?: {
      sessionProtocol?: SessionProtocolKind | null;
      acpSessionId?: string | null;
      acpTranscriptEpoch?: string | null;
      replaced?: boolean;
    },
  ) => {
    const previousOwner = ownerRef.current;
    const normalizedKey = agentKey.trim().toLowerCase();
    const sameAgentAndSession =
      previousOwner.agentKey === normalizedKey && previousOwner.sessionId === sessionId;
    const nextProtocol =
      incarnation !== undefined
        ? (incarnation.sessionProtocol ?? null)
        : sameAgentAndSession
          ? (previousOwner.sessionProtocol ?? null)
          : null;
    const nextAcpSessionId =
      incarnation !== undefined
        ? (incarnation.acpSessionId ?? null)
        : sameAgentAndSession
          ? (previousOwner.acpSessionId ?? null)
          : null;
    const nextAcpEpoch =
      incarnation !== undefined
        ? (incarnation.acpTranscriptEpoch ?? null)
        : sameAgentAndSession
          ? (previousOwner.acpTranscriptEpoch ?? null)
          : null;
    const nextOwner: TranscriptReadOwner = {
      ...previousOwner,
      agentKey: normalizedKey,
      sessionId,
      sessionProtocol: nextProtocol,
      acpSessionId: nextAcpSessionId,
      acpTranscriptEpoch: nextAcpEpoch,
      selectionEpoch: previousOwner.selectionEpoch + 1,
    };
    const sameIncarnation =
      previousOwner.agentKey === nextOwner.agentKey &&
      previousOwner.sessionId === sessionId &&
      (previousOwner.sessionProtocol ?? null) === nextProtocol &&
      (previousOwner.acpSessionId ?? null) === nextAcpSessionId &&
      (previousOwner.acpTranscriptEpoch ?? null) === nextAcpEpoch;
    if (!sameIncarnation && previousOwner.agentKey === normalizedKey) {
      // Never leak optimistic prompts across a Resume/restart or replacement.
      optimisticPromptRef.current = optimisticPromptRef.current.filter(
        (item) => (item.agentKey ?? "").trim().toLowerCase() !== normalizedKey,
      );
    }
    const protocolReplaced =
      previousOwner.sessionProtocol != null &&
      nextProtocol != null &&
      previousOwner.sessionProtocol !== nextProtocol;
    const acpSessionReplaced =
      previousOwner.acpSessionId != null &&
      nextAcpSessionId != null &&
      previousOwner.acpSessionId !== nextAcpSessionId;
    if (
      sessionId !== null &&
      (incarnation?.replaced ||
        (previousOwner.sessionId === sessionId &&
          (protocolReplaced || acpSessionReplaced)))
    ) {
      clearUnconfirmedForSession(sessionId);
    }
    ownerRef.current = nextOwner;
    transcriptGuard.invalidate();
    setSessionMetadataOwner((previous) => previous && sameTranscriptOwner(previous, previousOwner) &&
      sameIncarnation
      ? nextOwner : null);
    // A triage click can advance the same target twice before the next render.
    // Never carry forward prior turns across a Resume/restart or replacement.
    setTranscriptSnapshot((previous) => sessionId && previous && sameTranscriptOwner(previous.owner, previousOwner) &&
      sameIncarnation
      ? { ...previous, owner: nextOwner } : previous);
  }, [transcriptGuard, clearUnconfirmedForSession]);
  const tornDownTargetsRef = useRef<Set<string>>(new Set());
  const tornDownIncarnationsRef = useRef<Map<string, CapturedSessionIdentity>>(new Map());
  const tornDownEntriesRef = useRef<
    Map<
      string,
      {
        sessionIdLower: string | null;
        personaKey: string;
        captured: CapturedSessionIdentity;
        minSessionsSeq: number;
      }
    >
  >(new Map());
  const slotRecreatedSeqRef = useRef<Record<string, number>>({});
  const decommissionReconcileRef = useRef(createDecommissionReconcileStore());
  const [decommissionReconcileVersion, setDecommissionReconcileVersion] = useState(0);
  const selectTranscriptAgent = useCallback((nameKey: string) => {
    const key = nameKey.trim().toLowerCase();
    const matchedFromSessions =
      sessions.find((session) => (session.persona ?? "").toLowerCase() === key) ?? null;
    const matchedFromRoutes = matchedFromSessions
      ? null
      : routes.find(
          (route) =>
            (route.persona ?? "").toLowerCase() === key &&
            !isTargetPendingOrRetiredDecommission(
              decommissionReconcileRef.current,
              ownerRef.current.authEpoch,
              { personaKey: key, sessionId: route.id },
            ),
        ) ?? null;
    const matched = matchedFromSessions ?? matchedFromRoutes;
    const incarnationObs = observeSessionIncarnation(acpTrackerRef.current, {
      sessionId: matched?.id ?? null,
      sessionProtocol: matched?.session_protocol ?? null,
      acpSessionId: matched?.acp_session_id ?? null,
      acpTranscriptEpoch: matched?.acp_transcript_epoch,
    });
    advanceTranscriptSelection(key, matched?.id ?? null, {
      sessionProtocol: incarnationObs.effectiveProtocol,
      acpSessionId: incarnationObs.effectiveAcpSessionId,
      acpTranscriptEpoch: incarnationObs.effectiveEpoch,
      replaced: incarnationObs.replaced,
    });
  }, [sessions, routes, advanceTranscriptSelection, decommissionReconcileVersion]);
  useEffect(() => { mountedRef.current = true; return () => {
    mountedRef.current = false; transcriptGuard.invalidate();
  }; }, [transcriptGuard]);
  const [rawSessionQueue, setSessionQueue] = useState<QueuedOperatorPrompt[]>([]);
  // Keep the latest refresh identity after it settles to fence older send receipts.
  const queueRefreshRef = useRef<{ owner: TranscriptReadOwner; exactTarget: string; pending: boolean } | null>(null);
  // After an edit or cancel, unversioned socket frames can only trigger reads for that target.
  const queueReadTargetsRef = useRef(new Set<string>());
  const queueRefreshPending = useCallback((owner: TranscriptReadOwner, observedSessionId?: string) => {
    const refresh = queueRefreshRef.current;
    if (!refresh?.pending || !ownsQueueRefreshSelection(refresh.owner, owner, refresh.exactTarget)) return false;
    const queueSessionId = refresh.owner.sessionId ?? refresh.exactTarget;
    return !observedSessionId || !queueSessionId || observedSessionId === queueSessionId;
  }, []);
  const [sessionQueueEpoch, setSessionQueueEpoch] = useState<string>();
  const [rawSessionQueueUnavailable, setSessionQueueUnavailable] = useState<boolean>(false);
  const [rawUncertainPermissionFences, setUncertainPermissionFences] =
    useState<AcpUncertainPermissionFence[]>([]);
  const [rawUncertainPermissionFencesCount, setUncertainPermissionFencesCount] =
    useState<number>(0);
  const queueDiagnosticRouteRef = useRef<{ sessionId: string | null; generation: string | null } | null>(null);
  const [queueObservation, setQueueObservation] = useState<{
    sessionId: string | null;
    generation: string | null;
    startedSeq: number;
  } | null>(null);
  const [rawIsSessionBusy, setIsSessionBusy] = useState<boolean>(false);
  const [rawIsSessionWorking, setRawIsSessionWorking] = useState<boolean | undefined>(undefined);
  /** Latest busy-or-unconfirmed flag, for callbacks that keep optimistic prompts alive. */
  const sessionBusyRef = useRef<boolean>(false);
  const [rawSessionContextUsage, setSessionContextUsage] =
    useState<SessionContextUsage | null>(null);
  const [rawSessionQuotaUsage, setSessionQuotaUsage] =
    useState<SessionQuotaUsage | null>(null);
  const [sessionMetadataOwner, setSessionMetadataOwnerState] = useState<TranscriptReadOwner | null>(null);
  const sessionMetadataOwnerRef = useRef(sessionMetadataOwner);
  const setSessionMetadataOwner = useCallback((next: React.SetStateAction<TranscriptReadOwner | null>) => {
    const value = typeof next === "function" ? next(sessionMetadataOwnerRef.current) : next;
    sessionMetadataOwnerRef.current = value;
    setSessionMetadataOwnerState(value);
  }, []);
  const optimisticPromptRef = useRef<OptimisticPrompt[]>([]);
  const activeSessionIdRef = useRef<string | null>(null);
  const sessionsRef = useRef<DiscoveredSessionSummary[]>([]);
  sessionsRef.current = sessions;
  const refreshInFlightRef = useRef<boolean>(false);
  const refreshQueuedRef = useRef<{ override: string | null | undefined; force?: boolean } | null>(null);
  const sessionsRefreshSeqRef = useRef<number>(0);
  const sessionsActiveSeqRef = useRef<number>(0);
  const sessionsAppliedSeqRef = useRef<number>(0);
  const sessionsInvalidationSeqRef = useRef<number>(0);
  const rosterInvalidationSeqRef = useRef<number>(0);
  const discardTranscriptTargetRef = useRef<
    (resetOwner: TranscriptReadOwner, teardown?: boolean) => void
  >(() => {});
  const loggedOutRef = useRef<boolean>(false);
  const pairInFlightRef = useRef<Promise<AuthSessionResponse> | null>(null);
  const [lastSeenAssistantTurnIndex, setLastSeenAssistantTurnIndex] =
    useState<Record<string, number>>(readInitialLastSeenAssistantTurn);
  const [acpSeenCursors, setAcpSeenCursors] = useState<Record<string, AcpSeenCursor>>({});
  const [backgroundTranscripts, setBackgroundTranscripts] = useState<
    Record<string, TranscriptTurn[]>
  >({});
  const backgroundTranscriptsRef = useRef<Record<string, TranscriptTurn[]>>({});
  backgroundTranscriptsRef.current = backgroundTranscripts;
  const backgroundStampRef = useRef<Record<string, string>>({});
  const backgroundActivityReadsRef = useRef<Record<string, {
    stamp: string;
    owner: TranscriptReadOwner;
    startedAt: number;
    pending: boolean;
  }>>({});
  const backgroundOwnersRef = useRef<Record<string, TranscriptReadOwner>>({});
  const cachedTranscriptOwnersRef = useRef<Record<string, TranscriptReadOwner>>({});
  const [busyByAgent, setBusyByAgent] = useState<Record<string, boolean>>({});
  const [contextUsageByAgent, setContextUsageByAgent] = useState<
    Record<string, SessionContextUsage | null>
  >({});
  const [quotaUsageByAgent, setQuotaUsageByAgent] = useState<
    Record<string, SessionQuotaUsage | null>
  >({});

  const [recoveryAttentionByAgent, setRecoveryAttentionByAgent] = useState<
    Record<string, HostedRecoveryAttentionTarget>
  >({});
  const [recoveryEvidenceTarget, setRecoveryEvidenceTarget] = useState<{
    agentKey: string;
    sessionId: string;
  } | null>(null);
  const recoveryEvidenceOpener = useRef<HTMLElement | null>(null);
  const hostedRefreshRef = useRef({ requested: 0, applied: 0 });
  const [hostedVersionRecords, setHostedVersionRecords] = useState<HostedSessionSummary[]>([]);
  const invalidateHostedVersions = useCallback((personaKey: string, ...sessionIds: unknown[]) => {
    // GETs started before an authoritative launch or teardown can describe an old
    // launch with the same session id. Advance the barrier before clearing it.
    hostedRefreshRef.current.applied = ++hostedRefreshRef.current.requested;
    const ids = sessionIds.filter((id): id is string => typeof id === "string" && id.trim() !== "");
    setHostedVersionRecords((prev) => prev.filter((session) =>
      session.persona.trim().toLowerCase() !== personaKey ||
      (ids.length > 0 && !ids.includes(session.session_id))));
  }, []);

  const clearIdentitySnapshots = () => {
    queueReadTargetsRef.current.clear();
    setAgents([]); setAreas([]); setRoutes([]); setLiveness([]); setSessions([]); setWireMessages([]);
  };

  const advanceTranscriptAuth = () => {
    setRecoveryAttentionByAgent({});
    setRecoveryEvidenceTarget(null);
    setHostedVersionRecords([]);
    authIdentityRef.current = { apiClient, token: apiClient.getToken() };
    ownerRef.current = { ...ownerRef.current, authEpoch: ownerRef.current.authEpoch + 1 };
    confirmedAuthEpochRef.current = null;
    transcriptGuard.invalidate();
    resetAcpIncarnationTracker(acpTrackerRef.current);
    backgroundAcpActivityRef.current = {};
    knownAcpSessionStatusRef.current = {};
    backgroundTranscriptIdentitiesRef.current = {};
    pendingTranscriptResetsRef.current.clear();
    refreshInFlightRef.current = false;
    refreshQueuedRef.current = null;
    sessionsInvalidationSeqRef.current = 0;
    rosterInvalidationSeqRef.current = 0;
    tornDownTargetsRef.current.clear();
    tornDownIncarnationsRef.current.clear();
    tornDownEntriesRef.current.clear();
    slotRecreatedSeqRef.current = {};
    resetDecommissionReconcileStore(decommissionReconcileRef.current);
    optimisticPromptRef.current = [];
    backgroundTranscriptsRef.current = {};
    backgroundStampRef.current = {};
    backgroundActivityReadsRef.current = {};
    backgroundOwnersRef.current = {};
    cachedTranscriptOwnersRef.current = {};
    setTranscriptSnapshot(null);
    setSessionMetadataOwner(null);
    setBackgroundTranscripts({});
    setAcpSeenCursors({});
    setBusyByAgent({}); setContextUsageByAgent({}); setQuotaUsageByAgent({});
    setSessionQueue([]); setIsSessionBusy(false);
    setRawIsSessionWorking(undefined);
    setSessionQueueUnavailable(false);
    setUncertainPermissionFences([]);
    setUncertainPermissionFencesCount(0);
    setSessionContextUsage(null); setSessionQuotaUsage(null);
    setUnconfirmedBySession({});
  };

  if (authIdentityRef.current.apiClient !== apiClient || authIdentityRef.current.token !== apiClient.getToken()) {
    advanceTranscriptAuth();
    clearIdentitySnapshots();
  }

  const recordAgentBusy = useCallback(
    (agentKey: string | undefined | null, isBusy: boolean) => {
      const key = (agentKey ?? "").trim().toLowerCase();
      if (!key) {
        return;
      }
      setBusyByAgent((prev) =>
        prev[key] === isBusy ? prev : { ...prev, [key]: isBusy },
      );
    },
    [],
  );

  const recordAgentContextUsage = useCallback(
    (
      agentKey: string | undefined | null,
      usage: SessionContextUsage | null | undefined,
    ) => {
      const key = (agentKey ?? "").trim().toLowerCase();
      if (!key || usage === undefined) {
        return;
      }
      setContextUsageByAgent((prev) => {
        const existing = prev[key];
        if (sameContextUsage(existing, usage)) {
          return prev;
        }
        return { ...prev, [key]: usage };
      });
    },
    [],
  );

  const recordAgentQuotaUsage = useCallback(
    (
      agentKey: string | undefined | null,
      usage: SessionQuotaUsage | null | undefined,
    ) => {
      const key = (agentKey ?? "").trim().toLowerCase();
      if (!key || usage === undefined) {
        return;
      }
      setQuotaUsageByAgent((prev) => {
        const existing = prev[key];
        if (sameQuotaUsage(existing, usage)) {
          return prev;
        }
        return { ...prev, [key]: usage };
      });
    },
    [],
  );

  const recordOptimisticPrompt = useCallback(
    (
      content: string,
      agentKey?: string | null,
      sentAt: number = Date.now(),
      sessionId?: string | null,
      sentAtAnchored?: boolean,
    ) => {
      const trimmed = (content || "").trim();
      if (!trimmed) return;
      const normalizedKey = (agentKey ?? "").trim().toLowerCase();
      const current = optimisticPromptRef.current.filter(
        (p) => sentAt - p.sentAt <= OPTIMISTIC_PROMPT_BUSY_MAX_MS,
      );
      const normTarget = normalizeOperatorPromptForMatch(content);
      const duplicateIdx = current.findIndex(
        (p) =>
          (p.content.trim() === trimmed ||
            (normTarget.length > 0 &&
              normalizeOperatorPromptForMatch(p.content) === normTarget)) &&
          (p.agentKey ?? "").trim().toLowerCase() === normalizedKey &&
          (p.sessionId ?? "") === (sessionId ?? "") &&
          Math.abs(sentAt - p.sentAt) < 3_000,
      );
      if (duplicateIdx === -1) {
        current.push({
          content,
          sentAt,
          ...(sentAtAnchored ? { sentAtAnchored: true } : {}),
          agentKey: normalizedKey || undefined,
          sessionId: sessionId || undefined,
          authEpoch: ownerRef.current.authEpoch,
        });
      } else if (sentAtAnchored && !current[duplicateIdx].sentAtAnchored) {
        current[duplicateIdx] = {
          ...current[duplicateIdx],
          sentAt,
          sentAtAnchored: true,
        };
      }
      optimisticPromptRef.current = current;
    },
    [],
  );

  useEffect(() => {
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        window.localStorage.setItem(
          LAST_SEEN_ASSISTANT_TURN_STORAGE_KEY,
          JSON.stringify(lastSeenAssistantTurnIndex),
        );
      }
    } catch {
      // Ignore storage errors.
    }
  }, [lastSeenAssistantTurnIndex]);

  /** Cache a transcript under its owning agent for roster badge counts. */
  const recordTranscript = useCallback(
    (owner: TranscriptReadOwner, turns: TranscriptTurn[]) => {
      const key = owner.agentKey.trim().toLowerCase();
      if (!key) {
        return;
      }
      cachedTranscriptOwnersRef.current[key] = { ...owner };
      backgroundTranscriptsRef.current = {
        ...backgroundTranscriptsRef.current,
        [key]: turns,
      };
      setBackgroundTranscripts((prev) =>
        prev[key] === turns ? prev : { ...prev, [key]: turns },
      );
    },
    [],
  );

  /** Apply a disk transcript without wiping just-sent optimistic turns. */
  const applyTranscriptTurns = useCallback((
    owner: TranscriptReadOwner,
    turns: TranscriptTurn[],
    isWorking: boolean,
    meta?: {
      availability?: AcpTranscriptAvailability | null;
      truncated?: boolean;
      totalTurns?: number | null;
      preserveWorking?: boolean;
    },
  ) => {
    const nowMs = Date.now();
    const activeKey = selectedAgentNameRef.current;
    optimisticPromptRef.current = pruneOptimisticPrompts(
      optimisticPromptRef.current,
      turns,
      nowMs,
      activeKey,
      activeSessionIdRef.current,
      sessionBusyRef.current,
    );
    setTranscriptSnapshot((previous) => {
      const nextIsWorking =
        meta?.preserveWorking &&
        previous &&
        sameTranscriptOwner(previous.owner, owner) &&
        previous.isWorking !== undefined
          ? previous.isWorking
          : isWorking;
      return {
        owner,
        turns,
        status: "ready",
        isWorking: nextIsWorking,
        availability: meta?.availability ?? null,
        truncated: meta?.truncated ?? false,
        totalTurns: meta?.totalTurns ?? null,
        unavailableReason: null,
      };
    });
  }, []);

  // Independent queue observations supersede older reads, but can only adopt their dispatch owner.
  const adoptPromptMetadata = useCallback((
    response: {
      queue?: unknown;
      is_busy?: unknown;
      is_working?: unknown;
      queue_epoch?: unknown;
      queue_unavailable?: unknown;
      uncertain_permission_fences?: unknown;
      uncertain_permission_fences_count?: unknown;
    },
    owner: TranscriptReadOwner,
    observedRoute: typeof queueDiagnosticRouteRef.current = null,
    observationStartedSeq?: number,
  ) => {
    const hasQueueUnavailable = response.queue_unavailable === true;
    const hasFences =
      response.uncertain_permission_fences !== undefined ||
      response.uncertain_permission_fences_count !== undefined;
    if (!mountedRef.current || loggedOutRef.current || isTranscriptResetPending(ownerRef.current) ||
      !sameTranscriptOwner(owner, ownerRef.current) || queueRefreshPending(owner) ||
      (!hasQueueUnavailable && !hasFences && !Array.isArray(response.queue) && typeof response.is_busy !== "boolean" && typeof response.is_working !== "boolean")) return;
    transcriptGuard.invalidate();
    setTranscriptSnapshot((previous) => {
      if (previous && sameTranscriptOwner(previous.owner, owner)) {
        if (previous.status === "loading") {
          return { ...previous, status: "unavailable" };
        }
        if (typeof response.is_working === "boolean" && previous.status === "ready") {
          return { ...previous, isWorking: response.is_working };
        }
        return previous;
      }
      return { owner: { ...owner }, turns: [], status: "unavailable" };
    });
    const prevMetaMatches = Boolean(
      sessionMetadataOwnerRef.current && sameTranscriptOwner(sessionMetadataOwnerRef.current, owner),
    );
    if (!prevMetaMatches) {
      setSessionQueue([]);
      setSessionQueueEpoch(undefined);
      setSessionQueueUnavailable(false);
      setUncertainPermissionFences([]);
      setUncertainPermissionFencesCount(0);
      setIsSessionBusy(false);
      setRawIsSessionWorking(undefined);
      setSessionContextUsage(null);
      setSessionQuotaUsage(null);
    }
    setSessionMetadataOwner({ ...owner });
    if (hasQueueUnavailable) {
      setSessionQueueUnavailable(true);
      setQueueObservation(null);
      setRawIsSessionWorking(undefined);
      return;
    }
    setSessionQueueUnavailable(false);
    setQueueObservation(
      Array.isArray(response.queue) && observedRoute
        ? { ...observedRoute, startedSeq: observationStartedSeq ?? allocateQueueTimelineSeq() }
        : null,
    );
    if (Array.isArray(response.queue)) setSessionQueue(response.queue as QueuedOperatorPrompt[]);
    if (typeof response.queue_epoch === "string") setSessionQueueEpoch(response.queue_epoch);
    if (typeof response.is_busy === "boolean") setIsSessionBusy(response.is_busy);
    if (typeof response.is_working === "boolean") setRawIsSessionWorking(response.is_working);
    if (hasFences) {
      const fences = parseUncertainPermissionFences(response.uncertain_permission_fences);
      setUncertainPermissionFences(fences);
      setUncertainPermissionFencesCount(
        extractUncertainPermissionFencesCount(response.uncertain_permission_fences_count, fences),
      );
    }
  }, [transcriptGuard, setSessionMetadataOwner, isTranscriptResetPending, queueRefreshPending]);

  const isTranscriptReadBlockedByDecommission = useCallback(
    (owner: TranscriptReadOwner, targetId: string): boolean => {
      const targetKey = targetId.trim().toLowerCase();
      const agentKey = owner.agentKey.trim().toLowerCase();
      const ownerSessionKey = (owner.sessionId ?? "").trim().toLowerCase();
      const hasLiveSession = sessionsRef.current.some((s) => {
        const sId = s.id.trim().toLowerCase();
        return (
          (ownerSessionKey.length > 0 && sId === ownerSessionKey) ||
          (targetKey.length > 0 && sId === targetKey)
        );
      });
      if (
        (targetKey.length > 0 && tornDownTargetsRef.current.has(targetKey)) ||
        (!hasLiveSession && agentKey.length > 0 && tornDownTargetsRef.current.has(agentKey))
      ) {
        return true;
      }
      const query = {
        personaKey: agentKey,
        sessionId: owner.sessionId,
        targetId,
      };
      if (isTargetPendingDecommission(decommissionReconcileRef.current, owner.authEpoch, query)) {
        return true;
      }
      if (
        !hasLiveSession &&
        isTargetRetiredDecommission(decommissionReconcileRef.current, owner.authEpoch, query)
      ) {
        return true;
      }
      return false;
    },
    [],
  );

  const passiveTranscriptReadRef = useRef<{ targetId: string; ticket: TranscriptReadTicket; promise: Promise<void> } | null>(null);
  const readSelectedTranscript = useCallback((targetId: string, passive = false): Promise<void> => {
    if (
      loggedOutRef.current ||
      isTranscriptResetPending(ownerRef.current) ||
      !mountedRef.current ||
      isTranscriptReadBlockedByDecommission(ownerRef.current, targetId)
    ) {
      return Promise.resolve();
    }
    const owner = { ...ownerRef.current };
    const routeAtRead = queueDiagnosticRouteRef.current;
    if (owner.sessionId && targetId !== owner.sessionId) return Promise.resolve();
    const eligible = passive && owner.sessionId !== null && targetId === owner.sessionId;
    const existing = passiveTranscriptReadRef.current;
    if (eligible && existing?.targetId === targetId && transcriptGuard.accepts(existing.ticket, owner)) return existing.promise;
    const ticket = transcriptGuard.begin(owner);
    const startedSeq = allocateQueueTimelineSeq();
    const accepts = () =>
      mountedRef.current &&
      !loggedOutRef.current &&
      !isTranscriptResetPending(owner) &&
      !isTranscriptReadBlockedByDecommission(owner, targetId) &&
      transcriptGuard.accepts(ticket, ownerRef.current);
    const read = async () => {
      try {
        const result: SessionTranscriptResponse = await apiClient.getSessionTranscript(targetId);
        if (!accepts()) return;
        if (!isObservedTranscriptTurns(result.turns)) throw new Error("Transcript observation unavailable");
        if (result.resolved_session_id && owner.sessionId && result.resolved_session_id !== owner.sessionId) {
          throw new Error("Transcript session changed");
        }
        const acpEval = evaluateAcpTranscriptResponse(
          acpTrackerRef.current,
          {
            sessionId: owner.sessionId,
            sessionProtocol: owner.sessionProtocol,
            acpSessionId: owner.acpSessionId,
            acpTranscriptEpoch: owner.acpTranscriptEpoch ?? undefined,
          },
          result,
        );
        if (!acpEval.accepted) return;
        let effectiveOwner = owner;
        if (owner.sessionId !== null && acpEval.isAcpResponse) {
          const nextProtocol: SessionProtocolKind = "acp_v1_stdio";
          const nextAcpSessionId = acpEval.acpSessionId ?? owner.acpSessionId ?? null;
          const nextAcpEpoch = acpEval.transcriptEpoch ?? owner.acpTranscriptEpoch ?? null;
          if (
            (owner.sessionProtocol ?? null) !== nextProtocol ||
            (owner.acpSessionId ?? null) !== nextAcpSessionId ||
            (owner.acpTranscriptEpoch ?? null) !== nextAcpEpoch
          ) {
            effectiveOwner = {
              ...owner,
              sessionProtocol: nextProtocol,
              acpSessionId: nextAcpSessionId,
              acpTranscriptEpoch: nextAcpEpoch,
            };
            ownerRef.current = effectiveOwner;
            transcriptGuard.invalidate();
          }
        }
        if (acpEval.isAcpResponse && acpEval.epochChanged) {
          optimisticPromptRef.current = optimisticPromptRef.current.filter(
            (item) => (item.agentKey ?? "").trim().toLowerCase() !== effectiveOwner.agentKey,
          );
        }
        const observedSessionId = typeof result.resolved_session_id === "string"
          ? result.resolved_session_id.trim() : undefined;
        if (effectiveOwner.sessionId === null && observedSessionId) {
          resolvedPersonaTranscriptRef.current = { owner: effectiveOwner, sessionId: observedSessionId };
        }
        const isWorking = transcriptShowsWork(result);
        if (acpEval.isAcpResponse) {
          backgroundTranscriptIdentitiesRef.current[effectiveOwner.agentKey] = {
            sessionId: acpEval.resolvedSessionId ?? effectiveOwner.sessionId,
            acpSessionId: acpEval.acpSessionId,
            transcriptEpoch: acpEval.transcriptEpoch,
          };
        } else {
          delete backgroundTranscriptIdentitiesRef.current[effectiveOwner.agentKey];
        }
        recordTranscript(effectiveOwner, result.turns);
        applyTranscriptTurns(effectiveOwner, result.turns, isWorking, {
          availability: acpEval.availability,
          truncated: acpEval.truncated,
          totalTurns: acpEval.totalTurns,
          preserveWorking: result.queue_unavailable === true && !isWorking,
        });
        const prevMetaMatches = Boolean(
          sessionMetadataOwnerRef.current && sameTranscriptOwner(sessionMetadataOwnerRef.current, effectiveOwner),
        );
        if (!prevMetaMatches) {
          setSessionQueue([]);
          setSessionQueueEpoch(undefined);
          setSessionQueueUnavailable(false);
          setUncertainPermissionFences([]);
          setUncertainPermissionFencesCount(0);
          setIsSessionBusy(false);
          setRawIsSessionWorking(undefined);
          setSessionContextUsage(null);
          setSessionQuotaUsage(null);
          recordAgentContextUsage(effectiveOwner.agentKey, null);
          recordAgentQuotaUsage(effectiveOwner.agentKey, null);
        } else {
          setRawIsSessionWorking(undefined);
        }
        setSessionMetadataOwner(effectiveOwner);
        recordAgentContextUsage(effectiveOwner.agentKey, result.context_usage);
        recordAgentQuotaUsage(effectiveOwner.agentKey, result.quota_usage);
        if (result.queue_unavailable !== true || isWorking) {
          recordAgentBusy(effectiveOwner.agentKey, isWorking);
        }
        if (!queueRefreshPending(effectiveOwner, observedSessionId)) {
          if (result.queue_unavailable === true) {
            setSessionQueueUnavailable(true);
            setQueueObservation(null);
          } else {
            setSessionQueueUnavailable(false);
            const sessionId = effectiveOwner.sessionId ?? observedSessionId ?? null;
            setQueueObservation(Array.isArray(result.queue) ? {
              sessionId,
              generation: routeAtRead?.sessionId === sessionId ? routeAtRead.generation : null,
              startedSeq,
            } : null);
            if (Array.isArray(result.queue)) setSessionQueue(result.queue);
            setSessionQueueEpoch(result.queue_epoch);
            if (typeof result.is_busy === "boolean") setIsSessionBusy(result.is_busy);
            if (typeof result.in_flight_unconfirmed === "boolean" || !prevMetaMatches) {
              setUnconfirmedBySession((previous) => ({
                ...previous,
                [targetId]: Boolean(result.in_flight_unconfirmed),
              }));
            }
            if (acpEval.isAcpResponse && sessionId) {
              const prevKnown = knownAcpSessionStatusRef.current[sessionId];
              knownAcpSessionStatusRef.current[sessionId] = {
                acpSessionId: acpEval.acpSessionId ?? effectiveOwner.acpSessionId ?? null,
                epoch: acpEval.transcriptEpoch ?? effectiveOwner.acpTranscriptEpoch ?? null,
                isBusy:
                  typeof result.is_busy === "boolean" ? result.is_busy : prevKnown?.isBusy,
                inFlightUnconfirmed:
                  typeof result.in_flight_unconfirmed === "boolean"
                    ? result.in_flight_unconfirmed
                    : false,
              };
            }
            const fences = parseUncertainPermissionFences(result.uncertain_permission_fences);
            const fenceCount = extractUncertainPermissionFencesCount(
              result.uncertain_permission_fences_count,
              fences,
            );
            if (
              result.uncertain_permission_fences !== undefined ||
              result.uncertain_permission_fences_count !== undefined
            ) {
              setUncertainPermissionFences(fences);
              setUncertainPermissionFencesCount(fenceCount);
            } else if (!prevMetaMatches) {
              setUncertainPermissionFences([]);
              setUncertainPermissionFencesCount(0);
            }
          }
        }
        setSessionContextUsage(result.context_usage ?? null);
        setSessionQuotaUsage(result.quota_usage ?? null);
      } catch (error) {
        if (!accepts()) return;
        let errEpochChanged = false;
        let effectiveOwner = owner;
        let isAcpError = owner.sessionProtocol === "acp_v1_stdio";
        if (error instanceof HubApiError && error.details?.code === "transcript_unavailable") {
          const errEval = evaluateAcpTranscriptError(
            acpTrackerRef.current,
            {
              sessionId: owner.sessionId,
              sessionProtocol: owner.sessionProtocol,
              acpSessionId: owner.acpSessionId,
              acpTranscriptEpoch: owner.acpTranscriptEpoch ?? undefined,
            },
            error.details,
          );
          if (!errEval.accepted) return;
          errEpochChanged = errEval.epochChanged;
          if (errEval.acpSessionId || errEval.transcriptEpoch) {
            isAcpError = true;
          }
          if (owner.sessionId !== null && (errEval.acpSessionId || errEval.transcriptEpoch)) {
            const nextProtocol: SessionProtocolKind = "acp_v1_stdio";
            const nextAcpSessionId = errEval.acpSessionId ?? owner.acpSessionId ?? null;
            const nextAcpEpoch = errEval.transcriptEpoch ?? owner.acpTranscriptEpoch ?? null;
            if (
              (owner.sessionProtocol ?? null) !== nextProtocol ||
              (owner.acpSessionId ?? null) !== nextAcpSessionId ||
              (owner.acpTranscriptEpoch ?? null) !== nextAcpEpoch
            ) {
              effectiveOwner = {
                ...owner,
                sessionProtocol: nextProtocol,
                acpSessionId: nextAcpSessionId,
                acpTranscriptEpoch: nextAcpEpoch,
              };
              ownerRef.current = effectiveOwner;
              transcriptGuard.invalidate();
            }
          }
          if (errEpochChanged) {
            optimisticPromptRef.current = optimisticPromptRef.current.filter(
              (item) => (item.agentKey ?? "").trim().toLowerCase() !== effectiveOwner.agentKey,
            );
          }
        }
        const isAcp503Working =
          isAcpError &&
          error instanceof HubApiError &&
          error.details?.code === "transcript_unavailable" &&
          error.details.queue_unavailable !== true &&
          typeof error.details.is_working === "boolean";
        const observed503Working = isAcp503Working
          ? (error.details!.is_working as boolean)
          : false;
        setQueueObservation(null);
        if (
          !(
            error instanceof HubApiError &&
            error.details?.code === "transcript_unavailable" &&
            error.details.queue_unavailable === true
          )
        ) {
          recordAgentBusy(effectiveOwner.agentKey, observed503Working);
        }
        const transient = isTransientTranscriptReadError(error);
        const nonRetainable =
          errEpochChanged ||
          isNonRetainableTranscriptUnavailableError(
            error,
            isAcpError,
          );
        const denied = error instanceof HubApiError && (error.status === 401 || error.status === 403);
        if (denied) {
          recordAgentContextUsage(effectiveOwner.agentKey, null);
          recordAgentQuotaUsage(effectiveOwner.agentKey, null);
        }
        const unavailableReason = extractTranscriptUnavailableReason(error);
        setTranscriptSnapshot((previous) => {
          const retain =
            transient &&
            !nonRetainable &&
            effectiveOwner.sessionId &&
            previous &&
            sameTranscriptOwner(previous.owner, effectiveOwner) &&
            (previous.status === "ready" || previous.status === "stale");
          return {
            owner: effectiveOwner,
            turns: retain ? previous.turns : [],
            status: retain ? "stale" : denied ? "denied" : "unavailable",
            availability: retain ? previous.availability : null,
            truncated: retain ? previous.truncated : false,
            totalTurns: retain ? previous.totalTurns : null,
            unavailableReason: retain ? null : unavailableReason,
          };
        });
        if (error instanceof HubApiError && error.details?.code === "transcript_unavailable" && !queueRefreshPending(effectiveOwner)) {
          adoptPromptMetadata(error.details, effectiveOwner, routeAtRead, startedSeq);
          setRawIsSessionWorking(isAcp503Working ? observed503Working : undefined);
          const unconfirmed = error.details.in_flight_unconfirmed;
          if (error.details.queue_unavailable !== true && typeof unconfirmed === "boolean") {
            setUnconfirmedBySession((previous) => ({ ...previous, [targetId]: unconfirmed }));
          }
        } else {
          setRawIsSessionWorking(undefined);
        }
        if (error instanceof HubApiError && error.status === 401) {
          confirmedAuthEpochRef.current = null;
          setAuthority(null); setAuthRequired(true); setPairingOpen(true);
        }
      }
    };
    if (!eligible) return read();
    const entry = { targetId, ticket, promise: Promise.resolve() };
    entry.promise = read().finally(() => {
      if (passiveTranscriptReadRef.current === entry) passiveTranscriptReadRef.current = null;
    });
    passiveTranscriptReadRef.current = entry;
    return entry.promise;
  }, [apiClient, transcriptGuard, applyTranscriptTurns, recordTranscript, recordAgentBusy, recordAgentContextUsage, recordAgentQuotaUsage, isTranscriptResetPending, isTranscriptReadBlockedByDecommission, setSessionMetadataOwner, adoptPromptMetadata, queueRefreshPending]);

  const [worktrees, setWorktrees] = useState<WorktreeSummary[]>([]);
  const [selectedWorktreeId, setSelectedWorktreeId] = useState<string | null>(null);
  const [worktreeDiff, setWorktreeDiff] = useState<WorktreeDiff | null>(null);
  const [prs, setPrs] = useState<PullRequestItem[]>([]);

  const [workflows, setWorkflows] = useState<WorkflowDef[]>([]);
  const [workflowRuns, setWorkflowRuns] = useState<WorkflowRun[]>([]);
  const [architecture, setArchitecture] = useState<ArchitectureResponse | null>(null);
  const [stats, setStats] = useState<HubStatsResponse | null>(null);

  const [loading, setLoading] = useState<boolean>(false);

  // ChatPane always stays on the primary canvas; system consoles open in the Left Panel;
  // agent/project secondary tabs ("mail" | "artifacts" | "git" | "board") open in the Right Panel.
  const handleSelectTab = (tab: CockpitTab) => {
    if (deviceLayoutRef.current === "phone") {
      navigatePhone(tab);
      void refreshSessionsAndTranscriptRef.current();
      return;
    }
    if (tab === "terminal" || tab === "hub" || tab === "gate" || tab === "state") {
      setLeftPanelTab(tab);
      setDesktopSidebarCollapsed(false);
      setMobileRosterOpen(true);
      if (
        typeof window !== "undefined" &&
        window.innerWidth < THREE_PANEL_MIN_VIEWPORT_PX
      ) {
        setSplitView(false);
      }
      setActiveTab(tab);
      void refreshSessionsAndTranscriptRef.current();
      return;
    }
    if (tab === "chat") {
      setSplitView(false);
      setActiveTab("chat");
      void refreshSessionsAndTranscriptRef.current();
      return;
    }
    if (splitView && secondaryTab === tab) {
      setSplitView(false);
      setActiveTab(
        leftPanelTab === "roster"
          ? "chat"
          : leftPanelTab === "watch"
            ? "state"
            : leftPanelTab === "triage"
              ? "hub"
              : leftPanelTab,
      );
    } else {
      setSecondaryTab(tab);
      setActiveTab(tab);
      setSplitView(true);
      if (
        typeof window !== "undefined" &&
        window.innerWidth < THREE_PANEL_MIN_VIEWPORT_PX
      ) {
        setDesktopSidebarCollapsed(true);
      }
      setMobileRosterOpen(false);
    }
    void refreshSessionsAndTranscriptRef.current();
  };

  const handleSelectLeftPanelTab = useCallback(
    (tab: LeftPanelTab) => {
      if (deviceLayoutRef.current === "phone") {
        navigatePhone(tab);
        return;
      }
      setLeftPanelTab(tab);
      if (tab === "roster") {
        setActiveTab((prev) =>
          prev === "terminal" || prev === "hub" || prev === "gate" || prev === "state"
            ? splitView
              ? secondaryTab
              : "chat"
            : prev,
        );
      } else if (tab === "watch") {
        setActiveTab("state");
      } else if (tab === "triage") {
        setActiveTab("hub");
      } else {
        setActiveTab(tab);
      }
    },
    [splitView, secondaryTab, navigatePhone],
  );

  const snapshotSequenceRef = useRef(0);
  const rosterSnapshotRef = useRef({ agents: 0, liveness: 0 });
  const wireSnapshotRef = useRef(0);
  const applyRosterSnapshot = useCallback((sequence: number, agentsRes: AgentsResponse | null, livenessRes: LivenessResponse | null) => {
    if (sequence < rosterInvalidationSeqRef.current) return;
    if (livenessRes?.liveness && sequence >= rosterSnapshotRef.current.liveness) {
      rosterSnapshotRef.current.liveness = sequence;
      setLiveness(livenessRes.liveness);
    }
    if (!agentsRes || sequence < rosterSnapshotRef.current.agents) return;
    rosterSnapshotRef.current.agents = sequence;
    if (Array.isArray(agentsRes.areas)) setAreas(agentsRes.areas);
    if (Array.isArray(agentsRes.agents)) setAgents(agentsRes.agents);
    if (Array.isArray(agentsRes.routes)) {
      setRoutes((previous) =>
        preserveNonRetiredSessionSummaries(
          acpTrackerRef.current,
          previous,
          agentsRes.routes,
        ),
      );
      return agentsRes.routes;
    }
  }, []);
  const applyWireSnapshot = useCallback((sequence: number, messages: WireInboxItem[] | undefined) => {
    if (sequence < wireSnapshotRef.current || !messages) return;
    wireSnapshotRef.current = sequence;
    setWireMessages(messages);
  }, []);

  const rosterRefreshInFlightRef = useRef<number | null>(null);
  const refreshRosterAndLiveness = useCallback(async (deduplicate = true) => {
    const authEpoch = ownerRef.current.authEpoch;
    if (!ownsSnapshot(authEpoch) || (deduplicate && rosterRefreshInFlightRef.current === authEpoch)) return;
    if (deduplicate) rosterRefreshInFlightRef.current = authEpoch;
    const sequence = ++snapshotSequenceRef.current;
    try {
      const [agentsRes, livenessRes] = await Promise.all([
        apiClient.getAgents().catch(() => null),
        apiClient.getAgentsLiveness().catch(() => null),
      ]);
      if (ownsSnapshot(authEpoch)) return applyRosterSnapshot(sequence, agentsRes, livenessRes);
    } finally {
      if (deduplicate && rosterRefreshInFlightRef.current === authEpoch) rosterRefreshInFlightRef.current = null;
    }
  }, [apiClient, ownsSnapshot, applyRosterSnapshot]);

  const refreshWireSnapshot = useCallback(async () => {
    const authEpoch = ownerRef.current.authEpoch;
    if (!ownsSnapshot(authEpoch)) return;
    const sequence = ++snapshotSequenceRef.current;
    const wireRes = await apiClient.getWireMessages().catch(() => null);
    if (ownsSnapshot(authEpoch)) applyWireSnapshot(sequence, wireRes?.messages);
  }, [apiClient, ownsSnapshot, applyWireSnapshot]);

  const refreshWireAndRoster = useCallback(async () => {
    await Promise.all([refreshRosterAndLiveness(false), refreshWireSnapshot()]);
  }, [refreshRosterAndLiveness, refreshWireSnapshot]);

  // A changed session stamp refreshes history. Codex activity and live ACP
  // transcripts can also advance while session metadata stays unchanged.
  const scanBackgroundTranscripts = useCallback(
    async (list: DiscoveredSessionSummary[], activityOnly = false) => {
      // Read through the ref so this callback stays referentially stable;
      // see the WebSocket effect, which depends on it.
      const selectedKey = (ownerRef.current.agentKey || selectedAgentNameRef.current)
        .trim()
        .toLowerCase();
      const scannedPersonas = new Set<string>();
      for (const session of list) {
        const persona = (session.persona ?? "").trim().toLowerCase();
        if (!persona || persona === selectedKey || scannedPersonas.has(persona)) {
          continue;
        }
        const decommQuery = { personaKey: persona, sessionId: session.id };
        if (
          isTargetPendingDecommission(
            decommissionReconcileRef.current,
            ownerRef.current.authEpoch,
            decommQuery,
          ) ||
          (activityOnly &&
            isTargetRetiredDecommission(
              decommissionReconcileRef.current,
              ownerRef.current.authEpoch,
              decommQuery,
            ))
        ) {
          scannedPersonas.add(persona);
          continue;
        }
        const isAcpRow = session.session_protocol === "acp_v1_stdio";
        // Roster polls can recheck activity only for an already-proven session ID.
        // Check this BEFORE mutating per-persona incarnation trackers so an earlier
        // alternate route in `/api/v1/agents` cannot perturb the proven route's state.
        if (activityOnly && backgroundOwnersRef.current[persona]?.sessionId !== session.id) {
          continue;
        }
        const trackedBgState = acpTrackerRef.current.sessions.get(session.id);
        const incarnationObs = isAcpRow || trackedBgState !== undefined
          ? observeSessionIncarnation(acpTrackerRef.current, {
              sessionId: session.id,
              sessionProtocol: session.session_protocol ?? null,
              acpSessionId: session.acp_session_id ?? null,
              acpTranscriptEpoch: session.acp_transcript_epoch,
            })
          : {
              changed: false,
              replaced: false,
              rejected: false,
              effectiveProtocol: session.session_protocol ?? null,
              effectiveAcpSessionId: session.acp_session_id ?? null,
              effectiveEpoch: null,
            };
        if (incarnationObs.rejected) {
          scannedPersonas.add(persona);
          continue;
        }
        if (incarnationObs.replaced) {
          clearUnconfirmedForSession(session.id);
        }
        const effectiveProtocol = incarnationObs.effectiveProtocol;
        const effectiveAcpSessionId = incarnationObs.effectiveAcpSessionId;
        const effectiveEpoch = incarnationObs.effectiveEpoch;
        const isAcp = effectiveProtocol === "acp_v1_stdio";
        const isAcpQueueUnavailable = isAcp && session.queue_unavailable === true;
        if (isAcp && !isAcpQueueUnavailable && typeof session.is_working === "boolean") {
          recordAgentBusy(persona, session.is_working);
        }
        const stamp = isAcp
          ? `${session.id}:${effectiveProtocol ?? ""}:${effectiveAcpSessionId ?? ""}:${session.acp_generation ?? ""}:${effectiveEpoch ?? ""}:${session.updated_at ?? ""}`
          : `${session.id}:${session.updated_at ?? ""}`;
        const stampChanged = backgroundStampRef.current[persona] !== stamp || incarnationObs.changed;
        // Roster polls cannot promote a changed stamp or replacement.
        if (activityOnly && stampChanged) {
          continue;
        }
        const prevAcpActivity = backgroundAcpActivityRef.current[persona];
        const acpActivityChanged =
          isAcp &&
          !isAcpQueueUnavailable &&
          prevAcpActivity !== undefined &&
          (prevAcpActivity.isBusy !== session.is_busy ||
            prevAcpActivity.isWorking !== session.is_working);
        if (isAcp && !isAcpQueueUnavailable) {
          backgroundAcpActivityRef.current[persona] = {
            isBusy: session.is_busy,
            isWorking: session.is_working,
          };
        }
        const isStoppedAcp =
          isAcp &&
          effectiveEpoch === null &&
          session.acp_transcript_epoch === null &&
          session.status !== "active";
        if (isStoppedAcp) {
          scannedPersonas.add(persona);
          backgroundStampRef.current[persona] = stamp;
          if (!isAcpQueueUnavailable) {
            recordAgentBusy(persona, false);
          }
          continue;
        }
        const tracksPeriodicPoll = session.adapter === CODEX_ADAPTER || isAcp;
        scannedPersonas.add(persona);
        if (!stampChanged && !acpActivityChanged && (!tracksPeriodicPoll || document.hidden)) continue;

        const viewOwner = { ...ownerRef.current };
        const bgOwner: TranscriptReadOwner = {
          ...viewOwner,
          agentKey: persona,
          sessionId: session.id,
          sessionProtocol: effectiveProtocol,
          acpSessionId: effectiveAcpSessionId,
          acpTranscriptEpoch: effectiveEpoch,
        };
        if (isTranscriptResetPending(bgOwner)) continue;

        const previousRead = backgroundActivityReadsRef.current[persona];
        const startedAt = Date.now();
        const effectiveBgBusy = isAcpQueueUnavailable
          ? Boolean(prevAcpActivity?.isBusy || prevAcpActivity?.isWorking)
          : Boolean(session.is_busy || session.is_working);
        const pollCadenceMs =
          isAcp && effectiveBgBusy
            ? BACKGROUND_ACP_ACTIVE_POLL_MS
            : ROSTER_POLL_INTERVAL_MS;
        if (tracksPeriodicPoll && previousRead && sameTranscriptTarget(previousRead.owner, bgOwner)) {
          // A cached-stamp recheck must not supersede a pending history refresh.
          if (previousRead.pending && sameTranscriptOwner(previousRead.owner, bgOwner) &&
            (!stampChanged || previousRead.stamp === stamp) && !acpActivityChanged) continue;
          if (!stampChanged && !acpActivityChanged && startedAt - previousRead.startedAt < pollCadenceMs) continue;
        }
        const activityRead = tracksPeriodicPoll ? { stamp, owner: bgOwner, startedAt, pending: true } : null;
        if (activityRead) backgroundActivityReadsRef.current[persona] = activityRead;

        backgroundOwnersRef.current[persona] = bgOwner;
        const ticket = transcriptGuard.begin(bgOwner);
        const bgRes = await apiClient.getSessionTranscript(session.id).catch(() => null);
        if (activityRead) activityRead.pending = false;
        if (!mountedRef.current || loggedOutRef.current || !sameTranscriptOwner(viewOwner, ownerRef.current)) return;
        const currentBgOwner = backgroundOwnersRef.current[persona];
        if (
          isTranscriptResetPending(bgOwner) ||
          !currentBgOwner ||
          !transcriptGuard.accepts(ticket, currentBgOwner) ||
          isTargetPendingOrRetiredDecommission(
            decommissionReconcileRef.current,
            viewOwner.authEpoch,
            { personaKey: persona, sessionId: session.id },
          )
        ) {
          continue;
        }
        if (bgRes && isObservedTranscriptTurns(bgRes.turns) && (!bgRes.resolved_session_id || bgRes.resolved_session_id === session.id)) {
          const bgEval = evaluateAcpTranscriptResponse(
            acpTrackerRef.current,
            {
              sessionId: session.id,
              sessionProtocol: effectiveProtocol,
              acpSessionId: effectiveAcpSessionId,
              acpTranscriptEpoch: effectiveEpoch ?? undefined,
            },
            bgRes,
          );
          if (!bgEval.accepted) continue;
          const bgShowsWork = transcriptShowsWork(bgRes);
          if (bgRes.queue_unavailable !== true || bgShowsWork) {
            recordAgentBusy(persona, bgShowsWork);
          }
          if (!stampChanged && !isAcp) continue;
          if (bgRes.turns) {
            const finalBgOwner: TranscriptReadOwner =
              bgEval.isAcpResponse && (bgEval.transcriptEpoch || bgEval.acpSessionId)
                ? {
                    ...bgOwner,
                    sessionProtocol: "acp_v1_stdio",
                    acpSessionId: bgEval.acpSessionId ?? bgOwner.acpSessionId ?? null,
                    acpTranscriptEpoch: bgEval.transcriptEpoch ?? bgOwner.acpTranscriptEpoch ?? null,
                  }
                : bgOwner;
            backgroundOwnersRef.current[persona] = finalBgOwner;
            if (bgEval.isAcpResponse) {
              backgroundTranscriptIdentitiesRef.current[persona] = {
                sessionId: bgEval.resolvedSessionId ?? session.id,
                acpSessionId: bgEval.acpSessionId,
                transcriptEpoch: bgEval.transcriptEpoch,
              };
            } else {
              delete backgroundTranscriptIdentitiesRef.current[persona];
            }
            const effectiveStamp =
              isAcp && bgEval.isAcpResponse && bgEval.transcriptEpoch && bgEval.transcriptEpoch !== effectiveEpoch
                ? `${session.id}:${effectiveProtocol ?? ""}:${bgEval.acpSessionId ?? effectiveAcpSessionId ?? ""}:${session.acp_generation ?? ""}:${bgEval.transcriptEpoch}:${session.updated_at ?? ""}`
                : stamp;
            backgroundStampRef.current[persona] = effectiveStamp;
            recordTranscript(finalBgOwner, bgRes.turns);
          }
          if (bgRes.context_usage !== undefined) {
            recordAgentContextUsage(persona, bgRes.context_usage);
          }
          if (bgRes.quota_usage !== undefined) {
            recordAgentQuotaUsage(persona, bgRes.quota_usage);
          }
        } else if (!isAcpQueueUnavailable) {
          recordAgentBusy(persona, false);
        }
      }
    },
    [apiClient, recordTranscript, recordAgentBusy, recordAgentContextUsage, recordAgentQuotaUsage, isTranscriptResetPending, clearUnconfirmedForSession],
  );

  // A refresh requested while one is in flight is coalesced into a single
  // trailing run instead of being dropped (a dropped post-send or post-switch
  // refresh leaves the transcript stale until the next poll tick).
  const refreshSessionsAndTranscriptRef = useRef<
    (sessionOverride?: string | null, force?: boolean) => Promise<void>
  >(async () => {});

  const captureDecommissionPriorState = useCallback(
    (personaKey: string, rawSessionId: string | null) => {
      const normPersona = personaKey.trim().toLowerCase();
      const trimmedSessionId = rawSessionId && rawSessionId.trim() ? rawSessionId.trim() : null;
      const normSessionId = trimmedSessionId ? trimmedSessionId.toLowerCase() : "";
      const sameId = (a: string | null | undefined, b: string | null | undefined): boolean =>
        Boolean(a && b && a.trim().toLowerCase() === b.trim().toLowerCase());
      const trimOrNullLocal = (value: string | null | undefined): string | null => {
        if (typeof value !== "string") return null;
        const trimmed = value.trim();
        return trimmed.length > 0 ? trimmed : null;
      };
      const currentOwner = ownerRef.current;
      const matchedByIdInSessions = normSessionId
        ? sessionsRef.current.find((s) => s.id.trim().toLowerCase() === normSessionId) ?? null
        : null;
      const matchedByPersonaInSessions = normPersona
        ? sessionsRef.current.find(
            (s) => (s.persona ?? "").trim().toLowerCase() === normPersona,
          ) ?? null
        : null;
      // Only fall back to persona lookup in sessions when no concrete session_id was supplied.
      const matchedInSessions =
        matchedByIdInSessions ?? (!trimmedSessionId ? matchedByPersonaInSessions : null);

      const fallbackPersonaFromOwners = trimmedSessionId
        ? (sameId(currentOwner.sessionId, trimmedSessionId) ? currentOwner.agentKey : "") ||
          Object.values(cachedTranscriptOwnersRef.current).find(
            (o) => sameId(o.sessionId, trimmedSessionId) && o.agentKey,
          )?.agentKey ||
          Object.values(backgroundOwnersRef.current).find(
            (o) => sameId(o.sessionId, trimmedSessionId) && o.agentKey,
          )?.agentKey ||
          ""
        : "";
      const resolvedPersona =
        normPersona ||
        (matchedInSessions?.persona ?? "").trim().toLowerCase() ||
        fallbackPersonaFromOwners.trim().toLowerCase();

      const cachedOwner = resolvedPersona
        ? cachedTranscriptOwnersRef.current[resolvedPersona]
        : undefined;
      const bgOwner = resolvedPersona
        ? backgroundOwnersRef.current[resolvedPersona]
        : undefined;
      const ownerMatchesPersona =
        resolvedPersona.length > 0 && currentOwner.agentKey === resolvedPersona;
      const ownerMatchesSession =
        trimmedSessionId !== null && sameId(currentOwner.sessionId, trimmedSessionId);

      // Prefer explicit `trimmedSessionId` over `currentOwner.sessionId` when both are non-empty and differ.
      const resolvedSessionId =
        trimmedSessionId ??
        (ownerMatchesPersona ? currentOwner.sessionId : null) ??
        matchedInSessions?.id ??
        cachedOwner?.sessionId ??
        bgOwner?.sessionId ??
        null;

      const sessionIdCompatible = (candidateSessionId: string | null | undefined): boolean =>
        !resolvedSessionId || !candidateSessionId || sameId(candidateSessionId, resolvedSessionId);

      const ownerIncarnationMatches =
        (ownerMatchesSession || ownerMatchesPersona) &&
        sessionIdCompatible(currentOwner.sessionId);
      const cachedIncarnationMatches = Boolean(
        cachedOwner && sessionIdCompatible(cachedOwner.sessionId),
      );
      const bgIncarnationMatches = Boolean(
        bgOwner && sessionIdCompatible(bgOwner.sessionId),
      );
      const matchedSessionIncarnation =
        matchedInSessions && sessionIdCompatible(matchedInSessions.id)
          ? matchedInSessions
          : null;

      const tracked = resolvedSessionId
        ? acpTrackerRef.current.sessions.get(resolvedSessionId) ??
          Array.from(acpTrackerRef.current.sessions.values()).find((s) =>
            sameId(s.sessionId, resolvedSessionId),
          )
        : undefined;

      type IncarnationSource = {
        protocol: SessionProtocolKind | null;
        acpSessionId: string | null;
        epoch: string | null;
      };
      const candidateSources: Array<IncarnationSource | null> = [
        matchedSessionIncarnation
          ? {
              protocol: matchedSessionIncarnation.session_protocol ?? null,
              acpSessionId: trimOrNullLocal(matchedSessionIncarnation.acp_session_id),
              epoch: trimOrNullLocal(matchedSessionIncarnation.acp_transcript_epoch),
            }
          : null,
        ownerIncarnationMatches
          ? {
              protocol: currentOwner.sessionProtocol ?? null,
              acpSessionId: trimOrNullLocal(currentOwner.acpSessionId),
              epoch: trimOrNullLocal(currentOwner.acpTranscriptEpoch),
            }
          : null,
        tracked
          ? {
              protocol: tracked.sessionProtocol ?? null,
              acpSessionId: trimOrNullLocal(tracked.acpSessionId),
              epoch: trimOrNullLocal(tracked.currentEpoch),
            }
          : null,
        cachedIncarnationMatches && cachedOwner
          ? {
              protocol: cachedOwner.sessionProtocol ?? null,
              acpSessionId: trimOrNullLocal(cachedOwner.acpSessionId),
              epoch: trimOrNullLocal(cachedOwner.acpTranscriptEpoch),
            }
          : null,
        bgIncarnationMatches && bgOwner
          ? {
              protocol: bgOwner.sessionProtocol ?? null,
              acpSessionId: trimOrNullLocal(bgOwner.acpSessionId),
              epoch: trimOrNullLocal(bgOwner.acpTranscriptEpoch),
            }
          : null,
      ];

      let sessionProtocol: SessionProtocolKind | null = null;
      let acpSessionId: string | null = null;
      let acpTranscriptEpoch: string | null = null;
      const forbidEpochFallback = matchedSessionIncarnation?.acp_transcript_epoch === null;

      for (const source of candidateSources) {
        if (!source) continue;
        const srcProtocol = source.protocol;
        const srcAcpId = source.acpSessionId;
        const srcEpoch = source.epoch;
        if (sessionProtocol !== null && srcProtocol !== null && srcProtocol !== sessionProtocol) {
          continue;
        }
        if ((acpSessionId !== null || acpTranscriptEpoch !== null) && srcProtocol === "native") {
          continue;
        }
        if (acpSessionId !== null && srcAcpId !== null && srcAcpId !== acpSessionId) {
          continue;
        }
        if (srcProtocol === "native") {
          sessionProtocol = "native";
          acpSessionId = null;
          acpTranscriptEpoch = null;
          break;
        }
        if (sessionProtocol === null && srcProtocol !== null) {
          sessionProtocol = srcProtocol;
        }
        if (acpSessionId === null && srcAcpId !== null) {
          acpSessionId = srcAcpId;
        }
        if (!forbidEpochFallback && acpTranscriptEpoch === null && srcEpoch !== null) {
          acpTranscriptEpoch = srcEpoch;
        }
      }

      if (sessionProtocol === "native") {
        acpSessionId = null;
        acpTranscriptEpoch = null;
      }
      const acpGeneration =
        sessionProtocol === "native"
          ? null
          : typeof matchedSessionIncarnation?.acp_generation === "number" &&
              Number.isFinite(matchedSessionIncarnation.acp_generation)
            ? matchedSessionIncarnation.acp_generation
            : null;
      const hostedHydrationGeneration =
        matchedSessionIncarnation?.hosted_launch?.hydration_generation?.trim() || null;

      const captured: CapturedSessionIdentity = {
        personaKey: resolvedPersona,
        sessionId: resolvedSessionId,
        sessionProtocol,
        acpSessionId,
        acpTranscriptEpoch,
        acpGeneration,
        hostedHydrationGeneration,
      };
      const capturedOwner: TranscriptReadOwner | null =
        resolvedPersona || resolvedSessionId
          ? {
              authEpoch: currentOwner.authEpoch,
              selectionEpoch: ownerIncarnationMatches ? currentOwner.selectionEpoch : 0,
              agentKey: resolvedPersona,
              sessionId: resolvedSessionId,
              resetEpoch: ownerIncarnationMatches ? currentOwner.resetEpoch : 0,
              sessionProtocol,
              acpSessionId,
              acpTranscriptEpoch,
            }
          : null;
      return { captured, capturedOwner };
    },
    [],
  );

  const refreshHostedSessions = useCallback(async () => {
    const authEpoch = ownerRef.current.authEpoch;
    const refreshId = ++hostedRefreshRef.current.requested;
    try {
      const hostedRes = await apiClient.getHostedSessions?.();
      if (
        !mountedRef.current || loggedOutRef.current || !hostedRes?.sessions ||
        authEpoch !== ownerRef.current.authEpoch || refreshId < hostedRefreshRef.current.applied
      ) {
        return;
      }
      hostedRefreshRef.current.applied = refreshId;
      const attention: Record<string, HostedRecoveryAttentionTarget> = Object.create(null);
      for (const session of hostedRes.sessions) {
        const key = session.persona?.trim().toLowerCase();
        const phase = session.recovery_attention;
        const sessionId = session.session_id;
        if (!key || !sessionId || (phase !== "recovery" && phase !== "exhausted")) continue;
        const updatedAtMs = session.updated_at_ms ?? 0;
        const existing = attention[key];
        if (!existing ||
            (phase === "exhausted" && existing.phase === "recovery") ||
            (phase === existing.phase && updatedAtMs > existing.updatedAtMs)) {
          attention[key] = { sessionId, phase, updatedAtMs };
        }
      }
      setRecoveryAttentionByAgent(attention);
      setRecoveryEvidenceTarget((target) =>
        target && attention[target.agentKey]?.sessionId === target.sessionId ? target : null,
      );
      setHostedSessionsByAgent(
        selectPreferredHostedSessions(
          hostedRes.sessions,
          tornDownTargetsRef.current,
        ),
      );
      setHostedVersionRecords(
        visibleHostedSessions(hostedRes.sessions, tornDownTargetsRef.current)
          .filter((session) => session.hosted !== false),
      );
    } catch {
      // Ignore hosted-sessions fetch errors
    }
  }, [apiClient]);

  const clearLocalTornDownForTarget = useCallback(
    (personaKey?: string | null, sessionId?: string | null): boolean => {
      const pKey = (personaKey ?? "").trim().toLowerCase();
      const sKey = (sessionId ?? "").trim().toLowerCase();
      let removed = false;
      for (const [entryKey, entry] of Array.from(tornDownEntriesRef.current.entries())) {
        const matchesEntry =
          (pKey.length > 0 && entry.personaKey === pKey) ||
          (sKey.length > 0 && entry.sessionIdLower === sKey);
        if (matchesEntry) {
          tornDownEntriesRef.current.delete(entryKey);
          if (entry.sessionIdLower) {
            tornDownTargetsRef.current.delete(entry.sessionIdLower);
            tornDownIncarnationsRef.current.delete(entry.sessionIdLower);
          }
          if (entry.personaKey) {
            tornDownTargetsRef.current.delete(entry.personaKey);
            tornDownIncarnationsRef.current.delete(entry.personaKey);
          }
          removed = true;
        }
      }
      if (pKey && tornDownTargetsRef.current.delete(pKey)) removed = true;
      if (pKey) tornDownIncarnationsRef.current.delete(pKey);
      if (sKey && tornDownTargetsRef.current.delete(sKey)) removed = true;
      if (sKey) tornDownIncarnationsRef.current.delete(sKey);
      return removed;
    },
    [],
  );

  const filterAndReconcileTornDownSessions = useCallback(
    (
      rawSessions: readonly DiscoveredSessionSummary[],
      refreshSeq: number,
      isAuthoritative: boolean,
    ): { list: DiscoveredSessionSummary[]; tornDownCleared: boolean } => {
      let tornDownCleared = false;
      if (isAuthoritative && tornDownEntriesRef.current.size > 0) {
        for (const [entryKey, entry] of Array.from(tornDownEntriesRef.current.entries())) {
          const hasReplacement = rawSessions.some((s) =>
            isReplacementForCaptured(s, entry.captured),
          );
          const hasSameIncarnation = rawSessions.some((s) => {
            const sId = s.id.trim().toLowerCase();
            const sPersona = (s.persona ?? "").trim().toLowerCase();
            const matchesSlot =
              (entry.sessionIdLower !== null && sId === entry.sessionIdLower) ||
              (entry.personaKey.length > 0 && sPersona === entry.personaKey);
            return matchesSlot && isSameIncarnationAsCaptured(s, entry.captured);
          });
          const confirmedAbsent =
            refreshSeq >= entry.minSessionsSeq && !hasSameIncarnation && !hasReplacement;
          if (hasReplacement || confirmedAbsent) {
            tornDownEntriesRef.current.delete(entryKey);
            if (entry.sessionIdLower) {
              tornDownTargetsRef.current.delete(entry.sessionIdLower);
              tornDownIncarnationsRef.current.delete(entry.sessionIdLower);
            }
            if (entry.personaKey) {
              tornDownTargetsRef.current.delete(entry.personaKey);
              tornDownIncarnationsRef.current.delete(entry.personaKey);
            }
            tornDownCleared = true;
          }
        }
      }
      const list = rawSessions.filter((session) => {
        const lowerId = session.id.trim().toLowerCase();
        const personaLower = (session.persona ?? "").trim().toLowerCase();
        const blockedById = tornDownTargetsRef.current.has(lowerId);
        const blockedByPersona =
          personaLower.length > 0 && tornDownTargetsRef.current.has(personaLower);
        if (!blockedById && !blockedByPersona) return true;
        const tornIncarnation =
          tornDownIncarnationsRef.current.get(lowerId) ??
          (personaLower ? tornDownIncarnationsRef.current.get(personaLower) : undefined);
        if (tornIncarnation && isReplacementForCaptured(session, tornIncarnation)) {
          if (clearLocalTornDownForTarget(personaLower, lowerId)) {
            tornDownCleared = true;
          }
          return true;
        }
        return false;
      });
      return { list, tornDownCleared };
    },
    [clearLocalTornDownForTarget],
  );

  const applyReconciledSessionsSnapshot = useCallback(
    (authEpoch: number, refreshSeq: number, list: DiscoveredSessionSummary[]) => {
      let rosterNeedsRefresh = false;
      let hostedNeedsRefresh = false;
      sessionsAppliedSeqRef.current = refreshSeq;
      const reconciliation = reconcileSessionsSnapshot(decommissionReconcileRef.current, {
        authEpoch,
        refreshSeq,
        sessions: list,
      });
      if (reconciliation.changed) {
        setDecommissionReconcileVersion((prev) => prev + 1);
      }
      if (reconciliation.unretiredSessions.length > 0) {
        for (const unretired of reconciliation.unretiredSessions) {
          const pKey = (unretired.persona ?? "").trim().toLowerCase();
          if (pKey) {
            slotRecreatedSeqRef.current[pKey] = ++sessionsRefreshSeqRef.current;
          }
        }
        rosterNeedsRefresh = true;
      }
      for (const action of reconciliation.actions) {
        if (action.kind === "confirmed_gone") {
          const { entry } = action;
          if (entry.capturedOwner) {
            discardTranscriptTargetRef.current(entry.capturedOwner, true);
          }
          const targetSessionId = entry.captured.sessionId ?? entry.sessionId;
          const targetSessionLower = (targetSessionId ?? "").trim().toLowerCase();
          if (targetSessionId) {
            clearUnconfirmedForSession(targetSessionId);
            if (
              selectedSessionIdRef.current &&
              selectedSessionIdRef.current.trim().toLowerCase() === targetSessionLower
            ) {
              selectedSessionIdRef.current = null;
              setSelectedSessionId(null);
            }
          }
          if (entry.personaKey) {
            const pKey = entry.personaKey;
            invalidateHostedVersions(pKey, targetSessionId);
            setSpunUpByAgent((prev) => {
              const existing = prev[pKey];
              if (!existing) return prev;
              if (
                targetSessionLower &&
                existing.sessionId &&
                existing.sessionId.trim().toLowerCase() !== targetSessionLower
              ) {
                return prev;
              }
              const next = { ...prev };
              delete next[pKey];
              return next;
            });
            setHostedSessionsByAgent((prev) => {
              const existing = prev[pKey];
              if (!existing) return prev;
              if (
                targetSessionLower &&
                existing.session_id &&
                existing.session_id.trim().toLowerCase() !== targetSessionLower
              ) {
                return prev;
              }
              const next = { ...prev };
              delete next[pKey];
              return next;
            });
          }
          rosterNeedsRefresh = true;
        } else if (action.kind === "confirmed_replaced") {
          const { entry, replacement } = action;
          if (entry.capturedOwner) {
            discardTranscriptTargetRef.current(entry.capturedOwner, true);
          }
          if (clearLocalTornDownForTarget(entry.personaKey, replacement.id)) {
            hostedNeedsRefresh = true;
          }
          const replacedPersonaKey =
            entry.personaKey || (replacement.persona ?? "").trim().toLowerCase();
          if (replacedPersonaKey) {
            slotRecreatedSeqRef.current[replacedPersonaKey] = ++sessionsRefreshSeqRef.current;
          }
          if (entry.personaKey) {
            const pKey = entry.personaKey;
            const priorSessionLower = (
              entry.captured.sessionId ?? entry.sessionId ?? ""
            ).trim().toLowerCase();
            invalidateHostedVersions(pKey, entry.captured.sessionId, entry.sessionId);
            hostedNeedsRefresh = true;
            setSpunUpByAgent((prev) => {
              const existing = prev[pKey];
              if (!existing) return prev;
              if (
                typeof existing.updatedAtSeq === "number" &&
                existing.updatedAtSeq >= entry.initialSeq
              ) {
                return prev;
              }
              if (
                priorSessionLower &&
                existing.sessionId &&
                existing.sessionId.trim().toLowerCase() !== priorSessionLower
              ) {
                return prev;
              }
              const next = { ...prev };
              delete next[pKey];
              return next;
            });
          }
          rosterNeedsRefresh = true;
        }
      }
      setSessions((previous) =>
        preserveNonRetiredSessionSummaries(acpTrackerRef.current, previous, list),
      );
      return { rosterNeedsRefresh, hostedNeedsRefresh };
    },
    [clearUnconfirmedForSession, invalidateHostedVersions, clearLocalTornDownForTarget],
  );

  const refreshSessionsAndTranscript = useCallback(
    async (sessionOverride?: string | null, force = false) => {
      if (loggedOutRef.current) {
        return;
      }
      if (!force && refreshInFlightRef.current) {
        refreshQueuedRef.current = { override: sessionOverride };
        return;
      }
      const refreshSeq = ++sessionsRefreshSeqRef.current;
      sessionsActiveSeqRef.current = refreshSeq;
      refreshInFlightRef.current = true;
      const viewOwner = { ...ownerRef.current };
      const ticket = sessionOverride === null ? null : transcriptGuard.begin(viewOwner);
      void refreshHostedSessions();
      try {
        const sessRes = await apiClient.getSessions().catch(() => null);
        if (!mountedRef.current || loggedOutRef.current || viewOwner.authEpoch !== ownerRef.current.authEpoch) {
          return;
        }
        // Pre-event or superseded `/api/v1/sessions` reads must never apply stale rows,
        // reconcile post-event decommissions, or launch stale transcript reads.
        if (
          refreshSeq < sessionsInvalidationSeqRef.current ||
          refreshSeq < sessionsAppliedSeqRef.current
        ) {
          return;
        }
        // A torn-down target fences stale pre-teardown discovery rows for the same incarnation,
        // never permanently hiding a fresh external replacement or a post-absence re-creation.
        const { list, tornDownCleared } = filterAndReconcileTornDownSessions(
          sessRes?.sessions ?? [],
          refreshSeq,
          Boolean(sessRes),
        );

        let rosterNeedsRefresh = false;
        let hostedNeedsRefresh = tornDownCleared;
        if (sessRes) {
          const reconciled = applyReconciledSessionsSnapshot(
            viewOwner.authEpoch,
            refreshSeq,
            list,
          );
          rosterNeedsRefresh = reconciled.rosterNeedsRefresh;
          hostedNeedsRefresh = hostedNeedsRefresh || reconciled.hostedNeedsRefresh;
        }
        if (hostedNeedsRefresh) {
          hostedRefreshRef.current.applied = ++hostedRefreshRef.current.requested;
          void refreshHostedSessions();
        }
        if (rosterNeedsRefresh) {
          void refreshRosterAndLiveness(false);
        }

        if (!sameTranscriptOwner(viewOwner, ownerRef.current)) return;
        // Session discovery also feeds roster model/liveness data. A newer transcript read
        // supersedes this read's transcript work, while this same-view discovery remains useful.
        const mayReadTranscript =
          ticket !== null && transcriptGuard.accepts(ticket, ownerRef.current);
        const explicitSelected = selectedSessionIdRef.current
          ? list.find(
              (session) =>
                session.id === selectedSessionIdRef.current &&
                (!viewOwner.agentKey ||
                  !session.persona ||
                  session.persona.toLowerCase() === viewOwner.agentKey),
            ) ?? null
          : null;
        const matchedSession =
          explicitSelected ??
          list.find((session) => (session.persona ?? "").toLowerCase() === viewOwner.agentKey) ??
          null;
        const concrete =
          matchedSession?.id ??
          (sessRes ? null : (selectedSessionIdRef.current ?? activeSessionIdRef.current));
        if (sessRes) {
          if (selectedSessionIdRef.current && !explicitSelected && matchedSession) {
            selectedSessionIdRef.current = null;
            setSelectedSessionId(null);
          }
          const incarnationObs = observeSessionIncarnation(acpTrackerRef.current, {
            sessionId: concrete,
            sessionProtocol: matchedSession?.session_protocol ?? null,
            acpSessionId: matchedSession?.acp_session_id ?? null,
            acpTranscriptEpoch: matchedSession?.acp_transcript_epoch,
          });
          const nextProtocol = incarnationObs.effectiveProtocol;
          const nextAcpSessionId = incarnationObs.effectiveAcpSessionId;
          const nextAcpEpoch = incarnationObs.effectiveEpoch;
          if (
            concrete !== ownerRef.current.sessionId ||
            (ownerRef.current.sessionProtocol ?? null) !== nextProtocol ||
            (ownerRef.current.acpSessionId ?? null) !== nextAcpSessionId ||
            (ownerRef.current.acpTranscriptEpoch ?? null) !== nextAcpEpoch
          ) {
            advanceTranscriptSelection(viewOwner.agentKey, concrete, {
              sessionProtocol: nextProtocol,
              acpSessionId: nextAcpSessionId,
              acpTranscriptEpoch: nextAcpEpoch,
              replaced: incarnationObs.replaced,
            });
          }
          if (incarnationObs.replaced && concrete) {
            clearUnconfirmedForSession(concrete);
          }
          if (
            !incarnationObs.rejected &&
            mayReadTranscript &&
            !queueRefreshPending(ownerRef.current, concrete ?? undefined) &&
            matchedSession &&
            matchedSession.session_protocol === "acp_v1_stdio" &&
            matchedSession.queue_unavailable !== true &&
            matchedSession.in_flight_unconfirmed === true
          ) {
            const matchedId = matchedSession.id;
            setUnconfirmedBySession((prev) =>
              prev[matchedId] === true ? prev : { ...prev, [matchedId]: true },
            );
          }
          activeSessionIdRef.current = concrete;
        }
        void scanBackgroundTranscripts(list);
        const fallbackAgent = viewOwner.agentKey;
        const target =
          sessionOverride === null ? null : (concrete ?? sessionOverride ?? (fallbackAgent || null));
        const targetReconciling =
          Boolean(target) &&
          isTargetPendingDecommission(decommissionReconcileRef.current, viewOwner.authEpoch, {
            personaKey: viewOwner.agentKey,
            sessionId: concrete,
            targetId: target,
          });
        const targetRetiredWithoutLiveSession =
          concrete === null &&
          Boolean(target) &&
          isTargetRetiredDecommission(decommissionReconcileRef.current, viewOwner.authEpoch, {
            personaKey: viewOwner.agentKey,
            targetId: target,
          });
        if (
          mayReadTranscript &&
          target &&
          !targetReconciling &&
          !targetRetiredWithoutLiveSession &&
          !tornDownTargetsRef.current.has(target.toLowerCase())
        ) {
          await readSelectedTranscript(target);
        }
      } finally {
        // An old principal's completion or superseded refresh must not clobber the active run.
        if (
          viewOwner.authEpoch === ownerRef.current.authEpoch &&
          mountedRef.current &&
          refreshSeq === sessionsActiveSeqRef.current
        ) {
          refreshInFlightRef.current = false;
          const queued = refreshQueuedRef.current;
          refreshQueuedRef.current = null;
          if (queued) void refreshSessionsAndTranscriptRef.current(queued.override, queued.force);
        }
      }
    },
    [apiClient, scanBackgroundTranscripts, readSelectedTranscript, advanceTranscriptSelection, refreshHostedSessions, refreshRosterAndLiveness, clearUnconfirmedForSession, queueRefreshPending, filterAndReconcileTornDownSessions, applyReconciledSessionsSnapshot],
  );
  refreshSessionsAndTranscriptRef.current = refreshSessionsAndTranscript;

  const refreshWorkflows = useCallback(async () => {
    try {
      const [wfRes, runsRes, statsRes] = await Promise.all([
        apiClient.getWorkflows().catch(() => null),
        apiClient.getWorkflowRuns().catch(() => null),
        apiClient.getStats().catch(() => null),
      ]);
      if (wfRes?.workflows) {
        setWorkflows(wfRes.workflows);
      }
      if (runsRes?.runs) {
        setWorkflowRuns(runsRes.runs);
      }
      if (statsRes) {
        setStats(statsRes);
      }
    } catch {
      // Ignore
    }
  }, [apiClient]);

  const refreshNodes = useCallback(async () => {
    try {
      const list = await apiClient.fetchNodes();
      setNodes(list);
    } catch {
      // Ignore node refresh errors
    }
  }, [apiClient]);

  const loadAllInitialState = useCallback(async (passive = false) => {
    const initialOwner = { ...ownerRef.current };
    if (!ownsSnapshot(initialOwner.authEpoch)) return;
    const sequence = ++snapshotSequenceRef.current;
    const sessionsSeq = ++sessionsRefreshSeqRef.current;
    setLoading(true);
    void refreshHostedSessions();
    try {
      let sawUnauthorized = false;
      const catchRosterErr = <T,>(p: Promise<T>): Promise<T | null> =>
        p.catch((err) => {
          if (err instanceof HubApiError && err.status === 401) {
            sawUnauthorized = true;
          }
          return null;
        });

      const [
        agentsRes,
        livenessRes,
        sessionsRes,
        worktreesRes,
        prsRes,
        wireRes,
        workflowsRes,
        runsRes,
        archRes,
        statsRes,
        nodesRes,
        settingsRes,
      ] = await Promise.all([
        catchRosterErr(apiClient.getAgents()),
        catchRosterErr(apiClient.getAgentsLiveness()),
        catchRosterErr(apiClient.getSessions()),
        apiClient.getWorktrees().catch(() => null),
        apiClient.getPrs().catch(() => null),
        apiClient.getWireMessages().catch(() => null),
        apiClient.getWorkflows().catch(() => null),
        apiClient.getWorkflowRuns().catch(() => null),
        apiClient.getArchitecture().catch(() => null),
        apiClient.getStats().catch(() => null),
        apiClient.fetchNodes().catch(() => null),
        apiClient.getSettings().catch(() => null),
        refreshProjects().catch(() => null),
      ]);

      if (!ownsSnapshot(initialOwner.authEpoch)) return;
      if (sawUnauthorized && !agentsRes && !livenessRes && !sessionsRes &&
        sequence >= Math.max(rosterSnapshotRef.current.agents, rosterSnapshotRef.current.liveness, wireSnapshotRef.current)) {
        confirmedAuthEpochRef.current = null;
        setAuthority(null);
        setAuthRequired(true);
        setPairingOpen(true);
        setAgents([]);
        setAreas([]);
        setRoutes([]);
        setLiveness([]);
        setSessions([]);
      }
      applyRosterSnapshot(sequence, agentsRes, livenessRes);
      applyWireSnapshot(sequence, wireRes?.messages);
      if (!sameTranscriptOwner(initialOwner, ownerRef.current)) return;

      if (settingsRes?.timezone) {
        setActiveTimeZone(settingsRes.timezone);
      }
      if (typeof settingsRes?.acp_opt_in === "boolean") {
        setAcpOptIn(settingsRes.acp_opt_in);
      }

      if (nodesRes) {
        setNodes(nodesRes);
      }

      const sessionsFresh =
        sessionsSeq >= sessionsInvalidationSeqRef.current &&
        sessionsSeq >= sessionsAppliedSeqRef.current;
      let filteredSessions: DiscoveredSessionSummary[] = [];
      if (sessionsFresh && sessionsRes?.sessions) {
        const { list, tornDownCleared } = filterAndReconcileTornDownSessions(
          sessionsRes.sessions,
          sessionsSeq,
          true,
        );
        filteredSessions = list;
        const reconciled = applyReconciledSessionsSnapshot(
          initialOwner.authEpoch,
          sessionsSeq,
          filteredSessions,
        );
        if (tornDownCleared || reconciled.hostedNeedsRefresh) {
          hostedRefreshRef.current.applied = ++hostedRefreshRef.current.requested;
          void refreshHostedSessions();
        }
        if (reconciled.rosterNeedsRefresh) {
          void refreshRosterAndLiveness(false);
        }
      }
      if (worktreesRes?.worktrees) {
        setWorktrees(worktreesRes.worktrees);
        const firstWt = worktreesRes.worktrees[0]?.id ?? null;
        setSelectedWorktreeId((prev) => prev ?? firstWt);
      }
      if (prsRes?.prs) {
        setPrs(prsRes.prs);
      }
      if (workflowsRes?.workflows) {
        setWorkflows(workflowsRes.workflows);
      }
      if (runsRes?.runs) {
        setWorkflowRuns(runsRes.runs);
      }
      if (archRes) {
        setArchitecture(archRes);
      }
      if (statsRes) {
        setStats(statsRes);
      }

      if (
        sessionsFresh &&
        initialOwner.selectionEpoch === ownerRef.current.selectionEpoch &&
        initialOwner.resetEpoch === ownerRef.current.resetEpoch
      ) {
        const authEpoch = initialOwner.authEpoch;
        const liveSessions = sessionsRes?.sessions ? filteredSessions : [];
        const matchedFromSessions =
          (selectedSessionIdRef.current
            ? liveSessions.find((session) => session.id === selectedSessionIdRef.current)
            : undefined) ??
          liveSessions.find((session) => (session.persona ?? "").toLowerCase() === initialOwner.agentKey) ??
          null;
        const matchedFromRoutes =
          !matchedFromSessions && sequence >= rosterInvalidationSeqRef.current
            ? (agentsRes?.routes?.find((session) => {
                if ((session.persona ?? "").toLowerCase() !== initialOwner.agentKey) return false;
                if (tornDownTargetsRef.current.has(session.id.trim().toLowerCase())) return false;
                return !isTargetPendingOrRetiredDecommission(
                  decommissionReconcileRef.current,
                  authEpoch,
                  { personaKey: initialOwner.agentKey, sessionId: session.id },
                );
              }) ?? null)
            : null;
        const matchedInitial = matchedFromSessions ?? matchedFromRoutes;
        const concrete = matchedInitial?.id ?? selectedSessionIdRef.current ?? null;
        const incarnationObs = observeSessionIncarnation(acpTrackerRef.current, {
          sessionId: concrete,
          sessionProtocol: matchedInitial?.session_protocol ?? null,
          acpSessionId: matchedInitial?.acp_session_id ?? null,
          acpTranscriptEpoch: matchedInitial?.acp_transcript_epoch,
        });
        const initialProtocol = incarnationObs.effectiveProtocol;
        const initialAcpSessionId = incarnationObs.effectiveAcpSessionId;
        if (
          concrete !== ownerRef.current.sessionId ||
          (ownerRef.current.sessionProtocol ?? null) !== initialProtocol ||
          (ownerRef.current.acpSessionId ?? null) !== initialAcpSessionId ||
          (ownerRef.current.acpTranscriptEpoch ?? null) !== incarnationObs.effectiveEpoch
        ) {
          advanceTranscriptSelection(initialOwner.agentKey, concrete, {
            sessionProtocol: initialProtocol,
            acpSessionId: initialAcpSessionId,
            acpTranscriptEpoch: incarnationObs.effectiveEpoch,
            replaced: incarnationObs.replaced,
          });
        }
        activeSessionIdRef.current = concrete;
        void scanBackgroundTranscripts(liveSessions);
        const target = concrete ?? (initialOwner.agentKey || null);
        const targetReconciling =
          Boolean(target) &&
          isTargetPendingDecommission(decommissionReconcileRef.current, authEpoch, {
            personaKey: initialOwner.agentKey,
            sessionId: concrete,
            targetId: target,
          });
        const targetRetiredWithoutLiveSession =
          concrete === null &&
          Boolean(target) &&
          isTargetRetiredDecommission(decommissionReconcileRef.current, authEpoch, {
            personaKey: initialOwner.agentKey,
            targetId: target,
          });
        if (
          target &&
          !targetReconciling &&
          !targetRetiredWithoutLiveSession &&
          !tornDownTargetsRef.current.has(target.toLowerCase())
        ) {
          await readSelectedTranscript(target, passive);
        }
      }
    } finally {
      if (mountedRef.current && initialOwner.authEpoch === ownerRef.current.authEpoch) setLoading(false);
    }
  }, [apiClient, refreshProjects, scanBackgroundTranscripts, readSelectedTranscript, advanceTranscriptSelection, refreshHostedSessions, refreshRosterAndLiveness, ownsSnapshot, applyRosterSnapshot, applyWireSnapshot, filterAndReconcileTornDownSessions, applyReconciledSessionsSnapshot]);

  // Startup URL pairing check + Auth session check + initial load
  useEffect(() => {
    let cancelled = false;
    const bootstrapAuthEpoch = ownerRef.current.authEpoch;
    const acceptsBootstrap = () => !cancelled && !loggedOutRef.current && bootstrapAuthEpoch === ownerRef.current.authEpoch;

    const bootstrap = async () => {
      if (typeof window !== "undefined" && window.location) {
        const params = new URLSearchParams(window.location.search);
        const pairCode = params.get("pair") || params.get("code");
        if (pairCode && pairCode.trim()) {
          // Strip the single-use credential from the address bar before any
          // await: a second bootstrap run (React StrictMode remount) would
          // otherwise re-submit the same code and surface a spurious
          // "rejected" error, and the code would linger in history meanwhile.
          params.delete("pair");
          params.delete("code");
          const nextQuery = params.toString();
          window.history.replaceState(
            {},
            "",
            `${window.location.pathname}${nextQuery ? `?${nextQuery}` : ""}${
              window.location.hash || ""
            }`,
          );
          pairInFlightRef.current = apiClient.pair({ code: pairCode.trim() });
        }
      }

      // The in-flight pairing lives in a ref so a remounted bootstrap run
      // (which no longer sees the code in the URL) still waits for it rather
      // than racing getAuthSession ahead of the session cookie.
      const pendingPair = pairInFlightRef.current;
      if (pendingPair) {
        try {
          const pairRes = await pendingPair;
          if (acceptsBootstrap()) {
            if (pairRes.authority) {
              authIdentityRef.current = { apiClient, token: apiClient.getToken() };
              confirmedAuthEpochRef.current = bootstrapAuthEpoch;
              setAuthority(pairRes.authority);
              setAuthRequired(false);
            }
            wireSocketOpenedRef.current = false;
            wsClient.setToken(apiClient.getToken());
            wsClient.connect();
          }
        } catch (err) {
          if (acceptsBootstrap()) {
            setPairingError(err instanceof Error ? err.message : "Pairing code rejected");
            setAuthRequired(true);
            setPairingOpen(true);
          }
        } finally {
          if (pairInFlightRef.current === pendingPair) {
            pairInFlightRef.current = null;
          }
        }
      }

      try {
        const authRes = await apiClient.getAuthSession();
        if (acceptsBootstrap()) {
          if (authRes.authenticated && authRes.authority) {
            authIdentityRef.current = { apiClient, token: apiClient.getToken() };
            confirmedAuthEpochRef.current = bootstrapAuthEpoch;
            setAuthority(authRes.authority);
            setAuthRequired(false);
          } else {
            setAuthRequired(true);
            setPairingOpen(true);
          }
        }
      } catch (err) {
        if (acceptsBootstrap()) {
          if (err instanceof HubApiError && err.status === 401) {
            setAuthRequired(true);
            setPairingOpen(true);
          }
        }
      }

      if (acceptsBootstrap()) {
        await loadAllInitialState(true);
      }
    };

    void bootstrap();

    return () => {
      cancelled = true;
    };
  }, [apiClient, wsClient, loadAllInitialState]);

  // Connect WebSocket and subscribe to wire, session, and workflow channels
  useEffect(() => {
    wsClient.setToken(apiClient.getToken());
    wireSocketOpenedRef.current = false;
    let wasConnected = false;
    const unsubStatus = wsClient.onStatusChange((connected) => {
      setWsConnected(connected);
      const opened = connected && !wasConnected;
      wasConnected = connected;
      if (!opened) return;
      const authEpoch = ownerRef.current.authEpoch;
      const pairing = pairingSnapshotRef.current;
      const pairingInProgress = pairing?.authEpoch === authEpoch;
      if (!pairingInProgress && !ownsSnapshot(authEpoch)) return;
      const reopened = wireSocketOpenedRef.current;
      wireSocketOpenedRef.current = true;
      // Wire frames missed while offline are not replayed by the socket.
      if (!reopened) return;
      if (pairingInProgress) pairing.refreshWire = true;
      else if (confirmedAuthEpochRef.current === authEpoch) {
        transcriptGuard.invalidate();
        void refreshWireSnapshot();
        void refreshSessionsAndTranscript();
        setWireStatusRefresh((value) => value + 1);
      }
    });
    const unsubWire = wsClient.subscribe("wire", () => {
      const pairing = pairingSnapshotRef.current;
      if (pairing?.authEpoch === ownerRef.current.authEpoch) {
        pairing.refreshWire = true;
        return;
      }
      void refreshWireAndRoster();
    });
    const unsubSession = wsClient.subscribe("session", (frame) => {
      if (loggedOutRef.current || !mountedRef.current) return;
      if (
        frame?.event === "prompt_sent" &&
        frame.data &&
        typeof frame.data === "object"
      ) {
        const data = frame.data as Record<string, unknown>;
        const rawContent = (
          typeof data.effective_body === "string" && data.effective_body.trim()
            ? data.effective_body
            : typeof data.prompt === "string"
              ? data.prompt
              : ""
        ).trim();
        const rawPersona =
          typeof data.persona === "string"
            ? data.persona.trim().toLowerCase()
            : "";
        const rawSessionId =
          typeof data.session_id === "string" ? data.session_id.trim() : "";
        const activeKey = selectedAgentNameRef.current.trim().toLowerCase();
        const activeSessionId = activeSessionIdRef.current;
        // A persona is reusable; a session-scoped event must match the active session exactly.
        // Legacy persona-only events cannot safely be assigned when a session is active.
        const matchesActive = rawSessionId
          ? rawSessionId === activeSessionId && (!rawPersona || rawPersona === activeKey)
          : !activeSessionId && Boolean(rawPersona) && rawPersona === activeKey;
        if (matchesActive && rawContent && data.delivered !== false) {
          const acceptedAtMs = parseAcceptedAtMs(data.accepted_at);
          recordOptimisticPrompt(
            rawContent,
            activeKey,
            acceptedAtMs ?? Date.now(),
            rawSessionId || null,
            acceptedAtMs !== null,
          );
          refreshOptimisticView((previous) => previous + 1);
        }
        if (matchesActive && !queueReadTargetsRef.current.has(rawSessionId || rawPersona)) {
          adoptPromptMetadata(data, { ...ownerRef.current }, null, allocateQueueTimelineSeq());
        }
      }
      void refreshSessionsAndTranscript();
    });
    const unsubWorkflow = wsClient.subscribe("workflow", () => {
      void refreshWorkflows();
    });
    const unsubSessionsLifecycle = wsClient.subscribe("sessions", (frame) => {
      if (loggedOutRef.current || !mountedRef.current) return;
      if (frame?.data && typeof frame.data === "object") {
        const data = frame.data as Record<string, unknown>;
        const personaKey =
          typeof data.persona === "string"
            ? data.persona.trim().toLowerCase()
            : "";
        const rawSessionId =
          typeof data.session_id === "string" && data.session_id.trim()
            ? data.session_id.trim()
            : null;
        if (
          personaKey &&
          (frame.event === "session.spun_up" ||
            frame.event === "session.remodeled" ||
            frame.event === "session.restarted") &&
          data.mode !== "prepare"
        ) {
          invalidateHostedVersions(personaKey, data.session_id, data.previous_session_id);
          clearLocalTornDownForTarget(personaKey, rawSessionId);
          // Clear ONLY retired markers so any in-flight pending decommission still emits
          // `confirmed_replaced` on the forced post-event `/api/v1/sessions` read and
          // cleanly discards the prior incarnation's cached state.
          if (
            clearRetiredDecommissionMarkersForTarget(
              decommissionReconcileRef.current,
              ownerRef.current.authEpoch,
              { personaKey, sessionId: rawSessionId },
            )
          ) {
            setDecommissionReconcileVersion((prev) => prev + 1);
          }
          rosterInvalidationSeqRef.current = ++snapshotSequenceRef.current;
          const spinUpSeq = ++sessionsRefreshSeqRef.current;
          sessionsInvalidationSeqRef.current = spinUpSeq;
          slotRecreatedSeqRef.current[personaKey] = spinUpSeq;
          const hydrationStatus = normalizeHydrationStatus(
            data.hydration_status,
          );
          const hydrationDispatched =
            typeof data.hydration_dispatched === "boolean"
              ? data.hydration_dispatched
              : undefined;
          const hydrationWarnings = normalizeHydrationWarnings(data.warnings);
          setSpunUpByAgent((prev) => {
            const existing = prev[personaKey];
            const vendor =
              typeof data.vendor === "string" && data.vendor.trim()
                ? data.vendor.trim()
                : existing?.adapter ?? "unknown";
            const model =
              typeof data.model === "string"
                ? data.model
                : existing?.model ?? null;
            const sessionId =
              typeof data.session_id === "string" && data.session_id.trim()
                ? data.session_id.trim()
                : existing?.sessionId ?? null;
            return {
              ...prev,
              [personaKey]: {
                adapter: vendor,
                model,
                sessionId,
                hydrationDispatched:
                  hydrationDispatched ?? existing?.hydrationDispatched,
                hydrationStatus,
                warnings: hydrationWarnings,
                updatedAtSeq: spinUpSeq,
              },
            };
          });
          setHostedSessionsByAgent((prev) => {
            const existing = prev[personaKey];
            if (!existing && data.hosted === false) {
              return prev;
            }
            const vendor =
              typeof data.vendor === "string" && data.vendor.trim()
                ? data.vendor.trim()
                : existing?.vendor ?? "unknown";
            const sessionId =
              typeof data.session_id === "string" && data.session_id.trim()
                ? data.session_id.trim()
                : existing?.session_id ?? `${vendor}:${personaKey}`;
            const model =
              typeof data.model === "string"
                ? data.model
                : existing?.model ?? null;
            return {
              ...prev,
              [personaKey]: {
                session_id: sessionId,
                persona:
                  typeof data.persona === "string" && data.persona.trim()
                    ? data.persona.trim()
                    : existing?.persona ?? personaKey,
                project:
                  typeof data.project === "string" && data.project.trim()
                    ? data.project.trim()
                    : existing?.project ?? "",
                role:
                  typeof data.role === "string" && data.role.trim()
                    ? data.role.trim()
                    : existing?.role ?? "",
                vendor,
                model,
                hosted: typeof data.hosted === "boolean" ? data.hosted : undefined,
                posture: existing?.posture,
                hydration_dispatched:
                  hydrationDispatched ?? existing?.hydration_dispatched ?? false,
                hydration_status: hydrationStatus,
                node_id:
                  typeof data.node_id === "string" && data.node_id.trim()
                    ? data.node_id.trim()
                    : existing?.node_id ?? "",
                status:
                  typeof data.status === "string" && data.status.trim()
                    ? data.status.trim()
                    : existing?.status ?? "running",
                restart_count: existing?.restart_count ?? 0,
                updated_at_ms: Date.now(),
              },
            };
          });
          void refreshRosterAndLiveness(false);
          void refreshSessionsAndTranscript(undefined, true);
          return;
        } else if (
          (personaKey || rawSessionId) &&
          frame.event === "session.decommission" &&
          (data.status === "decommissioned" || data.mode === "teardown")
        ) {
          // Treat WS teardown as an invalidation trigger, NEVER a permanent name-based
          // tombstone: fence pre-event /hosted-sessions reads without pruning live records,
          // force fresh post-event /agents + /sessions reads, pause polling only for the
          // affected prior target during reconciliation, and clear cached prior state only
          // once a post-event authoritative HTTP 200 /sessions response confirms removal or
          // replacement.
          hostedRefreshRef.current.applied = ++hostedRefreshRef.current.requested;
          const { captured, capturedOwner } = captureDecommissionPriorState(
            personaKey,
            rawSessionId,
          );
          rosterInvalidationSeqRef.current = ++snapshotSequenceRef.current;
          const minSessionsSeq = ++sessionsRefreshSeqRef.current;
          sessionsInvalidationSeqRef.current = minSessionsSeq;
          const decommPersona = personaKey || captured.personaKey;
          const decommSessionId = rawSessionId ?? captured.sessionId;
          if (
            registerPendingDecommission(decommissionReconcileRef.current, {
              authEpoch: ownerRef.current.authEpoch,
              personaKey: decommPersona,
              sessionId: decommSessionId,
              minSessionsSeq: minSessionsSeq + 1,
              captured,
              capturedOwner,
            })
          ) {
            setDecommissionReconcileVersion((prev) => prev + 1);
          }
          const currentOwner = ownerRef.current;
          const affectsSelectedTarget =
            !decommPersona ||
            decommPersona === currentOwner.agentKey ||
            Boolean(
              decommSessionId &&
                currentOwner.sessionId &&
                decommSessionId.trim().toLowerCase() === currentOwner.sessionId.trim().toLowerCase(),
            );
          void refreshRosterAndLiveness(false);
          void refreshSessionsAndTranscript(affectsSelectedTarget ? undefined : null, true);
          return;
        }
      }
      void refreshSessionsAndTranscript();
    });
    const unsubSettings = wsClient.subscribe("settings", (frame) => {
      if (loggedOutRef.current || !mountedRef.current) return;
      if (
        frame?.event === "settings.updated" &&
        frame.data &&
        typeof frame.data === "object"
      ) {
        const updated = normalizeHubSettings(frame.data);
        if (
          updated.theme_preference === "dark" ||
          updated.theme_preference === "light" ||
          updated.theme_preference === "system"
        ) {
          persistThemeMode(updated.theme_preference);
          setThemeMode(updated.theme_preference);
        }
        if (updated.timezone) {
          setActiveTimeZone(updated.timezone);
        }
        if (typeof updated.acp_opt_in === "boolean") {
          setAcpOptIn(updated.acp_opt_in);
        }
      }
    });

    try {
      wsClient.connect();
    } catch {
      // Ignore WebSocket connection errors in offline/test environments
    }

    return () => {
      unsubStatus();
      unsubWire();
      unsubSession();
      unsubWorkflow();
      unsubSessionsLifecycle();
      unsubSettings();
      wsClient.disconnect();
    };
  }, [wsClient, apiClient, ownsSnapshot, refreshWireSnapshot, refreshWireAndRoster, refreshRosterAndLiveness, refreshSessionsAndTranscript, refreshWorkflows, adoptPromptMetadata, invalidateHostedVersions, captureDecommissionPriorState, clearLocalTornDownForTarget]);

  // Load worktree diff when selectedWorktreeId changes
  useEffect(() => {
    if (!selectedWorktreeId) {
      setWorktreeDiff(null);
      return;
    }
    let cancelled = false;
    apiClient
      .getWorktreeDiff(selectedWorktreeId)
      .then((diff) => {
        if (!cancelled) {
          setWorktreeDiff(diff);
        }
      })
      .catch(() => {
        // Ignore
      });
    return () => {
      cancelled = true;
    };
  }, [apiClient, selectedWorktreeId]);

  // Compute active agent and session
  const selectedAgent = useMemo<AgentRecord | null>(() => {
    const key = selectedAgentName.trim().toLowerCase();
    if (!key) {
      return null;
    }
    const fromAgents = agents.find((a) => a.name_key.toLowerCase() === key);
    if (fromAgents) return fromAgents;

    const fromLiveness = liveness.find(
      (item) => item.agent.trim().toLowerCase() === key,
    );
    if (fromLiveness) {
      return {
        id: `urn:fl:agent:${key}`,
        name_key: key,
        display_name:
          fromLiveness.agent.toLowerCase() === "jarvis"
            ? "JARVIS"
            : fromLiveness.agent === fromLiveness.agent.toLowerCase()
              ? fromLiveness.agent.charAt(0).toUpperCase() +
                fromLiveness.agent.slice(1)
              : fromLiveness.agent,
        project: fromLiveness.project || "Workspace",
        role: fromLiveness.role || "assistant",
        status: "active",
      };
    }

    const fromSession =
      sessions.find((s) => (s.persona ?? "").trim().toLowerCase() === key) ??
      routes.find(
        (r) =>
          (r.persona ?? "").trim().toLowerCase() === key &&
          !isTargetPendingOrRetiredDecommission(
            decommissionReconcileRef.current,
            ownerRef.current.authEpoch,
            { personaKey: key, sessionId: r.id },
          ),
      );
    if (fromSession) {
      const rawPersona = (fromSession.persona ?? key).trim();
      const explicitProject = (
        (fromSession as { project?: string | null }).project ?? ""
      ).trim();
      const cwd = (fromSession.cwd ?? "").trim().replace(/\/+$/, "");
      const cwdProject = cwd ? (cwd.split("/").filter(Boolean).pop() ?? "") : "";
      return {
        id: `urn:fl:agent:${key}`,
        name_key: key,
        display_name:
          rawPersona.toLowerCase() === "jarvis"
            ? "JARVIS"
            : rawPersona === rawPersona.toLowerCase()
              ? rawPersona.charAt(0).toUpperCase() + rawPersona.slice(1)
              : rawPersona,
        project: explicitProject || cwdProject || "Workspace",
        role:
          ((fromSession as { role?: string | null }).role ?? "").trim() ||
          "assistant",
        status: "active",
      };
    }

    if (agents.length > 0) {
      return agents[0];
    }

    if (
      isTargetRetiredDecommission(
        decommissionReconcileRef.current,
        ownerRef.current.authEpoch,
        { personaKey: key, targetId: key },
      ) ||
      hasPendingDecommissionInEpoch(
        decommissionReconcileRef.current,
        ownerRef.current.authEpoch,
      ) ||
      hasRetiredDecommissionInEpoch(
        decommissionReconcileRef.current,
        ownerRef.current.authEpoch,
      )
    ) {
      return null;
    }

    if (!authority && (pairingOpen || authRequired)) {
      return null;
    }

    return {
      id: `urn:fl:agent:${key}`,
      name_key: key,
      display_name:
        key === "jarvis"
          ? "JARVIS"
          : selectedAgentName.trim() === key
            ? key.charAt(0).toUpperCase() + key.slice(1)
            : selectedAgentName.trim(),
      project: "",
      role: "assistant",
      status: "active",
    };
  }, [agents, liveness, sessions, routes, selectedAgentName, authority, pairingOpen, authRequired, decommissionReconcileVersion]);

  const [spunUpByAgent, setSpunUpByAgent] = useState<
    Record<
      string,
      {
        adapter: string;
        model: string | null;
        sessionId: string | null;
        hydrationDispatched?: boolean;
        hydrationStatus?: HydrationStatus;
        warnings?: string[];
        updatedAtSeq?: number;
      }
    >
  >({});
  const [hostedSessionsByAgent, setHostedSessionsByAgent] = useState<
    Record<string, HostedSessionSummary>
  >({});

  const activeSession = useMemo(() => {
    const key = (selectedAgent?.name_key ?? "").toLowerCase();
    if (selectedSessionId) {
      const explicit = sessions.find((s) => s.id === selectedSessionId);
      if (
        explicit &&
        (!key || !explicit.persona || explicit.persona.toLowerCase() === key)
      ) {
        return explicit;
      }
    }
    if (!key) {
      return null;
    }
    const fromSessions = sessions.find((s) => (s.persona ?? "").toLowerCase() === key);
    if (fromSessions) {
      return fromSessions;
    }
    const fromRoutes = routes.find((r) => (r.persona ?? "").toLowerCase() === key) ?? null;
    if (
      fromRoutes &&
      isTargetPendingOrRetiredDecommission(
        decommissionReconcileRef.current,
        ownerRef.current.authEpoch,
        { personaKey: key, sessionId: fromRoutes.id },
      )
    ) {
      return null;
    }
    return fromRoutes;
  }, [sessions, routes, selectedSessionId, selectedAgent, decommissionReconcileVersion]);

  const concreteSessionId = activeSession?.id ?? null;
  const derivedAgentKey = (selectedAgent?.name_key ?? "").trim().toLowerCase();
  const activeIncarnationObs = observeSessionIncarnation(acpTrackerRef.current, {
    sessionId: concreteSessionId,
    sessionProtocol: activeSession?.session_protocol ?? null,
    acpSessionId: activeSession?.acp_session_id ?? null,
    acpTranscriptEpoch: activeSession?.acp_transcript_epoch,
  });
  const derivedSessionProtocol = activeIncarnationObs.effectiveProtocol;
  const derivedAcpSessionId = activeIncarnationObs.effectiveAcpSessionId;
  const derivedAcpEpoch = activeIncarnationObs.effectiveEpoch;
  const activeSessionSummaryTrustworthy = !activeIncarnationObs.rejected;
  if (
    ownerRef.current.agentKey !== derivedAgentKey ||
    ownerRef.current.sessionId !== concreteSessionId ||
    (ownerRef.current.sessionProtocol ?? null) !== derivedSessionProtocol ||
    (ownerRef.current.acpSessionId ?? null) !== derivedAcpSessionId ||
    (ownerRef.current.acpTranscriptEpoch ?? null) !== derivedAcpEpoch
  ) {
    advanceTranscriptSelection(derivedAgentKey, concreteSessionId, {
      sessionProtocol: derivedSessionProtocol,
      acpSessionId: derivedAcpSessionId,
      acpTranscriptEpoch: derivedAcpEpoch,
      replaced: activeIncarnationObs.replaced,
    });
  }
  activeSessionIdRef.current = concreteSessionId;
  const activeAgentKey = (selectedAgent?.name_key ?? "").trim().toLowerCase();
  const activeRoute = useMemo(() => {
    if (!activeAgentKey) return null;
    const route =
      routes.find((r) => (r.persona ?? "").toLowerCase() === activeAgentKey) ??
      null;
    if (!route) return null;
    const hasLiveSession = sessions.some(
      (s) =>
        s.id === route.id ||
        (s.persona ?? "").trim().toLowerCase() === activeAgentKey,
    );
    if (
      !hasLiveSession &&
      isTargetPendingOrRetiredDecommission(
        decommissionReconcileRef.current,
        ownerRef.current.authEpoch,
        { personaKey: activeAgentKey, sessionId: route.id },
      )
    ) {
      return null;
    }
    return route;
  }, [routes, sessions, activeAgentKey, decommissionReconcileVersion]);
  const activeLiveness = useMemo(
    () =>
      activeAgentKey
        ? (liveness.find((l) => l.agent.toLowerCase() === activeAgentKey) ??
          null)
        : null,
    [liveness, activeAgentKey],
  );
  const activeSpunUp = activeAgentKey ? spunUpByAgent[activeAgentKey] : undefined;
  const activeHostedSession = activeAgentKey
    ? hostedSessionsByAgent[activeAgentKey]
    : undefined;
  const snapshotMatches = transcriptSnapshot && sameTranscriptOwner(transcriptSnapshot.owner, ownerRef.current);
  const activeTargetConfirmedRetired =
    !activeSession &&
    Boolean(activeAgentKey) &&
    isTargetRetiredDecommission(
      decommissionReconcileRef.current,
      ownerRef.current.authEpoch,
      { personaKey: activeAgentKey, targetId: activeAgentKey },
    );
  const transcriptRefreshState: TranscriptRefreshState =
    !selectedAgent || activeTargetConfirmedRetired
      ? "ready"
      : snapshotMatches
        ? transcriptSnapshot.status
        : "loading";
  const metadataMatches = sessionMetadataOwner && sameTranscriptOwner(sessionMetadataOwner, ownerRef.current) &&
    transcriptRefreshState !== "denied";
  const activeSessionIsAcp = derivedSessionProtocol === "acp_v1_stdio";
  const activeSessionQueueUnavailable =
    activeSessionIsAcp &&
    activeSessionSummaryTrustworthy &&
    activeSession?.queue_unavailable === true;
  if (activeSessionIsAcp && activeSessionSummaryTrustworthy && activeSession?.id) {
    const prevKnown = knownAcpSessionStatusRef.current[activeSession.id];
    const sameKnownIncarnation = Boolean(
      prevKnown &&
        prevKnown.acpSessionId === derivedAcpSessionId &&
        prevKnown.epoch === derivedAcpEpoch,
    );
    if (!activeSessionQueueUnavailable) {
      knownAcpSessionStatusRef.current[activeSession.id] = {
        acpSessionId: derivedAcpSessionId,
        epoch: derivedAcpEpoch,
        isBusy:
          typeof activeSession.is_busy === "boolean"
            ? activeSession.is_busy
            : sameKnownIncarnation
              ? prevKnown?.isBusy
              : undefined,
        inFlightUnconfirmed:
          typeof activeSession.in_flight_unconfirmed === "boolean"
            ? activeSession.in_flight_unconfirmed
            : sameKnownIncarnation
              ? prevKnown?.inFlightUnconfirmed
              : undefined,
      };
    } else if (!sameKnownIncarnation) {
      delete knownAcpSessionStatusRef.current[activeSession.id];
    }
  }
  const knownActiveAcpStatus =
    activeSessionIsAcp && activeSession?.id
      ? (() => {
          const entry = knownAcpSessionStatusRef.current[activeSession.id];
          return entry &&
            entry.acpSessionId === derivedAcpSessionId &&
            entry.epoch === derivedAcpEpoch
            ? entry
            : undefined;
        })()
      : undefined;
  const sessionReportedBusy = activeSessionIsAcp
    ? !activeSessionSummaryTrustworthy || activeSessionQueueUnavailable
      ? knownActiveAcpStatus?.isBusy === true
      : activeSession?.is_busy === true
    : false;
  const sessionReportedUnconfirmed = activeSessionIsAcp
    ? !activeSessionSummaryTrustworthy || activeSessionQueueUnavailable
      ? knownActiveAcpStatus?.inFlightUnconfirmed === true
      : activeSession?.in_flight_unconfirmed === true
    : false;
  const sessionQueue = metadataMatches ? rawSessionQueue : [];
  const sessionQueueUnavailable = metadataMatches
    ? rawSessionQueueUnavailable
    : activeSessionQueueUnavailable;
  const trustworthyActiveRoute =
    activeRoute &&
    !isSessionSummaryRetired(
      acpTrackerRef.current,
      activeRoute.id,
      activeRoute.acp_transcript_epoch,
    )
      ? activeRoute
      : null;
  const activeAcpProps: ActiveSessionAcpProps = activeSessionSummaryTrustworthy
    ? resolveActiveSessionAcpProps(
        activeSession,
        trustworthyActiveRoute,
        activeHostedSession,
      )
    : {
        sessionProtocol: derivedSessionProtocol,
        acpSessionId: derivedAcpSessionId,
        acpTranscriptEpoch: derivedAcpEpoch,
        acpConfig: null,
        acpOperationSupport: null,
        acpUsage: null,
        acpPendingPermissions: undefined,
        acpUncertainPermissionFences: [],
        acpUncertainPermissionFencesCount: 0,
      };
  const effectiveUncertainPermissionFences =
    metadataMatches && !sessionQueueUnavailable
      ? rawUncertainPermissionFences
      : rawUncertainPermissionFences.length > 0 && metadataMatches
        ? rawUncertainPermissionFences
        : activeAcpProps.acpUncertainPermissionFences;
  const effectiveUncertainPermissionFencesCount =
    metadataMatches && !sessionQueueUnavailable
      ? rawUncertainPermissionFencesCount
      : Math.max(
          metadataMatches ? rawUncertainPermissionFencesCount : 0,
          activeAcpProps.acpUncertainPermissionFencesCount,
        );
  const unconfirmedKey = activeSession?.id ?? selectedAgent?.name_key ?? "";
  const cachedUnconfirmed = unconfirmedBySession[unconfirmedKey];
  const authoritativeSessionUnconfirmed =
    activeSessionIsAcp &&
    activeSessionSummaryTrustworthy &&
    !activeSessionQueueUnavailable &&
    activeSession?.in_flight_unconfirmed === true;
  const authoritativeReadyTranscriptClearsUnconfirmed = Boolean(
    metadataMatches &&
      !sessionQueueUnavailable &&
      transcriptRefreshState === "ready" &&
      cachedUnconfirmed === false,
  );
  const inFlightUnconfirmed = authoritativeReadyTranscriptClearsUnconfirmed
    ? false
    : authoritativeSessionUnconfirmed
      ? true
      : (cachedUnconfirmed ?? sessionReportedUnconfirmed);
  const isSessionBusy = metadataMatches
    ? sessionQueueUnavailable
      ? rawIsSessionBusy ||
        sessionReportedBusy ||
        effectiveUncertainPermissionFencesCount > 0 ||
        inFlightUnconfirmed
      : rawIsSessionBusy ||
        (activeSessionIsAcp &&
          transcriptRefreshState !== "ready" &&
          (inFlightUnconfirmed || effectiveUncertainPermissionFencesCount > 0))
    : sessionReportedBusy ||
      (activeSessionIsAcp &&
        (effectiveUncertainPermissionFencesCount > 0 || inFlightUnconfirmed));
  // Send receipts can set the queue gate. Only an accepted transcript read supplies working evidence,
  // except while an ACP session's initial transcript read is still loading and /api/v1/sessions
  // already reported live AdapterReadiness::Busy (`is_working: true`, with `queue_unavailable !== true`),
  // or an ACP 503 explicitly reports live `is_working: true` (with `queue_unavailable !== true`).
  const isSessionWorking =
    (transcriptRefreshState === "ready" && transcriptSnapshot?.isWorking === true) ||
    (transcriptRefreshState === "loading" &&
      activeSessionIsAcp &&
      activeSessionSummaryTrustworthy &&
      !activeSessionQueueUnavailable &&
      activeSession?.is_working === true) ||
    (Boolean(metadataMatches) &&
      (transcriptRefreshState === "unavailable" || transcriptRefreshState === "stale") &&
      rawIsSessionWorking === true);
  const activeSessionBusy =
    isSessionBusy ||
    inFlightUnconfirmed ||
    (!!ownerRef.current.sessionId && !!unconfirmedBySession[ownerRef.current.sessionId]);
  useEffect(() => {
    sessionBusyRef.current = activeSessionBusy;
  }, [activeSessionBusy]);
  const sessionContextUsage = metadataMatches ? rawSessionContextUsage : null;
  const sessionQuotaUsage = metadataMatches ? rawSessionQuotaUsage : null;
  const transcriptTurns = preserveOptimisticTurn(
    snapshotMatches ? transcriptSnapshot.turns : [],
    loggedOutRef.current || transcriptRefreshState === "denied" ? [] : optimisticPromptRef.current.filter(
      (prompt) => prompt.authEpoch === ownerRef.current.authEpoch),
    Date.now(), ownerRef.current.agentKey, ownerRef.current.sessionId, activeSessionBusy,
  );
  const versionSessionId = activeSession?.id ?? selectedSessionId;
  const versionLaunch = activeSession?.hosted_launch;
  const matchesVersionSession = (session: HostedSessionSummary) =>
    session.hosted !== false && session.persona.trim().toLowerCase() === activeAgentKey &&
    (!activeSession || canonicalAdapter(session.vendor) === canonicalAdapter(activeSession.adapter)) &&
    (!versionSessionId || session.session_id === versionSessionId ||
      session.vendor_session_id === versionSessionId ||
      (versionLaunch?.session_id === session.session_id &&
        versionLaunch.hydration_generation === session.hydration_generation &&
        activeSession?.persona?.trim().toLowerCase() === activeAgentKey));
  const preferredVersionRecords = useMemo(
    () => selectPreferredHostedSessions(hostedVersionRecords),
    [hostedVersionRecords],
  );
  const versionRecord = versionSessionId
    ? hostedVersionRecords.find(matchesVersionSession)
    : preferredVersionRecords[activeAgentKey];
  const hostedVendorVersions = versionRecord
    ? versionRecord.vendor_versions ?? null
    : activeHostedSession && matchesVersionSession(activeHostedSession) ? null : undefined;
  // The hosted record exists before discovery assigns a native session ID. Once
  // a route has an explicit launch binding it must agree, even if an ID was reused.
  const terminalTarget = authority?.tier === "owner" && versionRecord?.hosted === true &&
    versionRecord.status === "running" && versionRecord.hydration_generation &&
    versionRecord.session_id === canonicalAdapter(versionRecord.vendor) + ":" + activeAgentKey &&
    (versionRecord.vendor === CODEX_ADAPTER || isAntigravityAdapter(versionRecord.vendor)) &&
    (!versionLaunch || (versionLaunch.session_id === versionRecord.session_id &&
      versionLaunch.hydration_generation === versionRecord.hydration_generation))
    ? { session_id: versionRecord.session_id, generation: versionRecord.hydration_generation }
    : undefined;
  const activeVersionChanged = Boolean(versionRecord?.vendor_versions?.changes.length);
  // Flag only the record that the Chat version row shows: the selected session's launch
  // for the active persona, and the preferred hosted record for each other persona.
  const vendorVersionChangedAgents = useMemo(() => {
    const changed = new Set(Object.entries(preferredVersionRecords)
      .filter(([key, session]) => key !== activeAgentKey && session.vendor_versions?.changes.length)
      .map(([key]) => key));
    if (activeAgentKey && activeVersionChanged) changed.add(activeAgentKey);
    return changed;
  }, [preferredVersionRecords, activeAgentKey, activeVersionChanged]);
  const activeHydrationStatus = useMemo<HydrationStatus | null>(() => {
    const raw =
      activeSession?.hydration_status ??
      activeRoute?.hydration_status ??
      activeSpunUp?.hydrationStatus ??
      activeHostedSession?.hydration_status;
    if (raw !== undefined && raw !== null) {
      return normalizeHydrationStatus(raw);
    }
    if (
      activeSession?.hydration_dispatched !== undefined ||
      activeRoute?.hydration_dispatched !== undefined ||
      activeSpunUp?.hydrationDispatched !== undefined ||
      activeHostedSession?.hydration_dispatched !== undefined
    ) {
      return "unconfirmed";
    }
    return null;
  }, [activeSession, activeRoute, activeSpunUp, activeHostedSession]);
  const activeHydrationDispatched = useMemo<boolean | undefined>(() => {
    return (
      activeSession?.hydration_dispatched ??
      activeRoute?.hydration_dispatched ??
      activeSpunUp?.hydrationDispatched ??
      activeHostedSession?.hydration_dispatched
    );
  }, [activeSession, activeRoute, activeSpunUp, activeHostedSession]);
  const activeHydrationWarnings = useMemo<string[]>(() => {
    return normalizeHydrationWarnings(activeSpunUp?.warnings);
  }, [activeSpunUp]);
  const activeLivenessState = useMemo<"alive" | "stale" | "dead">(() => {
    const hasLiveSession =
      isLiveSessionStatus(activeSession?.status) ||
      isLiveSessionStatus(activeRoute?.status) ||
      isLiveSessionStatus(activeHostedSession?.status) ||
      Boolean(activeSpunUp);
    if (hasLiveSession) {
      return "alive";
    }
    if (activeLiveness) {
      return resolveLivenessState(activeLiveness.verdict, activeLiveness.has_route);
    }
    return "dead";
  }, [activeSession, activeRoute, activeHostedSession, activeSpunUp, activeLiveness]);
  const activeAdapter = useMemo(() => {
    const candidates = [
      activeSession?.adapter,
      activeRoute?.adapter,
      activeLiveness?.adapter,
      activeSpunUp?.adapter,
    ];
    for (const candidate of candidates) {
      const trimmed = (candidate ?? "").trim();
      if (trimmed && trimmed.toLowerCase() !== "unknown") {
        return trimmed;
      }
    }
    return (
      activeSession?.adapter ??
      activeRoute?.adapter ??
      activeSpunUp?.adapter ??
      null
    );
  }, [activeSession, activeRoute, activeLiveness, activeSpunUp]);
  const activeModel = useMemo(() => {
    const candidates = [
      activeSession?.model,
      activeRoute?.model,
      activeSpunUp?.model,
    ];
    for (const candidate of candidates) {
      const trimmed = (candidate ?? "").trim();
      if (trimmed) {
        return trimmed;
      }
    }
    return null;
  }, [activeSession, activeRoute, activeSpunUp]);

  const selectedTranscriptTarget = activeSession?.id ?? selectedAgent?.name_key ?? null;
  const selectedTargetHasLiveSession = Boolean(
    activeSession &&
      sessions.some(
        (s) => s.id.trim().toLowerCase() === activeSession.id.trim().toLowerCase(),
      ),
  );
  const selectedTargetDecommissionBlocked = Boolean(
    selectedTranscriptTarget &&
      (isTargetPendingDecommission(decommissionReconcileRef.current, ownerRef.current.authEpoch, {
        personaKey: activeAgentKey,
        sessionId: activeSession?.id ?? null,
        targetId: selectedTranscriptTarget,
      }) ||
        (!selectedTargetHasLiveSession &&
          isTargetRetiredDecommission(decommissionReconcileRef.current, ownerRef.current.authEpoch, {
            personaKey: activeAgentKey,
            sessionId: activeSession?.id ?? null,
            targetId: selectedTranscriptTarget,
          }))),
  );

  // Selection ownership is advanced synchronously above and at every navigation entry point.
  useEffect(() => {
    const target = selectedTranscriptTarget;
    if (!target || loggedOutRef.current || selectedTargetDecommissionBlocked) return;
    if (isTranscriptReadBlockedByDecommission(ownerRef.current, target)) return;
    void readSelectedTranscript(target, true);
  }, [
    activeSession?.id,
    activeSession?.acp_session_id,
    activeSession?.acp_transcript_epoch,
    derivedAcpEpoch,
    selectedAgent?.name_key,
    authority,
    readSelectedTranscript,
    selectedTargetDecommissionBlocked,
    isTranscriptReadBlockedByDecommission,
  ]);

  // The hub emits no WebSocket event for raw transcript.jsonl appends, so
  // poll the active transcript while the chat is on screen.
  useEffect(() => {
    if (!authority || (activeTab !== "chat" && !splitView)) {
      return;
    }
    const intervalId = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) {
        return;
      }
      void refreshSessionsAndTranscript();
    }, transcriptPollIntervalMs(isSessionBusy));
    return () => clearInterval(intervalId);
  }, [authority, activeTab, splitView, isSessionBusy, refreshSessionsAndTranscript]);

  // Periodically poll /api/v1/agents and /api/v1/agents/liveness while authenticated
  // so roster membership and liveness stay fresh even without WebSocket wire events.
  useEffect(() => {
    if (!authority || pairingOpen) {
      return;
    }
    const intervalId = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) {
        return;
      }
      const viewOwner = ownerRef.current;
      void refreshRosterAndLiveness().then((routes) => {
        if (routes && sameTranscriptOwner(viewOwner, ownerRef.current) && !document.hidden) {
          void scanBackgroundTranscripts(routes, true);
        }
      });
    }, ROSTER_POLL_INTERVAL_MS);
    return () => clearInterval(intervalId);
  }, [authority, pairingOpen, refreshRosterAndLiveness, scanBackgroundTranscripts]);

  // Re-fetch /api/v1/sessions, roster, liveness, and active transcript when returning focus or visibility
  // to FerroDeck (e.g. after changing model in a vendor CLI or the Claude app).
  // Browsers fire both `visibilitychange` and `focus` back-to-back on tab activation; dedupe them.
  const lastForegroundRefreshAtRef = useRef<number>(0);
  const foregroundRefreshInFlightRef = useRef<boolean>(false);
  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    const triggerForegroundRefresh = () => {
      const now = Date.now();
      if (
        foregroundRefreshInFlightRef.current ||
        now - lastForegroundRefreshAtRef.current < 40
      ) {
        return;
      }
      lastForegroundRefreshAtRef.current = now;
      foregroundRefreshInFlightRef.current = true;
      void Promise.all([
        refreshSessionsAndTranscript(),
        refreshRosterAndLiveness(),
      ]).finally(() => {
        foregroundRefreshInFlightRef.current = false;
      });
    };
    const handleWindowFocus = () => {
      triggerForegroundRefresh();
    };
    const handleVisibilityChange = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        triggerForegroundRefresh();
      }
    };
    window.addEventListener("focus", handleWindowFocus);
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }
    return () => {
      window.removeEventListener("focus", handleWindowFocus);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
    };
  }, [refreshSessionsAndTranscript, refreshRosterAndLiveness]);

  // Transcripts keyed by owning agent (background scans + recorded active
  // loads). Keying by owner avoids crediting one agent with another's turns
  // during the transient after a roster switch.
  const transcriptsByAgent = backgroundTranscripts;

  // Establish first-observation baselines, and mark the viewed agent read.
  useEffect(() => {
    const selectedKey = (
      selectedAgent?.name_key ?? selectedAgentName
    )
      .trim()
      .toLowerCase();
    // Phone navigation never writes desktop state, so the phone view alone says what is on screen.
    // (Wire Mail without an agent falls back to Artifacts, never Chat, so phoneView is exact.)
    const viewingChat =
      deviceLayout === "phone" ? phoneView === "chat" : activeTab === "chat" || splitView;
    setLastSeenAssistantTurnIndex((prev) => {
      let next: Record<string, number> | null = null;
      for (const [agentKey, turns] of Object.entries(transcriptsByAgent)) {
        if (hasAcpEntryKeys(turns) || backgroundTranscriptIdentitiesRef.current[agentKey]) {
          continue;
        }
        const maxIndex = maxUserDirectedTurnIndex(turns);
        if (maxIndex < 0) {
          continue;
        }
        const isViewed = viewingChat && agentKey === selectedKey;
        if (prev[agentKey] === undefined || (isViewed && maxIndex > prev[agentKey])) {
          if (!next) {
            next = { ...prev };
          }
          next[agentKey] = maxIndex;
        }
      }
      return next ?? prev;
    });
    setAcpSeenCursors((prev) => {
      let next: Record<string, AcpSeenCursor> | null = null;
      for (const [agentKey, turns] of Object.entries(transcriptsByAgent)) {
        const identity = backgroundTranscriptIdentitiesRef.current[agentKey];
        if (!identity && !hasAcpEntryKeys(turns)) {
          if (prev[agentKey] !== undefined) {
            if (!next) {
              next = { ...prev };
            }
            delete next[agentKey];
          }
          continue;
        }
        const resolvedIdentity: AcpSeenIdentity = identity ?? {
          sessionId: cachedTranscriptOwnersRef.current[agentKey]?.sessionId ?? null,
          acpSessionId: cachedTranscriptOwnersRef.current[agentKey]?.acpSessionId ?? null,
          transcriptEpoch: cachedTranscriptOwnersRef.current[agentKey]?.acpTranscriptEpoch ?? null,
        };
        const existing = prev[agentKey];
        const isViewed = viewingChat && agentKey === selectedKey;
        const needsBaseline = !existing || !sameAcpSeenIdentity(existing, resolvedIdentity);
        if (needsBaseline || isViewed) {
          const updated = markAcpTurnsSeen(
            resolvedIdentity,
            turns,
            existing,
            isUserDirectedAssistantTurn,
          );
          if (!sameAcpSeenCursor(existing, updated)) {
            if (!next) {
              next = { ...prev };
            }
            next[agentKey] = updated;
          }
        }
      }
      return next ?? prev;
    });
  }, [transcriptsByAgent, selectedAgent, selectedAgentName, activeTab, splitView, deviceLayout, phoneView]);

  // Compute unread user-directed assistant counts per agent
  const unreadByAgent = useMemo<Record<string, number>>(
    () =>
      computeUnreadByAgent(
        transcriptsByAgent,
        lastSeenAssistantTurnIndex,
        acpSeenCursors,
        backgroundTranscriptIdentitiesRef.current,
      ),
    [transcriptsByAgent, lastSeenAssistantTurnIndex, acpSeenCursors],
  );

  const unreadSeverityByAgent = useMemo<Record<string, UnreadSeverity>>(
    () =>
      computeUnreadSeverityByAgent(
        transcriptsByAgent,
        lastSeenAssistantTurnIndex,
        wireMessages,
        acpSeenCursors,
        backgroundTranscriptIdentitiesRef.current,
      ),
    [transcriptsByAgent, lastSeenAssistantTurnIndex, wireMessages, acpSeenCursors],
  );

  const handlePair = async (credential: Parameters<HubApiClient["pair"]>[0]) => {
    setPairingError(null);
    const wasAuthenticated = confirmedAuthEpochRef.current === ownerRef.current.authEpoch;
    const pairingToken = apiClient.getToken();
    advanceTranscriptAuth();
    const authEpoch = ownerRef.current.authEpoch;
    const pairing = { authEpoch, refreshWire: false };
    pairingSnapshotRef.current = pairing;
    const res = await apiClient.pair(credential).finally(() => {
      if (pairingSnapshotRef.current === pairing) pairingSnapshotRef.current = null;
    }).catch((error) => {
      if (wasAuthenticated && ownsSnapshot(authEpoch) && apiClient.getToken() === pairingToken) {
        confirmedAuthEpochRef.current = authEpoch;
        if (pairing.refreshWire) {
          void refreshWireSnapshot();
          setWireStatusRefresh((value) => value + 1);
        }
      }
      throw error;
    });
    if (!mountedRef.current || ownerRef.current.authEpoch !== authEpoch) return;
    loggedOutRef.current = false;
    authIdentityRef.current = { apiClient, token: apiClient.getToken() };
    clearIdentitySnapshots();
    wireSocketOpenedRef.current = false;
    if (res.authority) {
      confirmedAuthEpochRef.current = authEpoch;
      setAuthority(res.authority);
      setAuthRequired(false);
    }
    wsClient.setToken(apiClient.getToken());
    wsClient.connect();
    setPairingOpen(false);
    await loadAllInitialState(true);
  };

  const handleLogout = async () => {
    loggedOutRef.current = true;
    confirmedAuthEpochRef.current = null;
    clearParkedPromptDrafts();
    setRecoveryAttentionByAgent({});
    setRecoveryEvidenceTarget(null);
    ownerRef.current = { ...ownerRef.current, authEpoch: ownerRef.current.authEpoch + 1 };
    transcriptGuard.invalidate(); refreshInFlightRef.current = false; refreshQueuedRef.current = null;
    setTranscriptSnapshot(null);
    await apiClient.logout().catch(() => {});
    setAuthority(null);
    setAuthRequired(true);
    wsClient.setToken(null);
    wsClient.disconnect();
    // Drop everything fetched under the old identity so the next principal
    // to pair on this browser never sees (or polls against) it.
    optimisticPromptRef.current = [];
    resetAcpIncarnationTracker(acpTrackerRef.current);
    tornDownTargetsRef.current.clear();
    tornDownIncarnationsRef.current.clear();
    tornDownEntriesRef.current.clear();
    slotRecreatedSeqRef.current = {};
    resetDecommissionReconcileStore(decommissionReconcileRef.current);
    setDecommissionReconcileVersion((prev) => prev + 1);
    backgroundAcpActivityRef.current = {};
    knownAcpSessionStatusRef.current = {};
    backgroundTranscriptIdentitiesRef.current = {};
    backgroundTranscriptsRef.current = {};
    backgroundStampRef.current = {};
    backgroundActivityReadsRef.current = {};
    setBackgroundTranscripts({});
    setAcpSeenCursors({});
    setBusyByAgent({});
    setContextUsageByAgent({});
    setQuotaUsageByAgent({});
    setTranscriptTurns([]);
    setSessionQueue([]);
    setSessionQueueUnavailable(false);
    setUncertainPermissionFences([]);
    setUncertainPermissionFencesCount(0);
    setIsSessionBusy(false);
    setRawIsSessionWorking(undefined);
    setUnconfirmedBySession({});
    setSessionContextUsage(null);
    setSessionQuotaUsage(null);
    clearIdentitySnapshots();
    clearProjects();
    setWorktrees([]);
    setWorktreeDiff(null);
    setPrs([]);
    setWorkflows([]);
    setWorkflowRuns([]);
    setArchitecture(null);
    setStats(null);
    setNodes([]);
    setAgentSettingsOpen(false);
    setPairingOpen(true);
  };

  const handleSendPrompt = async (targetId: string, payload: PromptRequest) => {
    const submittedOwner = { ...ownerRef.current };
    const routeAtSend = queueDiagnosticRouteRef.current;
    const submittedQueueRefresh = queueRefreshRef.current;
    const submittedToken = apiClient.getToken();
    const submittedAgent = selectedAgentNameRef.current;
    const submittedSession = selectedSessionIdRef.current;
    const submittedActiveSession = activeSessionIdRef.current;
    const sendStartedSeq = allocateQueueTimelineSeq();
    const response = await apiClient.sendSessionPrompt(targetId, payload);
    const res = activeAdapter === CODEX_ADAPTER && authority?.tier !== "peer" && payload.send_now
      ? codexSendNowReceipt(targetId, response) : response;
    if (
      !mountedRef.current || loggedOutRef.current || !sameTranscriptOwner(submittedOwner, ownerRef.current) ||
      (res.delivery_stage === "held" && apiClient.getToken() !== submittedToken) ||
      (!res.queued && res.status !== "queued" && res.delivery_stage !== "held" && isPromptDeliveryFailure(res)) ||
      selectedAgentNameRef.current !== submittedAgent ||
      selectedSessionIdRef.current !== submittedSession ||
      !activeSessionStillCurrent(submittedActiveSession, activeSessionIdRef.current, targetId)
    ) {
      return res;
    }
    if (queueRefreshRef.current === submittedQueueRefresh && !queueRefreshPending(submittedOwner)) {
      adoptPromptMetadata(res, submittedOwner, routeAtSend, sendStartedSeq);
      if (typeof res.in_flight_unconfirmed === "boolean") {
        const unconfirmed = res.in_flight_unconfirmed;
        setUnconfirmedBySession((prev) => ({ ...prev, [targetId]: unconfirmed }));
      }
    }
    if (!res.queued && res.status !== "queued" &&
        res.delivery_stage !== "unconfirmed" && res.delivery_stage !== "held") {
      const content = res.effective_body || payload.prompt;
      const agentKey = (selectedAgent?.name_key ?? selectedAgentName)
        .trim()
        .toLowerCase();
      const acceptedAtMs = parseAcceptedAtMs(res.accepted_at);
      recordOptimisticPrompt(
        content,
        agentKey,
        acceptedAtMs ?? Date.now(),
        activeSessionIdRef.current,
        acceptedAtMs !== null,
      );
      refreshOptimisticView((previous) => previous + 1);
    }
    void refreshSessionsAndTranscript(targetId);
    return res;
  };

  const handleSendQueuedNow = async (promptId: string) => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) return;
    const submittedOwner = { ...ownerRef.current };
    const routeAtSend = queueDiagnosticRouteRef.current;
    const submittedQueueRefresh = queueRefreshRef.current;
    const submittedSession = activeSessionIdRef.current;
    const submittedAgent = selectedAgentNameRef.current;
    const sendStartedSeq = allocateQueueTimelineSeq();
    transcriptGuard.invalidate();
    const response = await apiClient.sendQueuedPromptNow(targetId, promptId);
    const res = activeAdapter === CODEX_ADAPTER && authority?.tier !== "peer" ? codexSendNowReceipt(targetId, response) : response;
    if (!mountedRef.current || loggedOutRef.current || !sameTranscriptOwner(submittedOwner, ownerRef.current) ||
      activeSessionIdRef.current !== submittedSession || selectedAgentNameRef.current !== submittedAgent) {
      return res;
    }
    if (queueRefreshRef.current === submittedQueueRefresh) {
      adoptPromptMetadata(res, submittedOwner, routeAtSend, sendStartedSeq);
    }
    if (isPromptDeliveryFailure(res)) {
      return res;
    }
    const content = res.effective_body || res.prompt;
    if (content && res.delivery_stage !== "unconfirmed" && res.delivery_stage !== "held") {
      const agentKey = (selectedAgent?.name_key ?? selectedAgentName)
        .trim()
        .toLowerCase();
      const acceptedAtMs = parseAcceptedAtMs(res.accepted_at);
      recordOptimisticPrompt(
        content,
        agentKey,
        acceptedAtMs ?? Date.now(),
        activeSessionIdRef.current,
        acceptedAtMs !== null,
      );
      refreshOptimisticView((previous) => previous + 1);
    }
    void refreshSessionsAndTranscript(targetId);
    return res;
  };

  const refreshQueueAfterMutation = async (targetId: string, owner: TranscriptReadOwner, resolvedSessionId?: string) => {
    if (!ownsSnapshot(owner.authEpoch)) return;
    queueReadTargetsRef.current.add(targetId);
    // A persona-targeted mutation can finish as its exact session becomes visible.
    const exactTarget = typeof resolvedSessionId === "string" ? resolvedSessionId.trim() : "";
    if (exactTarget) queueReadTargetsRef.current.add(exactTarget);
    const queueSessionId = owner.sessionId ?? exactTarget;
    const ownsSelection = () => {
      const currentOwner = ownerRef.current;
      const resolvedTranscript = resolvedPersonaTranscriptRef.current;
      if (queueSessionId && currentOwner.sessionId === null && resolvedTranscript &&
        sameTranscriptOwner(resolvedTranscript.owner, currentOwner) && resolvedTranscript.sessionId !== queueSessionId) {
        return false;
      }
      return ownsQueueRefreshSelection(owner, currentOwner, exactTarget) && !isTranscriptResetPending(currentOwner);
    };
    if (!ownsSelection()) return;
    const queueTarget = queueSessionId || targetId;
    const refresh = { owner, exactTarget, pending: true };
    queueRefreshRef.current = refresh;
    transcriptGuard.invalidate();
    const routeAtRead = queueDiagnosticRouteRef.current;
    const startedSeq = allocateQueueTimelineSeq();
    const observation = await apiClient.getSessionQueue(queueTarget).catch(() => null);
    refresh.pending = false;
    if (queueRefreshRef.current !== refresh || !ownsSnapshot(owner.authEpoch) || !ownsSelection()) return;
    if (observation?.session_id !== queueTarget) {
      const readTarget = ownerRef.current.sessionId ?? targetId;
      if (isTranscriptReadBlockedByDecommission(ownerRef.current, readTarget)) {
        return;
      }
      transcriptGuard.invalidate();
      void readSelectedTranscript(readTarget);
      return;
    }
    const currentOwner = ownerRef.current;
    const diagnosticSessionId = queueSessionId || null;
    adoptPromptMetadata(observation, currentOwner, {
      sessionId: diagnosticSessionId,
      generation: routeAtRead?.sessionId === diagnosticSessionId ? routeAtRead.generation : null,
    }, startedSeq);
    if (observation.queue_unavailable !== true && typeof observation.in_flight_unconfirmed === "boolean") {
      setUnconfirmedBySession((previous) => ({
        ...previous, [currentOwner.sessionId ?? targetId]: Boolean(observation.in_flight_unconfirmed),
      }));
    }
  };

  const handleCancelQueued = async (promptId: string) => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) return;
    const submittedOwner = { ...ownerRef.current };
    const receipt = await apiClient.cancelQueuedPrompt(targetId, promptId);
    void refreshQueueAfterMutation(targetId, submittedOwner, receipt?.session_id);
  };

  const handleUpdateQueued = async (promptId: string, prompt: string) => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) return;
    const submittedOwner = { ...ownerRef.current };
    const receipt = await apiClient.updateQueuedPrompt(targetId, promptId, prompt);
    void refreshQueueAfterMutation(targetId, submittedOwner, receipt?.session_id);
  };

  const handleReviewPr = async (number: number, payload: PrReviewRequest) => {
    await apiClient.reviewPullRequest(number, payload);
    const prsRes = await apiClient.getPrs().catch(() => null);
    if (prsRes?.prs) {
      setPrs(prsRes.prs);
    }
  };

  const handleMergePr = async (number: number, payload: PrMergeRequest) => {
    await apiClient.mergePullRequest(number, payload);
    const prsRes = await apiClient.getPrs().catch(() => null);
    if (prsRes?.prs) {
      setPrs(prsRes.prs);
    }
  };

  const handleAckWireMessage = async (messageId: string, byAgent?: string) => {
    await apiClient.ackWireMessage({ id: messageId, by: byAgent });
    await refreshWireAndRoster();
  };

  const handleSendWireMessage = async (payload: WireSendRequest) => {
    await apiClient.sendWireMessage(payload);
    await refreshWireAndRoster();
  };

  const handleSpinUpSession = async (req: SpinUpSessionRequest) => {
    const rawRes = await apiClient.spinUpSession(req);
    const hydrationStatus = normalizeHydrationStatus(rawRes.hydration_status);
    const warnings = normalizeHydrationWarnings(rawRes.warnings);
    const res = {
      ...rawRes,
      hydration_status: hydrationStatus,
      warnings,
    };
    const personaKey = (res.persona || req.persona || "").trim().toLowerCase();
    const spinUpSeq = ++sessionsRefreshSeqRef.current;
    sessionsInvalidationSeqRef.current = spinUpSeq;
    rosterInvalidationSeqRef.current = ++snapshotSequenceRef.current;
    if (personaKey) {
      slotRecreatedSeqRef.current[personaKey] = spinUpSeq;
      const reqPersonaKey = (req.persona || "").trim().toLowerCase();
      if (reqPersonaKey && reqPersonaKey !== personaKey) {
        slotRecreatedSeqRef.current[reqPersonaKey] = spinUpSeq;
      }
      invalidateHostedVersions(personaKey, res.session_id);
      setSpunUpByAgent((prev) => ({
        ...prev,
        [personaKey]: {
          adapter: res.vendor || req.vendor,
          model: res.model ?? req.model ?? null,
          sessionId: res.session_id || null,
          hydrationDispatched: Boolean(res.hydration_dispatched),
          hydrationStatus,
          warnings,
          updatedAtSeq: spinUpSeq,
        },
      }));
      setHostedSessionsByAgent((prev) => {
        const existing = prev[personaKey];
        if (!existing && res.hosted === false) {
          return prev;
        }
        return {
          ...prev,
          [personaKey]: {
            session_id:
              res.session_id ||
              existing?.session_id ||
              `${res.vendor || req.vendor}:${personaKey}`,
            persona: res.persona || req.persona || existing?.persona || personaKey,
            project: res.project || req.project || existing?.project || "",
            role: res.role || req.role || existing?.role || "",
            vendor: res.vendor || req.vendor || existing?.vendor || "unknown",
            hosted: res.hosted,
            model: res.model ?? req.model ?? existing?.model ?? null,
            posture: res.posture ?? req.posture ?? existing?.posture,
            hydration_dispatched: Boolean(res.hydration_dispatched),
            hydration_status: hydrationStatus,
            node_id:
              res.node_id || req.node_id || existing?.node_id || "",
            status: res.status || existing?.status || "running",
            restart_count: existing?.restart_count ?? 0,
            updated_at_ms: Date.now(),
          },
        };
      });
    }
    if (req.persona) {
      const pLower = req.persona.trim().toLowerCase();
      clearLocalTornDownForTarget(pLower, null);
      clearDecommissionMarkersForTarget(decommissionReconcileRef.current, ownerRef.current.authEpoch, {
        personaKey: pLower,
      });
    }
    if (res.persona) {
      const pLower = res.persona.trim().toLowerCase();
      clearLocalTornDownForTarget(pLower, res.session_id ?? null);
      clearDecommissionMarkersForTarget(decommissionReconcileRef.current, ownerRef.current.authEpoch, {
        personaKey: pLower,
        sessionId: res.session_id ?? null,
      });
      advanceTranscriptSelection(res.persona, res.session_id ?? null);
      selectedAgentNameRef.current = res.persona;
      setSelectedAgentName(res.persona);
    }
    if (res.session_id) {
      clearLocalTornDownForTarget(null, res.session_id);
      clearDecommissionMarkersForTarget(decommissionReconcileRef.current, ownerRef.current.authEpoch, {
        sessionId: res.session_id,
      });
      selectedSessionIdRef.current = res.session_id;
      setSelectedSessionId(res.session_id);
    }
    setDecommissionReconcileVersion((prev) => prev + 1);
    await Promise.all([
      refreshWireAndRoster(),
      refreshSessionsAndTranscript(res.session_id, true),
    ]);
    return res;
  };

  const beginTranscriptReset = () => {
    const previous = snapshotRef.current;
    const previousOwner = ownerRef.current;
    const lastGood = previous && sameTranscriptOwner(previous.owner, previousOwner) ? previous : null;
    transcriptGuard.invalidate();
    ownerRef.current = { ...previousOwner, resetEpoch: previousOwner.resetEpoch + 1 };
    const resetOwner = { ...ownerRef.current };
    pendingTranscriptResetsRef.current.add(resetOwner);
    setSessionMetadataOwner((previous) => previous && sameTranscriptOwner(previous, previousOwner) ? resetOwner : null);
    if (lastGood) setTranscriptSnapshot({ ...lastGood, owner: resetOwner, status: "loading" });
    return { resetOwner, lastGood };
  };
  const resetIsCurrentAuth = (resetOwner: TranscriptReadOwner) => mountedRef.current &&
    !loggedOutRef.current && resetOwner.authEpoch === ownerRef.current.authEpoch &&
    pendingTranscriptResetsRef.current.has(resetOwner);
  const discardTranscriptTarget = (resetOwner: TranscriptReadOwner, teardown = false) => {
    const { agentKey, sessionId, authEpoch } = resetOwner;
    // Persona caches may already belong to a successor concrete session or newer ACP incarnation.
    const bgOwner = backgroundOwnersRef.current[agentKey];
    const bgOwnedByDifferentIncarnation = Boolean(
      bgOwner && !sameOwnerIncarnation(bgOwner, resetOwner),
    );
    const cachedOwner = cachedTranscriptOwnersRef.current[agentKey];
    const cachedMatches = Boolean(cachedOwner && sameOwnerIncarnation(cachedOwner, resetOwner));
    const cachedOwnedByDifferentIncarnation = Boolean(cachedOwner && !cachedMatches);
    const currentOwnerOwnedByDifferentIncarnation = Boolean(
      ownerRef.current.authEpoch === authEpoch &&
        ownerRef.current.agentKey === agentKey &&
        ownerRef.current.sessionId !== null &&
        !sameOwnerIncarnation(ownerRef.current, resetOwner),
    );
    const liveSlotOwnedByDifferentIncarnation =
      cachedOwnedByDifferentIncarnation ||
      bgOwnedByDifferentIncarnation ||
      currentOwnerOwnedByDifferentIncarnation;
    const isNonAcpReset = !hasAcpIdentity(resetOwner);

    if (!liveSlotOwnedByDifferentIncarnation) {
      optimisticPromptRef.current = optimisticPromptRef.current.filter(
        (prompt) =>
          prompt.authEpoch !== authEpoch ||
          prompt.agentKey !== agentKey ||
          (prompt.sessionId ?? null) !== sessionId,
      );
    }
    const activityRead = backgroundActivityReadsRef.current[agentKey];
    if (activityRead && sameOwnerIncarnation(activityRead.owner, resetOwner)) {
      delete backgroundActivityReadsRef.current[agentKey];
    }
    if (bgOwner && sameOwnerIncarnation(bgOwner, resetOwner)) {
      // Supersede any in-flight background read ticket for this incarnation before deleting.
      transcriptGuard.begin(bgOwner);
      delete backgroundOwnersRef.current[agentKey];
    }
    if (cachedMatches) {
      delete backgroundTranscriptsRef.current[agentKey];
      delete backgroundStampRef.current[agentKey];
      delete cachedTranscriptOwnersRef.current[agentKey];
      delete backgroundTranscriptIdentitiesRef.current[agentKey];
      delete backgroundAcpActivityRef.current[agentKey];
      setBackgroundTranscripts((previous) => {
        const next = { ...previous }; delete next[agentKey]; return next;
      });
    } else if (
      !liveSlotOwnedByDifferentIncarnation &&
      !isNonAcpReset &&
      backgroundTranscriptIdentitiesRef.current[agentKey] &&
      (!sessionId || backgroundTranscriptIdentitiesRef.current[agentKey].sessionId === sessionId) &&
      (!resetOwner.acpSessionId ||
        !backgroundTranscriptIdentitiesRef.current[agentKey].acpSessionId ||
        backgroundTranscriptIdentitiesRef.current[agentKey].acpSessionId === resetOwner.acpSessionId) &&
      (!resetOwner.acpTranscriptEpoch ||
        !backgroundTranscriptIdentitiesRef.current[agentKey].transcriptEpoch ||
        backgroundTranscriptIdentitiesRef.current[agentKey].transcriptEpoch === resetOwner.acpTranscriptEpoch)
    ) {
      delete backgroundTranscriptIdentitiesRef.current[agentKey];
      delete backgroundAcpActivityRef.current[agentKey];
    }
    if (teardown && !liveSlotOwnedByDifferentIncarnation) {
      setBusyByAgent((previous) => {
        if (!(agentKey in previous)) return previous;
        const next = { ...previous }; delete next[agentKey]; return next;
      });
      setContextUsageByAgent((previous) => {
        if (!(agentKey in previous)) return previous;
        const next = { ...previous }; delete next[agentKey]; return next;
      });
      setQuotaUsageByAgent((previous) => {
        if (!(agentKey in previous)) return previous;
        const next = { ...previous }; delete next[agentKey]; return next;
      });
    }
    setAcpSeenCursors((previous) => {
      const existing = previous[agentKey];
      if (!existing) return previous;
      if (liveSlotOwnedByDifferentIncarnation || isNonAcpReset) return previous;
      if (!cachedMatches) {
        if (sessionId && existing.sessionId && existing.sessionId !== sessionId) return previous;
        if (resetOwner.acpSessionId && existing.acpSessionId && existing.acpSessionId !== resetOwner.acpSessionId) {
          return previous;
        }
        if (
          resetOwner.acpTranscriptEpoch &&
          existing.transcriptEpoch &&
          existing.transcriptEpoch !== resetOwner.acpTranscriptEpoch
        ) {
          return previous;
        }
      }
      const next = { ...previous };
      delete next[agentKey];
      return next;
    });
    const clearedSessionId = sessionId ?? (cachedMatches ? cachedOwner?.sessionId : null);
    const clearedSessionLower = (clearedSessionId ?? "").trim().toLowerCase();
    const sessionOwnedByDifferentIncarnation = Boolean(
      clearedSessionId &&
        ((cachedOwnedByDifferentIncarnation &&
          (cachedOwner?.sessionId ?? "").trim().toLowerCase() === clearedSessionLower) ||
          (bgOwnedByDifferentIncarnation &&
            (bgOwner?.sessionId ?? "").trim().toLowerCase() === clearedSessionLower) ||
          (ownerRef.current.authEpoch === authEpoch &&
            (ownerRef.current.sessionId ?? "").trim().toLowerCase() === clearedSessionLower &&
            !sameOwnerIncarnation(ownerRef.current, resetOwner))),
    );
    if (clearedSessionId && !sessionOwnedByDifferentIncarnation) {
      const tracked = acpTrackerRef.current.sessions.get(clearedSessionId);
      const trackedHasAcp = Boolean(
        tracked &&
          hasAcpIdentity({
            sessionProtocol: tracked.sessionProtocol,
            acpSessionId: tracked.acpSessionId,
            acpTranscriptEpoch: tracked.currentEpoch,
          }),
      );
      const trackerMatchesPrior =
        !tracked ||
        (trackedHasAcp === !isNonAcpReset &&
          (resetOwner.sessionProtocol == null ||
            tracked.sessionProtocol == null ||
            tracked.sessionProtocol === resetOwner.sessionProtocol) &&
          (resetOwner.acpSessionId == null ||
            tracked.acpSessionId == null ||
            tracked.acpSessionId === resetOwner.acpSessionId) &&
          (resetOwner.acpTranscriptEpoch == null ||
            tracked.currentEpoch == null ||
            tracked.currentEpoch === resetOwner.acpTranscriptEpoch));
      if (trackerMatchesPrior) {
        clearSessionIncarnation(acpTrackerRef.current, clearedSessionId);
        if (!isNonAcpReset) {
          delete knownAcpSessionStatusRef.current[clearedSessionId];
        }
        clearUnconfirmedForSession(clearedSessionId);
      }
    }
    setTranscriptSnapshot((previous) => previous && sameOwnerIncarnation(previous.owner, resetOwner) ? null : previous);
    if (teardown && sessionMetadataOwnerRef.current && sameOwnerIncarnation(sessionMetadataOwnerRef.current, resetOwner)) {
      setSessionMetadataOwner(null);
      setSessionQueue([]);
      setSessionQueueEpoch(undefined);
      setSessionQueueUnavailable(false);
      setUncertainPermissionFences([]);
      setUncertainPermissionFencesCount(0);
      setIsSessionBusy(false);
      setRawIsSessionWorking(undefined);
      setSessionContextUsage(null); setSessionQuotaUsage(null);
    }
    refreshOptimisticView((previous) => previous + 1);
  };
  discardTranscriptTargetRef.current = discardTranscriptTarget;
  const handleResetSession = async (targetId: string, mode: ClearSessionMode) => {
    const { resetOwner, lastGood } = beginTranscriptReset();
    try {
      const result = await apiClient.clearSession(targetId, mode);
      if (resetIsCurrentAuth(resetOwner)) {
        discardTranscriptTarget(resetOwner);
        pendingTranscriptResetsRef.current.delete(resetOwner);
        if (sameTranscriptTarget(resetOwner, ownerRef.current)) await readSelectedTranscript(targetId);
      }
      return result;
    } catch (error) {
      if (resetIsCurrentAuth(resetOwner) && sameTranscriptOwner(resetOwner, ownerRef.current)) {
        setTranscriptSnapshot(lastGood ? { ...lastGood, owner: resetOwner } : { owner: resetOwner, turns: [], status: "unavailable" });
      }
      throw error;
    } finally {
      pendingTranscriptResetsRef.current.delete(resetOwner);
    }
  };

  const handleDecommissionSession = async (mode: DecommissionMode) => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) {
      throw new Error("No active session selected to decommission.");
    }
    const teardownStartSeq = sessionsRefreshSeqRef.current;
    const reset = mode === "teardown" ? beginTranscriptReset() : null;
    const localCaptured =
      reset !== null
        ? captureDecommissionPriorState(
            reset.resetOwner.agentKey,
            reset.resetOwner.sessionId,
          ).captured
        : null;
    let res;
    try {
      res = await apiClient.decommissionSession(targetId, mode);
    } catch (error) {
      if (reset && resetIsCurrentAuth(reset.resetOwner) && sameTranscriptOwner(reset.resetOwner, ownerRef.current)) {
        setTranscriptSnapshot(reset.lastGood ? { ...reset.lastGood, owner: reset.resetOwner } : null);
      }
      if (reset) pendingTranscriptResetsRef.current.delete(reset.resetOwner);
      if (error instanceof HubApiError && typeof error.details?.handshake_queue_error === "string") {
        await refreshHostedSessions();
      }
      throw error;
    }
    if (reset) {
      const valid = resetIsCurrentAuth(reset.resetOwner);
      pendingTranscriptResetsRef.current.delete(reset.resetOwner);
      if (!valid) return res;
      const currentOwner = ownerRef.current;
      const targetLower = targetId.trim().toLowerCase();
      const personaKey = reset.resetOwner.agentKey;
      const concreteTargetSessionId = localCaptured?.sessionId ?? reset.resetOwner.sessionId ?? null;
      const concreteTargetSessionLower = (concreteTargetSessionId ?? "").trim().toLowerCase();
      const hasReplacementInSessions = Boolean(
        localCaptured &&
          sessionsRef.current.some((s) => isReplacementForCaptured(s, localCaptured)),
      );
      const ownerReplacedByNewerIncarnation =
        currentOwner.authEpoch === reset.resetOwner.authEpoch &&
        currentOwner.agentKey === personaKey &&
        currentOwner.sessionId !== null &&
        !sameOwnerIncarnation(reset.resetOwner, currentOwner);
      const slotRecreatedSinceStart = Boolean(
        personaKey && (slotRecreatedSeqRef.current[personaKey] ?? 0) > teardownStartSeq,
      );
      if (hasReplacementInSessions || ownerReplacedByNewerIncarnation || slotRecreatedSinceStart) {
        // A live replacement incarnation already owns this slot (e.g. `ws-before-http` rapid
        // replacement): discard only provably-distinct prior incarnation caches so a same-ID
        // Native-to-Native v2 without `hydration_generation` is never wiped.
        const canSafelyDiscardPriorOnly =
          ownerReplacedByNewerIncarnation ||
          hasAcpIdentity(reset.resetOwner) ||
          Boolean(
            localCaptured &&
              sessionsRef.current.some(
                (s) =>
                  isReplacementForCaptured(s, localCaptured) &&
                  (s.id.trim().toLowerCase() !== targetLower || sessionHasAcpIdentity(s)),
              ),
          );
        if (canSafelyDiscardPriorOnly) {
          discardTranscriptTarget(reset.resetOwner, true);
        }
        if (
          currentOwner.authEpoch === reset.resetOwner.authEpoch &&
          currentOwner.agentKey === personaKey
        ) {
          await Promise.all([
            refreshWireAndRoster(),
            refreshSessionsAndTranscript(undefined, true),
          ]);
        } else {
          void refreshRosterAndLiveness(false);
        }
        return res;
      }

      const alreadyConfirmedAbsent = Boolean(
        localCaptured &&
          !sessionsRef.current.some((s) => {
            const sId = s.id.trim().toLowerCase();
            const sPersona = (s.persona ?? "").trim().toLowerCase();
            return (
              (targetLower.length > 0 && sId === targetLower) ||
              (concreteTargetSessionLower.length > 0 && sId === concreteTargetSessionLower) ||
              (personaKey.length > 0 && sPersona === personaKey)
            );
          }) &&
          isTargetRetiredDecommission(decommissionReconcileRef.current, reset.resetOwner.authEpoch, {
            personaKey,
            sessionId: concreteTargetSessionId,
            targetId,
          }),
      );

      const stillViewingTornDownIncarnation = sameOwnerIncarnation(
        reset.resetOwner,
        ownerRef.current,
      );

      if (!alreadyConfirmedAbsent) {
        const localBoundarySeq = ++sessionsRefreshSeqRef.current;
        if (stillViewingTornDownIncarnation) {
          sessionsInvalidationSeqRef.current = localBoundarySeq;
        }
        if (targetLower) {
          tornDownTargetsRef.current.add(targetLower);
        }
        if (concreteTargetSessionLower) {
          tornDownTargetsRef.current.add(concreteTargetSessionLower);
        }
        if (personaKey) {
          tornDownTargetsRef.current.add(personaKey);
        }
        if (localCaptured) {
          const entryKey = personaKey || concreteTargetSessionLower || targetLower;
          const entrySessionIdLower =
            concreteTargetSessionLower || (targetLower && targetLower !== personaKey ? targetLower : null);
          if (entryKey) {
            tornDownEntriesRef.current.set(entryKey, {
              sessionIdLower: entrySessionIdLower,
              personaKey,
              captured: localCaptured,
              minSessionsSeq: localBoundarySeq + 1,
            });
          }
          if (targetLower) {
            tornDownIncarnationsRef.current.set(targetLower, localCaptured);
          }
          if (concreteTargetSessionLower) {
            tornDownIncarnationsRef.current.set(concreteTargetSessionLower, localCaptured);
          }
          if (personaKey) {
            tornDownIncarnationsRef.current.set(personaKey, localCaptured);
          }
          markTargetRetiredDecommission(decommissionReconcileRef.current, {
            authEpoch: reset.resetOwner.authEpoch,
            personaKey,
            sessionId: concreteTargetSessionId,
            minSessionsSeq: localBoundarySeq + 1,
          });
          setSessions((prev) =>
            prev.filter((s) => {
              const sId = s.id.trim().toLowerCase();
              const sPersona = (s.persona ?? "").trim().toLowerCase();
              const matchesSlot =
                (targetLower.length > 0 && sId === targetLower) ||
                (concreteTargetSessionLower.length > 0 && sId === concreteTargetSessionLower) ||
                (personaKey.length > 0 && sPersona === personaKey);
              if (!matchesSlot) return true;
              return !isSameIncarnationAsCaptured(s, localCaptured);
            }),
          );
          setDecommissionReconcileVersion((prev) => prev + 1);
        }
        if (personaKey) {
          invalidateHostedVersions(personaKey, targetId, concreteTargetSessionId);
          setSpunUpByAgent((prev) => {
            const existing = prev[personaKey];
            if (!existing) return prev;
            if ((slotRecreatedSeqRef.current[personaKey] ?? 0) > teardownStartSeq) {
              return prev;
            }
            if (
              typeof existing.updatedAtSeq === "number" &&
              existing.updatedAtSeq > teardownStartSeq
            ) {
              return prev;
            }
            if (
              concreteTargetSessionLower &&
              existing.sessionId &&
              existing.sessionId.trim().toLowerCase() !== concreteTargetSessionLower
            ) {
              return prev;
            }
            const next = { ...prev };
            delete next[personaKey];
            return next;
          });
          setHostedSessionsByAgent((prev) => {
            const existing = prev[personaKey];
            if (!existing) return prev;
            if ((slotRecreatedSeqRef.current[personaKey] ?? 0) > teardownStartSeq) {
              return prev;
            }
            if (
              concreteTargetSessionLower &&
              existing.session_id &&
              existing.session_id.trim().toLowerCase() !== concreteTargetSessionLower
            ) {
              return prev;
            }
            const next = { ...prev };
            delete next[personaKey];
            return next;
          });
        }
      }
      discardTranscriptTarget(reset.resetOwner, true);
      // Only the captured incarnation loses its view or schedules selected-view follow-up work.
      if (!stillViewingTornDownIncarnation) {
        void refreshRosterAndLiveness(false);
        return res;
      }
      setSelectedSessionId(null);
      selectedSessionIdRef.current = null;
    }
    await Promise.all([
      refreshWireAndRoster(),
      refreshSessionsAndTranscript(mode === "teardown" ? null : targetId, mode === "teardown"),
    ]);
    return res;
  };

  const handleInterruptSession = async () => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) {
      throw new Error("No active session selected to interrupt.");
    }
    const isAcp = activeSession?.session_protocol === "acp_v1_stdio";
    const res = await apiClient.interruptSession(targetId);
    if (!isAcp) {
      setIsSessionBusy(false);
      setRawIsSessionWorking(undefined);
      recordAgentBusy(selectedAgent?.name_key, false);
    }
    await refreshSessionsAndTranscript(targetId);
    return res;
  };

  const handleSetSessionModel = async (
    model: string,
    thinkingLevel?: string | null,
  ) => {
    const targetId = activeSession?.id || selectedAgent?.name_key;
    if (!targetId) {
      throw new Error("No active session selected to update model.");
    }
    const res = await apiClient.setSessionModel(targetId, model, thinkingLevel);
    const matchesTarget = (sess: DiscoveredSessionSummary) =>
      sess.id === targetId ||
      (sess.persona ?? "").toLowerCase() === targetId.toLowerCase();
    const updatedModel = res.model || model;
    const updatedThinking =
      res.thinking_level !== undefined ? res.thinking_level : thinkingLevel;
    const updateThinking = res.persisted || res.live?.status === "applied";
    if (updateThinking || res.live?.model_applied) {
      setSessions((prev) =>
        prev.map((sess) =>
          matchesTarget(sess)
            ? {
                ...sess,
                model: updatedModel,
                ...(updateThinking && updatedThinking !== undefined
                  ? { thinking_level: updatedThinking }
                  : {}),
              }
            : sess,
        ),
      );
      setRoutes((prev) =>
        prev.map((sess) =>
          matchesTarget(sess)
            ? {
                ...sess,
                model: updatedModel,
                ...(updateThinking && updatedThinking !== undefined
                  ? { thinking_level: updatedThinking }
                  : {}),
              }
            : sess,
        ),
      );
    }
    // A refresh failure cannot undo the already-saved model choice.
    try {
      await refreshSessionsAndTranscript(targetId);
    } catch {
      // The next normal refresh will reconcile the session view.
    }
    return res;
  };

  const handleBulkSessionAction = async (
    action: BulkSessionAction,
    selectedAgentKeys?: string[],
  ) => {
    const res = await executeScopedBulkSessionAction(
      apiClient,
      action,
      selectedAgentKeys,
      agents.map((a) => a.name_key.toLowerCase()),
    );
    await Promise.all([
      refreshWireAndRoster(),
      refreshSessionsAndTranscript(),
    ]);
    return res;
  };

  // Chat and the roster have their own elements (chatPaneElement, renderRosterSidebar); every
  // caller passes one of the remaining tool panes.
  const renderSecondaryPane = (
    paneTab: Exclude<CockpitTab | LeftPanelTab, "chat" | "roster">,
    visible = true,
  ) => {
    switch (paneTab) {
      case "triage":
        return (
          <TriageQueuePane
            liveness={liveness}
            sessions={mergedRoutes}
            workflowRuns={workflowRuns}
            prs={prs}
            wireMessages={wireMessages}
            apiClient={apiClient}
            loading={loading}
            onRefresh={() => void loadAllInitialState()}
            onSelectAgent={(nameKey) => {
              const nextKey = nameKey.trim().toLowerCase();
              const currentOwner = ownerRef.current;
              // An incident can apply its concrete session target next.
              // Do not detour a same-agent selection through the first session.
              if (currentOwner.agentKey === nextKey && currentOwner.sessionId) {
                advanceTranscriptSelection(nextKey, currentOwner.sessionId);
              } else {
                selectTranscriptAgent(nameKey);
              }
              if (nextKey !== selectedAgentNameRef.current.trim().toLowerCase()) {
                selectedAgentNameRef.current = nameKey;
                selectedSessionIdRef.current = null;
                setTranscriptTurns([]);
                setSessionQueue([]);
                setIsSessionBusy(false);
                setRawIsSessionWorking(undefined);
                setSessionContextUsage(contextUsageByAgent[nextKey] ?? null);
                setSessionQuotaUsage(quotaUsageByAgent[nextKey] ?? null);
              }
              setSelectedAgentName(nameKey);
              setSelectedSessionId(null);
              if (deviceLayoutRef.current === "phone") {
                setPhoneView("chat");
              }
              void refreshSessionsAndTranscript();
            }}
            onSelectSession={(sessionId) => {
              selectConcreteTranscriptSession(sessionId);
              if (deviceLayoutRef.current === "phone") {
                setPhoneView("chat");
              }
              void refreshSessionsAndTranscript(sessionId);
            }}
            onSelectTab={(tab) => handleSelectTab(tab)}
            onSelectLeftPanelTab={(tab) => handleSelectLeftPanelTab(tab)}
            onAckWireMessage={(id) => handleAckWireMessage(id)}
          />
        );
      case "watch":
        return (
          <FerroWatchPane
            observatoryVisible={visible}
            authority={authority}
            agents={agents}
            sessions={mergedRoutes}
            apiClient={apiClient}
            onAfterRemodel={(res: RemodelSessionResponse) => {
              const personaKey = (res.persona || "").trim().toLowerCase();
              if (personaKey && res.mode !== "prepare") {
                invalidateHostedVersions(personaKey, res.session_id, res.previous_session_id);
                const hydrationStatus = normalizeHydrationStatus(
                  res.hydration_status,
                );
                const warnings = normalizeHydrationWarnings(res.warnings);
                const remodelSeq = ++sessionsRefreshSeqRef.current;
                slotRecreatedSeqRef.current[personaKey] = remodelSeq;
                setSpunUpByAgent((prev) => ({
                  ...prev,
                  [personaKey]: {
                    adapter: res.vendor || prev[personaKey]?.adapter || "unknown",
                    model: res.model ?? prev[personaKey]?.model ?? null,
                    sessionId:
                      res.session_id || prev[personaKey]?.sessionId || null,
                    hydrationDispatched: Boolean(res.hydration_dispatched),
                    hydrationStatus,
                    warnings,
                    updatedAtSeq: remodelSeq,
                  },
                }));
                setHostedSessionsByAgent((prev) => {
                  const existing = prev[personaKey];
                  if (!existing && res.hosted === false) {
                    return prev;
                  }
                  return {
                    ...prev,
                    [personaKey]: {
                      session_id:
                        res.session_id ||
                        existing?.session_id ||
                        `${res.vendor || existing?.vendor || "unknown"}:${personaKey}`,
                      persona: res.persona || existing?.persona || personaKey,
                      project: res.project || existing?.project || "",
                      role: res.role || existing?.role || "",
                      vendor: res.vendor || existing?.vendor || "unknown",
                      hosted: res.hosted,
                      model: res.model ?? existing?.model ?? null,
                      posture: res.posture ?? existing?.posture,
                      hydration_dispatched: Boolean(res.hydration_dispatched),
                      hydration_status: hydrationStatus,
                      node_id: res.node_id || existing?.node_id || "",
                      status: res.status || existing?.status || "running",
                      restart_count: existing?.restart_count ?? 0,
                      updated_at_ms: Date.now(),
                    },
                  };
                });
              }
              void refreshWireAndRoster();
              void refreshSessionsAndTranscript();
            }}
          />
        );
      case "artifacts":
        return (
          <ArtifactPreviewPane
            apiClient={apiClient}
            activePath={activeArtifactPath}
            recentPaths={recentArtifacts}
            sessionId={activeSession?.id ?? selectedAgent?.name_key ?? null}
            turns={transcriptTurns}
            onSelectPath={(path) => {
              setActiveArtifactPath(path);
              setRecentArtifacts((prev) => {
                const filtered = prev.filter((item) => item !== path);
                return [path, ...filtered].slice(0, 20);
              });
            }}
            onClose={
              deviceLayout === "phone"
                ? () => navigatePhone("chat")
                : splitView
                  ? () => {
                      setSplitView(false);
                      setActiveTab("chat");
                    }
                  : undefined
            }
          />
        );
      case "git":
        return (
          <GitPrPane
            selectedProject={selectedAgent?.project || null}
            worktrees={worktrees}
            selectedWorktreeId={selectedWorktreeId}
            worktreeDiff={worktreeDiff}
            prs={prs}
            onSelectWorktree={setSelectedWorktreeId}
            onRefreshWorktrees={() => void loadAllInitialState()}
            onReviewPr={handleReviewPr}
            onMergePr={handleMergePr}
            sessionId={activeSession?.id ?? activeSpunUp?.sessionId ?? null}
            agentName={selectedAgent?.name_key ?? null}
            onSubmitDiffReview={async (batch) => {
              const targetId =
                activeSession?.id ??
                activeSpunUp?.sessionId ??
                selectedAgent?.name_key ??
                "";
              if (!targetId) {
                throw new Error("No active agent session selected to receive the review.");
              }
              return handleSendPrompt(targetId, { prompt: batch.formattedPrompt });
            }}
            loading={loading}
            apiClient={apiClient}
          />
        );
      case "board":
        return (
          <RecordsBoardPane
            projects={projects}
            selectedProject={selectedAgent?.project || null}
            apiClient={apiClient}
          />
        );
      case "mail":
        return (
          <WireMailPane
            authEpoch={ownerRef.current.authEpoch}
            diagnosticRouteScope={JSON.stringify([queueDiagnosticSession, queueDiagnosticGeneration])}
            statusRefresh={wireStatusRefresh}
            messages={wireMessages}
            selectedAgentName={selectedAgent?.name_key ?? null}
            agents={agents}
            loading={loading}
            onRefresh={() => void refreshWireAndRoster()}
            onAckMessage={handleAckWireMessage}
            onSendMessage={handleSendWireMessage}
            apiClient={apiClient}
          />
        );
      case "terminal":
        return (
          <TerminalPane
            authority={authority}
            sessionId={activeSession?.id ?? selectedAgent?.name_key ?? "shell"}
            cwd={activeSession?.cwd ?? null}
            wsClient={wsClient}
            onOpenPairing={() => setPairingOpen(true)}
          />
        );
      case "hub":
        return (
          <HubDrawer
            workflows={workflows}
            workflowRuns={workflowRuns}
            architecture={architecture}
            stats={stats}
            loading={loading}
            onRefresh={() => void loadAllInitialState()}
            onStartWorkflowRun={async (payload) => {
              await apiClient.startWorkflowRun(payload);
              await refreshWorkflows();
            }}
            onApproveWorkflowStep={async (runId, payload) => {
              await apiClient.approveWorkflowRun(runId, payload);
              await refreshWorkflows();
            }}
            onRejectWorkflowStep={async (runId, payload) => {
              await apiClient.rejectWorkflowRun(runId, payload);
              await refreshWorkflows();
            }}
            apiClient={apiClient}
          />
        );
      case "gate":
        return <VaultGatePane authority={authority} apiClient={apiClient} />;
      case "state":
        return <FerroStatePane authority={authority} apiClient={apiClient} />;
    }
  };

  const isRightSplitTab = (
    tab: CockpitTab,
  ): tab is "mail" | "artifacts" | "git" | "board" =>
    tab === "mail" || tab === "artifacts" || tab === "git" || tab === "board";
  const rawRightSplitTab: Exclude<CockpitTab, "chat"> = isRightSplitTab(activeTab)
    ? activeTab
    : isRightSplitTab(secondaryTab)
      ? secondaryTab
      : "git";
  const rightSplitTab: Exclude<CockpitTab, "chat"> =
    !selectedAgent && rawRightSplitTab === "mail" ? "artifacts" : rawRightSplitTab;

  useEffect(() => {
    if (!selectedAgent) {
      if (secondaryTab === "mail") {
        setSecondaryTab("artifacts");
      }
      if (activeTab === "mail") {
        setActiveTab("artifacts");
      }
    }
  }, [selectedAgent, secondaryTab, activeTab]);

  const onlineNodesCount = useMemo(
    () => nodes.filter((n) => n.status === "online").length,
    [nodes],
  );

  const mergedRoutes = useMemo<DiscoveredSessionSummary[]>(() => {
    const authEpoch = ownerRef.current.authEpoch;
    const isSuppressedRoute = (route: DiscoveredSessionSummary) =>
      isTargetPendingOrRetiredDecommission(decommissionReconcileRef.current, authEpoch, {
        personaKey: (route.persona ?? "").trim().toLowerCase(),
        sessionId: route.id,
      });
    if (routes.length === 0) return sessions;
    const matchedSessionIds = new Set<string>();
    const overlaid: DiscoveredSessionSummary[] = [];
    for (const route of routes) {
      const routePersona = (route.persona ?? "").trim().toLowerCase();
      const fresh = sessions.find(
        (s) =>
          s.id === route.id ||
          (routePersona && (s.persona ?? "").trim().toLowerCase() === routePersona),
      );
      if (fresh) {
        matchedSessionIds.add(fresh.id);
        overlaid.push(fresh);
      } else if (!isSuppressedRoute(route)) {
        overlaid.push(route);
      }
    }
    for (const s of sessions) {
      if (!matchedSessionIds.has(s.id)) {
        overlaid.push(s);
      }
    }
    return overlaid;
  }, [routes, sessions, decommissionReconcileVersion]);

  const handleOpenAgentSettingsFor = useCallback(
    (nameKey?: string) => {
      let switchedAgent = false;
      if (nameKey) {
        const nextKey = nameKey.trim().toLowerCase();
        if (nextKey !== selectedAgentNameRef.current.trim().toLowerCase()) {
          switchedAgent = true;
          selectTranscriptAgent(nameKey);
          selectedAgentNameRef.current = nameKey;
          selectedSessionIdRef.current = null;
          setTranscriptTurns([]);
          setSessionQueue([]);
          setIsSessionBusy(false);
          setRawIsSessionWorking(undefined);
          setSessionContextUsage(contextUsageByAgent[nextKey] ?? null);
          setSessionQuotaUsage(quotaUsageByAgent[nextKey] ?? null);
        }
        setSelectedAgentName(nameKey);
        setSelectedSessionId(null);
      }
      if (deviceLayoutRef.current === "phone") {
        // Agent settings render inside ChatPane, so show Chat without touching desktop state.
        setPhoneView("chat");
        setAgentSettingsOpen(true);
        if (switchedAgent) {
          void refreshSessionsAndTranscript();
        }
        return;
      }
      if (!splitView && activeTab !== "chat") {
        setActiveTab("chat");
      }
      setMobileRosterOpen(false);
      setAgentSettingsOpen(true);
      if (switchedAgent) {
        void refreshSessionsAndTranscript();
      }
    },
    [splitView, activeTab, refreshSessionsAndTranscript, contextUsageByAgent, quotaUsageByAgent, selectTranscriptAgent],
  );

  const effectiveBusyByAgent = useMemo<Record<string, boolean>>(() => {
    const selectedKey = (selectedAgent?.name_key ?? selectedAgentName)
      .trim()
      .toLowerCase();
    if (!selectedKey) {
      return busyByAgent;
    }
    if (sessionQueueUnavailable && !isSessionWorking && busyByAgent[selectedKey] === true) {
      return busyByAgent;
    }
    if (busyByAgent[selectedKey] === isSessionWorking) {
      return busyByAgent;
    }
    return { ...busyByAgent, [selectedKey]: isSessionWorking };
  }, [busyByAgent, isSessionWorking, sessionQueueUnavailable, selectedAgent?.name_key, selectedAgentName]);

  const effectiveContextUsageByAgent = useMemo<
    Record<string, SessionContextUsage | null>
  >(() => {
    const selectedKey = (selectedAgent?.name_key ?? selectedAgentName)
      .trim()
      .toLowerCase();
    if (!selectedKey || !sessionContextUsage) {
      return contextUsageByAgent;
    }
    if (contextUsageByAgent[selectedKey] === sessionContextUsage) {
      return contextUsageByAgent;
    }
    return { ...contextUsageByAgent, [selectedKey]: sessionContextUsage };
  }, [
    contextUsageByAgent,
    sessionContextUsage,
    selectedAgent?.name_key,
    selectedAgentName,
  ]);

  const effectiveQuotaUsageByAgent = useMemo<
    Record<string, SessionQuotaUsage | null>
  >(() => {
    const selectedKey = (selectedAgent?.name_key ?? selectedAgentName)
      .trim()
      .toLowerCase();
    if (!selectedKey || !sessionQuotaUsage) {
      return quotaUsageByAgent;
    }
    if (quotaUsageByAgent[selectedKey] === sessionQuotaUsage) {
      return quotaUsageByAgent;
    }
    return { ...quotaUsageByAgent, [selectedKey]: sessionQuotaUsage };
  }, [
    quotaUsageByAgent,
    sessionQuotaUsage,
    selectedAgent?.name_key,
    selectedAgentName,
  ]);

  const handleReturnToOriginSettings = useCallback(() => {
    if (!settingsOriginMemento) {
      setAgentSettingsOpen(false);
      return;
    }
    const memento = settingsOriginMemento;
    setAgentSettingsOpen(false);
    setSettingsOriginMemento(null);
    setSettingsInitialProject(memento.initialProject);
    setSettingsInitialProjectFilter({
      label: memento.projectFilter,
      slug: memento.projectFilterSlug,
    });
    setSettingsInitialTab(memento.activeTab);
    setSettingsInitialProjectSubTab(memento.projectSubTab);
    setSettingsInitialAgentsSubTab(memento.agentsSubTab);
    setSettingsModalOpen(true);
  }, [settingsOriginMemento]);

  const returnToSettingsLabel = useMemo(() => {
    if (!settingsOriginMemento) return null;
    if (settingsOriginMemento.initialProject) {
      return `← Back to Project Settings (${settingsOriginMemento.initialProject})`;
    }
    return "← Back to Settings & Fleet Operations";
  }, [settingsOriginMemento]);

  const handleCloseAgentSettingsWithOrigin = useCallback(() => {
    if (settingsOriginMemento) {
      handleReturnToOriginSettings();
    } else {
      setAgentSettingsOpen(false);
    }
  }, [settingsOriginMemento, handleReturnToOriginSettings]);

  const handleToggleSplitView = useCallback(() => {
    setSplitView((prev) => {
      const next = !prev;
      const targetTab =
        !selectedAgent && secondaryTab === "mail" ? "artifacts" : secondaryTab;
      setActiveTab(
        next
          ? targetTab
          : leftPanelTab === "roster"
            ? "chat"
            : leftPanelTab === "watch"
              ? "state"
              : leftPanelTab === "triage"
                ? "hub"
                : leftPanelTab,
      );
      if (next) {
        if (
          typeof window !== "undefined" &&
          window.innerWidth < THREE_PANEL_MIN_VIEWPORT_PX
        ) {
          setDesktopSidebarCollapsed(true);
        }
        setMobileRosterOpen(false);
      }
      return next;
    });
  }, [secondaryTab, selectedAgent, leftPanelTab]);

  const handleToggleLeftSidebar = useCallback(() => {
    if (tabletMasterRef.current === "overlay") {
      // Portrait tablet: the roster is a drawer over the workspace. Opening it never changes
      // the docked arrangement (desktopSidebarCollapsed) or the right dock.
      setMobileRosterOpen((prev) => !prev);
      return;
    }
    const vw = typeof window !== "undefined" ? window.innerWidth : 1200;
    if (vw < THREE_PANEL_MIN_VIEWPORT_PX && splitView) {
      setSplitView(false);
      setMobileRosterOpen(true);
      setDesktopSidebarCollapsed(false);
      setActiveTab(
        leftPanelTab === "roster"
          ? "chat"
          : leftPanelTab === "watch"
            ? "state"
            : leftPanelTab === "triage"
              ? "hub"
              : leftPanelTab,
      );
      return;
    }
    setMobileRosterOpen((prev) => {
      const next = !prev;
      if (next && vw < THREE_PANEL_MIN_VIEWPORT_PX) {
        setSplitView(false);
        setActiveTab(
          leftPanelTab === "roster"
            ? "chat"
            : leftPanelTab === "watch"
              ? "state"
              : leftPanelTab === "triage"
                ? "hub"
                : leftPanelTab,
        );
      }
      return next;
    });
    setDesktopSidebarCollapsed((prev) => !prev);
  }, [leftPanelTab, splitView]);

  const currentInnerWidth =
    typeof window !== "undefined" ? window.innerWidth : viewportWidth;
  const viewportPanelMode = resolveViewportPanelMode(currentInnerWidth);
  const isMobileViewport = deviceLayout === "phone";
  const isTabletOverlay = tabletMaster === "overlay";
  const isTabletDocked = tabletMaster === "docked";
  const tabletDockedWidth = resolveTabletDockedWidth(currentInnerWidth);
  const leftSidebarOpen = isTabletOverlay ? mobileRosterOpen : !desktopSidebarCollapsed;

  // Rotating between tablet portrait and landscape keeps the selected agent and transcript;
  // only the roster arrangement follows the mode.
  const prevTabletMasterRef = useRef<TabletMaster | undefined>(tabletMaster);
  useEffect(() => {
    const prev = prevTabletMasterRef.current;
    prevTabletMasterRef.current = tabletMaster;
    if (prev === tabletMaster) return;
    if (tabletMaster === "overlay") {
      setMobileRosterOpen(false);
    } else if (tabletMaster === "docked" && prev === "overlay") {
      setMobileRosterOpen(false);
      setDesktopSidebarCollapsed(splitView);
    }
  }, [tabletMaster, splitView]);

  const isPhoneLayout = deviceLayout === "phone";

  const handleOpenSettingsFromHeader = () => {
    setSettingsOriginMemento(null);
    setSettingsInitialProject(null);
    setSettingsInitialProjectFilter(null);
    setSettingsInitialTab(undefined);
    setSettingsInitialProjectSubTab(undefined);
    setSettingsInitialAgentsSubTab(undefined);
    setSettingsModalOpen(true);
  };

  const selectConcreteTranscriptSession = (sessionId: string) => {
    const agentKey = selectedAgentNameRef.current.trim().toLowerCase();
    const previousOwner = ownerRef.current;
    const matched = sessions.find((s) => s.id === sessionId) ?? routes.find((r) => r.id === sessionId) ?? null;
    const incarnationObs = observeSessionIncarnation(acpTrackerRef.current, {
      sessionId,
      sessionProtocol: matched?.session_protocol ?? null,
      acpSessionId: matched?.acp_session_id ?? null,
      acpTranscriptEpoch: matched?.acp_transcript_epoch,
    });
    const nextProtocol = incarnationObs.effectiveProtocol;
    const nextAcpSessionId = incarnationObs.effectiveAcpSessionId;
    const targetChanged =
      previousOwner.agentKey !== agentKey ||
      previousOwner.sessionId !== sessionId ||
      incarnationObs.changed ||
      (previousOwner.sessionProtocol ?? null) !== nextProtocol ||
      (previousOwner.acpSessionId ?? null) !== nextAcpSessionId ||
      (previousOwner.acpTranscriptEpoch ?? null) !== incarnationObs.effectiveEpoch;
    advanceTranscriptSelection(agentKey, sessionId, {
      sessionProtocol: nextProtocol,
      acpSessionId: nextAcpSessionId,
      acpTranscriptEpoch: incarnationObs.effectiveEpoch,
      replaced: incarnationObs.replaced,
    });
    selectedSessionIdRef.current = sessionId;
    activeSessionIdRef.current = sessionId;
    if (targetChanged) {
      setTranscriptTurns([]);
      setSessionQueue([]);
      setIsSessionBusy(false);
      setRawIsSessionWorking(undefined);
      setSessionContextUsage(null);
      setSessionQuotaUsage(null);
    }
    setSelectedSessionId(sessionId);
  };

  const handleSelectSessionFromHeader = (sessionId: string) => {
    selectConcreteTranscriptSession(sessionId);
    void refreshSessionsAndTranscript(sessionId);
  };

  // Wire Mail needs an agent; without one the phone falls back to Artifacts, as the desktop does.
  const effectivePhoneView: PhoneView =
    !selectedAgent && phoneView === "mail" ? "artifacts" : phoneView;

  const phoneHelpTopic: HelpTopicId =
    effectivePhoneView === "agents" || effectivePhoneView === "watch"
      ? "chat"
      : effectivePhoneView === "events"
        ? "hub"
        : effectivePhoneView;

  const resolvedQueuePersona = resolvedPersonaTranscriptRef.current;
  const queueDiagnosticSession = ownerRef.current.sessionId ??
    (resolvedQueuePersona && sameTranscriptOwner(resolvedQueuePersona.owner, ownerRef.current) ? resolvedQueuePersona.sessionId : null);
  const queueDiagnosticGeneration = (queueDiagnosticSession && activeHostedSession &&
    (activeHostedSession.vendor_session_id === queueDiagnosticSession || activeHostedSession.session_id === queueDiagnosticSession)
    ? activeHostedSession.hydration_generation
    : activeSession?.id === queueDiagnosticSession ? activeSession?.hosted_launch?.hydration_generation : null) ?? null;
  queueDiagnosticRouteRef.current = { sessionId: queueDiagnosticSession, generation: queueDiagnosticGeneration };
  const queueObservationCurrent = Boolean(metadataMatches && queueObservation &&
    queueObservation.sessionId === queueDiagnosticSession && queueObservation.generation === queueDiagnosticGeneration);
  const chatPaneElement = (
    <ChatPane
      projects={projects}
      agentName={selectedAgent?.name_key ?? null}
      agentDisplayName={selectedAgent?.display_name ?? null}
      agentRole={selectedAgent?.role ?? null}
      agentProject={selectedAgent?.project || null}
      agentExtraAreas={selectedAgent?.extra_areas}
      areas={areas}
      adapter={activeAdapter}
      model={activeModel}
      thinkingLevel={activeSession?.thinking_level ?? null}
      availableModels={
        activeSession?.available_models ??
        activeRoute?.available_models ??
        null
      }
      executionMode={
        activeSession?.execution_mode ?? activeRoute?.execution_mode
      }
      hydrationStatus={activeHydrationStatus}
      hydrationDispatched={activeHydrationDispatched}
      hydrationWarnings={activeHydrationWarnings}
      hostedVendorVersions={hostedVendorVersions}
      terminalTarget={terminalTarget}
      sessionId={activeSession?.id ?? activeSpunUp?.sessionId ?? null}
      turns={transcriptTurns}
      transcriptRefreshState={transcriptRefreshState}
      transcriptAvailability={snapshotMatches ? (transcriptSnapshot?.availability ?? null) : null}
      transcriptTruncated={snapshotMatches ? Boolean(transcriptSnapshot?.truncated) : false}
      transcriptTotalTurns={snapshotMatches ? (transcriptSnapshot?.totalTurns ?? null) : null}
      transcriptUnavailableReason={snapshotMatches ? (transcriptSnapshot?.unavailableReason ?? null) : null}
      onResetSession={handleResetSession}
      contextUsage={metadataMatches ? sessionContextUsage : null}
      quotaUsage={
        transcriptRefreshState === "denied"
          ? null
          : ((metadataMatches ? sessionQuotaUsage : null) ??
              activeSession?.quota_usage ??
              (!activeSession || activeRoute?.id === activeSession.id
                ? activeRoute?.quota_usage
                : null) ??
              null)
      }
      livenessState={activeLivenessState}
      isBusy={isSessionBusy}
      isWorking={isSessionWorking}
      inFlightUnconfirmed={inFlightUnconfirmed}
      queue={sessionQueue}
      queueEpoch={metadataMatches ? sessionQueueEpoch : undefined}
      queueUnavailable={sessionQueueUnavailable}
      uncertainPermissionFences={effectiveUncertainPermissionFences}
      uncertainPermissionFencesCount={effectiveUncertainPermissionFencesCount}
      queueObservationCurrent={queueObservationCurrent}
      queueObservationStartedSeq={queueObservationCurrent ? queueObservation?.startedSeq : undefined}
      queueDiagnosticScope={JSON.stringify([ownerRef.current, queueDiagnosticSession, queueDiagnosticGeneration])}
      loading={loading}
      wsConnected={wsConnected}
      agentSettingsOpen={agentSettingsOpen}
      onOpenAgentSettings={() => {
        setSettingsOriginMemento(null);
        setAgentSettingsOpen(true);
      }}
      onCloseAgentSettings={handleCloseAgentSettingsWithOrigin}
      returnToSettingsLabel={returnToSettingsLabel}
      onReturnToSettings={handleReturnToOriginSettings}
      authority={authority}
      splitView={splitView}
      onToggleSplitView={handleToggleSplitView}
      onOpenMobileRoster={
        isPhoneLayout ? () => navigatePhone("roster") : handleToggleLeftSidebar
      }
      mobileSidebarOpen={
        isPhoneLayout ? effectivePhoneView === "agents" : leftSidebarOpen
      }
      onRefresh={() => {
        void refreshSessionsAndTranscript();
        void refreshWireAndRoster();
      }}
      getPromptAuthEpoch={() => loggedOutRef.current ? null : ownerRef.current.authEpoch}
      onSendPrompt={handleSendPrompt}
      onSendQueuedNow={handleSendQueuedNow}
      onCancelQueued={handleCancelQueued}
      onUpdateQueued={handleUpdateQueued}
      onDecommissionSession={handleDecommissionSession}
      onInterruptSession={handleInterruptSession}
      onSetSessionModel={handleSetSessionModel}
      onOpenArtifact={handleOpenArtifact}
      onOpenHelpTopic={(topic) => {
        setHelpTopic(topic);
        setHelpDrawerOpen(true);
      }}
      sessionProtocol={activeAcpProps.sessionProtocol}
      acpSessionId={activeAcpProps.acpSessionId}
      acpTranscriptEpoch={activeAcpProps.acpTranscriptEpoch}
      acpConfig={activeAcpProps.acpConfig}
      acpOperationSupport={activeAcpProps.acpOperationSupport}
      acpUsage={activeAcpProps.acpUsage}
      acpPendingPermissions={activeAcpProps.acpPendingPermissions}
      wsClient={wsClient}
      apiClient={apiClient}
    />
  );

  const renderRosterSidebar = (embedded: boolean) => (
    <RosterSidebar
          roles={rosterRoles}
      projects={projects}
      areas={areas}
      showEmptyProjects={projectsFromHub}
      loading={loading}
      signedOut={!authority && (pairingOpen || authRequired)}
      agents={agents}
      routes={mergedRoutes}
      sessions={sessions}
      liveness={liveness}
      unreadByAgent={unreadByAgent}
      unreadSeverityByAgent={unreadSeverityByAgent}
      recoveryAttentionByAgent={authority?.tier === "owner" ? recoveryAttentionByAgent : undefined}
      vendorVersionChangedAgents={vendorVersionChangedAgents}
      onOpenRecoveryEvidence={(agentKey, sessionId, opener) => {
        if (authority?.tier !== "owner" || loggedOutRef.current) return;
        recoveryEvidenceOpener.current = opener;
        setRecoveryEvidenceTarget({ agentKey, sessionId });
      }}
      busyByAgent={effectiveBusyByAgent}
      contextUsageByAgent={effectiveContextUsageByAgent}
      quotaUsageByAgent={effectiveQuotaUsageByAgent}
      transcriptsByAgent={transcriptsByAgent}
      selectedAgentName={selectedAgent?.name_key ?? null}
      onSelectAgent={(nameKey) => {
        selectTranscriptAgent(nameKey);
        const nextKey = nameKey.trim().toLowerCase();
        if (nextKey !== selectedAgentNameRef.current.trim().toLowerCase()) {
          selectedAgentNameRef.current = nameKey;
          selectedSessionIdRef.current = null;
          setTranscriptTurns([]);
          setSessionQueue([]);
          setIsSessionBusy(false);
          setRawIsSessionWorking(undefined);
          setSessionContextUsage(contextUsageByAgent[nextKey] ?? null);
          setSessionQuotaUsage(quotaUsageByAgent[nextKey] ?? null);
        }
        setSelectedAgentName(nameKey);
        setSelectedSessionId(null);
        if (deviceLayoutRef.current === "phone") {
          setPhoneView("chat");
        } else {
          setMobileRosterOpen(false);
        }
        void refreshSessionsAndTranscript();
      }}
      onOpenAgentSettings={(nameKey) => {
        setSettingsOriginMemento(null);
        handleOpenAgentSettingsFor(nameKey);
      }}
      onOpenProjectSettings={(project, slug) => {
        setSettingsOriginMemento(null);
        setSettingsInitialProject(project);
        setSettingsInitialProjectFilter({ slug });
        setSettingsInitialTab(undefined);
        setSettingsInitialProjectSubTab(undefined);
        setSettingsInitialAgentsSubTab(undefined);
        setSettingsModalOpen(true);
      }}
      onOpenSettingsModal={() => {
        setSettingsOriginMemento(null);
        setSettingsInitialProject(null);
        setSettingsInitialProjectFilter(null);
        setSettingsInitialTab(undefined);
        setSettingsInitialProjectSubTab(undefined);
        setSettingsInitialAgentsSubTab(undefined);
        setSettingsModalOpen(true);
      }}
      onOpenHelpModal={() => {
        setHelpTopic(isPhoneLayout ? phoneHelpTopic : activeTab);
        setHelpDrawerOpen(true);
      }}
      themeMode={themeMode}
      onToggleTheme={handleToggleTheme}
      onOpenSpinUpModal={() => setSpinUpModalOpen(true)}
      isOpen={embedded ? false : mobileRosterOpen}
      isCollapsedDesktop={embedded || isTabletOverlay ? false : desktopSidebarCollapsed}
      onClose={
        embedded
          ? undefined
          : () => {
              setMobileRosterOpen(false);
              if (!isTabletOverlay) {
                setDesktopSidebarCollapsed(true);
              }
            }
      }
      leftPanelTab={leftPanelTab}
      onSelectLeftPanelTab={handleSelectLeftPanelTab}
      consoleContent={
        leftPanelTab !== "roster"
          ? renderSecondaryPane(leftPanelTab, embedded || leftSidebarOpen)
          : undefined
      }
      width={
        isMobileViewport || isTabletOverlay
          ? undefined
          : isTabletDocked
            ? tabletDockedWidth
            : effectiveLeftWidth
      }
      minWidth={isTabletDocked ? TABLET_MASTER_MIN_WIDTH_PX : undefined}
      onResizeStart={isTabletDocked || isTabletOverlay ? undefined : handleLeftResizeStart}
      onTouchResizeStart={
        isTabletDocked || isTabletOverlay ? undefined : handleLeftTouchResizeStart
      }
      embedded={embedded}
    />
  );

  const renderPhoneView = (): React.ReactNode => {
    switch (effectivePhoneView) {
      case "chat":
        return chatPaneElement;
      case "agents":
        return renderRosterSidebar(true);
      case "events":
        return renderSecondaryPane("triage");
      default:
        return renderSecondaryPane(effectivePhoneView);
    }
  };

  return (
    <div
      className="fd-cockpit"
      data-testid="ferrodeck-cockpit"
      data-viewport-panel-mode={viewportPanelMode}
      data-device-layout={deviceLayout}
      data-tablet-master={tabletMaster}
    >
      {isPhoneLayout ? (
        <PhoneShell
          roles={rosterRoles}
          view={effectivePhoneView}
          hasAgent={Boolean(selectedAgent)}
          onNavigate={setPhoneView}
          onBack={() => navigatePhone("chat")}
          selectedAgent={selectedAgent}
          sessions={mergedRoutes}
          selectedSessionId={activeSession?.id ?? null}
          onSelectSession={handleSelectSessionFromHeader}
          wsConnected={wsConnected}
          agentsUnread={Object.values(unreadByAgent).reduce((sum, n) => sum + n, 0)}
          actions={{
            themeMode,
            onToggleTheme: handleToggleTheme,
            onOpenSettings: handleOpenSettingsFromHeader,
            onOpenHelp: () => {
              setHelpTopic(phoneHelpTopic);
              setHelpDrawerOpen(true);
            },
            onOpenNodes: () => setNodesModalOpen(true),
            onOpenSpinUp: () => setSpinUpModalOpen(true),
            onOpenPairing: () => setPairingOpen(true),
            onLogout: handleLogout,
          }}
        >
          {renderPhoneView()}
        </PhoneShell>
      ) : (
        <>
          <ContextHeader
          roles={rosterRoles}
            selectedAgent={selectedAgent}
            sessions={mergedRoutes}
            selectedSessionId={activeSession?.id ?? null}
            onSelectSession={handleSelectSessionFromHeader}
            activeTab={activeTab}
            onSelectTab={handleSelectTab}
            splitView={splitView}
            onToggleSplitView={handleToggleSplitView}
            themeMode={themeMode}
            onToggleTheme={handleToggleTheme}
            authority={authority}
            wsConnected={wsConnected}
            onlineNodesCount={onlineNodesCount}
            onOpenNodesModal={() => setNodesModalOpen(true)}
            onOpenSettingsModal={handleOpenSettingsFromHeader}
            onOpenHelpModal={(tab) => {
              setHelpTopic(tab ?? activeTab);
              setHelpDrawerOpen(true);
            }}
            onOpenAgentSettings={() => {
              setSettingsOriginMemento(null);
              handleOpenAgentSettingsFor();
            }}
            onOpenSpinUpModal={() => setSpinUpModalOpen(true)}
            onOpenPairingModal={() => setPairingOpen(true)}
            onLogout={handleLogout}
            onOpenMobileRoster={handleToggleLeftSidebar}
            mobileSidebarOpen={leftSidebarOpen}
            leftPanelWidth={
              leftSidebarOpen && !isMobileViewport && !isTabletOverlay
                ? isTabletDocked
                  ? tabletDockedWidth
                  : effectiveLeftWidth
                : undefined
            }
          />

          <div className="fd-cockpit-body" data-testid="cockpit-body">
            {renderRosterSidebar(false)}

            <div className="fd-main">
              <main
                className={`fd-workspace${splitView ? " is-split" : ""}`}
                data-testid="cockpit-workspace"
                data-active-session-id={activeSession?.id}
                data-active-hosted-node-id={activeHostedSession?.node_id}
                data-active-hosted-role={activeHostedSession?.role}
              >
              {chatPaneElement}
              {splitView && (
                <>
                  <div
                    className="fd-right-split-backdrop"
                    data-testid="mobile-split-backdrop"
                    aria-hidden="true"
                    onClick={handleToggleSplitView}
                  />
                  <div
                    className="fd-pane fd-right-split-pane"
                    data-testid="right-split-panel"
                  style={{
                    width: `${Math.max(PANEL_MIN_WIDTH_PX, rightPanelWidth)}px`,
                    minWidth: `${Math.max(PANEL_MIN_WIDTH_PX, rightPanelWidth)}px`,
                    flex: `0 0 ${Math.max(PANEL_MIN_WIDTH_PX, rightPanelWidth)}px`,
                    position: "relative",
                  }}
                >
                  <div
                    data-testid="right-panel-resize-handle"
                    role="separator"
                    aria-orientation="vertical"
                    aria-label="Resize right panel"
                    title="Drag left or right to resize right panel"
                    onMouseDown={handleRightResizeStart}
                    onTouchStart={handleRightTouchResizeStart}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: "-6px",
                      bottom: 0,
                      width: "12px",
                      cursor: "col-resize",
                      zIndex: 25,
                      userSelect: "none",
                      touchAction: "none",
                    }}
                  />
                  <RightPanelHeader
                    selectedAgent={selectedAgent}
                    rightSplitTab={rightSplitTab}
                    onSelectTab={(tab) => {
                      setSecondaryTab(tab);
                      setActiveTab(tab);
                      setSplitView(true);
                      if (
                        typeof window !== "undefined" &&
                        window.innerWidth < THREE_PANEL_MIN_VIEWPORT_PX
                      ) {
                        setDesktopSidebarCollapsed(true);
                        setMobileRosterOpen(false);
                      }
                      void refreshSessionsAndTranscriptRef.current();
                    }}
                    onClose={handleToggleSplitView}
                  />
                  {renderSecondaryPane(rightSplitTab)}
                  </div>
                </>
              )}
              </main>
            </div>
          </div>
        </>
      )}

      {authority?.tier === "owner" && recoveryEvidenceTarget && (
        <RecoveryEvidenceDialog
          key={recoveryEvidenceTarget.sessionId}
          sessionId={recoveryEvidenceTarget.sessionId}
          apiClient={apiClient}
          returnFocusTo={recoveryEvidenceOpener}
          onClose={() => setRecoveryEvidenceTarget(null)}
        />
      )}

      <PairingModal
        isOpen={pairingOpen}
        onClose={() => setPairingOpen(false)}
        onPairWithCode={(code) => handlePair({ code })}
        onPairWithToken={(token) => handlePair({ token })}
        onAuthenticated={(auth) => {
          advanceTranscriptAuth();
          clearIdentitySnapshots();
          wireSocketOpenedRef.current = false;
          loggedOutRef.current = false;
          confirmedAuthEpochRef.current = ownerRef.current.authEpoch;
          setAuthRequired(false);
          if (auth) {
            setAuthority(auth);
          }
          wsClient.setToken(apiClient.getToken());
          wsClient.connect();
          setPairingOpen(false);
          void loadAllInitialState(true);
        }}
        apiClient={apiClient}
        error={pairingError}
      />

      <SpinUpAgentModal
        isOpen={spinUpModalOpen}
        onClose={() => {
          setSpinUpModalOpen(false);
          setSpinUpInitialProject(null);
        }}
        initialProject={spinUpInitialProject}
        projects={projects}
        nodes={nodes}
        defaultNodeId={
          nodes.find((n) => n.role === "hub")?.node_id ??
          nodes[0]?.node_id ??
          null
        }
        onSpinUp={handleSpinUpSession}
        acpOptIn={acpOptIn}
        apiClient={apiClient}
      />

      <SettingsModal
        isOpen={settingsModalOpen}
        onClose={() => {
          setSettingsModalOpen(false);
          setSettingsInitialProject(null);
          setSettingsInitialProjectFilter(null);
          setSettingsInitialTab(undefined);
          setSettingsInitialProjectSubTab(undefined);
          setSettingsInitialAgentsSubTab(undefined);
        }}
        initialProject={settingsInitialProject}
        initialProjectFilter={settingsInitialProjectFilter?.label}
        initialProjectFilterSlug={settingsInitialProjectFilter?.slug}
        initialTab={settingsInitialTab}
        initialProjectSubTab={settingsInitialProjectSubTab}
        initialAgentsSubTab={settingsInitialAgentsSubTab}
        agents={agents}
        areas={areas}
        authority={authority}
        wsConnected={wsConnected}
        onlineNodesCount={onlineNodesCount}
        activeCockpitTab={activeTab}
        onSelectCockpitTab={handleSelectTab}
        onOpenNodesModal={() => setNodesModalOpen(true)}
        onOpenSpinUpModal={(slug) => {
          setSpinUpInitialProject(slug ? { slug } : null);
          setSpinUpModalOpen(true);
        }}
        onOpenPairingModal={() => setPairingOpen(true)}
        onOpenAgentSettings={(nameKey, originMemento) => {
          setSettingsModalOpen(false);
          if (originMemento) {
            setSettingsOriginMemento(originMemento);
          }
          handleOpenAgentSettingsFor(nameKey);
        }}
        onLogout={handleLogout}
        onAgentsUpdated={() => void refreshWireAndRoster()}
        projects={projects}
        projectsFromHub={projectsFromHub}
        refreshProjects={refreshProjects}
        projectsError={projectsError}
        projectsLoaded={projectsLoaded}
        projectManagement={projectManagement}
        onProjectsChanged={() => void refreshProjects()}
        onDecommissionAgent={async (targetId, mode) => {
          const res = await apiClient.decommissionSession(targetId, mode);
          await Promise.all([
            refreshWireAndRoster(),
            refreshSessionsAndTranscript(),
          ]);
          return res;
        }}
        onBulkSessionAction={handleBulkSessionAction}
        themeMode={themeMode}
        onChangeThemeMode={handleChangeThemeMode}
        fontScalePct={fontScalePct}
        onChangeFontScalePct={handleChangeFontScalePct}
        showSafeAreaMargins={showSafeAreaMargins}
        onChangeShowSafeAreaMargins={(next) => {
          persistShowSafeAreaMargins(next);
          setShowSafeAreaMargins(next);
        }}
        onSettingsUpdated={(updated) => {
          if (
            updated.theme_preference === "dark" ||
            updated.theme_preference === "light" ||
            updated.theme_preference === "system"
          ) {
            persistThemeMode(updated.theme_preference);
            setThemeMode(updated.theme_preference);
          }
          if (updated.timezone) {
            setActiveTimeZone(updated.timezone);
          }
          if (typeof updated.acp_opt_in === "boolean") {
            setAcpOptIn(updated.acp_opt_in);
          }
        }}
        apiClient={apiClient}
        wsClient={wsClient}
      />

      <NodesModal
        isOpen={nodesModalOpen}
        onClose={() => setNodesModalOpen(false)}
        nodes={nodes}
        onRefreshNodes={refreshNodes}
        onCreateEnrollToken={(label, ttlSecs) =>
          apiClient.createNodeEnrollToken(label, ttlSecs)
        }
        onRevokeNode={async (nodeId) => {
          await apiClient.revokeNode(nodeId);
          setNodes((prev) => prev.filter((n) => n.node_id !== nodeId));
          await refreshNodes();
        }}
        apiClient={apiClient}
      />

      <HelpDrawer
        isOpen={helpDrawerOpen}
        activeTopic={helpTopic}
        onSelectTopic={setHelpTopic}
        onClose={() => setHelpDrawerOpen(false)}
      />

      {showSafeAreaMargins && (
        <div
          data-testid="ios-safe-area-overlay"
          style={{
            position: "fixed",
            top: 0,
            right: 0,
            bottom: 0,
            left: 0,
            pointerEvents: "none",
            zIndex: 9999,
            border: "2px dashed rgba(56, 189, 248, 0.85)",
            boxSizing: "border-box",
          }}
        >
          <div
            ref={safeAreaProbeRef}
            data-testid="ios-safe-area-probe"
            aria-hidden="true"
            style={{
              position: "fixed",
              top: 0,
              left: 0,
              width: 0,
              height: 0,
              paddingTop: "env(safe-area-inset-top, 0px)",
              paddingRight: "env(safe-area-inset-right, 0px)",
              paddingBottom: "env(safe-area-inset-bottom, 0px)",
              paddingLeft: "env(safe-area-inset-left, 0px)",
              pointerEvents: "none",
              visibility: "hidden",
              zIndex: -1,
            }}
          />
          <div
            data-testid="ios-safe-area-band-top"
            style={{
              position: "absolute",
              top: 0,
              left: 0,
              right: 0,
              height: `${Math.max(0, safeAreaMetrics.top)}px`,
              backgroundColor: "rgba(245, 158, 11, 0.22)",
              borderBottom: "2px dashed #F59E0B",
              boxSizing: "border-box",
            }}
          />
          <div
            data-testid="ios-safe-area-band-bottom"
            style={{
              position: "absolute",
              bottom: 0,
              left: 0,
              right: 0,
              height: `${Math.max(0, safeAreaMetrics.bottom)}px`,
              backgroundColor: "rgba(245, 158, 11, 0.22)",
              borderTop: "2px dashed #F59E0B",
              boxSizing: "border-box",
            }}
          />
          <div
            data-testid="ios-safe-area-band-left"
            style={{
              position: "absolute",
              top: 0,
              bottom: 0,
              left: 0,
              width: `${Math.max(0, safeAreaMetrics.left)}px`,
              backgroundColor: "rgba(56, 189, 248, 0.18)",
              borderRight:
                safeAreaMetrics.left > 0 ? "2px dashed #38BDF8" : "none",
              boxSizing: "border-box",
            }}
          />
          <div
            data-testid="ios-safe-area-band-right"
            style={{
              position: "absolute",
              top: 0,
              bottom: 0,
              right: 0,
              width: `${Math.max(0, safeAreaMetrics.right)}px`,
              backgroundColor: "rgba(56, 189, 248, 0.18)",
              borderLeft:
                safeAreaMetrics.right > 0 ? "2px dashed #38BDF8" : "none",
              boxSizing: "border-box",
            }}
          />
          <div
            data-testid="ios-safe-area-hud"
            className="fd-mono"
            style={{
              position: "fixed",
              top: `${Math.max(4, safeAreaMetrics.top + 4)}px`,
              left: "50%",
              transform: "translateX(-50%)",
              maxWidth: "calc(100vw - 12px)",
              backgroundColor: "rgba(10, 13, 18, 0.92)",
              border: "1px solid #F59E0B",
              borderRadius: "999px",
              padding: "2px 8px",
              fontSize: "10px",
              lineHeight: 1.35,
              color: "#FBBF24",
              display: "inline-flex",
              alignItems: "center",
              gap: "6px",
              whiteSpace: "nowrap",
              overflow: "hidden",
              textOverflow: "ellipsis",
              pointerEvents: "auto",
              zIndex: 10000,
              boxShadow: "0 4px 12px rgba(0, 0, 0, 0.55)",
            }}
          >
            <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
              Safe Margins: T:{safeAreaMetrics.top}px B:{safeAreaMetrics.bottom}px L:{safeAreaMetrics.left}px R:{safeAreaMetrics.right}px · Viewport: {safeAreaMetrics.width}×{safeAreaMetrics.height}px (dpr:{safeAreaMetrics.dpr})
            </span>
            <button
              type="button"
              data-testid="ios-safe-area-close-btn"
              aria-label="Hide iOS safe-area margins overlay"
              title="Hide iOS safe-area margins overlay"
              onClick={() => {
                persistShowSafeAreaMargins(false);
                setShowSafeAreaMargins(false);
              }}
              style={{
                border: "none",
                background: "rgba(245, 158, 11, 0.2)",
                color: "#FBBF24",
                borderRadius: "999px",
                padding: "0 5px",
                fontSize: "10px",
                fontWeight: 700,
                cursor: "pointer",
                lineHeight: 1.4,
                flexShrink: 0,
              }}
            >
              [×]
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export default App;
