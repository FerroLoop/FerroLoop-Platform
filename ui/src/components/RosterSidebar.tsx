import React, { useEffect, useMemo, useState } from "react";
import {
  resolveLivenessState,
  type AgentLivenessItem,
  type AgentRecord,
  type AreaRecord,
  type DiscoveredSessionSummary,
  type HostedRecoveryAttentionTarget,
  type SessionContextUsage,
  type SessionProtocolKind,
  type SessionQuotaUsage,
  type TranscriptTurn,
  type WireInboxItem,
  type ProjectSummary,
  type WireMessage,
} from "../types/api";
import { AreaBadge, areaReferenceIndex, CoverageChips, extraAreaKeys, projectReferenceKey } from "./AreaCoverage";
import { roleLabel } from "../hooks/useRoles";
import type { RoleRecord } from "../types/api";
import {
  evaluateQuotaStatus,
  resolveRosterStatusDot,
} from "../utils/quotaStatus";
import {
  estimateSessionContextUsage,
  formatContextMax,
  formatTokenCount,
  type EstimatedContextUsage,
} from "./ChatPane";

export const COLLAPSED_PROJECTS_STORAGE_KEY = "fd_collapsed_projects";
export const PINNED_PROJECTS_STORAGE_KEY = "fd_pinned_projects";
export const PINNED_AGENTS_STORAGE_KEY = "fd_pinned_agents";
export const COLLAPSED_PROJECT_OVERRIDES_KEY = "fd_collapsed_project_overrides";
export const PINNED_PROJECT_OVERRIDES_KEY = "fd_pinned_project_overrides";

export type UnreadSeverity = "normal" | "question" | "important";

export interface AgentUnreadSummary {
  count: number;
  severity: UnreadSeverity;
}

export function mergeUnreadSeverity(
  a: UnreadSeverity,
  b: UnreadSeverity,
): UnreadSeverity {
  if (a === "important" || b === "important") return "important";
  if (a === "question" || b === "question") return "question";
  return "normal";
}

export function formatUnreadBadgeLabel(
  count: number,
  severity: UnreadSeverity = "normal",
): string {
  if (severity === "important") return `${count}!`;
  if (severity === "question") return `${count}?`;
  return `${count}`;
}

export function getUnreadBadgeClass(
  severity: UnreadSeverity = "normal",
): string {
  return `fd-badge fd-unread-badge fd-unread-badge-${severity}`;
}

export function getUnreadBadgeStyle(
  severity: UnreadSeverity = "normal",
  compact = true,
): React.CSSProperties {
  const base: React.CSSProperties = compact
    ? { fontWeight: 700, fontSize: "10px", padding: "1px 5px" }
    : { fontWeight: 700, fontSize: "10px", padding: "1px 5px" };
  if (severity === "important") {
    return {
      ...base,
      backgroundColor: "var(--status-danger)",
      color: "#FFFFFF",
      borderColor: "var(--status-danger)",
    };
  }
  if (severity === "question") {
    return {
      ...base,
      backgroundColor: "var(--status-info)",
      color: "#0A0D12",
      borderColor: "var(--status-info)",
    };
  }
  return {
    ...base,
    backgroundColor: "var(--accent-primary)",
    color: "#0A0D12",
    borderColor: "var(--accent-primary)",
  };
}

export function classifyTextUnreadSeverity(text: string): UnreadSeverity {
  const trimmed = (text || "").trim();
  if (!trimmed) return "normal";
  const withoutNegated = trimmed.replace(
    /\b(no|zero|0|without)\s+(errors?|failures?|blockers?|failing|blocked)\b/gi,
    "",
  );
  if (
    /(?:^|\n)\s*(?:\[blocked\]|blocker\s*:|status\s*:\s*blocked|urgent\s*:|action required\s*:)/i.test(
      withoutNegated,
    ) ||
    /\b(?:needs?\s+(?:owner|operator|your)\s+(?:approval|decision|action|input)|cannot\s+proceed\s+without|blocked\s+on\s+(?:owner|operator|approval))\b/i.test(
      withoutNegated,
    )
  ) {
    return "important";
  }
  const paragraphs = trimmed
    .split(/\n\s*\n/)
    .map((p) => p.trim())
    .filter(Boolean);
  const lastParagraph = paragraphs[paragraphs.length - 1] ?? trimmed;
  if (trimmed.endsWith("?") || lastParagraph.includes("?")) {
    return "question";
  }
  return "normal";
}

export function classifyTurnUnreadSeverity(
  turn: TranscriptTurn,
): UnreadSeverity {
  let severity: UnreadSeverity = "normal";
  for (const tc of turn.tool_calls ?? []) {
    const name = (tc.name || "").trim();
    if (/ask_question|AskUserQuestion|question/i.test(name)) {
      severity = mergeUnreadSeverity(severity, "question");
    }
  }
  return mergeUnreadSeverity(
    severity,
    classifyTextUnreadSeverity(turn.content || ""),
  );
}

export function classifyWireUnreadSeverity(
  item: WireInboxItem | Partial<WireMessage>,
): UnreadSeverity {
  const msg = "message" in item && item.message ? item.message : (item as Partial<WireMessage>);
  const urgency = (msg.urgency || "").toLowerCase();
  const kind = (msg.kind || "").toLowerCase();
  if (urgency === "urgent" || kind === "approval_request") {
    return "important";
  }
  const textSeverity = mergeUnreadSeverity(
    classifyTextUnreadSeverity(msg.subject || ""),
    classifyTextUnreadSeverity(msg.body || ""),
  );
  if (textSeverity === "important") {
    return "important";
  }
  if (kind === "ask" || textSeverity === "question") {
    return "question";
  }
  return "normal";
}

const pinListeners = new Set<() => void>();

function readStorageStringSet(storageKey: string): Set<string> {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const raw = window.localStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return new Set(parsed.map((item) => String(item).trim().toLowerCase()).filter(Boolean));
        }
      }
    }
  } catch {
    // Ignore storage errors
  }
  return new Set();
}

function writeStorageValue(storageKey: string, value: unknown): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(storageKey, JSON.stringify(value));
    }
  } catch {
    // Ignore storage errors
  }
}

function notifyPinListeners(): void {
  for (const listener of pinListeners) listener();
}

interface ProjectPreferences {
  legacyLabels: ReadonlySet<string>;
  overrides: ReadonlyMap<string, boolean>;
}

function readProjectPreferences(legacyKey: string, overridesKey: string): ProjectPreferences {
  const overrides = new Map<string, boolean>();
  try {
    const raw = window.localStorage.getItem(overridesKey);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const [slug, value] of Object.entries(parsed)) {
        if (typeof value === "boolean") overrides.set(slug, value);
      }
    }
  } catch {
    // Ignore storage errors.
  }
  return { legacyLabels: readStorageStringSet(legacyKey), overrides };
}

function readPinnedProjects(): ProjectPreferences {
  return readProjectPreferences(PINNED_PROJECTS_STORAGE_KEY, PINNED_PROJECT_OVERRIDES_KEY);
}

export function readPinnedAgents(): Set<string> {
  return readStorageStringSet(PINNED_AGENTS_STORAGE_KEY);
}

export function isProjectPreferenceSet(
  preferences: ProjectPreferences,
  project: string,
  label: string | null = project,
): boolean {
  // Older preferences were keyed by display name. An explicit false also overrides them.
  return preferences.overrides.get(project.trim().toLowerCase()) ??
    (label !== null && preferences.legacyLabels.has(projectReferenceKey(label)));
}

export function togglePinnedProject(project: string, label: string | null = project): boolean {
  const key = project.trim().toLowerCase();
  if (!key) return false;
  const preferences = readPinnedProjects();
  const pinned = !isProjectPreferenceSet(preferences, key, label);
  const overrides = new Map(preferences.overrides);
  overrides.set(key, pinned);
  writeStorageValue(PINNED_PROJECT_OVERRIDES_KEY, Object.fromEntries(overrides));
  notifyPinListeners();
  return pinned;
}

export function togglePinnedAgent(agentKey: string): boolean {
  const key = agentKey.trim().toLowerCase();
  if (!key) return false;
  const next = readPinnedAgents();
  const pinned = !next.has(key);
  if (pinned) {
    next.add(key);
  } else {
    next.delete(key);
  }
  writeStorageValue(PINNED_AGENTS_STORAGE_KEY, Array.from(next));
  notifyPinListeners();
  return pinned;
}

export interface PinIconProps {
  pinned?: boolean;
  circled?: boolean;
  size?: number;
}

export const PinIcon: React.FC<PinIconProps> = ({
  pinned = false,
  circled = true,
  size = 16,
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
    style={{ display: "inline-block", verticalAlign: "middle", flexShrink: 0 }}
  >
    {circled && <circle cx="12" cy="12" r="10" />}
    <path d="M9 7h6l-1 4 2 2v1H8v-1l2-2-1-4z" />
    <line x1="12" y1="14" x2="12" y2="18" />
    {pinned && (
      <line
        x1="4.93"
        y1="4.93"
        x2="19.07"
        y2="19.07"
        data-testid="pin-icon-slash"
      />
    )}
  </svg>
);

export const ProjectSettingsIcon: React.FC<{ size?: number }> = ({
  size = 17,
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
    data-testid="project-settings-icon"
    style={{ display: "inline-block", verticalAlign: "middle", flexShrink: 0 }}
  >
    {/* Distinct hexagonal project-level nut shell + inner precision cog ring */}
    <polygon
      points="12 2 20.66 7 20.66 17 12 22 3.34 17 3.34 7"
      fill="currentColor"
      fillOpacity="0.14"
    />
    <circle cx="12" cy="12" r="3.5" />
    <line x1="12" y1="6.5" x2="12" y2="8.5" />
    <line x1="12" y1="15.5" x2="12" y2="17.5" />
    <line x1="7.2" y1="9.2" x2="8.9" y2="10.2" />
    <line x1="15.1" y1="13.8" x2="16.8" y2="14.8" />
    <line x1="16.8" y1="9.2" x2="15.1" y2="10.2" />
    <line x1="8.9" y1="13.8" x2="7.2" y2="14.8" />
  </svg>
);

export function usePinnedState(): {
  pinnedProjects: ProjectPreferences;
  pinnedAgents: Set<string>;
} {
  const [, setTick] = useState(0);
  useEffect(() => {
    const onChange = () => setTick((t) => t + 1);
    pinListeners.add(onChange);
    return () => {
      pinListeners.delete(onChange);
    };
  }, []);
  return {
    pinnedProjects: readPinnedProjects(),
    pinnedAgents: readPinnedAgents(),
  };
}

export function hasTrailingIncompleteWork(turns: TranscriptTurn[]): boolean {
  if (!turns || turns.length === 0) {
    return false;
  }
  const lastTurn = turns[turns.length - 1];
  if (!lastTurn) {
    return false;
  }
  const toolCalls = Array.isArray(lastTurn.tool_calls) ? lastTurn.tool_calls : [];
  const hasContent = (lastTurn.content || "").trim().length > 0;
  const hasThinking =
    lastTurn.thinking !== null &&
    lastTurn.thinking !== undefined &&
    String(lastTurn.thinking).trim().length > 0;
  return !(
    lastTurn.role === "assistant" &&
    toolCalls.length === 0 &&
    (hasContent || !hasThinking)
  );
}

interface ProjectGroup {
  key: string;
  label: string;
  displayLabel: string;
  parent: string | null;
  virtual: boolean;
  listed: boolean;
  unassigned: boolean;
  agents: EnrichedAgent[];
  children: ProjectGroup[];
}

function legacyProjectPreferenceLabel(
  group: ProjectGroup,
  references: ReturnType<typeof areaReferenceIndex>,
): string | null {
  return group.unassigned || references.isAmbiguousLabel(group.label) ? null : group.label;
}

// Matches MAX_AREA_DEPTH in crates/core/src/authority.rs.
const MAX_ROSTER_PARENT_DEPTH = 32;

function rosterProjectParent(group: ProjectGroup, groups: ReadonlyMap<string, ProjectGroup>) {
  let ancestor = group.parent;
  if (!ancestor) return null;
  const seen = new Set([group.key]);
  // A stale link, cycle, or excessively deep path leaves the group visible as a root.
  for (let depth = 0; ancestor && depth < MAX_ROSTER_PARENT_DEPTH; depth += 1) {
    if (seen.has(ancestor)) return null;
    const parent = groups.get(ancestor);
    if (!parent || parent.unassigned) return null;
    seen.add(ancestor);
    ancestor = parent.parent;
  }
  return ancestor ? null : group.parent;
}

function nestedProjectLabel(label: string, parentLabel: string): string {
  const separator = label.lastIndexOf("/");
  if (separator === -1) return label;
  const canonicalPath = (path: string) =>
    path.split("/").map((segment) => segment.trim()).join("/").normalize("NFC");
  return canonicalPath(label.slice(0, separator)) === canonicalPath(parentLabel)
    ? label.slice(separator + 1).trim() || label
    : label;
}

function summarizeProjectUnread(group: ProjectGroup, includeChildren: boolean): AgentUnreadSummary {
  const seen = new Set<string>();
  let count = 0;
  let severity: UnreadSeverity = "normal";
  const visit = (node: ProjectGroup) => {
    for (const agent of node.agents) {
      const key = agent.record.name_key.trim().toLowerCase();
      if (!agent.unreadCount || seen.has(key)) continue;
      seen.add(key);
      count += agent.unreadCount;
      severity = mergeUnreadSeverity(severity, agent.unreadSeverity);
    }
    if (includeChildren) node.children.forEach(visit);
  };
  visit(group);
  return { count, severity };
}

export interface RosterSidebarProps {
  roles?: readonly RoleRecord[];
  agents: AgentRecord[];
  areas?: readonly AreaRecord[];
  routes: DiscoveredSessionSummary[];
  sessions?: DiscoveredSessionSummary[];
  liveness: AgentLivenessItem[];
  unreadByAgent: Record<string, number | AgentUnreadSummary>;
  unreadSeverityByAgent?: Record<string, UnreadSeverity>;
  recoveryAttentionByAgent?: Record<string, HostedRecoveryAttentionTarget>;
  vendorVersionChangedAgents?: ReadonlySet<string>;
  onOpenRecoveryEvidence?: (agentKey: string, sessionId: string, opener: HTMLButtonElement) => void;
  busyByAgent?: Record<string, boolean>;
  transcriptsByAgent?: Record<string, TranscriptTurn[]>;
  contextUsageByAgent?: Record<string, SessionContextUsage | null>;
  quotaUsageByAgent?: Record<string, SessionQuotaUsage | null>;
  selectedAgentName: string | null;
  onSelectAgent: (nameKey: string) => void;
  onOpenAgentSettings?: (nameKey: string) => void;
  onOpenProjectSettings?: (project: string, slug: string) => void;
  onOpenSettingsModal?: () => void;
  onOpenHelpModal?: () => void;
  themeMode?: "dark" | "light" | "system";
  onToggleTheme?: () => void;
  onOpenSpinUpModal?: () => void;
  isOpen?: boolean;
  isCollapsedDesktop?: boolean;
  onClose?: () => void;
  leftPanelTab?: LeftPanelTab;
  onSelectLeftPanelTab?: (tab: LeftPanelTab) => void;
  consoleContent?: React.ReactNode;
  width?: number;
  /** Minimum inline width in px when `width` is set. Defaults to 360 (the desktop panel minimum). */
  minWidth?: number;
  onResizeStart?: (e: React.MouseEvent<HTMLDivElement>) => void;
  onTouchResizeStart?: (e: React.TouchEvent<HTMLDivElement>) => void;
  /**
   * Phone shell mode: roster content only, in flow at full width. No backdrop, close button,
   * resize handle or left-panel tab strip.
   */
  embedded?: boolean;
  /**
   * The shared project list. Every entry is a roster group, in list order; agents whose
   * `project` matches a slug or name (case-insensitive) go to that group. Defaults to `[]`.
   */
  projects?: readonly ProjectSummary[];
  /**
   * Show a list entry's group even when it has no agents (and no search is active).
   */
  showEmptyProjects?: boolean;
  /** True while initial roster data is loading. */
  loading?: boolean;
  /** True when the session is unauthenticated / signed out (e.g. after a 401). */
  signedOut?: boolean;
}

export type LeftPanelTab =
  | "roster"
  | "triage"
  | "terminal"
  | "hub"
  | "gate"
  | "state"
  | "watch";

export const LEFT_PANEL_TABS: Array<{ id: LeftPanelTab; label: string }> = [
  { id: "roster", label: "Agent Roster" },
  { id: "triage", label: "Events" },
  { id: "terminal", label: "Terminal" },
  { id: "hub", label: "Hub & Arch" },
  { id: "gate", label: "Vault & Gate" },
  { id: "state", label: "FerroState" },
  { id: "watch", label: "FerroWatch" },
];

function renderLeftPanelTabIcon(tabId: LeftPanelTab): React.ReactNode {
  switch (tabId) {
    case "triage":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2.25L14 13H2L8 2.25Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <line
            x1="8"
            y1="6.25"
            x2="8"
            y2="9.25"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <circle cx="8" cy="11.15" r="0.75" fill="currentColor" />
        </svg>
      );
    case "roster":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="6" cy="5.25" r="2.25" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M2 13C2 10.9 3.79 9.25 6 9.25C8.21 9.25 10 10.9 10 13"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <circle cx="11.5" cy="5.75" r="1.75" stroke="currentColor" strokeWidth="1.3" />
          <path
            d="M11.2 9.5C12.85 9.65 14.1 10.95 14.1 12.6"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
        </svg>
      );
    case "terminal":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="1.75"
            y="2.5"
            width="12.5"
            height="11"
            rx="1.8"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M4.5 6L6.75 8L4.5 10"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <line
            x1="8"
            y1="10"
            x2="11"
            y2="10"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "hub":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <polygon
            points="8 1.75 13.5 4.9 13.5 11.1 8 14.25 2.5 11.1 2.5 4.9"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <circle cx="8" cy="8" r="1.8" stroke="currentColor" strokeWidth="1.3" />
        </svg>
      );
    case "gate":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="3.25"
            y="7.25"
            width="9.5"
            height="6.5"
            rx="1.5"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M5.25 7.25V5.25C5.25 3.73 6.48 2.5 8 2.5C9.52 2.5 10.75 3.73 10.75 5.25V7.25"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "watch":
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M1.5 8H4L5.75 4.25L8.25 11.75L10.25 6.75L11.75 8H14.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state":
    default:
      return (
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <ellipse cx="8" cy="4" rx="5.25" ry="2" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M2.75 4V8C2.75 9.1 5.1 10 8 10C10.9 10 13.25 9.1 13.25 8V4"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M2.75 8V12C2.75 13.1 5.1 14 8 14C10.9 14 13.25 13.1 13.25 12V8"
            stroke="currentColor"
            strokeWidth="1.4"
          />
        </svg>
      );
  }
}

interface EnrichedAgent {
  record: AgentRecord;
  route: DiscoveredSessionSummary | null;
  sessionProtocol: SessionProtocolKind | null;
  livenessItem: AgentLivenessItem | null;
  livenessState: "alive" | "stale" | "dead";
  activityState: "working" | "idle" | "offline";
  adapter: string | null;
  model: string | null;
  quotaUsage: SessionQuotaUsage | null;
  unreadCount: number;
  unreadSeverity: UnreadSeverity;
  contextEstimate: EstimatedContextUsage;
}

export function formatRoleLabel(role: string, roles: readonly RoleRecord[] = []): string {
  return roleLabel(role.trim() || "member", roles);
}

export function getAdapterBadgeClass(adapter: string | null | undefined): string {
  if (!adapter) {
    return "fd-badge";
  }
  const lower = adapter.toLowerCase();
  if (lower.includes("muse")) return "fd-badge fd-adapter-muse";
  if (lower.includes("antigravity") || lower === "agy") return "fd-badge fd-adapter-antigravity";
  if (lower.includes("codex")) return "fd-badge fd-adapter-codex";
  if (lower.includes("claude")) return "fd-badge fd-adapter-claude";
  if (lower.includes("grok")) return "fd-badge fd-adapter-grok";
  return "fd-badge";
}

const INACTIVE_SESSION_STATUSES = new Set([
  "completed",
  "exited",
  "dead",
  "stopped",
  "decommissioned",
  "failed",
  "terminated",
]);

export function isLiveSessionStatus(status?: string | null): boolean {
  const normalized = (status ?? "").trim().toLowerCase();
  if (!normalized) return true;
  return !INACTIVE_SESSION_STATUSES.has(normalized);
}

function formatPersonaDisplayName(persona: string): string {
  const trimmed = persona.trim();
  if (!trimmed) return "Unknown";
  if (trimmed.toLowerCase() === "jarvis") return "JARVIS";
  if (trimmed === trimmed.toLowerCase()) {
    return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  }
  return trimmed;
}

function inferSessionProject(
  session: DiscoveredSessionSummary,
  projects: readonly ProjectSummary[],
  references: ReturnType<typeof areaReferenceIndex>,
): string {
  const explicitProject = (
    (session as { project?: string | null }).project ?? ""
  ).trim();
  if (explicitProject) {
    return explicitProject;
  }
  const cwd = (session.cwd ?? "").trim().replace(/\/+$/, "");
  if (cwd) {
    for (const proj of projects) {
      const projPath = (proj.path ?? "").trim().replace(/\/+$/, "");
      if (projPath && (cwd === projPath || cwd.startsWith(`${projPath}/`))) {
        return proj.slug;
      }
    }
    const segments = cwd.split("/").filter(Boolean);
    for (let i = segments.length - 1; i >= 0; i--) {
      const segment = segments[i];
      const matched = references.resolve(segment);
      if (matched) return matched.slug;
      if (references.isAmbiguousLabel(segment)) return segment;
    }
    const lastSeg = segments[segments.length - 1];
    if (lastSeg) {
      return lastSeg;
    }
  }
  return "Workspace";
}

export const RosterSidebar: React.FC<RosterSidebarProps> = ({
  roles = [],
  agents = [],
  routes = [],
  sessions = [],
  liveness = [],
  unreadByAgent = {},
  unreadSeverityByAgent,
  recoveryAttentionByAgent,
  vendorVersionChangedAgents,
  onOpenRecoveryEvidence,
  busyByAgent,
  transcriptsByAgent,
  contextUsageByAgent,
  quotaUsageByAgent,
  selectedAgentName,
  onSelectAgent,
  onOpenAgentSettings,
  onOpenProjectSettings,
  onOpenSettingsModal,
  onOpenHelpModal,
  onOpenSpinUpModal,
  isOpen = false,
  isCollapsedDesktop = false,
  onClose,
  leftPanelTab,
  onSelectLeftPanelTab,
  consoleContent,
  width,
  minWidth = 360,
  onResizeStart,
  onTouchResizeStart,
  embedded = false,
  projects = [],
  areas = [],
  showEmptyProjects = false,
  loading = false,
  signedOut = false,
}) => {
  const [internalLeftTab, setInternalLeftTab] = useState<LeftPanelTab>("roster");
  const effectiveLeftTab: LeftPanelTab = embedded
    ? "roster"
    : (leftPanelTab ?? internalLeftTab);
  const handleSelectLeftTab = (tab: LeftPanelTab) => {
    setInternalLeftTab(tab);
    onSelectLeftPanelTab?.(tab);
  };
  const activeLeftLabel =
    LEFT_PANEL_TABS.find((t) => t.id === effectiveLeftTab)?.label ?? "Agent Roster";
  const [searchQuery, setSearchQuery] = useState("");
  const { pinnedProjects, pinnedAgents } = usePinnedState();
  const virtualBadgePrefix = React.useId();
  const [collapsedProjects, setCollapsedProjects] = useState(() =>
    readProjectPreferences(COLLAPSED_PROJECTS_STORAGE_KEY, COLLAPSED_PROJECT_OVERRIDES_KEY),
  );

  const areaReferences = useMemo(() => areaReferenceIndex(projects, areas), [projects, areas]);

  const toggleProjectGroup = (key: string, label: string | null) => {
    setCollapsedProjects((prev) => {
      const overrides = new Map(prev.overrides);
      overrides.set(key, !isProjectPreferenceSet(prev, key, label));
      writeStorageValue(COLLAPSED_PROJECT_OVERRIDES_KEY, Object.fromEntries(overrides));
      return { ...prev, overrides };
    });
  };

  const enrichedAgents = useMemo<EnrichedAgent[]>(() => {
    const baseAgents = agents;

    const routeMap = new Map<string, DiscoveredSessionSummary>();
    for (const r of routes) {
      const personaKey = (r.persona ?? "").trim().toLowerCase();
      if (!personaKey || personaKey === "unknown") continue;
      const existing = routeMap.get(personaKey);
      if (!existing || (!isLiveSessionStatus(existing.status) && isLiveSessionStatus(r.status))) {
        routeMap.set(personaKey, r);
      }
    }
    const sessionMap = new Map<string, DiscoveredSessionSummary>();
    for (const s of sessions ?? []) {
      const personaKey = (s.persona ?? "").trim().toLowerCase();
      if (!personaKey || personaKey === "unknown") continue;
      const existing = sessionMap.get(personaKey);
      if (!existing || (!isLiveSessionStatus(existing.status) && isLiveSessionStatus(s.status))) {
        sessionMap.set(personaKey, s);
      }
    }

    const livenessMap = new Map<string, AgentLivenessItem>();
    for (const item of liveness) {
      const key = item.agent.trim().toLowerCase();
      if (key) {
        livenessMap.set(key, item);
      }
    }

    const seenKeys = new Set<string>();
    const merged: AgentRecord[] = [];
    for (const ag of baseAgents) {
      const key = ag.name_key.trim().toLowerCase();
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        merged.push(ag);
      }
    }

    // Also include any agents reported in liveness, sessions, or routes that weren't in baseAgents
    for (const [key, item] of livenessMap.entries()) {
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        merged.push({
          id: `urn:fl:agent:${key}`,
          name_key: key,
          display_name: formatPersonaDisplayName(item.agent),
          project: item.project || "Workspace",
          role: item.role || "assistant",
          status: "active",
        });
      }
    }

    for (const [key, sess] of sessionMap.entries()) {
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        const rawRole = ((sess as { role?: string | null }).role ?? "").trim();
        merged.push({
          id: `urn:fl:agent:${key}`,
          name_key: key,
          display_name: formatPersonaDisplayName(sess.persona ?? key),
          project: inferSessionProject(sess, projects, areaReferences),
          role: rawRole || "assistant",
          status: "active",
        });
      }
    }

    for (const [key, route] of routeMap.entries()) {
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        const rawRole = ((route as { role?: string | null }).role ?? "").trim();
        merged.push({
          id: `urn:fl:agent:${key}`,
          name_key: key,
          display_name: formatPersonaDisplayName(route.persona ?? key),
          project: inferSessionProject(route, projects, areaReferences),
          role: rawRole || "assistant",
          status: "active",
        });
      }
    }

    return merged.map((record) => {
      const key = record.name_key.trim().toLowerCase();
      const route = routeMap.get(key) ?? null;
      const matchedSession = sessionMap.get(key) ?? route;
      const livenessItem = livenessMap.get(key) ?? null;
      const hasLiveRoute = Boolean(route && isLiveSessionStatus(route.status));
      const hasLiveSession = Boolean(
        matchedSession && isLiveSessionStatus(matchedSession.status),
      );
      const hasRoute = Boolean(
        hasLiveRoute || hasLiveSession || livenessItem?.has_route,
      );
      const baseLivenessState = resolveLivenessState(
        livenessItem?.verdict,
        hasRoute,
      );
      const livenessState =
        baseLivenessState === "dead" &&
        (hasLiveSession || hasLiveRoute) &&
        !livenessItem?.has_route
          ? "alive"
          : baseLivenessState;
      const adapter =
        route?.adapter ?? matchedSession?.adapter ?? livenessItem?.adapter ?? null;
      const rawUnread = unreadByAgent[key] ?? unreadByAgent[record.name_key];
      const unreadCount =
        typeof rawUnread === "object" && rawUnread !== null
          ? rawUnread.count
          : typeof rawUnread === "number"
            ? rawUnread
            : 0;
      const unreadSeverity: UnreadSeverity =
        typeof rawUnread === "object" && rawUnread !== null
          ? rawUnread.severity
          : (unreadSeverityByAgent?.[key] ??
            unreadSeverityByAgent?.[record.name_key] ??
            "normal");

      const explicitBusy =
        busyByAgent?.[key] ?? busyByAgent?.[record.name_key];
      const agentTurns =
        transcriptsByAgent?.[key] ?? transcriptsByAgent?.[record.name_key];
      const isWorking =
        explicitBusy !== undefined
          ? explicitBusy
          : agentTurns
            ? hasTrailingIncompleteWork(agentTurns)
            : false;
      const activityState: "working" | "idle" | "offline" = isWorking
        ? "working"
        : livenessState === "alive"
          ? "idle"
          : "offline";

      const explicitContextUsage =
        contextUsageByAgent?.[key] ??
        contextUsageByAgent?.[record.name_key] ??
        matchedSession?.context_usage ??
        route?.context_usage ??
        null;
      const contextEstimate = estimateSessionContextUsage(
        agentTurns ?? [],
        explicitContextUsage,
      );
      const quotaUsage =
        quotaUsageByAgent?.[key] ??
        quotaUsageByAgent?.[record.name_key] ??
        matchedSession?.quota_usage ??
        route?.quota_usage ??
        null;
      const model = matchedSession?.model ?? route?.model ?? null;
      const sessionProtocol =
        matchedSession?.session_protocol ?? route?.session_protocol ?? null;

      return {
        record,
        route: route ?? matchedSession,
        sessionProtocol,
        livenessItem,
        livenessState,
        activityState,
        adapter,
        model,
        quotaUsage,
        unreadCount,
        unreadSeverity,
        contextEstimate,
      };
    });
  }, [
    agents,
    routes,
    sessions,
    liveness,
    projects,
    areaReferences,
    unreadByAgent,
    unreadSeverityByAgent,
    busyByAgent,
    transcriptsByAgent,
    contextUsageByAgent,
    quotaUsageByAgent,
  ]);

  const groupedByProject = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    const groups = new Map<string, ProjectGroup>();
    const listOrder = new Map<string, number>();
    const addGroup = (
      key: string,
      label: string,
      virtual: boolean,
      listed: boolean,
      parent?: string | null,
      unassigned = false,
    ) => {
      let group = groups.get(key);
      if (!group) {
        group = {
          key,
          label,
          displayLabel: label,
          virtual,
          listed,
          unassigned,
          parent: typeof parent === "string" ? parent.trim().toLowerCase() || null : null,
          agents: [],
          children: [],
        };
        groups.set(key, group);
      }
      return group;
    };

    const areaByKey = new Map(areas.map((area) => [projectReferenceKey(area.area_key), area]));
    for (const { slug, label, virtual, project } of areaReferences.bySlug.values()) {
      if (project) listOrder.set(slug, listOrder.size);
      // An explicitly flat project wins over an older roster snapshot.
      const parent = project?.parent === undefined ? areaByKey.get(slug)?.parent : project.parent;
      addGroup(slug, label, virtual, Boolean(project) || parent !== undefined, parent);
    }

    // Only a stored project can be a parent. Agent assignments can add fallback roots below.
    const roots: ProjectGroup[] = [];
    for (const group of groups.values()) {
      const parentKey = rosterProjectParent(group, groups);
      const parent = parentKey ? groups.get(parentKey) : undefined;
      if (parent) {
        parent.children.push(group);
        group.displayLabel = nestedProjectLabel(group.label, parent.label);
      } else {
        roots.push(group);
      }
    }

    for (const item of enrichedAgents) {
      const { record, adapter } = item;
      const agentGroups = new Set(
        [record.project || "Workspace", ...extraAreaKeys(record)].map((rawProject) => {
          const slug = areaReferences.resolve(rawProject)?.slug ?? projectReferenceKey(rawProject);
          const known = groups.get(slug);
          if (known) return known;
          const label = rawProject.trim();
          const unassigned = areaReferences.isAmbiguousLabel(label);
          const group = addGroup(slug, unassigned ? `${label} (unassigned)` : label, false, false, null, unassigned);
          roots.push(group);
          return group;
        }),
      );
      const matches = !query ||
        record.name_key.toLowerCase().includes(query) ||
        record.display_name.toLowerCase().includes(query) ||
        record.project.toLowerCase().includes(query) ||
        Array.from(agentGroups).some(({ key, label }) =>
          key.includes(query) || label.toLowerCase().includes(query)
        ) ||
        record.role.toLowerCase().includes(query) ||
        formatRoleLabel(record.role, roles).toLowerCase().includes(query) ||
        adapter?.toLowerCase().includes(query);
      if (matches) for (const group of agentGroups) group.agents.push(item);
    }

    const byProjectOrder = (a: ProjectGroup, b: ProjectGroup) => {
      const isPinned = (group: ProjectGroup) => !group.unassigned && isProjectPreferenceSet(
        pinnedProjects, group.key, legacyProjectPreferenceLabel(group, areaReferences),
      );
      const aPinned = isPinned(a);
      const bPinned = isPinned(b);
      if (aPinned !== bPinned) return aPinned ? -1 : 1;
      const aIdx = listOrder.get(a.key) ?? Infinity;
      const bIdx = listOrder.get(b.key) ?? Infinity;
      if (aIdx !== bIdx) return aIdx - bIdx;
      return a.label.localeCompare(b.label);
    };
    const visible = (nodes: ProjectGroup[]): ProjectGroup[] => nodes
      .filter((group) => {
        group.children = visible(group.children);
        group.agents.sort((a, b) => {
          const aPinned = pinnedAgents.has(a.record.name_key.trim().toLowerCase());
          const bPinned = pinnedAgents.has(b.record.name_key.trim().toLowerCase());
          if (aPinned !== bPinned) return aPinned ? -1 : 1;
          return a.record.display_name.localeCompare(b.record.display_name);
        });
        return group.agents.length > 0 || group.children.length > 0 ||
          (showEmptyProjects && group.listed && !query);
      })
      .sort(byProjectOrder);
    return visible(roots);
  }, [
    enrichedAgents,
    searchQuery,
    pinnedProjects,
    pinnedAgents,
    showEmptyProjects,
    roles,
    areas,
    areaReferences,
  ]);

  const selectedKey = (selectedAgentName ?? "").trim().toLowerCase();

  return (
    <>
      {isOpen && !embedded && (
        <div
          className="fd-sidebar-backdrop"
          data-testid="mobile-sidebar-backdrop"
          onClick={onClose}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fd-sidebar${embedded ? " fd-sidebar-embedded" : ""}${isOpen ? " is-open" : ""}${isCollapsedDesktop ? " is-desktop-collapsed" : ""}`}
        aria-label="Agent Roster"
        data-testid="roster-sidebar"
        data-mobile-open={isOpen ? "true" : "false"}
        data-desktop-collapsed={isCollapsedDesktop ? "true" : "false"}
        data-left-panel-tab={effectiveLeftTab}
        data-embedded={embedded ? "true" : undefined}
        style={
          width && !embedded
            ? {
                width: `${Math.max(minWidth, width)}px`,
                minWidth: `${Math.max(minWidth, width)}px`,
              }
            : undefined
        }
      >
        {!embedded && (
        <div
          data-testid="left-panel-header"
          role="tablist"
          aria-label="Left Panel Views"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            padding: "6px 10px",
            borderBottom: "1px solid var(--border-subtle)",
            backgroundColor: "var(--bg-surface)",
            flexShrink: 0,
            minHeight: "40px",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              minWidth: 0,
              overflow: "hidden",
              flex: "1 1 auto",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "3px",
                flexShrink: 0,
              }}
            >
              {LEFT_PANEL_TABS.map((tab) => {
                const isActive = effectiveLeftTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    aria-label={tab.label}
                    title={tab.label}
                    data-testid={`left-panel-tab-${tab.id}`}
                    className={`fd-btn${isActive ? " fd-btn-active" : ""}`}
                    style={{ padding: "5px 6px", lineHeight: 1 }}
                    onClick={() => handleSelectLeftTab(tab.id)}
                  >
                    {renderLeftPanelTabIcon(tab.id)}
                  </button>
                );
              })}
            </div>

            <span
              data-testid="left-panel-active-title"
              style={{
                fontWeight: 600,
                fontSize: "12px",
                color: "var(--text-primary)",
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
              {activeLeftLabel}
            </span>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: "6px", flexShrink: 0 }}>
            <div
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
              <span className="fd-badge" title="Registered Workspace Agents">
                {enrichedAgents.length} agents
              </span>
              {onOpenSpinUpModal && (
                <button
                  type="button"
                  className="fd-btn fd-btn-primary"
                  data-testid="spin-up-agent-btn"
                  onClick={onOpenSpinUpModal}
                  style={{ padding: "3px 8px", fontSize: "11px" }}
                >
                  + New Agent
                </button>
              )}
            </div>
            {onClose && (
              <button
                type="button"
                className="fd-btn"
                onClick={onClose}
                aria-label="Close Roster"
                style={{ padding: "2px 6px" }}
              >
                ✕
              </button>
            )}
          </div>
        </div>
        )}

        {effectiveLeftTab === "roster" ? (
          <>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: "8px",
                padding: "8px 12px",
                borderBottom: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-surface)",
                flexShrink: 0,
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "8px",
                }}
              >
                <strong
                  data-testid="left-panel-pane-title"
                  style={{ fontSize: "14px", color: "var(--text-primary)" }}
                >
                  Agent Roster
                </strong>
                {!embedded && (
                  <button
                    type="button"
                    className="fd-btn"
                    data-testid="roster-triage-toggle-btn"
                    onClick={() => handleSelectLeftTab("triage")}
                    style={{ padding: "2px 8px", fontSize: "11px" }}
                  >
                    Events
                  </button>
                )}
              </div>
              <input
                type="search"
                className="fd-input"
                placeholder="Search agents, projects, adapters..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{ width: "100%" }}
              />
            </div>

            <div className="fd-scroll" style={{ padding: "10px 8px" }}>
        {groupedByProject.length === 0 ? (
          <div
            data-testid="roster-empty-state"
            style={{
              padding: "20px 12px",
              color: "var(--text-muted)",
              textAlign: "center",
              fontSize: "12px",
            }}
          >
            {searchQuery.trim()
              ? "No matching agents found."
              : signedOut
                ? "Sign in to view the workspace agent roster."
                : loading
                  ? "Loading agent roster…"
                  : "No matching agents found."}
          </div>
        ) : (
          groupedByProject.map(function renderProject(group): React.ReactNode {
            const { key, label: project, displayLabel, agents: items, children, virtual, unassigned } = group;
            const projectLower = projectReferenceKey(project);
            const legacyLabel = legacyProjectPreferenceLabel(group, areaReferences);
            const collapseKey = unassigned ? `unassigned:${key}` : key;
            const isGroupCollapsed = isProjectPreferenceSet(collapsedProjects, collapseKey, legacyLabel);
            const isGroupPinned = !unassigned && isProjectPreferenceSet(pinnedProjects, key, legacyLabel);
            const virtualBadgeId = virtual ? `${virtualBadgePrefix}-${encodeURIComponent(key)}` : undefined;
            const { count: projectUnread, severity: projectSeverity } =
              summarizeProjectUnread(group, isGroupCollapsed);

            return (
              <div
                key={key}
                className="fd-roster-project-group"
                data-testid={`project-group-${projectLower}`}
                data-pinned={isGroupPinned ? "true" : "false"}
                style={{ marginBottom: "14px" }}
              >
                <div
                  data-testid={`project-header-row-${projectLower}`}
                  style={{
                    padding: "4px 10px",
                    border: "1px solid transparent",
                    fontSize: "11px",
                    fontWeight: 700,
                    textTransform: "uppercase",
                    letterSpacing: "0.05em",
                    color: "var(--text-muted)",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "6px",
                  }}
                >
                  <button
                    type="button"
                    data-testid={`project-group-toggle-${projectLower}`}
                    aria-expanded={!isGroupCollapsed}
                    aria-label={project}
                    aria-describedby={virtualBadgeId}
                    title={project}
                    onClick={() => toggleProjectGroup(collapseKey, legacyLabel)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      background: "transparent",
                      border: "none",
                      padding: 0,
                      color: "inherit",
                      fontSize: "inherit",
                      fontWeight: "inherit",
                      textTransform: "inherit",
                      letterSpacing: "inherit",
                      cursor: "pointer",
                      textAlign: "left",
                      flex: 1,
                      minWidth: 0,
                    }}
                  >
                    <span style={{ fontSize: "10px", width: "10px", display: "inline-block" }}>
                      {isGroupCollapsed ? "▸" : "▾"}
                    </span>
                    {isGroupPinned && (
                      <span
                        data-testid={`project-pinned-indicator-${projectLower}`}
                        title="Pinned Project"
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          color: "var(--accent-primary)",
                        }}
                      >
                        <PinIcon circled={false} size={12} />
                      </span>
                    )}
                    <span
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {displayLabel}
                    </span>
                    {virtual && (
                      <span id={virtualBadgeId} className="fd-badge" style={{ borderStyle: "dashed" }}>
                        virtual
                      </span>
                    )}
                  </button>

                  <div style={{ display: "flex", alignItems: "center", gap: "4px", flexShrink: 0 }}>
                    {projectUnread > 0 && (
                      <span
                        data-testid={`project-unread-badge-${projectLower}`}
                        data-severity={projectSeverity}
                        className={getUnreadBadgeClass(projectSeverity)}
                        title={`${projectUnread} unread message${projectUnread === 1 ? "" : "s"} in ${project}`}
                        style={getUnreadBadgeStyle(projectSeverity, true)}
                      >
                        {formatUnreadBadgeLabel(projectUnread, projectSeverity)}
                      </span>
                    )}
                    {!unassigned && (
                      <button
                        type="button"
                        className="fd-gear-btn fd-roster-project-gear-btn"
                        data-testid={`project-settings-btn-${projectLower}`}
                        title={`Project settings for ${project}`}
                        aria-label={`Project settings for ${project}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenProjectSettings?.(project, key);
                        }}
                        style={{
                          border: "none",
                          background: "transparent",
                          width: "24px",
                          height: "24px",
                          padding: 0,
                          display: "inline-flex",
                          alignItems: "center",
                          justifyContent: "center",
                          lineHeight: 1,
                          color: "var(--accent-primary)",
                          cursor: "pointer",
                          flexShrink: 0,
                        }}
                      >
                        <ProjectSettingsIcon size={17} />
                      </button>
                    )}
                  </div>
                </div>

                {!isGroupCollapsed && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "5px" }}>
                    {items.map(({ record, sessionProtocol, livenessState, activityState, adapter, model, quotaUsage, unreadCount, unreadSeverity, contextEstimate }) => {
                      const primaryReference = record.project || "Workspace";
                      const primarySlug = areaReferences.resolve(primaryReference)?.slug ?? projectReferenceKey(primaryReference);
                      const key = record.name_key.toLowerCase();
                      const isSelected = key === selectedKey;
                      const isAgentPinned = pinnedAgents.has(key);
                      const recoveryAttention = recoveryAttentionByAgent?.[key];
                      const recoveryLabel = recoveryAttention?.phase === "exhausted"
                        ? "Hosted session recovery exhausted"
                        : "Hosted session recovery in progress";
                      const quotaEval = evaluateQuotaStatus({
                        quotaUsage,
                        vendor: adapter,
                        model,
                      });
                      const dotPresentation = resolveRosterStatusDot(
                        livenessState,
                        quotaEval,
                      );
                      const dotClass = dotPresentation.className;
                      const activityTitle =
                        activityState === "working"
                          ? "Activity: Working (Busy)"
                          : activityState === "idle"
                            ? "Activity: Idle (Online)"
                            : "Activity: Offline";
                      const activityColor =
                        activityState === "working"
                          ? "var(--status-warning)"
                          : activityState === "idle"
                            ? "var(--status-online)"
                            : "var(--text-muted)";
                      const activityBg =
                        activityState === "working"
                          ? "rgba(245, 166, 35, 0.14)"
                          : activityState === "idle"
                            ? "rgba(16, 185, 129, 0.12)"
                            : "transparent";
                      const activityBorder =
                        activityState === "working"
                          ? "1px solid var(--status-warning)"
                          : activityState === "idle"
                            ? "1px solid rgba(16, 185, 129, 0.45)"
                            : "1px solid var(--border-subtle)";

                      const contextPct =
                        contextEstimate.percent === null
                          ? null
                          : Math.max(0, Math.min(100, contextEstimate.percent));
                      const ringRadius = 5.5;
                      const ringCircumference = 2 * Math.PI * ringRadius;
                      const ringDashOffset =
                        ringCircumference * (1 - (contextPct ?? 0) / 100);
                      const ringColor =
                        contextPct === null
                          ? "var(--text-muted)"
                          : contextPct >= 80
                            ? "var(--status-danger)"
                            : contextPct >= 50
                              ? "var(--status-stale)"
                              : "#60A5FA";
                      const contextAssumed = contextEstimate.source === "assumed";
                      const contextTitle =
                        contextPct === null || contextEstimate.maxTokens === null
                          ? contextEstimate.usedTokens === null
                            ? "Context: no data from the hub"
                            : `Context used: about ${formatTokenCount(contextEstimate.usedTokens)} tokens (window not reported)`
                          : `Context used: ${contextPct}% (${formatTokenCount(contextEstimate.usedTokens ?? 0)} / ${formatContextMax(contextEstimate.maxTokens, contextEstimate.source)}${contextAssumed ? ")" : " tokens)"}`;

                      return (
                        <div
                          key={record.id || record.name_key}
                          role="button"
                          tabIndex={0}
                          data-testid={`agent-row-${key}`}
                          data-pinned={isAgentPinned ? "true" : "false"}
                          onClick={() => {
                            onSelectAgent(record.name_key);
                          }}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              onSelectAgent(record.name_key);
                            }
                          }}
                          style={{
                            width: "100%",
                            textAlign: "left",
                            padding: "8px 10px",
                            borderRadius: "var(--radius-md)",
                            border: isSelected
                              ? "1px solid var(--border-accent)"
                              : "1px solid var(--border-subtle)",
                            backgroundColor: isSelected ? "var(--accent-subtle)" : "transparent",
                            color: "var(--text-primary)",
                            cursor: "pointer",
                            display: "flex",
                            flexDirection: "column",
                            gap: "5px",
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: "6px",
                            }}
                          >
                            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                              <span
                                data-testid={`liveness-dot-${key}`}
                                data-liveness-state={livenessState}
                                data-quota-state={quotaEval.status}
                                data-quota-reason={quotaEval.reasonKind}
                                data-quota-pool={quotaEval.poolLabel ?? undefined}
                                className={dotClass}
                                title={dotPresentation.accessibleLabel}
                                aria-label={dotPresentation.accessibleLabel}
                              />
                              <span style={{ fontWeight: 600, fontSize: "13px" }}>
                                {record.display_name}
                              </span>
                              {isAgentPinned && (
                                <span
                                  data-testid={`agent-pinned-indicator-${key}`}
                                  title="Pinned Agent"
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    color: "var(--accent-primary)",
                                  }}
                                >
                                  <PinIcon circled={false} size={13} />
                                </span>
                              )}
                            </div>

                            <div style={{ display: "flex", alignItems: "center", gap: "4px" }}>
                              {vendorVersionChangedAgents?.has(key) && (
                                <span
                                  role="img"
                                  aria-label={`Hosted vendor version changed for ${record.display_name}`}
                                  title="Hosted vendor version changed"
                                  className="fd-hosted-vendor-version-warning"
                                >
                                  ⚠
                                </span>
                              )}
                              {recoveryAttention && onOpenRecoveryEvidence && (
                                <button
                                  type="button"
                                  aria-label={`${recoveryLabel} for ${record.display_name}. View evidence`}
                                  aria-haspopup="dialog"
                                  title={`${recoveryLabel}. View evidence`}
                                  className="fd-badge"
                                  onClick={(event) => {
                                    event.stopPropagation();
                                    onOpenRecoveryEvidence(key, recoveryAttention.sessionId, event.currentTarget);
                                  }}
                                  onKeyDown={(event) => {
                                    if (event.key === "Enter" || event.key === " ") event.stopPropagation();
                                  }}
                                  style={{
                                    ...getUnreadBadgeStyle(recoveryAttention.phase === "exhausted" ? "important" : "question"),
                                    color: "#0A0D12",
                                    cursor: "pointer",
                                    justifyContent: "center",
                                    minWidth: 24,
                                    minHeight: 24,
                                  }}
                                >
                                  !
                                </button>
                              )}
                              {unreadCount > 0 && (
                                <span
                                  data-testid={`unread-badge-${key}`}
                                  data-severity={unreadSeverity}
                                  className={getUnreadBadgeClass(unreadSeverity)}
                                  style={getUnreadBadgeStyle(unreadSeverity, false)}
                                >
                                  {formatUnreadBadgeLabel(unreadCount, unreadSeverity)}
                                </span>
                              )}
                              <button
                                type="button"
                                className="fd-gear-btn fd-roster-gear-btn"
                                data-testid={`agent-settings-btn-${key}`}
                                title={`Settings for ${record.display_name}`}
                                aria-label={`Settings for ${record.display_name}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onSelectAgent(record.name_key);
                                  onOpenAgentSettings?.(record.name_key);
                                }}
                                style={{
                                  border: "none",
                                  background: "transparent",
                                  width: "36px",
                                  height: "36px",
                                  margin: "-6px -4px",
                                  padding: 0,
                                  display: "inline-flex",
                                  alignItems: "center",
                                  justifyContent: "center",
                                  fontSize: "20px",
                                  lineHeight: 1,
                                  color: "var(--text-muted)",
                                  cursor: "pointer",
                                  flexShrink: 0,
                                }}
                              >
                                ⚙
                              </button>
                            </div>
                          </div>

                          <div
                            data-testid={`agent-meta-row-${key}`}
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: "6px",
                              paddingLeft: "16px",
                              flexWrap: "wrap",
                            }}
                          >
                            <div
                              data-testid={`agent-status-group-${key}`}
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "6px",
                                flexShrink: 0,
                              }}
                            >
                              <span
                                data-testid={`activity-tag-${key}`}
                                data-activity={activityState}
                                title={activityTitle}
                                aria-label={activityTitle}
                                className="fd-badge"
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  justifyContent: "center",
                                  padding: "2px 5px",
                                  lineHeight: 1,
                                  color: activityColor,
                                  backgroundColor: activityBg,
                                  border: activityBorder,
                                }}
                              >
                                {activityState === "working" ? (
                                  <svg
                                    width="11"
                                    height="11"
                                    viewBox="0 0 16 16"
                                    fill="none"
                                    aria-hidden="true"
                                  >
                                    <path
                                      d="M1.5 8H4.2L6 4L9.2 12L11.2 6.8L12.5 8H14.5"
                                      stroke="currentColor"
                                      strokeWidth="1.6"
                                      strokeLinecap="round"
                                      strokeLinejoin="round"
                                    />
                                  </svg>
                                ) : activityState === "idle" ? (
                                  <svg
                                    width="11"
                                    height="11"
                                    viewBox="0 0 16 16"
                                    fill="none"
                                    aria-hidden="true"
                                  >
                                    <circle
                                      cx="8"
                                      cy="8"
                                      r="5.5"
                                      stroke="currentColor"
                                      strokeWidth="1.5"
                                    />
                                    <path
                                      d="M5.6 8.2L7.3 9.9L10.6 6.4"
                                      stroke="currentColor"
                                      strokeWidth="1.5"
                                      strokeLinecap="round"
                                      strokeLinejoin="round"
                                    />
                                  </svg>
                                ) : (
                                  <svg
                                    width="11"
                                    height="11"
                                    viewBox="0 0 16 16"
                                    fill="none"
                                    aria-hidden="true"
                                  >
                                    <circle
                                      cx="8"
                                      cy="8"
                                      r="5.5"
                                      stroke="currentColor"
                                      strokeWidth="1.4"
                                      strokeDasharray="2.2 2.2"
                                    />
                                    <line
                                      x1="5.5"
                                      y1="8"
                                      x2="10.5"
                                      y2="8"
                                      stroke="currentColor"
                                      strokeWidth="1.4"
                                      strokeLinecap="round"
                                    />
                                  </svg>
                                )}
                              </span>

                              <span
                                role="img"
                                data-testid={`context-ring-${key}`}
                                data-percent={
                                  contextPct === null ? undefined : String(contextPct)
                                }
                                data-source={contextEstimate.source ?? "unknown"}
                                title={contextTitle}
                                aria-label={contextTitle}
                                className="fd-badge"
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: "4px",
                                  padding: "1px 5px",
                                  lineHeight: 1,
                                }}
                              >
                                <svg
                                  width="12"
                                  height="12"
                                  viewBox="0 0 16 16"
                                  fill="none"
                                  aria-hidden="true"
                                  style={{ flexShrink: 0 }}
                                >
                                  <circle
                                    cx="8"
                                    cy="8"
                                    r={ringRadius}
                                    stroke="var(--border-strong, rgba(148, 163, 184, 0.35))"
                                    strokeWidth="2.2"
                                  />
                                  <circle
                                    data-testid={`context-ring-arc-${key}`}
                                    cx="8"
                                    cy="8"
                                    r={ringRadius}
                                    stroke={ringColor}
                                    strokeWidth="2.2"
                                    strokeLinecap="round"
                                    strokeDasharray={ringCircumference}
                                    strokeDashoffset={ringDashOffset}
                                    transform="rotate(-90 8 8)"
                                  />
                                </svg>
                                <span
                                  className="fd-mono"
                                  style={{
                                    fontSize: "10px",
                                    whiteSpace: "nowrap",
                                    color:
                                      contextPct === null
                                        ? "var(--text-muted)"
                                        : contextPct >= 80
                                          ? "var(--status-danger)"
                                          : contextPct >= 50
                                            ? "var(--status-stale)"
                                            : "var(--text-secondary)",
                                  }}
                                >
                                  {contextPct === null
                                    ? contextEstimate.usedTokens === null
                                      ? "n/a"
                                      : `~${formatTokenCount(contextEstimate.usedTokens)} tok`
                                    : `${contextAssumed ? "~" : ""}${contextPct}%`}
                                </span>
                              </span>
                            </div>

                            <div
                              className="fd-roster-agent-identity"
                              data-testid={`agent-identity-group-${key}`}
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "6px",
                                flexWrap: "wrap",
                                minWidth: 0,
                              }}
                            >
                              <span className="fd-badge" data-testid={`role-badge-${key}`}>
                                {formatRoleLabel(record.role, roles)}
                              </span>
                              {primarySlug !== group.key && <span className="fd-badge">also covers</span>}
                              <AreaBadge slug={primaryReference} references={areaReferences} primary />
                              <CoverageChips agent={record} references={areaReferences} />
                              {adapter && (
                                <span
                                  data-testid={`adapter-pill-${key}`}
                                  className={getAdapterBadgeClass(adapter)}
                                >
                                  {adapter}
                                </span>
                              )}
                              {sessionProtocol === "acp_v1_stdio" && (
                                <span
                                  data-testid={`roster-acp-badge-${key}`}
                                  className="fd-badge fd-mono"
                                  title="Experimental ACP (stdio) session transport"
                                  style={{
                                    fontSize: "9.5px",
                                    backgroundColor: "rgba(245, 158, 11, 0.16)",
                                    borderColor: "rgba(245, 158, 11, 0.45)",
                                    color: "#FBBF24",
                                  }}
                                >
                                  ACP Experimental
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                    {children.length > 0 && (
                      <div className="fd-roster-project-children">
                        {children.map(renderProject)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
            </div>
          </>
        ) : (
          <div
            data-testid="left-panel-console-body"
            style={{
              flex: 1,
              minHeight: 0,
              display: "flex",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            {consoleContent}
          </div>
        )}

        <div
          data-testid="roster-global-controls"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            padding: "8px 12px",
            borderTop: "1px solid var(--border-subtle)",
            backgroundColor: "var(--bg-surface)",
            flexShrink: 0,
          }}
        >
          <button
            type="button"
            data-testid="settings-modal-btn"
            className="fd-btn"
            onClick={() => onOpenSettingsModal?.()}
            title="Open Settings (Agents, System, Products, Accessibility, Auth)"
            style={{
              flex: 1,
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "6px",
              fontSize: "12px",
              padding: "4px 8px",
            }}
          >
            <span
              className="fd-gear-icon"
              aria-hidden="true"
              style={{ fontSize: "20px", lineHeight: 1 }}
            >
              ⚙
            </span>{" "}
            Settings
          </button>
          <button
            type="button"
            data-testid="context-help-btn"
            aria-label="Open Contextual Help"
            title="Contextual Help for current view"
            className="fd-btn fd-help-icon-btn"
            onClick={() => onOpenHelpModal?.()}
            style={{ padding: "4px 8px", fontSize: "11.5px" }}
          >
            ?
          </button>
        </div>

        {!embedded && onResizeStart && (
        <div
          data-testid="left-panel-resize-handle"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize left panel"
          title="Drag left or right to resize left panel"
          onMouseDown={onResizeStart}
          onTouchStart={onTouchResizeStart}
          style={{
            position: "absolute",
            top: 0,
            right: "-6px",
            bottom: 0,
            width: "12px",
            cursor: "col-resize",
            zIndex: 25,
            userSelect: "none",
            touchAction: "none",
          }}
        />
        )}
      </aside>
    </>
  );
};
