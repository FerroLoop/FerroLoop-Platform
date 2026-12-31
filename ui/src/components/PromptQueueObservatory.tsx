import { useEffect, useState } from "react";
import type { HubApiClient } from "../api/client";

const POLL_MS = 60_000;
const STUCK_MS = 5 * 60_000;

interface Snapshot {
  queue_epoch: string;
  refusal_history?: "complete" | "partial" | "unavailable";
  queue: {
    id: string;
    session_id: string;
    source?: "operator" | "wire" | string;
    intended_codex_thread_id?: string | null;
    state: "pending" | "sending" | "refused" | "unconfirmed";
    codex_thread_unavailable: "archived" | "unloaded" | null;
    unconfirmed_age_ms: number | null;
  }[];
  unconfirmed_dispatches: {
    session_id: string;
    id: string;
    age_ms: number | null;
  }[];
  native_claim_refusals: {
    challenger: string;
    owner: string;
    adapter: string;
    identity_digest: string;
    last_seen_at: string;
  }[] | null;
  legacy_registration_refusals: {
    challenger: string;
    adapter: string;
    reason: string;
    last_seen_at: string;
  }[];
}

interface Finding {
  key: string;
  message: string;
}

function qualifyingFindings(snapshot: Snapshot): Finding[] {
  const result: Finding[] = [];
  for (const item of snapshot.queue) {
    if (item.codex_thread_unavailable === "archived") {
      const thread = item.intended_codex_thread_id;
      result.push({
        key: JSON.stringify(["archived", item.id, thread]),
        message: "Queue archive refusal from earlier dispatch · "
          + (thread ? "Codex thread " + thread : "queue record " + item.id),
      });
    }
    if (item.state === "unconfirmed" && item.unconfirmed_age_ms !== null
      && item.unconfirmed_age_ms >= STUCK_MS) {
      result.push({
        key: JSON.stringify(["queued", item.id, item.session_id]),
        message: "Stuck unconfirmed delivery · " + item.session_id,
      });
    }
  }
  for (const dispatch of snapshot.unconfirmed_dispatches) {
    if (dispatch.age_ms === null || dispatch.age_ms < STUCK_MS) continue;
    result.push({
      key: JSON.stringify(["direct", dispatch.session_id, dispatch.id]),
      message: "Stuck unconfirmed delivery · " + dispatch.session_id,
    });
  }
  return result;
}

export function PromptQueueObservatory({ apiClient }: { apiClient: HubApiClient }) {
  const [observation, setObservation] = useState<{
    snapshot: Snapshot;
    alerts: Finding[];
  } | null>(null);

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    let active: AbortController | undefined;
    let deadline: ReturnType<typeof setTimeout>;
    let previous: { epoch: string; keys: Set<string> } | undefined;

    async function poll() {
      const abort = new AbortController();
      active = abort;
      deadline = setTimeout(() => abort.abort(), 10_000);
      try {
        const snapshot = await apiClient.request<Snapshot>("/api/v1/doctor/prompt-queue", {
          signal: abort.signal,
          cache: "no-store",
        });
        if (stopped) return;
        const observed = qualifyingFindings(snapshot);
        const precedingKeys = previous?.epoch === snapshot.queue_epoch ? previous?.keys : undefined;
        const alerts = precedingKeys
          ? observed.filter((finding) => precedingKeys.has(finding.key))
          : [];
        previous = { epoch: snapshot.queue_epoch, keys: new Set(observed.map(({ key }) => key)) };
        setObservation({ snapshot, alerts });
      } catch {
        if (stopped) return;
        previous = undefined;
        setObservation(null);
      } finally {
        clearTimeout(deadline);
        if (!stopped) timer = setTimeout(() => void poll(), POLL_MS);
      }
    }

    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
      clearTimeout(deadline);
      active?.abort();
    };
  }, [apiClient]);

  const snapshot = observation?.snapshot;
  const archiveCount = snapshot?.queue.filter(({ codex_thread_unavailable }) => codex_thread_unavailable === "archived").length ?? 0;
  const historicalCount = snapshot?.native_claim_refusals?.length ?? 0;
  const legacyCount = snapshot?.legacy_registration_refusals.length ?? 0;
  const queuedUnconfirmed = snapshot?.queue.filter(({ state }) => state === "unconfirmed") ?? [];
  const totalUnconfirmed = queuedUnconfirmed.length + (snapshot?.unconfirmed_dispatches.length ?? 0);
  const ageUnknown = queuedUnconfirmed.filter(({ unconfirmed_age_ms }) => unconfirmed_age_ms === null).length
    + (snapshot?.unconfirmed_dispatches.filter(({ age_ms }) => age_ms === null).length ?? 0);
  const operatorCount = snapshot?.queue.filter(({ source }) => source === "operator").length ?? 0;
  const wireCount = snapshot?.queue.filter(({ source }) => source === "wire").length ?? 0;
  const hasSourceBreakdown = operatorCount > 0 || wireCount > 0;

  return (
    <section aria-labelledby="prompt-queue-observatory-title" style={{ overflowWrap: "anywhere" }}>
      <h3 id="prompt-queue-observatory-title">Prompt Queue Observatory</h3>
      {snapshot ? (
        <>
          <p>
            {snapshot.queue.filter(({ state }) => state === "pending").length} waiting ·{" "}
            {snapshot.queue.filter(({ state }) => state === "sending").length} sending ·{" "}
            {snapshot.queue.filter(({ state }) => state === "refused").length} refused ·{" "}
            {totalUnconfirmed} unconfirmed
          </p>
          {hasSourceBreakdown && (
            <p data-testid="queue-observatory-sources">
              Sources: {operatorCount} operator · {wireCount} wire
            </p>
          )}
          {totalUnconfirmed > 0 && (
            <p data-testid="queue-observatory-unconfirmed-note">
              Unconfirmed items are held without automatic retry until verified.
            </p>
          )}
          <p>
            {archiveCount} recorded archive refusal{archiveCount === 1 ? "" : "s"}
            {ageUnknown > 0 && " · unconfirmed age unknown for " + ageUnknown}
          </p>
          <p>Route refusal history {snapshot.refusal_history ?? "unknown"}</p>
          {historicalCount > 0 && (
            <p>{historicalCount} historical native claim refusal{historicalCount === 1 ? "" : "s"}</p>
          )}
          {legacyCount > 0 && (
            <p>{legacyCount} earlier route registration refusal{legacyCount === 1 ? "" : "s"}</p>
          )}
        </>
      ) : <p>Queue evidence unknown.</p>}
      <div role="status">
        {observation && observation.alerts.length > 0 && (
          <ul>
            {observation.alerts.map(({ key, message }) => <li key={key}>{message}</li>)}
          </ul>
        )}
      </div>
    </section>
  );
}
