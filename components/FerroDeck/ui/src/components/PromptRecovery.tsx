import { useEffect, useId, useRef, useState } from "react";
import { HubApiError, type HubApiClient } from "../api/client";
import type { PromptRecoveryDraft } from "../types/api";
import "./PromptRecovery.css";

export function PromptRecovery({ apiClient }: { apiClient: HubApiClient }) {
  const titleId = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const refreshButton = useRef<HTMLButtonElement>(null);
  const request = useRef<AbortController | null>(null);
  const [drafts, setDrafts] = useState<PromptRecoveryDraft[] | null>(null);
  const [pending, setPending] = useState<"load" | "dismiss" | null>(null);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => () => request.current?.abort(), []);

  async function run(
    kind: "load" | "dismiss",
    action: (signal: AbortSignal) => Promise<void>,
  ) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setPending(kind);
    setError("");
    setStatus("");
    try {
      await action(controller.signal);
    } catch (err) {
      if (controller.signal.aborted) return;
      const status = err instanceof HubApiError ? err.status : undefined;
      if (status === 401 || status === 403) {
        setDrafts(null);
        setError("Owner access is required to review drafts.");
      } else if (status === 409) {
        setError("This draft changed or was dismissed. Refresh recovery to review the current drafts.");
      } else {
        setError(kind === "load"
          ? "Could not load prompt recovery."
          : "Could not confirm dismissal. Refresh recovery to check the current drafts.");
      }
    } finally {
      if (request.current === controller) {
        request.current = null;
        setPending(null);
        if (kind === "dismiss" && dialog.current?.open) refreshButton.current?.focus();
      }
    }
  }

  async function refresh() {
    await run("load", async (signal) => {
      setDrafts(null);
      const snapshot = await apiClient.getPromptRecovery(signal);
      if (!signal.aborted) setDrafts(snapshot.drafts);
    });
  }

  async function dismiss(draft: PromptRecoveryDraft) {
    if (error) return;
    await run("dismiss", async (signal) => {
      await apiClient.dismissPromptRecovery(draft, signal);
      if (signal.aborted) return;
      setDrafts((prior) => prior?.filter((current) => current.id !== draft.id) ?? null);
      setStatus("Draft dismissed.");
    });
  }

  return (
    <>
      <button type="button" className="fd-btn" aria-haspopup="dialog" onClick={() => {
        dialog.current?.showModal();
        void refresh();
      }}>
        Prompt recovery
      </button>
      <dialog
        ref={dialog}
        className="fd-prompt-recovery"
        aria-labelledby={titleId}
        onClose={() => {
          request.current?.abort();
          request.current = null;
          setPending(null);
          setDrafts(null);
        }}
      >
        <header>
          <h2 id={titleId}>Prompt recovery</h2>
          <button type="button" className="fd-btn" onClick={() => dialog.current?.close()}>Close</button>
        </header>
        <p>Review drafts by original session. An unconfirmed prompt may already have reached the agent. Dismissal removes the draft from this view.</p>
        <button
          type="button"
          className="fd-btn"
          ref={refreshButton}
          aria-disabled={pending !== null}
          onClick={() => void refresh()}
        >
          Refresh recovery
        </button>
        <p role="status">
          {pending === "load" ? "Loading drafts…" : pending === "dismiss" ? "Dismissing draft…" : status}
        </p>
        {error && <p role="alert">{error}</p>}
        {drafts?.length === 0 && <p>No drafts to review.</p>}
        {!!drafts?.length && (
          <ul className="fd-prompt-recovery-list">
            {drafts.map((draft) => {
              const { persona, session_id: sessionId, registered_at: registeredAt } = draft.registration;
              const attempted = draft.attempted_route;
              return (
                <li key={draft.id}>
                  <details>
                    <summary>
                      {draft.outcome === "refused" ? "Delivery refused" : "Delivery unconfirmed"} · {persona ?? sessionId}
                    </summary>
                    <p>Original session <code>{sessionId}</code></p>
                    {registeredAt && <p>Route recorded <time dateTime={registeredAt}>{registeredAt}</time></p>}
                    {attempted && (
                      <>
                        {attempted.session_id ? (
                          <p>Attempted session <code>{attempted.session_id}</code>{attempted.persona && <> · {attempted.persona}</>}</p>
                        ) : (
                          <p>Attempted route {attempted.persona}</p>
                        )}
                        {attempted.registered_at && (
                          <p>Attempted route recorded <time dateTime={attempted.registered_at}>{attempted.registered_at}</time></p>
                        )}
                      </>
                    )}
                    <p>From {draft.by} · <time dateTime={draft.created_at}>{draft.created_at}</time></p>
                    <p>{draft.detail}</p>
                    <p className="fd-prompt-recovery-text">{draft.prompt}</p>
                    {draft.attachments.length > 0 && (
                      <ul aria-label="Attachments">{draft.attachments.map((attachment) => (
                        <li key={attachment.path}>{attachment.name}</li>
                      ))}</ul>
                    )}
                    <button
                      type="button"
                      className="fd-btn"
                      disabled={pending !== null || !!error}
                      onClick={() => void dismiss(draft)}
                    >
                      Dismiss draft
                    </button>
                  </details>
                </li>
              );
            })}
          </ul>
        )}
      </dialog>
    </>
  );
}
