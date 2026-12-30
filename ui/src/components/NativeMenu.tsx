import { useEffect, useId, useRef, useState } from "react";
import { HubApiError, type HubApiClient } from "../api/client";

export interface NativeMenuTarget {
  session_id: string;
  generation: string;
}

const actions = {
  up: "Move up",
  down: "Move down",
  confirm: "Confirm selection",
  cancel: "Send Escape",
};
type Action = keyof typeof actions;
const keys = Object.keys(actions) as Action[];
interface View extends NativeMenuTarget {
  view_id: string;
  contents: string;
  rows: number;
  cols: number;
  cursor_row: number;
  cursor_col: number;
  expires_in_ms: number;
  actions: Action[];
}

interface Props {
  apiClient: Pick<HubApiClient, "request">;
  target: NativeMenuTarget;
}

function matches(reply: NativeMenuTarget, target: NativeMenuTarget) {
  return reply.session_id === target.session_id && reply.generation === target.generation;
}

function usable(view: View, target: NativeMenuTarget) {
  return matches(view, target) && typeof view.view_id === "string" && view.view_id.trim() &&
    typeof view.contents === "string" && view.contents.trim() &&
    [view.rows, view.cols, view.cursor_row, view.cursor_col, view.expires_in_ms].every(Number.isSafeInteger) &&
    view.cursor_row >= 0 && view.cursor_row < view.rows && view.cursor_col >= 0 && view.cursor_col < view.cols &&
    view.expires_in_ms > 0 && view.expires_in_ms <= 30_000 &&
    Array.isArray(view.actions) && view.actions.length === keys.length && keys.every((key) => view.actions.includes(key));
}

const unknown = "Input outcome is unknown. Refresh and check the terminal before deciding what to do next.";
const stale = "The terminal view has changed or expired. Refresh to review it again.";

export function NativeMenu({ target, apiClient }: Props) {
  const title = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const inFlight = useRef<AbortController | null>(null);
  const [view, setView] = useState<(View & { deadline: number }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const path = "/api/v1/hosted-sessions/" + encodeURIComponent(target.session_id) + "/native-menu";

  useEffect(() => () => inFlight.current?.abort(), []);
  useEffect(() => {
    if (!view) return;
    const timer = window.setTimeout(() => {
      setView(null);
      setStatus(stale);
    }, Math.max(0, view.deadline - Date.now()));
    return () => window.clearTimeout(timer);
  }, [view]);

  function dismiss() {
    inFlight.current?.abort();
    inFlight.current = null;
    setBusy(false);
    setView(null);
    dialog.current?.close();
  }

  // A view authorizes at most one explicit key. Only a confirmed write triggers a fresh read.
  async function review(action?: Action) {
    if (inFlight.current) return;
    if (action && (!view || view.deadline <= Date.now())) {
      setView(null);
      setStatus(stale);
      return;
    }
    const controller = new AbortController();
    inFlight.current = controller;
    const signal = controller.signal;
    setBusy(true);
    setView(null);
    let receipt = "";
    try {
      if (action && view) {
        setStatus("Sending one key…");
        const reply = await apiClient.request<NativeMenuTarget & { outcome: string }>(path, {
          method: "POST", signal, redirect: "error",
          body: JSON.stringify({ generation: target.generation, view_id: view.view_id, action }),
        });
        if (signal.aborted) return;
        if (!matches(reply, target) || reply.outcome !== "written") {
          setStatus(matches(reply, target) && reply.outcome === "not_written"
            ? "No input was written. Refresh to review the terminal." : unknown);
          return;
        }
        receipt = "Key written to the terminal. Check the CLI response. ";
      }
      setStatus(receipt + "Reading terminal…");
      const started = Date.now();
      const screen = await apiClient.request<View>(path + "?generation=" + encodeURIComponent(target.generation), {
        cache: "no-store", signal, redirect: "error",
      });
      if (signal.aborted) return;
      const deadline = started + screen.expires_in_ms;
      if (!usable(screen, target) || deadline <= Date.now() || screen.view_id === view?.view_id) {
        setStatus(receipt + "Live terminal unavailable. Refresh to try again.");
        return;
      }
      setView({ ...screen, deadline });
      setStatus(receipt);
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof HubApiError && error.status === 409) {
        setStatus(receipt + (error.message.includes("no supported CLI version evidence")
          ? "Terminal navigation requires a supported CLI version for this launch." : stale));
      } else {
        setStatus(receipt + (action && !receipt ? unknown : "Live terminal unavailable. Refresh to try again."));
      }
    } finally {
      if (!signal.aborted) {
        inFlight.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <>
      <button type="button" className="fd-btn" aria-haspopup="dialog" onClick={() => {
        dialog.current?.showModal();
        void review();
      }}>Review terminal</button>
      <dialog ref={dialog} className="fd-native-menu" aria-labelledby={title}
        onCancel={(event) => { event.preventDefault(); dismiss(); }}
        onKeyDown={(event) => event.stopPropagation()}>
        <header>
          <h2 id={title}>Live native terminal</h2>
          <button type="button" className="fd-btn" onClick={dismiss}>Close</button>
        </header>
        <code>{target.session_id}</code>
        <p>Review the screen before sending a key. Only the buttons below send input to the CLI.</p>
        {view && (
          <>
            <pre tabIndex={0} aria-label="Terminal screen" className="fd-mono">{view.contents}</pre>
            <span>{view.cols} × {view.rows} · Cursor row {view.cursor_row + 1}, column {view.cursor_col + 1}</span>
          </>
        )}
        <div role="status">{status}</div>
        <footer>
          <button type="button" className="fd-btn" disabled={busy} onClick={() => void review()}>Refresh terminal</button>
          {view && keys.map((action) => (
            <button key={action} className="fd-btn" type="button" onClick={() => void review(action)}>
              {actions[action]}
            </button>
          ))}
        </footer>
      </dialog>
    </>
  );
}
