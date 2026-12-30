import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { HubApiClient } from "../api/client";
import type { HubWsClient } from "../api/ws";
import {
  ChatPane,
  allocateQueueTimelineSeq,
  clearUnconfirmedQueuedPrompts,
  isComposerHeldPrompt,
  isTransientBusyHold,
  sessionDeliveryReceipts,
  sessionDraftMemory,
  sessionSendErrors,
  transientBusyHoldText,
} from "../components/ChatPane";
import {
  codexSendNowReceipt,
  composerHoldDetail,
  isPromptDeliveryFailure,
  promptDeliveryStatus,
  type PromptResponse,
  type QueuedOperatorPrompt,
} from "../types/api";
import { TEST_WORKSPACE_AGENTS } from "./fixtures/testAgents";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function mountAppForCodexSession(
  sessionId: string,
  initialRead: (url: string) => Promise<Response>,
) {
  let read = initialRead;
  let sessionListener: ((frame: unknown) => void) | undefined;
  const sessions = [
    {
      id: sessionId,
      source: "route",
      adapter: "codex",
      persona: "ferris",
      status: "active",
      updated_at: "2026-12-30T06:00:00Z",
    },
  ];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/auth/session")) {
      return jsonResponse({
        authenticated: true,
        authority: { tier: "owner", login: "owner" },
      });
    }
    if (url.includes("/transcript")) return read(url);
    if (url.endsWith("/agents")) {
      return jsonResponse({ agents: TEST_WORKSPACE_AGENTS, routes: [] });
    }
    if (url.endsWith("/sessions")) {
      return jsonResponse({ sessions });
    }
    return jsonResponse({});
  });
  const api = new HubApiClient({ fetchImpl: fetchImpl as unknown as typeof fetch });
  const ws = {
    setToken: vi.fn(),
    connect: vi.fn(),
    disconnect: vi.fn(),
    onStatusChange: () => () => {},
    subscribe: (topic: string, cb: (frame: unknown) => void) => {
      if (topic === "session") sessionListener = cb;
      return () => {};
    },
    send: vi.fn(),
    sendFrame: vi.fn(),
  } as unknown as HubWsClient;
  const view = render(<App apiClient={api} wsClient={ws} />);
  return {
    ...view,
    api,
    setRead: (next: typeof read) => {
      read = next;
    },
    triggerSessionRefresh: () =>
      act(() => {
        sessionListener?.({ type: "event", topic: "session", event: "updated", data: {} });
      }),
  };
}

function queuedPrompt(
  overrides: Partial<QueuedOperatorPrompt> = {},
): QueuedOperatorPrompt {
  return {
    id: "busy-q1",
    session_id: "sess-transient-1",
    persona: "ferris",
    prompt: "Check deployment logs",
    effective_body: "Check deployment logs",
    by: "owner",
    created_at: "2026-12-30T06:00:00Z",
    delivery_state: "pending",
    ...overrides,
  };
}

describe("transient busy prompt holds", () => {
  beforeEach(() => {
    clearUnconfirmedQueuedPrompts();
    sessionDraftMemory.clear();
    sessionSendErrors.clear();
    sessionDeliveryReceipts.clear();
    window.localStorage.clear();
  });

  it("classifies transient busy holds separately from composer holds", () => {
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "route_registration_busy" }))).toBe(true);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "workspace_busy" }))).toBe(true);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: undefined, hold_reason: "route_registration_busy" }))).toBe(true);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: undefined, hold_reason: "workspace_busy" }))).toBe(true);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "unconfirmed", hold_reason: "route_registration_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "unconfirmed", hold_reason: "workspace_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "refused", hold_reason: "route_registration_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "refused", hold_reason: "workspace_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "sending", hold_reason: "route_registration_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ delivery_state: "sending", hold_reason: "workspace_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "composer_occupied" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "composer_unlocated" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "composer_suggestion" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "session_busy" }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: null }))).toBe(false);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "unknown_reason" }))).toBe(false);

    expect(isComposerHeldPrompt(queuedPrompt({ hold_reason: "route_registration_busy" }))).toBe(false);
    expect(isComposerHeldPrompt(queuedPrompt({ hold_reason: "workspace_busy" }))).toBe(false);
    expect(isComposerHeldPrompt(queuedPrompt({ hold_reason: "composer_occupied" }))).toBe(true);
    expect(isComposerHeldPrompt(queuedPrompt({ hold_reason: "session_busy" }))).toBe(true);
  });

  it("formats transient busy hold details and delivery statuses without flagging failures", () => {
    expect(composerHoldDetail("route_registration_busy")).toBe("the session registration is busy");
    expect(composerHoldDetail("workspace_busy")).toBe("the delivery journal is busy");

    expect(transientBusyHoldText(queuedPrompt({ hold_reason: "route_registration_busy" }))).toBe(
      "Held: the session registration is busy, so nothing was sent. It will retry automatically when ready, or you can use Send Now.",
    );
    expect(transientBusyHoldText(queuedPrompt({ hold_reason: "workspace_busy" }))).toBe(
      "Held: the delivery journal is busy, so nothing was sent. It will retry automatically when ready, or you can use Send Now.",
    );

    const cases: Array<[string, string, PromptResponse["status"]]> = [
      ["route_registration_busy", "the session registration is busy", "queued"],
      ["route_registration_busy", "the session registration is busy", "delivery_failed"],
      ["workspace_busy", "the delivery journal is busy", "queued"],
      ["workspace_busy", "the delivery journal is busy", "delivery_failed"],
    ];
    for (const [hold_reason, detail, status] of cases) {
      const response: PromptResponse = {
        session_id: "sess-transient-1",
        status,
        queued: true,
        delivered: false,
        delivery_stage: "held",
        hold_reason,
        delivery_error: `${hold_reason} contention`,
      };
      expect(isPromptDeliveryFailure(response)).toBe(false);
      expect(promptDeliveryStatus(response)).toBe(`Held: ${detail}, so nothing was sent.`);
      expect(codexSendNowReceipt("sess-transient-1", response)).toBe(response);
    }

    const unqueuedDirectHold: PromptResponse = {
      session_id: "sess-transient-1",
      status: "sent",
      queued: false,
      delivered: false,
      delivery_stage: "held",
      hold_reason: "route_registration_busy",
    };
    expect(isPromptDeliveryFailure(unqueuedDirectHold)).toBe(true);
    expect(promptDeliveryStatus(unqueuedDirectHold)).toBe(
      "Nothing was sent or queued because the session registration is busy. Check the session and try again.",
    );
  });

  it.each([
    ["route_registration_busy", "the session registration is busy"],
    ["workspace_busy", "the delivery journal is busy"],
  ] as const)(
    "renders pending %s hold with attachments, non-contradictory copy, and enabled actions",
    (hold_reason, detail) => {
      const item = queuedPrompt({
        id: `item-${hold_reason}`,
        hold_reason,
        delivery_state: "pending",
        delivery_error: `${hold_reason}: lock held`,
        attachments: [
          {
            name: "trace.log",
            media_type: "text/plain",
            path: "/data/attachments/trace.log",
            url: "/api/v1/attachments/trace.log",
          },
          {
            name: "diff.patch",
            media_type: "text/plain",
            path: "/data/attachments/diff.patch",
            url: "/api/v1/attachments/diff.patch",
          },
        ],
      });

      render(
        <ChatPane
          agentName="ferris"
          sessionId={item.session_id}
          turns={[]}
          isBusy
          queue={[item]}
          onSendQueuedNow={vi.fn()}
          onCancelQueued={vi.fn()}
        />,
      );

      const row = screen.getByTestId(`queued-prompt-item-${item.id}`);
      const holdLine = screen.getByTestId(`queued-hold-reason-${item.id}`);
      expect(holdLine).toHaveAttribute("role", "status");
      expect(holdLine).toHaveTextContent(
        `Held: ${detail}, so nothing was sent. It will retry automatically when ready, or you can use Send Now.`,
      );
      expect(row).toHaveTextContent("2 files");
      expect(screen.getByTestId(`queued-prompt-sender-${item.id}`)).toHaveTextContent("by owner");
      expect(row.textContent).not.toContain("Delivery refused");
      expect(row.textContent).not.toContain("Remove this item before submitting");
      expect(row.textContent).not.toContain("Delivery unconfirmed");
      expect(row.textContent).not.toContain("Wait reason unavailable");

      expect(screen.getByTestId(`queued-edit-${item.id}`)).toBeEnabled();
      expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeEnabled();
      expect(screen.getByTestId(`queued-cancel-${item.id}`)).toBeEnabled();
    },
  );

  it.each(["route_registration_busy", "workspace_busy"] as const)(
    "keeps a stale pre-attempt %s hold masked as unconfirmed after a lost Send Now reply and requires confirmation to remove",
    async (hold_reason) => {
      const target = `sess-transient-lost-reply-${hold_reason}`;
      const item = queuedPrompt({
        id: `transient-lost-${hold_reason}`,
        session_id: target,
        hold_reason,
        delivery_state: "pending",
      });
      const onSendQueuedNow = vi.fn(async () => {
        throw new TypeError("lost HTTP reply");
      });
      const onCancelQueued = vi.fn(async () => {});
      const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);

      try {
        const props = {
          agentName: "ferris",
          adapter: "codex" as const,
          sessionId: target,
          turns: [] as never[],
          isBusy: false,
          onSendQueuedNow,
          onCancelQueued,
        };
        const { rerender } = render(<ChatPane {...props} queue={[item]} />);
        fireEvent.click(screen.getByTestId(`queued-send-now-${item.id}`));
        await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));

        // Re-rendering with the stale pre-attempt item reference must NOT bypass the lost-reply guard.
        rerender(<ChatPane {...props} queue={[item]} />);
        expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
        expect(screen.getByTestId(`queued-diagnostics-${item.id}`)).toHaveTextContent("Unconfirmed.");
        const sendNow = screen.getByTestId(`queued-send-now-${item.id}`);
        expect(sendNow).toBeDisabled();
        expect(screen.getByTestId(`queued-edit-${item.id}`)).toBeDisabled();
        fireEvent.click(sendNow);
        expect(onSendQueuedNow).toHaveBeenCalledTimes(1);

        // Even a cloned row without a current authoritative observation must stay masked.
        rerender(<ChatPane {...props} queue={[{ ...item }]} />);
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();

        // Removal requires explicit confirmation; declining aborts removal, accepting proceeds.
        fireEvent.click(screen.getByTestId(`queued-cancel-${item.id}`));
        expect(confirm).toHaveBeenCalledTimes(1);
        expect(onCancelQueued).not.toHaveBeenCalled();

        confirm.mockReturnValue(true);
        fireEvent.click(screen.getByTestId(`queued-cancel-${item.id}`));
        await waitFor(() => expect(onCancelQueued).toHaveBeenCalledWith(item.id));
        expect(confirm).toHaveBeenCalledTimes(2);
      } finally {
        confirm.mockRestore();
      }
    },
  );

  it.each(["route_registration_busy", "workspace_busy"] as const)(
    "always confirms removal of an authoritative unconfirmed row even with stale %s hold_reason",
    async (hold_reason) => {
      const target = `sess-auth-unconfirmed-${hold_reason}`;
      const item = queuedPrompt({
        id: `auth-unconfirmed-${hold_reason}`,
        session_id: target,
        hold_reason,
        delivery_state: "unconfirmed",
      });
      const onCancelQueued = vi.fn(async () => {});
      const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);

      try {
        render(
          <ChatPane
            agentName="ferris"
            adapter="codex"
            sessionId={target}
            turns={[]}
            isBusy={false}
            queue={[item]}
            onSendQueuedNow={vi.fn()}
            onCancelQueued={onCancelQueued}
          />,
        );

        expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
        expect(screen.getByTestId(`queued-diagnostics-${item.id}`)).toHaveTextContent(
          "Delivery unconfirmed. Check the session before removing this item.",
        );
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.getByTestId(`queued-edit-${item.id}`)).toBeDisabled();

        fireEvent.click(screen.getByTestId(`queued-cancel-${item.id}`));
        expect(confirm).toHaveBeenCalledTimes(1);
        expect(onCancelQueued).not.toHaveBeenCalled();

        confirm.mockReturnValue(true);
        fireEvent.click(screen.getByTestId(`queued-cancel-${item.id}`));
        await waitFor(() => expect(onCancelQueued).toHaveBeenCalledWith(item.id));
        expect(confirm).toHaveBeenCalledTimes(2);
      } finally {
        confirm.mockRestore();
      }
    },
  );

  it("retires the lost-reply guard and re-enables Send Now after fresh apiClient evidence confirms a pending transient busy hold", async () => {
    const target = "sess-api-lost-reply-recover";
    const initialHeld = queuedPrompt({
      id: "api-recover-1",
      session_id: target,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
      delivery_error: "route_registration_busy contention",
    });
    const freshHeld: QueuedOperatorPrompt = {
      ...initialHeld,
      delivery_state: "pending",
      hold_reason: "route_registration_busy",
      delivery_error: "route_registration_busy after attempt",
    };

    const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const transcriptSpy = vi
      .spyOn(client, "getSessionTranscript")
      .mockResolvedValueOnce({
        session_id: target,
        turns: [],
        queue: [initialHeld],
        is_busy: true,
      })
      .mockResolvedValueOnce({
        session_id: target,
        turns: [],
        queue: [{ ...initialHeld, delivery_state: "unconfirmed" }],
        is_busy: true,
      })
      .mockResolvedValueOnce({
        session_id: target,
        turns: [],
        queue: [freshHeld],
        is_busy: true,
      });
    const sendNowSpy = vi
      .spyOn(client, "sendQueuedPromptNow")
      .mockRejectedValueOnce(new TypeError("lost HTTP reply"))
      .mockResolvedValueOnce({
        session_id: target,
        status: "sent",
        queued: false,
        delivered: true,
        delivery_stage: "vendor_queued",
        prompt: initialHeld.prompt,
        effective_body: initialHeld.effective_body,
        queue: [],
        is_busy: true,
      });
    const cancelSpy = vi.spyOn(client, "cancelQueuedPrompt").mockResolvedValue({
      session_id: target,
      status: "canceled",
      prompt_id: initialHeld.id,
      queue: [],
      is_busy: false,
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);

    try {
      render(
        <ChatPane
          agentName="ferris"
          adapter="codex"
          sessionId={target}
          apiClient={client}
          authority={{ tier: "owner", login: "owner" }}
        />,
      );

      fireEvent.click(await screen.findByTestId(`queued-send-now-${initialHeld.id}`));
      await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));

      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.queryByTestId(`queued-hold-reason-${initialHeld.id}`)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialHeld.id}`)).toBeDisabled();

      // Authoritative refresh still reporting delivery_state="unconfirmed" keeps retry blocked and removal confirmed.
      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
      await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(2));
      expect(screen.getByTestId(`queued-send-now-${initialHeld.id}`)).toBeDisabled();
      fireEvent.click(screen.getByTestId(`queued-cancel-${initialHeld.id}`));
      expect(confirm).toHaveBeenCalledTimes(1);
      expect(cancelSpy).not.toHaveBeenCalled();

      // Fresh post-attempt refresh confirming a pending zero-write transient busy hold retires the guard and re-enables Send Now.
      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
      await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(3));
      const holdLine = await screen.findByTestId(`queued-hold-reason-${initialHeld.id}`);
      expect(holdLine).toHaveTextContent(/the session registration is busy/);
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialHeld.id}`)).toBeEnabled();

      fireEvent.click(screen.getByTestId(`queued-send-now-${initialHeld.id}`));
      await waitFor(() => expect(screen.queryByTestId("prompt-queue-bar")).toBeNull());
      expect(sendNowSpy).toHaveBeenCalledTimes(2);
      expect(screen.getByText("Submitted to Codex queue.")).toBeInTheDocument();
    } finally {
      confirm.mockRestore();
    }
  });

  it("ignores a pre-attempt apiClient refresh that resolves after a lost Send Now reply", async () => {
    const target = "sess-api-stale-inflight-refresh";
    const initialHeld = queuedPrompt({
      id: "api-stale-1",
      session_id: target,
      hold_reason: "workspace_busy",
      delivery_state: "pending",
    });
    let resolveStaleRefresh!: (value: {
      session_id: string;
      turns: never[];
      queue: QueuedOperatorPrompt[];
      is_busy: boolean;
    }) => void;
    const staleRefreshPromise = new Promise<{
      session_id: string;
      turns: never[];
      queue: QueuedOperatorPrompt[];
      is_busy: boolean;
    }>((resolve) => {
      resolveStaleRefresh = resolve;
    });

    const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const transcriptSpy = vi
      .spyOn(client, "getSessionTranscript")
      .mockResolvedValueOnce({
        session_id: target,
        turns: [],
        queue: [initialHeld],
        is_busy: true,
      })
      .mockReturnValueOnce(staleRefreshPromise);
    const sendNowSpy = vi
      .spyOn(client, "sendQueuedPromptNow")
      .mockRejectedValueOnce(new TypeError("lost HTTP reply"));

    render(
      <ChatPane
        agentName="ferris"
        adapter="codex"
        sessionId={target}
        apiClient={client}
        authority={{ tier: "owner", login: "owner" }}
      />,
    );

    const sendNowBtn = await screen.findByTestId(`queued-send-now-${initialHeld.id}`);
    // Start a refresh BEFORE clicking Send Now; it will resolve AFTER the lost reply.
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(2));

    fireEvent.click(sendNowBtn);
    await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
    expect(screen.getByTestId(`queued-send-now-${initialHeld.id}`)).toBeDisabled();

    // Now the stale pre-attempt refresh resolves with a cloned pending transient hold.
    resolveStaleRefresh({
      session_id: target,
      turns: [],
      queue: [{ ...initialHeld, delivery_state: "pending", hold_reason: "workspace_busy" }],
      is_busy: true,
    });
    await waitFor(() => expect(screen.getByTestId("chat-refresh-btn")).toBeEnabled());

    // Pre-attempt evidence must NOT retire the lost-reply guard.
    expect(screen.getByTestId(`queued-send-now-${initialHeld.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${initialHeld.id}`)).toBeNull();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
  });

  it("retires the lost-reply guard and re-enables Send Now after fresh controlled queue evidence confirms a pending transient busy hold", async () => {
    const target = "sess-controlled-lost-reply-recover";
    const initialItem = queuedPrompt({
      id: "ctrl-recover-1",
      session_id: target,
      hold_reason: "workspace_busy",
      delivery_state: "pending",
    });
    const onSendQueuedNow = vi
      .fn<() => Promise<PromptResponse>>()
      .mockRejectedValueOnce(new TypeError("lost HTTP reply"))
      .mockResolvedValueOnce({
        session_id: target,
        status: "sent",
        queued: false,
        delivered: true,
        delivery_stage: "vendor_queued",
        prompt: initialItem.prompt,
        effective_body: initialItem.effective_body,
        queue: [],
        is_busy: true,
      });

    const baseProps = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: target,
      turns: [] as never[],
      isBusy: true,
      onSendQueuedNow,
      onCancelQueued: vi.fn(),
    };
    const { rerender } = render(<ChatPane {...baseProps} queue={[initialItem]} />);

    fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
    await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));

    rerender(<ChatPane {...baseProps} queue={[initialItem]} />);
    expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();

    // Cloning the row without a positive post-attempt queueObservationStartedSeq must stay masked.
    const freshItem: QueuedOperatorPrompt = {
      ...initialItem,
      delivery_state: "pending",
      hold_reason: "workspace_busy",
    };
    rerender(
      <ChatPane
        {...baseProps}
        queue={[freshItem]}
        queueObservationCurrent
      />,
    );
    expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();

    // Fresh authoritative post-attempt queue snapshot retires the guard.
    const postAttemptSeq = allocateQueueTimelineSeq();
    rerender(
      <ChatPane
        {...baseProps}
        queue={[freshItem]}
        queueObservationCurrent
        queueObservationStartedSeq={postAttemptSeq}
      />,
    );

    expect(screen.getByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
      /the delivery journal is busy/,
    );
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    const sendNow = screen.getByTestId(`queued-send-now-${initialItem.id}`);
    expect(sendNow).toBeEnabled();

    fireEvent.click(sendNow);
    await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("Submitted to Codex queue.")).toBeInTheDocument();
  });

  it("retires the lost-reply guard when authoritative post-attempt evidence reports refusal in controlled and apiClient modes", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    try {
      // 1. Controlled queue prop mode.
      const ctrlTarget = "sess-lost-then-refused-ctrl";
      const ctrlItem = queuedPrompt({
        id: "refused-ctrl-1",
        session_id: ctrlTarget,
        hold_reason: "route_registration_busy",
        delivery_state: "pending",
      });
      const onSendQueuedNow = vi.fn(async () => {
        throw new TypeError("lost HTTP reply");
      });
      const onCancelQueued = vi.fn(async () => {});
      const ctrlProps = {
        agentName: "ferris",
        adapter: "codex" as const,
        sessionId: ctrlTarget,
        turns: [] as never[],
        isBusy: false,
        onSendQueuedNow,
        onCancelQueued,
      };
      const ctrlView = render(<ChatPane {...ctrlProps} queue={[ctrlItem]} />);
      fireEvent.click(screen.getByTestId(`queued-send-now-${ctrlItem.id}`));
      await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));
      expect(screen.getByTestId(`queued-send-now-${ctrlItem.id}`)).toBeDisabled();

      const refusedCtrlItem: QueuedOperatorPrompt = {
        ...ctrlItem,
        delivery_state: "refused",
        hold_reason: "route_registration_busy",
      };
      const postAttemptRefusalSeq = allocateQueueTimelineSeq();
      ctrlView.rerender(
        <ChatPane
          {...ctrlProps}
          queue={[refusedCtrlItem]}
          queueObservationCurrent
          queueObservationStartedSeq={postAttemptRefusalSeq}
        />,
      );
      const ctrlRow = screen.getByTestId(`queued-prompt-item-${ctrlItem.id}`);
      expect(within(ctrlRow).getByRole("status")).toHaveTextContent(
        "Delivery refused. Remove this item before submitting a new prompt.",
      );
      expect(screen.queryByTestId(`queued-hold-reason-${ctrlItem.id}`)).toBeNull();
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${ctrlItem.id}`)).toBeDisabled();
      expect(screen.getByTestId(`queued-edit-${ctrlItem.id}`)).toBeDisabled();

      // Subsequent re-renders keep the refusal visible rather than re-masking it as unconfirmed.
      ctrlView.rerender(
        <ChatPane
          {...ctrlProps}
          queue={[refusedCtrlItem]}
          queueObservationCurrent
          queueObservationStartedSeq={postAttemptRefusalSeq}
        />,
      );
      expect(within(screen.getByTestId(`queued-prompt-item-${ctrlItem.id}`)).getByRole("status"))
        .toHaveTextContent(/Delivery refused/);
      fireEvent.click(screen.getByTestId(`queued-cancel-${ctrlItem.id}`));
      await waitFor(() => expect(onCancelQueued).toHaveBeenCalledWith(ctrlItem.id));
      expect(confirm).not.toHaveBeenCalled();
      ctrlView.unmount();

      // 2. apiClient refresh mode.
      const apiTarget = "sess-lost-then-refused-api";
      const apiItem = queuedPrompt({
        id: "refused-api-1",
        session_id: apiTarget,
        hold_reason: "workspace_busy",
        delivery_state: "pending",
      });
      const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
      const transcriptSpy = vi
        .spyOn(client, "getSessionTranscript")
        .mockResolvedValueOnce({
          session_id: apiTarget,
          turns: [],
          queue: [apiItem],
          is_busy: true,
        })
        .mockResolvedValueOnce({
          session_id: apiTarget,
          turns: [],
          queue: [{ ...apiItem, delivery_state: "refused", hold_reason: "workspace_busy" }],
          is_busy: false,
        });
      const sendNowSpy = vi
        .spyOn(client, "sendQueuedPromptNow")
        .mockRejectedValueOnce(new TypeError("lost HTTP reply"));

      render(
        <ChatPane
          agentName="ferris"
          adapter="codex"
          sessionId={apiTarget}
          apiClient={client}
          authority={{ tier: "owner", login: "owner" }}
        />,
      );

      fireEvent.click(await screen.findByTestId(`queued-send-now-${apiItem.id}`));
      await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));
      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();

      fireEvent.click(screen.getByTestId("chat-refresh-btn"));
      await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(2));

      const apiRow = screen.getByTestId(`queued-prompt-item-${apiItem.id}`);
      expect(within(apiRow).getByRole("status")).toHaveTextContent(
        "Delivery refused. Remove this item before submitting a new prompt.",
      );
      expect(screen.queryByTestId(`queued-hold-reason-${apiItem.id}`)).toBeNull();
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${apiItem.id}`)).toBeDisabled();
      expect(screen.getByTestId(`queued-edit-${apiItem.id}`)).toBeDisabled();
    } finally {
      confirm.mockRestore();
    }
  });

  it.each([
    ["route_registration_busy", "the session registration is busy", "queued"],
    ["workspace_busy", "the delivery journal is busy", "delivery_failed"],
  ] as const)(
    "handles Send Now transient %s hold (status=%s) via apiClient for codex and succeeds on retry",
    async (hold_reason, detail, heldStatus) => {
      const target = `sess-codex-api-${hold_reason}`;
      const initialItem = queuedPrompt({
        id: `q-api-${hold_reason}`,
        session_id: target,
        prompt: "Run the integration verification",
        effective_body: "Run the integration verification",
        attachments: [
          {
            name: "spec.md",
            media_type: "text/markdown",
            path: "/data/attachments/spec.md",
            url: "/api/v1/attachments/spec.md",
          },
        ],
      });
      const heldQueueItem: QueuedOperatorPrompt = {
        ...initialItem,
        delivery_state: "pending",
        hold_reason,
        delivery_error: `${hold_reason} contention`,
      };

      const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
      vi.spyOn(client, "getSessionTranscript").mockResolvedValue({
        session_id: target,
        turns: [],
        queue: [initialItem],
        is_busy: false,
      });
      const sendNowSpy = vi
        .spyOn(client, "sendQueuedPromptNow")
        .mockResolvedValueOnce({
          session_id: target,
          status: heldStatus,
          queued: true,
          delivered: false,
          delivery_stage: "held",
          hold_reason,
          delivery_error: `${hold_reason} contention`,
          prompt: initialItem.prompt,
          effective_body: initialItem.effective_body,
          queue: [heldQueueItem],
          is_busy: true,
        })
        .mockResolvedValueOnce({
          session_id: target,
          status: "sent",
          queued: false,
          delivered: true,
          delivery_stage: "vendor_queued",
          prompt: initialItem.prompt,
          effective_body: initialItem.effective_body,
          queue: [],
          is_busy: true,
        });

      render(
        <ChatPane
          agentName="ferris"
          adapter="codex"
          sessionId={target}
          apiClient={client}
          authority={{ tier: "owner", login: "owner" }}
        />,
      );

      const sendNow = await screen.findByTestId(`queued-send-now-${initialItem.id}`);
      const composer = screen.getByLabelText("Message");
      fireEvent.change(composer, { target: { value: "Keep my composer draft" } });

      fireEvent.click(sendNow);

      const holdLine = await screen.findByTestId(`queued-hold-reason-${initialItem.id}`);
      expect(holdLine).toHaveTextContent(
        `Held: ${detail}, so nothing was sent. It will retry automatically when ready, or you can use Send Now.`,
      );
      expect(screen.getByText(`Held: ${detail}, so nothing was sent.`)).toBeInTheDocument();
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.queryByTestId("optimistic-user-turn")).toBeNull();
      expect(screen.queryByTestId("turn-card-0")).toBeNull();
      expect(composer).toHaveValue("Keep my composer draft");
      expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy");
      expect(screen.getByTestId(`queued-prompt-item-${initialItem.id}`)).toHaveTextContent("1 file");
      expect(screen.getByTestId(`queued-prompt-item-${initialItem.id}`).textContent).not.toContain(
        "Delivery unconfirmed",
      );
      expect(screen.getByTestId(`queued-edit-${initialItem.id}`)).toBeEnabled();
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeEnabled();
      expect(screen.getByTestId(`queued-cancel-${initialItem.id}`)).toBeEnabled();

      fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));

      await waitFor(() => expect(screen.queryByTestId("prompt-queue-bar")).toBeNull());
      expect(sendNowSpy).toHaveBeenCalledTimes(2);
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.getByTestId("turn-card-0")).toHaveTextContent(initialItem.prompt);
      expect(screen.getByText("Submitted to Codex queue.")).toBeInTheDocument();
      expect(composer).toHaveValue("Keep my composer draft");
    },
  );

  it("handles Send Now transient hold via onSendQueuedNow for codex and succeeds on retry", async () => {
    const target = "sess-codex-callback-busy";
    const initialItem = queuedPrompt({
      id: "q-callback-1",
      session_id: target,
      prompt: "Deliver queued follow-up",
      effective_body: "Deliver queued follow-up",
    });
    const heldItem: QueuedOperatorPrompt = {
      ...initialItem,
      delivery_state: "pending",
      hold_reason: "route_registration_busy",
      delivery_error: "session registration busy",
    };

    const responses: PromptResponse[] = [
      {
        session_id: target,
        status: "delivery_failed",
        queued: true,
        delivered: false,
        delivery_stage: "held",
        hold_reason: "route_registration_busy",
        delivery_error: "session registration busy",
        prompt: initialItem.prompt,
        effective_body: initialItem.effective_body,
        queue: [heldItem],
        is_busy: true,
      },
      {
        session_id: target,
        status: "sent",
        queued: false,
        delivered: true,
        delivery_stage: "vendor_queued",
        prompt: initialItem.prompt,
        effective_body: initialItem.effective_body,
        queue: [],
        is_busy: true,
      },
    ];

    const onSendQueuedNow = vi.fn();

    function Harness() {
      const [queue, setQueue] = React.useState<QueuedOperatorPrompt[]>([initialItem]);
      const [isBusy, setIsBusy] = React.useState(false);

      const handleSendNow = async (promptId: string) => {
        onSendQueuedNow(promptId);
        const next = responses.shift()!;
        if (Array.isArray(next.queue)) setQueue(next.queue);
        if (typeof next.is_busy === "boolean") setIsBusy(next.is_busy);
        return next;
      };

      return (
        <ChatPane
          agentName="ferris"
          adapter="codex"
          sessionId={target}
          turns={[]}
          isBusy={isBusy}
          queue={queue}
          authority={{ tier: "owner", login: "owner" }}
          onSendQueuedNow={handleSendNow}
          onCancelQueued={vi.fn()}
        />
      );
    }

    render(<Harness />);

    const composer = screen.getByLabelText("Message");
    fireEvent.change(composer, { target: { value: "Callback draft intact" } });

    fireEvent.click(screen.getByTestId("queued-send-now-q-callback-1"));

    const holdLine = await screen.findByTestId("queued-hold-reason-q-callback-1");
    expect(holdLine).toHaveTextContent(
      "Held: the session registration is busy, so nothing was sent. It will retry automatically when ready, or you can use Send Now.",
    );
    expect(
      screen.getByText("Held: the session registration is busy, so nothing was sent."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByTestId("optimistic-user-turn")).toBeNull();
    expect(screen.queryByTestId("turn-card-0")).toBeNull();
    expect(composer).toHaveValue("Callback draft intact");
    expect(screen.getByTestId("session-busy-badge")).toHaveTextContent("Busy");
    expect(screen.getByTestId("queued-prompt-item-q-callback-1").textContent).not.toContain(
      "Delivery unconfirmed",
    );
    expect(screen.getByTestId("queued-send-now-q-callback-1")).toBeEnabled();

    fireEvent.click(screen.getByTestId("queued-send-now-q-callback-1"));

    await waitFor(() => expect(screen.queryByTestId("prompt-queue-bar")).toBeNull());
    expect(onSendQueuedNow).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText("Submitted to Codex queue.")).toBeInTheDocument();
    expect(composer).toHaveValue("Callback draft intact");
  });

  it("enforces causal queueObservationStartedSeq ordering in controlled ChatPane after a lost Send Now reply", async () => {
    const target = "sess-controlled-causal-seq";
    const initialItem = queuedPrompt({
      id: "ctrl-seq-1",
      session_id: target,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const initialSeq = allocateQueueTimelineSeq();
    const preAttemptPollSeq = allocateQueueTimelineSeq();
    const onSendQueuedNow = vi.fn(async () => {
      throw new TypeError("lost HTTP reply");
    });

    const baseProps = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: target,
      turns: [] as never[],
      isBusy: true,
      authority: { tier: "owner", login: "owner" } as const,
      onSendQueuedNow,
      onCancelQueued: vi.fn(),
    };

    const { rerender } = render(
      <ChatPane
        {...baseProps}
        queue={[initialItem]}
        queueObservationCurrent
        queueObservationStartedSeq={initialSeq}
      />,
    );

    fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
    await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
    expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();

    // A pre-attempt poll resolving after the lost reply yields new JSON objects
    // with queueObservationCurrent=true, but startedSeq < recordedAtSeq must NOT retire the guard.
    rerender(
      <ChatPane
        {...baseProps}
        queue={[{ ...initialItem, hold_reason: "route_registration_busy", delivery_state: "pending" }]}
        queueObservationCurrent
        queueObservationStartedSeq={preAttemptPollSeq}
      />,
    );
    expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

    // Only a truly post-attempt poll (startedSeq > recordedAtSeq) retires the guard.
    const postAttemptPollSeq = allocateQueueTimelineSeq();
    rerender(
      <ChatPane
        {...baseProps}
        queue={[{ ...initialItem, hold_reason: "route_registration_busy", delivery_state: "pending" }]}
        queueObservationCurrent
        queueObservationStartedSeq={postAttemptPollSeq}
      />,
    );
    expect(screen.getByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
      /the session registration is busy/,
    );
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeEnabled();
  });

  it("ignores pre-attempt and in-flight App transcript polls resolving after a lost Send Now reply until a post-attempt poll confirms transient hold", async () => {
    const target = "sess-app-stale-poll-lost-reply";
    const heldItem = queuedPrompt({
      id: "app-stale-1",
      session_id: target,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const transcriptPayload = (content: string, queue: QueuedOperatorPrompt[]) =>
      jsonResponse({
        session_id: target,
        resolved_session_id: target,
        turns: [{ index: 0, role: "assistant", content, thinking: null, tool_calls: [] }],
        queue,
        is_busy: true,
      });

    const app = mountAppForCodexSession(target, async () =>
      transcriptPayload("Initial app history", [heldItem]),
    );

    try {
      await screen.findByText("Initial app history");
      expect(await screen.findByTestId(`queued-hold-reason-${heldItem.id}`)).toHaveTextContent(
        /the session registration is busy/,
      );
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeEnabled();

      // 1. Start a pre-attempt transcript poll BEFORE clicking Send Now.
      const preAttemptPoll = deferred<Response>();
      let preAttemptStarted = false;
      app.setRead(async () => {
        preAttemptStarted = true;
        return preAttemptPoll.promise;
      });
      app.triggerSessionRefresh();
      await waitFor(() => expect(preAttemptStarted).toBe(true));

      // 2. Click Send Now while the pre-attempt poll is in flight, then lose its HTTP reply.
      const sendAttempt = deferred<PromptResponse>();
      const sendNowSpy = vi
        .spyOn(app.api, "sendQueuedPromptNow")
        .mockReturnValueOnce(sendAttempt.promise);

      fireEvent.click(screen.getByTestId(`queued-send-now-${heldItem.id}`));
      await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));

      await act(async () => {
        sendAttempt.reject(new TypeError("lost HTTP reply"));
        await sendAttempt.promise.catch(() => {});
      });

      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.queryByTestId(`queued-hold-reason-${heldItem.id}`)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();

      // 3. Resolve the pre-attempt poll with newly parsed JSON objects carrying the old transient hold.
      await act(async () => {
        preAttemptPoll.resolve(
          transcriptPayload("Stale pre-attempt history", [
            { ...heldItem, hold_reason: "route_registration_busy", delivery_state: "pending" },
          ]),
        );
        await preAttemptPoll.promise;
      });

      expect(screen.queryByText("Stale pre-attempt history")).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();
      expect(screen.queryByTestId(`queued-hold-reason-${heldItem.id}`)).toBeNull();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

      // 4. Also verify a pre-loss poll that WAS accepted into App state (e.g., started while a
      //    second lost attempt was in flight) cannot retire the guard via new JSON object identity.
      //    First recover via a truly post-attempt poll (startedSeq > recordedAtSeq):
      app.setRead(async () =>
        transcriptPayload("Fresh post-attempt history", [
          { ...heldItem, hold_reason: "route_registration_busy", delivery_state: "pending" },
        ]),
      );
      app.triggerSessionRefresh();

      await screen.findByText("Fresh post-attempt history");
      expect(await screen.findByTestId(`queued-hold-reason-${heldItem.id}`)).toHaveTextContent(
        /the session registration is busy/,
      );
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeEnabled();

      // Now test a concurrent during-attempt poll that DOES pass transcriptGuard.accepts()
      // and updates App state with fresh JSON objects + queueObservationCurrent=true,
      // yet still has startedSeq < guard.recordedAtSeq!
      const secondAttempt = deferred<PromptResponse>();
      sendNowSpy.mockReturnValueOnce(secondAttempt.promise);
      const duringAttemptPoll = deferred<Response>();
      let duringAttemptStarted = false;
      app.setRead(async () => {
        duringAttemptStarted = true;
        return duringAttemptPoll.promise;
      });

      fireEvent.click(screen.getByTestId(`queued-send-now-${heldItem.id}`));
      await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(2));

      app.triggerSessionRefresh();
      await waitFor(() => expect(duringAttemptStarted).toBe(true));

      await act(async () => {
        secondAttempt.reject(new TypeError("lost HTTP reply #2"));
        await secondAttempt.promise.catch(() => {});
      });
      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();

      // Resolve the during-attempt poll: App accepts it and renders its transcript turn,
      // proving fresh JSON objects arrived with queueObservationCurrent=true, yet startedSeq < recordedAtSeq
      // keeps the lost-reply guard active!
      await act(async () => {
        duringAttemptPoll.resolve(
          transcriptPayload("During-attempt history", [
            { ...heldItem, hold_reason: "route_registration_busy", delivery_state: "pending" },
          ]),
        );
        await duringAttemptPoll.promise;
      });

      await screen.findByText("During-attempt history");
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();
      expect(screen.queryByTestId(`queued-hold-reason-${heldItem.id}`)).toBeNull();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

      // Finally, a truly post-attempt poll (startedSeq > recordedAtSeq) re-enables Send Now.
      app.setRead(async () =>
        transcriptPayload("Post-attempt recovery #2", [
          { ...heldItem, hold_reason: "route_registration_busy", delivery_state: "pending" },
        ]),
      );
      app.triggerSessionRefresh();

      await screen.findByText("Post-attempt recovery #2");
      expect(await screen.findByTestId(`queued-hold-reason-${heldItem.id}`)).toHaveTextContent(
        /the session registration is busy/,
      );
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeEnabled();
    } finally {
      app.unmount();
    }
  });

  it.each(["explicit unconfirmed", "legacy malformed"] as const)(
    "keeps the unconfirmed guard active in App when %s sendQueuedPromptNow reply includes res.queue with a pending transient busy row",
    async (replyKind) => {
      const target = `sess-app-unconfirmed-res-queue-${replyKind.replace(/\s+/g, "-")}`;
      const heldItem = queuedPrompt({
        id: `app-unconf-${replyKind.replace(/\s+/g, "-")}`,
        session_id: target,
        hold_reason: "route_registration_busy",
        delivery_state: "pending",
      });
      const followupRead = deferred<Response>();
      let followupStarted = false;

      const app = mountAppForCodexSession(target, async () =>
        jsonResponse({
          session_id: target,
          resolved_session_id: target,
          turns: [{ index: 0, role: "assistant", content: "Initial queue snapshot", thinking: null, tool_calls: [] }],
          queue: [heldItem],
          is_busy: true,
        }),
      );

      try {
        await screen.findByText("Initial queue snapshot");
        expect(await screen.findByTestId(`queued-hold-reason-${heldItem.id}`)).toHaveTextContent(
          /the session registration is busy/,
        );

        app.setRead(async () => {
          followupStarted = true;
          return followupRead.promise;
        });

        const responseQueue: QueuedOperatorPrompt[] = [
          { ...heldItem, hold_reason: "route_registration_busy", delivery_state: "pending" },
        ];
        const sendNowSpy = vi.spyOn(app.api, "sendQueuedPromptNow").mockResolvedValueOnce(
          replyKind === "explicit unconfirmed"
            ? {
                session_id: target,
                status: "queued",
                queued: true,
                delivered: false,
                delivery_stage: "unconfirmed",
                queue: responseQueue,
                is_busy: true,
              }
            : ({
                session_id: target,
                status: "sent",
                queue: responseQueue,
                is_busy: true,
              } as PromptResponse),
        );

        fireEvent.click(screen.getByTestId(`queued-send-now-${heldItem.id}`));
        await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));
        await waitFor(() => expect(followupStarted).toBe(true));

        // App.tsx adopted res.queue before returning to ChatPane; the response's own
        // res.queue must NOT immediately retire the brand-new unconfirmed guard.
        expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
        expect(screen.queryByTestId(`queued-hold-reason-${heldItem.id}`)).toBeNull();
        expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();
        expect(screen.getByTestId(`queued-edit-${heldItem.id}`)).toBeDisabled();

        fireEvent.click(screen.getByTestId(`queued-send-now-${heldItem.id}`));
        expect(sendNowSpy).toHaveBeenCalledTimes(1);

        // Follow-up transcript confirming authoritative unconfirmed state keeps it blocked.
        await act(async () => {
          followupRead.resolve(
            jsonResponse({
              session_id: target,
              resolved_session_id: target,
              turns: [{ index: 0, role: "assistant", content: "Initial queue snapshot", thinking: null, tool_calls: [] }],
              queue: [{ ...heldItem, hold_reason: "route_registration_busy", delivery_state: "unconfirmed" }],
              is_busy: true,
            }),
          );
          await followupRead.promise;
        });

        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
        expect(screen.queryByTestId(`queued-hold-reason-${heldItem.id}`)).toBeNull();
        expect(screen.getByTestId(`queued-send-now-${heldItem.id}`)).toBeDisabled();
      } finally {
        app.unmount();
      }
    },
  );

  it.each(["explicit unconfirmed", "legacy malformed"] as const)(
    "keeps the unconfirmed guard active in standalone controlled ChatPane when %s onSendQueuedNow reply adopts res.queue with a pending transient busy row",
    async (replyKind) => {
      const target = `sess-standalone-unconfirmed-res-queue-${replyKind.replace(/\s+/g, "-")}`;
      const initialItem = queuedPrompt({
        id: `standalone-unconf-${replyKind.replace(/\s+/g, "-")}`,
        session_id: target,
        hold_reason: "workspace_busy",
        delivery_state: "pending",
      });
      const onSendQueuedNow = vi.fn();

      function Harness() {
        const [queue, setQueue] = React.useState<QueuedOperatorPrompt[]>([initialItem]);
        const [queueEpoch, setQueueEpoch] = React.useState<string>("epoch-1");
        const [observationSeq, setObservationSeq] = React.useState<number | undefined>(undefined);

        const handleSendNow = async (promptId: string): Promise<PromptResponse> => {
          onSendQueuedNow(promptId);
          const responseQueue: QueuedOperatorPrompt[] = [
            { ...initialItem, hold_reason: "workspace_busy", delivery_state: "pending" },
          ];
          const next: PromptResponse =
            replyKind === "explicit unconfirmed"
              ? {
                  session_id: target,
                  status: "queued",
                  queued: true,
                  delivered: false,
                  delivery_stage: "unconfirmed",
                  queue: responseQueue,
                  queue_epoch: "epoch-2",
                  is_busy: true,
                }
              : ({
                  session_id: target,
                  status: "sent",
                  queue: responseQueue,
                  queue_epoch: "epoch-2",
                  is_busy: true,
                } as PromptResponse);
          // Mirror App.tsx: adopt res.queue and res.queue_epoch BEFORE returning to ChatPane.
          if (Array.isArray(next.queue)) setQueue(next.queue);
          if (typeof next.queue_epoch === "string") setQueueEpoch(next.queue_epoch);
          return next;
        };

        return (
          <div>
            <button
              type="button"
              data-testid="inject-fresh-transient-hold"
              onClick={() => {
                setQueue([
                  { ...initialItem, hold_reason: "workspace_busy", delivery_state: "pending" },
                ]);
                setObservationSeq(allocateQueueTimelineSeq());
              }}
            >
              Fresh poll
            </button>
            <ChatPane
              agentName="ferris"
              adapter="codex"
              sessionId={target}
              turns={[]}
              isBusy
              queue={queue}
              queueEpoch={queueEpoch}
              queueObservationCurrent
              queueObservationStartedSeq={observationSeq}
              authority={{ tier: "owner", login: "owner" }}
              onSendQueuedNow={handleSendNow}
              onCancelQueued={vi.fn()}
            />
          </div>
        );
      }

      render(<Harness />);

      expect(screen.getByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
        /the delivery journal is busy/,
      );
      fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
      await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));

      // Without a post-attempt queueObservationStartedSeq, adopting res.queue/res.queue_epoch
      // must NOT retire the unconfirmed guard.
      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
      expect(screen.getByTestId(`queued-edit-${initialItem.id}`)).toBeDisabled();

      fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
      expect(onSendQueuedNow).toHaveBeenCalledTimes(1);

      // A later genuinely fresh controlled snapshot with post-attempt observation seq retires the guard.
      fireEvent.click(screen.getByTestId("inject-fresh-transient-hold"));
      expect(await screen.findByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
        /the delivery journal is busy/,
      );
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeEnabled();
    },
  );

  it.each([
    ["explicit unconfirmed", "deferred"],
    ["legacy malformed", "deferred"],
    ["explicit unconfirmed", "queue-only"],
    ["legacy malformed", "queue-only"],
  ] as const)(
    "keeps the unconfirmed guard active in standalone controlled ChatPane when %s reply carries res.queue/res.queue_epoch and parent prop sync is %s",
    async (replyKind, syncMode) => {
      const slug = `${replyKind.replace(/\s+/g, "-")}-${syncMode}`;
      const target = `sess-standalone-partial-sync-${slug}`;
      const initialItem = queuedPrompt({
        id: `standalone-partial-${slug}`,
        session_id: target,
        hold_reason: "workspace_busy",
        delivery_state: "pending",
      });
      const onSendQueuedNow = vi.fn();

      function Harness() {
        const [queue, setQueue] = React.useState<QueuedOperatorPrompt[]>([initialItem]);
        const [queueEpoch, setQueueEpoch] = React.useState<string>("epoch-1");
        const [observationSeq, setObservationSeq] = React.useState<number | undefined>(undefined);
        const lastResponseRef = React.useRef<PromptResponse | null>(null);

        const handleSendNow = async (promptId: string): Promise<PromptResponse> => {
          onSendQueuedNow(promptId);
          const responseQueue: QueuedOperatorPrompt[] = [
            { ...initialItem, hold_reason: "workspace_busy", delivery_state: "pending" },
          ];
          const next: PromptResponse =
            replyKind === "explicit unconfirmed"
              ? {
                  session_id: target,
                  status: "queued",
                  queued: true,
                  delivered: false,
                  delivery_stage: "unconfirmed",
                  queue: responseQueue,
                  queue_epoch: "epoch-2",
                  is_busy: true,
                }
              : ({
                  session_id: target,
                  status: "sent",
                  queue: responseQueue,
                  queue_epoch: "epoch-2",
                  is_busy: true,
                } as PromptResponse);
          lastResponseRef.current = next;
          // In "deferred" mode, neither queue nor queueEpoch is updated before resolving.
          // In "queue-only" mode, only queue is updated while queueEpoch stays at "epoch-1".
          if (syncMode === "queue-only" && Array.isArray(next.queue)) {
            setQueue(next.queue);
          }
          return next;
        };

        return (
          <div>
            <button
              type="button"
              data-testid="adopt-response-snapshot"
              onClick={() => {
                const res = lastResponseRef.current;
                if (Array.isArray(res?.queue)) setQueue(res.queue);
                if (typeof res?.queue_epoch === "string") setQueueEpoch(res.queue_epoch);
              }}
            >
              Adopt response snapshot
            </button>
            <button
              type="button"
              data-testid="inject-fresh-post-attempt-snapshot"
              onClick={() => {
                setQueue([
                  { ...initialItem, hold_reason: "workspace_busy", delivery_state: "pending" },
                ]);
                if (syncMode === "deferred") {
                  setQueueEpoch("epoch-3");
                }
                setObservationSeq(allocateQueueTimelineSeq());
              }}
            >
              Fresh poll
            </button>
            <ChatPane
              agentName="ferris"
              adapter="codex"
              sessionId={target}
              turns={[]}
              isBusy
              queue={queue}
              queueEpoch={queueEpoch}
              queueObservationCurrent
              queueObservationStartedSeq={observationSeq}
              authority={{ tier: "owner", login: "owner" }}
              onSendQueuedNow={handleSendNow}
              onCancelQueued={vi.fn()}
            />
          </div>
        );
      }

      render(<Harness />);

      expect(screen.getByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
        /the delivery journal is busy/,
      );
      fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
      await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));

      // Without a positive post-attempt queueObservationStartedSeq, neither pre-attempt props
      // nor partial response sync can retire the unconfirmed guard.
      expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();
      expect(screen.getByTestId(`queued-diagnostics-${initialItem.id}`)).toHaveTextContent(
        "Unconfirmed.",
      );
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
      expect(screen.getByTestId(`queued-edit-${initialItem.id}`)).toBeDisabled();

      fireEvent.click(screen.getByTestId(`queued-send-now-${initialItem.id}`));
      expect(onSendQueuedNow).toHaveBeenCalledTimes(1);

      // Later adopting the response's own queue and queue_epoch also must NOT retire the guard.
      fireEvent.click(screen.getByTestId("adopt-response-snapshot"));
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.queryByTestId(`queued-hold-reason-${initialItem.id}`)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeDisabled();
      expect(screen.getByTestId(`queued-edit-${initialItem.id}`)).toBeDisabled();

      // A genuinely fresh post-attempt snapshot retires the guard and re-enables Send Now.
      fireEvent.click(screen.getByTestId("inject-fresh-post-attempt-snapshot"));
      expect(await screen.findByTestId(`queued-hold-reason-${initialItem.id}`)).toHaveTextContent(
        /the delivery journal is busy/,
      );
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-send-now-${initialItem.id}`)).toBeEnabled();
    },
  );

  it("review parallel Send Now late first hold does not erase newer uncertainty", async () => {
    const target = "test-parallel-late";
    const item = queuedPrompt({
      id: "parallel-id", session_id: target,
      hold_reason: "route_registration_busy", delivery_state: "pending",
    });
    const first = deferred<PromptResponse>();
    const second = deferred<PromptResponse>();
    const send = vi.fn().mockImplementationOnce(() => first.promise).mockImplementationOnce(() => second.promise);
    render(<ChatPane agentName="ferris" adapter="codex" sessionId={target} turns={[]}
      isBusy={false} queue={[item]} queueObservationStartedSeq={1} queueObservationCurrent={true}
      onSendQueuedNow={send} onCancelQueued={vi.fn()} />);
    const button = () => screen.getByTestId("queued-send-now-parallel-id");
    fireEvent.click(button());
    fireEvent.click(button());
    if (send.mock.calls.length === 1) {
      expect(button()).toBeDisabled();
      await act(async () => { first.reject(new TypeError("lost HTTP reply")); });
      expect(button()).toBeDisabled();
      return;
    }
    expect(send).toHaveBeenCalledTimes(2);
    await act(async () => { second.reject(new TypeError("lost HTTP reply")); });
    expect(button()).toBeDisabled();
    await act(async () => { first.resolve({
      session_id: target, delivery_stage: "held", queued: true, delivered: false,
      hold_reason: "route_registration_busy", prompt_id: item.id, queue: [item],
    } as PromptResponse); });
    expect(button()).toBeDisabled();
  });

  it("serializes rapid Send Now clicks in apiClient mode and keeps button disabled while in flight", async () => {
    const target = "test-parallel-api-serialize";
    const item = queuedPrompt({
      id: "parallel-api-id",
      session_id: target,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const first = deferred<PromptResponse>();
    const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    vi.spyOn(client, "getSessionTranscript").mockResolvedValue({
      session_id: target,
      turns: [],
      queue: [item],
      is_busy: true,
    });
    const sendNowSpy = vi
      .spyOn(client, "sendQueuedPromptNow")
      .mockReturnValueOnce(first.promise);

    render(
      <ChatPane
        agentName="ferris"
        adapter="codex"
        sessionId={target}
        apiClient={client}
        authority={{ tier: "owner", login: "owner" }}
      />,
    );

    const button = await screen.findByTestId(`queued-send-now-${item.id}`);
    expect(button).toBeEnabled();
    fireEvent.click(button);
    fireEvent.click(button);
    expect(sendNowSpy).toHaveBeenCalledTimes(1);
    expect(button).toBeDisabled();

    await act(async () => {
      first.reject(new TypeError("lost HTTP reply"));
      await first.promise.catch(() => {});
    });
    expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
  });

  it.each(["controlled", "apiClient"] as const)(
    "prevents an older in-flight Send Now hold reply from erasing newer uncertainty across remount (%s)",
    async (mode) => {
      const target = `test-attempt-causal-late-hold-${mode}`;
      const item = queuedPrompt({
        id: `late-hold-${mode}`,
        session_id: target,
        hold_reason: "route_registration_busy",
        delivery_state: "pending",
      });
      const first = deferred<PromptResponse>();
      const second = deferred<PromptResponse>();
      const initialSeq = allocateQueueTimelineSeq();

      if (mode === "controlled") {
        const send = vi
          .fn<() => Promise<PromptResponse>>()
          .mockImplementationOnce(() => first.promise)
          .mockImplementationOnce(() => second.promise);
        const props = {
          agentName: "ferris",
          adapter: "codex" as const,
          sessionId: target,
          turns: [] as never[],
          isBusy: false,
          queue: [item],
          queueObservationStartedSeq: initialSeq,
          queueObservationCurrent: true,
          onSendQueuedNow: send,
          onCancelQueued: vi.fn(),
        };
        const firstView = render(<ChatPane {...props} />);
        fireEvent.click(screen.getByTestId(`queued-send-now-${item.id}`));
        expect(send).toHaveBeenCalledTimes(1);
        firstView.unmount();

        // Remount while attempt 1 is still in flight, then launch attempt 2 and lose its reply.
        render(<ChatPane {...props} />);
        fireEvent.click(screen.getByTestId(`queued-send-now-${item.id}`));
        expect(send).toHaveBeenCalledTimes(2);
        await act(async () => {
          second.reject(new TypeError("lost HTTP reply"));
          await second.promise.catch(() => {});
        });
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

        // Late resolution of older attempt 1 as "held" must NOT retire attempt 2's guard or receipt.
        await act(async () => {
          first.resolve({
            session_id: target,
            status: "delivery_failed",
            delivery_stage: "held",
            queued: true,
            delivered: false,
            hold_reason: "route_registration_busy",
            prompt_id: item.id,
            queue: [item],
          });
          await first.promise;
        });
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      } else {
        const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
        vi.spyOn(client, "getSessionTranscript").mockResolvedValue({
          session_id: target,
          turns: [],
          queue: [item],
          is_busy: true,
        });
        const sendNowSpy = vi
          .spyOn(client, "sendQueuedPromptNow")
          .mockReturnValueOnce(first.promise)
          .mockReturnValueOnce(second.promise);

        const firstView = render(
          <ChatPane
            agentName="ferris"
            adapter="codex"
            sessionId={target}
            apiClient={client}
            authority={{ tier: "owner", login: "owner" }}
          />,
        );
        fireEvent.click(await screen.findByTestId(`queued-send-now-${item.id}`));
        expect(sendNowSpy).toHaveBeenCalledTimes(1);
        firstView.unmount();

        render(
          <ChatPane
            agentName="ferris"
            adapter="codex"
            sessionId={target}
            apiClient={client}
            authority={{ tier: "owner", login: "owner" }}
          />,
        );
        fireEvent.click(await screen.findByTestId(`queued-send-now-${item.id}`));
        expect(sendNowSpy).toHaveBeenCalledTimes(2);
        await act(async () => {
          second.reject(new TypeError("lost HTTP reply"));
          await second.promise.catch(() => {});
        });
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

        await act(async () => {
          first.resolve({
            session_id: target,
            status: "delivery_failed",
            delivery_stage: "held",
            queued: true,
            delivered: false,
            hold_reason: "route_registration_busy",
            prompt_id: item.id,
            queue: [item],
          });
          await first.promise;
        });
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
        expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
        expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      }
    },
  );

  it("review a noncurrent refused observation cannot erase later uncertainty", async () => {
    const target = "test-noncurrent-refusal";
    const item = queuedPrompt({
      id: "stale-refusal-id",
      session_id: target,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const props = {
      agentName: "ferris", adapter: "codex" as const, sessionId: target,
      turns: [] as never[], isBusy: false, queueObservationStartedSeq: 1,
      queueObservationCurrent: false, onCancelQueued: vi.fn(),
      onSendQueuedNow: vi.fn(async () => { throw new TypeError("lost HTTP reply"); }),
    };
    const { rerender } = render(<ChatPane {...props} queue={[item]} queueObservationCurrent={true} />);
    const button = () => screen.getByTestId("queued-send-now-stale-refusal-id");
    fireEvent.click(button());
    await waitFor(() => expect(button()).toBeDisabled());
    rerender(<ChatPane {...props} queue={[{ ...item, delivery_state: "refused" }]} />);
    rerender(<ChatPane {...props} queue={[item]} />);
    expect(button()).toBeDisabled();
  });

  it("keeps lost-reply uncertainty active across pre-attempt refused observations until a post-attempt refusal confirms it", async () => {
    // 1. Controlled mode: pre-attempt queueObservationStartedSeq with queueObservationCurrent=true
    const ctrlTarget = "test-pre-attempt-refusal-ctrl";
    const ctrlItem = queuedPrompt({
      id: "pre-attempt-refusal-ctrl-id",
      session_id: ctrlTarget,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const initialSeq = allocateQueueTimelineSeq();
    const preAttemptRefusalSeq = allocateQueueTimelineSeq();
    const onSendQueuedNow = vi.fn(async () => {
      throw new TypeError("lost HTTP reply");
    });
    const ctrlProps = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: ctrlTarget,
      turns: [] as never[],
      isBusy: false,
      onCancelQueued: vi.fn(),
      onSendQueuedNow,
    };
    const ctrlView = render(
      <ChatPane
        {...ctrlProps}
        queue={[ctrlItem]}
        queueObservationCurrent
        queueObservationStartedSeq={initialSeq}
      />,
    );
    fireEvent.click(screen.getByTestId(`queued-send-now-${ctrlItem.id}`));
    await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId(`queued-send-now-${ctrlItem.id}`)).toBeDisabled();

    // A pre-attempt refused observation (startedSeq <= recordedAtSeq) even with queueObservationCurrent=true
    // must NOT retire the guard; when the pending item renders next, Send Now stays disabled.
    ctrlView.rerender(
      <ChatPane
        {...ctrlProps}
        queue={[{ ...ctrlItem, delivery_state: "refused" }]}
        queueObservationCurrent
        queueObservationStartedSeq={preAttemptRefusalSeq}
      />,
    );
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
    ctrlView.rerender(
      <ChatPane
        {...ctrlProps}
        queue={[ctrlItem]}
        queueObservationCurrent
        queueObservationStartedSeq={preAttemptRefusalSeq}
      />,
    );
    expect(screen.getByTestId(`queued-send-now-${ctrlItem.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${ctrlItem.id}`)).toBeNull();

    // A genuinely fresh post-attempt refused observation retires the guard and keeps refusal visible.
    const postAttemptRefusalSeq = allocateQueueTimelineSeq();
    const refusedRow: QueuedOperatorPrompt = { ...ctrlItem, delivery_state: "refused" };
    ctrlView.rerender(
      <ChatPane
        {...ctrlProps}
        queue={[refusedRow]}
        queueObservationCurrent
        queueObservationStartedSeq={postAttemptRefusalSeq}
      />,
    );
    expect(within(screen.getByTestId(`queued-prompt-item-${ctrlItem.id}`)).getByRole("status"))
      .toHaveTextContent("Delivery refused. Remove this item before submitting a new prompt.");
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    expect(screen.getByTestId(`queued-send-now-${ctrlItem.id}`)).toBeDisabled();
    ctrlView.unmount();

    // 2. apiClient mode: pre-attempt refresh resolving as refused must NOT retire the guard.
    const apiTarget = "test-pre-attempt-refusal-api";
    const apiItem = queuedPrompt({
      id: "pre-attempt-refusal-api-id",
      session_id: apiTarget,
      hold_reason: "workspace_busy",
      delivery_state: "pending",
    });
    const staleRefusalRefresh = deferred<{
      session_id: string;
      turns: never[];
      queue: QueuedOperatorPrompt[];
      is_busy: boolean;
    }>();
    const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const transcriptSpy = vi
      .spyOn(client, "getSessionTranscript")
      .mockResolvedValueOnce({
        session_id: apiTarget,
        turns: [],
        queue: [apiItem],
        is_busy: true,
      })
      .mockReturnValueOnce(staleRefusalRefresh.promise)
      .mockResolvedValueOnce({
        session_id: apiTarget,
        turns: [],
        queue: [{ ...apiItem, delivery_state: "refused" }],
        is_busy: false,
      });
    const sendNowSpy = vi
      .spyOn(client, "sendQueuedPromptNow")
      .mockRejectedValueOnce(new TypeError("lost HTTP reply"));

    render(
      <ChatPane
        agentName="ferris"
        adapter="codex"
        sessionId={apiTarget}
        apiClient={client}
        authority={{ tier: "owner", login: "owner" }}
      />,
    );

    const sendBtn = await screen.findByTestId(`queued-send-now-${apiItem.id}`);
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(2));

    fireEvent.click(sendBtn);
    await waitFor(() => expect(sendNowSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Delivery unconfirmed/)).toBeInTheDocument();

    // Pre-attempt refresh resolves with delivery_state="refused" after the lost reply: must NOT retire guard.
    await act(async () => {
      staleRefusalRefresh.resolve({
        session_id: apiTarget,
        turns: [],
        queue: [{ ...apiItem, delivery_state: "refused" }],
        is_busy: false,
      });
      await staleRefusalRefresh.promise;
    });
    await waitFor(() => expect(screen.getByTestId("chat-refresh-btn")).toBeEnabled());
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
    expect(screen.getByTestId(`queued-diagnostics-${apiItem.id}`)).toHaveTextContent("Unconfirmed.");

    // Fresh post-attempt refresh reporting refusal retires the guard and surfaces the refusal.
    fireEvent.click(screen.getByTestId("chat-refresh-btn"));
    await waitFor(() => expect(transcriptSpy).toHaveBeenCalledTimes(3));
    expect(within(screen.getByTestId(`queued-prompt-item-${apiItem.id}`)).getByRole("status"))
      .toHaveTextContent("Delivery refused. Remove this item before submitting a new prompt.");
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    expect(screen.getByTestId(`queued-send-now-${apiItem.id}`)).toBeDisabled();
  });

  it("retains the second client's newer guard after an earlier lost reply", async () => {
    const target = "r3-replaced-client";
    const item = queuedPrompt({
      id: "r3-row",
      session_id: target,
      hold_reason: "workspace_busy",
      delivery_state: "pending",
    });
    const first = deferred<PromptResponse>();
    const second = deferred<PromptResponse>();
    const firstClient = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const secondClient = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const send = vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    const props = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: target,
      turns: [] as never[],
      isBusy: false,
      queue: [item],
      queueObservationStartedSeq: allocateQueueTimelineSeq(),
      queueObservationCurrent: true,
      onSendQueuedNow: send,
      onCancelQueued: vi.fn(),
    };
    const button = () => screen.getByTestId("queued-send-now-r3-row");
    const oldView = render(<ChatPane {...props} apiClient={firstClient} />);
    fireEvent.click(button());
    oldView.unmount();
    const secondView = render(<ChatPane {...props} apiClient={secondClient} />);
    fireEvent.click(button());
    expect(send).toHaveBeenCalledTimes(2);
    await act(async () => {
      second.reject(new TypeError("second reply lost"));
      await second.promise.catch(() => {});
    });
    expect(button()).toBeDisabled();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
    const postSecondSeq = allocateQueueTimelineSeq();
    await act(async () => {
      first.reject(new TypeError("first reply lost"));
      await first.promise.catch(() => {});
    });
    expect(button()).toBeDisabled();
    expect(screen.queryByTestId("queued-hold-reason-r3-row")).toBeNull();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

    // Confirm firstClient's late rejection did not overwrite secondClient's guard or receipt recordedAtSeq.
    secondView.rerender(
      <ChatPane
        {...props}
        apiClient={secondClient}
        queue={[{ ...item }]}
        queueObservationStartedSeq={postSecondSeq}
        queueObservationCurrent
      />,
    );
    expect(button()).toBeEnabled();
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    expect(screen.getByTestId("queued-hold-reason-r3-row")).toHaveTextContent(
      /the delivery journal is busy/,
    );
  });

  it("isolates a replacement client when the first client's reply fails first (reverse rejection order)", async () => {
    // 1. First client rejects before the replacement client even clicks Send Now.
    const targetBeforeClick = "r3-reverse-before-click";
    const itemBeforeClick = queuedPrompt({
      id: "r3-rev-before",
      session_id: targetBeforeClick,
      hold_reason: "workspace_busy",
      delivery_state: "pending",
    });
    const firstA = deferred<PromptResponse>();
    const secondA = deferred<PromptResponse>();
    const firstClientA = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const secondClientA = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const sendA = vi.fn().mockReturnValueOnce(firstA.promise).mockReturnValueOnce(secondA.promise);
    const propsA = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: targetBeforeClick,
      turns: [] as never[],
      isBusy: false,
      queue: [itemBeforeClick],
      queueObservationStartedSeq: allocateQueueTimelineSeq(),
      queueObservationCurrent: true,
      onSendQueuedNow: sendA,
      onCancelQueued: vi.fn(),
    };
    const oldViewA = render(<ChatPane {...propsA} apiClient={firstClientA} />);
    fireEvent.click(screen.getByTestId(`queued-send-now-${itemBeforeClick.id}`));
    oldViewA.unmount();

    const newViewA = render(<ChatPane {...propsA} apiClient={secondClientA} />);
    await act(async () => {
      firstA.reject(new TypeError("first client reply lost early"));
      await firstA.promise.catch(() => {});
    });
    // Replacement client is unaffected by firstClient's earlier lost reply.
    expect(screen.getByTestId(`queued-send-now-${itemBeforeClick.id}`)).toBeEnabled();
    expect(screen.getByTestId(`queued-hold-reason-${itemBeforeClick.id}`)).toHaveTextContent(
      /the delivery journal is busy/,
    );
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();

    // Replacement client's own lost reply still guards it cleanly.
    fireEvent.click(screen.getByTestId(`queued-send-now-${itemBeforeClick.id}`));
    expect(sendA).toHaveBeenCalledTimes(2);
    await act(async () => {
      secondA.reject(new TypeError("second client reply lost"));
      await secondA.promise.catch(() => {});
    });
    expect(screen.getByTestId(`queued-send-now-${itemBeforeClick.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${itemBeforeClick.id}`)).toBeNull();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

    newViewA.rerender(
      <ChatPane
        {...propsA}
        apiClient={secondClientA}
        queue={[{ ...itemBeforeClick }]}
        queueObservationStartedSeq={allocateQueueTimelineSeq()}
        queueObservationCurrent
      />,
    );
    expect(screen.getByTestId(`queued-send-now-${itemBeforeClick.id}`)).toBeEnabled();
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
    newViewA.unmount();

    // 2. Both attempts in flight across two clients; first rejects first, then second rejects.
    const targetInFlight = "r3-reverse-inflight";
    const itemInFlight = queuedPrompt({
      id: "r3-rev-inflight",
      session_id: targetInFlight,
      hold_reason: "route_registration_busy",
      delivery_state: "pending",
    });
    const firstB = deferred<PromptResponse>();
    const secondB = deferred<PromptResponse>();
    const firstClientB = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const secondClientB = new HubApiClient({ fetchImpl: async () => new Response("{}") });
    const sendB = vi.fn().mockReturnValueOnce(firstB.promise).mockReturnValueOnce(secondB.promise);
    const propsB = {
      agentName: "ferris",
      adapter: "codex" as const,
      sessionId: targetInFlight,
      turns: [] as never[],
      isBusy: false,
      queue: [itemInFlight],
      queueObservationStartedSeq: allocateQueueTimelineSeq(),
      queueObservationCurrent: true,
      onSendQueuedNow: sendB,
      onCancelQueued: vi.fn(),
    };
    const oldViewB = render(<ChatPane {...propsB} apiClient={firstClientB} />);
    fireEvent.click(screen.getByTestId(`queued-send-now-${itemInFlight.id}`));
    oldViewB.unmount();

    const newViewB = render(<ChatPane {...propsB} apiClient={secondClientB} />);
    fireEvent.click(screen.getByTestId(`queued-send-now-${itemInFlight.id}`));
    expect(sendB).toHaveBeenCalledTimes(2);
    await act(async () => {
      firstB.reject(new TypeError("first client reply lost while second in flight"));
      await firstB.promise.catch(() => {});
    });
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();

    await act(async () => {
      secondB.reject(new TypeError("second client reply lost"));
      await secondB.promise.catch(() => {});
    });
    expect(screen.getByTestId(`queued-send-now-${itemInFlight.id}`)).toBeDisabled();
    expect(screen.queryByTestId(`queued-hold-reason-${itemInFlight.id}`)).toBeNull();
    expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

    newViewB.rerender(
      <ChatPane
        {...propsB}
        apiClient={secondClientB}
        queue={[{ ...itemInFlight }]}
        queueObservationStartedSeq={allocateQueueTimelineSeq()}
        queueObservationCurrent
      />,
    );
    expect(screen.getByTestId(`queued-send-now-${itemInFlight.id}`)).toBeEnabled();
    expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
  });

  it.each(["lost reply", "explicit unconfirmed"] as const)(
    "preserves the newer guard and recordedAtSeq on same-client remount when an older attempt ends later (%s)",
    async (lateOutcome) => {
      const slug = lateOutcome.replace(/\s+/g, "-");
      const target = `r3-same-client-${slug}`;
      const item = queuedPrompt({
        id: `r3-same-${slug}`,
        session_id: target,
        hold_reason: "workspace_busy",
        delivery_state: "pending",
      });
      const first = deferred<PromptResponse>();
      const second = deferred<PromptResponse>();
      const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
      const send = vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
      const props = {
        agentName: "ferris",
        adapter: "codex" as const,
        sessionId: target,
        turns: [] as never[],
        isBusy: false,
        queue: [item],
        queueObservationStartedSeq: allocateQueueTimelineSeq(),
        queueObservationCurrent: true,
        apiClient: client,
        onSendQueuedNow: send,
        onCancelQueued: vi.fn(),
      };
      const button = () => screen.getByTestId(`queued-send-now-${item.id}`);

      const oldView = render(<ChatPane {...props} />);
      fireEvent.click(button());
      oldView.unmount();

      // Snapshot started between first attempt and second attempt.
      const pollBetweenSeq = allocateQueueTimelineSeq();

      const view = render(<ChatPane {...props} />);
      fireEvent.click(button());
      expect(send).toHaveBeenCalledTimes(2);

      // Second attempt rejects first and records the newer guard/receipt.
      await act(async () => {
        second.reject(new TypeError("second reply lost"));
        await second.promise.catch(() => {});
      });
      expect(button()).toBeDisabled();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

      // Snapshot started after second rejected, before older first attempt settles.
      const postSecondSeq = allocateQueueTimelineSeq();

      await act(async () => {
        if (lateOutcome === "lost reply") {
          first.reject(new TypeError("first reply lost late"));
          await first.promise.catch(() => {});
        } else {
          first.resolve({
            session_id: target,
            status: "queued",
            queued: true,
            delivered: false,
            delivery_stage: "unconfirmed",
            queue: [item],
            is_busy: true,
          });
          await first.promise;
        }
      });

      expect(button()).toBeDisabled();
      expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

      // A poll started between first and second must NOT retire second's newer guard.
      view.rerender(
        <ChatPane
          {...props}
          queue={[{ ...item }]}
          queueObservationStartedSeq={pollBetweenSeq}
          queueObservationCurrent
        />,
      );
      expect(button()).toBeDisabled();
      expect(screen.queryByTestId(`queued-hold-reason-${item.id}`)).toBeNull();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();

      // A poll started after second rejected (before first settled) DOES retire second's guard
      // and receipt, proving older attemptSeq did not overwrite recordedAtSeq.
      view.rerender(
        <ChatPane
          {...props}
          queue={[{ ...item }]}
          queueObservationStartedSeq={postSecondSeq}
          queueObservationCurrent
        />,
      );
      expect(button()).toBeEnabled();
      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId(`queued-hold-reason-${item.id}`)).toHaveTextContent(
        /the delivery journal is busy/,
      );
    },
  );

  it.each([
    ["lost reply", "transient-busy"],
    ["explicit unconfirmed", "refusal"],
  ] as const)(
    "preserves the direct Codex Send Now unconfirmed warning when it fails (%s) after a newer queued Send Now fails on the same client and the queued guard retires on %s",
    async (directOutcome, retirementPoll) => {
      const slug = `${directOutcome.replace(/\s+/g, "-")}-${retirementPoll}`;
      const target = `r3-direct-before-queued-${slug}`;
      const item = queuedPrompt({
        id: `r3-dbq-${slug}`,
        session_id: target,
        hold_reason: "workspace_busy",
        delivery_state: "pending",
      });
      const directAttempt = deferred<PromptResponse>();
      const queuedAttempt = deferred<PromptResponse>();
      const followupDirect = deferred<PromptResponse>();
      const client = new HubApiClient({ fetchImpl: async () => new Response("{}") });
      const sendDirect = vi
        .fn()
        .mockReturnValueOnce(directAttempt.promise)
        .mockReturnValueOnce(followupDirect.promise);
      const sendQueued = vi.fn().mockReturnValueOnce(queuedAttempt.promise);
      const props = {
        agentName: "ferris",
        adapter: "codex" as const,
        sessionId: target,
        turns: [] as never[],
        isBusy: false,
        queue: [item],
        queueObservationStartedSeq: allocateQueueTimelineSeq(),
        queueObservationCurrent: true,
        apiClient: client,
        authority: { tier: "owner", login: "owner" } as const,
        onSendPrompt: sendDirect,
        onSendQueuedNow: sendQueued,
        onCancelQueued: vi.fn(),
      };

      const view = render(<ChatPane {...props} />);
      const toggle = screen.getByTestId("always-send-now-toggle") as HTMLInputElement;
      if (!toggle.checked) fireEvent.click(toggle);

      // 1. Direct Codex Send Now starts first (lower attemptSeq) and stays in flight.
      fireEvent.change(screen.getByLabelText("Message"), {
        target: { value: "Direct send while queued item is held" },
      });
      fireEvent.click(screen.getByTestId("send-prompt-btn"));
      expect(sendDirect).toHaveBeenCalledTimes(1);
      expect(sendDirect.mock.calls[0][1]).toMatchObject({ send_now: true });

      // 2. Queued Send Now starts second (higher attemptSeq) on the same client and fails first.
      fireEvent.click(screen.getByTestId(`queued-send-now-${item.id}`));
      expect(sendQueued).toHaveBeenCalledTimes(1);
      await act(async () => {
        queuedAttempt.reject(new TypeError("queued reply lost"));
        await queuedAttempt.promise.catch(() => {});
      });

      expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      const queuedReceipt = sessionDeliveryReceipts.get(target);
      expect(queuedReceipt?.unconfirmedPromptId).toBe(item.id);
      const queuedAttemptSeq = queuedReceipt?.attemptSeq ?? 0;
      const queuedRecordedAtSeq = queuedReceipt?.recordedAtSeq ?? 0;

      // 3. The earlier direct Codex Send Now fails unconfirmed afterward.
      await act(async () => {
        if (directOutcome === "lost reply") {
          directAttempt.reject(new TypeError("direct reply lost"));
          await directAttempt.promise.catch(() => {});
        } else {
          directAttempt.resolve({
            session_id: target,
            status: "queued",
            queued: false,
            delivered: false,
            delivery_stage: "unconfirmed",
          });
          await directAttempt.promise;
        }
      });

      const mergedReceipt = sessionDeliveryReceipts.get(target);
      expect(mergedReceipt?.stage).toBe("unconfirmed");
      expect(mergedReceipt?.unconfirmedPromptId).toBeUndefined();
      expect(mergedReceipt?.attemptSeq).toBe(queuedAttemptSeq);
      expect(mergedReceipt?.recordedAtSeq).toBeGreaterThan(queuedRecordedAtSeq);
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();

      // 4. Retiring the queued prompt's guard on a fresh poll must NOT erase the direct warning.
      const freshQueue: QueuedOperatorPrompt[] =
        retirementPoll === "transient-busy"
          ? [{ ...item, delivery_state: "pending", hold_reason: "workspace_busy" }]
          : [{ ...item, delivery_state: "refused", hold_reason: "workspace_busy" }];
      view.rerender(
        <ChatPane
          {...props}
          queue={freshQueue}
          queueObservationStartedSeq={allocateQueueTimelineSeq()}
          queueObservationCurrent
        />,
      );

      if (retirementPoll === "transient-busy") {
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeEnabled();
        expect(screen.getByTestId(`queued-hold-reason-${item.id}`)).toHaveTextContent(
          /the delivery journal is busy/,
        );
      } else {
        expect(within(screen.getByTestId(`queued-prompt-item-${item.id}`)).getByRole("status"))
          .toHaveTextContent("Delivery refused. Remove this item before submitting a new prompt.");
        expect(screen.getByTestId(`queued-send-now-${item.id}`)).toBeDisabled();
      }
      expect(screen.getByText(/Delivery unconfirmed/)).toBeInTheDocument();
      expect(sessionDeliveryReceipts.get(target)?.stage).toBe("unconfirmed");
      expect(sessionDeliveryReceipts.get(target)?.unconfirmedPromptId).toBeUndefined();

      // 5. A later successful send started after the failure clears the warning cleanly.
      fireEvent.change(screen.getByLabelText("Message"), {
        target: { value: "Follow-up direct send after recovery" },
      });
      fireEvent.click(screen.getByTestId("send-prompt-btn"));
      expect(sendDirect).toHaveBeenCalledTimes(2);
      await act(async () => {
        followupDirect.resolve({
          session_id: target,
          status: "sent",
          queued: false,
          delivered: true,
          delivery_stage: "vendor_queued",
        });
        await followupDirect.promise;
      });

      expect(screen.queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByText("Submitted to Codex queue.")).toBeInTheDocument();
    },
  );
});
