import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HubApiClient } from "../api/client";
import {
  ChatPane,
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
    sessionDraftMemory.clear();
    sessionSendErrors.clear();
    sessionDeliveryReceipts.clear();
    window.localStorage.clear();
  });

  it("classifies transient busy holds separately from composer holds", () => {
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "route_registration_busy" }))).toBe(true);
    expect(isTransientBusyHold(queuedPrompt({ hold_reason: "workspace_busy" }))).toBe(true);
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

  it("does not mask transient busy holds behind a lost-reply fence or ask unconfirmed-removal confirmation", async () => {
    const target = "sess-transient-lost-reply";
    const item = queuedPrompt({
      id: "transient-lost",
      session_id: target,
      hold_reason: "workspace_busy",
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
      fireEvent.click(screen.getByTestId("queued-send-now-transient-lost"));
      await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(1));

      rerender(<ChatPane {...props} queue={[item]} />);
      const row = screen.getByTestId("queued-prompt-item-transient-lost");
      expect(within(row).queryByText(/Delivery unconfirmed/)).toBeNull();
      expect(screen.getByTestId("queued-hold-reason-transient-lost")).toHaveTextContent(
        /the delivery journal is busy/,
      );
      const sendNow = screen.getByTestId("queued-send-now-transient-lost");
      expect(sendNow).toBeEnabled();
      fireEvent.click(sendNow);
      await waitFor(() => expect(onSendQueuedNow).toHaveBeenCalledTimes(2));

      rerender(
        <ChatPane
          {...props}
          queue={[{ ...item, delivery_state: "unconfirmed" }]}
        />,
      );
      fireEvent.click(screen.getByTestId("queued-cancel-transient-lost"));
      await waitFor(() => expect(onCancelQueued).toHaveBeenCalledWith("transient-lost"));
      expect(confirm).not.toHaveBeenCalled();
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
        status: "queued",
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
});
