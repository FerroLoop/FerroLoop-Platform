import { fireEvent, render, screen, within } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { HubApiClient } from "../api/client";
import { ChatPane } from "../components/ChatPane";
import type { PromptRecoveryDraft } from "../types/api";

it("reviews the original draft and submits only its displayed recovery version", async () => {
  const draft: PromptRecoveryDraft = {
    id: "draft-1",
    version: "version-1",
    registration: {
      id: "registration-1",
      persona: "worker",
      session_id: "old-session",
      registered_at: null,
    },
    outcome: "unconfirmed",
    detail: "The original session may have received the prompt.",
    prompt: "Original draft",
    by: "ferris",
    created_at: "2026-12-27T04:10:00Z",
    attachments: [],
  };
  const path = "/api/v1/prompt-recovery";
  const mutation = vi.fn();
  let current: PromptRecoveryDraft[] = [draft];
  const reviewVersion = "version-2";
  const fetchImpl: typeof fetch = async (input, init) => {
    if (input === path) return Response.json({ drafts: current });
    if (input === `${path}/draft-1/dismiss`) {
      mutation(input, init?.method, JSON.parse(String(init?.body)));
      if (JSON.parse(String(init?.body)).version !== reviewVersion) {
        current = [{
          ...draft,
          version: reviewVersion,
          prompt: "Updated draft",
          attempted_route: { persona: "worker", session_id: "successor-session", registered_at: null },
        }];
        return Response.json({ error: "changed" }, { status: 409 });
      }
      current = [];
      return Response.json({ id: draft.id });
    }
    if (init?.method === "POST" || init?.method === "DELETE") {
      mutation(input, init.method, init.body);
    }
    return Response.json({ commands: [] });
  };
  const client = new HubApiClient({ fetchImpl });
  const { rerender } = render(<ChatPane apiClient={client} sessionId="replacement" turns={[]} />);
  expect(screen.queryByRole("button", { name: "Prompt recovery" })).not.toBeInTheDocument();

  rerender(<ChatPane apiClient={client} sessionId="replacement" turns={[]} recoveryOwner="owner" />);
  const modal = document.querySelector("dialog")!;
  // JSDOM does not implement native dialog opening. Browser acceptance covers the actual control.
  modal.showModal = () => modal.setAttribute("open", "");
  fireEvent.click(screen.getByRole("button", { name: "Prompt recovery" }));
  const recovery = screen.getByRole("dialog", { name: "Prompt recovery" });
  const review = within(recovery);
  const reveal = await review.findByText("Delivery unconfirmed · worker");
  reveal.closest("details")!.open = true;
  expect(review.getByText("old-session")).toBeVisible();
  expect(review.getByText("Original draft")).toBeVisible();

  fireEvent.click(review.getByRole("button", { name: "Dismiss draft" }));
  expect(await review.findByRole("alert")).toHaveTextContent("This draft changed or was dismissed.");
  expect(review.getByRole("button", { name: "Dismiss draft" })).toBeDisabled();

  fireEvent.click(review.getByRole("button", { name: "Refresh recovery" }));
  const revised = await review.findByText("Delivery unconfirmed · worker");
  revised.closest("details")!.open = true;
  expect(review.getByText("Updated draft")).toBeVisible();
  expect(review.getByText("old-session").parentElement).toHaveTextContent("Original session");
  expect(review.getByText("successor-session").parentElement).toHaveTextContent("Attempted session");
  fireEvent.click(review.getByRole("button", { name: "Dismiss draft" }));
  expect(await review.findByText("No drafts to review.")).toBeVisible();
  expect(review.getByRole("status")).toHaveTextContent("Draft dismissed.");
  expect(mutation.mock.calls).toEqual([
    [`${path}/draft-1/dismiss`, "POST", { registration: "registration-1", version: "version-1" }],
    [`${path}/draft-1/dismiss`, "POST", { registration: "registration-1", version: "version-2" }],
  ]);
});
