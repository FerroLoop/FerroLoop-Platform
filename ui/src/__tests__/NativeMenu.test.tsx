import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HubApiError } from "../api/client";
import { NativeMenu } from "../components/NativeMenu";

const target = { session_id: "antigravity:ada", generation: "first" };
const view = {
  ...target, view_id: "view-1", contents: "Approval?\n  1. Run\n  2. Cancel",
  rows: 24, cols: 80, cursor_row: 1, cursor_col: 2, expires_in_ms: 30_000,
  actions: ["up", "down", "confirm", "cancel"],
};
const open = () => fireEvent.click(screen.getByRole("button", { name: "Review terminal" }));

describe("Native terminal review", () => {
  beforeEach(() => {
    HTMLDialogElement.prototype.showModal = function () { this.setAttribute("open", ""); };
    HTMLDialogElement.prototype.close = function () { this.removeAttribute("open"); };
  });
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("displays a pre-registration screen verbatim and sends one explicit action for the view", async () => {
    const request = vi.fn().mockResolvedValueOnce(view)
      .mockResolvedValueOnce({ ...target, outcome: "written" })
      .mockResolvedValueOnce({ ...view, contents: "Done", view_id: "view-2" });
    render(<NativeMenu target={target} apiClient={{ request }} />);
    expect(request).not.toHaveBeenCalled();
    open();
    const confirm = await screen.findByRole("button", { name: "Confirm selection" });
    expect(screen.getByText(/Approval/).textContent).toBe(view.contents);
    expect(request.mock.calls[0][0]).toBe("/api/v1/hosted-sessions/antigravity%3Aada/native-menu?generation=first");
    fireEvent.click(confirm);
    fireEvent.click(confirm);
    await screen.findByText("Done");
    expect(request).toHaveBeenCalledTimes(3);
    expect(JSON.parse(request.mock.calls[1][1].body)).toEqual({ view_id: "view-1", generation: "first", action: "confirm" });
    expect(request.mock.calls[1][1].method).toBe("POST");
    expect(request.mock.calls[1][0]).toBe("/api/v1/hosted-sessions/antigravity%3Aada/native-menu");
  });

  it("holds on a lost reply and never automatically repeats the action", async () => {
    const request = vi.fn().mockResolvedValueOnce(view).mockRejectedValueOnce(new Error("lost reply"));
    render(<NativeMenu target={target} apiClient={{ request }} />);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Confirm selection" }));
    await screen.findByText(/outcome is unknown/i);
    expect(request).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("button", { name: "Confirm selection" })).toBeNull();
  });

  it.each([
    ["not_written", "first", /No input was written/],
    ["uncertain", "first", /outcome is unknown/],
    ["written", "different-launch", /outcome is unknown/],
  ] as const)("holds on %s with generation %s", async (outcome, generation, label) => {
    const request = vi.fn().mockResolvedValueOnce(view).mockResolvedValueOnce({ ...target, generation, outcome });
    render(<NativeMenu target={target} apiClient={{ request }} />);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Move up" }));
    expect(await screen.findByText(label)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Move up" })).toBeNull();
    expect(request).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["This launch has no supported CLI version evidence for terminal navigation.", /supported CLI version/],
    ["The hosted launch or terminal view changed. Refresh the terminal.", /changed or expired/],
  ] as const)("explains why terminal navigation is unavailable for a 409 response of %s", async (message, expected) => {
    const request = vi.fn().mockRejectedValue(new HubApiError(409, message));
    render(<NativeMenu target={target} apiClient={{ request }} />);
    open();
    expect(await screen.findByText(expected)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Confirm selection" })).toBeNull();
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("expires an idle screen and requires an explicit refresh", async () => {
    vi.useFakeTimers();
    const request = vi.fn().mockResolvedValue(view);
    render(<NativeMenu target={target} apiClient={{ request }} />);
    await act(async () => { open(); });
    expect(screen.getByRole("button", { name: "Move down" })).toBeEnabled();
    act(() => { vi.advanceTimersByTime(30_001); });
    expect(screen.queryByRole("button", { name: "Move down" })).toBeNull();
    expect(screen.getByText(/expired/)).toBeVisible();
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("ignores a late read after closing and reopening the dialog", async () => {
    let finish!: (value: typeof view) => void;
    const request = vi.fn().mockReturnValueOnce(new Promise<typeof view>((resolve) => { finish = resolve; }))
      .mockResolvedValueOnce({ ...view, view_id: "new", contents: "New view" });
    render(<NativeMenu target={target} apiClient={{ request }} />);
    open();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    open();
    await screen.findByText("New view");
    await act(async () => finish(view));
    expect(screen.queryByText(/Approval/)).toBeNull();
    expect(screen.getByText("New view")).toBeVisible();
  });

  it("does not show evidence from a different launch", async () => {
    const request = vi.fn().mockResolvedValue({ ...view, generation: "older" });
    render(<NativeMenu target={target} apiClient={{ request }} />);
    open();
    await waitFor(() => expect(screen.getByText(/unavailable/i)).toBeTruthy());
    expect(screen.queryByText(/Approval/)).toBeNull();
  });
});
