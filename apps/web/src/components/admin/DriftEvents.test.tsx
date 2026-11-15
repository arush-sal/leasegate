import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { DriftEvents } from "./DriftEvents";
import { drift } from "../github/fixtures";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it.each(["reviewed", "resolved"])("marks drift %s and reloads", async (status) => {
  const f = stub({ "GET /api/v1/admin/drift-events": json(200, { items: [drift, { ...drift, id: "d2", review_status: "RESOLVED" }] }), "POST /api/v1/admin/drift-events/d1/review": json(202, {}) });
  render(<DriftEvents csrf="tok" />);
  expect(await screen.findAllByText(drift.kind)).toHaveLength(2);
  expect(f.mock.calls[0][0]).toBe("/api/v1/admin/drift-events?provider=github");
  expect(screen.getByText("Review only: LeaseGate never repairs or removes provider access.")).toBeInTheDocument();
  expect(screen.getAllByRole("textbox")).toHaveLength(1);
  fireEvent.change(screen.getByLabelText("Resolution"), { target: { value: "checked" } });
  fireEvent.click(screen.getByRole("button", { name: `Mark ${status}` }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/drift-events/d1/review")!.body).toEqual({ review_status: status.toUpperCase(), resolution: "checked" }));
  await waitFor(() => expect(f.mock.calls.filter(([u]) => u.startsWith("/api/v1/admin/drift-events?")).length).toBe(2));
});
