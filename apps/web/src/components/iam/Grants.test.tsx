import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, stub } from "@/testkit";
import { Grants } from "./Grants";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
it("labels invited grants pending, never active", async () => {
  stub({ "GET /api/v1/grants": json(200, { items: [{ id: "g1", state: "INVITED", edge_key: "github/10/repo/20/collab/42", invitation_deadline: "2026-11-20T00:00:00Z" }] }) });
  render(<Grants />);
  expect(await screen.findByText("Invitation pending until 2026-11-20T00:00:00Z; not active")).toBeInTheDocument();
  expect(screen.queryByText("verified active")).not.toBeInTheDocument();
});
