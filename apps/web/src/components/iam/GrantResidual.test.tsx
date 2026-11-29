import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, stub } from "@/testkit";
import { Grants } from "./Grants";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("grants list shows residual exposure and honest state labels", async () => {
  stub({
    "GET /api/v1/grants": json(200, { items: [{ id: "g1", state: "REVOKED", provider: "aws", edge_key: "e", residual_exposure: { kind: "STS_SESSION", max_seconds: 43200, note: "", until: "2030-01-01T12:00:00Z" } }], next_cursor: null }),
  });
  render(<Grants />);
  expect(await screen.findByText("edge revoked; existing sessions may persist")).toBeInTheDocument();
  expect(document.querySelector('time[datetime="2030-01-01T12:00:00Z"]')).not.toBeNull();
  expect(screen.getByText(/may remain valid for up to 12h/)).toBeInTheDocument();
});
