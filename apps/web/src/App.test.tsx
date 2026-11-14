import { render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";

afterEach(() => vi.unstubAllGlobals());

it("fetches same-origin /api/v1/version and renders it", async () => {
  const fetchMock = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ version: "1.2.3", commit: "abc", ui: "embedded" }),
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<App />);
  expect(await screen.findByText("1.2.3")).toBeInTheDocument();
  expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/version");
});
