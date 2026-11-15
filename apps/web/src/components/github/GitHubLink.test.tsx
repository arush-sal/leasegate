import { StrictMode } from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { GitHubLink } from "./GitHubLink";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });
it("shows linked login and immutable id", async () => {
  stub({ "GET /api/v1/github/link": json(200, { linked: true, login: "alice", github_user_id: 42 }) });
  render(<GitHubLink csrf="t" />);
  expect(await screen.findByText(/alice.*42/)).toBeInTheDocument();
});
it("starts authorization using an injectable navigation function", async () => {
  const assign = vi.fn();
  stub({ "GET /api/v1/github/link": json(200, { linked: false }), "GET /api/v1/github/link/authorize": json(200, { authorize_url: "https://github.com/login/oauth/authorize?state=test" }) });
  render(<GitHubLink csrf="t" assign={assign} />);
  fireEvent.click(await screen.findByRole("button", { name: "Link GitHub account" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("https://github.com/login/oauth/authorize?state=test"));
});
it.each([200, 409, 501])("completes callback, clears query and reloads status after %s", async (status) => {
  window.history.replaceState(null, "", "/?github_link=callback&code=abc&state=xyz");
  const f = stub({ "GET /api/v1/github/link": json(200, { linked: false }), "POST /api/v1/github/link/complete": json(status, { code: "FAILED", message: "stub" }) });
  render(<GitHubLink csrf="tok" />);
  await waitFor(() => expect(posted(f, "POST /api/v1/github/link/complete")).toBeDefined());
  await waitFor(() => expect(window.location.search).toBe(""));
  expect(posted(f, "POST /api/v1/github/link/complete")!.body).toEqual({ code: "abc", state: "xyz" });
  expect(posted(f, "POST /api/v1/github/link/complete")!.headers.headers["X-CSRF-Token"]).toBe("tok");
  await screen.findByRole("button", { name: "Link GitHub account" });
  if (status === 409) expect(screen.getByRole("alert")).toHaveTextContent("That GitHub account is linked to another user");
});

it.each([202, 409])("waits for callback completion under StrictMode after %s", async (status) => {
  window.history.replaceState(null, "", "/?github_link=callback&code=abc&state=xyz");
  let release: (value: unknown) => void = () => {};
  const pending = new Promise((r) => { release = r; });
  const f = stub({ "POST /api/v1/github/link/complete": () => pending, "GET /api/v1/github/link": json(200, { linked: true, login: "alice", github_user_id: 42 }) });
  render(<StrictMode><GitHubLink csrf="tok" /></StrictMode>);
  expect(f.mock.calls.filter(([u]) => u === "/api/v1/github/link/complete")).toHaveLength(1);
  expect(f.mock.calls.filter(([u]) => u === "/api/v1/github/link")).toHaveLength(0);
  release(json(status, { code: "CONFLICT", message: "already linked" }));
  expect(await screen.findByText(/alice.*42/)).toBeInTheDocument();
  if (status === 409) expect(screen.getByRole("alert")).toHaveTextContent("That GitHub account is linked to another user");
  expect(window.location.search).toBe("");
});
