import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { json, posted, stub } from "@/testkit";
import { EksRequestForm } from "./EksRequestForm";
import { EksReview } from "./EksReview";
import { EksClusters } from "../admin/EksClusters";
import { RequestDetail } from "../iam/RequestDetail";
import { cluster, eksReview } from "./fixtures";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const POLICY = cluster.allowlist.allowed_policy_arns[0];

it("submits a namespace-scoped request with the derived edge key", async () => {
  const f = stub({
    "GET /api/v1/eks/clusters": json(200, { items: [cluster] }),
    "POST /api/v1/requests": json(202, { operation_id: "o", request_id: "r5", status_url: "/x", status: "PENDING_APPROVAL" }),
  });
  const done = vi.fn();
  render(<EksRequestForm csrf="tok" onDone={done} />);
  fireEvent.change(await screen.findByLabelText(/cluster/i), { target: { value: cluster.cluster_key } });
  fireEvent.change(screen.getByLabelText(/access policy/i), { target: { value: POLICY } });
  expect(screen.queryByRole("radio", { name: /whole cluster/i })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox", { name: "dev" }));
  fireEvent.change(screen.getByLabelText(/reason/i), { target: { value: "debug" } });
  fireEvent.click(screen.getByRole("button", { name: /submit/i }));
  await waitFor(() => expect(done).toHaveBeenCalledWith("r5"));
  expect(posted(f, "POST /api/v1/requests")!.body).toEqual({
    provider: "eks",
    edge_key: `${cluster.request_entry_key}/assoc/${POLICY}`,
    entitlement: { kind: "eks_access_policy_association", permission: "namespace", eks: { namespaces: ["dev"] } },
    reason: "debug",
  });
});

it("cluster scope is offered only when allowed", async () => {
  stub({ "GET /api/v1/eks/clusters": json(200, { items: [{ ...cluster, allowlist: { ...cluster.allowlist, allow_cluster_scope: true } }] }) });
  render(<EksRequestForm csrf="tok" onDone={() => {}} />);
  fireEvent.change(await screen.findByLabelText(/cluster/i), { target: { value: cluster.cluster_key } });
  expect(screen.getByRole("radio", { name: /whole cluster/i })).toBeInTheDocument();
});

it("unsupported access mode and missing mapping disable the cluster with a reason", async () => {
  stub({
    "GET /api/v1/eks/clusters": json(200, {
      items: [
        { ...cluster, access_entries_supported: false, authentication_mode: "CONFIG_MAP" },
        { ...cluster, cluster_key: "aws/111122223333/eks/us-east-1/other", name: "other", request_entry_key: null },
      ],
    }),
  });
  render(<EksRequestForm csrf="tok" onDone={() => {}} />);
  await screen.findByLabelText(/cluster/i);
  expect(screen.getByRole("option", { name: /prod.*access entries unsupported/i })).toBeDisabled();
  expect(screen.getByRole("option", { name: /other.*no identity mapping/i })).toBeDisabled();
  expect(screen.getByRole("button", { name: /submit/i })).toBeDisabled();
});

it("review shows a conspicuous namespace warning and the preexisting-entry notice", () => {
  render(<EksReview review={eksReview} />);
  expect(screen.getByRole("alert")).toHaveTextContent(/namespace.*not verified/i);
  expect(screen.getByText(/existing entry is preserved and never deleted/i)).toBeInTheDocument();
  expect(screen.getByText("dev")).toBeInTheDocument();
});

it("request detail renders the eks review", async () => {
  stub({
    "GET /api/v1/requests/r1": json(200, {
      id: "r1", version: 1, status: "PENDING_APPROVAL", provider: "eks", edge_key: "e", reason: "x", eks_review: eksReview,
      entitlement: { kind: "eks_access_policy_association", permission: "namespace" },
    }),
  });
  render(<RequestDetail id="r1" csrf="t" canApprove onBack={() => {}} />);
  expect(await screen.findByRole("region", { name: /eks review/i })).toBeInTheDocument();
});

it("admin registers a cluster and updates an allowlist", async () => {
  const f = stub({
    "GET /api/v1/admin/scopes": json(200, {
      items: [{ id: "s1", provider: "eks", scope_key: cluster.cluster_key, status: "approved", allowed_catalogs: [], eks: cluster.allowlist, created_at: "" }],
    }),
    "POST /api/v1/admin/scopes": json(202, { operation_id: "o", status_url: "/x", status: "APPROVED" }),
    "POST /api/v1/admin/scopes/s1/eks-allowlist": json(202, { operation_id: "o", status_url: "/x", status: "APPROVED" }),
  });
  render(<EksClusters csrf="tok" />);
  fireEvent.change(await screen.findByLabelText(/account id/i), { target: { value: "111122223333" } });
  fireEvent.change(screen.getByLabelText(/region/i), { target: { value: "us-east-1" } });
  fireEvent.change(screen.getByLabelText(/cluster name/i), { target: { value: "prod" } });
  fireEvent.change(screen.getByLabelText(/protect tag key/i), { target: { value: "protect" } });
  fireEvent.change(screen.getByLabelText(/protect tag value/i), { target: { value: "true" } });
  fireEvent.change(screen.getByLabelText(/^policy arns/i, { selector: "#reg-arns" }), { target: { value: POLICY } });
  fireEvent.change(screen.getByLabelText(/^namespaces/i, { selector: "#reg-ns" }), { target: { value: "dev, staging" } });
  fireEvent.change(screen.getByLabelText(/^reason/i, { selector: "#reg-reason" }), { target: { value: "why" } });
  fireEvent.click(screen.getByRole("button", { name: /register cluster/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/scopes")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/scopes")!.body).toEqual({
    provider: "eks",
    scope_key: cluster.cluster_key,
    protect_tag_key: "protect",
    protect_tag_value: "true",
    eks: { allowed_policy_arns: [POLICY], allowed_namespaces: ["dev", "staging"], allow_cluster_scope: false },
    reason: "why",
  });

  fireEvent.click(await screen.findByRole("button", { name: /edit allowlist/i }));
  fireEvent.click(screen.getByRole("checkbox", { name: /allow cluster scope/i }));
  fireEvent.change(screen.getByLabelText(/^reason/i, { selector: "#al-reason" }), { target: { value: "widen" } });
  fireEvent.click(screen.getByRole("button", { name: /save allowlist/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/scopes/s1/eks-allowlist")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/scopes/s1/eks-allowlist")!.body).toEqual({
    eks: { allowed_policy_arns: [POLICY], allowed_namespaces: ["dev", "staging"], allow_cluster_scope: true },
    reason: "widen",
  });
});

it("keeps cluster_scope_policy_arns when the allowlist is edited", async () => {
  const eks = { ...cluster.allowlist, cluster_scope_policy_arns: [POLICY] };
  const f = stub({
    "GET /api/v1/admin/scopes": json(200, { items: [{ id: "s1", provider: "eks", scope_key: cluster.cluster_key, status: "approved", eks }] }),
    "POST /api/v1/admin/scopes/s1/eks-allowlist": json(202, {}),
  });
  render(<EksClusters csrf="csrf" />);
  fireEvent.click(await screen.findByRole("button", { name: /edit allowlist/i }));
  fireEvent.change(screen.getByLabelText(/^reason/i, { selector: "#al-reason" }), { target: { value: "why" } });
  fireEvent.click(screen.getByRole("button", { name: /save allowlist/i }));
  await waitFor(() => expect(posted(f, "POST /api/v1/admin/scopes/s1/eks-allowlist")).toBeDefined());
  expect(posted(f, "POST /api/v1/admin/scopes/s1/eks-allowlist")!.body).toEqual({ eks, reason: "why" });
});
