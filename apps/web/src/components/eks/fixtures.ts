import type { Schemas } from "@/api/client";

export const cluster: Schemas["EKSCluster"] = {
  scope_id: "7d4d3b9e-0000-4000-8000-000000000001",
  cluster_key: "aws/111122223333/eks/us-east-1/prod",
  account: "111122223333",
  region: "us-east-1",
  name: "prod",
  authentication_mode: "API",
  access_entries_supported: true,
  allowlist: {
    allowed_policy_arns: ["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"],
    allowed_namespaces: ["dev", "staging"],
    allow_cluster_scope: false,
  },
  request_entry_key: "aws/111122223333/eks/us-east-1/prod/entry/arn:aws:iam::111122223333:user/alice",
};

export const eksReview: Schemas["EKSReview"] = {
  cluster_key: cluster.cluster_key,
  principal_arn: "arn:aws:iam::111122223333:user/alice",
  policy_arn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
  scope: { type: "namespace", namespaces: ["dev"] },
  entry_present: true,
  entry_broker_created: false,
  entry_type: "STANDARD",
  warnings: [
    { code: "NAMESPACE_UNVERIFIED", detail: "namespace existence cannot be confirmed" },
    { code: "PREEXISTING_ENTRY", detail: "entry exists" },
  ],
};
