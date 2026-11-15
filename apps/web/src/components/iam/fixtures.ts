import type { Schemas } from "@/api/client";

export const review: Schemas["IAMReview"] = {
  changes: [{ operation: "ATTACH_USER_POLICY", principal_key: "aws/111122223333/iam/user/alice", target_key: "aws/111122223333/iam/policy/arn:aws:iam::aws:policy/ReadOnlyAccess" }],
  analyses: [
    {
      source_key: "aws/111122223333/iam/policy/arn:aws:iam::aws:policy/ReadOnlyAccess",
      analysis: {
        analyzer_version: "1",
        document_hash: "h",
        services: [{ service: "s3", actions: ["s3:*"], wildcard: true }],
        resources: ["*"],
        warnings: [{ code: "WILDCARD_ACTION", statement: 0, detail: "s3:* is broad" }],
        requires_ack: true,
        digest: "d1",
      },
    },
  ],
  trust: { verdict: "UNVERIFIED", detail: "trust not checked" },
  residual: { kind: "STS_SESSION", max_seconds: 43200, note: "n" },
  requires_ack: true,
  digest: "dig-1",
};
