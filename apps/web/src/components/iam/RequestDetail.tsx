import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type LeaseRequest } from "@/api/client";
import { Button } from "@/components/ui/button";
import { IamReview } from "./IamReview";
import { GitHubReview } from "../github/GitHubReview";
import { EksReview } from "../eks/EksReview";

export function RequestDetail({ id, csrf, canApprove, onBack }: { id: string; csrf: string; canApprove: boolean; onBack: () => void }) {
  const [req, setReq] = useState<LeaseRequest | null>(null);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const load = useCallback(() => {
    return api<LeaseRequest>("GET", `/api/v1/requests/${id}`)
      .then((r) => {
        setAck(false); // a new review needs a new acknowledgment
        setReq(r);
      })
      .catch((e: unknown) => setErr(e instanceof Error ? e.message : "load failed"));
  }, [id]);
  useEffect(() => void load(), [load]);

  const decide = async (kind: "approve" | "reject") => {
    if (!req) return;
    const body: Record<string, unknown> = { version: req.version };
    if (kind === "reject") body.reason = reason.trim();
    else {
      const review = req.iam_review?.requires_ack ? req.iam_review : req.github_review;
      if (review?.requires_ack) body.acknowledged_review_digest = review.digest;
    }
    setErr("");
    try {
      await api("POST", `/api/v1/requests/${id}/${kind}`, { csrf, body });
      setMsg(kind === "approve" ? "Approval submitted; the grant is not active until verified." : "Rejection submitted.");
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "request failed");
      if (e instanceof ApiError && e.status === 409) await load(); // stale version or changed review
    }
  };

  if (!req) return err ? <p role="alert">{err}</p> : <p>Loading...</p>;
  const rv = req.iam_review;
  const needAck = !!(rv?.requires_ack || req.github_review?.requires_ack);
  const pending = req.status === "PENDING_APPROVAL";
  return (
    <section aria-label="Request detail" className="mt-4">
      <Button variant="outline" onClick={onBack}>
        Back
      </Button>
      <h2 className="mt-3 text-lg font-medium">
        Request <span className="font-mono">{req.id}</span> ({req.status})
      </h2>
      <p className="text-sm">
        {req.provider} {req.entitlement.kind}/{req.entitlement.permission} on <span className="font-mono">{req.edge_key}</span>
      </p>
      <p className="text-sm">Reason: {req.reason}</p>
      {rv && <IamReview review={rv} />}
      {req.eks_review && <EksReview review={req.eks_review} />}
      {req.github_review && <GitHubReview review={req.github_review} />}
      {err && <p role="alert">{err}</p>}
      {msg && <p role="status">{msg}</p>}
      {canApprove && pending && (
        <div className="mt-4 space-y-2">
          {needAck && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              <span>I have reviewed the exact changes, warnings and residual exposure above and accept this broader scope.</span>
            </label>
          )}
          <Button disabled={needAck && !ack} onClick={() => void decide("approve")}>
            Approve
          </Button>
          <div>
            <label className="text-sm">
              Rejection reason
              <input className="ml-2 border px-1" value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>{" "}
            <Button variant="outline" disabled={!reason.trim()} onClick={() => void decide("reject")}>
              Reject
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
