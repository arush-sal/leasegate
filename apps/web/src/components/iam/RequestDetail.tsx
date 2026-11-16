import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type LeaseRequest } from "@/api/client";
import { errorText, reasonText } from "@/lib/errors";
import { statusLabel } from "@/lib/status";
import { Button } from "@/components/ui/button";
import { IamReview } from "./IamReview";
import { GitHubReview } from "../github/GitHubReview";
import { EksReview } from "../eks/EksReview";

// canCancel: may cancel anyone's request (admin). viewerId: the signed-in identity, so the requester can cancel
// their own request and is never offered Approve on it unless canSelfApprove (self_approver role).
export function RequestDetail({ id, csrf, canApprove, canCancel = false, viewerId, canSelfApprove = false, onBack }: { id: string; csrf: string; canApprove: boolean; canCancel?: boolean; viewerId?: string; canSelfApprove?: boolean; onBack: () => void }) {
  const [req, setReq] = useState<LeaseRequest | null>(null);
  const [duration, setDuration] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(timer); }, []);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const load = useCallback(() => {
    return api<LeaseRequest>("GET", `/api/v1/requests/${id}`)
      .then((r) => {
        setAck(false); // a new review needs a new acknowledgment
        setReq(r);
        setDuration(null);
      })
      .catch((e: unknown) => setErr(errorText(e)));
  }, [id]);
  useEffect(() => void load(), [load]);

  const decide = async (kind: "approve" | "reject" | "cancel") => {
    if (!req || busy) return;
    if (kind === "approve" && duration !== null && (!Number.isInteger(duration) || duration <= 0 || duration > req.duration_seconds)) return;
    if (kind === "reject" && !reason.trim()) return;
    const body: Record<string, unknown> = { version: req.version };
    if (kind === "reject") body.reason = reason.trim();
    else if (kind === "approve") {
      if (duration !== null) body.approved_duration_seconds = duration;
      const review = req.iam_review?.requires_ack ? req.iam_review : req.github_review;
      if (review?.requires_ack) body.acknowledged_review_digest = review.digest;
    }
    setErr(""); setMsg(""); setBusy(true);
    try {
      await api("POST", `/api/v1/requests/${id}/${kind}`, { csrf, body });
      setMsg(kind === "approve" ? "Approval submitted; the grant is not active until verified." : kind === "reject" ? "Rejection submitted." : "Cancellation submitted; processing is pending.");
      await load();
    } catch (e) {
      setErr(errorText(e));
      if (e instanceof ApiError && e.status === 409) await load(); // stale version or changed review
    } finally { setBusy(false); }
  };

  if (!req) return err ? <p role="alert">{err}</p> : <p>Loading...</p>;
  const rv = req.iam_review;
  const needAck = !!(rv?.requires_ack || req.github_review?.requires_ack);
  const pending = req.status === "PENDING_APPROVAL";
  const expired = !!req.approval_expires_at && Date.parse(req.approval_expires_at) <= now;
  const own = !!viewerId && req.requester_id === viewerId;
  const mayCancel = canCancel || own;
  const invalidDuration = duration !== null && (!Number.isInteger(duration) || duration <= 0 || duration > req.duration_seconds);
  return (
    <section aria-label="Request detail" className="mt-4">
      <Button variant="outline" onClick={onBack}>
        Back
      </Button>
      <Button variant="outline" onClick={() => void load()}>Refresh request</Button>
      <h2 className="mt-3 text-lg font-medium">
        Request <span className="font-mono">{req.id}</span> ({statusLabel(req.status)})
      </h2>
      <p className="text-sm">
        {req.provider} {req.entitlement.kind}/{req.entitlement.permission} on <span className="font-mono">{req.edge_key}</span>
      </p>
      <p className="text-sm">Reason: {req.reason}</p>
      {req.status === "REJECTED" && <p>Rejected: {req.approval?.rejection_reason ?? req.status_reason ?? 'No rejection reason supplied.'}</p>}
      {req.status === "TIMED_OUT" && <p>The approval deadline passed. Submit a new request if access is still needed.</p>}
      {req.status === "BLOCKED" && <p>{reasonText(req.status_reason ?? 'BLOCKED')}</p>}
      {pending && req.approval_expires_at && <p>Approval deadline: {req.approval_expires_at} ({expired ? 'expired' : `${Math.max(0, Math.ceil((Date.parse(req.approval_expires_at) - now) / 1000))} seconds remaining`})</p>}
      {mayCancel && (pending || req.status === "APPROVED") && <Button disabled={busy} onClick={() => void decide("cancel")}>Cancel request</Button>}
      {rv && <IamReview review={rv} />}
      {req.eks_review && <EksReview review={req.eks_review} />}
      {req.github_review && <GitHubReview review={req.github_review} />}
      {err && <p role="alert">{err}</p>}
      {msg && <p role="status">{msg}</p>}
      {canApprove && pending && own && !canSelfApprove && <p className="mt-4 text-sm text-muted-foreground">You can't approve your own request. Another approver must review it.</p>}
      {canApprove && pending && (!own || canSelfApprove) && (
        <div className="mt-4 space-y-2">
          <label className="block">Approved duration (seconds)<input type="number" min="1" max={req.duration_seconds} value={duration ?? req.duration_seconds ?? ''} onChange={e => setDuration(Number(e.target.value))} /></label>
          {needAck && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              <span>I have reviewed the exact changes, warnings and residual exposure above and accept this broader scope.</span>
            </label>
          )}
          <Button disabled={busy || expired || invalidDuration || (needAck && !ack)} onClick={() => void decide("approve")}>
            Approve
          </Button>
          <div>
            <label className="text-sm">
              Rejection reason
              <input className="ml-2 border px-1" value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>{" "}
            <Button variant="outline" disabled={busy || expired || !reason.trim()} onClick={() => void decide("reject")}>
              Reject
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
