import { ArrowLeft, Ban, Check, RefreshCw, X } from "lucide-react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useInRouterContext } from "react-router";
import { api, ApiError, type LeaseRequest } from "@/api/client";
import { ChangePreview, ProviderLabel } from "@/components/approvals/ChangePreview";
import { requestSteps, secondsLeft } from "@/components/approvals/events";
import { Timeline, useAuditSteps } from "@/components/approvals/Timeline";
import { Alert } from "@/components/ui/alert";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { IdentityLabel } from "@/components/ui/identity-label";
import { CopyId } from "@/components/ui/copy-id";
import { DurationInput } from "@/components/ui/duration-input";
import { Field } from "@/components/ui/label";
import { RelativeTime } from "@/components/ui/relative-time";
import { SkeletonRows } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { errorText, reasonText } from "@/lib/errors";
import { absoluteTime, formatDuration } from "@/lib/time";
import { EksReview } from "../eks/EksReview";
import { GitHubReview } from "../github/GitHubReview";
import { IamReview, reviewCard } from "./IamReview";

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm font-medium">{children}</dd>
    </div>
  );
}

// canCancel: may cancel anyone's request (admin). viewerId: the signed-in identity, so the requester can cancel
// their own request and is never offered Approve on it unless canSelfApprove (self_approver role).
// showAudit: the viewer may read the audit log (admin or auditor), so the activity timeline uses audit events.
export function RequestDetail({ id, csrf, canApprove, canCancel = false, viewerId, canSelfApprove = false, showAudit = false, onBack }: { id: string; csrf: string; canApprove: boolean; canCancel?: boolean; viewerId?: string; canSelfApprove?: boolean; showAudit?: boolean; onBack: () => void }) {
  const routed = useInRouterContext();
  const [req, setReq] = useState<LeaseRequest | null>(null);
  const [duration, setDuration] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(timer); }, []);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const audit = useAuditSteps("request", id, showAudit && !!req);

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

  if (!req) {
    return (
      <div className="space-y-4">
        {err ? <Alert tone="danger" role="alert" title="Could not load this request.">{err}</Alert> : <Card className="p-5"><SkeletonRows rows={5} label="Loading request..." /></Card>}
        <Button variant="outline" size="sm" onClick={onBack}><ArrowLeft aria-hidden />Back</Button>
      </div>
    );
  }
  const rv = req.iam_review;
  const needAck = !!(rv?.requires_ack || req.github_review?.requires_ack);
  const pending = req.status === "PENDING_APPROVAL";
  const left = req.approval_expires_at ? secondsLeft(req.approval_expires_at, now) : null;
  const expired = left === 0;
  const own = !!viewerId && req.requester_id === viewerId;
  const mayCancel = canCancel || own;
  const invalidDuration = duration !== null && (!Number.isInteger(duration) || duration <= 0 || duration > req.duration_seconds);
  const effective = duration !== null && !invalidDuration ? duration : req.duration_seconds;
  const access = [req.entitlement?.kind, req.entitlement?.permission].filter(Boolean).join("/");
  const hasReview = !!(rv || req.eks_review || req.github_review);
  return (
    <section aria-label="Request detail" className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button variant="ghost" size="sm" onClick={onBack} className="-ml-2"><ArrowLeft aria-hidden />Back</Button>
        <div className="flex flex-wrap gap-2">
          {mayCancel && (pending || req.status === "APPROVED") && <Button variant="outline" size="sm" disabled={busy} onClick={() => void decide("cancel")}><Ban aria-hidden />Cancel request</Button>}
          <Button variant="outline" size="sm" onClick={() => void load()}><RefreshCw aria-hidden />Refresh request</Button>
        </div>
      </div>

      <Card className="p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-muted-foreground">
              <ProviderLabel provider={req.provider} />
              {req.emergency && <Badge term="emergency" tone="danger">Emergency</Badge>}
              {req.extends_grant_id && <Badge term="extension" tone="info">Extension</Badge>}
            </div>
            <h2 className="flex flex-wrap items-center gap-x-2 gap-y-1 text-lg">Request <CopyId value={req.id} label="request ID" /></h2>
          </div>
          <StatusBadge status={req.status} className="px-2.5 py-1 text-sm" />
        </div>
        <p className="mt-3 text-sm">
          {access && <span className="font-medium">{access}</span>}{req.edge_key && <> on <CopyId value={req.edge_key} label="edge key" className="text-muted-foreground" /></>}
        </p>
        <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-4 border-t border-border pt-5 sm:grid-cols-4">
          <Fact label="Requested duration">{req.duration_seconds ? formatDuration(req.duration_seconds) : "-"}</Fact>
          <Fact label="Submitted">{req.created_at ? <RelativeTime value={req.created_at} /> : "-"}</Fact>
          <Fact label="Requester">{own ? "You" : <IdentityLabel id={req.requester_id} email={req.requester_email} label="requester" />}</Fact>
          <Fact label="Beneficiary"><IdentityLabel id={req.beneficiary_id} email={req.beneficiary_email} label="beneficiary" /></Fact>
          {req.required_approvers?.length ? <Fact label="Approvers">{req.required_approvers.map(a => a.replace(/^group:/, "")).join(", ")}</Fact> : null}
          {req.approval && <Fact label="Approver"><IdentityLabel id={req.approval.approver_id} email={req.approval.approver_email} label="approver" /></Fact>}
          {pending && req.approval_expires_at ? (
            <Fact label="Approval deadline">
              <time dateTime={req.approval_expires_at} title={absoluteTime(req.approval_expires_at)} className={expired ? "text-danger" : left! < 900 ? "text-pending" : undefined}>
                {expired ? "Deadline passed" : `${formatDuration(left!)} left`}
              </time>
            </Fact>
          ) : req.grant_id ? (
            <Fact label="Grant">{routed ? <Link to={`/grants/${req.grant_id}`}>View grant</Link> : <CopyId value={req.grant_id} label="grant ID" short />}</Fact>
          ) : null}
        </dl>
        {req.reason && (
          <blockquote className="mt-5 rounded-lg border-l-2 border-primary bg-muted px-4 py-3 text-sm">
            <span className="text-muted-foreground">Reason: </span>{req.reason}
          </blockquote>
        )}
      </Card>

      {req.status === "REJECTED" && <Alert tone="danger" title={`Rejected: ${req.approval?.rejection_reason ?? req.status_reason ?? "No rejection reason supplied."}`} />}
      {req.status === "TIMED_OUT" && <Alert tone="pending" title="Timed out">The approval deadline passed. Submit a new request if access is still needed.</Alert>}
      {req.status === "BLOCKED" && <Alert tone="danger" title="Blocked">{reasonText(req.status_reason ?? "BLOCKED")}</Alert>}
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {msg && <Alert tone="success" role="status">{msg}</Alert>}

      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem] xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-5">
          {rv && <IamReview review={rv} />}
          {req.eks_review && <EksReview review={req.eks_review} />}
          {req.github_review && <GitHubReview review={req.github_review} />}
          {!hasReview && (
            <section aria-label="Change preview" className={reviewCard}>
              <h3 className="text-base">Exact change</h3>
              <ChangePreview lines={[{ sign: "+", text: <>{access || "access"} on {req.edge_key}</> }, { sign: " ", text: `for ${formatDuration(effective || 0)}` }]} />
            </section>
          )}
        </div>
        <div className="min-w-0 space-y-5 lg:sticky lg:top-6">
          {canApprove && pending && own && !canSelfApprove && (
            <Alert tone="info" title="You can't approve your own request.">Another approver must review it.</Alert>
          )}
          {canApprove && pending && (!own || canSelfApprove) && (
            <Card>
              <CardHeader>
                <CardTitle>Decision</CardTitle>
                <CardDescription>{expired ? "The approval deadline passed; this request can no longer be decided." : "Approve with the same or a shorter duration, or reject with a reason."}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <DurationInput label="Approved duration" value={duration === null ? req.duration_seconds ?? null : Number.isFinite(duration) ? duration : null} onChange={n => setDuration(n ?? NaN)} max={req.duration_seconds} hint={`Requested ${formatDuration(req.duration_seconds)}; you may shorten it, not lengthen it.`} />
                {needAck && (
                  <label className="flex items-start gap-2.5 rounded-lg border border-pending-border bg-pending-soft p-3 text-sm text-pending">
                    <Checkbox className="mt-0.5" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                    <span>I have reviewed the exact changes, warnings and residual exposure above and accept this broader scope.</span>
                  </label>
                )}
                <div className="space-y-1.5">
                  <Button className="w-full" disabled={busy || expired || invalidDuration || (needAck && !ack)} onClick={() => void decide("approve")}>
                    <Check aria-hidden />Approve
                  </Button>
                  <p className="text-center text-xs text-muted-foreground">Grants {formatDuration(effective)}; active only once verified.</p>
                </div>
                <div className="flex items-center gap-3 text-xs text-muted-foreground" aria-hidden>
                  <span className="h-px flex-1 bg-border" />or<span className="h-px flex-1 bg-border" />
                </div>
                <Field label="Rejection reason" hint="Shown to the requester.">
                  {(ids) => <Textarea {...ids} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />}
                </Field>
                <Button variant="outline" className="w-full text-danger" disabled={busy || expired || !reason.trim()} onClick={() => void decide("reject")}>
                  <X aria-hidden />Reject
                </Button>
              </CardContent>
            </Card>
          )}
          <Card>
            <CardHeader><CardTitle>Activity</CardTitle>{audit && <CardDescription>From the audit log</CardDescription>}</CardHeader>
            <CardContent><Timeline steps={audit?.length ? audit : requestSteps(req)} label="Activity" /></CardContent>
          </Card>
        </div>
      </div>
    </section>
  );
}
