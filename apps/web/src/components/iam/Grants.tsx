import { AlarmClock, ChevronRight, KeyRound, RefreshCw, ShieldAlert, TimerReset, Undo2, Zap } from "lucide-react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link, useInRouterContext } from "react-router";
import { api, qs, type Schemas } from "@/api/client";
import { Pager, Stat } from "@/components/approvals/Approvals";
import { ProviderIcon, providerName } from "@/components/approvals/ChangePreview";
import { grantStats, grantSteps } from "@/components/approvals/events";
import { Timeline } from "@/components/approvals/Timeline";
import { Alert } from "@/components/ui/alert";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { IdentityLabel } from "@/components/ui/identity-label";
import { CopyId } from "@/components/ui/copy-id";
import { EmptyState } from "@/components/ui/empty-state";
import { Input } from "@/components/ui/input";
import { DurationInput } from "@/components/ui/duration-input";
import { Field } from "@/components/ui/label";
import { RelativeTime } from "@/components/ui/relative-time";
import { Textarea } from "@/components/ui/textarea";
import { SkeletonRows } from "@/components/ui/skeleton";
import { errorText, reasonText } from "@/lib/errors";
import { absoluteTime, formatDuration } from "@/lib/time";
import { cn } from "@/lib/utils";
import { RecoveryActions } from "./RecoveryActions";
import { ResidualNote } from "./ResidualNote";

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm font-medium">{children}</dd>
    </div>
  );
}

// One grant: state, lifecycle stepper, residual exposure and (for its holder or an admin) surrender and extend.
// detail: the /grants/:id view adds the facts grid.
export function GrantItem({ g, csrf, canManage, refresh, detail = false, admin = false }: { g: Schemas["Grant"]; csrf: string; canManage: boolean; refresh: () => Promise<void>; detail?: boolean; admin?: boolean }) {
  const routed = useInRouterContext();
  const [duration, setDuration] = useState(21600); const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false); const [err, setErr] = useState(""); const [msg, setMsg] = useState("");
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [revokeReason, setRevokeReason] = useState("");
  const canRevoke = admin && (g.state === "ACTIVE" || g.state === "EXPIRED");
  const revoke = async () => {
    if (!canRevoke || busy || !revokeReason.trim()) return;
    setBusy(true); setErr(""); setMsg("");
    try {
      await api("POST", `/api/v1/admin/grants/${g.id}/revoke`, { csrf, body: { version: g.version, reason: revokeReason.trim() } });
      setConfirmRevoke(false); setRevokeReason("");
      setMsg("Admin revocation submitted; revocation is pending verification.");
      await refresh();
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  const act = async (kind: "extend" | "surrender") => {
    if (busy || !canManage || (kind === "extend" && (!reason.trim() || !Number.isInteger(duration) || duration <= 0))) return;
    setBusy(true); setErr(""); setMsg("");
    try {
      await api("POST", `/api/v1/grants/${g.id}/${kind}`, { csrf, body: kind === "extend" ? { version: g.version, duration_seconds: duration, reason: reason.trim() } satisfies Schemas["Extend"] : { version: g.version } satisfies Schemas["Surrender"] });
      setMsg(kind === "extend" ? "Extension submitted; needs approval." : "Surrender submitted; revocation is pending verification.");
      if (kind === "extend") setReason("");
      await refresh();
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  const access = [g.entitlement?.kind, g.entitlement?.permission].filter(Boolean).join("/") || providerName(g.provider);
  const canSurrender = canManage && (g.state === "ACTIVE" || g.state === "EXPIRED");
  const canExtend = canManage && g.state === "ACTIVE";
  return (
    <li aria-label={`Grant ${g.id}`} className="space-y-5 rounded-xl border border-border bg-card p-5 text-sm shadow-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <ProviderIcon provider={g.provider} />
          <div className="min-w-0 space-y-1">
            <p className="flex flex-wrap items-center gap-2 font-medium">
              {access}
              {g.emergency && <Badge term="emergency" tone="danger"><Zap aria-hidden className="size-3" />Emergency</Badge>}
            </p>
            {g.edge_key && <CopyId value={g.edge_key} label="edge key" className="text-muted-foreground" />}
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              {g.state === "INVITED" ? (
                <span>Invitation pending{g.invitation_deadline && <> until <time dateTime={g.invitation_deadline} title={absoluteTime(g.invitation_deadline)}>{absoluteTime(g.invitation_deadline)}</time></>}; not active</span>
              ) : g.state === "ACTIVE" && g.expires_at ? (
                <span>Expires <RelativeTime value={g.expires_at} /></span>
              ) : g.updated_at ? (
                <span>Updated <RelativeTime value={g.updated_at} /></span>
              ) : null}
              {!detail && routed && <Link to={`/grants/${g.id}`} className="inline-flex items-center gap-0.5 font-medium">Details<ChevronRight aria-hidden className="size-3" /></Link>}
            </p>
          </div>
        </div>
        <StatusBadge status={g.state} className="px-2.5 py-1" />
      </div>

      {detail && (
        <dl className="grid grid-cols-2 gap-4 border-t border-border pt-5 sm:grid-cols-4">
          <Fact label="Grant ID"><CopyId value={g.id} label="grant ID" short /></Fact>
          <Fact label="Request">{g.request_id ? routed ? <Link to={`/requests/${g.request_id}`}>View request</Link> : <CopyId value={g.request_id} label="request ID" short /> : "-"}</Fact>
          <Fact label="Approved duration">{g.approved_duration_seconds ? formatDuration(g.approved_duration_seconds) : "-"}</Fact>
          <Fact label="Provider">{providerName(g.provider)}</Fact>
        </dl>
      )}

      {g.early_revoked_by && <p>Revoked by <IdentityLabel id={g.early_revoked_by} email={g.early_revoked_by_email} label="revoker" />{g.early_revoke_reason && <>: {g.early_revoke_reason}</>}</p>}
      {g.state === "BLOCKED" && <Alert tone="danger" title="Blocked">{reasonText(g.reason_code ?? "BLOCKED")}</Alert>}
      <div className={cn("rounded-lg border border-border bg-muted px-4 py-4", !detail && "sm:py-3.5")}>
        <Timeline steps={grantSteps(g)} label="Grant timeline" horizontal={!detail} />
      </div>
      {g.residual_exposure && <ResidualNote r={g.residual_exposure} />}
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {msg && <Alert tone="success" role="status">{msg}</Alert>}

      {canRevoke && <div className="space-y-3 border-t border-border pt-4">
        {confirmRevoke ? <form role="group" aria-label="Confirm admin revoke" className="space-y-3" onSubmit={e => { e.preventDefault(); void revoke(); }}>
          <p>Revoke this grant? Access remains pending until revocation is verified.</p>
          <Field label="Revocation reason">{ids => <Textarea {...ids} required maxLength={2000} value={revokeReason} onChange={e => setRevokeReason(e.target.value)} />}</Field>
          <div className="flex gap-2"><Button disabled={busy || !revokeReason.trim()}>Confirm revoke</Button><Button type="button" variant="outline" disabled={busy} onClick={() => { setConfirmRevoke(false); setRevokeReason(""); }}>Cancel revoke</Button></div>
        </form> : <Button variant="outline" className="text-danger" disabled={busy} onClick={() => setConfirmRevoke(true)}>Admin revoke</Button>}
      </div>}
      {detail && admin && <RecoveryActions g={g} csrf={csrf} refresh={refresh} />}
      {(canSurrender || canExtend) && (
        <div className="flex flex-col gap-4 border-t border-border pt-4 lg:flex-row lg:items-end lg:justify-between">
          {canExtend ? (
            <form className="grid flex-1 gap-3 sm:grid-cols-[14rem_minmax(0,1fr)_auto] sm:items-end" onSubmit={(e) => { e.preventDefault(); void act("extend"); }}>
              <DurationInput label="Extension duration" value={duration || null} onChange={n => setDuration(n ?? 0)} />
              <Field label="Extension reason" hint="An extension is a new request; it needs approval.">
                {(ids) => <Input {...ids} required value={reason} onChange={(e) => setReason(e.target.value)} />}
              </Field>
              <Button type="submit" variant="outline" className="sm:mb-6" disabled={busy || !reason.trim() || !Number.isInteger(duration) || duration <= 0}><TimerReset aria-hidden />Extend</Button>
            </form>
          ) : <span />}
          {canSurrender && (
            <Button variant="outline" className="text-danger lg:mb-6" disabled={busy} onClick={() => void act("surrender")}><Undo2 aria-hidden />Surrender</Button>
          )}
        </div>
      )}
    </li>
  );
}

const ended = new Set(["REVOKED", "RELEASED", "CANCELLED"]);
const filters = [["all", "All"], ["live", "Current"], ["ended", "Ended"]] as const;

export function Grants({ csrf = "", canManage = false, admin = false }: { csrf?: string; canManage?: boolean; admin?: boolean }) {
  const [items, setItems] = useState<Schemas["Grant"][] | null>(null);
  const [err, setErr] = useState(""); const [before, setBefore] = useState<string | undefined>(); const [next, setNext] = useState<string | null>(null); const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<(typeof filters)[number][0]>("all");
  const fetchPage = useCallback(() => api<Schemas["GrantPage"]>("GET", "/api/v1/grants" + qs({ before })), [before]);
  useEffect(() => {
    let live = true;
    fetchPage().then((p) => { if (live) { setItems(p.items); setNext(p.next_cursor ?? null); setErr(""); } }).catch((e) => { if (live) setErr(errorText(e)); }).finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [fetchPage]);
  const refresh = async () => { const p = await fetchPage(); setItems(p.items); setNext(p.next_cursor ?? null); };
  const move = (cursor?: string) => { setLoading(true); setBefore(cursor); };
  const stats = grantStats(items ?? []);
  const shown = items?.filter((g) => filter === "all" || (filter === "ended") === ended.has(g.state)) ?? [];
  return (
    <section aria-label="Grant list" className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Verified active" value={stats.active} icon={KeyRound} />
        <Stat label="Expiring within 1 hour" value={stats.expiringSoon} icon={AlarmClock} tone="pending" />
        <Stat label="Revocation overdue" value={stats.overdue} icon={ShieldAlert} tone="danger" />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div role="group" aria-label="Filter grants" className="inline-flex gap-1 rounded-lg bg-muted-strong p-1">
          {filters.map(([key, label]) => (
            <button key={key} type="button" aria-pressed={filter === key} onClick={() => setFilter(key)} className={cn("rounded-md px-3 py-1 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground", filter === key && "bg-card text-foreground shadow-sm")}>
              {label}
            </button>
          ))}
        </div>
        <Button variant="outline" size="sm" onClick={() => void refresh().catch((e) => setErr(errorText(e)))}><RefreshCw aria-hidden />Refresh grants</Button>
      </div>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {loading ? (
        <Card className="p-5"><SkeletonRows rows={3} label="Loading grants..." /></Card>
      ) : shown.length === 0 ? (
        !err && <EmptyState icon={KeyRound} title={items?.length ? "No grants match this filter." : "No grants."} description="Approved requests become grants here, with their verified state and expiry." />
      ) : (
        <ul className="space-y-3">{shown.map((g) => <GrantItem key={g.id} g={g} csrf={csrf} canManage={canManage} admin={admin} refresh={refresh} />)}</ul>
      )}
      <Pager first={!before} next={next} busy={loading} onFirst={() => move()} onNext={() => move(next ?? undefined)} />
    </section>
  );
}
