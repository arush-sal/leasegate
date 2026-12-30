import { AlarmClock, CheckCheck, ChevronRight, Hourglass, RefreshCw, Siren, type LucideIcon } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, qs, type LeaseRequest, type Schemas } from "@/api/client";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { RelativeTime } from "@/components/ui/relative-time";
import { SkeletonRows } from "@/components/ui/skeleton";
import { errorText } from "@/lib/errors";
import { formatDuration } from "@/lib/time";
import { cn } from "@/lib/utils";
import { ProviderIcon, providerName } from "./ChangePreview";
import { approvalStats, secondsLeft } from "./events";

const statTone = {
  neutral: "",
  pending: "border-pending-border bg-pending-soft text-pending",
  danger: "border-danger-border bg-danger-soft text-danger",
};
// Summary tile; the tone only applies while the value is non-zero, so calm numbers stay calm.
export function Stat({ label, value, icon: Icon, tone = "neutral" }: { label: string; value: number; icon: LucideIcon; tone?: keyof typeof statTone }) {
  const hot = value > 0 && tone !== "neutral";
  return (
    <Card className={cn("flex items-center justify-between gap-3 px-4 py-3.5", hot && statTone[tone])}>
      <div className="min-w-0">
        <p className={cn("text-xs font-medium", !hot && "text-muted-foreground")}>{label}</p>
        <p className="text-2xl font-semibold tracking-tight tabular-nums">{value}</p>
      </div>
      <Icon aria-hidden className={cn("size-5 shrink-0", !hot && "text-muted-foreground")} />
    </Card>
  );
}

export function Pager({ first, next, onFirst, onNext, busy }: { first: boolean; next: string | null | undefined; onFirst: () => void; onNext: () => void; busy: boolean }) {
  if (first && !next) return null;
  return (
    <div className="flex justify-end gap-2">
      <Button variant="outline" size="sm" disabled={first || busy} onClick={onFirst}>First page</Button>
      <Button variant="outline" size="sm" disabled={!next || busy} onClick={onNext}>Next page</Button>
    </div>
  );
}

function Cell({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 text-sm", className)}>
      <span className="text-xs text-muted-foreground md:sr-only">{label}: </span>
      {children}
    </div>
  );
}

function Deadline({ iso, now }: { iso?: string; now: number }) {
  if (!iso) return <span className="text-muted-foreground">No deadline</span>;
  const left = secondsLeft(iso, now);
  return (
    <Badge tone={left === 0 ? "danger" : left < 900 ? "pending" : "neutral"} className="tabular-nums">
      <Hourglass aria-hidden className="size-3" />
      {left === 0 ? "Deadline passed" : `${formatDuration(left)} left`}
    </Badge>
  );
}

const cols = "md:grid-cols-[minmax(0,2.4fr)_minmax(0,1fr)_5.5rem_7.5rem_9rem_1rem]";

// Pending requests (status filter on the API, rechecked here). Each row links to /approvals/:id.
export function Approvals() {
  const [before, setBefore] = useState<string | undefined>();
  const [revision, setRevision] = useState(0);
  const [page, setPage] = useState<Schemas["RequestPage"] | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(true);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const t = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(t); }, []);
  useEffect(() => {
    let live = true;
    api<Schemas["RequestPage"]>("GET", "/api/v1/requests" + qs({ before, status: "PENDING_APPROVAL" }))
      .then((p) => { if (live) { setPage(p); setErr(""); } }, (e) => { if (live) setErr(errorText(e)); })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [before, revision]);
  const move = (cursor?: string) => { setLoading(true); setBefore(cursor); setRevision((r) => r + 1); };
  const pending: LeaseRequest[] = page?.items.filter((r) => r.status === "PENDING_APPROVAL") ?? [];
  const stats = approvalStats(pending, now);
  return (
    <section aria-label="Approvals" className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Waiting for review" value={stats.pending} icon={CheckCheck} />
        <Stat label="Deadline within 1 hour" value={stats.dueSoon} icon={AlarmClock} tone="pending" />
        <Stat label="Emergency" value={stats.emergency} icon={Siren} tone="danger" />
      </div>
      <div className="flex items-center justify-between gap-2">
        <h2>Pending requests</h2>
        <Button variant="outline" size="sm" disabled={loading} onClick={() => move(before)}><RefreshCw aria-hidden />Refresh approvals</Button>
      </div>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {loading ? (
        <Card className="p-5"><SkeletonRows label="Loading approvals..." /></Card>
      ) : pending.length === 0 ? (
        !err && <EmptyState icon={CheckCheck} title="You're all caught up" description="No pending approvals on this page. New requests appear here as soon as they are submitted." />
      ) : (
        <Card className="overflow-hidden">
          <div aria-hidden className={cn("hidden gap-4 border-b border-border bg-muted px-5 py-2.5 text-xs font-semibold text-muted-foreground md:grid", cols)}>
            <span>Access</span><span>Requester</span><span>Duration</span><span>Submitted</span><span>Deadline</span><span />
          </div>
          <ul className="divide-y divide-border">
            {pending.map((r) => (
              <li key={r.id}>
                <Link to={`/approvals/${r.id}`} className={cn("grid items-center gap-x-4 gap-y-2 px-5 py-4 text-foreground no-underline transition-colors hover:bg-muted focus-visible:-outline-offset-2", cols)}>
                  <div className="flex min-w-0 items-center gap-3">
                    <ProviderIcon provider={r.provider} />
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 font-medium">
                        <span className="truncate">{[r.entitlement?.kind, r.entitlement?.permission].filter(Boolean).join("/") || providerName(r.provider)}</span>
                        {r.emergency && <Badge term="emergency" tone="danger">Emergency</Badge>}
                      </p>
                      <p className="truncate font-mono text-xs text-muted-foreground">{providerName(r.provider)} · {r.edge_key}</p>
                    </div>
                  </div>
                  <Cell label="Requester"><code className="text-muted-foreground" title={r.requester_id}>{r.requester_email || (r.requester_id ? `${r.requester_id.slice(0, 8)}...` : "-")}</code></Cell>
                  <Cell label="Duration">{r.duration_seconds ? formatDuration(r.duration_seconds) : "-"}</Cell>
                  <Cell label="Submitted" className="text-muted-foreground"><RelativeTime value={r.created_at} /></Cell>
                  <Cell label="Deadline"><Deadline iso={r.approval_expires_at} now={now} /></Cell>
                  <ChevronRight aria-hidden className="hidden size-4 text-muted-foreground md:block" />
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <Pager first={!before} next={page?.next_cursor} busy={loading} onFirst={() => move()} onNext={() => move(page?.next_cursor ?? undefined)} />
    </section>
  );
}
