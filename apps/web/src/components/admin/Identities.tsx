import { useCallback, useEffect, useState } from "react";
import { api, qs, type Schemas } from "@/api/client";
import { Pager } from "@/components/approvals/Approvals";
import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { EmptyState } from "../ui/empty-state";
import { Input } from "../ui/input";
import { Field } from "../ui/label";
import { RelativeTime } from "../ui/relative-time";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { ReasonDialog } from "./ReasonDialog";

type Identity = Schemas["Identity"];

const previewRows = [
  ["Active grants", "active_grants"],
  ["In-flight grants", "in_flight_grants"],
  ["Revoking or held grants", "revoking_grants"],
  ["Pending requests", "pending_requests"],
  ["Live sessions", "live_sessions"],
] as const;

function EndAllDialog({ target, csrf, done, onClose }: { target: Identity; csrf: string; done: () => Promise<void>; onClose: () => void }) {
  const [preview, setPreview] = useState<Schemas["EndAllPreview"] | null>(null);
  const [err, setErr] = useState("");
  const path = `/api/v1/admin/identities/${target.id}/end-all`;
  useEffect(() => {
    let live = true;
    api<Schemas["EndAllPreview"]>("GET", path).then((p) => live && setPreview(p), (e) => live && setErr(errorText(e)));
    return () => { live = false; };
  }, [path]);
  const run = async (reason: string) => {
    const { counts: c } = await api<Schemas["Accepted"]>("POST", path, { csrf, body: { reason } satisfies Schemas["AdminReason"] });
    toast({
      title: `Access ended for ${target.email}`,
      description: c && `Sessions revoked: ${c.sessions_revoked}. Requests cancelled: ${c.requests_cancelled}. Grants cancelled: ${c.grants_cancelled}. Force revokes queued: ${c.grants_force_revoked}. Refused: ${c.grants_refused}.`,
      tone: c?.grants_refused ? "info" : "success",
      duration: 15_000,
    });
    await done();
  };
  return (
    <ReasonDialog open title={`End all access for ${target.email}`} description="Disables this identity, cancels its pending requests and ends its grants." confirmLabel="Confirm end all" ready={!!preview && !preview.self} onConfirm={run} onClose={onClose}>
      {err ? <Alert tone="danger" role="alert">{err}</Alert> : !preview ? <SkeletonRows label="Loading preview..." /> : (
        <dl className="grid grid-cols-[1fr_auto] gap-x-4 gap-y-1">
          {previewRows.map(([label, key]) => (
            <div key={key} className="contents">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="text-right font-medium">{preview[key]}</dd>
            </div>
          ))}
        </dl>
      )}
      {preview?.self && <Alert tone="danger">You cannot end your own access.</Alert>}
      <p className="text-muted-foreground">Provider sessions already issued are not terminated.</p>
    </ReasonDialog>
  );
}

export function Identities({ csrf, selfId }: { csrf: string; selfId: string }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState<{ email?: string; before?: string }>({});
  const [items, setItems] = useState<Identity[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [ending, setEnding] = useState<Identity | null>(null);
  const [enabling, setEnabling] = useState<Identity | null>(null);
  const fetchPage = useCallback(() => api<Schemas["IdentityPage"]>("GET", `/api/v1/admin/identities${qs(query)}`), [query]);
  const show = useCallback((p: Schemas["IdentityPage"]) => { setItems(p.items); setNext(p.next_cursor); setErr(""); }, []);
  useEffect(() => {
    let live = true;
    fetchPage().then((p) => live && show(p), (e) => live && setErr(errorText(e))).finally(() => live && setLoading(false));
    return () => { live = false; };
  }, [fetchPage, show]);
  // A failed reload is a list error, not a failure of the write that preceded it.
  const reload = () => fetchPage().then(show, (e) => setErr(errorText(e)));
  const load = (to: typeof query) => { setLoading(true); setQuery(to); };
  const enable = async (i: Identity, reason: string) => {
    const r = await api<Schemas["Accepted"]>("POST", `/api/v1/admin/identities/${i.id}/enable`, { csrf, body: { reason } satisfies Schemas["AdminReason"] });
    toast({ title: r.outcome === "unchanged" ? "Identity was already active" : "Identity re-enabled", description: i.email });
    await reload();
  };
  return (
    <section aria-label="Identities" className="space-y-4 text-sm">
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); load({ email: q.trim() || undefined }); }}>
        <Field label="Search identity (email)" className="min-w-0 flex-1">{(ids) => <Input {...ids} value={q} onChange={(e) => setQ(e.target.value)} />}</Field>
        <Button variant="outline">Search</Button>
      </form>
      {loading ? <div role="status"><SkeletonRows label="Loading identities..." /></div> : items.length === 0 ? (!err && <EmptyState title="No identities." />) : (
        <ul className="divide-y divide-border rounded-lg border border-border">
          {items.map((i) => (
            <li key={i.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
              <div className="min-w-0 space-y-1">
                <p className="flex flex-wrap items-center gap-2">
                  <span className="break-all font-medium">{i.email}</span>
                  <Badge term={`identity.${i.status}`} tone={i.status === "active" ? "success" : "danger"}>{i.status}</Badge>
                </p>
                {i.status === "disabled" && (i.disabled_reason || i.disabled_at) && (
                  <p className="text-xs text-muted-foreground">Disabled{i.disabled_at && <> <RelativeTime value={i.disabled_at} /></>}{i.disabled_reason && <>: {i.disabled_reason}</>}</p>
                )}
              </div>
              {i.status === "disabled" ? (
                <Button variant="outline" size="sm" onClick={() => setEnabling(i)}>Re-enable</Button>
              ) : i.id !== selfId && (
                <Button variant="outline" size="sm" className="text-danger" onClick={() => setEnding(i)}>End all</Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <Pager first={!query.before} next={next} busy={loading} onFirst={() => load({ email: query.email })} onNext={() => load({ email: query.email, before: next ?? undefined })} />
      {ending && <EndAllDialog target={ending} csrf={csrf} done={reload} onClose={() => setEnding(null)} />}
      <ReasonDialog open={!!enabling} title={`Re-enable ${enabling?.email ?? ""}`} description="Grants and requests ended by end all stay ended." confirmLabel="Confirm re-enable" onConfirm={(reason) => enable(enabling!, reason)} onClose={() => setEnabling(null)} />
    </section>
  );
}
