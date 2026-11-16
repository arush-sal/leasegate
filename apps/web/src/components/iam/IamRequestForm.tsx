import { SkeletonRows } from '@/components/ui/skeleton';
import { Alert } from '@/components/ui/alert';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { DurationField, ReasonField, RequestLayout, Summary } from '@/components/requests/RequestFields';
import { errorText } from '@/lib/errors';
import { useEffect, useId, useState } from "react";
import { api, qs, type Me, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";
import { Warnings } from "./IamReview";

type Tab = "catalog" | "group" | "policy" | "role" | "custom";
const tabs: [Tab, string][] = [["catalog", "Catalog"], ["group", "Existing group"], ["policy", "Existing policy"], ["role", "Role"], ["custom", "Custom policy"]];
const split = (s: string) => s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);

type Pick = { id: string; label: string; edge_key?: string; entitlement: Schemas["Entitlement"] };

function Picker({ tab, value, onChange }: { tab: Exclude<Tab, "custom">; value: string; onChange: (p: Pick) => void }) {
  const [items, setItems] = useState<Pick[] | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    const p =
      tab === "catalog"
        ? api<Schemas["Catalog"]>("GET", "/api/v1/catalog").then((c) =>
            c.items.map((i): Pick => ({ id: i.id, label: i.title, edge_key: i.request_edge_key, entitlement: i.entitlement })),
          )
        : api<Schemas["ResourcePage"]>("GET", `/api/v1/resources${qs({ provider: "aws", resource_type: tab, eligibility: "ELIGIBLE" })}`).then((r) =>
            r.items.map((i): Pick => ({ id: i.id, label: i.name, edge_key: i.request_edge_key, entitlement: i.request_entitlement as Schemas["Entitlement"] })),
          );
    p.then((x) => live && setItems(x)).catch((e: unknown) => live && setErr(errorText(e)));
    return () => {
      live = false;
    };
  }, [tab]);
  if (err) return <Alert tone="danger" role="alert">{err}</Alert>;
  if (!items) return <SkeletonRows rows={2} label="Loading access targets..." />;
  if (!items.length) return <p className="text-sm text-muted-foreground">Nothing requestable here. Only admin-approved or tagged targets appear.</p>;
  return (
    <div role="radiogroup" aria-label="Access target" className="space-y-3 rounded-lg border border-border p-4">
      {items.map((i) => (
        <label key={i.id} className="flex items-center gap-3 rounded-lg border border-border p-3 text-sm has-[:checked]:border-primary has-[:checked]:bg-accent">
          <input type="radio" name="target" disabled={!i.edge_key} checked={value === i.id} onChange={() => onChange(i)} />
          {i.label}
        </label>
      ))}
    </div>
  );
}

function Custom({ accountId, onReady }: { accountId: string; onReady: (r: { edge_key: string; iam: Schemas["IAMEntitlement"] } | null) => void }) {
  const [svc, setSvc] = useState("");
  const [acts, setActs] = useState("");
  const [arns, setArns] = useState("");
  const [doc, setDoc] = useState("");
  const [res, setRes] = useState<{ doc: string; out: Schemas["PolicyAnalysis"] } | null>(null);
  const [err, setErr] = useState("");
  const actions = split(acts).map((a) => (a.includes(":") || !svc ? a : `${svc.trim()}:${a}`));
  const resources = split(arns);
  const build = () =>
    setDoc(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: actions, Resource: resources }] }, null, 2));
  const fresh = res !== null && res.doc === doc;
  useEffect(() => {
    onReady(fresh ? { edge_key: res!.out.edge_key ?? "", iam: { policy_document: doc, requested_actions: actions, requested_resources: resources } } : null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fresh, doc, acts, arns, svc]);
  const analyze = async () => {
    setErr("");
    try {
      setRes({ doc, out: await api<Schemas["PolicyAnalysis"]>("GET", `/api/v1/iam/policy-analysis${qs({ account_id: accountId, document: doc, requested_action: actions, requested_resource: resources })}`) });
    } catch (e) {
      setRes(null);
      setErr(errorText(e));
    }
  };
  return (
    <div className="space-y-2 text-sm">
      <fieldset className="space-y-4 rounded-xl border border-border bg-muted p-4">
        <legend>Guided builder</legend>
        <label className="block">Service <Input className="font-mono" value={svc} onChange={(e) => setSvc(e.target.value)} /></label>
        <label className="block">Actions (comma separated) <Input className="font-mono" value={acts} onChange={(e) => setActs(e.target.value)} /></label>
        <label className="block">Resource ARNs <Input className="font-mono" value={arns} onChange={(e) => setArns(e.target.value)} /></label>
        <Button variant="outline" onClick={build}>Build JSON</Button>
      </fieldset>
      <label className="block">
        Policy JSON
        <Textarea className="font-mono text-xs" rows={10} value={doc} onChange={(e) => setDoc(e.target.value)} />
      </label>
      <Button variant="outline" disabled={!doc.trim()} onClick={() => void analyze()}>Analyze</Button>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {res && (
        <div>
          <Warnings a={res.out.analysis} />
          {res.out.simulator_warnings?.map((w, i) => <p key={i}><strong>{w.code}</strong>: {w.detail}</p>)}
          {res.doc !== doc && <p role="alert">The document changed after analysis; analyze again.</p>}
        </div>
      )}
    </div>
  );
}

export function IamRequestForm({ me, onDone }: { me: Me; onDone: (requestId: string) => void }) {
  const tabId = useId();
  const [tab, setTab] = useState<Tab>("catalog");
  const [pick, setPick] = useState<Pick | null>(null);
  const [custom, setCustom] = useState<{ edge_key: string; iam: Schemas["IAMEntitlement"] } | null>(null);
  const [reason, setReason] = useState("");
  const [duration, setDuration] = useState(21600);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const mapping = me.identity_mappings?.find((m) => m.provider === "aws" && m.status === "active");
  if (!mapping)
    return (
      <p role="status">
        You have no active AWS identity mapping, so AWS access cannot be requested. Ask an admin to map your IAM user.
      </p>
    );
  const accountId = mapping.principal_key.split("/")[1] ?? ""; // aws/<account>/iam/user/<name>

  const body = (): Schemas["CreateRequest"] | null => {
    if (!reason.trim() || !Number.isInteger(duration) || duration <= 0) return null;
    if (tab === "custom")
      return custom && { provider: "aws", edge_key: custom.edge_key, entitlement: { kind: "iam_custom_policy", permission: "attach", iam: custom.iam }, reason, ...(duration === 21600 ? {} : { duration_seconds: duration }) };
    return pick?.edge_key ? { provider: "aws", edge_key: pick.edge_key, entitlement: pick.entitlement, reason, ...(duration === 21600 ? {} : { duration_seconds: duration }) } : null;
  };
  const b = body();
  const submit = async () => {
    if (!b || busy) return;
    setBusy(true); setErr("");
    try {
      const a = await api<Schemas["Accepted"]>("POST", "/api/v1/requests", { csrf: me.csrf_token, body: b });
      onDone(a.request_id ?? "");
    } catch (e) {
      setErr(errorText(e));
    } finally { setBusy(false); }
  };
  return (
    <section aria-label="New AWS request" className="space-y-5">
      <h3>AWS access scope</h3><RequestLayout summary={<Summary target={tab === "custom" ? custom?.edge_key : pick?.edge_key} reason={reason} duration={duration} />}><div role="tablist" aria-label="AWS access type" className="flex flex-wrap gap-2 rounded-lg bg-muted p-1">
        {tabs.map(([t, l]) => (
          <Button variant={tab === t ? "secondary" : "ghost"} size="sm" key={t} role="tab" id={`${tabId}-${t}`} aria-controls={`${tabId}-panel`} tabIndex={tab === t ? 0 : -1} aria-selected={tab === t} onKeyDown={e => {
            if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
            e.preventDefault();
            const index = tabs.findIndex(([key]) => key === t);
            const next = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : (index + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
            setTab(tabs[next][0]); setPick(null);
            document.getElementById(`${tabId}-${tabs[next][0]}`)?.focus();
          }} className={tab === t ? "font-semibold underline" : ""} onClick={() => { setTab(t); setPick(null); }}>
            {l}
          </Button>
        ))}
      </div>
      <div role="tabpanel" id={`${tabId}-panel`} aria-labelledby={`${tabId}-${tab}`}>{tab === "custom" ? <Custom accountId={accountId} onReady={setCustom} /> : <Picker key={tab} tab={tab} value={pick?.id ?? ""} onChange={setPick} />}</div>
      <DurationField value={duration} onChange={setDuration} />
      <ReasonField value={reason} onChange={setReason} />
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <Button disabled={!b || busy} onClick={() => void submit()}>{busy ? "Submitting..." : "Submit request"}</Button></RequestLayout>
    </section>
  );
}
