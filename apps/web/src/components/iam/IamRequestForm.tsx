import { useEffect, useState } from "react";
import { api, ApiError, qs, type Me, type Schemas } from "@/api/client";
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
    p.then((x) => live && setItems(x)).catch((e: unknown) => live && setErr(e instanceof Error ? e.message : "load failed"));
    return () => {
      live = false;
    };
  }, [tab]);
  if (err) return <p role="alert">{err}</p>;
  if (!items) return <p>Loading...</p>;
  if (!items.length) return <p className="text-sm text-neutral-600">Nothing requestable here. Only admin-approved or tagged targets appear.</p>;
  return (
    <div role="radiogroup" className="space-y-1">
      {items.map((i) => (
        <label key={i.id} className="flex gap-2 text-sm">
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
      setErr(e instanceof ApiError ? e.message : "analysis failed");
    }
  };
  return (
    <div className="space-y-2 text-sm">
      <fieldset className="space-y-1 rounded border p-2">
        <legend>Guided builder</legend>
        <label className="block">Service <input className="border px-1" value={svc} onChange={(e) => setSvc(e.target.value)} /></label>
        <label className="block">Actions (comma separated) <input className="border px-1" value={acts} onChange={(e) => setActs(e.target.value)} /></label>
        <label className="block">Resource ARNs <input className="border px-1" value={arns} onChange={(e) => setArns(e.target.value)} /></label>
        <Button variant="outline" onClick={build}>Build JSON</Button>
      </fieldset>
      <label className="block">
        Policy JSON
        <textarea className="block w-full border p-1 font-mono text-xs" rows={10} value={doc} onChange={(e) => setDoc(e.target.value)} />
      </label>
      <Button variant="outline" disabled={!doc.trim()} onClick={() => void analyze()}>Analyze</Button>
      {err && <p role="alert">{err}</p>}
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
  const [tab, setTab] = useState<Tab>("catalog");
  const [pick, setPick] = useState<Pick | null>(null);
  const [custom, setCustom] = useState<{ edge_key: string; iam: Schemas["IAMEntitlement"] } | null>(null);
  const [reason, setReason] = useState("");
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
    if (!reason.trim()) return null;
    if (tab === "custom")
      return custom && { provider: "aws", edge_key: custom.edge_key, entitlement: { kind: "iam_custom_policy", permission: "attach", iam: custom.iam }, reason };
    return pick?.edge_key ? { provider: "aws", edge_key: pick.edge_key, entitlement: pick.entitlement, reason } : null;
  };
  const b = body();
  const submit = async () => {
    setErr("");
    try {
      const a = await api<Schemas["Accepted"]>("POST", "/api/v1/requests", { csrf: me.csrf_token, body: b });
      onDone(a.request_id ?? "");
    } catch (e) {
      setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "submit failed");
    }
  };
  return (
    <section aria-label="New AWS request" className="mt-4 space-y-3">
      <div role="tablist" className="flex gap-2">
        {tabs.map(([t, l]) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "font-semibold underline" : ""} onClick={() => { setTab(t); setPick(null); }}>
            {l}
          </button>
        ))}
      </div>
      {tab === "custom" ? <Custom accountId={accountId} onReady={setCustom} /> : <Picker key={tab} tab={tab} value={pick?.id ?? ""} onChange={setPick} />}
      <label className="block text-sm">
        Reason <input className="ml-2 w-80 border px-1" value={reason} onChange={(e) => setReason(e.target.value)} />
      </label>
      {err && <p role="alert">{err}</p>}
      <Button disabled={!b} onClick={() => void submit()}>Submit request</Button>
    </section>
  );
}
