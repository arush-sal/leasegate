import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

type Cfg = Schemas["EKSClusterConfig"];
const split = (s: string) => s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);

function Allowlist({ id, cfg, csrf, onSaved }: { id: string; cfg: Cfg; csrf: string; onSaved: () => void }) {
  const [arns, setArns] = useState(cfg.allowed_policy_arns.join(", "));
  const [ns, setNs] = useState(cfg.allowed_namespaces.join(", "));
  const [cl, setCl] = useState(cfg.allow_cluster_scope);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const save = async () => {
    setErr("");
    try {
      const eks: Cfg = { allowed_policy_arns: split(arns), allowed_namespaces: split(ns), allow_cluster_scope: cl };
      await api("POST", `/api/v1/admin/scopes/${id}/eks-allowlist`, { csrf, body: { eks, reason } satisfies Schemas["EKSAllowlistUpdate"] });
      onSaved();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "update failed");
    }
  };
  return (
    <div className="mt-2 space-y-1">
      <label className="block">Policy ARNs <input className="border px-1" value={arns} onChange={(e) => setArns(e.target.value)} /></label>
      <label className="block">Namespaces <input className="border px-1" value={ns} onChange={(e) => setNs(e.target.value)} /></label>
      <label className="flex gap-2"><input type="checkbox" checked={cl} onChange={(e) => setCl(e.target.checked)} />Allow cluster scope</label>
      <label className="block">Reason <input id="al-reason" className="border px-1" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
      {err && <p role="alert">{err}</p>}
      <Button disabled={!reason.trim()} onClick={() => void save()}>Save allowlist</Button>
    </div>
  );
}

export function EksClusters({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [edit, setEdit] = useState("");
  const [f, setF] = useState({ account: "", region: "", name: "", tk: "", tv: "", arns: "", ns: "", cl: false, reason: "" });
  const [err, setErr] = useState("");
  const load = useCallback(
    () =>
      api<Schemas["ScopePage"]>("GET", "/api/v1/admin/scopes")
        .then((p) => setItems(p.items.filter((s) => s.provider === "eks")))
        .catch(() => setErr("load failed")),
    [],
  );
  useEffect(() => void load(), [load]);
  const ok = /^[0-9]{12}$/.test(f.account) && f.region.trim() && f.name.trim() && f.tk.trim() && f.reason.trim() && split(f.arns).length > 0;
  const set = (k: "account" | "region" | "name" | "tk" | "tv" | "arns" | "ns" | "reason") => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const register = async () => {
    setErr("");
    try {
      const body: Schemas["RegisterScope"] = {
        provider: "eks",
        scope_key: `aws/${f.account}/eks/${f.region.trim()}/${f.name.trim()}`,
        protect_tag_key: f.tk.trim(),
        protect_tag_value: f.tv,
        eks: { allowed_policy_arns: split(f.arns), allowed_namespaces: split(f.ns), allow_cluster_scope: f.cl },
        reason: f.reason,
      };
      await api("POST", "/api/v1/admin/scopes", { csrf, body });
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "register failed");
    }
  };
  return (
    <section aria-label="EKS clusters" className="space-y-2 text-sm">
      <h2 className="text-lg font-medium">EKS clusters</h2>
      {err && <p role="alert">{err}</p>}
      <ul className="divide-y rounded-lg border">
        {items?.map((s) => (
          <li key={s.id} className="p-3">
            <span className="font-mono">{s.scope_key}</span> {s.status}
            {s.eks && (
              <p className="text-neutral-600">
                policies: {s.eks.allowed_policy_arns.join(", ") || "none"}; namespaces: {s.eks.allowed_namespaces.join(", ") || "none"}; cluster scope: {s.eks.allow_cluster_scope ? "allowed" : "denied"}
              </p>
            )}
            {s.eks && s.status === "approved" && (
              edit === s.id ? (
                <Allowlist id={s.id} cfg={s.eks} csrf={csrf} onSaved={() => { setEdit(""); void load(); }} />
              ) : (
                <Button variant="outline" onClick={() => setEdit(s.id)}>Edit allowlist</Button>
              )
            )}
          </li>
        ))}
      </ul>
      <label className="block">Account ID <input className="border px-1" value={f.account} onChange={set("account")} /></label>
      <label className="block">Region <input className="border px-1" value={f.region} onChange={set("region")} /></label>
      <label className="block">Cluster name <input className="border px-1" value={f.name} onChange={set("name")} /></label>
      <label className="block">Protect tag key <input className="border px-1" value={f.tk} onChange={set("tk")} /></label>
      <label className="block">Protect tag value <input className="border px-1" value={f.tv} onChange={set("tv")} /></label>
      <label className="block">Policy ARNs (comma separated) <input id="reg-arns" className="border px-1" value={f.arns} onChange={set("arns")} /></label>
      <label className="block">Namespaces (comma separated) <input id="reg-ns" className="border px-1" value={f.ns} onChange={set("ns")} /></label>
      <label className="flex gap-2"><input type="checkbox" checked={f.cl} onChange={(e) => setF({ ...f, cl: e.target.checked })} />Initial cluster scope allowed</label>
      <label className="block">Reason <input id="reg-reason" className="border px-1" value={f.reason} onChange={set("reason")} /></label>
      <Button disabled={!ok} onClick={() => void register()}>Register cluster</Button>
    </section>
  );
}
