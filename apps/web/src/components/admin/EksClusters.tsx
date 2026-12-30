import { Checkbox } from "../ui/checkbox";
import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Label, Field } from "../ui/label";
import { Input } from "../ui/input";
import { EmptyState } from "../ui/empty-state";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { useCallback, useEffect, useState } from "react";
import { api, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

type Cfg = Schemas["EKSClusterConfig"];
const split = (s: string) => s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);

const clusterArns = (s: string) => (split(s).length ? { cluster_scope_policy_arns: split(s) } : {});

function Allowlist({ id, cfg, csrf, onSaved }: { id: string; cfg: Cfg; csrf: string; onSaved: () => void }) {
  const [arns, setArns] = useState(cfg.allowed_policy_arns.join(", "));
  const [ns, setNs] = useState(cfg.allowed_namespaces.join(", "));
  const [cl, setCl] = useState(cfg.allow_cluster_scope);
  const [wide, setWide] = useState((cfg.cluster_scope_policy_arns ?? []).join(", "));
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const save = async () => {
    setErr("");
    try {
      const eks: Cfg = { allowed_policy_arns: split(arns), allowed_namespaces: split(ns), allow_cluster_scope: cl, ...clusterArns(wide) };
      await api("POST", `/api/v1/admin/scopes/${id}/eks-allowlist`, { csrf, body: { eks, reason } satisfies Schemas["EKSAllowlistUpdate"] });
      toast({ title: "Cluster configuration saved", tone: "success" });
      onSaved();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <div className="mt-4 space-y-4">
      <Field label={<>Policy ARNs</>}>{ids => <Input {...ids} value={arns} onChange={(e) => setArns(e.target.value)} />}</Field>
      <Field label={<>Namespaces</>}>{ids => <Input {...ids} value={ns} onChange={(e) => setNs(e.target.value)} />}</Field>
      <label className="flex items-center gap-2 text-sm"><Checkbox checked={cl} onChange={(e) => setCl(e.target.checked)} />Allow cluster scope</label>
      <Field label={<>Cluster-scope policy ARNs (instead of the checkbox)</>}>{ids => <Input {...ids} value={wide} onChange={(e) => setWide(e.target.value)} />}</Field>
      <div className="space-y-1.5"><Label htmlFor="al-reason">Reason</Label><Input id="al-reason" value={reason} onChange={(e) => setReason(e.target.value)} /></div>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <Button disabled={!reason.trim()} onClick={() => void save()}>Save allowlist</Button>
    </div>
  );
}

export function EksClusters({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [edit, setEdit] = useState("");
  const [f, setF] = useState({ account: "", region: "", name: "", tk: "", tv: "", arns: "", ns: "", cl: false, wide: "", reason: "" });
  const [err, setErr] = useState("");
  const load = useCallback(
    () =>
      api<Schemas["ScopePage"]>("GET", "/api/v1/admin/scopes")
        .then((p) => setItems(p.items.filter((s) => s.provider === "eks")))
        .catch((e: unknown) => setErr(errorText(e))),
    [],
  );
  useEffect(() => void load(), [load]);
  const ok = /^[0-9]{12}$/.test(f.account) && f.region.trim() && f.name.trim() && f.tk.trim() && f.reason.trim() && split(f.arns).length > 0;
  const set = (k: "account" | "region" | "name" | "tk" | "tv" | "arns" | "ns" | "wide" | "reason") => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const register = async () => {
    setErr("");
    try {
      const body: Schemas["RegisterScope"] = {
        provider: "eks",
        scope_key: `aws/${f.account}/eks/${f.region.trim()}/${f.name.trim()}`,
        protect_tag_key: f.tk.trim(),
        protect_tag_value: f.tv,
        eks: { allowed_policy_arns: split(f.arns), allowed_namespaces: split(f.ns), allow_cluster_scope: f.cl, ...clusterArns(f.wide) },
        reason: f.reason,
      };
      await api("POST", "/api/v1/admin/scopes", { csrf, body });
      toast({ title: "Cluster configuration saved", tone: "success" });
      await load();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <section aria-label="EKS clusters" className="space-y-4 text-sm">
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {!items && !err && <div role="status"><SkeletonRows label="Loading EKS clusters..." /></div>}
      {items?.length === 0 && <EmptyState title="No EKS clusters." />}
      <ul className="divide-y divide-border rounded-lg border border-border">
        {items?.map((s) => (
          <li key={s.id} className="p-3">
            <span className="break-all font-mono">{s.scope_key}</span> <Badge term={`scope.${s.status}`} tone={s.status === "approved" ? "success" : "pending"}>{s.status}</Badge>
            {s.eks && (
              <p className="text-muted-foreground">
                policies: {s.eks.allowed_policy_arns.join(", ") || "none"}; namespaces: {s.eks.allowed_namespaces.join(", ") || "none"}; cluster scope: {s.eks.cluster_scope_policy_arns?.join(", ") || (s.eks.allow_cluster_scope ? "allowed" : "denied")}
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
      <Field label={<>Account ID</>}>{ids => <Input {...ids} value={f.account} onChange={set("account")} />}</Field>
      <Field label={<>Region</>}>{ids => <Input {...ids} value={f.region} onChange={set("region")} />}</Field>
      <Field label={<>Cluster name</>}>{ids => <Input {...ids} value={f.name} onChange={set("name")} />}</Field>
      <Field label={<>Protect tag key</>}>{ids => <Input {...ids} value={f.tk} onChange={set("tk")} />}</Field>
      <Field label={<>Protect tag value</>}>{ids => <Input {...ids} value={f.tv} onChange={set("tv")} />}</Field>
      <div className="space-y-1.5"><Label htmlFor="reg-arns">Policy ARNs (comma separated)</Label><Input id="reg-arns" value={f.arns} onChange={set("arns")} /></div>
      <div className="space-y-1.5"><Label htmlFor="reg-ns">Namespaces (comma separated)</Label><Input id="reg-ns" value={f.ns} onChange={set("ns")} /></div>
      <label className="flex items-center gap-2 text-sm"><Checkbox checked={f.cl} onChange={(e) => setF({ ...f, cl: e.target.checked })} />Initial cluster scope allowed</label>
      <div className="space-y-1.5"><Label htmlFor="reg-wide">Cluster-scope policy ARNs (instead of the checkbox)</Label><Input id="reg-wide" value={f.wide} onChange={set("wide")} /></div>
      <div className="space-y-1.5"><Label htmlFor="reg-reason">Reason</Label><Input id="reg-reason" value={f.reason} onChange={set("reason")} /></div>
      <Button disabled={!ok} onClick={() => void register()}>Register cluster</Button>
    </section>
  );
}
