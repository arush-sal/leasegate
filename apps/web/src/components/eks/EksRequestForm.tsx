import { useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

type Cluster = Schemas["EKSCluster"];
const disabledReason = (c: Cluster) =>
  !c.access_entries_supported ? "access entries unsupported" : !c.request_entry_key ? "no identity mapping" : "";

export function EksRequestForm({ csrf, onDone }: { csrf: string; onDone: (requestId: string) => void }) {
  const [clusters, setClusters] = useState<Cluster[] | null>(null);
  const [key, setKey] = useState("");
  const [policy, setPolicy] = useState("");
  const [scope, setScope] = useState<"namespace" | "cluster">("namespace");
  const [ns, setNs] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    api<Schemas["EKSClusterPage"]>("GET", "/api/v1/eks/clusters")
      .then((p) => live && setClusters(p.items))
      .catch((e: unknown) => live && setErr(e instanceof Error ? e.message : "load failed"));
    return () => {
      live = false;
    };
  }, []);
  if (!clusters) return err ? <p role="alert">{err}</p> : <p>Loading...</p>;
  const c = clusters.find((x) => x.cluster_key === key && !disabledReason(x));
  const al = c?.allowlist;
  const eff = al && scope === "cluster" && !al.allow_cluster_scope ? "namespace" : scope;
  const ready = !!c && !!policy && !!reason.trim() && (eff === "cluster" || ns.length > 0);
  const submit = async () => {
    if (!c) return;
    setErr("");
    try {
      const a = await api<Schemas["Accepted"]>("POST", "/api/v1/requests", {
        csrf,
        body: {
          provider: "eks",
          edge_key: `${c.request_entry_key}/assoc/${policy}`,
          entitlement:
            eff === "cluster"
              ? { kind: "eks_access_policy_association", permission: "cluster" }
              : { kind: "eks_access_policy_association", permission: "namespace", eks: { namespaces: [...ns].sort() } },
          reason,
        } satisfies Schemas["CreateRequest"],
      });
      onDone(a.request_id ?? "");
    } catch (e) {
      setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "submit failed");
    }
  };
  return (
    <section aria-label="New EKS request" className="mt-4 space-y-3 text-sm">
      {clusters.length === 0 && <p>No EKS clusters are registered.</p>}
      <label className="block">
        Cluster
        <select className="ml-2 border" value={key} onChange={(e) => { setKey(e.target.value); setPolicy(""); setNs([]); }}>
          <option value="">Select...</option>
          {clusters.map((x) => (
            <option key={x.scope_id} value={x.cluster_key} disabled={!!disabledReason(x)}>
              {x.name} ({x.region}){disabledReason(x) && ` - ${disabledReason(x)}`}
            </option>
          ))}
        </select>
      </label>
      {al && (
        <>
          <label className="block">
            Access policy
            <select className="ml-2 border" value={policy} onChange={(e) => setPolicy(e.target.value)}>
              <option value="">Select...</option>
              {al.allowed_policy_arns.map((a) => <option key={a} value={a}>{a.split("/").pop()}</option>)}
            </select>
          </label>
          <fieldset className="space-y-1">
            <legend>Scope</legend>
            <label className="flex gap-2"><input type="radio" name="scope" checked={eff === "namespace"} onChange={() => setScope("namespace")} />Namespaces</label>
            {al.allow_cluster_scope && (
              <label className="flex gap-2"><input type="radio" name="scope" checked={eff === "cluster"} onChange={() => setScope("cluster")} />Whole cluster</label>
            )}
            {eff === "namespace" &&
              al.allowed_namespaces.map((n) => (
                <label key={n} className="ml-4 flex gap-2">
                  <input type="checkbox" checked={ns.includes(n)} onChange={(e) => setNs(e.target.checked ? [...ns, n] : ns.filter((x) => x !== n))} />
                  {n}
                </label>
              ))}
            {eff === "namespace" && <p className="text-neutral-600">Namespace existence is not verified by EKS.</p>}
          </fieldset>
        </>
      )}
      <label className="block">
        Reason <input className="ml-2 w-80 border px-1" value={reason} onChange={(e) => setReason(e.target.value)} />
      </label>
      {err && <p role="alert">{err}</p>}
      <Button disabled={!ready} onClick={() => void submit()}>Submit request</Button>
    </section>
  );
}
