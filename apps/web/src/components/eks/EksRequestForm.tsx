import { SkeletonRows } from '@/components/ui/skeleton';
import { Alert } from '@/components/ui/alert';
import { Select } from '@/components/ui/select';
import { Checkbox } from '@/components/ui/checkbox';
import { DurationField, ReasonField, RequestLayout, Summary } from '@/components/requests/RequestFields';
import { errorText } from '@/lib/errors';
import { useEffect, useState } from "react";
import { api, type Schemas } from "@/api/client";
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
  const [duration, setDuration] = useState(21600);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    api<Schemas["EKSClusterPage"]>("GET", "/api/v1/eks/clusters")
      .then((p) => live && setClusters(p.items))
      .catch((e: unknown) => live && setErr(errorText(e)));
    return () => {
      live = false;
    };
  }, []);
  if (!clusters) return err ? <Alert tone="danger" role="alert">{err}</Alert> : <SkeletonRows rows={3} label="Loading access targets..." />;
  const c = clusters.find((x) => x.cluster_key === key && !disabledReason(x));
  const al = c?.allowlist;
  const wide = al?.cluster_scope_policy_arns?.length ? al.cluster_scope_policy_arns.includes(policy) : !!al?.allow_cluster_scope;
  const eff = scope === "cluster" && !wide ? "namespace" : scope;
  const ready = Number.isInteger(duration) && duration > 0 && !!c && !!policy && !!reason.trim() && (eff === "cluster" || ns.length > 0);
  const submit = async () => {
    if (!c || !ready || busy) return;
    setBusy(true); setErr("");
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
          ...(duration === 21600 ? {} : { duration_seconds: duration }),
        } satisfies Schemas["CreateRequest"],
      });
      onDone(a.request_id ?? "");
    } catch (e) {
      setErr(errorText(e));
    } finally { setBusy(false); }
  };
  return (
    <section aria-label="New EKS request" className="space-y-5 text-sm">
      <h3>Kubernetes access</h3><RequestLayout summary={<Summary target={c ? `${c.name} / ${policy.split("/").pop() || "Choose policy"} / ${eff === "cluster" ? "Whole cluster" : ns.join(", ") || "Choose namespaces"}` : undefined} reason={reason} duration={duration} />}>
      {clusters.length === 0 && <p>No EKS clusters are registered.</p>}
      <label className="block">
        Cluster
        <Select className="font-mono text-xs" value={key} onChange={(e) => { setKey(e.target.value); setPolicy(""); setNs([]); }}>
          <option value="">Select...</option>
          {clusters.map((x) => (
            <option key={x.scope_id} value={x.cluster_key} disabled={!!disabledReason(x)}>
              {x.name} ({x.region}){disabledReason(x) && ` - ${disabledReason(x)}`}
            </option>
          ))}
        </Select>
      </label>
      {al && (
        <>
          <label className="block">
            Access policy
            <Select className="font-mono text-xs" value={policy} onChange={(e) => setPolicy(e.target.value)}>
              <option value="">Select...</option>
              {al.allowed_policy_arns.map((a) => <option key={a} value={a}>{a.split("/").pop()}</option>)}
            </Select>
          </label>
          <fieldset className="space-y-3 rounded-lg border border-border p-4">
            <legend>Scope</legend>
            <label className="flex items-center gap-2 text-sm"><input type="radio" name="scope" checked={eff === "namespace"} onChange={() => setScope("namespace")} />Namespaces</label>
            {wide && (
              <label className="flex items-center gap-2 text-sm"><input type="radio" name="scope" checked={eff === "cluster"} onChange={() => setScope("cluster")} />Whole cluster</label>
            )}
            {eff === "namespace" &&
              al.allowed_namespaces.map((n) => (
                <label key={n} className="ml-4 flex gap-2">
                  <Checkbox checked={ns.includes(n)} onChange={(e) => setNs(e.target.checked ? [...ns, n] : ns.filter((x) => x !== n))} />
                  {n}
                </label>
              ))}
            {eff === "namespace" && <p className="text-muted-foreground">Namespace existence is not verified by EKS.</p>}
          </fieldset>
        </>
      )}
      <DurationField value={duration} onChange={setDuration} />
      <ReasonField value={reason} onChange={setReason} />
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <Button disabled={!ready || busy} onClick={() => void submit()}>{busy ? "Submitting..." : "Submit request"}</Button></RequestLayout>
    </section>
  );
}
