import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Field } from "../ui/label";
import { Input } from "../ui/input";
import { EmptyState } from "../ui/empty-state";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { useCallback, useEffect, useState } from "react";
import { api, qs, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function IdentityMappings({ csrf }: { csrf: string }) {
  const [q, setQ] = useState("");
  const [ids, setIds] = useState<Schemas["Identity"][]>([]);
  const [users, setUsers] = useState<Schemas["Resource"][]>([]);
  const [idSel, setIdSel] = useState("");
  const [userSel, setUserSel] = useState("");
  const [reason, setReason] = useState("");
  const [loading, setLoading] = useState(true);
  const [maps, setMaps] = useState<Schemas["IdentityMapping"][]>([]);
  const [rev, setRev] = useState<Record<string, string>>({});
  const [err, setErr] = useState("");
  const load = useCallback(
    () => api<Schemas["IdentityMappingPage"]>("GET", `/api/v1/admin/identity-mappings${qs({ provider: "aws" })}`).then((p) => setMaps(p.items)).catch((e: unknown) => setErr(errorText(e))).finally(() => setLoading(false)),
    [],
  );
  useEffect(() => void load(), [load]);

  const search = async () => {
    try {
      setIds((await api<Schemas["IdentityPage"]>("GET", `/api/v1/admin/identities${qs({ email: q })}`)).items);
      setUsers((await api<Schemas["ResourcePage"]>("GET", `/api/v1/resources${qs({ provider: "aws", resource_type: "user" })}`)).items);
    } catch (e) {
      setErr(errorText(e));
    }
  };
  const write = async (path: string, body: unknown) => {
    setErr("");
    try {
      await api("POST", path, { csrf, body });
      toast({ title: "Identity mapping updated", tone: "success" });
      await load();
    } catch (e) {
      setErr(errorText(e)); // 409 = ambiguous mapping
    }
  };
  return (
    <section aria-label="Identity mappings" className="space-y-4 text-sm">
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <Field label={<>Search identity (email)</>}>{ids => <Input {...ids} value={q} onChange={(e) => setQ(e.target.value)} />}</Field>{" "}
      <Button variant="outline" onClick={() => void search()}>Search</Button>
      <div role="radiogroup" aria-label="Identity">
        {ids.map((i) => (
          <label key={i.id} className="flex items-center gap-2 py-1"><Input className="size-4 shrink-0 accent-primary shadow-none" type="radio" name="identity" checked={idSel === i.id} onChange={() => setIdSel(i.id)} /> {i.email}</label>
        ))}
      </div>
      <div role="radiogroup" aria-label="Discovered IAM user">
        {users.map((u) => (
          <label key={u.id} className="flex items-center gap-2 py-1"><Input className="size-4 shrink-0 accent-primary shadow-none" type="radio" name="iamuser" checked={userSel === u.key} onChange={() => setUserSel(u.key)} /> <span className="break-all font-mono">{u.key}</span></label>
        ))}
      </div>
      <Field label={<>Mapping reason</>}>{ids => <Input {...ids} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
      <Button disabled={!idSel || !userSel || !reason.trim()} onClick={() => void write("/api/v1/admin/identity-mappings", { identity_id: idSel, provider: "aws", principal_key: userSel, reason: reason.trim() })}>
        Create mapping
      </Button>
      {loading && !err && <div role="status"><SkeletonRows label="Loading identity mappings..." /></div>}
      {!loading && maps.length === 0 && <EmptyState title="No identity mappings." />}
      <ul className="divide-y divide-border rounded-lg border border-border">
        {maps.map((m) => (
          <li key={m.id} className="p-3">
            <span className="break-all font-mono">{m.principal_key}</span> ({m.principal_id}) <Badge term={`mapping.${m.status}`} tone={m.status === "active" ? "success" : "neutral"}>{m.status}</Badge>
            {m.status === "active" && (
              <div>
                <Field label={<>Revoke reason for {m.principal_key}</>}>{ids => <Input {...ids} value={rev[m.id] ?? ""} onChange={(e) => setRev({ ...rev, [m.id]: e.target.value })} />}</Field>{" "}
                <Button className="h-auto min-h-9 max-w-full whitespace-normal break-all text-left" variant="outline" disabled={!rev[m.id]?.trim()} onClick={() => void write(`/api/v1/admin/identity-mappings/${m.id}/revoke`, { reason: rev[m.id].trim() })}>
                  Revoke {m.principal_key}
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
