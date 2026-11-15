import { useCallback, useEffect, useState } from "react";
import { api, ApiError, qs, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function IdentityMappings({ csrf }: { csrf: string }) {
  const [q, setQ] = useState("");
  const [ids, setIds] = useState<Schemas["Identity"][]>([]);
  const [users, setUsers] = useState<Schemas["Resource"][]>([]);
  const [idSel, setIdSel] = useState("");
  const [userSel, setUserSel] = useState("");
  const [reason, setReason] = useState("");
  const [maps, setMaps] = useState<Schemas["IdentityMapping"][]>([]);
  const [rev, setRev] = useState<Record<string, string>>({});
  const [err, setErr] = useState("");
  const load = useCallback(
    () => api<Schemas["IdentityMappingPage"]>("GET", `/api/v1/admin/identity-mappings${qs({ provider: "aws" })}`).then((p) => setMaps(p.items)).catch(() => setErr("load failed")),
    [],
  );
  useEffect(() => void load(), [load]);

  const search = async () => {
    try {
      setIds((await api<Schemas["IdentityPage"]>("GET", `/api/v1/admin/identities${qs({ email: q })}`)).items);
      setUsers((await api<Schemas["ResourcePage"]>("GET", `/api/v1/resources${qs({ provider: "aws", resource_type: "user" })}`)).items);
    } catch {
      setErr("search failed");
    }
  };
  const write = async (path: string, body: unknown) => {
    setErr("");
    try {
      await api("POST", path, { csrf, body });
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "write failed"); // 409 = ambiguous mapping
    }
  };
  return (
    <section aria-label="Identity mappings" className="space-y-3 text-sm">
      {err && <p role="alert">{err}</p>}
      <label>Search identity (email) <input className="ml-2 border px-1" value={q} onChange={(e) => setQ(e.target.value)} /></label>{" "}
      <Button variant="outline" onClick={() => void search()}>Search</Button>
      <div role="radiogroup" aria-label="Identity">
        {ids.map((i) => (
          <label key={i.id} className="block"><input type="radio" name="identity" checked={idSel === i.id} onChange={() => setIdSel(i.id)} /> {i.email}</label>
        ))}
      </div>
      <div role="radiogroup" aria-label="Discovered IAM user">
        {users.map((u) => (
          <label key={u.id} className="block"><input type="radio" name="iamuser" checked={userSel === u.key} onChange={() => setUserSel(u.key)} /> <span className="font-mono">{u.key}</span></label>
        ))}
      </div>
      <label className="block">Mapping reason <input className="border px-1" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
      <Button disabled={!idSel || !userSel || !reason.trim()} onClick={() => void write("/api/v1/admin/identity-mappings", { identity_id: idSel, provider: "aws", principal_key: userSel, reason: reason.trim() })}>
        Create mapping
      </Button>
      <ul className="divide-y rounded-lg border">
        {maps.map((m) => (
          <li key={m.id} className="p-3">
            <span className="font-mono">{m.principal_key}</span> ({m.principal_id}) {m.status}
            {m.status === "active" && (
              <div>
                <label>Revoke reason for {m.principal_key} <input className="border px-1" value={rev[m.id] ?? ""} onChange={(e) => setRev({ ...rev, [m.id]: e.target.value })} /></label>{" "}
                <Button variant="outline" disabled={!rev[m.id]?.trim()} onClick={() => void write(`/api/v1/admin/identity-mappings/${m.id}/revoke`, { reason: rev[m.id].trim() })}>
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
