import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function Scopes({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [f, setF] = useState({ scope_key: "", protect_tag_key: "", protect_tag_value: "", reason: "" });
  const [err, setErr] = useState("");
  const load = useCallback(
    () => api<{ items: Schemas["ProviderScope"][] }>("GET", "/api/v1/admin/scopes").then((p) => setItems(p.items)).catch(() => setErr("load failed")),
    [],
  );
  useEffect(() => void load(), [load]);
  const ok = /^[0-9]{12}$/.test(f.scope_key) && f.protect_tag_key.trim() && f.reason.trim();
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const register = async () => {
    setErr("");
    try {
      await api("POST", "/api/v1/admin/scopes", { csrf, body: { provider: "aws", ...f } });
      await load();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "register failed");
    }
  };
  return (
    <section aria-label="Scopes" className="space-y-2 text-sm">
      {err && <p role="alert">{err}</p>}
      <ul className="divide-y rounded-lg border">
        {items?.map((s) => (
          <li key={s.id} className="p-3"><span className="font-mono">{s.scope_key}</span> {s.status} (protect tag {s.protect_tag_key}={s.protect_tag_value})</li>
        ))}
      </ul>
      <label className="block">Account ID <input className="border px-1" value={f.scope_key} onChange={set("scope_key")} /></label>
      <label className="block">Protect tag key <input className="border px-1" value={f.protect_tag_key} onChange={set("protect_tag_key")} /></label>
      <label className="block">Protect tag value <input className="border px-1" value={f.protect_tag_value} onChange={set("protect_tag_value")} /></label>
      <label className="block">Reason <input className="border px-1" value={f.reason} onChange={set("reason")} /></label>
      <Button disabled={!ok} onClick={() => void register()}>Register scope</Button>
    </section>
  );
}
