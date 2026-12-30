import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Field } from "../ui/label";
import { Input } from "../ui/input";
import { EmptyState } from "../ui/empty-state";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { useCallback, useEffect, useState } from "react";
import { api, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function Scopes({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [f, setF] = useState({ scope_key: "", protect_tag_key: "", protect_tag_value: "", reason: "" });
  const [err, setErr] = useState("");
  const load = useCallback(
    () => api<{ items: Schemas["ProviderScope"][] }>("GET", "/api/v1/admin/scopes").then((p) => setItems(p.items)).catch((e: unknown) => setErr(errorText(e))),
    [],
  );
  useEffect(() => void load(), [load]);
  const ok = /^[0-9]{12}$/.test(f.scope_key) && f.protect_tag_key.trim() && f.reason.trim();
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const register = async () => {
    setErr("");
    try {
      await api("POST", "/api/v1/admin/scopes", { csrf, body: { provider: "aws", ...f } });
      toast({ title: "Scope registered", tone: "success" });
      await load();
    } catch (e) {
      setErr(errorText(e));
    }
  };
  return (
    <section aria-label="Scopes" className="space-y-4 text-sm">
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {!items && !err && <div role="status"><SkeletonRows label="Loading scopes..." /></div>}
      {items?.length === 0 && <EmptyState title="No scopes." />}
      <ul className="divide-y divide-border rounded-lg border border-border">
        {items?.map((s) => (
          <li key={s.id} className="p-3"><span className="break-all font-mono">{s.scope_key}</span> <Badge term={`scope.${s.status}`} tone={s.status === "approved" ? "success" : "pending"}>{s.status}</Badge> (protect tag {s.protect_tag_key}={s.protect_tag_value})</li>
        ))}
      </ul>
      <Field label={<>Account ID</>}>{ids => <Input {...ids} value={f.scope_key} onChange={set("scope_key")} />}</Field>
      <Field label={<>Protect tag key</>}>{ids => <Input {...ids} value={f.protect_tag_key} onChange={set("protect_tag_key")} />}</Field>
      <Field label={<>Protect tag value</>}>{ids => <Input {...ids} value={f.protect_tag_value} onChange={set("protect_tag_value")} />}</Field>
      <Field label={<>Reason</>}>{ids => <Input {...ids} value={f.reason} onChange={set("reason")} />}</Field>
      <Button disabled={!ok} onClick={() => void register()}>Register scope</Button>
    </section>
  );
}
