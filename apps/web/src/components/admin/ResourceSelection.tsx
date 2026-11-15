import { useCallback, useEffect, useState } from "react";
import { api, ApiError, qs, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function ResourceSelection({ csrf }: { csrf: string }) {
  const [rtype, setRtype] = useState("");
  const [items, setItems] = useState<Schemas["Resource"][] | null>(null);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [err, setErr] = useState("");
  const load = useCallback(
    () =>
      api<Schemas["ResourcePage"]>("GET", `/api/v1/resources${qs({ provider: "aws", resource_type: rtype || undefined })}`)
        .then((p) => setItems(p.items))
        .catch((e: unknown) => setErr(e instanceof Error ? e.message : "load failed")),
    [rtype],
  );
  useEffect(() => void load(), [load]);

  const select = async (r: Schemas["Resource"], selection: "MANAGEABLE" | "EXCLUDED") => {
    setErr("");
    try {
      // evidence_digest is the one this admin was shown; the server 409s if the evidence moved.
      await api("POST", `/api/v1/admin/resources/${r.id}/selection`, { csrf, body: { selection, reason: reasons[r.id].trim(), evidence_digest: r.evidence_digest } });
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "selection failed");
    }
    await load();
  };
  return (
    <section aria-label="Resource selection" className="space-y-2">
      <label className="text-sm">
        Filter by type <input className="ml-2 border px-1" value={rtype} onChange={(e) => setRtype(e.target.value)} />
      </label>
      {err && <p role="alert">{err}</p>}
      {!items ? <p>Loading...</p> : (
        <ul className="divide-y rounded-lg border">
          {items.map((r) => (
            <li key={r.id} className="space-y-1 p-3 text-sm">
              <div><span className="font-mono">{r.key}</span> [{r.eligibility}] {r.admin_selection ?? "unselected"}</div>
              {r.selection_reason && <div>Reason: {r.selection_reason}</div>}
              <div className="text-xs text-neutral-600">evidence {r.evidence_digest}</div>
              {r.kind === "resource" && (
                <div>
                  <label>Reason for {r.name} <input className="border px-1" value={reasons[r.id] ?? ""} onChange={(e) => setReasons({ ...reasons, [r.id]: e.target.value })} /></label>{" "}
                  {(["MANAGEABLE", "EXCLUDED"] as const).map((s) => (
                    <Button key={s} variant="outline" disabled={!reasons[r.id]?.trim()} onClick={() => void select(r, s)}>
                      Mark {r.name} {s.toLowerCase()}
                    </Button>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
