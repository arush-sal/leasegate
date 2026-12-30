import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Field } from "../ui/label";
import { Input } from "../ui/input";
import { EmptyState } from "../ui/empty-state";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { useCallback, useEffect, useState } from "react";
import { ApiError, api, qs, type Schemas } from "@/api/client";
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
        .catch((e: unknown) => setErr(errorText(e))),
    [rtype],
  );
  useEffect(() => void load(), [load]);

  const select = async (r: Schemas["Resource"], selection: "MANAGEABLE" | "EXCLUDED") => {
    setErr("");
    try {
      // evidence_digest is the one this admin was shown; the server 409s if the evidence moved.
      await api("POST", `/api/v1/admin/resources/${r.id}/selection`, { csrf, body: { selection, reason: reasons[r.id].trim(), evidence_digest: r.evidence_digest } });
      toast({ title: "Resource selection saved", tone: "success" });
    } catch (e) {
      setErr(e instanceof ApiError && e.code === "EVIDENCE_CHANGED" ? "evidence changed: Refresh and review the current evidence." : errorText(e));
    }
    await load();
  };
  return (
    <section aria-label="Resource selection" className="space-y-4">
      <Field label={<>Filter by type</>}>{ids => <Input {...ids} value={rtype} onChange={(e) => setRtype(e.target.value)} />}</Field>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {!items ? <div role="status"><SkeletonRows label="Loading resources..." /></div> : (
        <>{items.length === 0 && <EmptyState title="No resources." />}<ul className="divide-y divide-border rounded-lg border border-border">
          {items.map((r) => (
            <li key={r.id} className="space-y-3 p-4 text-sm">
              <div><span className="break-all font-mono">{r.key}</span> <Badge term={`eligibility.${r.eligibility}`}>{r.eligibility}</Badge> <Badge term={`selection.${r.admin_selection ?? "unselected"}`}>{r.admin_selection ?? "unselected"}</Badge></div>
              {r.selection_reason && <div>Reason: {r.selection_reason}</div>}
              <div className="break-all font-mono text-xs text-muted-foreground">evidence {r.evidence_digest}</div>
              {r.kind === "resource" && (
                <div className="flex flex-wrap items-end gap-2">
                  <Field label={<>Reason for {r.name}</>}>{ids => <Input {...ids} value={reasons[r.id] ?? ""} onChange={(e) => setReasons({ ...reasons, [r.id]: e.target.value })} />}</Field>{" "}
                  {(["MANAGEABLE", "EXCLUDED"] as const).map((s) => (
                    <Button key={s} variant="outline" disabled={!reasons[r.id]?.trim()} onClick={() => void select(r, s)}>
                      Mark {r.name} {s.toLowerCase()}
                    </Button>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul></>
      )}
    </section>
  );
}
