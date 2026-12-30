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

function Review({ event, csrf, onDone }: { event: Schemas["DriftEvent"]; csrf: string; onDone: () => Promise<void> }) {
  const [resolution, setResolution] = useState("");
  const [err, setErr] = useState("");
  const review = async (review_status: Schemas["DriftReview"]["review_status"]) => {
    setErr("");
    try {
      await api("POST", `/api/v1/admin/drift-events/${event.id}/review`, { csrf, body: { review_status, resolution } satisfies Schemas["DriftReview"] });
      toast({ title: "Drift review saved", tone: "success" });
      await onDone();
    } catch (e) { setErr(errorText(e)); }
  };
  return <div className="space-y-4">
    <Field label={<>Resolution</>}>{ids => <Input {...ids} value={resolution} onChange={(e) => setResolution(e.target.value)} />}</Field>
    <Button disabled={!resolution.trim()} onClick={() => void review("REVIEWED")}>Mark reviewed</Button>{" "}
    <Button disabled={!resolution.trim()} onClick={() => void review("RESOLVED")}>Mark resolved</Button>
    {err && <Alert tone="danger" role="alert">{err}</Alert>}
  </div>;
}
export function DriftEvents({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["DriftEvent"][] | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Schemas["DriftEventPage"]>("GET", "/api/v1/admin/drift-events?provider=github")
    .then((p) => setItems(p.items)).catch((e: unknown) => setErr(errorText(e))), []);
  useEffect(() => void load(), [load]);
  return <section aria-label="GitHub drift events" className="space-y-4 text-sm">
        <p>Review only: LeaseGate never repairs or removes provider access.</p>
    {err && <Alert tone="danger" role="alert">{err}</Alert>}
    {!items && !err && <div role="status"><SkeletonRows label="Loading drift events..." /></div>}
    {items?.length === 0 && <EmptyState title="No drift events." />}
      <ul className="divide-y divide-border rounded-lg border border-border">{items?.map((e) => <li key={e.id} className="space-y-2 p-3">
      <p>{e.kind}</p><p className="break-all font-mono">{e.edge_key}</p>
      <p>First observed: {e.first_observed_at}; last observed: {e.last_observed_at}</p>
      <Badge term={`drift.${e.review_status}`} tone={e.review_status === "OPEN" ? "pending" : "success"}>{e.review_status}</Badge>{e.resolution && <p>{e.resolution}</p>}
      {e.review_status === "OPEN" && <Review event={e} csrf={csrf} onDone={load} />}
    </li>)}</ul>
  </section>;
}
