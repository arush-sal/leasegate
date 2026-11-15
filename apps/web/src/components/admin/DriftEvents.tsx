import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

function Review({ event, csrf, onDone }: { event: Schemas["DriftEvent"]; csrf: string; onDone: () => Promise<void> }) {
  const [resolution, setResolution] = useState("");
  const [err, setErr] = useState("");
  const review = async (review_status: Schemas["DriftReview"]["review_status"]) => {
    setErr("");
    try {
      await api("POST", `/api/v1/admin/drift-events/${event.id}/review`, { csrf, body: { review_status, resolution } satisfies Schemas["DriftReview"] });
      await onDone();
    } catch (e) { setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "review failed"); }
  };
  return <div className="space-y-2">
    <label className="block">Resolution<input className="ml-2 border px-1" value={resolution} onChange={(e) => setResolution(e.target.value)} /></label>
    <Button disabled={!resolution.trim()} onClick={() => void review("REVIEWED")}>Mark reviewed</Button>{" "}
    <Button disabled={!resolution.trim()} onClick={() => void review("RESOLVED")}>Mark resolved</Button>
    {err && <p role="alert">{err}</p>}
  </div>;
}
export function DriftEvents({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["DriftEvent"][] | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Schemas["DriftEventPage"]>("GET", "/api/v1/admin/drift-events?provider=github")
    .then((p) => setItems(p.items)).catch((e: unknown) => setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "load failed")), []);
  useEffect(() => void load(), [load]);
  return <section aria-label="GitHub drift events" className="space-y-2 text-sm">
    <h3 className="font-medium">GitHub drift events</h3>
    <p>Review only: LeaseGate never repairs or removes provider access.</p>
    {err && <p role="alert">{err}</p>}
    {!items && !err && <p>Loading...</p>}
    <ul className="divide-y rounded-lg border">{items?.map((e) => <li key={e.id} className="space-y-2 p-3">
      <p>{e.kind}</p><p className="font-mono">{e.edge_key}</p>
      <p>First observed: {e.first_observed_at}; last observed: {e.last_observed_at}</p>
      <p>{e.review_status}</p>{e.resolution && <p>{e.resolution}</p>}
      {e.review_status === "OPEN" && <Review event={e} csrf={csrf} onDone={load} />}
    </li>)}</ul>
  </section>;
}
