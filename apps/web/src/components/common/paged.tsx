import { useEffect, useState, type ReactNode } from "react";
import { api, qs } from "@/api/client";
import { errorText } from "@/lib/errors";
import { Button } from "../ui/button";
import { Alert } from "../ui/alert";
import { SkeletonRows } from "../ui/skeleton";

// All list pagination uses the OpenAPI `before` cursor. Ignore responses after navigation.
export function usePage<T>(path: string, status?: string) {
  const [before, setBefore] = useState<string | undefined>();
  const [revision, setRevision] = useState(0);
  const [page, setPage] = useState<{ items: T[]; next_cursor?: string | null } | null>(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    api<{ items: T[]; next_cursor?: string | null }>('GET', path + qs({ before, status })).then(p => { if (live) { setPage(p); setErr(''); } }).catch(e => { if (live) setErr(errorText(e)); }).finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [path, before, status, revision]);
  const move = (cursor?: string) => { setLoading(true); setBefore(cursor); setRevision(r => r + 1); };
  return { page, err, loading, next: () => move(page?.next_cursor ?? undefined), first: () => move(), before };
}
export function PageState({ loading, err, children, label = "Loading..." }: { loading: boolean; err: string; children: ReactNode; label?: string }) {
  return <>{err && <Alert role="alert" tone="danger">{err}</Alert>}{loading ? <div role="status" className="p-5"><SkeletonRows label={label} /></div> : children}</>;
}
export function Pager({ page, next, first, before, loading }: { page: { next_cursor?: string | null } | null; next: () => void; first: () => void; before?: string; loading: boolean }) {
  return <div className="flex flex-wrap justify-end gap-2"><Button variant="outline" disabled={!before || loading} onClick={first}>First page</Button><Button variant="outline" disabled={!page?.next_cursor || loading} onClick={next}>Next page</Button></div>;
}
