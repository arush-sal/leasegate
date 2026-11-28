import { useEffect, useState } from 'react';
import { api, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { Button } from '@/components/ui/button';
import { BookOpen } from 'lucide-react';
import { SkeletonRows } from '@/components/ui/skeleton';
import { EmptyState } from '@/components/ui/empty-state';
import { Alert } from '@/components/ui/alert';
import { DurationField, ReasonField, RequestLayout, Summary } from './RequestFields';

export function Catalog({ csrf, admin, readOnly, onDone }: { csrf: string; admin: boolean; readOnly: boolean; onDone?: (id: string) => void }) {
  const [items, setItems] = useState<Schemas['CatalogItem'][] | null>(null);
  const [selected, setSelected] = useState<Schemas['CatalogItem'] | null>(null);
  const [duration, setDuration] = useState(21600);
  const [reason, setReason] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { let live = true; api<Schemas['Catalog']>('GET', '/api/v1/catalog').then(p => { if (live) setItems(p.items); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  const submit = async () => {
    if (!selected?.request_edge_key || !reason.trim() || duration <= 0 || !Number.isInteger(duration) || readOnly || busy) return;
    setBusy(true); setErr(''); setMsg('');
    try {
      const body: Schemas['CreateRequest'] = { provider: selected.provider, edge_key: selected.request_edge_key, entitlement: selected.entitlement, duration_seconds: duration, reason: reason.trim() };
      const result = await api<Schemas['Accepted']>('POST', '/api/v1/requests', { csrf, body });
      onDone?.(result.request_id ?? '');
      setMsg('Request submitted; needs approval.'); setSelected(null);
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  return <section aria-label="Catalog" className="space-y-3">
    <h3>Curated access</h3>
    {admin && !readOnly && <a href="/admin/emergency" className="text-sm font-medium">Emergency grants</a>}
    {err && <Alert tone="danger" role="alert">{err}</Alert>}{msg && <Alert tone="success" role="status">{msg}</Alert>}
    {!items ? !err && <SkeletonRows rows={3} label="Loading catalog..." /> : <ul className="grid gap-4 sm:grid-cols-2">{items.filter(i => !i.emergency).map(i => <li key={i.id} className="flex flex-col items-start gap-3 rounded-xl border border-border p-5"><h3>{i.title}</h3><p className="flex-1 text-sm leading-relaxed text-muted-foreground">{i.description}</p>{!readOnly && <Button disabled={!i.request_edge_key || busy} onClick={() => { setSelected(i); setReason(''); setDuration(21600); setMsg(''); }}>{i.title}</Button>}{!i.request_edge_key && <p>An active identity mapping is required.</p>}</li>)}</ul>}
    {items && !items.some(i => !i.emergency) && <EmptyState icon={BookOpen} title="No catalog entries." description="Your administrators have not published access templates for this category yet." />}
    {selected && !readOnly && <form className="space-y-5 border-t border-border pt-6" onSubmit={e => { e.preventDefault(); void submit(); }}>
      <h3>Request {selected.title}</h3><RequestLayout summary={<Summary target={selected.request_edge_key} reason={reason} duration={duration} />}>
      <DurationField value={duration} onChange={setDuration} />
      <ReasonField value={reason} onChange={setReason} />
      <Button disabled={busy || !reason.trim() || !Number.isInteger(duration) || duration <= 0}>Submit request</Button></RequestLayout>
    </form>}
  </section>;
}

