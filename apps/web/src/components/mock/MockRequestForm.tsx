import { useEffect, useState } from 'react';
import { api, ApiError, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { Button } from '@/components/ui/button';

type Requestable = Schemas["MockRequestable"];
export function MockRequestForm({ csrf, onDone }: { csrf: string; onDone: (id: string) => void }) {
  const [items, setItems] = useState<Requestable[] | null>(null);
  const [edge, setEdge] = useState('');
  const [duration, setDuration] = useState(300);
  const [reason, setReason] = useState('');
  const [err, setErr] = useState('');
  const [id, setId] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    api<{ items: Requestable[] }>('GET', '/api/v1/mock/requestables').then(p => { if (live) setItems(p.items); }).catch(e => { if (live) setErr(errorText(e)); });
    return () => { live = false; };
  }, []);
  const pick = items?.find(i => i.edge_key === edge);
  const valid = pick && reason.trim() && Number.isInteger(duration) && duration > 0;
  const submit = async () => {
    if (!valid || busy) return;
    setBusy(true); setErr(''); setId('');
    try {
      const result = await api<{ request_id: string }>('POST', '/api/v1/requests', { csrf, body: { provider: 'mock', edge_key: pick.edge_key, entitlement: pick.entitlement, reason: reason.trim(), duration_seconds: duration } satisfies Schemas['CreateRequest'] });
      setId(result.request_id); onDone(result.request_id);
    } catch (e) {
      const explanation = pick.state === 'unreviewed' ? 'This resource is unreviewed and cannot be requested until an administrator reviews it. ' : pick.state === 'protected' ? 'This resource is protected. ' : '';
      setErr(e instanceof ApiError && e.status === 403 ? `Request blocked or denied. ${explanation}${errorText(e)}` : errorText(e));
    } finally { setBusy(false); }
  };
  return <section aria-label="New mock request" className="max-w-xl space-y-3">
    <h2>New mock request</h2>
    <form className="space-y-3" onSubmit={e => { e.preventDefault(); void submit(); }}>
      <fieldset className="space-y-2"><legend>Requestable resources</legend>
        {!items && !err && <p role="status">Loading requestables...</p>}
        {items?.length === 0 && <p>No requestable resources.</p>}
        {items?.map(i => <label key={i.edge_key} className="flex items-center gap-2"><input type="radio" name="mock-resource" checked={edge === i.edge_key} onChange={() => setEdge(i.edge_key)} />{i.name} ({i.state})</label>)}
      </fieldset>
      <label className="block">Duration (seconds)<input type="number" min="1" required value={duration} onChange={e => setDuration(Number(e.target.value))} /></label>
      <label className="block">Reason<textarea required value={reason} onChange={e => setReason(e.target.value)} /></label>
      {err && <p role="alert">{err}</p>}
      {id && <p role="status">Request submitted: {id}</p>}
      <Button disabled={!valid || busy || !!id}>{busy ? 'Submitting...' : 'Submit request'}</Button>
    </form>
  </section>;
}
