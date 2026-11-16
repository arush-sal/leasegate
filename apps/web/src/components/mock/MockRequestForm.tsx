import { useEffect, useState } from 'react';
import { api, ApiError, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { Alert } from '@/components/ui/alert';
import { SkeletonRows } from '@/components/ui/skeleton';
import { DurationField, ReasonField, RequestLayout, Summary } from '@/components/requests/RequestFields';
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
  return <section aria-label="New mock request" className="space-y-5">
    <h3>New mock request</h3><RequestLayout summary={<Summary target={pick?.edge_key} reason={reason} duration={duration} />}>
    <form className="space-y-5" onSubmit={e => { e.preventDefault(); void submit(); }}>
      <fieldset className="space-y-2"><legend>Requestable resources</legend>
        {!items && !err && <SkeletonRows rows={2} label="Loading requestables..." />}
        {items?.length === 0 && <p>No requestable resources.</p>}
        {items?.map(i => <label key={i.edge_key} className="flex cursor-pointer items-center gap-3 rounded-lg border border-border p-4 text-sm has-[:checked]:border-primary has-[:checked]:bg-accent"><input type="radio" name="mock-resource" checked={edge === i.edge_key} onChange={() => setEdge(i.edge_key)} />{i.name} ({i.state})</label>)}
      </fieldset>
      <DurationField value={duration} onChange={setDuration} />
      <ReasonField value={reason} onChange={setReason} />
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      {id && <Alert tone="success" role="status">Request submitted: {id}</Alert>}
      <Button disabled={!valid || busy || !!id}>{busy ? 'Submitting...' : 'Submit request'}</Button>
    </form>
  </RequestLayout></section>;
}
