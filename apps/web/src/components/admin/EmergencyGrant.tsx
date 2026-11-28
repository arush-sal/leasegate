import { useEffect, useState } from 'react';
import { api, qs, type Schemas } from '@/api/client';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { DurationInput } from '@/components/ui/duration-input';
import { Field } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { errorText } from '@/lib/errors';

export function EmergencyGrant({ csrf }: { csrf: string }) {
  const [email, setEmail] = useState('');
  const [identities, setIdentities] = useState<Schemas['Identity'][]>([]);
  const [beneficiary, setBeneficiary] = useState('');
  const [items, setItems] = useState<Schemas['CatalogItem'][]>([]);
  const [template, setTemplate] = useState('');
  const [duration, setDuration] = useState<number | null>(3600);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  useEffect(() => {
    if (!beneficiary) return;
    let live = true;
    api<Schemas['Catalog']>('GET', '/api/v1/catalog' + qs({ beneficiary_id: beneficiary }))
      .then(p => { if (live) setItems(p.items.filter(i => i.emergency)); })
      .catch(e => { if (live) setErr(errorText(e)); });
    return () => { live = false; };
  }, [beneficiary]);
  const find = async () => {
    setErr('');
    try {
      const p = await api<Schemas['IdentityPage']>('GET', '/api/v1/admin/identities' + qs({ email }));
      setIdentities(p.items.filter(i => i.status === 'active'));
      setBeneficiary(''); setItems([]); setTemplate('');
    } catch (e) { setErr(errorText(e)); }
  };
  const selected = items.find(i => i.id === template);
  const valid = !!selected?.request_edge_key && !!beneficiary && !!reason.trim() && duration !== null && Number.isInteger(duration) && duration >= 1 && duration <= 3600;
  const submit = async () => {
    if (!valid || busy || !selected?.request_edge_key || duration === null) return;
    setBusy(true); setErr(''); setMsg('');
    try {
      const body: Schemas['CreateRequest'] = { provider: selected.provider, edge_key: selected.request_edge_key, entitlement: selected.entitlement, duration_seconds: duration, reason: reason.trim(), beneficiary_id: beneficiary, template_id: selected.id };
      await api('POST', '/api/v1/admin/emergency-grants', { csrf, body });
      setMsg('Emergency grant submitted; provisioning is pending verification.'); setReason('');
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  return <section aria-label="Emergency grant" className="space-y-4">
    <p className="text-sm text-muted-foreground">Emergency access bypasses approval and expires within one hour. A reason is required for the audit trail.</p>
    {err && <Alert tone="danger" role="alert">{err}</Alert>}{msg && <Alert tone="success" role="status">{msg}</Alert>}
    <form className="flex items-end gap-3" onSubmit={e => { e.preventDefault(); void find(); }}>
      <Field label="Beneficiary email">{ids => <Input {...ids} value={email} onChange={e => setEmail(e.target.value)} />}</Field>
      <Button variant="outline" disabled={busy}>Find beneficiary</Button>
    </form>
    <form className="space-y-4" onSubmit={e => { e.preventDefault(); void submit(); }}>
      <Field label="Beneficiary">{ids => <Select {...ids} required disabled={busy} value={beneficiary} onChange={e => { setBeneficiary(e.target.value); setItems([]); setTemplate(''); setMsg(''); }}><option value="">Select a beneficiary</option>{identities.map(i => <option key={i.id} value={i.id}>{i.email || i.id}</option>)}</Select>}</Field>
      <Field label="Emergency template">{ids => <Select {...ids} required disabled={busy || !beneficiary} value={template} onChange={e => setTemplate(e.target.value)}><option value="">Select an emergency template</option>{items.map(i => <option key={i.id} value={i.id} disabled={!i.request_edge_key}>{i.title}</option>)}</Select>}</Field>
      {selected && !selected.request_edge_key && <p className="text-sm text-danger">An active identity mapping is required for this beneficiary.</p>}
      <DurationInput label="Duration" value={duration} onChange={setDuration} max={3600} />
      <Field label="Emergency reason">{ids => <Textarea {...ids} required maxLength={2000} value={reason} onChange={e => setReason(e.target.value)} />}</Field>
      <Button disabled={busy || !valid}>Create emergency grant</Button>
    </form>
  </section>;
}
