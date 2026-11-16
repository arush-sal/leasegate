import { useEffect, useState } from 'react';
import { api, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { Alert } from '../ui/alert';
import { Badge } from '../ui/badge';
import { SkeletonRows } from '../ui/skeleton';
export function Config() {
  const [config, setConfig] = useState<Schemas['AdminConfig'] | null>(null); const [err, setErr] = useState('');
  useEffect(() => { let live = true; api<Schemas['AdminConfig']>('GET', '/api/v1/admin/config').then(c => { if (live) setConfig(c); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  return <section aria-label="Config">{err && <Alert tone="danger" role="alert">{err}</Alert>}{config ? <dl className="grid gap-6 sm:grid-cols-2">{Object.entries(config).map(([k, v]) => <div key={k} className="min-w-0 space-y-2"><dt className="text-sm font-medium capitalize text-muted-foreground">{k.replaceAll('_', ' ')}</dt><dd className="flex flex-wrap gap-2 break-all text-sm">{v && typeof v === 'object' ? Object.entries(v).map(([channel, enabled]) => <Badge key={channel} tone={enabled ? 'success' : 'neutral'}>{channel}: {enabled ? 'enabled' : 'disabled'}</Badge>) : String(v)}</dd></div>)}</dl> : !err && <div role="status"><SkeletonRows label="Loading config..." /></div>}</section>;
}
