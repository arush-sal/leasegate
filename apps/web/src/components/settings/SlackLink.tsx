import { useEffect, useState } from 'react';
import { api, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { absoluteTime } from '@/lib/time';
import { Alert } from '../ui/alert';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';
import { CopyId } from '../ui/copy-id';
import { SkeletonRows } from '../ui/skeleton';
export function SlackLink() {
  const [link, setLink] = useState<Schemas['SlackLink'] | null>(null); const [code, setCode] = useState<Schemas['SlackLinkStart'] | null>(null); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  useEffect(() => { let live = true; api<Schemas['SlackLink']>('GET', '/api/v1/channels/slack/link').then(l => { if (live) setLink(l); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  const start = async () => { setBusy(true); setErr(''); setCode(null); try { setCode(await api<Schemas['SlackLinkStart']>('GET', '/api/v1/channels/slack/link/start')); } catch (e) { setErr(errorText(e)); } finally { setBusy(false); } };
  return <section aria-label="Slack account" className="space-y-4 text-sm">{err && <Alert tone="danger" role="alert">{err}</Alert>}{link ? link.linked ? <p className="flex flex-wrap items-center gap-2"><Badge tone="success">Slack linked</Badge>{link.slack_user}</p> : <><p className="text-muted-foreground">Slack account is not linked.</p><Button disabled={busy} onClick={() => void start()}>Link Slack account</Button></> : !err && <SkeletonRows label="Loading Slack link..." />}{code && <div role="status" className="space-y-3 rounded-lg border border-border bg-muted p-4"><CopyId value={code.command} label="Slack command" /><p className="text-xs text-muted-foreground">Expires: <time dateTime={code.expires_at}>{absoluteTime(code.expires_at)}</time></p></div>}</section>;
}
