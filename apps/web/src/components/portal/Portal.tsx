import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { api, qs, type Schemas } from '@/api/client';
import { errorText } from '@/lib/errors';
import { Button } from '../ui/button';
import { RequestDetail } from '../iam/RequestDetail';
import { GitHubLink } from '../github/GitHubLink';

export function Catalog({ csrf, admin, readOnly }: { csrf: string; admin: boolean; readOnly: boolean }) {
  const [items, setItems] = useState<Schemas['CatalogItem'][] | null>(null);
  const [emergency, setEmergency] = useState(false);
  const [selected, setSelected] = useState<Schemas['CatalogItem'] | null>(null);
  const [duration, setDuration] = useState(21600);
  const [reason, setReason] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { let live = true; api<Schemas['Catalog']>('GET', '/api/v1/catalog').then(p => { if (live) setItems(p.items); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  const submit = async () => {
    if (!selected?.request_edge_key || !reason.trim() || duration <= 0 || !Number.isInteger(duration) || (emergency && duration > 3600) || readOnly || busy) return;
    setBusy(true); setErr(''); setMsg('');
    try {
      const body: Schemas['CreateRequest'] = { provider: selected.provider, edge_key: selected.request_edge_key, entitlement: selected.entitlement, duration_seconds: duration, reason: reason.trim(), ...(emergency ? { template_id: selected.id } : {}) };
      await api('POST', '/api/v1/requests', { csrf, body });
      setMsg('Request submitted; needs approval.'); setSelected(null);
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  return <section aria-label="Catalog" className="space-y-3">
    <h2>Catalog</h2>
    {admin && <div className="flex gap-2">{[false, true].map(mode => <Button key={String(mode)} aria-pressed={emergency === mode} onClick={() => { setEmergency(mode); setSelected(null); setMsg(''); }}>{mode ? 'Emergency' : 'Standard'}</Button>)}</div>}
    {err && <p role="alert">{err}</p>}{msg && <p role="status">{msg}</p>}
    {!items ? !err && <p>Loading catalog...</p> : <ul>{items.filter(i => !!i.emergency === emergency).map(i => <li key={i.id} className="my-3"><h3>{i.title}</h3><p>{i.description}</p>{!readOnly && <Button disabled={!i.request_edge_key || busy} onClick={() => { setSelected(i); setReason(''); setDuration(emergency ? 3600 : 21600); setMsg(''); }}>{i.title}</Button>}{!i.request_edge_key && <p>An active identity mapping is required.</p>}</li>)}</ul>}
    {selected && !readOnly && <form className="space-y-3" onSubmit={e => { e.preventDefault(); void submit(); }}>
      <h3>Request {selected.title}</h3>
      <label className="block">Duration (seconds)<input type="number" min="1" max={emergency ? 3600 : undefined} required value={duration} onChange={e => setDuration(Number(e.target.value))} /></label>
      <label className="block">Reason<textarea required value={reason} onChange={e => setReason(e.target.value)} /></label>
      <Button disabled={busy || !reason.trim() || !Number.isInteger(duration) || duration <= 0 || (emergency && duration > 3600)}>Submit request</Button>
    </form>}
  </section>;
}

// All list pagination uses the OpenAPI `before` cursor. Ignore responses after navigation.
function usePage<T>(path: string, status?: string) {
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
function PageState({ loading, err, children }: { loading: boolean; err: string; children: ReactNode }) {
  return <>{err && <p role="alert">{err}</p>}{loading ? <p role="status">Loading...</p> : children}</>;
}
function Pager({ page, next, first, before, loading }: { page: { next_cursor?: string | null } | null; next: () => void; first: () => void; before?: string; loading: boolean }) {
  return <div className="flex gap-2"><Button disabled={!before || loading} onClick={first}>First page</Button><Button disabled={!page?.next_cursor || loading} onClick={next}>Next page</Button></div>;
}
// onOpen: route-driven detail (/approvals/:id). Without it the list keeps its own detail state (tests).
export function Approvals({ csrf, onOpen }: { csrf: string; onOpen?: (id: string) => void }) {
  const p = usePage<Schemas['Request']>('/api/v1/requests', 'PENDING_APPROVAL');
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(timer); }, []);
  const [id, setId] = useState('');
  if (id) return <RequestDetail key={id} id={id} csrf={csrf} canApprove onBack={() => { setId(''); p.first(); }} />;
  const pending = p.page?.items.filter(r => r.status === 'PENDING_APPROVAL');
  return <section aria-label="Approvals"><PageState {...p}><ul>{pending?.map(r => <li key={r.id}><Button onClick={() => (onOpen ?? setId)(r.id)}>{r.id}</Button>{r.approval_expires_at && <p>Approval deadline: {r.approval_expires_at} ({Math.max(0, Math.ceil((Date.parse(r.approval_expires_at) - now) / 1000))} seconds remaining)</p>}</li>)}</ul>{pending?.length === 0 && <p>No pending approvals on this page.</p>}</PageState><Pager {...p} /></section>;
}
export function Audit() {
  const p = usePage<Schemas['AuditEvent']>('/api/v1/audit');
  const [actor, setActor] = useState(''); const [action, setAction] = useState(''); const [since, setSince] = useState(''); const [until, setUntil] = useState('');
  const rows = p.page?.items.filter(e => (!actor || e.actor_id === actor) && (!action || e.action.includes(action)) && (!since || Date.parse(e.occurred_at) >= Date.parse(since)) && (!until || Date.parse(e.occurred_at) <= Date.parse(until)));
  return <section aria-label="Audit" className="space-y-3"><p>Filters apply to the current page. Use Next page to search older events. Dates use your local time.</p>
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">{([['Actor ID', actor, setActor, 'text'], ['Action', action, setAction, 'text'], ['Since', since, setSince, 'datetime-local'], ['Until', until, setUntil, 'datetime-local']] as const).map(([label, value, change, type]) => <label key={label}>{label}<input type={type} value={value} onChange={e => change(e.target.value)} /></label>)}</div>
    <PageState {...p}><ul>{rows?.map(e => <li key={e.id}>{e.occurred_at} {e.actor_id} {e.action}: {e.reason}</li>)}</ul>{rows?.length === 0 && <p>No matching events on this page.</p>}</PageState><Pager {...p} /></section>;
}
export function ProtectedResources() {
  const p = usePage<Schemas['ProtectedResource']>('/api/v1/admin/protected-resources');
  return <section aria-label="Protected resources"><h2>Protected resources</h2><PageState {...p}><ul>{p.page?.items.map(r => <li key={r.resource_id} className="my-3"><p>{r.key}</p><p>Source: {r.source}; tag protected: {String(r.tag_protected)}; selection: {r.admin_selection ?? 'none'}</p><p>Observed: {r.observed_at}; {r.stale ? 'stale - writes refused' : 'current evidence'}</p><p>Evidence: {r.evidence_digest}; {r.selection_reason}</p></li>)}</ul>{p.page?.items.length === 0 && <p>No protected resources.</p>}</PageState><Pager {...p} /></section>;
}
export function Config() {
  const [config, setConfig] = useState<Schemas['AdminConfig'] | null>(null); const [err, setErr] = useState('');
  useEffect(() => { let live = true; api<Schemas['AdminConfig']>('GET', '/api/v1/admin/config').then(c => { if (live) setConfig(c); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  return <section aria-label="Config"><h2>Config (read-only)</h2>{err && <p role="alert">{err}</p>}{config ? <dl>{Object.entries(config).map(([k, v]) => <div key={k}><dt>{k.replaceAll('_', ' ')}</dt><dd>{typeof v === 'object' ? Object.entries(v).map(([channel, enabled]) => `${channel}: ${enabled ? 'enabled' : 'disabled'}`).join(', ') : String(v)}</dd></div>)}</dl> : !err && <p>Loading config...</p>}</section>;
}
export function Notifications() {
  const p = usePage<Schemas['Notification']>('/api/v1/notifications');
  return <section aria-label="Notifications"><PageState {...p}><ul>{p.page?.items.map(n => <li key={n.id}>{n.topic} - {n.state} {n.status} {n.created_at}{n.request_id && <p>Request: {n.request_id}</p>}{n.grant_id && <p>Grant: {n.grant_id}</p>}</li>)}</ul>{p.page?.items.length === 0 && <p>No notifications.</p>}</PageState><Pager {...p} /></section>;
}
export function Settings({ csrf }: { csrf: string }) {
  const [link, setLink] = useState<Schemas['SlackLink'] | null>(null); const [code, setCode] = useState<Schemas['SlackLinkStart'] | null>(null); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  useEffect(() => { let live = true; api<Schemas['SlackLink']>('GET', '/api/v1/channels/slack/link').then(l => { if (live) setLink(l); }).catch(e => { if (live) setErr(errorText(e)); }); return () => { live = false; }; }, []);
  const start = async () => { setBusy(true); setErr(''); setCode(null); try { setCode(await api<Schemas['SlackLinkStart']>('GET', '/api/v1/channels/slack/link/start')); } catch (e) { setErr(errorText(e)); } finally { setBusy(false); } };
  return <section aria-label="Settings"><h3>Slack account</h3>{err && <p role="alert">{err}</p>}{link ? link.linked ? <p>Slack linked: {link.slack_user}</p> : <><p>Slack account is not linked.</p><Button disabled={busy} onClick={() => void start()}>Link Slack account</Button></> : !err && <p>Loading Slack link...</p>}{code && <div role="status"><code>{code.command}</code><p>Expires: {code.expires_at}</p></div>}<GitHubLink csrf={csrf} /></section>;
}
