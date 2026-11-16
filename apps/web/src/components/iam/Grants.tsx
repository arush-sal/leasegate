import { useEffect, useState } from "react";
import { api, qs, type Schemas } from "@/api/client";
import { statusLabel } from "@/lib/status";
import { errorText, reasonText } from "@/lib/errors";
import { Button } from '../ui/button';
import { ResidualNote } from "./ResidualNote";

export function GrantItem({ g, csrf, canManage, refresh }: { g: Schemas['Grant']; csrf: string; canManage: boolean; refresh: () => Promise<void> }) {
  const [duration, setDuration] = useState(21600); const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false); const [err, setErr] = useState(''); const [msg, setMsg] = useState('');
  const act = async (kind: 'extend' | 'surrender') => {
    if (busy || !canManage || (kind === 'extend' && (!reason.trim() || !Number.isInteger(duration) || duration <= 0))) return;
    setBusy(true); setErr(''); setMsg('');
    try {
      await api('POST', `/api/v1/grants/${g.id}/${kind}`, { csrf, body: kind === 'extend' ? { version: g.version, duration_seconds: duration, reason: reason.trim() } satisfies Schemas['Extend'] : { version: g.version } satisfies Schemas['Surrender'] });
      setMsg(kind === 'extend' ? 'Extension submitted; needs approval.' : 'Surrender submitted; revocation is pending verification.');
      await refresh();
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  return <li aria-label={`Grant ${g.id}`} className="p-3 text-sm space-y-2">
    <span className="font-mono">{g.id}</span> <span className="font-mono">{g.edge_key}</span> <span>{g.state === 'INVITED' ? `Invitation pending${g.invitation_deadline ? ` until ${g.invitation_deadline}` : ''}; not active` : statusLabel(g.state)}</span>
    {g.state === 'BLOCKED' && <p>{reasonText(g.reason_code ?? 'BLOCKED')}</p>}
    <ol aria-label="Grant timeline">{([['Created', g.created_at], ['Verified active', g.activated_at], ['Expiry deadline (edge may still be assigned)', g.expires_at], ['Early revocation requested', g.early_revoked_at], ['Edge revoked; existing sessions may persist', g.revoke_verified_at], ['Revocation overdue', g.overdue_at]] as const).filter(([, date]) => date).map(([label, date]) => <li key={label}>{label}: {date}</li>)}</ol>
    {g.residual_exposure && <ResidualNote r={g.residual_exposure} />}
    {err && <p role="alert">{err}</p>}{msg && <p role="status">{msg}</p>}
    {canManage && (g.state === 'ACTIVE' || g.state === 'EXPIRED') && <Button disabled={busy} onClick={() => void act('surrender')}>Surrender</Button>}
    {canManage && g.state === 'ACTIVE' && <form className="space-y-2" onSubmit={e => { e.preventDefault(); void act('extend'); }}>
      <label className="block">Extension duration (seconds)<input type="number" min="1" required value={duration} onChange={e => setDuration(Number(e.target.value))} /></label>
      <label className="block">Extension reason<input required value={reason} onChange={e => setReason(e.target.value)} /></label>
      <Button disabled={busy || !reason.trim() || !Number.isInteger(duration) || duration <= 0}>Extend</Button>
    </form>}
  </li>;
}
export function Grants({ csrf = '', canManage = false }: { csrf?: string; canManage?: boolean }) {
  const [items, setItems] = useState<Schemas['Grant'][] | null>(null);
  const [err, setErr] = useState(''); const [before, setBefore] = useState<string | undefined>(); const [next, setNext] = useState<string | null>(null); const [loading, setLoading] = useState(true);
  useEffect(() => {
    let live = true;
    api<Schemas['GrantPage']>('GET', '/api/v1/grants' + qs({ before })).then(p => { if (live) { setItems(p.items); setNext(p.next_cursor); setErr(''); } }).catch(e => { if (live) setErr(errorText(e)); }).finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [before]);
  const refresh = async () => { const p = await api<Schemas['GrantPage']>('GET', '/api/v1/grants' + qs({ before })); setItems(p.items); setNext(p.next_cursor); };
  return <><Button variant="outline" onClick={() => void refresh().catch(e => setErr(errorText(e)))}>Refresh grants</Button>{err && <p role="alert">{err}</p>}{loading ? <p>Loading grants...</p> : <><ul className="mt-2 divide-y rounded-lg border">{items?.map(g => <GrantItem key={g.id} g={g} csrf={csrf} canManage={canManage} refresh={refresh} />)}</ul>{items?.length === 0 && <p>No grants.</p>}<Button disabled={!next} onClick={() => { setLoading(true); setBefore(next ?? undefined); }}>Next page</Button></>}</>;
}
