import { ShieldCheck } from 'lucide-react';
import type { Schemas } from '@/api/client';
import { PageState, Pager, usePage } from '../common/paged';
import { Badge } from '../ui/badge';
import { CopyId } from '../ui/copy-id';
import { EmptyState } from '../ui/empty-state';
import { RelativeTime } from '../ui/relative-time';
export function ProtectedResources() {
  const p = usePage<Schemas['ProtectedResource']>('/api/v1/admin/protected-resources');
  return <section aria-label="Protected resources" className="space-y-4"><PageState {...p} label="Loading protected resources...">
    {p.page?.items.length === 0 ? <EmptyState icon={ShieldCheck} title="No protected resources." /> : <ul className="divide-y divide-border">{p.page?.items.map(r => <li key={r.resource_id} className="space-y-3 py-4 first:pt-0">
      <CopyId value={r.key} label="resource key" />
      <div className="flex flex-wrap gap-2"><Badge term={`source.${r.source}`}>Source: {r.source}</Badge><Badge term={`tag_protected.${r.tag_protected}`} tone={r.tag_protected ? 'info' : 'neutral'}>tag protected: {String(r.tag_protected)}</Badge><Badge term={r.stale ? 'evidence.stale' : 'evidence.current'} tone={r.stale ? 'pending' : 'success'}>{r.stale ? 'stale - writes refused' : 'current evidence'}</Badge></div>
      <p className="text-sm text-muted-foreground">Observed: <RelativeTime value={r.observed_at} /></p>
      <div className="text-sm">Evidence: <CopyId value={r.evidence_digest} short label="evidence digest" /></div>
      <p className="text-sm text-muted-foreground">Selection: {r.admin_selection ?? 'none'}{r.selection_reason && ` - ${r.selection_reason}`}</p>
    </li>)}</ul>}
  </PageState><Pager {...p} /></section>;
}
