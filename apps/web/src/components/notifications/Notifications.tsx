import { Bell } from 'lucide-react';
import { Link } from 'react-router';
import type { Schemas } from '@/api/client';
import { usePage, PageState, Pager } from '../common/paged';
import { Card } from '../ui/card';
import { Badge } from '../ui/badge';
import { CopyId } from '../ui/copy-id';
import { EmptyState } from '../ui/empty-state';
import { RelativeTime } from '../ui/relative-time';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../ui/table';
export function Notifications() {
  const p = usePage<Schemas['Notification']>('/api/v1/notifications');
  return <section aria-label="Notifications" className="min-w-0 space-y-4"><Card className="overflow-hidden"><PageState {...p} label="Loading notifications...">{p.page?.items.length === 0 ? <div className="p-5"><EmptyState icon={Bell} title="No notifications." /></div> : <Table><TableHeader><TableRow>{['Topic', 'State', 'Status', 'Created', 'Related'].map(h => <TableHead key={h}>{h}</TableHead>)}</TableRow></TableHeader><TableBody>{p.page?.items.map(n => <TableRow key={n.id}>
    <TableCell className="capitalize">{n.topic.replaceAll(/[._-]/g, ' ')}</TableCell>
    <TableCell><Badge term={`notification.${n.state}`} tone={n.state === 'DELIVERED' ? 'success' : ['FAILED', 'ERROR'].includes(n.state) ? 'danger' : n.state === 'PENDING' ? 'pending' : 'neutral'}>{n.state}</Badge></TableCell>
    <TableCell className="text-muted-foreground">{n.status}</TableCell><TableCell><RelativeTime value={n.created_at} /></TableCell>
    <TableCell><div className="space-y-2">{n.request_id && <div className="flex items-center gap-1"><Link className="text-primary" to={`/requests/${n.request_id}`}>Request {n.request_id}</Link><CopyId value={n.request_id} short label="request ID" /></div>}{n.grant_id && <div className="flex items-center gap-1"><Link className="text-primary" to={`/grants/${n.grant_id}`}>Grant {n.grant_id}</Link><CopyId value={n.grant_id} short label="grant ID" /></div>}</div></TableCell>
  </TableRow>)}</TableBody></Table>}</PageState></Card><Pager {...p} /></section>;
}
