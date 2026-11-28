import { useState } from 'react';
import { Download, ScrollText } from 'lucide-react';
import type { Schemas } from '@/api/client';
import { usePage, PageState, Pager } from '../common/paged';
import { Card } from '../ui/card';
import { Button } from '../ui/button';
import { Field } from '../ui/label';
import { Input } from '../ui/input';
import { IdentityLabel } from '../ui/identity-label';
import { Badge } from '../ui/badge';
import { RelativeTime } from '../ui/relative-time';
import { EmptyState } from '../ui/empty-state';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../ui/table';
import { toCsv, toJson } from './export';

export function Audit() {
  const p = usePage<Schemas['AuditEvent']>('/api/v1/audit');
  const [actor, setActor] = useState(''); const [action, setAction] = useState('');
  const [since, setSince] = useState(''); const [until, setUntil] = useState('');
  const rows = p.page?.items.filter(e => (!actor || e.actor_id === actor) && (!action || e.action.includes(action)) && (!since || Date.parse(e.occurred_at) >= Date.parse(since)) && (!until || Date.parse(e.occurred_at) <= Date.parse(until))) ?? [];
  const download = (format: 'csv' | 'json') => {
    const blob = new Blob([format === 'csv' ? toCsv(rows) : toJson(rows)], { type: format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url; anchor.download = `audit.${format}`;
    document.body.append(anchor);
    try { anchor.click(); } finally { anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 0); }
  };
  return <section aria-label="Audit" className="min-w-0 space-y-4">
    <Card className="space-y-4 p-5">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">{([['Actor ID', actor, setActor, 'text'], ['Action', action, setAction, 'text'], ['Since', since, setSince, 'datetime-local'], ['Until', until, setUntil, 'datetime-local']] as const).map(([label, value, change, type]) => <Field key={label} label={label}>{ids => <Input {...ids} type={type} value={value} onChange={e => change(e.target.value)} />}</Field>)}</div>
      <p className="text-xs text-muted-foreground">Filters apply to the current page. Use Next page to search older events. Dates use your local time.</p>
    </Card>
    <div className="flex flex-wrap justify-end gap-2">{(['csv', 'json'] as const).map(format => <Button key={format} variant="outline" disabled={p.loading || !p.page} onClick={() => download(format)}><Download aria-hidden />Export {format.toUpperCase()}</Button>)}</div>
    <Card className="overflow-hidden"><PageState {...p} label="Loading audit events...">{rows.length ? <Table><TableHeader><TableRow>{['When', 'Actor', 'Action', 'Reason'].map(h => <TableHead key={h}>{h}</TableHead>)}</TableRow></TableHeader><TableBody>{rows.map(e => <TableRow key={e.id}>
      <TableCell><RelativeTime value={e.occurred_at} /></TableCell><TableCell><IdentityLabel id={e.actor_id} email={e.actor_email} label="actor" /></TableCell><TableCell><Badge>{e.action}</Badge></TableCell><TableCell className="max-w-64 truncate text-muted-foreground" title={e.reason ?? ''}>{e.reason}</TableCell>
    </TableRow>)}</TableBody></Table> : <div className="p-5"><EmptyState icon={ScrollText} title="No matching events on this page." /></div>}</PageState></Card>
    <Pager {...p} />
  </section>;
}
