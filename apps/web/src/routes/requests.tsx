import { ArrowLeft, ArrowRight, BookOpen, Boxes, CheckCircle2, Clock3, Cloud, FilePlus2, FileText, GitBranch, Hourglass, RefreshCw, ShieldAlert, TestTube2 } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router';
import { ApiError, type LeaseRequest, type Schemas } from '@/api/client';
import { useMe, useMeta, useRoles, useSession } from '@/app/session';
import { EksRequestForm } from '@/components/eks/EksRequestForm';
import { GitHubLink } from '@/components/github/GitHubLink';
import { GitHubRequestForm } from '@/components/github/GitHubRequestForm';
import { IamRequestForm } from '@/components/iam/IamRequestForm';
import { RequestDetail } from '@/components/iam/RequestDetail';
import { MockRequestForm } from '@/components/mock/MockRequestForm';
import { Catalog } from '@/components/requests/Catalog';
import { allPages } from '@/components/requests/data';
import { filterRequests, statusGroups, type StatusGroup } from '@/components/requests/filters';
import { requestStats } from '@/components/requests/stats';
import { Alert } from '@/components/ui/alert';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { IdentityLabel } from '@/components/ui/identity-label';
import { CopyId } from '@/components/ui/copy-id';
import { EmptyState } from '@/components/ui/empty-state';
import { Input } from '@/components/ui/input';
import { Field } from '@/components/ui/label';
import { PageHeader } from '@/components/ui/page-header';
import { RelativeTime } from '@/components/ui/relative-time';
import { Select } from '@/components/ui/select';
import { Skeleton, SkeletonRows } from '@/components/ui/skeleton';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { toast } from '@/components/ui/toast';
import { errorText } from '@/lib/errors';
import { formatDuration } from '@/lib/time';
import { cn } from '@/lib/utils';

function RequestAccessButton({ first = false }: { first?: boolean }) {
  return <Button asChild><Link to="/requests/new" className="no-underline"><FilePlus2 aria-hidden />{first ? "Request your first access" : "Request access"}</Link></Button>;
}

function useList<T>(path: string) {
  const { expire } = useSession();
  const [data, setData] = useState<T[] | null>(null);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const retry = () => { setData(null); setError(''); setRevision(r => r + 1); };
  useEffect(() => {
    let live = true;
    allPages<T>(path).then(items => { if (live) setData(items); }).catch(e => {
      if (!live) return;
      if (e instanceof ApiError && e.status === 401) return expire();
      setError(errorText(e));
    });
    return () => { live = false; };
  }, [path, revision, expire]);
  return { data, error, retry };
}

function RequestsTable({ rows }: { rows: LeaseRequest[] }) {
  const me = useMe();
  return <Card className="min-w-0 overflow-hidden"><Table aria-label="Requests"><TableHeader><TableRow><TableHead>Request</TableHead><TableHead>Access</TableHead><TableHead>Requester</TableHead><TableHead>Duration</TableHead><TableHead>Created</TableHead><TableHead>Status</TableHead></TableRow></TableHeader><TableBody>
    {rows.map(r => <TableRow key={r.id}>
      <TableCell><span className="relative inline-flex"><CopyId short value={r.id} label={`request ${r.id}`} className="[&_code]:text-primary" /><Link to={`/requests/${r.id}`} aria-label={r.id} title={`View request ${r.id}`} className="absolute inset-0 right-7 rounded-sm" /></span></TableCell>
      <TableCell><span className="block max-w-64 truncate font-mono text-xs text-muted-foreground" title={r.edge_key}>{r.edge_key}</span></TableCell>
      <TableCell>{r.requester_id && r.requester_id === me.identity_id ? "You" : <IdentityLabel id={r.requester_id} email={r.requester_email} label="requester" />}</TableCell>
      <TableCell className="whitespace-nowrap">{r.duration_seconds ? formatDuration(r.duration_seconds) : 'Set at approval'}</TableCell>
      <TableCell className="whitespace-nowrap text-muted-foreground">{r.created_at ? <RelativeTime value={r.created_at} /> : 'Unavailable'}</TableCell>
      <TableCell><StatusBadge status={r.status} /></TableCell>
    </TableRow>)}
  </TableBody></Table></Card>;
}
function RequestListState({ list, rows, filtered = false }: { list: ReturnType<typeof useList<LeaseRequest>>; rows: LeaseRequest[]; filtered?: boolean }) {
  const roles = useRoles();
  if (list.error) return <Alert tone="danger" role="alert" title="Could not load requests."><p>{list.error}</p><Button variant="outline" size="sm" className="mt-3" onClick={list.retry}>Retry</Button></Alert>;
  if (list.data === null) return <Card className="p-5"><SkeletonRows label="Loading requests..." /></Card>;
  if (!rows.length) return <EmptyState icon={FileText} title={filtered && list.data.length ? 'No matching requests.' : 'No requests.'} description={filtered && list.data.length ? 'Try a different status or search by request ID or access key.' : 'Request temporary access to the resources you need. Track its approval and access state here.'} action={roles.requester && !list.data.length ? <RequestAccessButton first /> : undefined} />;
  return <RequestsTable rows={rows} />;
}

export function DashboardPage() {
  const roles = useRoles();
  const requests = useList<LeaseRequest>('/api/v1/requests');
  const grants = useList<Schemas['Grant']>('/api/v1/grants');
  const [now, setNow] = useState(Date.now);
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 30_000); return () => window.clearInterval(timer); }, []);
  const stats = requestStats(requests.data ?? [], grants.data ?? [], now);
  const tiles = [
    { label: 'Pending approvals', value: stats.pending, icon: Hourglass, tone: 'bg-pending-soft text-pending border-pending-border', ready: requests.data !== null, failed: !!requests.error, hint: 'Visible requests awaiting review' },
    { label: 'Active grants', value: stats.active, icon: CheckCircle2, tone: 'bg-success-soft text-success border-success-border', ready: grants.data !== null, failed: !!grants.error, hint: 'Provider access verified active' },
    { label: 'Expiring soon', value: stats.expiring, icon: Clock3, tone: 'bg-caution-soft text-caution border-caution-border', ready: grants.data !== null, failed: !!grants.error, hint: 'Active access ending within 1 hour' },
    { label: 'Overdue', value: stats.overdue, icon: ShieldAlert, tone: 'bg-danger-soft text-danger border-danger-border', ready: grants.data !== null, failed: !!grants.error, hint: 'Revocation overdue or expired access' },
  ];
  const recent = [...(requests.data ?? [])].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)).slice(0, 5);
  return <div className="min-w-0 space-y-8 animate-in">
    <PageHeader title="Dashboard" description="Temporary access. Clear approvals. Every grant accounted for." actions={roles.requester && <RequestAccessButton />} />
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-label="Access overview">
      {tiles.map(t => <Card key={t.label} className="space-y-4 p-5"><div className="flex items-center justify-between gap-2"><h2 className="text-sm font-medium text-muted-foreground">{t.label}</h2><span className={cn('rounded-lg border p-2', t.tone)}><t.icon aria-hidden className="size-4" /></span></div>{t.ready ? <p className="text-3xl font-semibold tracking-tight tabular-nums">{t.value}</p> : t.failed ? <p className="text-sm text-muted-foreground">Unavailable</p> : <><Skeleton className="h-9 w-16" /><span className="sr-only">Loading {t.label.toLowerCase()}...</span></>}<p className="text-xs text-muted-foreground">{t.hint}</p></Card>)}
    </div>
    {grants.error && <Alert tone="danger" role="alert" title="Could not load grant totals."><p>{grants.error}</p><Button variant="outline" size="sm" className="mt-3" onClick={grants.retry}>Retry grant totals</Button></Alert>}
    <section className="min-w-0 space-y-4" aria-label="Recent requests"><div className="flex items-center justify-between gap-3"><div><h2>Recent requests</h2><p className="mt-1 text-sm text-muted-foreground">The latest activity across your visible requests.</p></div><Button variant="ghost" size="sm" asChild><Link to="/requests">View all<ArrowRight aria-hidden /></Link></Button></div><RequestListState list={requests} rows={recent} /></section>
  </div>;
}
export function MyRequestsPage() {
  const roles = useRoles();
  const list = useList<LeaseRequest>('/api/v1/requests');
  const [group, setGroup] = useState<StatusGroup>('All');
  const [search, setSearch] = useState('');
  const rows = filterRequests(list.data ?? [], group, search);
  return <div className="min-w-0 space-y-6 animate-in"><PageHeader title={roles.requester ? 'My requests' : 'Requests'} description="Follow each request from approval to verified revocation." actions={roles.requester && <RequestAccessButton />} />
    <Card className="flex flex-col gap-4 p-4 sm:flex-row sm:items-end"><Field label="Search requests" className="min-w-0 flex-1">{ids => <Input {...ids} type="search" placeholder="Request ID or access key" value={search} onChange={e => setSearch(e.target.value)} />}</Field><Field label="Status" className="sm:w-40">{ids => <Select {...ids} value={group} onChange={e => setGroup(e.target.value as StatusGroup)}>{statusGroups.map(s => <option key={s}>{s}</option>)}</Select>}</Field><Button variant="outline" onClick={list.retry}><RefreshCw aria-hidden />Refresh requests</Button></Card>
    <RequestListState list={list} rows={rows} filtered />
  </div>;
}

const providers = [
  { key: 'mock', label: 'Mock', icon: TestTube2, description: 'Explore temporary access in a safe test environment.' },
  { key: 'aws', label: 'AWS IAM', icon: Cloud, description: 'Groups, policies and roles for your AWS identity.' },
  { key: 'eks', label: 'Amazon EKS', icon: Boxes, description: 'Scoped Kubernetes access to clusters and namespaces.' },
  { key: 'github', label: 'GitHub', icon: GitBranch, description: 'Repository collaboration and team membership.' },
  { key: 'catalog', label: 'Catalog', icon: BookOpen, description: 'Ready-to-request access curated by your administrators.' },
] as const;
export function NewRequestPage() {
  const me = useMe();
  const roles = useRoles();
  const meta = useMeta();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [githubCallback, setGithubCallback] = useState(params.get('github_link') === 'callback');
  const githubReady = useCallback(() => setGithubCallback(false), []);
  // GitHubLink removes callback parameters after completion; retain the selected provider.
  const [callbackProvider, setCallbackProvider] = useState(params.get('github_link') === 'callback');
  // The server lists what it serves (enabled_providers, catalog_available). A server without those fields (older API) keeps the mode rule for Mock.
  const available = providers.filter(p => {
    if (p.key === 'catalog') return me.catalog_available ?? true;
    if (me.enabled_providers) return me.enabled_providers.includes(p.key);
    return p.key !== 'mock' || meta?.providers_mode === 'mock' || meta?.providers_mode === 'fake';
  });
  const provider = callbackProvider ? 'github' : params.get('provider');
  const selected = available.find(p => p.key === provider);
  const done = (id?: string) => { toast({ title: 'Request submitted', description: 'It needs approval before access is granted.' }); navigate(id ? `/requests/${id}` : '/requests'); };
  return <div className="min-w-0 space-y-6 animate-in"><PageHeader title="Request access" description="Choose the access you need, with the smallest scope for the shortest time." />
    <ol aria-label="Request progress" className="flex items-center gap-3 text-sm"><li className={cn('flex items-center gap-2', !selected ? 'font-medium text-primary' : 'text-muted-foreground')} aria-current={!selected ? 'step' : undefined}><span className="flex size-7 items-center justify-center rounded-full border border-border bg-muted">1</span>Choose provider</li><li aria-hidden className="text-muted-foreground"><ArrowRight className="size-4" /></li><li className={cn('flex items-center gap-2', selected ? 'font-medium text-primary' : 'text-muted-foreground')} aria-current={selected ? 'step' : undefined}><span className="flex size-7 items-center justify-center rounded-full border border-border bg-muted">2</span>Configure access</li></ol>
    {!selected ? <section aria-label="Choose a provider" className="space-y-4"><div><h2>Where do you need access?</h2><p className="mt-1 text-sm text-muted-foreground">Choose a provider or start with a curated catalog entry.</p></div><nav aria-label="Request type" className="grid gap-4 sm:grid-cols-2">{available.map(p => <Link key={p.key} to={`/requests/new?provider=${p.key}`} aria-label={p.label} className="group flex min-w-0 gap-4 rounded-xl border border-border bg-card p-6 text-foreground no-underline shadow-xs transition-colors hover:border-primary hover:bg-accent"><span className="flex size-11 shrink-0 items-center justify-center rounded-lg bg-accent text-accent-foreground"><p.icon aria-hidden className="size-5" /></span><div className="min-w-0 flex-1"><h3>{p.label}</h3><p className="mt-1 text-sm leading-relaxed text-muted-foreground">{p.description}</p></div><ArrowRight aria-hidden className="mt-1 size-4 shrink-0 text-muted-foreground group-hover:text-primary" /></Link>)}</nav></section> : <>
      <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex items-center gap-2"><selected.icon aria-hidden className="size-5 text-primary" /><h2>{selected.label}</h2></div><Button variant="ghost" size="sm" asChild><Link to="/requests/new" onClick={() => setCallbackProvider(false)}><ArrowLeft aria-hidden />Change provider</Link></Button></div>
      <Card className="min-w-0 p-5 sm:p-7">
        {provider === 'mock' && <MockRequestForm csrf={me.csrf_token} onDone={done} />}
        {provider === 'aws' && <IamRequestForm me={me} onDone={done} />}
        {provider === 'eks' && <EksRequestForm csrf={me.csrf_token} onDone={done} />}
        {provider === 'github' && <div className="space-y-5"><GitHubLink csrf={me.csrf_token} onReady={githubReady} />{!githubCallback && <GitHubRequestForm csrf={me.csrf_token} onDone={done} />}</div>}
        {provider === 'catalog' && <Catalog csrf={me.csrf_token} admin={roles.admin} readOnly={false} onDone={done} />}
      </Card>
    </>}
  </div>;
}
// Auditors browse the curated catalog read-only (the catalog API allows their reads; requesters use Request access).
export function CatalogPage() {
  const me = useMe();
  return <div className="min-w-0 space-y-6"><PageHeader title="Catalog" description="Curated access your administrators have made requestable. Read-only." /><Card className="min-w-0 p-5 sm:p-7"><Catalog csrf={me.csrf_token} admin={false} readOnly /></Card></div>;
}
export function RequestDetailPage() {
  const { id = '' } = useParams();
  const me = useMe();
  const roles = useRoles();
  const navigate = useNavigate();
  return <div className="min-w-0 space-y-5"><nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm text-muted-foreground"><Link to="/requests" className="inline-flex items-center gap-1 hover:underline"><ArrowLeft aria-hidden className="size-4" />My requests</Link><span aria-hidden>/</span><span aria-current="page">Request detail</span></nav><PageHeader title="Request detail" description="Review the requested scope, approval decision and access state." /><RequestDetail key={id} id={id} csrf={me.csrf_token} canApprove={roles.approver} canSelfApprove={roles.selfApprover} canCancel={roles.admin} viewerId={roles.auditor ? undefined : me.identity_id} showAudit={roles.admin || roles.auditor} onBack={() => navigate('/requests')} /></div>;
}
