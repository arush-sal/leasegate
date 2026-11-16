// TODO(cp2 group B): owns this file. Dashboard (/), My requests (/requests), Request access wizard (/requests/new
// wrapping the mock/IAM/EKS/GitHub/catalog forms) and request detail (/requests/:id). Everything below is the
// temporary cp2-foundation wrapper around the pre-cp2 screens; replace freely, keep the route paths.
import { FilePlus2, FileText, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, useNavigate, useParams, useSearchParams } from "react-router";
import { listRequests, type LeaseRequest } from "@/api/client";
import { useMe, useMeta, useRoles, useSession } from "@/app/session";
import { EksRequestForm } from "@/components/eks/EksRequestForm";
import { GitHubLink } from "@/components/github/GitHubLink";
import { GitHubRequestForm } from "@/components/github/GitHubRequestForm";
import { IamRequestForm } from "@/components/iam/IamRequestForm";
import { RequestDetail } from "@/components/iam/RequestDetail";
import { MockRequestForm } from "@/components/mock/MockRequestForm";
import { Catalog } from "@/components/portal/Portal";
import { Alert } from "@/components/ui/alert";
import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { RelativeTime } from "@/components/ui/relative-time";
import { SkeletonRows } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { toast } from "@/components/ui/toast";
import { formatDuration } from "@/lib/time";
import { cn } from "@/lib/utils";

function RequestAccessButton() {
  return (
    <Button asChild>
      <Link to="/requests/new" className="no-underline">
        <FilePlus2 aria-hidden />
        Request access
      </Link>
    </Button>
  );
}

function RequestsTable() {
  const { expire } = useSession();
  // null = still loading, so "No requests." is never shown before the list arrives.
  const [requests, setRequests] = useState<LeaseRequest[] | null>(null);
  const [error, setError] = useState(false);
  const fetchInto = useCallback((live: () => boolean) =>
    listRequests().then(
      (items) => {
        if (!live()) return;
        if (items === null) return expire(); // session expired
        setError(false);
        setRequests(items);
      },
      () => live() && setError(true),
    ), [expire]);
  const load = () => void fetchInto(() => true);
  useEffect(() => {
    let live = true;
    void fetchInto(() => live);
    return () => { live = false; };
  }, [fetchInto]);
  return (
    <section aria-label="Requests" className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h2>Requests</h2>
        <Button variant="outline" size="sm" onClick={load}>
          <RefreshCw aria-hidden />
          Refresh requests
        </Button>
      </div>
      {error ? (
        <Alert tone="danger" role="alert" title="Could not load requests.">
          <Button variant="outline" size="sm" className="mt-2" onClick={load}>Retry</Button>
        </Alert>
      ) : requests === null ? (
        <Card className="p-5"><SkeletonRows label="Loading requests..." /></Card>
      ) : requests.length === 0 ? (
        <EmptyState icon={FileText} title="No requests." description="Requests you submit appear here with their approval and grant state." />
      ) : (
        <Card className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Request</TableHead>
                <TableHead>Access</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {requests.map((r) => (
                <TableRow key={r.id}>
                  <TableCell><Link to={`/requests/${r.id}`} className="font-mono text-[0.8125rem] font-medium">{r.id}</Link></TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">{r.edge_key}</TableCell>
                  <TableCell>{r.duration_seconds ? formatDuration(r.duration_seconds) : ""}</TableCell>
                  <TableCell className="text-muted-foreground"><RelativeTime value={r.created_at} /></TableCell>
                  <TableCell><StatusBadge status={r.status} /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </section>
  );
}

export function DashboardPage() {
  const me = useMe();
  const roles = useRoles();
  return (
    <>
      <PageHeader title="Dashboard" description={`Signed in as ${me.email}`} actions={roles.requester && <RequestAccessButton />} />
      <RequestsTable />
    </>
  );
}

export function MyRequestsPage() {
  const roles = useRoles();
  return (
    <>
      <PageHeader title={roles.requester ? "My requests" : "Requests"} actions={roles.requester && <RequestAccessButton />} />
      <RequestsTable />
    </>
  );
}

type Provider = "mock" | "aws" | "eks" | "github" | "catalog";
export function NewRequestPage() {
  const me = useMe();
  const roles = useRoles();
  const meta = useMeta();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const callback = params.get("github_link") === "callback";
  const [githubCallback, setGithubCallback] = useState(callback);
  const githubReady = useCallback(() => setGithubCallback(false), []);
  const providers: [Provider, string][] = [...(meta?.providers_mode === "mock" ? [["mock", "Mock"] as [Provider, string]] : []), ["aws", "AWS IAM"], ["eks", "Amazon EKS"], ["github", "GitHub"], ["catalog", "Catalog"]];
  const provider = (callback ? "github" : params.get("provider")) ?? providers[0][0];
  const done = (id?: string) => {
    toast({ title: "Request submitted", description: "It needs approval before access is granted." });
    navigate(id ? `/requests/${id}` : "/requests");
  };
  return (
    <>
      <PageHeader title="Request access" description="Choose a provider, the access you need and for how long." />
      <nav aria-label="Request type" className="inline-flex flex-wrap gap-1 rounded-lg bg-muted-strong p-1">
        {providers.map(([key, label]) => (
          <NavLink key={key} to={`/requests/new?provider=${key}`} aria-current={provider === key ? "page" : undefined} className={cn("rounded-md px-3 py-1.5 text-sm font-medium text-muted-foreground no-underline hover:text-foreground", provider === key && "bg-card text-foreground shadow-sm")}>
            {label}
          </NavLink>
        ))}
      </nav>
      <Card className="p-5 sm:p-6">
        {provider === "mock" && <MockRequestForm csrf={me.csrf_token} onDone={done} />}
        {provider === "aws" && <IamRequestForm me={me} onDone={() => done()} />}
        {provider === "eks" && <EksRequestForm csrf={me.csrf_token} onDone={() => done()} />}
        {provider === "github" && (
          <>
            <GitHubLink csrf={me.csrf_token} onReady={githubReady} />
            {!githubCallback && <GitHubRequestForm csrf={me.csrf_token} onDone={() => done()} />}
          </>
        )}
        {provider === "catalog" && <Catalog csrf={me.csrf_token} admin={roles.admin} readOnly={false} />}
      </Card>
    </>
  );
}

export function RequestDetailPage() {
  const { id = "" } = useParams();
  const me = useMe();
  const roles = useRoles();
  const navigate = useNavigate();
  return (
    <Card className="p-5 sm:p-6">
      <RequestDetail key={id} id={id} csrf={me.csrf_token} canApprove={roles.approver} canSelfApprove={roles.selfApprover} canCancel={roles.admin} viewerId={roles.auditor ? undefined : me.identity_id} onBack={() => navigate("/requests")} />
    </Card>
  );
}
