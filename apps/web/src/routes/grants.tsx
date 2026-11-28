// Group C: grants list (/grants) and grant detail (/grants/:id).
import { ChevronRight, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { api, type Schemas } from "@/api/client";
import { useMe, useRoles } from "@/app/session";
import { grantPending } from "@/components/approvals/events";
import { Timeline, useAuditSteps } from "@/components/approvals/Timeline";
import { GrantItem, Grants } from "@/components/iam/Grants";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { SkeletonRows } from "@/components/ui/skeleton";
import { errorText } from "@/lib/errors";

export function GrantsPage() {
  const me = useMe();
  const roles = useRoles();
  return (
    <>
      <PageHeader title="Grants" description="Access that was approved, with its verified state and expiry." />
      <Grants csrf={me.csrf_token} canManage={!roles.auditor} admin={roles.admin} />
    </>
  );
}

export function GrantDetailPage() {
  const { id = "" } = useParams();
  const me = useMe();
  const roles = useRoles();
  const [grant, setGrant] = useState<Schemas["Grant"] | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Schemas["Grant"]>("GET", `/api/v1/grants/${id}`).then(setGrant, (e) => setErr(errorText(e))), [id]);
  useEffect(() => void load(), [load]);
  // Poll while the worker is still moving the grant (e.g. after surrender) so verified revocation shows up unprompted.
  const pending = !!grant && grantPending(grant.state);
  useEffect(() => {
    if (!pending) return;
    const t = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(t);
  }, [pending, load]);
  // The audit trail reloads whenever the grant changes.
  const audit = useAuditSteps("grant", id, (roles.admin || roles.auditor) && !!grant, grant?.updated_at ?? grant?.state);
  return (
    <>
      <PageHeader title="Grant" actions={<Button variant="outline" size="sm" onClick={() => { setErr(""); void load(); }}><RefreshCw aria-hidden />Refresh grant</Button>} eyebrow={<span className="inline-flex items-center gap-1"><Link to="/grants">All grants</Link><ChevronRight aria-hidden className="size-3" />Detail</span>} />
      {err ? <Alert tone="danger" role="alert" title="Could not load this grant.">{err}</Alert> : !grant ? <Card className="p-5"><SkeletonRows rows={4} label="Loading grant..." /></Card> : (
        <div className="space-y-5">
          <ul><GrantItem g={grant} csrf={me.csrf_token} canManage={!roles.auditor} admin={roles.admin} refresh={async () => { await load(); }} detail /></ul>
          {!!audit?.length && (
            <Card>
              <CardHeader><CardTitle>Audit trail</CardTitle><CardDescription>Every recorded change to this grant, oldest first.</CardDescription></CardHeader>
              <CardContent><Timeline steps={audit} label="Audit trail" /></CardContent>
            </Card>
          )}
        </div>
      )}
    </>
  );
}
