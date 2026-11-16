// TODO(cp2 group C): owns this file. Grants list (/grants) and grant detail (/grants/:id: state timeline,
// surrender, extend, residual exposure). Temporary cp2-foundation wrapper.
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router";
import { api, type Schemas } from "@/api/client";
import { useMe, useRoles } from "@/app/session";
import { GrantItem, Grants } from "@/components/iam/Grants";
import { Alert } from "@/components/ui/alert";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { SkeletonRows } from "@/components/ui/skeleton";
import { errorText } from "@/lib/errors";

export function GrantsPage() {
  const me = useMe();
  const roles = useRoles();
  return (
    <>
      <PageHeader title="Grants" description="Access that was approved, with its verified state and expiry." />
      <Card className="space-y-3 p-5 sm:p-6">
        <Grants csrf={me.csrf_token} canManage={!roles.auditor} />
      </Card>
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
  return (
    <>
      <PageHeader title="Grant" eyebrow={<Link to="/grants">Grants</Link>} />
      <Card className="p-5 sm:p-6">
        {err ? <Alert tone="danger" role="alert">{err}</Alert> : !grant ? <SkeletonRows rows={3} label="Loading grant..." /> : <ul><GrantItem g={grant} csrf={me.csrf_token} canManage={!roles.auditor} refresh={async () => { await load(); }} /></ul>}
      </Card>
    </>
  );
}
