// TODO(cp2 group C): owns this file. Approvals inbox (/approvals) and approval detail (/approvals/:id: diff-style
// change preview, warnings, acknowledgment, approve/reject, event timeline). Temporary cp2-foundation wrapper.
import { useNavigate, useParams } from "react-router";
import { useMe, useRoles } from "@/app/session";
import { RequestDetail } from "@/components/iam/RequestDetail";
import { Approvals } from "@/components/portal/Portal";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

export function ApprovalsPage() {
  const me = useMe();
  const navigate = useNavigate();
  return (
    <>
      <PageHeader title="Approvals" description="Requests waiting for an approver's decision." />
      <Card className="p-5 sm:p-6">
        <Approvals csrf={me.csrf_token} onOpen={(id) => navigate(`/approvals/${id}`)} />
      </Card>
    </>
  );
}

export function ApprovalDetailPage() {
  const { id = "" } = useParams();
  const me = useMe();
  const roles = useRoles();
  const navigate = useNavigate();
  return (
    <Card className="p-5 sm:p-6">
      <RequestDetail key={id} id={id} csrf={me.csrf_token} canApprove canSelfApprove={roles.selfApprover} canCancel={roles.admin} viewerId={me.identity_id} onBack={() => navigate("/approvals")} />
    </Card>
  );
}
