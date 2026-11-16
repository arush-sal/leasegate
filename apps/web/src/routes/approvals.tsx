// Group C: approvals inbox (/approvals) and approval detail (/approvals/:id).
import { ChevronRight } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router";
import { useMe, useRoles } from "@/app/session";
import { Approvals } from "@/components/approvals/Approvals";
import { RequestDetail } from "@/components/iam/RequestDetail";
import { PageHeader } from "@/components/ui/page-header";

export function ApprovalsPage() {
  return (
    <>
      <PageHeader title="Approvals" description="Requests waiting for an approver's decision. Review the exact change before you approve." />
      <Approvals />
    </>
  );
}

export function ApprovalDetailPage() {
  const { id = "" } = useParams();
  const me = useMe();
  const roles = useRoles();
  const navigate = useNavigate();
  return (
    <>
      <PageHeader
        title="Review request"
        eyebrow={<span className="inline-flex items-center gap-1"><Link to="/approvals">All approvals</Link><ChevronRight aria-hidden className="size-3" />Review</span>}
      />
      <RequestDetail key={id} id={id} csrf={me.csrf_token} canApprove canSelfApprove={roles.selfApprover} canCancel={roles.admin} viewerId={me.identity_id} showAudit={roles.admin} onBack={() => navigate("/approvals")} />
    </>
  );
}
