import { Audit } from "@/components/audit/Audit";
import { PageHeader } from "@/components/ui/page-header";

export function AuditPage() {
  return (
    <>
      <PageHeader title="Audit" description="Every decision and state change, newest first." />
      <Audit />
    </>
  );
}
