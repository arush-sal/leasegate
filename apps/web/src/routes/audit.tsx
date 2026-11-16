// TODO(cp2 group D): owns this file. Audit (/audit: table, filters, export). Temporary cp2-foundation wrapper.
import { Audit } from "@/components/portal/Portal";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

export function AuditPage() {
  return (
    <>
      <PageHeader title="Audit" description="Every decision and state change, newest first." />
      <Card className="p-5 sm:p-6"><Audit /></Card>
    </>
  );
}
