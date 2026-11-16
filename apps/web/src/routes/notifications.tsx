// TODO(cp2 group D): owns this file. Notifications (/notifications). Temporary cp2-foundation wrapper.
import { Notifications } from "@/components/portal/Portal";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

export function NotificationsPage() {
  return (
    <>
      <PageHeader title="Notifications" description="Delivery status of messages LeaseGate sent about your requests and grants." />
      <Card className="p-5 sm:p-6"><Notifications /></Card>
    </>
  );
}
