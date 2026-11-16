import { Notifications } from "@/components/notifications/Notifications";
import { PageHeader } from "@/components/ui/page-header";

export function NotificationsPage() {
  return (
    <>
      <PageHeader title="Notifications" description="Delivery status of messages LeaseGate sent about your requests and grants." />
      <Notifications />
    </>
  );
}
