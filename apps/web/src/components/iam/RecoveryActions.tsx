import { useState } from "react";
import { api, type Schemas } from "@/api/client";
import { ReasonDialog } from "@/components/admin/ReasonDialog";
import { Button } from "@/components/ui/button";
import { toast } from "@/components/ui/toast";

const forceStates = new Set(["PROVISIONING", "INVITED", "VERIFYING", "ACTIVE", "EXPIRED", "REVOKING", "VERIFY_REVOKE", "REVOKE_OVERDUE"]);

const actions = {
  force: {
    label: "Force revoke",
    path: "force-revoke",
    queued: "Force revoke queued. The worker's result will appear on this grant.",
    description: "Skips stale eligibility evidence and a protect tag added after apply (both recorded in the audit trail). Only removes an edge LeaseGate can prove it created.",
  },
  retry: {
    label: "Retry revoke",
    path: "retry-revoke",
    queued: "Revoke retry queued.",
    description: "Clears the hold and queues the revocation again with the normal guard checks.",
  },
};

// Admin recovery for a grant: force revoke, and retry of a held or overdue revocation.
export function RecoveryActions({ g, csrf, refresh }: { g: Schemas["Grant"]; csrf: string; refresh: () => Promise<void> }) {
  const [open, setOpen] = useState<keyof typeof actions | null>(null);
  const shown = [
    ...(forceStates.has(g.state) ? (["force"] as const) : []),
    ...(g.revoke_held === true || g.state === "REVOKE_OVERDUE" ? (["retry"] as const) : []),
  ];
  const run = async (kind: keyof typeof actions, reason: string) => {
    const a = actions[kind];
    const r = await api<Schemas["Accepted"]>("POST", `/api/v1/admin/grants/${g.id}/${a.path}`, { csrf, body: { reason } satisfies Schemas["AdminReason"] });
    toast({ title: r.outcome === "already_queued" ? "A revoke is already queued or running for this grant." : a.queued, tone: r.outcome === "already_queued" ? "info" : "success" });
    await refresh();
  };
  // The dialogs stay mounted when the state moves on, so an open one is not torn down by polling.
  return (
    <>
      {shown.length > 0 && (
        <div className="flex flex-wrap gap-2 border-t border-border pt-4">
          {shown.map((kind) => <Button key={kind} variant="outline" className="text-danger" onClick={() => setOpen(kind)}>{actions[kind].label}</Button>)}
        </div>
      )}
      {(["force", "retry"] as const).map((kind) => (
        <ReasonDialog key={kind} open={open === kind} title={actions[kind].label} description={actions[kind].description} confirmLabel={`Confirm ${actions[kind].label.toLowerCase()}`} onConfirm={(reason) => run(kind, reason)} onClose={() => setOpen(null)} />
      ))}
    </>
  );
}
