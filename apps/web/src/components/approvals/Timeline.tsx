import { useEffect, useState } from "react";
import { api, qs, type Schemas } from "@/api/client";
import { RelativeTime } from "@/components/ui/relative-time";
import { cn } from "@/lib/utils";
import { auditSteps, type Step } from "./events";

const dot = {
  done: "border-success bg-success",
  current: "border-primary bg-primary ring-4 ring-ring/25",
  upcoming: "border-input bg-card",
  problem: "border-danger bg-danger",
  skipped: "border-dashed border-muted-foreground bg-card",
};
const spoken = { done: "completed", current: "in progress", upcoming: "not yet", problem: "stopped", skipped: "skipped" };

// Vertical by default; "horizontal" lays the steps out as a stepper from the sm breakpoint (stacked on phones).
export function Timeline({ steps, label, horizontal = false }: { steps: Step[]; label: string; horizontal?: boolean }) {
  return (
    <ol aria-label={label} className={cn("text-sm", horizontal && "sm:grid sm:grid-flow-col sm:auto-cols-fr")}>
      {steps.map((s, i) => (
        <li key={s.key} className={cn("relative flex gap-3 pb-4 last:pb-0", horizontal && "sm:flex-col sm:gap-2 sm:pr-3 sm:pb-0")}>
          {i < steps.length - 1 && (
            <span aria-hidden className={cn("absolute top-4 bottom-0 left-[5px] w-px", s.state === "done" ? "bg-success" : "bg-border", horizontal && "sm:top-[5px] sm:right-0 sm:bottom-auto sm:left-4 sm:h-px sm:w-auto")} />
          )}
          <span aria-hidden className={cn("relative mt-1 size-3 shrink-0 rounded-full border-2", horizontal && "sm:mt-0", dot[s.state])} />
          <div className="min-w-0 space-y-0.5">
            <p className={cn("leading-snug font-medium", (s.state === "upcoming" || s.state === "skipped") && "text-muted-foreground", s.state === "problem" && "text-danger")}>
              {s.label}
              <span className="sr-only"> ({spoken[s.state]})</span>
            </p>
            {s.at && <p className="text-xs text-muted-foreground"><RelativeTime value={s.at} /></p>}
            {s.detail && <p className="text-xs break-words text-muted-foreground">{s.detail}</p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

// Audit trail for one entity (admins and auditors only; the server refuses everyone else, so only ask when allowed).
export function useAuditSteps(entityType: string, id: string, enabled: boolean, reloadKey: unknown = 0) {
  const [steps, setSteps] = useState<Step[] | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    api<Schemas["AuditPage"]>("GET", "/api/v1/audit" + qs({ entity_type: entityType, entity_id: id }))
      .then((p) => live && setSteps(auditSteps(p.items)), () => live && setSteps(null));
    return () => { live = false; };
  }, [entityType, id, enabled, reloadKey]);
  return enabled ? steps : null;
}
