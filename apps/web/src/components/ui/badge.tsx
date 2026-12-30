import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { badgeHelp } from "@/lib/badges";
import { statusLabel, statusTone } from "@/lib/status";
import { cn } from "@/lib/utils";
import { Tooltip } from "./tooltip";

const badgeVariants = cva("inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium", {
  variants: {
    tone: {
      pending: "border-pending-border bg-pending-soft text-pending",
      success: "border-success-border bg-success-soft text-success",
      caution: "border-caution-border bg-caution-soft text-caution",
      danger: "border-danger-border bg-danger-soft text-danger",
      info: "border-info-border bg-info-soft text-info",
      neutral: "border-neutral-border bg-neutral-soft text-neutral",
      primary: "border-transparent bg-primary text-primary-foreground",
    },
  },
  defaultVariants: { tone: "neutral" },
});

// `term` names a lib/badges entry; known terms make the badge focusable with a plain-language tooltip.
export function Badge({ className, tone, term, ...props }: React.ComponentProps<"span"> & VariantProps<typeof badgeVariants> & { term?: string }) {
  const help = term ? badgeHelp[term] : undefined;
  const badge = <span className={cn(badgeVariants({ tone }), help && "cursor-help", className)} tabIndex={help ? 0 : undefined} {...props} />;
  return help ? <Tooltip content={help}>{badge}</Tooltip> : badge;
}

// Request or grant state as a coloured badge with the honest FLOW-005 label.
export function StatusBadge({ status, className }: { status: string; className?: string }) {
  return (
    <Badge tone={statusTone(status)} term={`status.${status}`} className={className}>
      <span aria-hidden className="size-1.5 rounded-full bg-current" />
      {statusLabel(status)}
    </Badge>
  );
}
