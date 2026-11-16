import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";

const tones = {
  danger: ["border-danger-border bg-danger-soft text-danger", XCircle],
  pending: ["border-pending-border bg-pending-soft text-pending", AlertTriangle],
  success: ["border-success-border bg-success-soft text-success", CheckCircle2],
  info: ["border-info-border bg-info-soft text-info", Info],
} as const;

// Inline banner. Pass role="alert" for errors that must be announced, role="status" for confirmations.
export function Alert({ tone = "info", title, children, className, ...props }: React.ComponentProps<"div"> & { tone?: keyof typeof tones; title?: React.ReactNode }) {
  const [cls, Icon] = tones[tone];
  return (
    <div className={cn("flex gap-3 rounded-lg border px-3.5 py-3 text-sm leading-relaxed", cls, className)} {...props}>
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 space-y-0.5">
        {title && <p className="font-semibold">{title}</p>}
        <div>{children}</div>
      </div>
    </div>
  );
}
