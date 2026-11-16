import { X } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";
import { Button } from "./button";

// Native <dialog> (showModal): focus trap, Escape, top layer and inert background without injected styles (CSP).
// side="left" renders a full-height sheet (mobile navigation).
export function Dialog({ open, onOpenChange, title, description, children, footer, side, className }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  children?: React.ReactNode;
  footer?: React.ReactNode;
  side?: "left";
  className?: string;
}) {
  const ref = React.useRef<HTMLDialogElement>(null);
  const id = React.useId();
  React.useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal?.();
    if (!open && d.open) d.close?.();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={`${id}-title`}
      aria-describedby={description ? `${id}-desc` : undefined}
      onClose={() => onOpenChange(false)}
      onClick={(e) => e.target === ref.current && onOpenChange(false)}
      className={cn(
        "border border-border bg-popover p-0 text-popover-foreground shadow-lg open:animate-in",
        side === "left" ? "m-0 h-dvh max-h-dvh w-72 max-w-[85vw]" : "m-auto w-[min(32rem,calc(100vw-2rem))] rounded-xl",
        className,
      )}
    >
      {open && (
        <div className={cn("flex flex-col gap-4 p-5", side === "left" && "h-full")}>
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 id={`${id}-title`} className="text-base font-semibold">{title}</h2>
              {description && <p id={`${id}-desc`} className="text-sm text-muted-foreground">{description}</p>}
            </div>
            <Button variant="ghost" size="icon-sm" aria-label="Close" onClick={() => onOpenChange(false)}>
              <X />
            </Button>
          </div>
          <div className={cn(side === "left" && "min-h-0 flex-1")}>{children}</div>
          {footer && <div className="flex justify-end gap-2">{footer}</div>}
        </div>
      )}
    </dialog>
  );
}
