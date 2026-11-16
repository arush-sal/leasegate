import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { cn } from "@/lib/utils";
import { toast } from "./toast";

// Monospace identifier (request/grant id, ARN, edge key) with a copy button. `short` truncates long ids visually;
// the full value stays in the title and is what gets copied.
export function CopyId({ value, label = "ID", short = false, className }: { value: string; label?: string; short?: boolean; className?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
      toast({ title: `${label} copied`, duration: 2000 });
    } catch {
      toast({ title: "Copy failed", description: "Select the text and copy it manually.", tone: "danger" });
    }
  };
  return (
    <span className={cn("inline-flex max-w-full min-w-0 items-center gap-1 align-middle", className)}>
      <code title={value} className={cn("min-w-0 font-mono text-[0.8125rem]", short ? "truncate" : "break-all")}>{short && value.length > 12 ? `${value.slice(0, 8)}...` : value}</code>
      <button type="button" onClick={() => void copy()} aria-label={`Copy ${label}`} className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-muted-strong hover:text-foreground">
        {copied ? <Check aria-hidden className="size-3.5 text-success" /> : <Copy aria-hidden className="size-3.5" />}
      </button>
    </span>
  );
}
