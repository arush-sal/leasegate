import { Boxes, Cloud, FlaskConical, GitBranch, KeyRound } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

// Diff-style preview of what approval will change: "+" adds access, "!" flags a risk, " " is context.
export type DiffLine = { sign: "+" | "!" | " "; text: ReactNode; key?: string };

const tone = { "+": "bg-success-soft text-success", "!": "bg-pending-soft text-pending", " ": "text-muted-foreground" };
const spoken = { "+": "Adds: ", "!": "Warning: ", " ": "" };

export function ChangePreview({ lines, title = "Change preview", meta }: { lines: DiffLine[]; title?: string; meta?: ReactNode }) {
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-muted">
      <div className="flex items-center justify-between gap-3 border-b border-border px-3 py-2 text-xs font-medium text-muted-foreground">
        <span>{title}</span>
        {meta}
      </div>
      <ul className="overflow-x-auto py-1.5 font-mono text-xs leading-6">
        {lines.map((l, i) => (
          <li key={l.key ?? i} className={cn("flex gap-3 px-3", tone[l.sign])}>
            <span aria-hidden className="w-2.5 shrink-0 select-none font-semibold">{l.sign}</span>
            <span className="min-w-0 break-all">
              {spoken[l.sign] && <span className="sr-only">{spoken[l.sign]}</span>}
              {l.text}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const providers: Record<string, [string, typeof Cloud]> = { aws: ["AWS IAM", Cloud], eks: ["Amazon EKS", Boxes], github: ["GitHub", GitBranch], mock: ["Mock", FlaskConical] };

// Provider chip: icon tile + name.
export const providerName = (provider: string) => providers[provider]?.[0] ?? (provider || "Access");
export function ProviderIcon({ provider, className }: { provider: string; className?: string }) {
  const Icon = providers[provider]?.[1] ?? KeyRound;
  return (
    <span aria-hidden className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg bg-accent text-accent-foreground", className)}>
      <Icon className="size-4" />
    </span>
  );
}
export function ProviderLabel({ provider, className }: { provider: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2", className)}>
      <ProviderIcon provider={provider} className="size-7 rounded-md" />
      <span>{providerName(provider)}</span>
    </span>
  );
}
