import { ShieldCheck } from "lucide-react";
import type { Schemas } from "@/api/client";
import { ChangePreview, type DiffLine } from "@/components/approvals/ChangePreview";
import { Badge } from "@/components/ui/badge";
import { formatDuration } from "@/lib/time";
import { ResidualNote } from "./ResidualNote";

export const reviewCard = "space-y-4 rounded-xl border border-border bg-card p-5 text-sm shadow-xs";

export function Warnings({ a }: { a: Schemas["IAMAnalysis"] }) {
  return a.warnings.length === 0 ? (
    <p className="flex items-center gap-2 text-sm text-success">
      <ShieldCheck aria-hidden className="size-4 shrink-0" />
      No static-analysis warnings (advisory only, not proof of least privilege).
    </p>
  ) : (
    <ul className="space-y-2 text-sm">
      {a.warnings.map((w, i) => (
        <li key={i} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <Badge term={`warning.${w.code}`} tone="pending" className="font-mono">{w.code}</Badge>
          <span>{w.statement >= 0 ? `(statement ${w.statement}) ` : ""}{w.detail}</span>
        </li>
      ))}
    </ul>
  );
}

const trustTone = { DELEGATES_TO_ACCOUNT: "caution", NAMES_PRINCIPAL: "success", REJECTS: "danger", UNVERIFIED: "pending", OUT_OF_SCOPE: "danger" } as const;

export function IamReview({ review }: { review: Schemas["IAMReview"] }) {
  const warnings = review.analyses.reduce((n, s) => n + s.analysis.warnings.length, 0);
  const lines: DiffLine[] = review.changes.flatMap((c, i) => [
    { key: `c${i}`, sign: "+" as const, text: <><span className="font-semibold">{c.operation}</span> <span>{c.target_key}</span></> },
    { key: `p${i}`, sign: " " as const, text: <>to <span>{c.principal_key}</span></> },
  ]);
  if (warnings) lines.push({ key: "w", sign: "!", text: `${warnings} static-analysis warning${warnings === 1 ? "" : "s"}: review the analysis below` });
  if (review.requires_ack) lines.push({ key: "a", sign: "!", text: "Broader than requested: approval needs an explicit acknowledgment" });
  if (review.residual.kind === "STS_SESSION") lines.push({ key: "r", sign: "!", text: `STS residual: issued sessions outlive the revoke by up to ${formatDuration(review.residual.max_seconds)}` });
  return (
    <section aria-label="IAM review" className={reviewCard}>
      <h3 className="text-base">Exact changes</h3>
      <ChangePreview lines={lines} title="AWS IAM" meta={<code title={review.digest}>{review.digest.slice(0, 12)}</code>} />
      {review.changes.some((c) => c.policy_document) && (
        <details className="group rounded-lg border border-border">
          <summary className="cursor-pointer px-3 py-2 text-sm font-medium">Policy document</summary>
          {review.changes.filter((c) => c.policy_document).map((c, i) => (
            <pre key={i} className="overflow-x-auto border-t border-border bg-muted p-3 font-mono text-xs leading-5">{c.policy_document}</pre>
          ))}
        </details>
      )}
      {review.analyses.map((s) => (
        <div key={s.source_key} className="space-y-2">
          <h4 className="text-sm font-medium">Analysis of <code className="break-all text-muted-foreground">{s.source_key}</code></h4>
          <Warnings a={s.analysis} />
        </div>
      ))}
      {review.trust && (
        <p className="flex flex-wrap items-center gap-2 text-sm">
          Role trust: <Badge term={`trust.${review.trust.verdict}`} tone={trustTone[review.trust.verdict]} className="font-mono">{review.trust.verdict}</Badge>
          <span className="text-muted-foreground">{review.trust.detail}</span>
        </p>
      )}
      <ResidualNote r={review.residual} />
    </section>
  );
}
