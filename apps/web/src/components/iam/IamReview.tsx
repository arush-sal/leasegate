import type { Schemas } from "@/api/client";
import { ResidualNote } from "./ResidualNote";

export function Warnings({ a }: { a: Schemas["IAMAnalysis"] }) {
  return a.warnings.length === 0 ? (
    <p className="text-sm text-neutral-600">No static-analysis warnings (advisory only, not proof of least privilege).</p>
  ) : (
    <ul className="text-sm">
      {a.warnings.map((w, i) => (
        <li key={i}>
          <strong>{w.code}</strong>
          {w.statement >= 0 ? ` (statement ${w.statement})` : ""}: {w.detail}
        </li>
      ))}
    </ul>
  );
}

export function IamReview({ review }: { review: Schemas["IAMReview"] }) {
  return (
    <section aria-label="IAM review" className="mt-4 space-y-3 rounded-lg border border-neutral-300 p-3">
      <h3 className="font-medium">Exact changes</h3>
      <ul className="text-sm">
        {review.changes.map((c, i) => (
          <li key={i}>
            <span className="font-mono">{c.operation}</span> <span className="font-mono">{c.principal_key}</span> {"->"}{" "}
            <span className="font-mono">{c.target_key}</span>
            {c.policy_document && <pre className="overflow-x-auto bg-neutral-100 p-2 text-xs">{c.policy_document}</pre>}
          </li>
        ))}
      </ul>
      {review.analyses.map((s) => (
        <div key={s.source_key}>
          <h4 className="text-sm font-medium">Analysis of {s.source_key}</h4>
          <Warnings a={s.analysis} />
        </div>
      ))}
      {review.trust && (
        <p className="text-sm">
          Role trust: <strong>{review.trust.verdict}</strong> - {review.trust.detail}
        </p>
      )}
      <ResidualNote r={review.residual} />
    </section>
  );
}
