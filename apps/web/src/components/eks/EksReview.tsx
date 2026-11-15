import type { Schemas } from "@/api/client";

export function EksReview({ review }: { review: Schemas["EKSReview"] }) {
  const has = (c: Schemas["EKSWarning"]["code"]) => review.warnings.find((w) => w.code === c);
  const others = review.warnings.filter((w) => w.code !== "NAMESPACE_UNVERIFIED");
  return (
    <section aria-label="EKS review" className="mt-4 space-y-2 rounded-lg border border-neutral-300 p-3 text-sm">
      <h3 className="font-medium">EKS access policy association</h3>
      <p>Cluster <span className="font-mono">{review.cluster_key}</span></p>
      <p>Principal <span className="font-mono">{review.principal_arn}</span></p>
      <p>Policy <span className="font-mono">{review.policy_arn}</span></p>
      <p>
        Scope: <strong>{review.scope.type}</strong>
        {review.scope.namespaces?.map((n) => <span key={n} className="ml-1 rounded bg-neutral-100 px-1 font-mono">{n}</span>)}
      </p>
      {has("NAMESPACE_UNVERIFIED") && (
        <p role="alert" className="rounded border border-amber-600 bg-amber-50 p-2 font-semibold">
          Warning: the namespaces above are not verified to exist; EKS cannot confirm them. {has("NAMESPACE_UNVERIFIED")!.detail}
        </p>
      )}
      {review.entry_present && (
        <p>
          An access entry already exists{review.entry_type ? ` (${review.entry_type})` : ""}
          {review.entry_broker_created ? " and was created by LeaseGate." : "."}
          {!review.entry_broker_created && " The existing entry is preserved and never deleted; only this policy association is managed."}
        </p>
      )}
      {others.length > 0 && (
        <ul>
          {others.map((w, i) => <li key={i}><strong>{w.code}</strong>: {w.detail}</li>)}
        </ul>
      )}
    </section>
  );
}
