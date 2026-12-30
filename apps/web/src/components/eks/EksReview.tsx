import type { Schemas } from "@/api/client";
import { ChangePreview, type DiffLine } from "@/components/approvals/ChangePreview";
import { reviewCard } from "@/components/iam/IamReview";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";

export function EksReview({ review }: { review: Schemas["EKSReview"] }) {
  const unverified = review.warnings.find((w) => w.code === "NAMESPACE_UNVERIFIED");
  const others = review.warnings.filter((w) => w.code !== "NAMESPACE_UNVERIFIED");
  const lines: DiffLine[] = [
    { sign: "+", text: <>associate <span>{review.policy_arn}</span></> },
    { sign: " ", text: <>to <span>{review.principal_arn}</span></> },
    { sign: " ", text: <>on cluster <span>{review.cluster_key}</span></> },
    { sign: " ", text: <>scope <span className="font-semibold">{review.scope.type}</span></> },
  ];
  return (
    <section aria-label="EKS review" className={reviewCard}>
      <h3 className="text-base">EKS access policy association</h3>
      <ChangePreview lines={lines} title="Amazon EKS" />
      {!!review.scope.namespaces?.length && (
        <p className="flex flex-wrap items-center gap-1.5">
          Namespaces: {review.scope.namespaces.map((n) => <Badge key={n} tone="neutral" className="font-mono">{n}</Badge>)}
        </p>
      )}
      {unverified && (
        <Alert role="alert" tone="pending" title="Namespaces not verified">
          Warning: the namespaces above are not verified to exist; EKS cannot confirm them. {unverified.detail}
        </Alert>
      )}
      {review.entry_present && (
        <p className="text-muted-foreground">
          An access entry already exists{review.entry_type ? ` (${review.entry_type})` : ""}
          {review.entry_broker_created ? " and was created by LeaseGate." : "."}
          {!review.entry_broker_created && " The existing entry is preserved and never deleted; only this policy association is managed."}
        </p>
      )}
      {others.length > 0 && (
        <ul className="space-y-2">
          {others.map((w, i) => <li key={i} className="flex flex-wrap items-baseline gap-2"><Badge term={`warning.${w.code}`} tone="pending" className="font-mono">{w.code}</Badge><span>{w.detail}</span></li>)}
        </ul>
      )}
    </section>
  );
}
