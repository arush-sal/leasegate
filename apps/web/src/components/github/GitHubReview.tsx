import type { Schemas } from "@/api/client";
import { ChangePreview } from "@/components/approvals/ChangePreview";
import { reviewCard } from "@/components/iam/IamReview";
import { Alert } from "@/components/ui/alert";

export function GitHubReview({ review }: { review: Schemas["GitHubReview"] }) {
  const extra = review.computed_scope.filter((r) => !review.requested_repos.some((p) => p.repo_key === r.repo_key));
  const notes = review.warnings.filter((w) => w.code !== "TEAM_EXTRA_REPOS");
  return (
    <section aria-label="GitHub review" className={reviewCard}>
      <h3 className="text-base">Requested GitHub repos</h3>
      <ChangePreview title={`GitHub ${review.org_login}`} lines={review.requested_repos.map((r) => ({ key: r.repo_key, sign: "+", text: `${r.full_name} (${r.permission})` }))} />
      {review.warnings.some((w) => w.code === "TEAM_EXTRA_REPOS") && (
        <Alert role="alert" tone="pending" title="Broader than requested">
          This team also grants access to {extra.map((r) => `${r.full_name} (${r.permission})`).join(", ")}
        </Alert>
      )}
      {notes.length > 0 && <ul className="list-disc space-y-1 pl-5">{notes.map((w, i) => <li key={i}>{w.code}: {w.detail}</li>)}</ul>}
      {review.invitation_expected && <p className="text-muted-foreground">Not an org member: grant stays INVITED, not active, until the user accepts the invitation and access is verified</p>}
      {review.temp_team_slug && <p>Temporary team: <code>{review.temp_team_slug}</code></p>}
    </section>
  );
}
