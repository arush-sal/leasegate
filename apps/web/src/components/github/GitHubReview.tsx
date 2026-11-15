import type { Schemas } from "@/api/client";

export function GitHubReview({ review }: { review: Schemas["GitHubReview"] }) {
  const extra = review.computed_scope.filter((r) => !review.requested_repos.some((p) => p.repo_key === r.repo_key));
  return (
    <section aria-label="GitHub review" className="mt-4 space-y-2 rounded-lg border border-neutral-300 p-3 text-sm">
      <h3 className="font-medium">Requested GitHub repos</h3>
      <ul>{review.requested_repos.map((r) => <li key={r.repo_key}>{r.full_name} ({r.permission})</li>)}</ul>
      {review.warnings.some((w) => w.code === "TEAM_EXTRA_REPOS") && <div role="alert" className="rounded border border-amber-600 bg-amber-50 p-2 font-semibold">
        This team also grants access to {extra.map((r) => `${r.full_name} (${r.permission})`).join(", ")}
      </div>}
      <ul>{review.warnings.filter((w) => w.code !== "TEAM_EXTRA_REPOS").map((w, i) => <li key={i}>{w.code}: {w.detail}</li>)}</ul>
      {review.invitation_expected && <p>Not an org member: grant stays INVITED, not active, until the user accepts the invitation and access is verified</p>}
      {review.temp_team_slug && <p>Temporary team: {review.temp_team_slug}</p>}
    </section>
  );
}
