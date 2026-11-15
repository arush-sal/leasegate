import type { Schemas } from "@/api/client";

const dur = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);

// IAM-005: removal of the assignment is verified; already-issued STS sessions are not invalidated.
export function ResidualNote({ r }: { r: Schemas["ResidualExposure"] }) {
  if (r.kind === "PROPAGATION") return <p className="text-sm">{r.note}</p>;
  return (
    <p className="text-sm">
      Assignment removal is verified; sessions issued before the revoke may remain valid for up to {dur(r.max_seconds)}
      {r.until ? ` (until ${r.until})` : ""}. LeaseGate does not invalidate existing sessions.
    </p>
  );
}
