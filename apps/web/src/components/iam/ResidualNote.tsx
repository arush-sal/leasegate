import { Clock } from "lucide-react";
import type { Schemas } from "@/api/client";
import { absoluteTime } from "@/lib/time";

const dur = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);

// IAM-005: removal of the assignment is verified; already-issued STS sessions are not invalidated.
export function ResidualNote({ r }: { r: Schemas["ResidualExposure"] }) {
  return (
    <div className="flex gap-3 rounded-lg border border-caution-border bg-caution-soft px-3.5 py-3 text-sm leading-relaxed text-caution">
      <Clock aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 space-y-0.5">
        <p className="font-semibold">Residual exposure after revoke</p>
        {r.kind === "PROPAGATION" ? (
          <p>{r.note}</p>
        ) : (
          <p>
            Assignment removal is verified; sessions issued before the revoke may remain valid for up to {dur(r.max_seconds)}
            {r.until && <> (until <time dateTime={r.until} title={r.until}>{absoluteTime(r.until)}</time>)</>}. LeaseGate does not invalidate existing sessions.
          </p>
        )}
      </div>
    </div>
  );
}
