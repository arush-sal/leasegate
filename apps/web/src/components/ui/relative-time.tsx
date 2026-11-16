import { useEffect, useState } from "react";
import { absoluteTime, relativeTime } from "@/lib/time";
import { cn } from "@/lib/utils";

// "5 minutes ago" with the absolute local time in the tooltip (title) and machine-readable dateTime.
// Re-renders every 30s so relative text stays current.
export function RelativeTime({ value, className }: { value: string | null | undefined; className?: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);
  if (!value) return null;
  return (
    <time dateTime={value} title={absoluteTime(value)} className={cn("whitespace-nowrap", className)}>
      {relativeTime(value, now) || value}
    </time>
  );
}
