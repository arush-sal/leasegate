import { expect, it } from "vitest";
import { formatDuration, relativeTime } from "./time";

const now = Date.parse("2026-11-16T12:00:00Z");
it.each([
  ["2026-11-16T11:59:58Z", "just now"],
  ["2026-11-16T11:55:00Z", "5 minutes ago"],
  ["2026-11-16T09:00:00Z", "3 hours ago"],
  ["2026-11-14T12:00:00Z", "2 days ago"],
  ["2026-11-16T12:10:00Z", "in 10 minutes"],
  ["2026-11-17T12:00:00Z", "tomorrow"],
])("relative %s", (iso, text) => {
  expect(relativeTime(iso, now)).toBe(text);
});
it("returns empty text for invalid dates", () => {
  expect(relativeTime("nope", now)).toBe("");
});
it.each([[59, "59s"], [60, "1m"], [300, "5m"], [3600, "1h"], [5400, "1h 30m"], [86400, "1d"], [90000, "1d 1h"]])("duration %d", (s, text) => {
  expect(formatDuration(s)).toBe(text);
});
