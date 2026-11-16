import { expect, it } from "vitest";
import { statusLabel, statusTone } from "./status";

it("uses honest FLOW-005 labels", () => {
  expect(statusLabel("ACTIVE")).toBe("verified active");
  expect(statusLabel("EXPIRED")).toBe("expired, may still be assigned");
  expect(statusLabel("REVOKED")).toBe("edge revoked; existing sessions may persist");
  expect(statusLabel("REVOKE_OVERDUE")).toBe("revocation overdue");
});

it("humanizes other states", () => {
  expect(statusLabel("PENDING_APPROVAL")).toBe("Pending approval");
  expect(statusLabel("VERIFY_REVOKE")).toBe("Verify revoke");
  expect(statusLabel("")).toBe("");
});

it.each([
  ["PENDING_APPROVAL", "pending"], ["INVITED", "pending"], ["DRAFT", "neutral"],
  ["ACTIVE", "success"], ["APPROVED", "info"], ["PROVISIONING", "info"], ["VERIFYING", "info"],
  ["EXPIRED", "caution"], ["REVOKING", "caution"], ["VERIFY_REVOKE", "caution"],
  ["REVOKED", "neutral"], ["RELEASED", "neutral"], ["CANCELLED", "neutral"], ["TIMED_OUT", "neutral"],
  ["BLOCKED", "danger"], ["REJECTED", "danger"], ["REVOKE_OVERDUE", "danger"], ["SOMETHING_NEW", "neutral"],
])("maps %s to the %s tone", (status, tone) => {
  expect(statusTone(status)).toBe(tone);
});
