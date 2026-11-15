import { expect, it } from "vitest";
import { statusLabel } from "./status";

it("uses honest FLOW-005 labels", () => {
  expect(statusLabel("ACTIVE")).toBe("verified active");
  expect(statusLabel("EXPIRED")).toBe("expired, may still be assigned");
  expect(statusLabel("REVOKED")).toBe("edge revoked; existing sessions may persist");
  expect(statusLabel("REVOKE_OVERDUE")).toBe("revocation overdue");
});

it("falls back to the raw status for others", () => {
  expect(statusLabel("PENDING_APPROVAL")).toBe("PENDING_APPROVAL");
});
