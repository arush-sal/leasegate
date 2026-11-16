import { expect, it } from "vitest";
import { rolesOf } from "./roles";

it.each([
  [["requester"], { admin: false, auditor: false, approver: false, selfApprover: false, requester: true }],
  [["admin", "approver"], { admin: true, auditor: false, approver: true, selfApprover: false, requester: true }],
  [["self_approver"], { admin: false, auditor: false, approver: true, selfApprover: true, requester: true }],
  // Auditors are read-only: never approvers or requesters, even with extra roles.
  [["auditor", "approver"], { admin: false, auditor: true, approver: false, selfApprover: false, requester: false }],
] as const)("%j", (roles, want) => {
  expect(rolesOf([...roles])).toEqual(want);
});
