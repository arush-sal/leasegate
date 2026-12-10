# METADATA
# title: Request creation policy
# description: Decides request.create and extension.create. Deny by default; Go hard guards still apply after allow.
package leasegate.request

import data.leasegate.lib

# METADATA
# entrypoint: true
default decision := {
	"allow": false,
	"requires_approval": false,
	"required_approvers": [],
	"max_duration_seconds": 0,
	"constraints": {},
	"reasons": ["denied by default"],
}

decision := {
	"allow": true,
	"requires_approval": true,
	"required_approvers": lib.required_approvers,
	"max_duration_seconds": lib.provider_max_seconds,
	"constraints": {"allowed_github_permissions": lib.limits.allowed_github_permissions},
	"reasons": ["requested entitlement is allowed"],
} if {
	allowed
	count(lib.required_approvers) > 0
}

# An allowed request that no approver group could approve is denied up front
# (configure approver_groups in the policy data overlay).
decision := {
	"allow": false,
	"requires_approval": false,
	"required_approvers": [],
	"max_duration_seconds": 0,
	"constraints": {},
	"reasons": ["no approver group configured"],
} if {
	allowed
	count(lib.required_approvers) == 0
}

allowed if {
	lib.valid_input
	lib.has_role("requester")
	lib.terraform_non_tf
	edge_allowed
	lib.beneficiary_allowed
	input.duration_seconds > 0
	input.duration_seconds <= lib.provider_max_seconds
	lib.permission_allowed
}

# A new request writes onto an absent edge only. An extension (FLOW-003) is a
# new approved request that shares the grant's exact verified broker-owned
# assignment with no provider write (T-05); Go proves the share.
edge_allowed if {
	input.action == "request.create"
	lib.edge_absent
}

edge_allowed if {
	input.action == "extension.create"
	input.ownership.provider_edge == "BROKER_OWNED_VERIFIED"
}
