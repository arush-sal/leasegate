# METADATA
# title: Request creation policy
# description: Decides request.create. Deny by default; Go hard guards still apply after allow.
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
	"required_approvers": [lib.limits.approver_group],
	"max_duration_seconds": max_seconds,
	"constraints": {"allowed_github_permissions": lib.limits.allowed_github_permissions},
	"reasons": ["requested entitlement is allowed"],
} if {
	lib.valid_input
	input.action == "request.create"
	lib.has_role("requester")
	lib.terraform_non_tf
	lib.edge_absent
	input.beneficiary.google_sub == input.actor.google_sub
	input.duration_seconds > 0
	input.duration_seconds <= max_seconds
	input.entitlement.permission in lib.limits.allowed_github_permissions
}

max_seconds := lib.limits.max_duration_seconds[input.resource.provider]
