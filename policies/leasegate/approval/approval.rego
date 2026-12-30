# METADATA
# title: Approval policy
# description: Decides approval.approve and approval.reject. Go independently refuses self approval and checks versions.
package leasegate.approval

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
	"requires_approval": false,
	"required_approvers": [],
	"max_duration_seconds": max_seconds,
	"constraints": {},
	"reasons": ["approver is authorized"],
} if {
	lib.valid_input
	input.action == "approval.approve"
	authorized_approver
	not unallowed_self_approval
	lib.iam_acknowledged
	github_permission_allowed
	input.duration_seconds > 0
	input.duration_seconds <= max_seconds
}

decision := {
	"allow": true,
	"requires_approval": false,
	"required_approvers": [],
	"max_duration_seconds": 0,
	"constraints": {},
	"reasons": ["approver may reject with a reason"],
} if {
	lib.valid_input
	input.action == "approval.reject"
	authorized_approver
	not unallowed_self_approval
	lib.has_reason
}

# An approver can shorten the requested duration, never lengthen it or exceed the provider limit.
max_seconds := min({input.request.requested_duration_seconds, lib.provider_max_seconds})

# authorized_approver: the approver role plus membership in a required approver group,
# or being named as a required user ("user:<google_sub>" or "user:<verified email>").
authorized_approver if {
	lib.has_role("approver")
	some group in input.actor.groups
	group in input.request.required_approvers
}

authorized_approver if {
	lib.has_role("approver")
	concat(":", ["user", input.actor.google_sub]) in input.request.required_approvers
}

authorized_approver if {
	lib.has_role("approver")
	is_string(input.actor.email)
	input.actor.email != ""
	concat(":", ["user", lower(input.actor.email)]) in input.request.required_approvers
}

involved if input.actor.google_sub == input.request.requester_sub

involved if input.actor.google_sub == input.beneficiary.google_sub

# Self approval only by explicit allowlist (ID-004, T-28).
unallowed_self_approval if {
	involved
	not lib.has_role("self_approver")
}

# Current GitHub permission policy is re-evaluated at approval.
github_permission_allowed if input.resource.provider != "github"

github_permission_allowed if {
	input.resource.provider == "github"
	lib.permission_allowed
}
