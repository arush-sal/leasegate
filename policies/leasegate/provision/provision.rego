# METADATA
# title: Provision preflight policy
# description: Re-evaluates an approved grant against the current policy before any provider write.
package leasegate.provision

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
	"max_duration_seconds": lib.provider_max_seconds,
	"constraints": {"allowed_github_permissions": lib.limits.allowed_github_permissions},
	"reasons": ["approved grant still allowed by current policy"],
} if {
	lib.valid_input
	input.action == "provision.preflight"
	requester_eligible
	lib.beneficiary_allowed
	lib.terraform_non_tf
	edge_allowed
	input.duration_seconds > 0
	input.duration_seconds <= lib.provider_max_seconds
	lib.permission_allowed
	lib.iam_acknowledged
}

# edge_allowed: a new edge is only written onto an absent one (GH-011, EKS K6b).
edge_allowed if lib.edge_absent

# edge_allowed: sharing only adds a grant reference to an exact verified
# broker-owned assignment, with no provider write (T-05); Go proves it.
edge_allowed if input.ownership.provider_edge == "BROKER_OWNED_VERIFIED"

requester_eligible if lib.has_role("requester")

requester_eligible if lib.has_role("admin")
