# METADATA
# title: Emergency access policy
# description: Decides emergency.create within the 3600 s cap and permission ceiling. Go enforces the cap too.
package leasegate.emergency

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
	"max_duration_seconds": cap_seconds,
	"constraints": {"allowed_github_permissions": lib.limits.allowed_github_permissions},
	"reasons": ["emergency access within hard cap"],
} if {
	lib.valid_input
	input.action == "emergency.create"
	lib.has_role("admin")
	lib.has_reason
	lib.terraform_non_tf
	lib.edge_absent
	input.resource.provider in object.keys(lib.limits.max_duration_seconds)
	input.entitlement.permission in lib.limits.allowed_github_permissions
	input.duration_seconds > 0
	input.duration_seconds <= cap_seconds
}

# cap_seconds is undefined (deny) when the data value is missing.
cap_seconds := min({lib.emergency_hard_cap_seconds, lib.limits.emergency_max_seconds})
