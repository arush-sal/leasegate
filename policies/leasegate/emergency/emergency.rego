# METADATA
# title: Emergency access policy
# description: Decides emergency.create. Never above the 3600 second cap; Go enforces the cap independently.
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
	"max_duration_seconds": lib.limits.emergency_max_seconds,
	"constraints": {},
	"reasons": ["emergency access within hard cap"],
} if {
	lib.valid_input
	input.action == "emergency.create"
	lib.has_role("admin")
	lib.has_reason
	lib.terraform_non_tf
	input.duration_seconds > 0
	input.duration_seconds <= lib.limits.emergency_max_seconds
}
