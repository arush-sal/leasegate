# METADATA
# title: Admin revoke policy
# description: Decides admin.revoke of a broker-owned edge. Go proves ownership independently.
package leasegate.admin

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
	"max_duration_seconds": 0,
	"constraints": {},
	"reasons": ["admin revoke of broker-owned edge"],
} if {
	lib.valid_input
	input.action == "admin.revoke"
	lib.has_role("admin")
	lib.has_reason
	lib.terraform_non_tf
	input.ownership.provider_edge == "BROKER_OWNED"
}
