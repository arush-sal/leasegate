# METADATA
# title: LeaseGate shared policy helpers
# description: Input validation and helpers shared by every LeaseGate entrypoint.
package leasegate.lib

# limits are schema-validated, reviewed data (policies/data/limits.json).
limits := data.data.limits

input_keys := {
	"schema_version", "action", "actor", "beneficiary", "resource", "entitlement",
	"duration_seconds", "reason", "ownership", "context",
}

# valid_input holds only for a well-typed schema version 1 input without unknown top-level keys.
# Go builds the input from trusted server-side values; this is defense in depth.
valid_input if {
	input.schema_version == "1"
	object.keys(input) == input_keys
	is_string(input.actor.google_sub)
	is_array(input.actor.roles)
	is_string(input.beneficiary.google_sub)
	is_string(input.resource.provider)
	is_string(input.reason)
	is_string(input.ownership.terraform)
	is_string(input.ownership.provider_edge)
	is_number(input.duration_seconds)
	floor(input.duration_seconds) == input.duration_seconds
}

has_role(role) if role in input.actor.roles

terraform_non_tf if input.ownership.terraform == "CONFIRMED_NON_TF"

has_reason if trim_space(input.reason) != ""
