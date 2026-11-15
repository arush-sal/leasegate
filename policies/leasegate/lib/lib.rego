# METADATA
# title: LeaseGate shared policy helpers
# description: Input validation and helpers shared by every LeaseGate entrypoint.
package leasegate.lib

# limits is reviewed, embedded data (policies/data/limits.json). It is NOT yet
# schema-validated at load (ADR-0002), so safety caps are also hard-coded here and in Go.
limits := data.data.limits

# emergency_hard_cap_seconds is the spec 7.1 emergency ceiling; data can lower it, never raise it.
emergency_hard_cap_seconds := 3600

# edge_absent holds when the target edge does not exist yet; any write onto an
# existing edge is a provider upsert (GH-011, EKS K6b).
edge_absent if input.ownership.provider_edge == "ABSENT"

# input_schema_version must equal internal/policy.SchemaVersion: policy.Load
# rejects a bundle that declares any other value (spec 7.4 schema compatibility).
input_schema_version := "2"

input_keys := {
	"schema_version", "action", "actor", "beneficiary", "request", "resource", "entitlement",
	"duration_seconds", "reason", "ownership", "context",
}

# valid_input holds only for a well-typed input of input_schema_version without unknown top-level keys.
# Go builds the input from trusted server-side values; this is defense in depth.
valid_input if {
	input.schema_version == input_schema_version
	object.keys(input) == input_keys
	is_string(input.actor.google_sub)
	is_array(input.actor.roles)
	is_array(input.actor.groups)
	is_string(input.beneficiary.google_sub)
	is_object(input.request)
	is_string(input.request.requester_sub)
	is_string(input.request.beneficiary_sub)
	is_array(input.request.required_approvers)
	is_number(input.request.requested_duration_seconds)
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

# beneficiary_allowed: a requester asks for themselves; only an admin asks for someone else (ID-004).
beneficiary_allowed if input.beneficiary.google_sub == input.actor.google_sub

beneficiary_allowed if has_role("admin")

# provider_max_seconds is undefined (deny) for a provider without a configured limit.
provider_max_seconds := limits.max_duration_seconds[input.resource.provider]

permission_allowed if input.entitlement.permission in limits.allowed_github_permissions
