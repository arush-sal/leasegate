# METADATA
# title: LeaseGate shared policy helpers
# description: Input validation and helpers shared by every LeaseGate entrypoint.
package leasegate.lib

# limits is reviewed, embedded data (policies/data/limits.json) merged at load
# with the operator's policy data overlay (LEASEGATE_POLICY_DATA_FILE). Go
# validates the overlay strictly and lets it only tighten the embedded caps;
# safety caps are also hard-coded here and in Go.
limits := data.data.limits

# required_approvers: the most specific non-empty approver list wins and
# replaces the others: catalog item > scope > provider > global
# approver_groups. Empty when none resolves (request.create then denies).
required_approvers := limits.approver_groups_by_catalog[input.resource.catalog_id] if {
	count(limits.approver_groups_by_catalog[input.resource.catalog_id]) > 0
} else := limits.approver_groups_by_scope[input.resource.scope_key] if {
	count(limits.approver_groups_by_scope[input.resource.scope_key]) > 0
} else := limits.approver_groups_by_provider[input.resource.provider] if {
	count(limits.approver_groups_by_provider[input.resource.provider]) > 0
} else := limits.approver_groups

# emergency_hard_cap_seconds is the spec 7.1 emergency ceiling; data can lower it, never raise it.
emergency_hard_cap_seconds := 3600

# edge_absent holds when the target edge does not exist yet; any write onto an
# existing edge is a provider upsert (GH-011, EKS K6b).
edge_absent if input.ownership.provider_edge == "ABSENT"

# input_schema_version must equal internal/policy.SchemaVersion: policy.Load
# rejects a bundle that declares any other value (spec 7.4 schema compatibility).
input_schema_version := "5"

input_keys := {
	"schema_version", "action", "actor", "beneficiary", "request", "resource", "entitlement",
	"duration_seconds", "reason", "ownership", "context", "iam",
}

# valid_input holds only for a well-typed input of input_schema_version without unknown top-level keys
# ("emergency" is the optional emergency.create context).
# Go builds the input from trusted server-side values; this is defense in depth.
valid_input if {
	input.schema_version == input_schema_version
	object.keys(input) - {"emergency"} == input_keys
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

# permission_allowed: the provider's entitlement allow-list. For aws the
# entitlement kind must map to exactly its permission and the server-built IAM
# review (input.iam) must pass iam_review_allowed. For eks the kind is the
# access policy association with an exact, bounded scope (eks_scope_allowed).
permission_allowed if {
	input.resource.provider == "mock"
	input.entitlement.permission in limits.allowed_github_permissions
}

permission_allowed if {
	input.resource.provider == "aws"
	limits.aws.entitlements[input.entitlement.kind] == input.entitlement.permission
	iam_review_allowed
}

permission_allowed if {
	input.resource.provider == "eks"
	input.entitlement.kind == limits.eks.entitlement_kind
	not "iam" in entitlement_keys
	eks_scope_allowed
	not eks_policy_denied
}

# GitHub memberships have a member role; repository permissions are bounded
# by discovery and the org configuration before policy. No admin role exists.
permission_allowed if {
	input.resource.provider == "github"
	input.entitlement.kind in {"repository_collaborator", "github_temp_team_member"}
	input.entitlement.permission in {"read", "triage", "write", "maintain"}
	input.entitlement.permission in limits.allowed_github_permissions
	not "iam" in entitlement_keys
	not "eks" in entitlement_keys
	not "github" in entitlement_keys
}

permission_allowed if {
	input.resource.provider == "github"
	input.entitlement.kind == "github_team_member"
	input.entitlement.permission == "member"
	not "iam" in entitlement_keys
	not "eks" in entitlement_keys
	repos := input.entitlement.github.repos
	is_array(repos)
	count(repos) > 0
	count(repos) <= 25
	count(repos) == count({r | some r in repos})
	every r in repos { regex.match(`^github/[1-9][0-9]*/repo/[1-9][0-9]*$`, r) }
}

# Cached entitlement keys are shared by provider checks.
entitlement_keys := object.keys(input.entitlement)

eks_namespaces := object.get(input.entitlement, ["eks", "namespaces"], [])

# eks_scope_allowed: cluster scope names no namespace; a namespace scope names
# 1..max_namespaces (Go canonicalizes and validates each name).
eks_scope_allowed if {
	input.entitlement.permission == "cluster"
	count(eks_namespaces) == 0
}

eks_scope_allowed if {
	input.entitlement.permission == "namespace"
	count(eks_namespaces) > 0
	count(eks_namespaces) <= limits.eks.max_namespaces
}

# eks_policy_denied: a listed access policy at cluster scope is admin-only,
# whatever the cluster allowlist says.
eks_policy_denied if {
	input.entitlement.permission == "cluster"
	not has_role("admin")
	some arn in limits.eks.cluster_scope_admin_only_policies
	endswith(input.resource.edge_key, $"/assoc/{arn}")
}

# iam_review_allowed: a review exists, confers no full "*" service wildcard,
# and flags no privilege escalation unless the actor (the requester at
# request and provision time) is an admin.
iam_review_allowed if {
	is_object(input.iam)
	not iam_full_wildcard
	not iam_escalation_denied
}

iam_warning_codes contains w.code if {
	some s in input.iam.review.analyses
	some w in s.analysis.warnings
}

iam_full_wildcard if {
	some s in input.iam.review.analyses
	some svc in s.analysis.services
	svc.service == "*"
}

iam_escalation_denied if {
	"PRIVILEGE_ESCALATION" in iam_warning_codes
	not has_role("admin")
}

# iam_acknowledged: not aws, or the review needs no acknowledgment, or the
# approver acknowledged exactly this review (Go checks the digest).
iam_acknowledged if input.resource.provider != "aws"

iam_acknowledged if {
	input.resource.provider == "aws"
	is_object(input.iam)
	input.iam.review.requires_ack == false
}

iam_acknowledged if {
	input.resource.provider == "aws"
	is_object(input.iam)
	input.iam.acknowledged == true
}
