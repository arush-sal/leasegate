# METADATA
# title: Configuration policy
# description: Decides admin configuration changes (scopes, resource selection, identity mappings).
package leasegate.configuration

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
	"reasons": ["admin configuration change"],
} if {
	lib.valid_input
	lib.has_role("admin")
	lib.has_reason
	input.entitlement.kind == "configuration"
	setting_allowed
}

# setting_allowed: each action accepts exactly its settings. Scopes exist for
# aws accounts and eks clusters; identity mappings for AWS and verified channels.
setting_allowed if {
	input.action == "config.resource_select"
	input.entitlement.permission in {"MANAGEABLE", "EXCLUDED"}
}

setting_allowed if {
	input.action == "config.scope_register"
	input.resource.provider in {"aws", "eks"}
	input.entitlement.permission == "approved"
}

setting_allowed if {
	input.action == "config.eks_allowlist"
	input.resource.provider == "eks"
	input.entitlement.permission == "allowlist"
}

setting_allowed if {
	input.action == "config.identity_map"
	input.resource.provider in {"aws", "slack", "jira"}
	input.entitlement.permission == "active"
}

setting_allowed if {
	input.action == "config.identity_unmap"
	input.entitlement.permission == "revoked"
}

setting_allowed if {
	input.action == "config.scope_register"
	input.resource.provider == "github"
	regex.match(`^github/[1-9][0-9]*$`, input.resource.edge_key)
	input.entitlement.permission == "approved"
}

setting_allowed if {
	input.action == "config.drift_review"
	input.resource.provider in {"aws", "eks", "github", "mock"}
	input.entitlement.permission in {"REVIEWED", "RESOLVED"}
}
