package tests.request_test

import data.leasegate.lib
import data.leasegate.request

test_empty_input_denied if {
	not request.decision.allow with input as {}
}

test_default_decision_shape if {
	d := request.decision with input as {}
	d == {
		"allow": false,
		"requires_approval": false,
		"required_approvers": [],
		"max_duration_seconds": 0,
		"constraints": {},
		"reasons": ["denied by default"],
	}
}

# approvers is the approver group an operator configures through the policy
# data overlay (LEASEGATE_POLICY_DATA_FILE); the embedded bundle has none.
approvers := ["group:platform-approvers@example.com"]

approver_limits := object.union(lib.limits, {"approver_groups": approvers})

test_allow_fixtures if {
	count(data.fixtures.allow.request) > 0
	every f in data.fixtures.allow.request {
		request.decision.allow with input as f with data.data.limits as approver_limits
	}
}

test_allow_decision_contract if {
	d := request.decision with input as data.fixtures.allow.request.github_read
		with data.data.limits as approver_limits
	d.requires_approval == true
	d.required_approvers == approvers
	d.max_duration_seconds == 86400
	d.constraints == {"allowed_github_permissions": ["read", "triage", "write"]}
}

test_deny_fixtures if {
	count(data.fixtures.deny.request) > 0
	every f in data.fixtures.deny.request {
		not request.decision.allow with input as f
	}
}

test_malformed_fixtures if {
	count(data.fixtures.malformed.request) > 0
	every f in data.fixtures.malformed.request {
		not request.decision.allow with input as f
	}
}

test_other_entrypoint_inputs_denied if {
	every f in data.fixtures.allow.emergency {
		not request.decision.allow with input as f
	}
}

test_other_schema_version_denied if {
	f := object.union(data.fixtures.allow.request.github_read, {"schema_version": "1"})
	not request.decision.allow with input as f
}

test_unknown_top_level_key_denied if {
	f := object.union(data.fixtures.allow.request.github_read, {"override": true})
	not request.decision.allow with input as f
}

test_existing_edge_denied if {
	every edge in ["OBSERVED", "BROKER_OWNED", "BROKER_OWNED_VERIFIED"] {
		f := object.union(data.fixtures.allow.request.github_read, {"ownership": {
			"terraform": "CONFIRMED_NON_TF",
			"provider_edge": edge,
			"evidence_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		}})
		not request.decision.allow with input as f
	}
}

test_auditor_only_cannot_create if {
	f := data.fixtures.allow.request.github_read
	a := object.union(f.actor, {"roles": ["auditor"]})
	not request.decision.allow with input as object.union(f, {"actor": a})
}

test_mock_provider_limit if {
	d := request.decision with input as data.fixtures.allow.request.mock_read
		with data.data.limits as approver_limits
	d.max_duration_seconds == 86400
}

test_missing_request_object_denied if {
	f := object.remove(data.fixtures.allow.request.github_read, ["request"])
	not request.decision.allow with input as f
}

test_groups_must_be_array if {
	f := json.patch(
		data.fixtures.allow.request.github_read,
		[{"op": "replace", "path": "/actor/groups", "value": "group:x"}],
	)
	not request.decision.allow with input as f
}

test_github_maintain_requires_explicit_data if {
	f := json.patch(data.fixtures.allow.request.github_read, [
		{"op": "replace", "path": "/entitlement/permission", "value": "maintain"},
	])
	not request.decision.allow with input as f
	expanded := object.union(approver_limits, {"allowed_github_permissions": ["read", "write", "maintain"]})
	request.decision.allow with input as f with data.data.limits as expanded
}

test_unknown_github_kind_denied if {
	f := json.patch(data.fixtures.allow.request.github_read, [
		{"op": "replace", "path": "/entitlement/kind", "value": "organization_owner"},
	])
	not request.decision.allow with input as f
}

# FLOW-003: an extension is a new request that needs approval and shares the
# grant's verified broker-owned edge; a plain request onto it stays denied.
test_extension_shares_verified_edge if {
	base := data.fixtures.allow.request.mock_read
	shared := object.union(base.ownership, {"provider_edge": "BROKER_OWNED_VERIFIED"})
	f := object.union(base, {"action": "extension.create", "ownership": shared})
	d := request.decision with input as f with data.data.limits as approver_limits
	d.allow
	d.requires_approval
	not request.decision.allow with input as object.union(f, {"action": "request.create"})
	not request.decision.allow with input as object.union(base, {"action": "extension.create"})
}

# The bundle names no approver group: an otherwise allowed request is denied
# with a clear reason instead of creating a request nobody can approve.
test_no_approver_group_denied if {
	d := request.decision with input as data.fixtures.allow.request.github_read
	d.allow == false
	d.required_approvers == []
	d.reasons == ["no approver group configured"]
}

test_bundle_has_no_approver_group if {
	lib.limits.approver_groups == []
}

# Most specific non-empty list wins, replacing the others: catalog > scope > provider > global.
precedence_limits := object.union(lib.limits, {
	"approver_groups": ["group:global@example.com"],
	"approver_groups_by_provider": {"aws": ["group:aws@example.com"], "github": ["group:gh@example.com"]},
	"approver_groups_by_scope": {"111122223333": ["group:acct@example.com"]},
	"approver_groups_by_catalog": {"read-logs": ["group:catalog@example.com"]},
})

aws_request := data.fixtures.allow.request.aws_user_policy

with_resource(f, extra) := object.union(f, {"resource": object.union(f.resource, extra)})

test_precedence_global if {
	d := request.decision with input as data.fixtures.allow.request.mock_read with data.data.limits as precedence_limits
	d.required_approvers == ["group:global@example.com"]
}

test_precedence_provider if {
	d := request.decision with input as aws_request with data.data.limits as precedence_limits
	d.required_approvers == ["group:aws@example.com"]
}

test_precedence_scope if {
	f := with_resource(aws_request, {"scope_key": "111122223333"})
	d := request.decision with input as f with data.data.limits as precedence_limits
	d.required_approvers == ["group:acct@example.com"]
}

test_precedence_catalog if {
	f := with_resource(aws_request, {"scope_key": "111122223333", "catalog_id": "read-logs"})
	d := request.decision with input as f with data.data.limits as precedence_limits
	d.required_approvers == ["group:catalog@example.com"]
}

test_precedence_unmatched_keys_fall_through if {
	f := with_resource(aws_request, {"scope_key": "999988887777", "catalog_id": "other"})
	d := request.decision with input as f with data.data.limits as precedence_limits
	d.required_approvers == ["group:aws@example.com"]
}

test_specific_rule_without_global if {
	only_provider := object.union(lib.limits, {"approver_groups_by_provider": {"aws": ["group:aws@example.com"]}})
	d := request.decision with input as aws_request with data.data.limits as only_provider
	d.allow
	d.required_approvers == ["group:aws@example.com"]
	m := request.decision with input as data.fixtures.allow.request.mock_read with data.data.limits as only_provider
	m.reasons == ["no approver group configured"]
}
