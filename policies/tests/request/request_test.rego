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

test_allow_fixtures if {
	count(data.fixtures.allow.request) > 0
	every f in data.fixtures.allow.request {
		request.decision.allow with input as f
	}
}

test_allow_decision_contract if {
	d := request.decision with input as data.fixtures.allow.request.github_read
	d.requires_approval == true
	d.required_approvers == ["group:platform-approvers@example.com"]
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
	expanded := object.union(lib.limits, {"allowed_github_permissions": ["read", "write", "maintain"]})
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
	d := request.decision with input as f
	d.allow
	d.requires_approval
	not request.decision.allow with input as object.union(f, {"action": "request.create"})
	not request.decision.allow with input as object.union(base, {"action": "extension.create"})
}
