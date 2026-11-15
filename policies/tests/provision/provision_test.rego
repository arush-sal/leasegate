package tests.provision_test

import data.leasegate.provision

test_empty_input_denied if {
	not provision.decision.allow with input as {}
}

test_allow_fixtures if {
	count(data.fixtures.allow.provision) > 0
	every f in data.fixtures.allow.provision {
		provision.decision.allow with input as f
	}
}

test_deny_fixtures if {
	count(data.fixtures.deny.provision) > 0
	every f in data.fixtures.deny.provision {
		not provision.decision.allow with input as f
	}
}

test_malformed_fixtures if {
	count(data.fixtures.malformed.provision) > 0
	every f in data.fixtures.malformed.provision {
		not provision.decision.allow with input as f
	}
}

test_allow_decision_contract if {
	d := provision.decision with input as data.fixtures.allow.provision.github_read
	d.requires_approval == false
	d.max_duration_seconds == 86400
	d.constraints == {"allowed_github_permissions": ["read", "triage", "write"]}
}

test_other_schema_version_denied if {
	f := object.union(data.fixtures.allow.provision.github_read, {"schema_version": "1"})
	not provision.decision.allow with input as f
}

test_broker_owned_edge_denied if {
	f := json.patch(
		data.fixtures.allow.provision.github_read,
		[{"op": "replace", "path": "/ownership/provider_edge", "value": "BROKER_OWNED"}],
	)
	not provision.decision.allow with input as f
}
