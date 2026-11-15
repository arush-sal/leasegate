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

# Codex P1 #3 (T-05): sharing is allowed only onto an exact verified
# broker-owned assignment, which Go reports as BROKER_OWNED_VERIFIED.
test_share_requires_verified_broker_owned_edge if {
	every edge in ["OBSERVED", "BROKER_OWNED", "UNKNOWN"] {
		f := json.patch(
			data.fixtures.allow.provision.share_broker_owned_verified,
			[{"op": "replace", "path": "/ownership/provider_edge", "value": edge}],
		)
		not provision.decision.allow with input as f
	}
}

test_share_still_requires_non_tf if {
	every tf in ["PROTECTED_TF", "UNKNOWN"] {
		f := json.patch(
			data.fixtures.allow.provision.share_broker_owned_verified,
			[{"op": "replace", "path": "/ownership/terraform", "value": tf}],
		)
		not provision.decision.allow with input as f
	}
}

test_share_still_enforces_duration_limit if {
	f := json.patch(
		data.fixtures.allow.provision.share_broker_owned_verified,
		[{"op": "replace", "path": "/duration_seconds", "value": 86401}],
	)
	not provision.decision.allow with input as f
}
