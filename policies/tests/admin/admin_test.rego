package tests.admin_test

import data.leasegate.admin

test_empty_input_denied if {
	not admin.decision.allow with input as {}
}

test_allow_fixtures if {
	count(data.fixtures.allow.admin) > 0
	every f in data.fixtures.allow.admin {
		admin.decision.allow with input as f
	}
}

test_deny_fixtures if {
	count(data.fixtures.deny.admin) > 0
	every f in data.fixtures.deny.admin {
		not admin.decision.allow with input as f
	}
}

test_terraform_protected_revoke_denied if {
	f := object.union(data.fixtures.allow.admin.revoke_broker_owned, {"ownership": {
		"terraform": "PROTECTED_TF",
		"provider_edge": "BROKER_OWNED",
		"evidence_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}})
	not admin.decision.allow with input as f
}
