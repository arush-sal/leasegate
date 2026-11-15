package tests.emergency_test

import data.leasegate.emergency

test_empty_input_denied if {
	not emergency.decision.allow with input as {}
}

test_allow_fixtures if {
	count(data.fixtures.allow.emergency) > 0
	every f in data.fixtures.allow.emergency {
		emergency.decision.allow with input as f
	}
}

test_allow_capped_at_one_hour if {
	d := emergency.decision with input as data.fixtures.allow.emergency.admin_one_hour
	d.max_duration_seconds == 3600
	d.requires_approval == false
}

test_deny_fixtures if {
	count(data.fixtures.deny.emergency) > 0
	every f in data.fixtures.deny.emergency {
		not emergency.decision.allow with input as f
	}
}

test_one_second_over_cap_denied if {
	f := object.union(data.fixtures.allow.emergency.admin_one_hour, {"duration_seconds": 3601})
	not emergency.decision.allow with input as f
}

test_malformed_fixtures if {
	count(data.fixtures.malformed.emergency) > 0
	every f in data.fixtures.malformed.emergency {
		not emergency.decision.allow with input as f
	}
}

# The 3600 s cap is hard-coded: raising the data value must not raise it.
test_data_cannot_raise_cap if {
	raised := object.union(data.data.limits, {"emergency_max_seconds": 7200})
	f := object.union(data.fixtures.allow.emergency.admin_one_hour, {"duration_seconds": 3601})
	not emergency.decision.allow with input as f with data.data.limits as raised
	d := emergency.decision with input as data.fixtures.allow.emergency.admin_one_hour with data.data.limits as raised
	d.max_duration_seconds == 3600
}

test_data_can_lower_cap if {
	lowered := object.union(data.data.limits, {"emergency_max_seconds": 1800})
	f := data.fixtures.allow.emergency.admin_one_hour
	not emergency.decision.allow with input as f with data.data.limits as lowered
}

test_missing_cap_data_denied if {
	missing := object.remove(data.data.limits, {"emergency_max_seconds"})
	f := data.fixtures.allow.emergency.admin_one_hour
	not emergency.decision.allow with input as f with data.data.limits as missing
}

test_allow_returns_permission_ceiling if {
	d := emergency.decision with input as data.fixtures.allow.emergency.admin_one_hour
	d.constraints == {"allowed_github_permissions": ["read", "triage", "write"]}
}

# An emergency grant is never created onto a shareable edge at request time.
test_verified_broker_owned_edge_denied if {
	f := json.patch(
		data.fixtures.allow.emergency.admin_one_hour,
		[{"op": "replace", "path": "/ownership/provider_edge", "value": "BROKER_OWNED_VERIFIED"}],
	)
	not emergency.decision.allow with input as f
}

# FLOW-004: at most limits.emergency_max_per_day emergency grants per beneficiary per 24 h.
test_daily_cap if {
	f := data.fixtures.allow.emergency.admin_one_hour
	emergency.decision.allow with input as object.union(f, {"emergency": {"recent_count": 2}})
	not emergency.decision.allow with input as object.union(f, {"emergency": {"recent_count": 3}})
	not emergency.decision.allow with input as object.remove(f, {"emergency"})
}

test_missing_daily_cap_data_denied if {
	missing := object.remove(data.data.limits, {"emergency_max_per_day"})
	f := data.fixtures.allow.emergency.admin_one_hour
	not emergency.decision.allow with input as f with data.data.limits as missing
}

# FLOW-004 emergency templates are aws catalog items: aws is allowed within its permission map.
test_aws_template_allowed if {
	review := {"requires_ack": false, "digest": "sha256:x", "trust": null, "analyses": []}
	edge := "aws/111122223333/iam/group-member/devs/bob"
	f := object.union(data.fixtures.allow.emergency.admin_one_hour, {
		"resource": {"provider": "aws", "resource_keys": ["aws/111122223333/iam/group/devs"], "edge_key": edge},
		"entitlement": {"kind": "iam_group_member", "permission": "member"},
		"iam": {"acknowledged": false, "review": review},
	})
	emergency.decision.allow with input as f
	attach := {"entitlement": {"kind": "iam_group_member", "permission": "attach"}}
	not emergency.decision.allow with input as object.union(f, attach)
}
