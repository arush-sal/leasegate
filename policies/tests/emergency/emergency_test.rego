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
