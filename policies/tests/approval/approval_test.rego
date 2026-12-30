package tests.approval_test

import data.leasegate.approval

test_empty_input_denied if {
	not approval.decision.allow with input as {}
}

test_allow_fixtures if {
	count(data.fixtures.allow.approval) > 0
	every f in data.fixtures.allow.approval {
		approval.decision.allow with input as f
	}
}

test_deny_fixtures if {
	count(data.fixtures.deny.approval) > 0
	every f in data.fixtures.deny.approval {
		not approval.decision.allow with input as f
	}
}

test_malformed_fixtures if {
	count(data.fixtures.malformed.approval) > 0
	every f in data.fixtures.malformed.approval {
		not approval.decision.allow with input as f
	}
}

# The approver may shorten the request, never lengthen it or exceed the provider limit.
test_max_is_requested_duration if {
	d := approval.decision with input as data.fixtures.allow.approval.approver_in_group
	d.max_duration_seconds == 21600
	d.requires_approval == false
}

test_max_capped_by_provider_limit if {
	f := json.patch(data.fixtures.allow.approval.approver_in_group, [
		{"op": "replace", "path": "/request/requested_duration_seconds", "value": 172800},
		{"op": "replace", "path": "/duration_seconds", "value": 86400},
	])
	d := approval.decision with input as f
	d.max_duration_seconds == 86400
}

test_missing_request_denied if {
	f := object.remove(data.fixtures.allow.approval.approver_in_group, ["request"])
	not approval.decision.allow with input as f
}

test_request_entrypoint_inputs_denied if {
	every f in data.fixtures.allow.request {
		not approval.decision.allow with input as f
	}
}

# GH-013: a normal approver may approve a temporary team request.
test_normal_approver_temp_team if {
	f := data.fixtures.allow.approval.github_temp_team
	not "admin" in f.actor.roles
	approval.decision.allow with input as f
}

# A named approver may be listed by verified email ("user:<email>"); matching is case-insensitive on the actor side.
test_named_email_case_insensitive if {
	f := json.patch(
		data.fixtures.allow.approval.named_email,
		[{"op": "replace", "path": "/actor/email", "value": "Approver@Example.com"}],
	)
	approval.decision.allow with input as f
}

# No email on the actor never matches an email principal.
test_named_email_missing_email_denied if {
	f := json.patch(data.fixtures.allow.approval.named_email, [{"op": "remove", "path": "/actor/email"}])
	not approval.decision.allow with input as f
}
