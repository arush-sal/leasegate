package tests.configuration_test

import data.leasegate.configuration

test_empty_input_denied if {
	not configuration.decision.allow with input as {}
}

test_allow_fixtures if {
	count(data.fixtures.allow.configuration) > 0
	every f in data.fixtures.allow.configuration {
		configuration.decision.allow with input as f
	}
}

test_deny_fixtures if {
	count(data.fixtures.deny.configuration) > 0
	every f in data.fixtures.deny.configuration {
		not configuration.decision.allow with input as f
	}
}

test_request_inputs_denied if {
	every f in data.fixtures.allow.request {
		not configuration.decision.allow with input as f
	}
}

test_unmap_any_provider if {
	f := json.patch(
		data.fixtures.allow.configuration.identity_unmap,
		[{"op": "replace", "path": "/resource/provider", "value": "mock"}],
	)
	configuration.decision.allow with input as f
}
