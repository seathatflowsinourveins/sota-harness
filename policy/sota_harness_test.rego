package sota.harness_test

import rego.v1

import data.sota.harness

valid_input := {
	"non_test_py_files": [],
	"dependencies": ["pytest", "pytest-xdist", "pydantic", "ruff", "ty", "zensical"],
	"bind_hosts": ["127.0.0.1"],
	"bound_ports": [11434, 20128],
	"adr_count": 10,
	"active_models": ["claude-opus-5-6", "claude-sonnet-5-6", "gpt-6.3-astra", "gemini-4-neon", "embeddinggemma-2:740m"],
}

test_valid_baseline_allowed if {
	harness.allow with input as valid_input
	count(harness.deny) == 0 with input as valid_input
}

test_non_test_py_denied if {
	bad := object.union(valid_input, {"non_test_py_files": ["scripts/helper.py"]})
	not harness.allow with input as bad
	count(harness.deny) > 0 with input as bad
}

test_banned_dep_denied if {
	bad := object.union(valid_input, {"dependencies": ["litellm"]})
	not harness.allow with input as bad
}

test_wildcard_bind_denied if {
	bad := object.union(valid_input, {"bind_hosts": ["0.0.0.0"]})
	not harness.allow with input as bad
}

test_broker_port_denied if {
	bad := object.union(valid_input, {"bound_ports": [4001]})
	not harness.allow with input as bad
}

test_wrong_adr_count_denied if {
	bad := object.union(valid_input, {"adr_count": 11})
	not harness.allow with input as bad
}

test_legacy_model_denied if {
	bad := object.union(valid_input, {"active_models": ["claude-opus-5-5"]})
	not harness.allow with input as bad
	bad_dot := object.union(valid_input, {"active_models": ["claude-opus-5.5"]})
	not harness.allow with input as bad_dot
}
