package sota.harness_test

import rego.v1

import data.sota.harness

valid_input := {
	"non_test_script_files": [],
	"dependencies": ["pytest", "pytest-xdist", "pydantic", "ruff", "ty", "zensical"],
	"bind_hosts": ["127.0.0.1"],
	"bound_ports": [11434, 15020, 15021, 20128],
	"adr_count": 10,
	"active_models": [
		"claude-opus-5-6",
		"claude-sonnet-5-6",
		"gpt-6.3-astra",
		"gemini-4-neon",
		"gemini-4-carbon",
		"gemini-4-hydrogen",
		"embeddinggemma-2:740m",
	],
}

test_valid_baseline_allowed if {
	harness.allow with input as valid_input
	count(harness.deny) == 0 with input as valid_input
}

test_empty_partial_input_denied_fail_closed if {
	not harness.allow with input as {"adr_count": 10}
	count(harness.deny) > 0 with input as {"adr_count": 10}
}

test_non_string_and_non_number_elements_denied if {
	not harness.allow with input as object.union(valid_input, {"dependencies": [null]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["   "]})
	not harness.allow with input as object.union(valid_input, {"bound_ports": ["4001"]})
	not harness.allow with input as object.union(valid_input, {"bind_hosts": [null]})
	not harness.allow with input as object.union(valid_input, {"active_models": [null]})
}

test_non_test_scripts_denied if {
	every path in ["scripts/helper.py", "scripts/helper.sh", "scripts/helper.mjs", "bin/helper"] {
		bad := object.union(valid_input, {"non_test_script_files": [path]})
		not harness.allow with input as bad
		some msg in harness.deny with input as bad
		contains(msg, sprintf("non-test script file %s is forbidden", [path]))
	}
}

test_non_test_script_files_shape_denied if {
	not harness.allow with input as object.remove(valid_input, ["non_test_script_files"])
	bad := object.union(valid_input, {"non_test_script_files": [123]})
	not harness.allow with input as bad
	"non_test_script_files entries must be strings, got 123" in harness.deny with input as bad
}

test_banned_dep_normalized_and_extras_denied if {
	not harness.allow with input as object.union(valid_input, {"dependencies": ["langchain_core"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["LangChain.Core"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["TA_Lib"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["langchain[openai]>=1"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["langchain(>=1)"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["langchain@https://example.org/langchain-1.0.0-py3-none-any.whl"]})
	not harness.allow with input as object.union(valid_input, {"dependencies": ["not a valid!"]})
}

test_only_loopback_binds_allowed if {
	harness.allow with input as object.union(valid_input, {"bind_hosts": ["127.0.0.1", "::1"]})
	every host in ["0.0.0.0", "::", "127.0.0.2", "192.168.1.5", "localhost", ""] {
		bad := object.union(valid_input, {"bind_hosts": ["127.0.0.1", host]})
		harness.deny == {sprintf("non-loopback bind host forbidden: %s", [host])} with input as bad
	}
}

test_every_broker_port_denied if {
	every port in [4001, 4002, 7496, 7497, 8796, 8798, 9223] {
		bad := object.union(valid_input, {"bound_ports": [20128, port]})
		harness.deny == {sprintf("forbidden broker/CDP port bound: %d", [port])} with input as bad
	}
}

test_wrong_adr_count_denied if {
	bad := object.union(valid_input, {"adr_count": 11})
	not harness.allow with input as bad
}

test_unlisted_legacy_models_denied if {
	not harness.allow with input as object.union(valid_input, {"active_models": ["gpt-4o"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5-5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5.5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-fable-5-2"]})
}
