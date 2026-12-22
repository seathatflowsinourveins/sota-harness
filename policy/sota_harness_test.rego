package sota.harness_test

import rego.v1

import data.sota.harness

valid_input := {
	"non_test_py_files": [],
	"non_test_script_files": [],
	"dependencies": ["pytest", "pytest-xdist", "pydantic", "ruff", "ty", "zensical"],
	"bind_hosts": ["127.0.0.1"],
	"bound_ports": [11434, 15010, 15020, 15021, 20128],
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

test_non_test_py_denied if {
	bad := object.union(valid_input, {"non_test_py_files": ["scripts/helper.py"]})
	not harness.allow with input as bad
	count(harness.deny) > 0 with input as bad
}

test_non_test_scripts_denied if {
	not harness.allow with input as object.remove(valid_input, ["non_test_script_files"])
	not harness.allow with input as object.union(valid_input, {"non_test_script_files": [null]})
	not harness.allow with input as object.union(valid_input, {"non_test_script_files": ["scripts/run.sh"]})
	not harness.allow with input as object.union(valid_input, {"non_test_script_files": ["tools/check.mjs"]})
	not harness.allow with input as object.union(valid_input, {"non_test_script_files": ["tools/gen.ts"]})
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

test_unlisted_legacy_models_denied if {
	not harness.allow with input as object.union(valid_input, {"active_models": ["gpt-4o"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5-5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5.5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-fable-5-2"]})
}
