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
		"gemini-helium",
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
	every path in ["scripts/helper.py", "scripts/helper.sh", "scripts/helper.mjs", "scripts/helper.mts", "scripts/helper.cts", "bin/helper"] {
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

test_wildcard_bind_denied if {
	bad := object.union(valid_input, {"bind_hosts": ["0.0.0.0"]})
	not harness.allow with input as bad
}

test_broker_port_denied if {
	bad := object.union(valid_input, {"bound_ports": [4001]})
	not harness.allow with input as bad
}

test_port_out_of_range_denied if {
	every port in [0, -1, 0.5, 1.5, 65536] {
		bad := object.union(valid_input, {"bound_ports": [port]})
		not harness.allow with input as bad
		some msg in harness.deny with input as bad
		msg == sprintf("bound_ports entries must be integers from 1 to 65535, got %v", [port])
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

	# The published identifier has no version number.
	not harness.allow with input as object.union(valid_input, {"active_models": ["gemini-4-helium"]})
}

# Lowercasing U+0130 gives an ASCII "i", so a case-folded match would allow both spellings.
test_respelled_allowed_model_denied if {
	every model in ["GEMINI-HELIUM", "gemini-hel\u0130um"] {
		bad := object.union(valid_input, {"active_models": [model]})
		not harness.allow with input as bad
		some msg in harness.deny with input as bad
		msg == sprintf("model outside Frontier Triad allowlist forbidden in active config: %s", [model])
	}
}

# `deny` is asserted too: `allow` alone would stay false if only the `deny` rule of a field were missing.
test_each_missing_or_empty_field_denied if {
	every field in object.keys(valid_input) {
		bad := object.remove(valid_input, [field])
		not harness.allow with input as bad
		count(harness.deny) > 0 with input as bad
	}
	every field in ["dependencies", "bind_hosts", "bound_ports", "active_models"] {
		bad := object.union(valid_input, {field: []})
		not harness.allow with input as bad
		count(harness.deny) > 0 with input as bad
	}
	every bad in [{"adr_count": 9}, {"dependencies": [" langchain"]}] {
		not harness.allow with input as object.union(valid_input, bad)
		count(harness.deny) > 0 with input as object.union(valid_input, bad)
	}
}
