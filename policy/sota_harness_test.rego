package sota.harness_test

import rego.v1

import data.sota.harness

valid_input := {
	"non_test_script_files": [],
	"dependencies": ["pytest", "pytest-xdist", "pydantic", "ruff", "ty", "zensical"],
	"bind_hosts": ["127.0.0.1"],
	"bound_ports": [9210, 11434, 15020, 15021, 20128],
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

# The input is refused, and `msgs` are all the reasons for it, so no other rule hides a broken one.
denied_only_for(fields, msgs) if {
	bad := object.union(valid_input, fields)
	not harness.allow with input as bad
	harness.deny == msgs with input as bad
}

allowed_with(fields) if {
	good := object.union(valid_input, fields)
	harness.allow with input as good
	count(harness.deny) == 0 with input as good
}

test_missing_or_empty_input_denied if {
	not harness.allow
	not harness.allow with input as {}
	not harness.allow with input as []
}

test_missing_field_denied if {
	every field in ["non_test_script_files", "dependencies", "bind_hosts", "bound_ports", "active_models"] {
		bad := object.remove(valid_input, [field])
		not harness.allow with input as bad
		harness.deny == {sprintf("missing required array field: %s", [field])} with input as bad
		denied_only_for({field: "x"}, {sprintf("missing required array field: %s", [field])})
	}
	bad_count := object.remove(valid_input, ["adr_count"])
	not harness.allow with input as bad_count
	harness.deny == {"missing required numeric field: adr_count"} with input as bad_count
}

test_empty_array_denied if {
	every field in ["dependencies", "bind_hosts", "bound_ports", "active_models"] {
		denied_only_for({field: []}, {sprintf("%s array must be non-empty", [field])})
	}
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

test_every_non_test_script_is_reported if {
	denied_only_for({"non_test_script_files": ["scripts/a.py", "bin/b"]}, {
		"zero self-invention violation: non-test script file scripts/a.py is forbidden outside tests/",
		"zero self-invention violation: non-test script file bin/b is forbidden outside tests/",
	})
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

# The names are written out, so a name that is lost from the policy fails here.
test_every_banned_package_denied if {
	every name in [
		"litellm", "langchain", "langchain-core", "langgraph", "crewai", "autogen", "autogen-agentchat", "autogen-core",
		"autogen-ext", "pyautogen", "semantic-kernel", "yfinance", "backtrader", "vectorbt", "ta-lib", "streamlit",
		"dash", "ccxt",
	] {
		denied_only_for({"dependencies": ["pytest", name]}, {sprintf("banned package in dependencies: %s", [name])})
	}
}

test_respelled_banned_package_denied if {
	every dep in [
		"LITELLM",
		"  litellm\t",
		"litellm\n",
		"litellm >= 1.0",
		"litellm>=1.0",
		"litellm==1.0",
		"litellm<2",
		"litellm!=1.0",
		"litellm~=1.0",
		"litellm; python_version >= '3.13'",
		"LiteLLM [proxy] == 1.0",
		"litellm @ https://example.org/litellm-1.0.0-py3-none-any.whl",
		"litellm@https://example.org/x.whl",
		"semantic_kernel",
		"semantic.kernel",
		"Semantic-_.Kernel[all]>=1",
		"langchain--core",
		"autogen_agentchat",
		"TA.Lib",
		# Lowercasing the Kelvin sign U+212A gives an ASCII "k".
		"bac\u212atrader",
	] {
		denied_only_for({"dependencies": ["pytest", dep]}, {sprintf("banned package in dependencies: %s", [dep])})
	}
}

test_blank_dependency_denied if {
	denied_only_for({"dependencies": ["pytest", " \t"]}, {
		"dependencies entries must be non-empty strings",
		"invalid PEP 508 package name in dependencies:  \t",
	})
}

test_dependency_that_is_no_requirement_denied if {
	every dep in [
		"pytest, litellm",
		"pytest\nlitellm",
		"-litellm",
		"litellm-",
		"lite\u200bllm",
		"\uff4citellm",
		"./litellm",
		"git+https://example.org/litellm",
		"https://example.org/litellm-1.0.0-py3-none-any.whl",
	] {
		denied_only_for({"dependencies": ["pytest", dep]}, {sprintf("invalid PEP 508 package name in dependencies: %s", [dep])})
	}
}

test_similar_package_name_allowed if {
	allowed_with({"dependencies": ["dash-x", "my-litellm", "langchain-community", "talib", "Pydantic_AI.slim[openai]>=2"]})
}

test_loopback_binds_allowed if {
	every hosts in [["127.0.0.1"], ["::1"], ["127.0.0.1", "::1"]] {
		allowed_with({"bind_hosts": hosts})
	}
}

test_non_loopback_bind_denied if {
	every host in [
		"0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0", "::0", "::ffff:0.0.0.0", "*", "", "localhost", "127.0.0.1 ",
		"127.0.0.2", "192.168.1.10", "[::1]", "::1%lo0",
	] {
		msg := sprintf("non-loopback bind host forbidden: %s", [host])
		denied_only_for({"bind_hosts": [host]}, {msg})
		denied_only_for({"bind_hosts": ["127.0.0.1", host, "::1"]}, {msg})
	}
}

# The ports are written out, so a port that is lost from the policy fails here.
test_every_broker_port_denied if {
	every port in [4001, 4002, 7496, 7497, 8796, 8798, 9223] {
		msg := sprintf("forbidden broker/CDP port bound: %v", [port])
		denied_only_for({"bound_ports": [port]}, {msg})
		denied_only_for({"bound_ports": [20128, port, 11434]}, {msg})
	}
}

# JSON can spell 4001 like this. OPA reuses the result of a function for an equal argument, and 4001.0 equals 4001, so
# this check needs a test of its own, and only one of the two spellings.
test_broker_port_spelled_as_a_float_denied if {
	denied_only_for({"bound_ports": [4001.0]}, {"forbidden broker/CDP port bound: 4001"})
}

# The ports are written out, so a port that is lost from the policy fails here.
test_every_research_port_denied if {
	every port in [9240, 9241, 9242] {
		msg := sprintf("forbidden research-corpus XERJ port bound: %v", [port])
		denied_only_for({"bound_ports": [port]}, {msg})
		denied_only_for({"bound_ports": [9210, port, 20128]}, {msg})
	}
}

test_research_port_spelled_as_a_float_denied if {
	denied_only_for({"bound_ports": [9240.0]}, {"forbidden research-corpus XERJ port bound: 9240"})
}

test_ssot_xerj_port_allowed if {
	allowed_with({"bound_ports": [9210]})
	allowed_with({"bound_ports": [9210, 9211, 9212, 11434, 20128]})
}

test_forbidden_port_sets_are_disjoint if {
	count(harness.forbidden_ports & harness.forbidden_research_ports) == 0
}

test_ports_at_the_edges_allowed if {
	allowed_with({"bound_ports": [1, 4000, 4003, 7495, 7498, 8795, 8797, 8799, 9210, 9222, 9224, 9239, 9243, 65535]})
}

test_port_out_of_range_denied if {
	every port in [0, -1, -4001, 0.5, 1.5, 4001.5, 20128.5, 65536] {
		bad := object.union(valid_input, {"bound_ports": [port]})
		not harness.allow with input as bad
		some msg in harness.deny with input as bad
		msg == sprintf("bound_ports entries must be integers from 1 to 65535, got %v", [port])
	}
}

test_wrong_adr_count_denied if {
	every n in [0, -10, 9, 10.5, 11, 100] {
		denied_only_for({"adr_count": n}, {sprintf("bounded ADR count must equal 10, got %v", [n])})
	}
	every n in ["10", null, [10], true] {
		denied_only_for({"adr_count": n}, {"missing required numeric field: adr_count"})
	}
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
