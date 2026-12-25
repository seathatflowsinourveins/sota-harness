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

# With no reason, the message that CI prints for a denied input would be empty.
test_input_that_is_no_object_denied_with_a_reason if {
	harness.deny == {"input must be an object"}
	every bad in [null, true, 10, "x", [], [valid_input]] {
		not harness.allow with input as bad
		harness.deny == {"input must be an object"} with input as bad
	}
}

test_unknown_field_denied if {
	every field in ["bind_host", "Bind_Hosts", "bind_hosts ", "bind-hosts", "images", ""] {
		denied_only_for({field: ["0.0.0.0"]}, {sprintf("unknown input field: %s", [field])})
	}
	denied_only_for({"b": null, "a": false}, {"unknown input field: a", "unknown input field: b"})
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

# Each value is put next to a valid one, so a check of only the first entry fails here.
test_entry_of_another_type_denied if {
	every bad in [null, true, false, [], ["127.0.0.1"], {}, {"0": "127.0.0.1"}] {
		every field in ["non_test_script_files", "dependencies", "bind_hosts", "active_models"] {
			entries := array.concat(valid_input[field], [bad])
			denied_only_for({field: entries}, {sprintf("%s entries must be strings, got %v", [field, bad])})
		}
		msg := sprintf("bound_ports entries must be numbers, got %v", [bad])
		denied_only_for({"bound_ports": [20128, bad]}, {msg})
	}
	every field in ["dependencies", "bind_hosts", "active_models"] {
		entries := array.concat(valid_input[field], [10])
		denied_only_for({field: entries}, {sprintf("%s entries must be strings, got 10", [field])})
	}
	denied_only_for({"bound_ports": [20128, "20128"]}, {"bound_ports entries must be numbers, got 20128"})
}

test_repeated_entry_changes_nothing if {
	every field in ["dependencies", "bind_hosts", "bound_ports", "active_models"] {
		allowed_with({field: array.concat(valid_input[field], valid_input[field])})
	}
	denied_only_for({"dependencies": ["litellm", "pytest", "litellm"]}, {"banned package in dependencies: litellm"})
	denied_only_for({"bind_hosts": ["::", "::1", "::"]}, {"non-loopback bind host forbidden: ::"})
	denied_only_for({"bound_ports": [4001, 20128, 4001]}, {"forbidden broker/CDP port bound: 4001"})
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

test_malformed_requirement_denied if {
	every dep in [
		"pytest==1, litellm",
		"pytest==1 litellm",
		"pytest; litellm",
		"pytest; litellm>=1",
		"pytest @ litellm",
		"pytest @ https://example.org/x.whl litellm",
		"pytest[a b]",
		"pytest[xdist",
		"pytest(>=9",
		"pytest>=",
		"pytest=9",
		"pytest=>9",
		"pytest>9<10",
		"pytest @",
		"pytest;",
		"pytest>=9 # comment",
		"pytest>=${VERSION}",
		"pytest\n>=9",
		"pytest>=9\u0000",
		"pytest>=9\u2028",
		"pytest\u00a0",
		"pytest==1,litellm",
		"pytest>=9;litellm",
		"pytest>=9/litellm",
		"pytest>=9(litellm",
		"pytest(litellm)",
		"pytest>=9#comment",
		"pytest>=$VERSION",
		"pytest>=9.",
		"pytest>=litellm",
		"pytest==.9",
		"pytest>=9-",
		"pytest==9+",
		"pytest>=9,,",
		"pytest[a],>=9",
		"pytest[a,]",
		"pytest[a][b]",
		"pytest[-a]",
		"pytest; '",
		"pytest; python_version",
		"pytest; python_version >=",
		"pytest; python_version >= '3.13",
		"pytest; python_version >= '3.13' and",
		"pytest; python_version >= '3.13\u0000'",
		"pytest; python_version >= '3.13' litellm",
		"pytest; python_version >= '3.13', litellm>=1",
		"pytest; python_version >= '3.13' ; litellm",
		"pytest; python_version >= '3.13' # comment",
		"pytest; langchain_core",
		"pytest; packaging",
		"pytest; litellm in 'x'",
		"pytest; litellm >= '1'",
		"pytest; Python_Version >= '3.13'",
		"pytest; python_version>='3.13'andos_name=='x'",
		"pytest; python_version not'3.13'",
		"pytest @ https://example.org/x.whl; python_version >= '3.13'",
		"pytest @ https://example.org/x.whl ; litellm",
		"pytest[\u212a]",
		"\u212aeras>=3",
		"s\u0130x",
	] {
		denied_only_for({"dependencies": ["ruff", dep]}, {sprintf("malformed requirement in dependencies: %s", [dep])})
	}
}

test_well_formed_requirement_allowed if {
	allowed_with({"dependencies": [
		" pytest\t",
		"pytest\n",
		"pytest[]",
		"PyTest [a , B_c] >= 9 , < 10",
		"pytest()",
		"pytest (>=9,<10)",
		"pytest>=9,",
		"pytest==9.*",
		"pytest~=9.2",
		"pytest!=9.1",
		"pytest===9.2.0",
		"pytest==1!9.2.0rc1.post2.dev3+Local.7-x_y",
		"pytest>=9;python_version>='3.13'",
		"pytest; python_version >= \"3.13\"",
		"pytest; '3.13' <= python_version and 'x' not in os_name or extra in 'a b'",
		"pytest @ file:///srv/pytest.whl",
		"pytest @ file:///srv/M\u00fcller/pytest.whl ; platform_version != '\u00fc'",
		"pytest; os.name in 'posix' and sys.platform!='win32' or 'a'not  in extras",
		"pytest ; (os_name == \"posix\" or extra == 'x') and python_version >= '3.13'",
		"pytest @ https://example.org/pytest-9.2.0-py3-none-any.whl ; python_version >= '3.13'",
		"pytest@git+https://example.org/pytest@9.2.0#egg=pytest",
	]})
}

# `===` compares plain text, so what follows it is no version in the sense of PEP 440.
test_any_text_after_arbitrary_equality_allowed if {
	every text in [
		"nightly", " nightly", "\tnightly ", "9.2.0", "9.", ".9", "9+", "litellm", "2026-12-24", "$VERSION", "../x", "a#b",
		"a(b", "'a'", "*", "=9", ">=9", "\u00fc", "nightly,", "nightly,>=1", "nightly , ===weekly",
		"nightly; os_name == 'x'", "nightly ; os_name == 'x'",
	] {
		allowed_with({"dependencies": [concat("", ["demo===", text])]})
	}
	allowed_with({"dependencies": ["demo (===nightly)", "demo[a](=== nightly , >=1) ; os_name == 'x'"]})
}

test_arbitrary_equality_without_one_text_denied if {
	every text in [
		"", " ", ",", ";", ")", ",nightly", "nightly build", "nightly litellm", "nightly,litellm", "nightly, litellm",
		"nightly)", "nightly;", "nightly; litellm", "nightly\u00a0litellm", "nightly\u2028litellm",
	] {
		dep := concat("", ["demo===", text])
		denied_only_for({"dependencies": ["ruff", dep]}, {sprintf("malformed requirement in dependencies: %s", [dep])})
	}
	denied_only_for(
		{"dependencies": ["demo===nightly\nlitellm"]},
		{"invalid PEP 508 package name in dependencies: demo===nightly\nlitellm"},
	)
}

test_version_form_after_every_other_operator if {
	every operator in ["==", "!=", "<=", ">=", "<", ">", "~="] {
		every text in [
			"9.2", " v9.2", "1!9.2", "9.2.0.1", "9.2a1", "9.2.RC-2", "9.2-alpha", "9.2_preview.3", "9.2-1", "9.2.post1",
			"9.2-r4", "9.2POST", "9.2.dev3", "9.2rc1.post2.dev3",
		] {
			allowed_with({"dependencies": [concat("", ["demo", operator, text])]})
		}
		every text in [
			"", "nightly", "litellm", "$VERSION", ".9", "9.", "9-", "9+", "9..2", "9_2", "9.2x", "9.2-nightly", "9!", "!9",
			"9.2.*.*", "9.2rc1.*", "9.2.*rc1", "9.2+", "9.2+a..b", "9.2+a.*", "9.2.po\u017ft1", "\u0669.2", "9.2\u0000",
		] {
			dep := concat("", ["demo", operator, text])
			denied_only_for({"dependencies": ["ruff", dep]}, {sprintf("malformed requirement in dependencies: %s", [dep])})
		}
	}
}

test_wildcard_and_local_version_only_after_equality if {
	every text in ["9.2.*", "9.2+local.7", "9.2rc1+Local-7_x"] {
		every operator in ["==", "!="] {
			allowed_with({"dependencies": [concat("", ["demo", operator, text])]})
		}
		every operator in ["<=", ">=", "<", ">", "~="] {
			dep := concat("", ["demo", operator, text])
			denied_only_for({"dependencies": ["ruff", dep]}, {sprintf("malformed requirement in dependencies: %s", [dep])})
		}
	}
}

test_compatible_release_needs_two_numbers if {
	every text in ["9", "v9", "1!9", "9a1", "9.post1", "9.dev1"] {
		allowed_with({"dependencies": [concat("", ["demo>=", text])]})
		dep := concat("", ["demo~=", text])
		denied_only_for({"dependencies": ["ruff", dep]}, {sprintf("malformed requirement in dependencies: %s", [dep])})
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
		"127.0.0.2", "192.168.1.10", "[::1]", "::1%lo0", "0", "0.0", "0x0", "0::0", "::0.0.0.0", "0000::", "::%lo0",
		"::/0", "[::]:20128", " ::", "::\n", " ", "\t", "0.0.0.0 ", "127.0.0.1,0.0.0.0", "127.0.0.1\n", "127.0.0.1\u0000",
		"127.1", "\uff11\uff12\uff17.0.0.1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1",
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

test_ports_at_the_edges_allowed if {
	allowed_with({"bound_ports": [1, 4000, 4003, 7495, 7498, 8795, 8797, 8799, 9222, 9224, 65535]})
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
	every n in [0, -10, 9, 9.99, 10.01, 10.5, 11, 100] {
		denied_only_for({"adr_count": n}, {sprintf("bounded ADR count must equal 10, got %v", [n])})
	}
	every n in ["10", "", null, [10], [], {"n": 10}, true, false] {
		denied_only_for({"adr_count": n}, {"missing required numeric field: adr_count"})
	}
}

test_unlisted_legacy_models_denied if {
	not harness.allow with input as object.union(valid_input, {"active_models": ["gpt-4o"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5-5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-opus-5.5"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["claude-fable-5-2"]})

	not harness.allow with input as object.union(valid_input, {"active_models": [""]})
	not harness.allow with input as object.union(valid_input, {"active_models": [" gpt-6.3-astra"]})
	not harness.allow with input as object.union(valid_input, {"active_models": ["gpt-6.3-astra\n"]})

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
