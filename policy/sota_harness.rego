package sota.harness

import rego.v1

banned_packages := {
	"litellm",
	"langchain",
	"langchain-core",
	"langgraph",
	"crewai",
	"autogen",
	"pyautogen",
	"semantic-kernel",
	"yfinance",
	"backtrader",
	"vectorbt",
	"ta-lib",
	"streamlit",
	"dash",
	"ccxt",
}

allowed_active_models := {
	"claude-opus-5-6",
	"claude-sonnet-5-6",
	"gpt-6.3-astra",
	"gemini-4-neon",
	"gemini-4-carbon",
	"gemini-4-hydrogen",
	"embeddinggemma-2:740m",
}

forbidden_ports := {4001, 4002, 7496, 7497, 8796, 8798, 9223}

allowed_hosts := {"127.0.0.1", "::1"}

default allow := false

normalize_pkg(name) := regex.replace(regex.replace(lower(trim_space(name)), `[\s\[(<>=!~;@].*$`, ""), `[-_.]+`, "-")

allow if {
	is_array(input.non_test_py_files)
	is_array(input.non_test_script_files)
	is_array(input.dependencies)
	count(input.dependencies) > 0
	is_array(input.bind_hosts)
	count(input.bind_hosts) > 0
	is_array(input.bound_ports)
	count(input.bound_ports) > 0
	is_array(input.active_models)
	count(input.active_models) > 0
	is_number(input.adr_count)
	input.adr_count == 10
	count(deny) == 0
}

deny contains msg if {
	not is_array(object.get(input, "non_test_py_files", null))
	msg := "missing required array field: non_test_py_files"
}

deny contains msg if {
	not is_array(object.get(input, "non_test_script_files", null))
	msg := "missing required array field: non_test_script_files"
}

deny contains msg if {
	not is_array(object.get(input, "dependencies", null))
	msg := "missing required array field: dependencies"
}

deny contains msg if {
	is_array(input.dependencies)
	count(input.dependencies) == 0
	msg := "dependencies array must be non-empty"
}

deny contains msg if {
	not is_array(object.get(input, "bind_hosts", null))
	msg := "missing required array field: bind_hosts"
}

deny contains msg if {
	is_array(input.bind_hosts)
	count(input.bind_hosts) == 0
	msg := "bind_hosts array must be non-empty"
}

deny contains msg if {
	not is_array(object.get(input, "bound_ports", null))
	msg := "missing required array field: bound_ports"
}

deny contains msg if {
	is_array(input.bound_ports)
	count(input.bound_ports) == 0
	msg := "bound_ports array must be non-empty"
}

deny contains msg if {
	not is_array(object.get(input, "active_models", null))
	msg := "missing required array field: active_models"
}

deny contains msg if {
	is_array(input.active_models)
	count(input.active_models) == 0
	msg := "active_models array must be non-empty"
}

deny contains msg if {
	not is_number(object.get(input, "adr_count", null))
	msg := "missing required numeric field: adr_count"
}

deny contains msg if {
	some x in input.non_test_py_files
	not is_string(x)
	msg := sprintf("non_test_py_files entries must be strings, got %v", [x])
}

deny contains msg if {
	some path in input.non_test_py_files
	is_string(path)
	msg := sprintf("zero self-invention violation: non-test Python file %s is forbidden", [path])
}

deny contains msg if {
	some x in input.non_test_script_files
	not is_string(x)
	msg := sprintf("non_test_script_files entries must be strings, got %v", [x])
}

deny contains msg if {
	some path in input.non_test_script_files
	is_string(path)
	msg := sprintf("zero self-invention violation: custom non-test script %s is forbidden", [path])
}

deny contains msg if {
	some dep in input.dependencies
	not is_string(dep)
	msg := sprintf("dependencies entries must be strings, got %v", [dep])
}

deny contains msg if {
	some dep in input.dependencies
	is_string(dep)
	count(trim_space(dep)) == 0
	msg := "dependencies entries must be non-empty strings"
}

deny contains msg if {
	some dep in input.dependencies
	is_string(dep)
	not regex.match(`^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?(?:\s*[\[(<>=!~;@].*)?$`, lower(trim_space(dep)))
	msg := sprintf("invalid PEP 508 package name in dependencies: %s", [dep])
}

deny contains msg if {
	some dep in input.dependencies
	is_string(dep)
	normalize_pkg(dep) in banned_packages
	msg := sprintf("banned package in dependencies: %s", [dep])
}

deny contains msg if {
	some host in input.bind_hosts
	not is_string(host)
	msg := sprintf("bind_hosts entries must be strings, got %v", [host])
}

deny contains msg if {
	some host in input.bind_hosts
	is_string(host)
	not (host in allowed_hosts)
	msg := sprintf("non-loopback bind host forbidden: %s", [host])
}

deny contains msg if {
	some port in input.bound_ports
	not is_number(port)
	msg := sprintf("bound_ports entries must be numbers, got %v", [port])
}

deny contains msg if {
	some port in input.bound_ports
	is_number(port)
	port in forbidden_ports
	msg := sprintf("forbidden broker/CDP port bound: %d", [port])
}

deny contains msg if {
	is_number(input.adr_count)
	input.adr_count != 10
	msg := sprintf("bounded ADR count must equal 10, got %d", [input.adr_count])
}

deny contains msg if {
	some model in input.active_models
	not is_string(model)
	msg := sprintf("active_models entries must be strings, got %v", [model])
}

deny contains msg if {
	some model in input.active_models
	is_string(model)
	not (lower(model) in allowed_active_models)
	msg := sprintf("model outside Frontier Triad allowlist forbidden in active config: %s", [model])
}
