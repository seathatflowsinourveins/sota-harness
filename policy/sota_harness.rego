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

forbidden_ports := {4001, 4002, 7496, 7497, 8796, 8798, 9223}

allowed_hosts := {"127.0.0.1", "::1"}

default allow := false

allow if {
	count(deny) == 0
	input.adr_count == 10
}

deny contains msg if {
	some path in input.non_test_py_files
	msg := sprintf("zero self-invention violation: non-test Python file %s is forbidden", [path])
}

deny contains msg if {
	some dep in input.dependencies
	lower(dep) in banned_packages
	msg := sprintf("banned package in dependencies: %s", [dep])
}

deny contains msg if {
	some host in input.bind_hosts
	not (host in allowed_hosts)
	msg := sprintf("non-loopback bind host forbidden: %s", [host])
}

deny contains msg if {
	some port in input.bound_ports
	port in forbidden_ports
	msg := sprintf("forbidden broker/CDP port bound: %d", [port])
}

deny contains msg if {
	input.adr_count != 10
	msg := sprintf("bounded ADR count must equal 10, got %d", [input.adr_count])
}

deny contains msg if {
	some model in input.active_models
	regex.match(`(?i)(opus[-_ ]?5[._-]5|sonnet[-_ ]?5[._-]5|fable[-_ ]?5[._-]2|gemini[-_ ]?(2[._-]5|3[._-]8|4[-_ ]?argon)|gpt[-_ ]?(5|6[._-]2))`, model)
	msg := sprintf("legacy model forbidden in active config: %s", [model])
}
