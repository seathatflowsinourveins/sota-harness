package sota.harness

import rego.v1

banned_packages := {
	"litellm",
	"langchain",
	"langchain-core",
	"langgraph",
	"crewai",
	"autogen",
	"autogen-agentchat",
	"autogen-core",
	"autogen-ext",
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
	"gemini-helium",
	"embeddinggemma-2:740m",
}

forbidden_ports := {4001, 4002, 7496, 7497, 8796, 8798, 9223}

allowed_hosts := {"127.0.0.1", "::1"}

input_fields := {
	"non_test_script_files",
	"dependencies",
	"bind_hosts",
	"bound_ports",
	"active_models",
	"adr_count",
}

package_name := `[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?`

extra := `[0-9A-Za-z](?:[0-9A-Za-z._-]*[0-9A-Za-z])?`

extras := sprintf(`\[[ \t]*(?:%[1]s(?:[ \t]*,[ \t]*%[1]s)*)?[ \t]*\]`, [extra])

# The start of a version: an epoch and the first number of the release.
release := `[ \t]*[Vv]?(?:[0-9]+!)?[0-9]+`

# Pre-, post- and development release. `(?i:s)` would also match the long s U+017F, so `post` spells out its `s`.
suffixes := concat("", [
	`(?:[-_.]?(?i:alpha|beta|preview|pre|a|b|c|rc)[-_.]?[0-9]*)?`,
	`(?:-[0-9]+|[-_.]?(?:(?i:po)[Ss](?i:t)|(?i:rev|r))[-_.]?[0-9]*)?`,
	`(?:[-_.]?(?i:dev)[-_.]?[0-9]*)?`,
])

local := `(?:\+[0-9A-Za-z]+(?:[-_.][0-9A-Za-z]+)*)?`

# The versions that PEP 440 allows after each operator. `===` compares plain text, so any text may follow it, up to
# whitespace, a comma, a semicolon or a closing parenthesis. Only `==` and `!=` take `.*` or a local version, and `~=`
# needs two numbers.
version := sprintf(
	`(?:%s)`,
	[concat("|", [
		`===[ \t]*[^\t-\r\x1c-\x20\x{85}\pZ,;)]+`,
		sprintf(`[=!]=%s(?:\.[0-9]+)*(?:\.\*|%s%s)`, [release, suffixes, local]),
		sprintf(`~=%s(?:\.[0-9]+)+%s`, [release, suffixes]),
		sprintf(`[<>]=?%s(?:\.[0-9]+)*%s`, [release, suffixes]),
	])],
)

versions := sprintf(`%[1]s(?:[ \t]*,[ \t]*%[1]s)*(?:[ \t]*,)?`, [version])

url := `@[ \t]*[A-Za-z][A-Za-z0-9+.-]*:[^\s\pC\pZ]+`

marker_variables := {
	"python_version",
	"python_full_version",
	"os[._]name",
	"sys[._]platform",
	"platform_(?:release|system)",
	"platform[._](?:version|machine|python_implementation)",
	"python_implementation",
	"implementation_(?:name|version)",
	"extras?",
	"dependency_groups",
}

marker_value := sprintf(`(?:'[^'\x00\r\n]*'|"[^"\x00\r\n]*"|\b(?:%s)\b)`, [concat("|", marker_variables)])

marker_test := sprintf(
	`[ \t(]*%[1]s[ \t]*(?:===|[<>=!~]=|[<>]|\b(?:not[ \t]+)?in\b)[ \t]*%[1]s[ \t)]*`,
	[marker_value],
)

marker := sprintf(`;%[1]s(?:\b(?:and|or)\b%[1]s)*`, [marker_test])

# The outline of a PEP 508 line: a name, extras, versions or a URL, and a marker made of comparisons. It refuses any
# other text between or after them, such as a second package. It doesn't check that the parentheses of a marker match,
# or what a URL contains after its scheme, which it must have.
requirement := sprintf(
	`^[0-9A-Za-z._-]+[ \t]*(?:%[1]s[ \t]*)?(?:%[3]s(?:[ \t]+%[4]s)?|(?:%[2]s|\([ \t]*(?:%[2]s)?[ \t]*\))?[ \t]*(?:%[4]s)?)$`,
	[extras, versions, url, marker],
)

default allow := false

normalize_pkg(name) := regex.replace(regex.replace(lower(trim_space(name)), `[\s\[(<>=!~;@].*$`, ""), `[-_.]+`, "-")

valid_name(dep) if regex.match(sprintf(`^%s(?:\s*[\[(<>=!~;@].*)?$`, [package_name]), lower(trim_space(dep)))

valid_port(port) if {
	port == floor(port)
	port >= 1
	port <= 65535
}

allow if {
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

# A rule of its own, because `not is_object(input)` is undefined when there is no input at all.
object_input if is_object(input)

deny contains "input must be an object" if not object_input

# A misspelled or new field would otherwise pass without a check.
deny contains msg if {
	object_input
	some field in (object.keys(input) - input_fields)
	msg := sprintf("unknown input field: %v", [field])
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
	some x in input.non_test_script_files
	not is_string(x)
	msg := sprintf("non_test_script_files entries must be strings, got %v", [x])
}

deny contains msg if {
	some path in input.non_test_script_files
	is_string(path)
	msg := sprintf("zero self-invention violation: non-test script file %s is forbidden outside tests/", [path])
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
	not valid_name(dep)
	msg := sprintf("invalid PEP 508 package name in dependencies: %s", [dep])
}

deny contains msg if {
	some dep in input.dependencies
	is_string(dep)
	valid_name(dep)

	# A banned package has its own message, also if a letter of its name is a look-alike.
	not normalize_pkg(dep) in banned_packages
	not regex.match(requirement, trim(dep, " \t\r\n"))
	msg := sprintf("malformed requirement in dependencies: %s", [dep])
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
	not valid_port(port)
	msg := sprintf("bound_ports entries must be integers from 1 to 65535, got %v", [port])
}

deny contains msg if {
	some port in input.bound_ports
	is_number(port)
	port in forbidden_ports
	msg := sprintf("forbidden broker/CDP port bound: %v", [port])
}

deny contains msg if {
	is_number(input.adr_count)
	input.adr_count != 10
	msg := sprintf("bounded ADR count must equal 10, got %v", [input.adr_count])
}

deny contains msg if {
	some model in input.active_models
	not is_string(model)
	msg := sprintf("active_models entries must be strings, got %v", [model])
}

deny contains msg if {
	some model in input.active_models
	is_string(model)
	not (model in allowed_active_models)
	msg := sprintf("model outside Frontier Triad allowlist forbidden in active config: %s", [model])
}
