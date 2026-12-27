package sota.cooldown

import rego.v1

window_ns := ((((7 * 24) * 60) * 60) * 1000) * 1000000

now_ns := time.now_ns()

evaluation_year := time.date(now_ns)[0]

required_platforms := {"platforms.linux-x64", "platforms.macos-arm64"}

pypi_registry := "https://pypi.org/simple"

pypi_file_url_re := `^https://files\.pythonhosted\.org/packages/[A-Za-z0-9._/%+-]+$`

wheel_tag_re := `^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$`

wheel_build_tag_re := `^[0-9][A-Za-z0-9_]*$`

sdist_stem_re := `^[A-Za-z0-9._-]+$`

github_release_url_re := `^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/releases/download/([A-Za-z0-9._+-]+)/([A-Za-z0-9._+-]+)$`

github_asset_api_url_re := `^https://api\.github\.com/repos/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/releases/assets/([1-9][0-9]*)$`

sha256_checksum_re := `^sha256:[0-9a-f]{64}$`

version_re := `^[0-9]+\.[0-9]+\.[0-9]+$`

python_build_tag_re := `^(20[0-9]{2})(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])$`

# Official CVE ID syntax: 4-digit zero-padded sequence or 5+ digits without a leading zero; CVE-YYYY-0000 forbidden.
cve_re := `^CVE-(1999|20[0-9]{2})-([0-9]{4}|[1-9][0-9]{4,})$`

cve_all_zero_re := `^CVE-[0-9]{4}-0000$`

ghsa_re := `^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$`

utc_ts_re := `^(19[7-9][0-9]|20[0-9]{2}|21[0-9]{2}|22[0-5][0-9])-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])(?:\.[0-9]{1,9})?Z$`

exemption_ts_re := `^(19[7-9][0-9]|20[0-9]{2}|21[0-9]{2}|22[0-5][0-9])-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z$`

placeholder_phrase_re := `(?i)(?:^|[^a-z0-9])(?:not\s+affected|unaffected|not\s+been\s+verified|does\s+not\s+affect|doesn't\s+affect|isn't\s+affected|not\s+vulnerable|not\s+exposed|no\s+exposure|no\s+impact|not\s+applicable|not\s+yet|unverified|unconfirmed|not\s+confirmed|to\s+be\s+determined|pending|unknown|tbd|todo|n/a|placeholder|awaiting|none)(?:[^a-z0-9]|$)`

pep508_req_re := `^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]+)\])?(?:\s*[\(<>=!~;@].*)?$`

allowed_exemption_keys := {
	"version",
	"published_utc",
	"cooldown_complete_utc",
	"cves_fixed",
	"ghsas_fixed",
	"applicability_confirmed",
	"verified_applicability",
	"affected_surface",
	"advisory_url",
}

# Canonical release identity map for every L0/L7 tool (18 mise.lock tools + manifest-pinned mise).
tool_specs := {
	"actionlint": {
		"layer": "L7",
		"manifest_key": "actionlint",
		"locked": true,
		"repo": "rhysd/actionlint",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "actionlint_{version}_linux_amd64.tar.gz",
			"platforms.macos-arm64": "actionlint_{version}_darwin_arm64.tar.gz",
		},
	},
	"age": {
		"layer": "L0",
		"manifest_key": "age",
		"locked": true,
		"repo": "FiloSottile/age",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "age-v{version}-linux-amd64.tar.gz",
			"platforms.macos-arm64": "age-v{version}-darwin-arm64.tar.gz",
		},
	},
	"ast-grep": {
		"layer": "L7",
		"manifest_key": "ast_grep",
		"locked": true,
		"repo": "ast-grep/ast-grep",
		"tag_mode": "bare",
		"assets": {
			"platforms.linux-x64": "app-x86_64-unknown-linux-gnu.zip",
			"platforms.macos-arm64": "app-aarch64-apple-darwin.zip",
		},
	},
	"fnox": {
		"layer": "L0",
		"manifest_key": "fnox",
		"locked": true,
		"repo": "jdx/fnox",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "fnox-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "fnox-aarch64-apple-darwin.tar.gz",
		},
	},
	"github:quint-co/quint": {
		"layer": "L7",
		"manifest_key": "quint",
		"locked": true,
		"repo": "quint-co/quint",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "quint-linux-amd64",
			"platforms.macos-arm64": "quint-macos-arm64",
		},
	},
	"gitleaks": {
		"layer": "L7",
		"manifest_key": "gitleaks",
		"locked": true,
		"repo": "gitleaks/gitleaks",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "gitleaks_{version}_linux_x64.tar.gz",
			"platforms.macos-arm64": "gitleaks_{version}_darwin_arm64.tar.gz",
		},
	},
	"just": {
		"layer": "L0",
		"manifest_key": "just",
		"locked": true,
		"repo": "casey/just",
		"tag_mode": "bare",
		"assets": {
			"platforms.linux-x64": "just-{version}-x86_64-unknown-linux-musl.tar.gz",
			"platforms.macos-arm64": "just-{version}-aarch64-apple-darwin.tar.gz",
		},
	},
	"mise": {
		"layer": "L0",
		"manifest_key": "mise",
		"locked": false,
		"repo": "jdx/mise",
		"tag_mode": "v_prefix",
		"assets": {},
	},
	"opa": {
		"layer": "L7",
		"manifest_key": "opa",
		"locked": true,
		"repo": "open-policy-agent/opa",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "opa_linux_amd64_static",
			"platforms.macos-arm64": "opa_darwin_arm64_static",
		},
	},
	"osv-scanner": {
		"layer": "L7",
		"manifest_key": "osv_scanner",
		"locked": true,
		"repo": "google/osv-scanner",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "osv-scanner_linux_amd64",
			"platforms.macos-arm64": "osv-scanner_darwin_arm64",
		},
	},
	"prek": {
		"layer": "L0",
		"manifest_key": "prek",
		"locked": true,
		"repo": "j178/prek",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "prek-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "prek-aarch64-apple-darwin.tar.gz",
		},
	},
	"python": {
		"layer": "L0",
		"manifest_key": "",
		"locked": true,
		"repo": "astral-sh/python-build-standalone",
		"tag_mode": "python_build_date",
		"assets": {
			"platforms.linux-x64": "cpython-{version}+{tag}-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
			"platforms.macos-arm64": "cpython-{version}+{tag}-aarch64-apple-darwin-install_only_stripped.tar.gz",
		},
	},
	"ruff": {
		"layer": "L7",
		"manifest_key": "ruff",
		"locked": true,
		"repo": "astral-sh/ruff",
		"tag_mode": "bare",
		"assets": {
			"platforms.linux-x64": "ruff-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "ruff-aarch64-apple-darwin.tar.gz",
		},
	},
	"syft": {
		"layer": "L7",
		"manifest_key": "syft",
		"locked": true,
		"repo": "anchore/syft",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "syft_{version}_linux_amd64.tar.gz",
			"platforms.macos-arm64": "syft_{version}_darwin_arm64.tar.gz",
		},
	},
	"trivy": {
		"layer": "L7",
		"manifest_key": "trivy",
		"locked": true,
		"repo": "aquasecurity/trivy",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "trivy_{version}_Linux-64bit.tar.gz",
			"platforms.macos-arm64": "trivy_{version}_macOS-ARM64.tar.gz",
		},
	},
	"ty": {
		"layer": "L7",
		"manifest_key": "ty",
		"locked": true,
		"repo": "astral-sh/ty",
		"tag_mode": "bare",
		"assets": {
			"platforms.linux-x64": "ty-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "ty-aarch64-apple-darwin.tar.gz",
		},
	},
	"uv": {
		"layer": "L0",
		"manifest_key": "uv",
		"locked": true,
		"repo": "astral-sh/uv",
		"tag_mode": "bare",
		"assets": {
			"platforms.linux-x64": "uv-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "uv-aarch64-apple-darwin.tar.gz",
		},
	},
	"yq": {
		"layer": "L0",
		"manifest_key": "yq",
		"locked": true,
		"repo": "mikefarah/yq",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "yq_linux_amd64",
			"platforms.macos-arm64": "yq_darwin_arm64",
		},
	},
	"zizmor": {
		"layer": "L7",
		"manifest_key": "zizmor",
		"locked": true,
		"repo": "zizmorcore/zizmor",
		"tag_mode": "v_prefix",
		"assets": {
			"platforms.linux-x64": "zizmor-x86_64-unknown-linux-gnu.tar.gz",
			"platforms.macos-arm64": "zizmor-aarch64-apple-darwin.tar.gz",
		},
	},
}

# Canonical manifest-pinned Python packages across L3_L4, L5, L7, L8, and L9 that MUST exist in uv.lock.
manifest_python_pin_specs := {
	"alembic": {"layer": "L9", "manifest_key": "alembic"},
	"dbos": {"layer": "L3_L4", "manifest_key": "dbos"},
	"hypothesis": {"layer": "L8", "manifest_key": "hypothesis"},
	"inspect-ai": {"layer": "L8", "manifest_key": "inspect_ai"},
	"mcp": {"layer": "L5", "manifest_key": "mcp"},
	"mlflow-skinny": {"layer": "L9", "manifest_key": "mlflow_skinny"},
	"openai": {"layer": "L8", "manifest_key": "openai"},
	"opentelemetry-api": {"layer": "L9", "manifest_key": "opentelemetry_api"},
	"opentelemetry-sdk": {"layer": "L9", "manifest_key": "opentelemetry_sdk"},
	"pydantic-ai-slim": {"layer": "L3_L4", "manifest_key": "pydantic_ai_slim"},
	"pytest": {"layer": "L8", "manifest_key": "pytest"},
	"pytest-xdist": {"layer": "L8", "manifest_key": "pytest_xdist"},
	"ruff": {"layer": "L7", "manifest_key": "ruff"},
	"sqlalchemy": {"layer": "L9", "manifest_key": "sqlalchemy"},
	"ty": {"layer": "L7", "manifest_key": "ty"},
	"zensical": {"layer": "L9", "manifest_key": "zensical"},
}

canonical_locked_tools := {tool | some tool, spec in tool_specs; spec.locked}

manifest_pin_to_tool := {layer: {spec.manifest_key: tool |
	some tool, spec in tool_specs
	spec.layer == layer
	spec.manifest_key != ""
} |
	some layer in {"L0", "L7"}
}

exemption_key_to_tool := {exemption_key(tool): tool | some tool, _ in tool_specs}

default allow := false

allow if {
	is_object(input)
	is_object(input.mise)
	is_object(input.mise.tools)
	count(input.mise.tools) == count(canonical_locked_tools)
	is_object(input.uv)
	is_array(input.uv.package)
	count(input.uv.package) > 0
	valid_uv_cooldown_option
	is_object(input.manifest)
	valid_cooldown_days
	is_object(input.manifest.layers)
	is_object(input.manifest.layers.L0)
	is_object(input.manifest.layers.L0.pins)
	is_object(input.manifest.layers.L7)
	is_object(input.manifest.layers.L7.pins)
	is_object(object.get(input, "pyproject", null))
	count(pyproject_direct_dep_names) > 0
	is_object(object.get(input, "advisory_records", null))
	count(tracked_files_set) > 0
	count(required_releases) == count(tool_specs)
	count(dated_releases) == count(tool_specs)
	count(locked_artifacts) == count(canonical_locked_tools) * count(required_platforms)
	count(verified_artifacts) == count(locked_artifacts)
	count(virtual_roots) == 1
	count(registry_packages) >= count(manifest_python_pin_specs)
	count(python_files) > 0
	count(deny) == 0
}

# --- Pure helper predicates ---

safe_get_obj(obj, key) := val if {
	is_object(obj)
	val := object.get(obj, key, null)
	is_object(val)
} else := {}

is_leap_year(y) if {
	y % 4 == 0
	y % 100 != 0
}

is_leap_year(y) if {
	y % 400 == 0
}

days_in_month(_, m) := 31 if m in {1, 3, 5, 7, 8, 10, 12}

days_in_month(_, m) := 30 if m in {4, 6, 9, 11}

days_in_month(y, 2) := 29 if is_leap_year(y)

days_in_month(y, 2) := 28 if not is_leap_year(y)

valid_calendar_ymd(y_str, m_str, d_str) if {
	y := to_number(y_str)
	mo := to_number(trim_left(m_str, "0"))
	d := to_number(trim_left(d_str, "0"))
	d <= days_in_month(y, mo)
}

valid_utc_timestamp(s) if {
	is_string(s)
	m := regex.find_all_string_submatch_n(utc_ts_re, s, 1)[0]
	valid_calendar_ymd(m[1], m[2], m[3])
}

valid_exemption_timestamp(s) if {
	valid_utc_timestamp(s)
	regex.match(exemption_ts_re, s)
}

valid_python_build_tag(tag) if {
	is_string(tag)
	m := regex.find_all_string_submatch_n(python_build_tag_re, tag, 1)[0]
	valid_calendar_ymd(m[1], m[2], m[3])
}

valid_cve(id) if {
	is_string(id)
	m := regex.find_all_string_submatch_n(cve_re, id, 1)[0]
	not regex.match(cve_all_zero_re, id)
	cve_year := to_number(m[1])
	cve_year <= evaluation_year
}

valid_ghsa(id) if {
	is_string(id)
	regex.match(ghsa_re, id)
}

valid_applicability(val) if {
	is_string(val)
	trimmed := trim_space(val)
	count(trimmed) >= 16
	not regex.match(placeholder_phrase_re, trimmed)
}

tracked_files_set := {f |
	is_object(input)
	is_array(object.get(input, "tracked_files", null))
	some f in input.tracked_files
	is_string(f)
	trim_space(f) != ""
}

valid_affected_surface(val) if {
	is_string(val)
	val in tracked_files_set
}

valid_advisory_url(tool, ex) if {
	url := object.get(ex, "advisory_url", null)
	is_string(url)
	ghsas := object.get(ex, "ghsas_fixed", [])
	is_array(ghsas)
	some id in ghsas
	valid_ghsa(id)
	url == sprintf("https://github.com/%s/security/advisories/%s", [tool_specs[tool].repo, id])
}

valid_advisory_url(tool, ex) if {
	tool_specs[tool]
	url := object.get(ex, "advisory_url", null)
	is_string(url)
	ghsas := object.get(ex, "ghsas_fixed", [])
	is_array(ghsas)
	some id in ghsas
	valid_ghsa(id)
	url == sprintf("https://github.com/advisories/%s", [id])
}

valid_advisory_url(tool, ex) if {
	tool_specs[tool]
	url := object.get(ex, "advisory_url", null)
	is_string(url)
	cves := object.get(ex, "cves_fixed", [])
	is_array(cves)
	some id in cves
	valid_cve(id)
	url in {
		sprintf("https://www.cve.org/CVERecord?id=%s", [id]),
		sprintf("https://nvd.nist.gov/vuln/detail/%s", [id]),
	}
}

record_matches_repo(rec, canonical_repo) if {
	repos := object.get(rec, "affected_repos", null)
	is_array(repos)
	some r in repos
	is_string(r)
	lower(trim_space(r)) == lower(canonical_repo)
}

record_matches_repo(rec, canonical_repo) if {
	repo := object.get(rec, "repo", null)
	is_string(repo)
	lower(trim_space(repo)) == lower(canonical_repo)
}

record_fixes_version(rec, version) if {
	is_string(version)
	fixed := object.get(rec, "fixed_versions", null)
	is_array(fixed)
	some v in fixed
	is_string(v)
	trim_prefix(trim_space(v), "v") == version
}

valid_advisory_record(tool, version, id) if {
	is_object(input)
	recs := object.get(input, "advisory_records", null)
	is_object(recs)
	rec := object.get(recs, id, null)
	is_object(rec)
	object.get(rec, "id", null) == id
	object.get(rec, "status", null) == "PUBLISHED"
	object.get(rec, "rejected", true) == false
	object.get(rec, "withdrawn", true) == false
	record_matches_repo(rec, tool_specs[tool].repo)
	record_fixes_version(rec, version)
}

valid_cooldown_days if {
	is_object(input)
	is_object(input.manifest)
	d := input.manifest.lockfile_cooldown_days
	is_number(d)
	d == 7
	d == floor(d)
}

valid_uv_cooldown_option if {
	is_object(input)
	is_object(input.uv)
	opts := input.uv.options
	is_object(opts)
	opts["exclude-newer-span"] == "P7D"
}

exemption_key(tool) := "python_security_patch_exemption" if {
	tool == "python"
} else := sprintf("%s_security_patch_exemption", [tool_specs[tool].manifest_key])

expected_tag(tool, version) := sprintf("v%s", [version]) if {
	tool_specs[tool].tag_mode == "v_prefix"
} else := version if {
	tool_specs[tool].tag_mode == "bare"
}

expected_asset(tool, platform, version, tag) := replace(
	replace(tool_specs[tool].assets[platform], "{version}", version),
	"{tag}",
	tag,
)

tag_matches(tool, version, tag) if {
	tool_specs[tool].tag_mode == "python_build_date"
	valid_python_build_tag(tag)
} else if {
	tag == expected_tag(tool, version)
}

norm_py_name(name) := regex.replace(lower(name), `[-_.]+`, "_")

norm_py_pkg_hyphen(name) := regex.replace(lower(trim_space(name)), `[-_.]+`, "-")

norm_py_version(ver) := regex.replace(lower(ver), `[-_]+`, "_")

parse_pep508_req(req) := {"name": norm_py_pkg_hyphen(m[1]), "extras": extras} if {
	is_string(req)
	m := regex.find_all_string_submatch_n(pep508_req_re, req, 1)[0]
	extras := parse_extras_csv(m[2])
}

parse_extras_csv("") := set()

parse_extras_csv(csv) := {norm_py_pkg_hyphen(e) |
	some e in split(csv, ",")
	trim_space(e) != ""
} if {
	csv != ""
}

url_filename(url) := parts[count(parts) - 1] if {
	is_string(url)
	parts := split(url, "/")
	count(parts) > 0
}

valid_wheel_tags(parts) if {
	count(parts) == 5
	regex.match(wheel_tag_re, parts[2])
	regex.match(wheel_tag_re, parts[3])
	regex.match(wheel_tag_re, parts[4])
}

valid_wheel_tags(parts) if {
	count(parts) == 6
	regex.match(wheel_build_tag_re, parts[2])
	regex.match(wheel_tag_re, parts[3])
	regex.match(wheel_tag_re, parts[4])
	regex.match(wheel_tag_re, parts[5])
}

same_py_name(a, b) if {
	a == b
} else if {
	norm_py_name(a) == norm_py_name(b)
}

same_py_version(a, b) if {
	a == b
} else if {
	norm_py_version(a) == norm_py_version(b)
}

valid_wheel_filename(pkg_name, pkg_ver, file) if {
	endswith(file, ".whl")
	stem := trim_suffix(file, ".whl")
	parts := split(stem, "-")
	valid_wheel_tags(parts)
	same_py_name(parts[0], pkg_name)
	same_py_version(parts[1], pkg_ver)
}

# Strict PEP 625 sdist: .tar.gz only (no .zip).
valid_sdist_filename(pkg_name, pkg_ver, file) if {
	endswith(file, ".tar.gz")
	stem := trim_suffix(file, ".tar.gz")
	regex.match(sdist_stem_re, stem)
	parts := split(stem, "-")
	count(parts) >= 2
	file_ver := parts[count(parts) - 1]
	file_name := concat("-", array.slice(parts, 0, count(parts) - 1))
	file_name != ""
	file_ver != ""
	same_py_name(file_name, pkg_name)
	same_py_version(file_ver, pkg_ver)
}

# --- Top-level shape checks (fail closed) ---

deny contains "input must be a JSON object" if {
	not is_object(input)
}

deny contains "missing required object field: advisory_records" if {
	is_object(input)
	not is_object(object.get(input, "advisory_records", null))
}

deny contains "missing required object field: pyproject" if {
	is_object(input)
	not is_object(object.get(input, "pyproject", null))
}

deny contains "missing required non-empty array field: tracked_files" if {
	is_object(input)
	not is_array(object.get(input, "tracked_files", null))
}

deny contains "tracked_files array must be non-empty" if {
	is_object(input)
	is_array(object.get(input, "tracked_files", null))
	count(tracked_files_set) == 0
}

deny contains "tracked_files entries must be non-empty strings" if {
	is_object(input)
	is_array(object.get(input, "tracked_files", null))
	some f in input.tracked_files
	not non_empty_string(f)
}

deny contains "missing required object field: mise" if {
	is_object(input)
	not is_object(object.get(input, "mise", null))
}

deny contains "missing required object field: mise.tools" if {
	is_object(input)
	is_object(input.mise)
	not is_object(object.get(input.mise, "tools", null))
}

deny contains "mise.lock has no locked tools" if {
	is_object(input)
	is_object(input.mise)
	is_object(input.mise.tools)
	count(input.mise.tools) == 0
}

deny contains "missing required object field: uv" if {
	is_object(input)
	not is_object(object.get(input, "uv", null))
}

deny contains "missing required array field: uv.package" if {
	is_object(input)
	is_object(input.uv)
	not is_array(object.get(input.uv, "package", null))
}

deny contains "uv.lock has no packages" if {
	is_object(input)
	is_object(input.uv)
	is_array(input.uv.package)
	count(input.uv.package) == 0
}

deny contains "uv.lock options.exclude-newer-span must equal P7D" if {
	is_object(input)
	is_object(input.uv)
	not valid_uv_cooldown_option
}

deny contains "missing required object field: manifest" if {
	is_object(input)
	not is_object(object.get(input, "manifest", null))
}

deny contains "manifest.lockfile_cooldown_days must equal integer 7" if {
	is_object(input)
	is_object(input.manifest)
	not valid_cooldown_days
}

deny contains "missing required object field: manifest.layers" if {
	is_object(input)
	is_object(input.manifest)
	not is_object(object.get(input.manifest, "layers", null))
}

deny contains sprintf("missing required manifest layer object: layers.%s", [layer]) if {
	is_object(input)
	is_object(input.manifest)
	is_object(input.manifest.layers)
	some layer in {"L0", "L3_L4", "L5", "L7", "L8", "L9"}
	not is_object(object.get(input.manifest.layers, layer, null))
}

deny contains sprintf("missing required manifest pins object: layers.%s.pins", [layer]) if {
	is_object(input)
	is_object(input.manifest)
	is_object(input.manifest.layers)
	some layer in {"L0", "L3_L4", "L5", "L7", "L8", "L9"}
	is_object(input.manifest.layers[layer])
	not is_object(object.get(input.manifest.layers[layer], "pins", null))
}

# --- Full canonical manifest <-> mise.lock inventory checks ---

deny contains sprintf("missing required canonical manifest pin: layers.%s.pins.%s", [spec.layer, spec.manifest_key]) if {
	is_object(input)
	some _, spec in tool_specs
	spec.manifest_key != ""
	is_object(input.manifest.layers[spec.layer].pins)
	not spec.manifest_key in object.keys(input.manifest.layers[spec.layer].pins)
}

deny contains sprintf("required canonical tool %s missing from mise.lock", [tool]) if {
	is_object(input)
	is_object(input.mise.tools)
	some tool in canonical_locked_tools
	not tool in object.keys(input.mise.tools)
}

deny contains sprintf("unrecognized manifest pin: layers.%s.pins.%s", [layer, key]) if {
	is_object(input)
	some layer in {"L0", "L7"}
	is_object(input.manifest.layers[layer].pins)
	some key, _ in input.manifest.layers[layer].pins
	not manifest_pin_to_tool[layer][key]
}

deny contains sprintf("manifest pin layers.%s.pins.%s has invalid version: %v", [layer, key, pin]) if {
	is_object(input)
	some layer in {"L0", "L7"}
	is_object(input.manifest.layers[layer].pins)
	some key, pin in input.manifest.layers[layer].pins
	not valid_version_string(pin)
}

valid_version_string(v) if {
	is_string(v)
	regex.match(version_re, v)
}

deny contains sprintf("unrecognized tool in mise.lock: %s", [tool]) if {
	is_object(input)
	is_object(input.mise.tools)
	some tool, _ in input.mise.tools
	not tool_specs[tool]
}

deny contains sprintf("manifest-only tool %s must not appear in mise.lock", [tool]) if {
	is_object(input)
	is_object(input.mise.tools)
	some tool, _ in input.mise.tools
	tool_specs[tool]
	not tool_specs[tool].locked
}

deny contains sprintf("mise.lock tool %s must have exactly 1 entry", [tool]) if {
	is_object(input)
	is_object(input.mise.tools)
	some tool, entries in input.mise.tools
	tool_specs[tool].locked
	not single_object_entry(entries)
}

single_object_entry(entries) if {
	is_array(entries)
	count(entries) == 1
	is_object(entries[0])
}

locked_entries := {tool: entries[0] |
	is_object(input)
	is_object(input.mise.tools)
	some tool, entries in input.mise.tools
	tool_specs[tool].locked
	single_object_entry(entries)
}

deny contains sprintf("mise.lock tool %s has invalid version: %v", [tool, object.get(entry, "version", null)]) if {
	some tool, entry in locked_entries
	not valid_version_string(object.get(entry, "version", null))
}

deny contains sprintf("%s: manifest pins %s, mise.lock has %s", [tool, pin, entry.version]) if {
	some tool, entry in locked_entries
	spec := tool_specs[tool]
	spec.manifest_key != ""
	pin := input.manifest.layers[spec.layer].pins[spec.manifest_key]
	valid_version_string(pin)
	valid_version_string(object.get(entry, "version", null))
	entry.version != pin
}

deny contains sprintf("%s: missing required platform %s in mise.lock", [tool, plat]) if {
	some tool, entry in locked_entries
	some plat in required_platforms
	not is_object(object.get(entry, plat, null))
}

deny contains sprintf("%s: unexpected platform %s in mise.lock", [tool, key]) if {
	some tool, entry in locked_entries
	some key, _ in entry
	startswith(key, "platforms.")
	not key in required_platforms
}

# --- Release identity agreement for every locked artifact (complete rules cached O(1)) ---

artifact_key(tool, plat) := sprintf("%s|%s", [tool, plat])

locked_artifacts := {artifact_key(tool, plat): {
	"tool": tool,
	"version": entry.version,
	"platform": plat,
	"url": object.get(platform_obj, "url", null),
	"checksum": object.get(platform_obj, "checksum", null),
	"has_url_api": "url_api" in object.keys(platform_obj),
	"url_api": object.get(platform_obj, "url_api", null),
} |
	some tool, entry in locked_entries
	valid_version_string(object.get(entry, "version", null))
	some plat in required_platforms
	platform_obj := entry[plat]
	is_object(platform_obj)
}

deny contains sprintf("%s %s %s: missing or invalid sha256 checksum", [a.tool, a.version, a.platform]) if {
	some _, a in locked_artifacts
	not valid_sha256_checksum(a.checksum)
}

valid_sha256_checksum(c) if {
	is_string(c)
	regex.match(sha256_checksum_re, c)
}

valid_github_asset_api_url(tool, url_api) if {
	is_string(url_api)
	m := regex.find_all_string_submatch_n(github_asset_api_url_re, url_api, 1)[0]
	m[1] == tool_specs[tool].repo
}

deny contains sprintf("%s %s %s: URL is not a canonical GitHub release download URL", [a.tool, a.version, a.platform]) if {
	some k, a in locked_artifacts
	not url_parts[k]
}

deny contains sprintf("%s %s %s: url_api %v is not a canonical GitHub asset API URL for %s", [a.tool, a.version, a.platform, a.url_api, tool_specs[a.tool].repo]) if {
	some _, a in locked_artifacts
	a.has_url_api
	not valid_github_asset_api_url(a.tool, a.url_api)
}

url_parts := {k: {"repo": m[1], "tag": m[2], "asset": m[3]} |
	some k, a in locked_artifacts
	is_string(a.url)
	not contains(a.url, "..")
	m := regex.find_all_string_submatch_n(github_release_url_re, a.url, 1)[0]
}

deny contains sprintf("%s %s %s: repository %s does not match canonical repository %s", [a.tool, a.version, a.platform, parts.repo, tool_specs[a.tool].repo]) if {
	some k, parts in url_parts
	a := locked_artifacts[k]
	parts.repo != tool_specs[a.tool].repo
}

deny contains sprintf("%s %s %s: release tag %s does not match version %s", [a.tool, a.version, a.platform, parts.tag, a.version]) if {
	some k, parts in url_parts
	a := locked_artifacts[k]
	not tag_matches(a.tool, a.version, parts.tag)
}

deny contains sprintf("%s %s %s: asset %s does not match expected asset %s", [a.tool, a.version, a.platform, parts.asset, want]) if {
	some k, parts in url_parts
	a := locked_artifacts[k]
	tag_matches(a.tool, a.version, parts.tag)
	want := expected_asset(a.tool, a.platform, a.version, parts.tag)
	parts.asset != want
}

python_build_tags := {parts.tag |
	some k, parts in url_parts
	locked_artifacts[k].tool == "python"
	valid_python_build_tag(parts.tag)
}

deny contains sprintf("python: platform build tags disagree: %v", [python_build_tags]) if {
	count(python_build_tags) > 1
}

url_api_static_ok(a) if {
	not a.has_url_api
}

url_api_static_ok(a) if {
	a.has_url_api
	valid_github_asset_api_url(a.tool, a.url_api)
}

parsed_artifacts := {k: {
	"tool": a.tool,
	"version": a.version,
	"platform": a.platform,
	"url": a.url,
	"checksum": a.checksum,
	"has_url_api": a.has_url_api,
	"url_api": a.url_api,
	"repo": parts.repo,
	"tag": parts.tag,
	"asset": parts.asset,
} |
	some k, parts in url_parts
	a := locked_artifacts[k]
	valid_sha256_checksum(a.checksum)
	url_api_static_ok(a)
	parts.repo == tool_specs[a.tool].repo
	tag_matches(a.tool, a.version, parts.tag)
	parts.asset == expected_asset(a.tool, a.platform, a.version, parts.tag)
}

# --- GitHub release metadata & cooldown checks (complete rules cached once per query) ---

first_parsed_artifact(tool) := parsed_artifacts[artifact_key(tool, "platforms.linux-x64")] if {
	parsed_artifacts[artifact_key(tool, "platforms.linux-x64")]
} else := parsed_artifacts[artifact_key(tool, "platforms.macos-arm64")] if {
	parsed_artifacts[artifact_key(tool, "platforms.macos-arm64")]
}

locked_required_releases := {tool: {
	"tool": pa.tool,
	"version": pa.version,
	"repo": pa.repo,
	"tag": pa.tag,
} |
	some tool in {p.tool | some _, p in parsed_artifacts}
	pa := first_parsed_artifact(tool)
}

# mise is not in its own lockfile, so its pin comes from UPSTREAM_MANIFEST.toml [layers.L0].
mise_required_release := {"mise": {
	"tool": "mise",
	"version": v,
	"repo": tool_specs.mise.repo,
	"tag": expected_tag("mise", v),
}} if {
	is_object(input)
	v := input.manifest.layers.L0.pins.mise
	valid_version_string(v)
} else := {}

required_releases := object.union(locked_required_releases, mise_required_release)

active_tool_version := {tool: r.version | some tool, r in required_releases}

headers := {
	"Accept": "application/vnd.github+json",
	"Authorization": sprintf("Bearer %s", [token]),
	"User-Agent": "sota-harness-cooldown-policy",
	"X-GitHub-Api-Version": "2022-11-28",
} if {
	token := object.get(object.get(opa.runtime(), "env", {}), "GITHUB_TOKEN", "")
	is_string(token)
	token != ""
} else := {
	"Accept": "application/vnd.github+json",
	"User-Agent": "sota-harness-cooldown-policy",
	"X-GitHub-Api-Version": "2022-11-28",
}

responses := {tool: response |
	some tool, r in required_releases
	response := http.send({
		"method": "GET",
		"url": sprintf("https://api.github.com/repos/%s/releases/tags/%s", [r.repo, r.tag]),
		"headers": headers,
		"raise_error": false,
		"timeout": "20s",
		"max_retry_attempts": 3,
	})
}

deny contains sprintf("%s %s: no GitHub release response for %s@%s (HTTP %v; 403, 429 or 5xx is an outage, not a policy finding)", [r.tool, r.version, r.repo, r.tag, object.get(responses[tool], "status_code", 0)]) if {
	some tool, r in required_releases
	not valid_release_http_response(responses[tool])
}

valid_release_http_response(resp) if {
	is_object(resp)
	resp.status_code == 200
	is_object(resp.body)
}

deny contains sprintf("%s %s: GitHub release tag_name %v does not match requested tag %s", [r.tool, r.version, object.get(resp.body, "tag_name", null), r.tag]) if {
	some tool, resp in responses
	r := required_releases[tool]
	valid_release_http_response(resp)
	object.get(resp.body, "tag_name", null) != r.tag
}

deny contains sprintf("%s %s (%s@%s): draft release is forbidden", [r.tool, r.version, r.repo, r.tag]) if {
	some tool, resp in responses
	r := required_releases[tool]
	valid_release_http_response(resp)
	object.get(resp.body, "draft", true) != false
}

deny contains sprintf("%s %s (%s@%s): prerelease is forbidden", [r.tool, r.version, r.repo, r.tag]) if {
	some tool, resp in responses
	r := required_releases[tool]
	valid_release_http_response(resp)
	object.get(resp.body, "prerelease", true) != false
}

deny contains sprintf("%s %s (%s@%s): missing or invalid published_at timestamp", [r.tool, r.version, r.repo, r.tag]) if {
	some tool, resp in responses
	r := required_releases[tool]
	valid_release_http_response(resp)
	not valid_utc_timestamp(object.get(resp.body, "published_at", null))
}

published_ns := {tool: time.parse_rfc3339_ns(resp.body.published_at) |
	some tool, resp in responses
	r := required_releases[tool]
	valid_release_http_response(resp)
	object.get(resp.body, "tag_name", null) == r.tag
	object.get(resp.body, "draft", true) == false
	object.get(resp.body, "prerelease", true) == false
	valid_utc_timestamp(object.get(resp.body, "published_at", null))
}

dated_releases := {tool | some tool, _ in published_ns}

matched_gh_assets := {k: assets |
	some k, pa in parsed_artifacts
	published_ns[pa.tool]
	raw_assets := object.get(responses[pa.tool].body, "assets", null)
	is_array(raw_assets)
	assets := [asset |
		some asset in raw_assets
		is_object(asset)
		object.get(asset, "name", null) == pa.asset
	]
}

deny contains sprintf("%s %s %s: asset %s not found uniquely in GitHub release %s@%s", [pa.tool, pa.version, pa.platform, pa.asset, pa.repo, pa.tag]) if {
	some k, pa in parsed_artifacts
	published_ns[pa.tool]
	count(object.get(matched_gh_assets, k, [])) != 1
}

deny contains sprintf("%s %s %s: locked checksum %s does not match GitHub asset digest %v", [pa.tool, pa.version, pa.platform, pa.checksum, object.get(gh_asset, "digest", null)]) if {
	some k, assets in matched_gh_assets
	count(assets) == 1
	pa := parsed_artifacts[k]
	gh_asset := assets[0]
	object.get(gh_asset, "digest", null) != pa.checksum
}

deny contains sprintf("%s %s %s: locked url_api %s does not match GitHub asset url %v", [pa.tool, pa.version, pa.platform, pa.url_api, object.get(gh_asset, "url", null)]) if {
	some k, assets in matched_gh_assets
	count(assets) == 1
	pa := parsed_artifacts[k]
	pa.has_url_api
	gh_asset := assets[0]
	object.get(gh_asset, "url", null) != pa.url_api
}

gh_asset_updated_ns := {k: time.parse_rfc3339_ns(gh_asset.updated_at) |
	some k, assets in matched_gh_assets
	count(assets) == 1
	gh_asset := assets[0]
	valid_utc_timestamp(object.get(gh_asset, "updated_at", null))
}

deny contains sprintf("%s %s %s: GitHub asset %s has missing or invalid updated_at timestamp", [pa.tool, pa.version, pa.platform, pa.asset]) if {
	some k, assets in matched_gh_assets
	count(assets) == 1
	pa := parsed_artifacts[k]
	not gh_asset_updated_ns[k]
}

deny contains sprintf("%s %s (%s@%s): published_at %s is in the future", [r.tool, r.version, r.repo, r.tag, time.format(ns)]) if {
	some tool, ns in published_ns
	r := required_releases[tool]
	ns > now_ns
}

deny contains sprintf("%s %s (%s@%s): published %s, cooled %s", [r.tool, r.version, r.repo, r.tag, time.format(ns), time.format(ns + window_ns)]) if {
	some tool, ns in published_ns
	r := required_releases[tool]
	ns <= now_ns
	now_ns < ns + window_ns
	not valid_exemption(tool)
}

deny contains sprintf("%s %s %s: GitHub asset updated_at %s is in the future", [pa.tool, pa.version, pa.platform, time.format(asset_ns)]) if {
	some k, asset_ns in gh_asset_updated_ns
	pa := parsed_artifacts[k]
	asset_ns > now_ns
}

deny contains sprintf("%s %s %s: asset updated %s, cooled %s", [pa.tool, pa.version, pa.platform, time.format(asset_ns), time.format(asset_ns + window_ns)]) if {
	some k, asset_ns in gh_asset_updated_ns
	pa := parsed_artifacts[k]
	asset_ns <= now_ns
	now_ns < asset_ns + window_ns
	not valid_asset_exemption(pa.tool, asset_ns)
}

url_api_live_ok(pa, _) if {
	not pa.has_url_api
}

url_api_live_ok(pa, gh_asset) if {
	pa.has_url_api
	object.get(gh_asset, "url", null) == pa.url_api
}

verified_artifacts := {k |
	some k, asset_ns in gh_asset_updated_ns
	pa := parsed_artifacts[k]
	gh_asset := matched_gh_assets[k][0]
	object.get(gh_asset, "digest", null) == pa.checksum
	url_api_live_ok(pa, gh_asset)
	asset_ns <= now_ns
	asset_cooled_or_exempt(pa.tool, asset_ns)
}

asset_cooled_or_exempt(_, asset_ns) if {
	asset_ns <= now_ns
	now_ns >= asset_ns + window_ns
}

asset_cooled_or_exempt(tool, asset_ns) if {
	valid_asset_exemption(tool, asset_ns)
}

# --- Strict L0/L7 security patch exemption validation (P1-01, P1-02, P1-03) ---

exemption_cves_valid(ex) if {
	not "cves_fixed" in object.keys(ex)
}

exemption_cves_valid(ex) if {
	cves := ex.cves_fixed
	is_array(cves)
	every id in cves {
		valid_cve(id)
	}
}

exemption_ghsas_valid(ex) if {
	not "ghsas_fixed" in object.keys(ex)
}

exemption_ghsas_valid(ex) if {
	ghsas := ex.ghsas_fixed
	is_array(ghsas)
	every id in ghsas {
		valid_ghsa(id)
	}
}

exemption_advisory_records_valid(tool, version, ex) if {
	cves := object.get(ex, "cves_fixed", [])
	ghsas := object.get(ex, "ghsas_fixed", [])
	is_array(cves)
	is_array(ghsas)
	every id in cves {
		valid_advisory_record(tool, version, id)
	}
	every id in ghsas {
		valid_advisory_record(tool, version, id)
	}
}

exemption_advisory_count(ex) := n if {
	cves := object.get(ex, "cves_fixed", [])
	ghsas := object.get(ex, "ghsas_fixed", [])
	is_array(cves)
	is_array(ghsas)
	n := count(cves) + count(ghsas)
}

valid_exemption(tool) if {
	is_object(input)
	spec := tool_specs[tool]
	r := required_releases[tool]
	ex_key := exemption_key(tool)
	ex := input.manifest.layers[spec.layer][ex_key]
	is_object(ex)
	every k in object.keys(ex) {
		k in allowed_exemption_keys
	}
	object.get(ex, "version", null) == r.version
	valid_exemption_timestamp(object.get(ex, "published_utc", null))
	valid_exemption_timestamp(object.get(ex, "cooldown_complete_utc", null))
	pub_ns := time.parse_rfc3339_ns(ex.published_utc)
	end_ns := time.parse_rfc3339_ns(ex.cooldown_complete_utc)
	pub_ns <= now_ns
	now_ns < end_ns
	pub_ns == published_ns[tool]
	end_ns == pub_ns + window_ns
	exemption_cves_valid(ex)
	exemption_ghsas_valid(ex)
	exemption_advisory_count(ex) > 0
	exemption_advisory_records_valid(tool, r.version, ex)
	object.get(ex, "applicability_confirmed", false) == true
	valid_applicability(object.get(ex, "verified_applicability", null))
	valid_affected_surface(object.get(ex, "affected_surface", null))
	valid_advisory_url(tool, ex)
}

valid_asset_exemption(tool, asset_ns) if {
	valid_exemption(tool)
	asset_ns <= now_ns
	asset_ns <= published_ns[tool] + window_ns
}

# Reject misplaced, unknown, expired, or malformed L0/L7 exemptions fail-closed.
deny contains sprintf("mislayered security patch exemption %s in layers.%s (owning layer is %s)", [key, layer, tool_specs[tool].layer]) if {
	is_object(input)
	is_object(input.manifest.layers)
	some layer, layer_obj in input.manifest.layers
	is_object(layer_obj)
	some key, _ in layer_obj
	endswith(key, "_security_patch_exemption")
	tool := exemption_key_to_tool[key]
	tool_specs[tool].layer != layer
}

deny contains sprintf("unknown security patch exemption key %s in layers.%s", [key, layer]) if {
	is_object(input)
	some layer in {"L0", "L7"}
	is_object(input.manifest.layers[layer])
	some key, _ in input.manifest.layers[layer]
	endswith(key, "_security_patch_exemption")
	not exemption_key_to_tool[key]
}

l0_l7_exemptions := {
{"layer": layer, "key": key, "tool": tool, "ex": ex} |
	is_object(input)
	some layer in {"L0", "L7"}
	is_object(input.manifest.layers[layer])
	some key, ex in input.manifest.layers[layer]
	endswith(key, "_security_patch_exemption")
	tool := exemption_key_to_tool[key]
	tool_specs[tool].layer == layer
}

deny contains sprintf("exemption layers.%s.%s must be an object", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	not is_object(item.ex)
}

deny contains sprintf("exemption layers.%s.%s has unknown field: %s", [item.layer, item.key, k]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	some k in object.keys(item.ex)
	not k in allowed_exemption_keys
}

exemption_matches_active_version(item) if {
	v := object.get(item.ex, "version", null)
	valid_version_string(v)
	v == active_tool_version[item.tool]
}

deny contains sprintf("exemption layers.%s.%s version %v does not match active %s version %v", [item.layer, item.key, object.get(item.ex, "version", null), item.tool, object.get(active_tool_version, item.tool, null)]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not exemption_matches_active_version(item)
}

deny contains sprintf("exemption layers.%s.%s has missing or invalid published_utc", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not valid_exemption_timestamp(object.get(item.ex, "published_utc", null))
}

deny contains sprintf("exemption layers.%s.%s has missing or invalid cooldown_complete_utc", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not valid_exemption_timestamp(object.get(item.ex, "cooldown_complete_utc", null))
}

deny contains sprintf("exemption layers.%s.%s cooldown_complete_utc must equal published_utc + 7 days", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	valid_exemption_timestamp(object.get(item.ex, "published_utc", null))
	valid_exemption_timestamp(object.get(item.ex, "cooldown_complete_utc", null))
	time.parse_rfc3339_ns(item.ex.cooldown_complete_utc) != time.parse_rfc3339_ns(item.ex.published_utc) + window_ns
}

deny contains sprintf("exemption layers.%s.%s expired at %s and must be removed", [item.layer, item.key, item.ex.cooldown_complete_utc]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	valid_exemption_timestamp(object.get(item.ex, "cooldown_complete_utc", null))
	now_ns >= time.parse_rfc3339_ns(item.ex.cooldown_complete_utc)
}

deny contains sprintf("exemption layers.%s.%s published_utc %s does not match upstream published_at %s", [item.layer, item.key, item.ex.published_utc, time.format(ns)]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	valid_exemption_timestamp(object.get(item.ex, "published_utc", null))
	ns := published_ns[item.tool]
	time.parse_rfc3339_ns(item.ex.published_utc) != ns
}

deny contains sprintf("exemption layers.%s.%s has invalid cves_fixed", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not exemption_cves_valid(item.ex)
}

deny contains sprintf("exemption layers.%s.%s has invalid ghsas_fixed", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not exemption_ghsas_valid(item.ex)
}

deny contains sprintf("exemption layers.%s.%s must declare at least one valid CVE or GHSA identifier", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	exemption_cves_valid(item.ex)
	exemption_ghsas_valid(item.ex)
	exemption_advisory_count(item.ex) == 0
}

deny contains sprintf("exemption layers.%s.%s lacks verified PUBLISHED repo/version-bound advisory record for %s", [item.layer, item.key, id]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	ex_ver := object.get(item.ex, "version", null)
	cves := object.get(item.ex, "cves_fixed", [])
	is_array(cves)
	some id in cves
	valid_cve(id)
	not valid_advisory_record(item.tool, ex_ver, id)
}

deny contains sprintf("exemption layers.%s.%s lacks verified PUBLISHED repo/version-bound advisory record for %s", [item.layer, item.key, id]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	ex_ver := object.get(item.ex, "version", null)
	ghsas := object.get(item.ex, "ghsas_fixed", [])
	is_array(ghsas)
	some id in ghsas
	valid_ghsa(id)
	not valid_advisory_record(item.tool, ex_ver, id)
}

deny contains sprintf("exemption layers.%s.%s requires applicability_confirmed == true", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	object.get(item.ex, "applicability_confirmed", false) != true
}

deny contains sprintf("exemption layers.%s.%s requires non-placeholder verified_applicability rationale", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not valid_applicability(object.get(item.ex, "verified_applicability", null))
}

deny contains sprintf("exemption layers.%s.%s affected_surface %v is not a tracked repository file", [item.layer, item.key, object.get(item.ex, "affected_surface", null)]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not valid_affected_surface(object.get(item.ex, "affected_surface", null))
}

deny contains sprintf("exemption layers.%s.%s requires primary advisory_url matching a declared CVE/GHSA", [item.layer, item.key]) if {
	some item in l0_l7_exemptions
	is_object(item.ex)
	not valid_advisory_url(item.tool, item.ex)
}

# --- uv.lock O(N) indexed inventory, pyproject completeness, extras/source closure & PEP 427/625 identity ---

is_virtual_root(pkg) if {
	is_object(pkg)
	object.get(pkg, "name", null) == "sota-harness"
	object.get(pkg, "source", null) == {"virtual": "."}
	not "wheels" in object.keys(pkg)
	not "sdist" in object.keys(pkg)
}

is_registry_package(pkg) if {
	is_object(pkg)
	object.get(pkg, "source", null) == {"registry": pypi_registry}
}

non_empty_string(s) if {
	is_string(s)
	trim_space(s) != ""
}

valid_uv_package_header(pkg) if {
	is_object(pkg)
	non_empty_string(object.get(pkg, "name", null))
	non_empty_string(object.get(pkg, "version", null))
	is_object(object.get(pkg, "source", null))
}

deny contains sprintf("uv.lock package entry %v must be an object with non-empty name, version, and source", [idx]) if {
	is_object(input)
	is_array(input.uv.package)
	some idx, pkg in input.uv.package
	not valid_uv_package_header(pkg)
}

valid_uv_packages := {idx: pkg |
	is_object(input)
	is_array(input.uv.package)
	some idx, pkg in input.uv.package
	valid_uv_package_header(pkg)
}

virtual_root_entries := [{"idx": idx, "pkg": pkg} |
	some idx, pkg in valid_uv_packages
	is_virtual_root(pkg)
]

virtual_roots := [entry.pkg | some entry in virtual_root_entries]

deny contains sprintf("uv.lock must contain exactly 1 virtual root package (sota-harness), got %v", [count(virtual_roots)]) if {
	is_object(input)
	is_array(input.uv.package)
	count(input.uv.package) > 0
	count(virtual_roots) != 1
}

deny contains sprintf("uv.lock package %s %s uses unsupported source: %v", [pkg.name, pkg.version, pkg.source]) if {
	some _, pkg in valid_uv_packages
	not is_virtual_root(pkg)
	not is_registry_package(pkg)
}

registry_packages := {idx: pkg |
	some idx, pkg in valid_uv_packages
	is_registry_package(pkg)
}

# Materialize name->packages maps once in O(N) via partial builder + complete wrapper so every lookup is O(1).
uv_packages_by_name_raw[pkg.name] contains pkg if {
	some _, pkg in valid_uv_packages
}

uv_packages_by_name := uv_packages_by_name_raw

registry_packages_by_name_raw[pkg.name] contains pkg if {
	some _, pkg in registry_packages
}

registry_packages_by_name := registry_packages_by_name_raw

deny contains "uv.lock has no PyPI registry package" if {
	is_object(input)
	is_array(input.uv.package)
	count(input.uv.package) > 0
	count(registry_packages) == 0
}

# Manifest-pinned Python packages across L3_L4, L5, L7, L8, L9 must exist in uv.lock with exact version.
deny contains sprintf("missing required manifest Python pin: layers.%s.pins.%s", [spec.layer, spec.manifest_key]) if {
	is_object(input)
	some _, spec in manifest_python_pin_specs
	is_object(input.manifest.layers[spec.layer].pins)
	pin := object.get(input.manifest.layers[spec.layer].pins, spec.manifest_key, null)
	not non_empty_string(pin)
}

manifest_python_pkg_matches(pkg_name, pin) if {
	some pkg in registry_packages_by_name[pkg_name]
	pkg.version == pin
}

deny contains sprintf("manifest-pinned Python package %s %s (layers.%s.pins.%s) missing from uv.lock", [pkg_name, pin, spec.layer, spec.manifest_key]) if {
	is_object(input)
	some pkg_name, spec in manifest_python_pin_specs
	is_object(input.manifest.layers[spec.layer].pins)
	pin := object.get(input.manifest.layers[spec.layer].pins, spec.manifest_key, null)
	non_empty_string(pin)
	not manifest_python_pkg_matches(pkg_name, pin)
}

# --- Full pyproject.toml direct dependency completeness on virtual root (P1-05) ---

deny contains "pyproject.toml project must be an object when present" if {
	is_object(input)
	is_object(input.pyproject)
	"project" in object.keys(input.pyproject)
	not is_object(input.pyproject.project)
}

deny contains "pyproject.toml project.dependencies must be an array when present" if {
	is_object(input)
	is_object(input.pyproject)
	is_object(object.get(input.pyproject, "project", null))
	"dependencies" in object.keys(input.pyproject.project)
	not is_array(input.pyproject.project.dependencies)
}

deny contains "pyproject.toml dependency-groups must be an object when present" if {
	is_object(input)
	is_object(input.pyproject)
	"dependency-groups" in object.keys(input.pyproject)
	not is_object(input.pyproject["dependency-groups"])
}

deny contains sprintf("pyproject.toml dependency-groups.%s must be an array", [grp]) if {
	is_object(input)
	is_object(input.pyproject)
	groups := object.get(input.pyproject, "dependency-groups", null)
	is_object(groups)
	some grp, items in groups
	not is_array(items)
}

valid_dep_group_include(item, groups) if {
	is_object(item)
	object.keys(item) == {"include-group"}
	inc := item["include-group"]
	is_string(inc)
	inc in object.keys(groups)
}

pyproject_project_deps := {parsed |
	is_object(input)
	is_object(input.pyproject)
	proj := safe_get_obj(input.pyproject, "project")
	deps := object.get(proj, "dependencies", [])
	is_array(deps)
	some req in deps
	parsed := parse_pep508_req(req)
}

deny contains sprintf("pyproject.toml project.dependencies entry is not a valid PEP 508 requirement: %v", [req]) if {
	is_object(input)
	is_object(input.pyproject)
	proj := safe_get_obj(input.pyproject, "project")
	deps := object.get(proj, "dependencies", [])
	is_array(deps)
	some req in deps
	not parse_pep508_req(req)
}

pyproject_group_deps := {{"group": grp, "name": parsed.name, "extras": parsed.extras} |
	is_object(input)
	is_object(input.pyproject)
	groups := safe_get_obj(input.pyproject, "dependency-groups")
	some grp, items in groups
	is_array(items)
	some req in items
	is_string(req)
	parsed := parse_pep508_req(req)
}

deny contains sprintf("pyproject.toml dependency-groups.%s entry is not a valid PEP 508 requirement: %v", [grp, req]) if {
	is_object(input)
	is_object(input.pyproject)
	groups := safe_get_obj(input.pyproject, "dependency-groups")
	some grp, items in groups
	is_array(items)
	some req in items
	not valid_dep_group_include(req, groups)
	not parse_pep508_req(req)
}

pyproject_direct_dep_names := {d.name | some d in pyproject_project_deps} | {d.name | some d in pyproject_group_deps}

deny contains "pyproject.toml declares no direct dependencies or dependency-groups" if {
	is_object(input)
	is_object(object.get(input, "pyproject", null))
	count(pyproject_direct_dep_names) == 0
}

extras_subset_ok(req_extras, _) if {
	count(req_extras) == 0
}

extras_subset_ok(req_extras, raw) if {
	count(req_extras) > 0
	is_array(raw)
	edge_extras := {norm_py_pkg_hyphen(e) | some e in raw; is_string(e)}
	every ex in req_extras {
		ex in edge_extras
	}
}

root_dep_edge_matches(edges, name, req_extras) if {
	is_array(edges)
	some d in edges
	valid_dep_edge(d)
	d.name == name
	extras_subset_ok(req_extras, object.get(d, "extra", []))
}

root_meta_edge_matches(edges, name, req_extras) if {
	is_array(edges)
	some d in edges
	valid_dep_edge(d)
	d.name == name
	extras_subset_ok(req_extras, object.get(d, "extras", []))
}

deny contains sprintf("pyproject.toml project.dependencies package %s missing from uv.lock virtual root dependencies", [d.name]) if {
	count(virtual_roots) == 1
	some d in pyproject_project_deps
	not root_dep_edge_matches(object.get(virtual_roots[0], "dependencies", []), d.name, d.extras)
}

deny contains sprintf("pyproject.toml project.dependencies package %s missing from uv.lock virtual root metadata.requires-dist", [d.name]) if {
	count(virtual_roots) == 1
	some d in pyproject_project_deps
	meta := safe_get_obj(virtual_roots[0], "metadata")
	not root_meta_edge_matches(object.get(meta, "requires-dist", []), d.name, d.extras)
}

deny contains sprintf("pyproject.toml dependency-groups.%s package %s missing from uv.lock virtual root dev-dependencies.%s", [d.group, d.name, d.group]) if {
	count(virtual_roots) == 1
	some d in pyproject_group_deps
	dev_deps := safe_get_obj(virtual_roots[0], "dev-dependencies")
	not root_dep_edge_matches(object.get(dev_deps, d.group, []), d.name, d.extras)
}

deny contains sprintf("pyproject.toml dependency-groups.%s package %s missing from uv.lock virtual root metadata.requires-dev.%s", [d.group, d.name, d.group]) if {
	count(virtual_roots) == 1
	some d in pyproject_group_deps
	meta := safe_get_obj(virtual_roots[0], "metadata")
	req_dev := safe_get_obj(meta, "requires-dev")
	not root_meta_edge_matches(object.get(req_dev, d.group, []), d.name, d.extras)
}

deny contains sprintf("pyproject.toml direct dependency %s is not resolved in uv.lock", [name]) if {
	some name in pyproject_direct_dep_names
	not registry_packages_by_name[name]
}

# --- Dependency-graph closure with extras & source identity (P1-04) ---

pkg_dep_edges(pkg) := edges if {
	direct := [d |
		is_array(object.get(pkg, "dependencies", null))
		some d in pkg.dependencies
	]
	opt := [d |
		is_object(object.get(pkg, "optional-dependencies", null))
		some _, grp in pkg["optional-dependencies"]
		is_array(grp)
		some d in grp
	]
	dev := [d |
		is_object(object.get(pkg, "dev-dependencies", null))
		some _, grp in pkg["dev-dependencies"]
		is_array(grp)
		some d in grp
	]
	edges := array.concat(array.concat(direct, opt), dev)
}

pkg_dep_edges_by_idx := {idx: pkg_dep_edges(pkg) |
	some idx, pkg in valid_uv_packages
}

deny contains sprintf("uv.lock package %s %s has malformed dependencies field", [pkg.name, pkg.version]) if {
	some _, pkg in valid_uv_packages
	"dependencies" in object.keys(pkg)
	not is_array(pkg.dependencies)
}

deny contains sprintf("uv.lock package %s %s has malformed optional-dependencies or dev-dependencies field", [pkg.name, pkg.version]) if {
	some _, pkg in valid_uv_packages
	some field in {"optional-dependencies", "dev-dependencies"}
	field in object.keys(pkg)
	not valid_dep_group_map(pkg[field])
}

valid_dep_group_map(m) if {
	is_object(m)
	every _, grp in m {
		is_array(grp)
	}
}

valid_dep_edge(dep) if {
	is_object(dep)
	non_empty_string(object.get(dep, "name", null))
}

deny contains sprintf("uv.lock package %s %s has malformed dependency edge: %v", [pkg.name, pkg.version, dep]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	not valid_dep_edge(dep)
}

deny contains sprintf("uv.lock package %s %s has malformed extra field on dependency %s", [pkg.name, pkg.version, dep.name]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	valid_dep_edge(dep)
	"extra" in object.keys(dep)
	not valid_dep_extras_list(dep.extra)
}

valid_dep_extras_list(extras) if {
	is_array(extras)
	count(extras) > 0
	every ex in extras {
		non_empty_string(ex)
	}
}

deny contains sprintf("uv.lock package %s %s has malformed source field on dependency %s", [pkg.name, pkg.version, dep.name]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	valid_dep_edge(dep)
	"source" in object.keys(dep)
	not is_object(dep.source)
}

dep_version_matches(dep, _) if {
	not "version" in object.keys(dep)
}

dep_version_matches(dep, target) if {
	"version" in object.keys(dep)
	target.version == dep.version
}

dep_source_matches(dep, _) if {
	not "source" in object.keys(dep)
}

dep_source_matches(dep, target) if {
	"source" in object.keys(dep)
	target.source == dep.source
}

dep_target_exists(dep) if {
	some target in uv_packages_by_name[dep.name]
	dep_version_matches(dep, target)
	dep_source_matches(dep, target)
}

deny contains sprintf("uv.lock package %s %s references unresolved dependency %v", [pkg.name, pkg.version, dep]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	valid_dep_edge(dep)
	not dep_target_exists(dep)
}

dep_extra_defined_on_target(dep, ex) if {
	some target in uv_packages_by_name[dep.name]
	dep_version_matches(dep, target)
	dep_source_matches(dep, target)
	opt := object.get(target, "optional-dependencies", null)
	is_object(opt)
	is_array(object.get(opt, ex, null))
}

dep_all_extras_defined_on_same_target(dep) if {
	some target in uv_packages_by_name[dep.name]
	dep_version_matches(dep, target)
	dep_source_matches(dep, target)
	opt := object.get(target, "optional-dependencies", null)
	is_object(opt)
	every ex in dep.extra {
		is_array(object.get(opt, ex, null))
	}
}

deny contains sprintf("uv.lock package %s %s references undefined extra %s on dependency %s", [pkg.name, pkg.version, ex, dep.name]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	valid_dep_edge(dep)
	valid_dep_extras_list(object.get(dep, "extra", null))
	some ex in dep.extra
	not dep_extra_defined_on_target(dep, ex)
}

deny contains sprintf("uv.lock package %s %s references extras %v not jointly defined on a single resolved %s target", [pkg.name, pkg.version, dep.extra, dep.name]) if {
	some idx, edges in pkg_dep_edges_by_idx
	pkg := valid_uv_packages[idx]
	some dep in edges
	valid_dep_edge(dep)
	valid_dep_extras_list(object.get(dep, "extra", null))
	count(dep.extra) > 1
	not dep_all_extras_defined_on_same_target(dep)
}

deny contains sprintf("uv.lock virtual root metadata.requires-dist references unresolved dependency %s", [dep.name]) if {
	count(virtual_roots) == 1
	meta := safe_get_obj(virtual_roots[0], "metadata")
	req_dist := object.get(meta, "requires-dist", [])
	is_array(req_dist)
	some dep in req_dist
	valid_dep_edge(dep)
	not uv_packages_by_name[dep.name]
}

deny contains sprintf("uv.lock virtual root metadata.requires-dev references unresolved dependency %s", [dep.name]) if {
	count(virtual_roots) == 1
	meta := safe_get_obj(virtual_roots[0], "metadata")
	req_dev := safe_get_obj(meta, "requires-dev")
	some _, grp in req_dev
	is_array(grp)
	some dep in grp
	valid_dep_edge(dep)
	not uv_packages_by_name[dep.name]
}

root_dep_names := {dep.name |
	count(virtual_root_entries) == 1
	some dep in pkg_dep_edges_by_idx[virtual_root_entries[0].idx]
	valid_dep_edge(dep)
}

deny contains sprintf("uv.lock virtual root sota-harness does not reference manifest-pinned Python package %s", [pkg_name]) if {
	count(virtual_roots) == 1
	some pkg_name, _ in manifest_python_pin_specs
	not pkg_name in root_dep_names
}

# --- uv.lock artifact shape, PEP 427/625 filename binding & cooldown ---

deny contains sprintf("uv.lock registry package %s %s has non-array wheels field", [pkg.name, pkg.version]) if {
	some _, pkg in registry_packages
	"wheels" in object.keys(pkg)
	not is_array(pkg.wheels)
}

deny contains sprintf("uv.lock registry package %s %s has non-object wheel entry", [pkg.name, pkg.version]) if {
	some _, pkg in registry_packages
	is_array(object.get(pkg, "wheels", null))
	some w in pkg.wheels
	not is_object(w)
}

deny contains sprintf("uv.lock registry package %s %s has non-object sdist field", [pkg.name, pkg.version]) if {
	some _, pkg in registry_packages
	"sdist" in object.keys(pkg)
	not is_object(pkg.sdist)
}

pkg_wheels(pkg) := [{"kind": "wheel", "obj": w} | some w in pkg.wheels; is_object(w)] if {
	is_array(object.get(pkg, "wheels", null))
} else := []

pkg_sdists(pkg) := [{"kind": "sdist", "obj": pkg.sdist}] if {
	is_object(object.get(pkg, "sdist", null))
} else := []

pkg_artifacts_by_idx := {idx: array.concat(pkg_wheels(pkg), pkg_sdists(pkg)) |
	some idx, pkg in registry_packages
}

deny contains sprintf("uv.lock registry package %s %s has neither wheels nor sdist", [pkg.name, pkg.version]) if {
	some idx, pkg in registry_packages
	count(pkg_artifacts_by_idx[idx]) == 0
}

python_files := {sprintf("%d|%d", [idx, f_idx]): {
	"name": pkg.name,
	"version": pkg.version,
	"kind": entry.kind,
	"url": object.get(entry.obj, "url", null),
	"hash": object.get(entry.obj, "hash", null),
	"time": object.get(entry.obj, "upload-time", null),
} |
	some idx, pkg in registry_packages
	some f_idx, entry in pkg_artifacts_by_idx[idx]
}

deny contains "uv.lock has no registry file" if {
	count(registry_packages) > 0
	count(python_files) == 0
}

valid_pypi_file_url(url) if {
	is_string(url)
	regex.match(pypi_file_url_re, url)
	not contains(url, "..")
}

valid_python_file_names := {k: url_filename(f.url) |
	some k, f in python_files
	valid_pypi_file_url(f.url)
}

python_file_upload_ns := {k: time.parse_rfc3339_ns(f.time) |
	some k, f in python_files
	valid_utc_timestamp(f.time)
}

deny contains sprintf("%s %s (%s): uv.lock artifact URL is not a canonical PyPI files.pythonhosted.org URL: %v", [f.name, f.version, f.kind, f.url]) if {
	some k, f in python_files
	not valid_python_file_names[k]
}

deny contains sprintf("%s %s: wheel URL filename %s does not match PEP 427 package/version/tag identity", [f.name, f.version, file]) if {
	some k, file in valid_python_file_names
	f := python_files[k]
	f.kind == "wheel"
	not valid_wheel_filename(f.name, f.version, file)
}

deny contains sprintf("%s %s: sdist URL filename %s does not match strict PEP 625 .tar.gz package/version identity", [f.name, f.version, file]) if {
	some k, file in valid_python_file_names
	f := python_files[k]
	f.kind == "sdist"
	not valid_sdist_filename(f.name, f.version, file)
}

deny contains sprintf("%s %s (%s): uv.lock artifact has missing or invalid sha256 hash", [f.name, f.version, f.kind]) if {
	some _, f in python_files
	not valid_sha256_checksum(f.hash)
}

deny contains sprintf("%s %s (%s): uv.lock artifact has missing or invalid upload-time: %v", [f.name, f.version, f.kind, f.time]) if {
	some k, f in python_files
	not python_file_upload_ns[k]
}

deny contains sprintf("%s %s (%s): uploaded %s, inside the 7-day window", [f.name, f.version, f.kind, f.time]) if {
	some k, ns in python_file_upload_ns
	f := python_files[k]
	now_ns < ns + window_ns
}

decision := {
	"allow": allow,
	"deny": deny,
}

summary := {
	"allow": allow,
	"required_releases": count(required_releases),
	"dated_releases": count(dated_releases),
	"locked_artifacts": count(locked_artifacts),
	"verified_artifacts": count(verified_artifacts),
	"virtual_roots": count(virtual_roots),
	"registry_packages": count(registry_packages),
	"python_files": count(python_files),
	"pyproject_direct_deps": count(pyproject_direct_dep_names),
	"tracked_files": count(tracked_files_set),
	"deny": count(deny),
}
