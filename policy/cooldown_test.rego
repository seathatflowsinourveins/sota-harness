package sota.cooldown_test

import data.sota.cooldown
import rego.v1

now := time.parse_rfc3339_ns("2026-12-26T19:00:00Z")

sha_linux := "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5"

sha_macos := "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8"

sha_py := "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1"

# Canonical fixture versions matching live pins.
tool_versions := {
	"actionlint": "1.7.12",
	"age": "1.4.0",
	"ast-grep": "0.51.4",
	"fnox": "1.54.0",
	"github:quint-co/quint": "0.35.0",
	"gitleaks": "8.30.1",
	"just": "1.59.0",
	"mise": "2026.12.10",
	"opa": "1.23.3",
	"osv-scanner": "2.8.0",
	"prek": "0.6.1",
	"python": "3.13.18",
	"ruff": "0.17.8",
	"syft": "1.58.0",
	"trivy": "0.77.0",
	"ty": "1.5.0",
	"uv": "0.14.0",
	"yq": "4.55.1",
	"zizmor": "1.33.1",
}

python_pin_versions := {
	"alembic": "1.20.1",
	"dbos": "3.9.0",
	"hypothesis": "6.177.1",
	"inspect-ai": "0.3.298",
	"mcp": "2.4.0",
	"mlflow-skinny": "3.18.1",
	"openai": "3.72.0",
	"opentelemetry-api": "1.46.2",
	"opentelemetry-sdk": "1.46.2",
	"pydantic-ai-slim": "2.83.0",
	"pytest": "9.2.0",
	"pytest-xdist": "3.9.0",
	"ruff": "0.17.8",
	"sqlalchemy": "2.1.10",
	"ty": "1.5.0",
	"zensical": "0.1.7",
}

tool_tag(tool, ver) := "20261215" if {
	tool == "python"
} else := cooldown.expected_tag(tool, ver)

tool_asset_api(repo, idx) := sprintf("https://api.github.com/repos/%s/releases/assets/%d", [repo, idx])

# Build a complete canonical mise.lock entry for any locked tool.
mk_mise_tool(tool, ver) := [{
	"version": ver,
	"platforms.linux-x64": mk_platform(tool, "platforms.linux-x64", ver, sha_linux, 1001),
	"platforms.macos-arm64": mk_platform(tool, "platforms.macos-arm64", ver, sha_macos, 1002),
}]

mk_platform(tool, plat, ver, csum, _) := {
	"url": sprintf("https://github.com/%s/releases/download/%s/%s", [
		cooldown.tool_specs[tool].repo,
		tool_tag(tool, ver),
		cooldown.expected_asset(tool, plat, ver, tool_tag(tool, ver)),
	]),
	"checksum": csum,
} if {
	tool in {"fnox", "python"}
} else := {
	"url": sprintf("https://github.com/%s/releases/download/%s/%s", [
		cooldown.tool_specs[tool].repo,
		tool_tag(tool, ver),
		cooldown.expected_asset(tool, plat, ver, tool_tag(tool, ver)),
	]),
	"checksum": csum,
	"url_api": tool_asset_api(cooldown.tool_specs[tool].repo, api_id),
} if {
	api_id := {"platforms.linux-x64": 1001, "platforms.macos-arm64": 1002}[plat]
}

mk_py_pkg(name, ver) := {
	"name": name,
	"version": ver,
	"source": {"registry": "https://pypi.org/simple"},
	"sdist": {
		"url": sprintf("https://files.pythonhosted.org/packages/aa/bb/%s-%s.tar.gz", [cooldown.norm_py_name(name), ver]),
		"hash": sha_py,
		"upload-time": "2026-12-01T00:00:00Z",
	},
	"wheels": [{
		"url": sprintf("https://files.pythonhosted.org/packages/aa/bb/%s-%s-py3-none-any.whl", [cooldown.norm_py_name(name), ver]),
		"hash": sha_py,
		"upload-time": "2026-12-01T00:00:00Z",
	}],
}

base_mise_tools := {tool: mk_mise_tool(tool, tool_versions[tool]) |
	some tool, spec in cooldown.tool_specs
	spec.locked
}

layer_pins(layer) := {spec.manifest_key: tool_versions[tool] |
	some tool, spec in cooldown.tool_specs
	spec.layer == layer
	spec.manifest_key != ""
}

py_layer_pins(layer) := {spec.manifest_key: python_pin_versions[pkg] |
	some pkg, spec in cooldown.manifest_python_pin_specs
	spec.layer == layer
}

root_uv_pkg := {
	"name": "sota-harness",
	"version": "1.0.0",
	"source": {"virtual": "."},
	"dev-dependencies": {"all": [{"name": pkg} | some pkg, _ in python_pin_versions]},
}

base_uv_packages := array.concat(
	[root_uv_pkg],
	[mk_py_pkg(pkg, ver) | some pkg, ver in python_pin_versions],
)

base := {
	"mise": {"tools": base_mise_tools},
	"uv": {
		"options": {"exclude-newer-span": "P7D"},
		"package": base_uv_packages,
	},
	"manifest": {
		"lockfile_cooldown_days": 7,
		"layers": {
			"L0": {"pins": layer_pins("L0")},
			"L3_L4": {"pins": py_layer_pins("L3_L4")},
			"L5": {"pins": py_layer_pins("L5")},
			"L7": {"pins": layer_pins("L7")},
			"L8": {"pins": py_layer_pins("L8")},
			"L9": {
				"pins": object.union(py_layer_pins("L9"), {"grafana": "13.4.1", "mlflow": "3.18.1", "otel_collector": "0.167.0"}),
				"grafana_security_patch_exemption": {
					"version": "13.4.1",
					"published_utc": "2026-12-22T14:37:00Z",
					"cooldown_complete_utc": "2026-12-29T14:37:00Z",
					"cves_fixed": ["CVE-2026-110329"],
				},
			},
		},
	},
	"advisory_records": {},
}

# Build GitHub release mock responses for all 19 canonical releases + fresh test targets.
base_release_entry(tool) := {
	"url": sprintf("https://api.github.com/repos/%s/releases/tags/%s", [cooldown.tool_specs[tool].repo, tool_tag(tool, tool_versions[tool])]),
	"body": {
		"tag_name": tool_tag(tool, tool_versions[tool]),
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-10T12:00:00Z",
		"assets": release_assets(tool, tool_versions[tool], "2026-12-10T12:00:00Z"),
	},
}

release_assets(tool, _, _) := [] if {
	not cooldown.tool_specs[tool].locked
} else := [
	{
		"name": cooldown.expected_asset(tool, "platforms.linux-x64", ver, tool_tag(tool, ver)),
		"digest": sha_linux,
		"url": tool_asset_api(cooldown.tool_specs[tool].repo, 1001),
		"updated_at": ts,
	},
	{
		"name": cooldown.expected_asset(tool, "platforms.macos-arm64", ver, tool_tag(tool, ver)),
		"digest": sha_macos,
		"url": tool_asset_api(cooldown.tool_specs[tool].repo, 1002),
		"updated_at": ts,
	},
] if {
	ver := tool_versions[tool]
	ts := "2026-12-10T12:00:00Z"
}

extra_releases := {
	"https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.17": {
		"tag_name": "v2026.12.17",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-24T22:37:48Z",
		"assets": [],
	},
	"https://api.github.com/repos/j178/prek/releases/tags/v0.6.2": {
		"tag_name": "v0.6.2",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-21T05:40:05Z",
		"assets": [
			{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": sha_linux, "url": tool_asset_api("j178/prek", 1001), "updated_at": "2026-12-21T05:40:00Z"},
			{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_macos, "url": tool_asset_api("j178/prek", 1002), "updated_at": "2026-12-21T05:40:00Z"},
		],
	},
	"https://api.github.com/repos/open-policy-agent/opa/releases/tags/v1.23.4": {
		"tag_name": "v1.23.4",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-24T12:00:00Z",
		"assets": [
			{"name": "opa_linux_amd64_static", "digest": sha_linux, "url": tool_asset_api("open-policy-agent/opa", 1001), "updated_at": "2026-12-24T12:00:00Z"},
			{"name": "opa_darwin_arm64_static", "digest": sha_macos, "url": tool_asset_api("open-policy-agent/opa", 1002), "updated_at": "2026-12-24T12:00:00Z"},
		],
	},
}

releases_db := object.union(
	{entry.url: entry.body | some tool, _ in cooldown.tool_specs; entry := base_release_entry(tool)},
	extra_releases,
)

reply(req) := {"status_code": 200, "body": releases_db[req.url]} if {
	releases_db[req.url]
} else := {"status_code": 404, "body": {}}

limited(_) := {"status_code": 403, "body": {}}

eval_decision(doc) := res if {
	res := {"allow": cooldown.allow, "deny": cooldown.deny} with input as doc with http.send as reply with cooldown.now_ns as now
}

eval_allow(doc) if {
	eval_decision(doc).allow
}

eval_deny(doc) := eval_decision(doc).deny

bumped_mise := json.patch(base, [{"op": "replace", "path": "/manifest/layers/L0/pins/mise", "value": "2026.12.17"}])

valid_mise_advisory_records := {
	"GHSA-88vw-p7pp-r9v8": {"id": "GHSA-88vw-p7pp-r9v8", "repo": "jdx/mise", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
	"GHSA-6mpx-394w-6p3x": {"id": "GHSA-6mpx-394w-6p3x", "repo": "jdx/mise", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
}

valid_mise_exemption := {
	"version": "2026.12.17",
	"published_utc": "2026-12-24T22:37:48Z",
	"cooldown_complete_utc": "2026-12-31T22:37:48Z",
	"ghsas_fixed": ["GHSA-88vw-p7pp-r9v8", "GHSA-6mpx-394w-6p3x"],
	"verified_applicability": "Confirmed host runs mise with git-sourced tools exposed to GHSA-88vw-p7pp-r9v8.",
	"affected_surface": "mise.toml and .github/workflows/ci.yml",
	"advisory_url": "https://github.com/jdx/mise/security/advisories/GHSA-88vw-p7pp-r9v8",
}

bumped_opa_base := json.patch(base, [
	{"op": "replace", "path": "/manifest/layers/L7/pins/opa", "value": "1.23.4"},
	{"op": "replace", "path": "/mise/tools/opa/0/version", "value": "1.23.4"},
	{"op": "replace", "path": "/mise/tools/opa/0/platforms.linux-x64/url", "value": "https://github.com/open-policy-agent/opa/releases/download/v1.23.4/opa_linux_amd64_static"},
	{"op": "replace", "path": "/mise/tools/opa/0/platforms.macos-arm64/url", "value": "https://github.com/open-policy-agent/opa/releases/download/v1.23.4/opa_darwin_arm64_static"},
	{"op": "add", "path": "/manifest/layers/L7/opa_security_patch_exemption", "value": {
		"version": "1.23.4",
		"published_utc": "2026-12-24T12:00:00Z",
		"cooldown_complete_utc": "2026-12-31T12:00:00Z",
		"cves_fixed": ["CVE-2026-123456"],
		"verified_applicability": "Repo evaluates OPA Rego policies on every PR via ci.yml and just policy.",
		"affected_surface": "policy/ and .github/workflows/ci.yml",
		"advisory_url": "https://www.cve.org/CVERecord?id=CVE-2026-123456",
	}},
	{"op": "replace", "path": "/advisory_records", "value": {
		"CVE-2026-123456": {"id": "CVE-2026-123456", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
	}},
])

# --- Baseline & fail-closed structure tests ---

test_valid_baseline_allowed if {
	eval_allow(base)
	count(eval_deny(base)) == 0
}

test_empty_and_missing_inputs_denied if {
	not cooldown.allow
	not eval_allow({})
	not eval_allow([])
	count(eval_deny({})) > 0
	count(eval_deny([])) > 0

	every path in ["/mise", "/mise/tools", "/uv", "/uv/package", "/uv/options", "/manifest", "/manifest/layers", "/manifest/layers/L0", "/manifest/layers/L7", "/advisory_records"] {
		doc := json.patch(base, [{"op": "remove", "path": path}])
		not eval_allow(doc)
		count(eval_deny(doc)) > 0
	}
}

test_weakened_cooldown_settings_denied if {
	every bad_days in [6, 0, "7", 7.5, null] {
		doc := json.patch(base, [{"op": "replace", "path": "/manifest/lockfile_cooldown_days", "value": bad_days}])
		not eval_allow(doc)
		"manifest.lockfile_cooldown_days must equal integer 7" in eval_deny(doc)
	}
	every bad_span in ["P1D", "P0D", "", null] {
		doc := json.patch(base, [{"op": "replace", "path": "/uv/options/exclude-newer-span", "value": bad_span}])
		not eval_allow(doc)
		"uv.lock options.exclude-newer-span must equal P7D" in eval_deny(doc)
	}
}

# --- Round-1 P1-01: Expired exemptions & future-dated assets/releases ---

reply_opa_expired_replacement(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "opa_linux_amd64_static", "digest": sha_linux, "url": tool_asset_api("open-policy-agent/opa", 1001), "updated_at": "2026-12-31T11:59:59Z"},
	{"name": "opa_darwin_arm64_static", "digest": sha_macos, "url": tool_asset_api("open-policy-agent/opa", 1002), "updated_at": "2026-12-24T12:00:00Z"},
]})} if {
	endswith(req.url, "/open-policy-agent/opa/releases/tags/v1.23.4")
} else := reply(req)

reply_opa_future_asset(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "opa_linux_amd64_static", "digest": sha_linux, "url": tool_asset_api("open-policy-agent/opa", 1001), "updated_at": "2026-12-27T00:00:00Z"},
	{"name": "opa_darwin_arm64_static", "digest": sha_macos, "url": tool_asset_api("open-policy-agent/opa", 1002), "updated_at": "2026-12-24T12:00:00Z"},
]})} if {
	endswith(req.url, "/open-policy-agent/opa/releases/tags/v1.23.4")
} else := reply(req)

reply_future_published(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"published_at": "2026-12-27T00:00:00Z"})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

test_r1_p1_01_expired_exemption_and_replacement_asset_denied if {
	# Exact counterexample: now is 2026-12-31T12:00:01Z (1s after cooldown_complete_utc),
	# replacement asset uploaded at 2026-12-31T11:59:59Z.
	after_expiry := time.parse_rfc3339_ns("2026-12-31T12:00:01Z")
	not cooldown.allow with input as bumped_opa_base with http.send as reply_opa_expired_replacement with cooldown.now_ns as after_expiry
	msgs := cooldown.deny with input as bumped_opa_base with http.send as reply_opa_expired_replacement with cooldown.now_ns as after_expiry
	some m1 in msgs
	contains(m1, "expired at 2026-12-31T12:00:00Z")
	some m2 in msgs
	contains(m2, "asset updated 2026-12-31T11:59:59Z")
}

test_r1_p1_01_future_asset_and_future_published_denied if {
	# Active exemption (now = 2026-12-26T19:00:00Z), but asset updated_at is in the future (2026-12-27T00:00:00Z).
	not cooldown.allow with input as bumped_opa_base with http.send as reply_opa_future_asset with cooldown.now_ns as now
	msgs := cooldown.deny with input as bumped_opa_base with http.send as reply_opa_future_asset with cooldown.now_ns as now
	some m in msgs
	contains(m, "GitHub asset updated_at 2026-12-27T00:00:00Z is in the future")

	# Future published_at rejected unconditionally.
	not cooldown.allow with input as base with http.send as reply_future_published with cooldown.now_ns as now
	msgs2 := cooldown.deny with input as base with http.send as reply_future_published with cooldown.now_ns as now
	some m2 in msgs2
	contains(m2, "published_at 2026-12-27T00:00:00Z is in the future")
}

# --- Round-1 P1-02: Placeholder applicability & structured applicability evidence ---

test_r1_p1_02_placeholder_applicability_phrases_denied if {
	# Exact counterexamples from blind review + unverified/negating phrases.
	every bad_app in [
		"",
		"   ",
		null,
		true,
		"Not yet verified",
		"Not applicable",
		"To be determined",
		"TBD: awaiting confirmation",
		"Status is pending review by owner",
		"Exposure unknown for current host",
		"TODO check if host uses git tools",
		"N/A for this repository config",
		"Placeholder text for patch window",
		"Awaiting confirmation from security team",
		"None of our hosts are affected",
	] {
		ex := object.union(valid_mise_exemption, {"verified_applicability": bad_app})
		doc := json.patch(bumped_mise, [
			{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
			{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
		])
		res := eval_decision(doc)
		not res.allow
		count(res.deny) > 0
	}
}

test_r1_p1_02_missing_or_invalid_affected_surface_denied if {
	every bad_surface in ["", null, "TBD", "some unrelated host", "Not applicable in mise.toml"] {
		ex := object.union(valid_mise_exemption, {"affected_surface": bad_surface})
		doc := json.patch(bumped_mise, [
			{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
			{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
		])
		res := eval_decision(doc)
		not res.allow
		count(res.deny) > 0
	}
}

test_r1_p1_02_missing_or_invalid_advisory_url_denied if {
	every bad_url in [
		"",
		null,
		"https://example.org/advisory",
		"https://github.com/other/repo/security/advisories/GHSA-88vw-p7pp-r9v8",
		"https://github.com/jdx/mise/security/advisories/GHSA-2222-2222-2222",
	] {
		ex := object.union(valid_mise_exemption, {"advisory_url": bad_url})
		doc := json.patch(bumped_mise, [
			{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
			{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
		])
		res := eval_decision(doc)
		not res.allow
		count(res.deny) > 0
	}
}

# --- Round-1 P1-03: Official CVE syntax, future years, and verified primary advisory status ---

test_r1_p1_03_cve_syntax_future_year_and_rejected_advisory_denied if {
	# Leading zero in 5-digit CVE sequence: CVE-2026-01234
	leading_zero := json.patch(bumped_opa_base, [
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/cves_fixed", "value": ["CVE-2026-01234"]},
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/advisory_url", "value": "https://www.cve.org/CVERecord?id=CVE-2026-01234"},
		{"op": "replace", "path": "/advisory_records", "value": {"CVE-2026-01234": {"id": "CVE-2026-01234", "status": "PUBLISHED", "rejected": false, "withdrawn": false}}},
	])
	not eval_allow(leading_zero)
	count(eval_deny(leading_zero)) > 0

	# Future CVE year > evaluation_year (2099 > 2026): CVE-2099-1234
	future_year := json.patch(bumped_opa_base, [
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/cves_fixed", "value": ["CVE-2099-1234"]},
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/advisory_url", "value": "https://www.cve.org/CVERecord?id=CVE-2099-1234"},
		{"op": "replace", "path": "/advisory_records", "value": {"CVE-2099-1234": {"id": "CVE-2099-1234", "status": "PUBLISHED", "rejected": false, "withdrawn": false}}},
	])
	not eval_allow(future_year)
	count(eval_deny(future_year)) > 0

	# Rejected CVE record: CVE-2014-10000
	rejected_cve := json.patch(bumped_opa_base, [
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/cves_fixed", "value": ["CVE-2014-10000"]},
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/advisory_url", "value": "https://www.cve.org/CVERecord?id=CVE-2014-10000"},
		{"op": "replace", "path": "/advisory_records", "value": {"CVE-2014-10000": {"id": "CVE-2014-10000", "status": "REJECTED", "rejected": true, "withdrawn": true}}},
	])
	not eval_allow(rejected_cve)
	some m_rej in eval_deny(rejected_cve)
	contains(m_rej, "lacks verified PUBLISHED primary advisory status for CVE-2014-10000")

	# Missing advisory record fails closed
	missing_rec := json.patch(bumped_opa_base, [{"op": "replace", "path": "/advisory_records", "value": {}}])
	not eval_allow(missing_rec)
	some m_miss in eval_deny(missing_rec)
	contains(m_miss, "lacks verified PUBLISHED primary advisory status for CVE-2026-123456")

	# Withdrawn or wrong-repo GHSA fails closed
	withdrawn_ghsa := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": valid_mise_exemption},
		{"op": "replace", "path": "/advisory_records", "value": {
			"GHSA-88vw-p7pp-r9v8": {"id": "GHSA-88vw-p7pp-r9v8", "repo": "jdx/mise", "status": "PUBLISHED", "rejected": false, "withdrawn": true},
			"GHSA-6mpx-394w-6p3x": {"id": "GHSA-6mpx-394w-6p3x", "repo": "jdx/mise", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
		}},
	])
	not eval_allow(withdrawn_ghsa)

	wrong_repo_ghsa := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": valid_mise_exemption},
		{"op": "replace", "path": "/advisory_records", "value": {
			"GHSA-88vw-p7pp-r9v8": {"id": "GHSA-88vw-p7pp-r9v8", "repo": "other/repo", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
			"GHSA-6mpx-394w-6p3x": {"id": "GHSA-6mpx-394w-6p3x", "repo": "jdx/mise", "status": "PUBLISHED", "rejected": false, "withdrawn": false},
		}},
	])
	not eval_allow(wrong_repo_ghsa)
}

# --- Round-1 P1-04: Full canonical lock inventories & uv.lock dependency-graph closure ---

test_r1_p1_04_all_five_partial_inventory_mutations_denied if {
	# Mutation 1: Delete prek from BOTH manifest AND mise.lock
	no_prek_anywhere := json.patch(base, [
		{"op": "remove", "path": "/manifest/layers/L0/pins/prek"},
		{"op": "remove", "path": "/mise/tools/prek"},
	])
	not eval_allow(no_prek_anywhere)
	"missing required canonical manifest pin: layers.L0.pins.prek" in eval_deny(no_prek_anywhere)
	"required canonical tool prek missing from mise.lock" in eval_deny(no_prek_anywhere)

	# Mutation 2: Delete ruff from uv.lock
	without_ruff := [p | some p in base.uv.package; p.name != "ruff"]
	doc_no_ruff := json.patch(base, [{"op": "replace", "path": "/uv/package", "value": without_ruff}])
	not eval_allow(doc_no_ruff)
	some m_ruff in eval_deny(doc_no_ruff)
	contains(m_ruff, "ruff")

	# Mutation 3: Keep only 1 registry package in uv.lock
	only_one := [root_uv_pkg, mk_py_pkg("ruff", "0.17.8")]
	doc_one := json.patch(base, [{"op": "replace", "path": "/uv/package", "value": only_one}])
	not eval_allow(doc_one)
	count(eval_deny(doc_one)) > 0

	# Mutation 4: Delete virtual project root (sota-harness) from uv.lock
	no_root := [p | some p in base.uv.package; p.name != "sota-harness"]
	doc_no_root := json.patch(base, [{"op": "replace", "path": "/uv/package", "value": no_root}])
	not eval_allow(doc_no_root)
	"uv.lock must contain exactly 1 virtual root package (sota-harness), got 0" in eval_deny(doc_no_root)

	# Mutation 5: Add an unresolved dependency to a package in uv.lock
	unresolved := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/1/dependencies",
		"value": [{"name": "missing-transitive-dep"}],
	}])
	not eval_allow(unresolved)
	some m_dep in eval_deny(unresolved)
	contains(m_dep, "references unresolved dependency missing-transitive-dep")
}

# --- Round-1 P1-05: PyPI artifact-to-package identity (PEP 427 wheels & PEP 625 sdists) ---

test_r1_p1_05_pypi_wheel_and_sdist_filename_identity_enforced if {
	# .tar.gz smuggled into wheels[]
	tar_in_wheels := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/wheels/0/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1.tar.gz",
	}])
	not eval_allow(tar_in_wheels)
	some m1 in eval_deny(tar_in_wheels)
	contains(m1, "does not match PEP 427 package/version identity")

	# Wrong version (0.9.0) on wheel for package version 1.20.1
	wrong_wheel_ver := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/wheels/0/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/alembic-0.9.0-py3-none-any.whl",
	}])
	not eval_allow(wrong_wheel_ver)
	some m2 in eval_deny(wrong_wheel_ver)
	contains(m2, "does not match PEP 427 package/version identity")

	# Wrong package (aiobotocore) on wheel for agent-client-protocol / alembic
	wrong_wheel_pkg := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/wheels/0/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/aiobotocore-1.20.1-py3-none-any.whl",
	}])
	not eval_allow(wrong_wheel_pkg)
	some m3 in eval_deny(wrong_wheel_pkg)
	contains(m3, "does not match PEP 427 package/version identity")

	# .whl smuggled into sdist
	whl_in_sdist := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/sdist/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1-py3-none-any.whl",
	}])
	not eval_allow(whl_in_sdist)
	some m4 in eval_deny(whl_in_sdist)
	contains(m4, "does not match PEP 625 package/version identity")

	# Wrong package/version on sdist
	wrong_sdist := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/sdist/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/aiobotocore-0.9.0.tar.gz",
	}])
	not eval_allow(wrong_sdist)
	some m5 in eval_deny(wrong_sdist)
	contains(m5, "does not match PEP 625 package/version identity")
}

# --- Round-1 P1-06: mise.lock url_api canonical & live asset URL identity ---

test_r1_p1_06_mise_lock_url_api_identity_enforced if {
	# Exact counterexample: replace Quint Linux url_api with https://example.org/old-asset
	bad_quint_api := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/github:quint-co~1quint/0/platforms.linux-x64/url_api",
		"value": "https://example.org/old-asset",
	}])
	not eval_allow(bad_quint_api)
	some m1 in eval_deny(bad_quint_api)
	contains(m1, "url_api https://example.org/old-asset is not a canonical GitHub asset API URL for quint-co/quint")

	# Wrong repo in url_api
	wrong_repo_api := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/github:quint-co~1quint/0/platforms.linux-x64/url_api",
		"value": "https://api.github.com/repos/attacker/quint/releases/assets/1001",
	}])
	not eval_allow(wrong_repo_api)

	# Valid repo syntax, but asset ID disagrees with live GitHub release asset.url (9999 != 1001)
	wrong_id_api := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/github:quint-co~1quint/0/platforms.linux-x64/url_api",
		"value": "https://api.github.com/repos/quint-co/quint/releases/assets/9999",
	}])
	not eval_allow(wrong_id_api)
	some m2 in eval_deny(wrong_id_api)
	contains(m2, "locked url_api https://api.github.com/repos/quint-co/quint/releases/assets/9999 does not match GitHub asset url")
}

# --- Prior P1-01..P1-03 & boundary regression tests ---

test_p1_01_mismatched_tag_and_version_denied if {
	doc := json.patch(base, [
		{"op": "replace", "path": "/manifest/layers/L0/pins/prek", "value": "0.6.2"},
		{"op": "replace", "path": "/mise/tools/prek/0/version", "value": "0.6.2"},
	])
	not eval_allow(doc)
	some m in eval_deny(doc)
	contains(m, "release tag v0.6.1 does not match version 0.6.2")
}

test_p1_01_mismatched_canonical_repo_and_asset_denied if {
	bad_repo := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://github.com/attacker/prek/releases/download/v0.6.1/prek-x86_64-unknown-linux-gnu.tar.gz",
	}])
	not eval_allow(bad_repo)

	swapped := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://github.com/j178/prek/releases/download/v0.6.1/prek-aarch64-apple-darwin.tar.gz",
	}])
	not eval_allow(swapped)
}

test_p1_01_python_build_tag_and_asset_identity_enforced if {
	bad_ver := json.patch(base, [{"op": "replace", "path": "/mise/tools/python/0/version", "value": "3.13.19"}])
	not eval_allow(bad_ver)

	bad_tag := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/v3.13.18/cpython-3.13.18+v3.13.18-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_allow(bad_tag)

	split_tags := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_allow(split_tags)
}

reply_bad_tag(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"tag_name": "v0.6.0"})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_draft(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"draft": true})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_prerelease(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"prerelease": true})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_missing_asset(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": []})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_bad_digest(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "url": tool_asset_api("j178/prek", 1001), "updated_at": "2026-12-10T12:00:00Z"},
	{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_macos, "url": tool_asset_api("j178/prek", 1002), "updated_at": "2026-12-10T12:00:00Z"},
]})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_fresh_reupload(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": sha_linux, "url": tool_asset_api("j178/prek", 1001), "updated_at": "2026-12-25T12:00:00Z"},
	{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_macos, "url": tool_asset_api("j178/prek", 1002), "updated_at": "2026-12-10T12:00:00Z"},
]})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

test_p1_01_github_api_metadata_and_asset_verification if {
	not cooldown.allow with input as base with http.send as reply_bad_tag with cooldown.now_ns as now
	not cooldown.allow with input as base with http.send as reply_draft with cooldown.now_ns as now
	not cooldown.allow with input as base with http.send as reply_prerelease with cooldown.now_ns as now
	not cooldown.allow with input as base with http.send as reply_missing_asset with cooldown.now_ns as now
	not cooldown.allow with input as base with http.send as reply_bad_digest with cooldown.now_ns as now
	not cooldown.allow with input as base with http.send as reply_fresh_reupload with cooldown.now_ns as now
}

test_p1_02_partial_mise_and_uv_inputs_denied if {
	missing_tool := json.patch(base, [{"op": "remove", "path": "/mise/tools/prek"}])
	not eval_allow(missing_tool)

	missing_plat := json.patch(base, [{"op": "remove", "path": "/mise/tools/prek/0/platforms.macos-arm64"}])
	not eval_allow(missing_plat)

	bare_pkg := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/-",
		"value": {"name": "ghost-pkg", "version": "2.0.0", "source": {"registry": "https://pypi.org/simple"}},
	}])
	not eval_allow(bare_pkg)
	"uv.lock registry package ghost-pkg 2.0.0 has neither wheels nor sdist" in eval_deny(bare_pkg)

	fresh_wheel := json.patch(base, [{"op": "replace", "path": "/uv/package/1/wheels/0/upload-time", "value": "2026-12-25T00:00:00Z"}])
	not eval_allow(fresh_wheel)

	smuggled_root := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/0/wheels",
		"value": [{"url": "https://files.pythonhosted.org/packages/aa/bb/sota_harness-1.0.0-py3-none-any.whl", "hash": sha_py, "upload-time": "2026-12-26T00:00:00Z"}],
	}])
	not eval_allow(smuggled_root)
}

test_p1_03_valid_exemptions_and_invalid_exemption_forms if {
	# Valid GHSA exemption with verified advisory_records, affected_surface, advisory_url.
	valid_mise := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": valid_mise_exemption},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	eval_allow(valid_mise)
	count(eval_deny(valid_mise)) == 0

	# Valid CVE exemption on L7 tool.
	eval_allow(bumped_opa_base)
	count(eval_deny(bumped_opa_base)) == 0

	# Blank, null, placeholder, invalid advisory IDs denied.
	every bad_ghsas in [[""], [null], "TBD", ["TBD"], [], ["GHSA-0000-0000-0000"]] {
		ex := object.union(valid_mise_exemption, {"ghsas_fixed": bad_ghsas})
		doc := json.patch(bumped_mise, [
			{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
			{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
		])
		not eval_allow(doc)
	}

	# Wrong layer denied.
	in_l7 := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L7/mise_security_patch_exemption", "value": valid_mise_exemption},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	not eval_allow(in_l7)

	# Inconsistent timestamps denied.
	wrong_end := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": object.union(valid_mise_exemption, {"cooldown_complete_utc": "2026-12-30T22:37:48Z"})},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	not eval_allow(wrong_end)
}

test_outage_and_exact_cooldown_boundary if {
	not cooldown.allow with input as base with http.send as limited with cooldown.now_ns as now
	msgs := cooldown.deny with input as base with http.send as limited with cooldown.now_ns as now
	count(msgs) == 19
	every m in msgs {
		contains(m, "HTTP 403")
	}

	before_unlock := time.parse_rfc3339_ns("2026-12-31T22:37:47Z")
	at_unlock := time.parse_rfc3339_ns("2026-12-31T22:37:48Z")
	not cooldown.allow with input as bumped_mise with http.send as reply with cooldown.now_ns as before_unlock
	cooldown.allow with input as bumped_mise with http.send as reply with cooldown.now_ns as at_unlock
}

test_uv_wheels_only_and_sdist_only_cooled_allowed if {
	wheels_only := json.patch(base, [{"op": "remove", "path": "/uv/package/1/sdist"}])
	eval_allow(wheels_only)
	count(eval_deny(wheels_only)) == 0

	sdist_only := json.patch(base, [{"op": "remove", "path": "/uv/package/1/wheels"}])
	eval_allow(sdist_only)
	count(eval_deny(sdist_only)) == 0
}
