package sota.cooldown_test

import data.sota.cooldown
import rego.v1

now := time.parse_rfc3339_ns("2026-12-26T19:00:00Z")

sha_a := "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5"

sha_b := "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8"

sha_c := "sha256:eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c"

sha_d := "sha256:25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1"

sha_e := "sha256:ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7"

sha_f := "sha256:d48c41b0e03bb060c3a87e18b00e4b1947671fb0286fa6c9066e1637f40c82c8"

sha_py := "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1"

base := {
	"mise": {"tools": {
		"prek": [{
			"version": "0.6.1",
			"platforms.linux-x64": {
				"url": "https://github.com/j178/prek/releases/download/v0.6.1/prek-x86_64-unknown-linux-gnu.tar.gz",
				"checksum": sha_a,
			},
			"platforms.macos-arm64": {
				"url": "https://github.com/j178/prek/releases/download/v0.6.1/prek-aarch64-apple-darwin.tar.gz",
				"checksum": sha_b,
			},
		}],
		"opa": [{
			"version": "1.23.3",
			"platforms.linux-x64": {
				"url": "https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static",
				"checksum": sha_c,
			},
			"platforms.macos-arm64": {
				"url": "https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_darwin_arm64_static",
				"checksum": sha_d,
			},
		}],
		"python": [{
			"version": "3.13.18",
			"platforms.linux-x64": {
				"url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
				"checksum": sha_e,
			},
			"platforms.macos-arm64": {
				"url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18+20261215-aarch64-apple-darwin-install_only_stripped.tar.gz",
				"checksum": sha_f,
			},
		}],
	}},
	"uv": {
		"options": {"exclude-newer-span": "P7D"},
		"package": [
			{
				"name": "sota-harness",
				"version": "1.0.0",
				"source": {"virtual": "."},
			},
			{
				"name": "pkg-a",
				"version": "1.0.0",
				"source": {"registry": "https://pypi.org/simple"},
				"sdist": {
					"url": "https://files.pythonhosted.org/packages/aa/bb/pkg_a-1.0.0.tar.gz",
					"hash": sha_py,
					"upload-time": "2026-12-01T00:00:00Z",
				},
				"wheels": [{
					"url": "https://files.pythonhosted.org/packages/aa/bb/pkg_a-1.0.0-py3-none-any.whl",
					"hash": sha_py,
					"upload-time": "2026-12-01T00:00:00Z",
				}],
			},
		],
	},
	"manifest": {
		"lockfile_cooldown_days": 7,
		"layers": {
			"L0": {"pins": {"mise": "2026.12.10", "prek": "0.6.1"}},
			"L7": {"pins": {"opa": "1.23.3"}},
			"L9": {
				"pins": {"grafana": "13.4.1"},
				"grafana_security_patch_exemption": {
					"version": "13.4.1",
					"published_utc": "2026-12-22T14:37:00Z",
					"cooldown_complete_utc": "2026-12-29T14:37:00Z",
					"cves_fixed": ["CVE-2026-110329"],
				},
			},
		},
	},
}

releases_db := {
	"https://api.github.com/repos/j178/prek/releases/tags/v0.6.1": {
		"tag_name": "v0.6.1",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-07T08:24:33Z",
		"assets": [
			{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": sha_a, "updated_at": "2026-12-07T08:24:30Z"},
			{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_b, "updated_at": "2026-12-07T08:24:27Z"},
		],
	},
	"https://api.github.com/repos/j178/prek/releases/tags/v0.6.2": {
		"tag_name": "v0.6.2",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-21T05:40:05Z",
		"assets": [
			{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": sha_a, "updated_at": "2026-12-21T05:40:00Z"},
			{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_b, "updated_at": "2026-12-21T05:40:00Z"},
		],
	},
	"https://api.github.com/repos/open-policy-agent/opa/releases/tags/v1.23.3": {
		"tag_name": "v1.23.3",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-16T19:21:58Z",
		"assets": [
			{"name": "opa_linux_amd64_static", "digest": sha_c, "updated_at": "2026-12-16T19:11:04Z"},
			{"name": "opa_darwin_arm64_static", "digest": sha_d, "updated_at": "2026-12-16T19:11:01Z"},
		],
	},
	"https://api.github.com/repos/open-policy-agent/opa/releases/tags/v1.23.4": {
		"tag_name": "v1.23.4",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-24T12:00:00Z",
		"assets": [
			{"name": "opa_linux_amd64_static", "digest": sha_c, "updated_at": "2026-12-24T12:00:00Z"},
			{"name": "opa_darwin_arm64_static", "digest": sha_d, "updated_at": "2026-12-24T12:00:00Z"},
		],
	},
	"https://api.github.com/repos/astral-sh/python-build-standalone/releases/tags/20261215": {
		"tag_name": "20261215",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-15T21:46:23Z",
		"assets": [
			{"name": "cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz", "digest": sha_e, "updated_at": "2026-12-15T21:42:08Z"},
			{"name": "cpython-3.13.18+20261215-aarch64-apple-darwin-install_only_stripped.tar.gz", "digest": sha_f, "updated_at": "2026-12-15T21:41:44Z"},
		],
	},
	"https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.10": {
		"tag_name": "v2026.12.10",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-16T12:24:19Z",
		"assets": [],
	},
	"https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.17": {
		"tag_name": "v2026.12.17",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-12-24T22:37:48Z",
		"assets": [],
	},
	"https://api.github.com/repos/casey/just/releases/tags/1.59.0": {
		"tag_name": "1.59.0",
		"draft": false,
		"prerelease": false,
		"published_at": "2026-10-15T06:41:04Z",
		"assets": [
			{"name": "just-1.59.0-x86_64-unknown-linux-musl.tar.gz", "digest": sha_a, "updated_at": "2026-10-15T06:41:27Z"},
			{"name": "just-1.59.0-aarch64-apple-darwin.tar.gz", "digest": sha_b, "updated_at": "2026-10-15T07:53:34Z"},
		],
	},
}

reply(req) := {"status_code": 200, "body": releases_db[req.url]} if {
	releases_db[req.url]
} else := {"status_code": 404, "body": {}}

limited(_) := {"status_code": 403, "body": {}}

eval_allow(doc) if {
	cooldown.allow with input as doc with http.send as reply with cooldown.now_ns as now
}

eval_deny(doc) := msgs if {
	msgs := cooldown.deny with input as doc with http.send as reply with cooldown.now_ns as now
}

bumped_mise := json.patch(base, [{"op": "replace", "path": "/manifest/layers/L0/pins/mise", "value": "2026.12.17"}])

valid_mise_exemption := {
	"version": "2026.12.17",
	"published_utc": "2026-12-24T22:37:48Z",
	"cooldown_complete_utc": "2026-12-31T22:37:48Z",
	"ghsas_fixed": ["GHSA-88vw-p7pp-r9v8", "GHSA-6mpx-394w-6p3x"],
	"verified_applicability": "Confirmed repo host installs git-sourced mise tool exposed to GHSA-88vw-p7pp-r9v8.",
}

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

	every path in ["/mise", "/mise/tools", "/uv", "/uv/package", "/uv/options", "/manifest", "/manifest/layers", "/manifest/layers/L0", "/manifest/layers/L7"] {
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

# --- P1-01: Release identity agreement (tool, canonical repo, tag, asset, version, Python build tags) ---

test_p1_01_mismatched_tag_and_version_denied if {
	# Review 01 P1-01 counterexample: bump both manifest and lock prek to 0.6.2, retaining v0.6.1 URL.
	doc := json.patch(base, [
		{"op": "replace", "path": "/manifest/layers/L0/pins/prek", "value": "0.6.2"},
		{"op": "replace", "path": "/mise/tools/prek/0/version", "value": "0.6.2"},
	])
	not eval_allow(doc)
	msgs := eval_deny(doc)
	some m in msgs
	contains(m, "release tag v0.6.1 does not match version 0.6.2")
}

test_p1_01_mismatched_canonical_repo_denied if {
	doc := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://github.com/attacker/prek/releases/download/v0.6.1/prek-x86_64-unknown-linux-gnu.tar.gz",
	}])
	not eval_allow(doc)
	some m in eval_deny(doc)
	contains(m, "repository attacker/prek does not match canonical repository j178/prek")
}

test_p1_01_mismatched_asset_and_swapped_platform_denied if {
	# Swap linux-x64 URL to macos-arm64 asset
	swapped := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://github.com/j178/prek/releases/download/v0.6.1/prek-aarch64-apple-darwin.tar.gz",
	}])
	not eval_allow(swapped)
	some m1 in eval_deny(swapped)
	contains(m1, "does not match expected asset prek-x86_64-unknown-linux-gnu.tar.gz")

	# Asset carrying stale version inside filename (e.g. just-1.59.0 on 1.60.0 tag)
	with_just := json.patch(base, [
		{"op": "add", "path": "/manifest/layers/L0/pins/just", "value": "1.60.0"},
		{"op": "add", "path": "/mise/tools/just", "value": [{
			"version": "1.60.0",
			"platforms.linux-x64": {
				"url": "https://github.com/casey/just/releases/download/1.60.0/just-1.59.0-x86_64-unknown-linux-musl.tar.gz",
				"checksum": sha_a,
			},
			"platforms.macos-arm64": {
				"url": "https://github.com/casey/just/releases/download/1.60.0/just-1.60.0-aarch64-apple-darwin.tar.gz",
				"checksum": sha_b,
			},
		}]},
	])
	not eval_allow(with_just)
	some m2 in eval_deny(with_just)
	contains(m2, "asset just-1.59.0-x86_64-unknown-linux-musl.tar.gz does not match expected asset just-1.60.0-x86_64-unknown-linux-musl.tar.gz")
}

test_p1_01_python_build_tag_and_asset_identity_enforced if {
	# Version bumped to 3.13.19 while retaining cpython-3.13.18+20261215 asset
	bad_ver := json.patch(base, [{"op": "replace", "path": "/mise/tools/python/0/version", "value": "3.13.19"}])
	not eval_allow(bad_ver)
	some m1 in eval_deny(bad_ver)
	contains(m1, "does not match expected asset cpython-3.13.19+20261215-")

	# Non-date tag v3.13.18 for python
	bad_tag := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/v3.13.18/cpython-3.13.18+v3.13.18-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_allow(bad_tag)
	some m2 in eval_deny(bad_tag)
	contains(m2, "release tag v3.13.18 does not match version 3.13.18")

	# Impossible calendar date in python build tag (Feb 30)
	bad_cal := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/20260230/cpython-3.13.18+20260230-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_allow(bad_cal)
	count(eval_deny(bad_cal)) > 0

	# Disagreed python build tags between linux-x64 and macos-arm64
	split_tags := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_allow(split_tags)
	some m3 in eval_deny(split_tags)
	contains(m3, "python: platform build tags disagree")
}

test_p1_01_non_github_host_traversal_and_bad_checksum_denied if {
	bad_host := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://example.org/j178/prek/releases/download/v0.6.1/prek-x86_64-unknown-linux-gnu.tar.gz",
	}])
	not eval_allow(bad_host)
	count(eval_deny(bad_host)) > 0

	bad_trav := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/url",
		"value": "https://github.com/j178/prek/releases/download/v0.6.1/..prek-x86_64-unknown-linux-gnu.tar.gz",
	}])
	not eval_allow(bad_trav)
	count(eval_deny(bad_trav)) > 0

	bad_csum := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/prek/0/platforms.linux-x64/checksum",
		"value": "sha256:deadbeef",
	}])
	not eval_allow(bad_csum)
	some m in eval_deny(bad_csum)
	contains(m, "missing or invalid sha256 checksum")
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
	{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "updated_at": "2026-12-07T08:24:30Z"},
	{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_b, "updated_at": "2026-12-07T08:24:27Z"},
]})} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

reply_fresh_reupload(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "prek-x86_64-unknown-linux-gnu.tar.gz", "digest": sha_a, "updated_at": "2026-12-25T12:00:00Z"},
	{"name": "prek-aarch64-apple-darwin.tar.gz", "digest": sha_b, "updated_at": "2026-12-07T08:24:27Z"},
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

# --- P1-02: Partial lock inputs fail closed ---

test_p1_02_manifest_pinned_tool_missing_from_mise_lock_denied if {
	# Review 01 P1-02 counterexample: remove one manifest-pinned tool from populated mise.lock.
	doc := json.patch(base, [{"op": "remove", "path": "/mise/tools/prek"}])
	not eval_allow(doc)
	"manifest pin layers.L0.pins.prek (prek 0.6.1) missing from mise.lock" in eval_deny(doc)
}

test_p1_02_python_missing_from_mise_lock_denied if {
	doc := json.patch(base, [{"op": "remove", "path": "/mise/tools/python"}])
	not eval_allow(doc)
	"required tool python missing from mise.lock" in eval_deny(doc)
}

test_p1_02_missing_or_extra_platform_denied if {
	missing_plat := json.patch(base, [{"op": "remove", "path": "/mise/tools/prek/0/platforms.macos-arm64"}])
	not eval_allow(missing_plat)
	"prek: missing required platform platforms.macos-arm64 in mise.lock" in eval_deny(missing_plat)

	extra_plat := json.patch(base, [{
		"op": "add",
		"path": "/mise/tools/prek/0/platforms.windows-x64",
		"value": {"url": "https://example.org/prek.zip", "checksum": sha_a},
	}])
	not eval_allow(extra_plat)
	"prek: unexpected platform platforms.windows-x64 in mise.lock" in eval_deny(extra_plat)
}

test_p1_02_unpinned_unknown_or_duplicate_mise_tools_denied if {
	# Lock has tool missing from manifest
	extra_lock := json.patch(base, [{
		"op": "add",
		"path": "/mise/tools/just",
		"value": [{
			"version": "1.59.0",
			"platforms.linux-x64": {"url": "https://github.com/casey/just/releases/download/1.59.0/just-1.59.0-x86_64-unknown-linux-musl.tar.gz", "checksum": sha_a},
			"platforms.macos-arm64": {"url": "https://github.com/casey/just/releases/download/1.59.0/just-1.59.0-aarch64-apple-darwin.tar.gz", "checksum": sha_b},
		}],
	}])
	not eval_allow(extra_lock)
	"mise.lock tool just is missing from manifest layers.L0.pins.just" in eval_deny(extra_lock)

	# Manifest has unknown tool
	unknown_pin := json.patch(base, [{"op": "add", "path": "/manifest/layers/L0/pins/mystery", "value": "1.0.0"}])
	not eval_allow(unknown_pin)
	"unrecognized manifest pin: layers.L0.pins.mystery" in eval_deny(unknown_pin)

	# Lock has unknown tool
	unknown_lock := json.patch(base, [{"op": "add", "path": "/mise/tools/mystery", "value": []}])
	not eval_allow(unknown_lock)
	"unrecognized tool in mise.lock: mystery" in eval_deny(unknown_lock)

	# Lock contains manifest-only mise
	mise_in_lock := json.patch(base, [{"op": "add", "path": "/mise/tools/mise", "value": []}])
	not eval_allow(mise_in_lock)
	"manifest-only tool mise must not appear in mise.lock" in eval_deny(mise_in_lock)

	# Duplicate lock entry
	dup_entry := json.patch(base, [{"op": "add", "path": "/mise/tools/prek/1", "value": base.mise.tools.prek[0]}])
	not eval_allow(dup_entry)
	"mise.lock tool prek must have exactly 1 entry" in eval_deny(dup_entry)
}

test_p1_02_lock_version_drift_denied if {
	doc := json.patch(base, [{"op": "replace", "path": "/mise/tools/prek/0/version", "value": "0.6.0"}])
	not eval_allow(doc)
	"prek: manifest pins 0.6.1, mise.lock has 0.6.0" in eval_deny(doc)
}

test_p1_02_uv_registry_package_without_wheels_or_sdist_denied if {
	# Review 01 P1-02 counterexample: append a registry package without wheels or sdist.
	bare_pkg := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/-",
		"value": {"name": "ghost-pkg", "version": "2.0.0", "source": {"registry": "https://pypi.org/simple"}},
	}])
	not eval_allow(bare_pkg)
	"uv.lock registry package ghost-pkg 2.0.0 has neither wheels nor sdist" in eval_deny(bare_pkg)

	empty_wheels := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/-",
		"value": {"name": "ghost-pkg", "version": "2.0.0", "source": {"registry": "https://pypi.org/simple"}, "wheels": []},
	}])
	not eval_allow(empty_wheels)
	"uv.lock registry package ghost-pkg 2.0.0 has neither wheels nor sdist" in eval_deny(empty_wheels)
}

test_p1_02_uv_unsupported_source_and_virtual_only_denied if {
	git_pkg := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/-",
		"value": {"name": "evil", "version": "1.0.0", "source": {"git": "https://github.com/x/y"}},
	}])
	not eval_allow(git_pkg)
	some m1 in eval_deny(git_pkg)
	contains(m1, "uses unsupported source")

	alt_reg := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/source/registry",
		"value": "https://evil.example/simple",
	}])
	not eval_allow(alt_reg)
	some m2 in eval_deny(alt_reg)
	contains(m2, "uses unsupported source")

	virtual_only := json.patch(base, [{"op": "remove", "path": "/uv/package/1"}])
	not eval_allow(virtual_only)
	"uv.lock has no PyPI registry package" in eval_deny(virtual_only)
}

test_p1_02_uv_bad_artifact_url_hash_and_upload_time_denied if {
	bad_url := json.patch(base, [{"op": "replace", "path": "/uv/package/1/wheels/0/url", "value": "https://evil.example/pkg_a-1.0.0-py3-none-any.whl"}])
	not eval_allow(bad_url)
	count(eval_deny(bad_url)) > 0

	bad_hash := json.patch(base, [{"op": "replace", "path": "/uv/package/1/wheels/0/hash", "value": "sha256:short"}])
	not eval_allow(bad_hash)
	count(eval_deny(bad_hash)) > 0

	missing_time := json.patch(base, [{"op": "remove", "path": "/uv/package/1/wheels/0/upload-time"}])
	not eval_allow(missing_time)
	count(eval_deny(missing_time)) > 0

	invalid_cal := json.patch(base, [{"op": "replace", "path": "/uv/package/1/wheels/0/upload-time", "value": "2026-02-30T00:00:00Z"}])
	not eval_allow(invalid_cal)
	count(eval_deny(invalid_cal)) > 0

	fresh_wheel := json.patch(base, [{"op": "replace", "path": "/uv/package/1/wheels/0/upload-time", "value": "2026-12-25T00:00:00Z"}])
	not eval_allow(fresh_wheel)
	count(eval_deny(fresh_wheel)) > 0

	fresh_sdist := json.patch(base, [{"op": "replace", "path": "/uv/package/1/sdist/upload-time", "value": "2026-12-25T00:00:00Z"}])
	not eval_allow(fresh_sdist)
	count(eval_deny(fresh_sdist)) > 0
}

# --- P1-03: Strict security patch exemption validation ---

test_p1_03_fresh_release_denied_without_exemption if {
	not eval_allow(bumped_mise)
	count(eval_deny(bumped_mise)) == 1
	some m in eval_deny(bumped_mise)
	contains(m, "mise 2026.12.17")
}

test_p1_03_valid_exemption_allows_fresh_release if {
	doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": valid_mise_exemption}])
	eval_allow(doc)
	count(eval_deny(doc)) == 0
}

test_p1_03_valid_cve_exemption_on_l7_tool_allowed if {
	bumped_opa := json.patch(base, [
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
		}},
	])
	eval_allow(bumped_opa)
	count(eval_deny(bumped_opa)) == 0
}

test_p1_03_blank_null_placeholder_and_invalid_advisories_denied if {
	# Exact Review 01 P1-03 counterexamples: [""], [null], "TBD", plus invalid IDs.
	every bad_ghsas in [[""], [null], "TBD", ["TBD"], [], ["GHSA-0000-0000-0000"], ["GHSA-88vw-p7pp-r9v8", ""], ["GHSA-88vw-p7pp-r9v8", null]] {
		ex := object.union(valid_mise_exemption, {"ghsas_fixed": bad_ghsas})
		doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
		not eval_allow(doc)
		count(eval_deny(doc)) > 0
	}

	every bad_cves in [[""], [null], "TBD", ["TBD"], ["CVE-2026-0000"], ["CVE-1998-1234"], ["CVE-2026-123"]] {
		ex := object.union(object.remove(valid_mise_exemption, ["ghsas_fixed"]), {"cves_fixed": bad_cves})
		doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
		not eval_allow(doc)
		count(eval_deny(doc)) > 0
	}

	# Malformed cves_fixed alongside valid ghsas_fixed must still be denied
	mixed := object.union(valid_mise_exemption, {"cves_fixed": "TBD"})
	doc_mixed := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": mixed}])
	not eval_allow(doc_mixed)
	count(eval_deny(doc_mixed)) > 0
}

test_p1_03_wrong_layer_exemption_denied if {
	in_l7 := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L7/mise_security_patch_exemption", "value": valid_mise_exemption}])
	not eval_allow(in_l7)
	"mislayered security patch exemption mise_security_patch_exemption in layers.L7 (owning layer is L0)" in eval_deny(in_l7)

	in_l9 := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L9/mise_security_patch_exemption", "value": valid_mise_exemption}])
	not eval_allow(in_l9)
	"mislayered security patch exemption mise_security_patch_exemption in layers.L9 (owning layer is L0)" in eval_deny(in_l9)
}

test_p1_03_wrong_version_exemption_denied if {
	ex := object.union(valid_mise_exemption, {"version": "2026.12.16"})
	doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
	not eval_allow(doc)
	count(eval_deny(doc)) > 0
}

test_p1_03_missing_or_placeholder_applicability_denied if {
	no_app := object.remove(valid_mise_exemption, ["verified_applicability"])
	doc_no_app := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": no_app}])
	not eval_allow(doc_no_app)
	count(eval_deny(doc_no_app)) > 0

	every bad_app in ["", "   ", null, true, false, "yes", "TBD", "TBD: check host exposure", "TODO verify", "N/A", "none", "unknown exposure", "unverified"] {
		ex := object.union(valid_mise_exemption, {"verified_applicability": bad_app})
		doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
		not eval_allow(doc)
		count(eval_deny(doc)) > 0
	}
}

test_p1_03_inconsistent_exemption_timestamps_denied if {
	# published_utc disagrees with GitHub API published_at
	wrong_pub := object.union(valid_mise_exemption, {
		"published_utc": "2026-12-23T22:37:48Z",
		"cooldown_complete_utc": "2026-12-30T22:37:48Z",
	})
	doc_pub := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": wrong_pub}])
	not eval_allow(doc_pub)
	count(eval_deny(doc_pub)) > 0

	# cooldown_complete_utc is not exact published_utc + 7 days
	wrong_end := object.union(valid_mise_exemption, {"cooldown_complete_utc": "2026-12-30T22:37:48Z"})
	doc_end := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": wrong_end}])
	not eval_allow(doc_end)
	count(eval_deny(doc_end)) > 0

	# Malformed / fractional / impossible calendar date
	every bad_ts in ["2026-12-24", "2026-12-24T22:37:48.000Z", "2026-12-24T22:37:48+00:00", "2026-02-30T00:00:00Z", "TBD", null] {
		ex := object.union(valid_mise_exemption, {"published_utc": bad_ts})
		doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
		not eval_allow(doc)
		count(eval_deny(doc)) > 0
	}
}

test_p1_03_unknown_exemption_field_denied if {
	ex := object.union(valid_mise_exemption, {"ghsa_fixed": ["GHSA-88vw-p7pp-r9v8"]})
	doc := json.patch(bumped_mise, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex}])
	not eval_allow(doc)
	"exemption layers.L0.mise_security_patch_exemption has unknown field: ghsa_fixed" in eval_deny(doc)
}

# --- Outage & boundary tests ---

test_outage_fails_closed if {
	not cooldown.allow with input as base with http.send as limited with cooldown.now_ns as now
	msgs := cooldown.deny with input as base with http.send as limited with cooldown.now_ns as now
	count(msgs) == 4
	every m in msgs {
		contains(m, "HTTP 403")
	}
}

test_exact_cooldown_boundary if {
	# mise 2026.12.17 published 2026-12-24T22:37:48Z -> unlocks exactly at 2026-12-31T22:37:48Z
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

test_malformed_exemption_on_cooled_release_denied if {
	bad_ex := object.union(valid_mise_exemption, {"version": "2026.12.10", "ghsas_fixed": [""]})
	doc := json.patch(base, [{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": bad_ex}])
	not eval_allow(doc)
	count(eval_deny(doc)) > 0
}

reply_post_window_reupload(req) := {"status_code": 200, "body": object.union(releases_db[req.url], {"assets": [
	{"name": "opa_linux_amd64_static", "digest": sha_c, "updated_at": "2027-01-01T00:00:00Z"},
	{"name": "opa_darwin_arm64_static", "digest": sha_d, "updated_at": "2026-12-24T12:00:00Z"},
]})} if {
	endswith(req.url, "/open-policy-agent/opa/releases/tags/v1.23.4")
} else := reply(req)

test_exempted_release_rejects_post_window_asset_reupload if {
	bumped_opa := json.patch(base, [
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
		}},
	])
	not cooldown.allow with input as bumped_opa with http.send as reply_post_window_reupload with cooldown.now_ns as now
}

test_virtual_root_with_smuggled_artifacts_and_dormant_null_version_exemption_denied if {
	smuggled := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/0/wheels",
		"value": [{"url": "https://files.pythonhosted.org/packages/aa/bb/x-1.0.0-py3-none-any.whl", "hash": sha_py, "upload-time": "2026-12-26T00:00:00Z"}],
	}])
	not eval_allow(smuggled)
	count(eval_deny(smuggled)) > 0

	dormant := json.patch(base, [{
		"op": "add",
		"path": "/manifest/layers/L0/just_security_patch_exemption",
		"value": object.remove(valid_mise_exemption, ["version"]),
	}])
	not eval_allow(dormant)
	count(eval_deny(dormant)) > 0
}
