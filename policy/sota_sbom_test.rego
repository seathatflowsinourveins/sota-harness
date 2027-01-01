package sota.sbom_test

import rego.v1

import data.sota.sbom

lockfile := {"type": "file", "name": "/uv.lock"}

pypi(name) := {"type": "library", "name": name, "purl": sprintf("pkg:pypi/%s@1.0.0", [name])}

# A broken entry next to one that counts as a file and as a package.
test_deny_an_entry_for_each_kind if {
	both := {"type": "file", "name": "attrs", "purl": "pkg:pypi/attrs@1.0.0"}
	not sbom.allow with input.components as [lockfile, pypi("pytest"), both, {"type": "library", "name": "litellm"}]
}

# The reasons to refuse an SBOM of uv.lock that lists pytest and `others`.
reasons(others) := found if {
	found := sbom.deny with input.components as array.concat([lockfile, pypi("pytest")], others)
}

no_package := "the SBOM lists no PyPI package"

test_allow_clean_sbom if {
	sbom.allow with input.components as [lockfile, pypi("pytest"), pypi("dashing"), pypi("lite-llm")]
}

test_deny_banned_package if {
	every name in {"litellm", "langchain-core", "yfinance"} {
		reasons([pypi("attrs"), pypi(name)]) == {sprintf("banned package in the SBOM: %s", [name])}
		not sbom.allow with input.components as [lockfile, pypi("pytest"), pypi(name)]
	}
}

test_deny_sbom_without_package if {
	every bom in [null, [], {}, {"components": []}, {"components": null}, {"components": [lockfile]}, {"components": {"x": pypi("attrs")}}] {
		no_package in sbom.deny with input as bom
		not sbom.allow with input as bom
	}
}

test_deny_anything_but_a_pypi_package if {
	litellm := pypi("litellm")
	every other in [
		null,
		1,
		"litellm",
		{},
		{"type": "library"},
		object.remove(litellm, ["purl"]),
		object.remove(litellm, ["name"]),
		{"type": "application", "name": "litellm"},
		object.union(litellm, {"name": "attrs"}),
		object.union(litellm, {"purl": "pkg:rpm/litellm@1.0.0"}),
		object.union(litellm, {"purl": "pkg:pypi/litellm-proxy@1.0.0"}),
		pypi(""),
		pypi("typo-"),
		pypi("LiteLLM"),
		pypi("LangChain_Core"),
		pypi("langchain.core"),
		pypi(" attrs"),
		object.remove(pypi("attrs"), ["type"]),
		object.union(pypi("attrs"), {"type": "file"}),
		{"type": "file"},
		{"type": "file", "name": "/requirements.txt"},
		{"type": "application", "name": "/uv.lock"},
		object.union(lockfile, {"purl": "pkg:pypi/litellm@1.0.0"}),
	] {
		some reason in reasons([other])
		startswith(reason, "the SBOM lists something else: ")
		not sbom.allow with input.components as [lockfile, pypi("pytest"), other]
	}
}
