# Reads the CycloneDX SBOM that Syft writes for uv.lock, which lists the transitive packages too.
package sota.sbom

import rego.v1

import data.sota.harness

default allow := false

allow if count(deny) == 0

components := [component | is_array(input.components); some component in input.components]

# Syft lists the lockfile itself as a file without a package URL. It always has this name.
lockfile(component) if {
	component.type == "file"
	component.name == "/uv.lock"
	not "purl" in object.keys(component)
}

# uv.lock has only normalized names, and the package URL has to carry the same one.
# https://packaging.python.org/en/latest/specifications/name-normalization/
pypi_package(component) if {
	component.type == "library"
	regex.match(`^[a-z0-9]+(-[a-z0-9]+)*$`, component.name)
	startswith(component.purl, sprintf("pkg:pypi/%s@", [component.name]))
}

packages := [component.name | some component in components; pypi_package(component)]

# Syft exits 0 without a package if it can't read the lockfile.
deny contains msg if {
	count(packages) == 0
	msg := "the SBOM lists no PyPI package"
	print(msg)
}

deny contains msg if {
	some component in components
	not lockfile(component)
	not pypi_package(component)
	msg := sprintf("the SBOM lists something else: %v", [component])
	print(msg)
}

deny contains msg if {
	some name in packages
	name in harness.banned_packages
	msg := sprintf("banned package in the SBOM: %s", [name])
	print(msg)
}
