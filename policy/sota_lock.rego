package sota.lock

import rego.v1

default allow := false

sources := {{"registry": "https://pypi.org/simple"}, {"virtual": "."}}

allow if {
	count(input["package"]) > 0
	every pkg in input["package"] {
		pkg.source in sources
	}
}
