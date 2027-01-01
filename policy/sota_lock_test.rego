package sota.lock_test

import rego.v1

import data.sota.lock

project := {"source": {"virtual": "."}}

test_allow_project_and_pypi if {
	lock.allow with input as {"package": [project, {"source": {"registry": "https://pypi.org/simple"}}]}
}

test_deny_other_sources if {
	every other in [
		{"source": {"registry": "https://example.org/simple"}},
		{"source": {"url": "https://files.pythonhosted.org/packages/a/a-1.0-py3-none-any.whl"}},
		{"source": {"path": "a-1.0-py3-none-any.whl"}},
		{"source": {"git": "https://github.com/a/a#0123456789012345678901234567890123456789"}},
		{"source": {"editable": "a"}},
		{"source": null},
		{"source": {"registry": "https://pypi.org/simple", "url": "https://example.org/a"}},
		{"source": {}},
		{},
	] {
		not lock.allow with input as {"package": [project, other]}
	}
}

test_deny_no_packages if {
	not lock.allow with input as {"package": []}
}
