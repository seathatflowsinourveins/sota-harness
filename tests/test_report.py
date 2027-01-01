"""The last step of each recipe that runs pytest: by pytest's own report, every test ran.

pytest exits with 0 even if a setting, a plugin, a fixture, or a library such as Hypothesis leaves
out a test. The recipes run this file as a plain Python program, so none of them can leave it out.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from pathlib import Path
from xml.etree import ElementTree

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
# These need Docker or a machine that is set up, so each has its own recipe and report.
OWN_REPORT = ("tests/observability_stack.py", "tests/host_setup.py")


def _reviewed_skips() -> set[str]:
    """Return what may be skipped here. Nothing repeats it, so another skip needs a review first."""
    skips = {"tests.test_harness_contracts.test_promptfoo_replay_native"}
    if sys.platform != "darwin":
        skips.add("tests.test_tunnel_and_workflow_contracts.test_tunnel_template_passes_plutil")
    # Some sandboxes and filesystems drop the setuid bit that two cases need.
    with tempfile.NamedTemporaryFile() as file:
        Path(file.name).chmod(0o4400)
        if not Path(file.name).stat().st_mode & 0o4000:
            test = "test_gateway_validate_runtime_refuses_before_running"
            cases = ("bin-setuid", "config-setuid")
            skips |= {f"tests.test_harness_contracts.{test}[{case}]" for case in cases}
    return skips


def _named_like_tests(node: ast.AST, prefix: str) -> set[str]:
    """Return every function that is named like a test, in the spelling of pytest's report."""
    names = set()
    for child in ast.iter_child_nodes(node):
        name = prefix
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            name = f"{prefix}.{child.name}"
            if child.name.startswith("test"):
                names.add(name)
        names |= _named_like_tests(child, name)
    return names


def check_report(report: Path, root: Path, may_skip: set[str], only: Path | None = None) -> None:
    """Fail if a test is missing from the report, or if it was skipped without a review."""
    # A conftest.py or another plugin could leave out single cases, which the report doesn't show.
    plugins = [*root.glob("conftest.py"), *(root / "tests").rglob("conftest.py")]
    tests = set()
    for file in [root / only] if only else (root / "tests").rglob("*.py"):
        if not only and file.relative_to(root).as_posix() in OWN_REPORT:
            continue
        tree = ast.parse(file.read_text(encoding="utf-8"))
        tests |= _named_like_tests(tree, ".".join(file.relative_to(root).with_suffix("").parts))
        nodes = ast.walk(tree)
        plugins += [file for n in nodes if isinstance(n, ast.Name) and n.id == "pytest_plugins"]
    assert not plugins, f"These files are or load a pytest plugin: {plugins}"
    gone = {name for name in may_skip if name.partition("[")[0] not in tests}
    assert not gone, f"These tests are gone: {sorted(gone)}"
    passed, left_out = set(), set()
    for case in ElementTree.parse(report).iter("testcase"):  # noqa: S314 (pytest just wrote it)
        name = f"{case.get('classname')}.{case.get('name')}".lstrip(".")
        if {"skipped", "failure", "error"} & {child.tag for child in case}:
            left_out.add(name)
        else:
            passed.add(name.partition("[")[0])
    left_out |= tests - passed
    assert left_out <= may_skip, f"These tests didn't pass: {sorted(left_out - may_skip)}"


def _report(root: Path, **files: str) -> Path:
    (root / "tests").mkdir()
    (root / "pyproject.toml").write_text(files.pop("settings", ""), encoding="utf-8")
    for name, text in files.items():
        (root / "tests" / f"{name}.py").write_text(text, encoding="utf-8")
    report = root / "report.xml"
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    res = subprocess.run(
        [*command, f"--junitxml={report}"],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    return report


FINE = """
import pytest
from hypothesis import given, strategies as st

@pytest.mark.parametrize("x", ["::test_lost", "a[b]"])
def test_a(x): pass

@given(st.integers())
def test_b(x): pass

class TestC:
    def test_c(self): pass

@pytest.mark.parametrize("x", ["a", "b"])
def test_d(x):
    if x == "b": pytest.skip()
"""


def test_a_report_in_which_every_test_passed_is_fine(tmp_path: Path) -> None:
    report = _report(tmp_path, test_x=FINE, helper="def check(): pass")
    check_report(report, tmp_path, {"tests.test_x.test_d[b]"})
    with pytest.raises(AssertionError, match=r"didn't pass: \['tests.test_x.test_d\[b\]'\]"):
        check_report(report, tmp_path, {"tests.test_x.test_d[a]"})
    with pytest.raises(AssertionError, match=r"gone: \['tests.test_x.test_e\[b\]'\]"):
        check_report(report, tmp_path, {"tests.test_x.test_d[b]", "tests.test_x.test_e[b]"})


@pytest.mark.parametrize("module", ["observability_stack", "host_setup"])
def test_two_files_have_a_report_of_their_own(tmp_path: Path, module: str) -> None:
    text = "def test_a(): pass\n\ndef test_b(): pass"
    report = _report(tmp_path, test_x="def test_c(): pass", **{module: text})
    check_report(report, tmp_path, set())
    with pytest.raises(AssertionError, match=rf"{module}\.test_a', 'tests\.{module}\.test_b"):
        check_report(report, tmp_path, set(), Path(f"tests/{module}.py"))
    nested = tmp_path / "tests" / "x" / f"{module}.py"
    nested.parent.mkdir()
    nested.write_text("def test_d(): pass", encoding="utf-8")
    with pytest.raises(AssertionError, match=rf"tests\.x\.{module}\.test_d"):
        check_report(report, tmp_path, set())


def test_a_plugin_is_refused(tmp_path: Path) -> None:
    for name in ("conftest.py", "tests/x/conftest.py", "tests/test_x.py"):
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        loads_one = "" if file.name == "conftest.py" else 'pytest_plugins = ["tests.x"]'
        file.write_text(loads_one, encoding="utf-8")
        with pytest.raises(AssertionError, match=f"pytest plugin: .*/{name}"):
            check_report(tmp_path / "report.xml", tmp_path, set())
        file.unlink()


def test_a_failure_is_no_pass(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_a(): pass", encoding="utf-8")
    for child, good in (
        ("", True),
        ("<properties/>", True),
        ("<failure/>", False),
        ("<error/>", False),
    ):
        report = tmp_path / "report.xml"
        case = f'<testcase classname="tests.test_x" name="test_a">{child}</testcase>'
        report.write_text(f"<testsuites><testsuite>{case}</testsuite></testsuites>")
        with nullcontext() if good else pytest.raises(AssertionError, match="test_x.test_a"):
            check_report(report, tmp_path, set())


LOST = "def test_lost(): pass"


@pytest.mark.parametrize(
    "files",
    [
        {"test_x": f"import pytest\n@pytest.mark.skip\n{LOST}"},
        {"test_x": "import pytest\n@pytest.mark.xfail\ndef test_lost(): assert False"},
        {"test_x": "import pytest\n@pytest.mark.parametrize('x', [])\ndef test_lost(x): pass"},
        {"test_x": f"import pytest\n@pytest.fixture(autouse=True)\ndef x(): pytest.skip()\n{LOST}"},
        {
            "test_x": "from hypothesis import Phase, given, settings, strategies as st\n"
            "@settings(phases=[Phase.explicit])\n@given(st.integers())\ndef test_lost(x): pass"
        },
        {"test_x": f"import pytest\n@pytest.fixture\n{LOST}"},
        {"test_x": f"{LOST}\ntest_lost.__test__ = False"},
        {"test_x": "def test_y():\n    def test_lost(): pass"},
        {"test_x": "class TestX:\n def test_lost(self): 1\nclass Y:\n def test_lost(self): 1"},
        {"test_x": "class TestX:\n    def __init__(self): pass\n    def test_lost(self): pass"},
        {"x": LOST},
        {"settings": '[tool.pytest]\npython_functions = ["test_a*"]', "test_x": LOST},
        {"settings": '[tool.pytest]\naddopts = ["--deselect=tests/test_x.py"]', "test_x": LOST},
    ],
    ids=lambda files: " ".join(files),
)
def test_a_test_that_did_not_run_is_refused(tmp_path: Path, files: dict[str, str]) -> None:
    report = _report(tmp_path, test_fine="def test_a(): pass", **files)
    with pytest.raises(AssertionError, match=r"^These tests didn't pass: \['[\w.]+\.test_lost\b"):
        check_report(report, tmp_path, set())


if __name__ == "__main__":
    report, *files = map(Path, sys.argv[1:])
    if files:
        check_report(report, REPO_ROOT, set(), *files)
    else:
        check_report(report, REPO_ROOT, _reviewed_skips())
    # The next run has to write a new one.
    report.unlink()
