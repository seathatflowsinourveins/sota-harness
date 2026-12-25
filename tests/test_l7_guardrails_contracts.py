"""Contracts for the ast-grep rules and the OPA policy, checked by running the pinned programs.

Banned imports and wildcard binds are written as text here, so the repository scan has nothing to
report in this file. One scan and one evaluation answer all cases of a test, to keep them fast.
"""

import itertools
import json
import shutil
import subprocess
import sys
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
import tomli
from packaging.requirements import InvalidRequirement, Requirement

from test_boundary_hardening_contracts import _tool
from test_harness_contracts import _banned_names, _git_tracked_files

REPO_ROOT = Path(__file__).resolve().parents[1]
IMPORTS, WILDCARD = "ban-legacy-imports", "ban-wildcard-bind"
ANY_HOST = "0.0.0.0"  # noqa: S104
# The macOS CI job doesn't install ast-grep, so there the scan and these tests run only in the Linux
# job. On any other system a missing ast-grep is an error.
needs_ast_grep = pytest.mark.skipif(
    sys.platform == "darwin" and shutil.which("ast-grep") is None,
    reason="ast-grep is not installed on this Mac",
)
VALID_INPUT = {
    "non_test_script_files": [],
    "dependencies": ["pytest"],
    "bind_hosts": ["127.0.0.1"],
    "bound_ports": [20128],
    "adr_count": 10,
    "active_models": ["claude-opus-5-6"],
}


def _scan(folder: Path, files: dict[str, str]) -> tuple[int, dict[str, set[str]]]:
    """Scan the files with the tracked rules. Return the exit code and the rules each one breaks."""
    shutil.copy2(REPO_ROOT / "sgconfig.yml", folder)
    shutil.copytree(REPO_ROOT / "rules", folder / "rules")
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8")
    res = subprocess.run(
        [_tool("ast-grep"), "scan", "--config", "sgconfig.yml", "--json=compact"],
        cwd=folder,
        text=True,
        capture_output=True,
        check=False,
    )
    found: dict[str, set[str]] = {}
    for match in json.loads(res.stdout):
        found.setdefault(match["file"], set()).add(match["ruleId"])
    return res.returncode, found


def _modules() -> list[str]:
    """Return the import names of the banned packages. TA-Lib is imported as `talib`."""
    return sorted({name.replace("-", "_") for name in _banned_names()} | {"talib"})


def _verdicts(inputs: list[str]) -> list[dict[str, Any]]:
    """Evaluate the tracked policy on each JSON text, so a number keeps its spelling."""
    query = (
        "[v | some i in input; "
        'v := {"allow": data.sota.harness.allow, "deny": data.sota.harness.deny} with input as i]'
    )
    res = subprocess.run(
        [_tool("opa"), "eval", "--format", "raw", "-d", "policy/sota_harness.rego", "-I", query],
        cwd=REPO_ROOT,
        input=f"[{','.join(inputs)}]",
        text=True,
        capture_output=True,
        check=True,
    )
    verdicts = json.loads(res.stdout)
    assert len(verdicts) == len(inputs)
    return verdicts


def _denials(field: str, values: list[Any]) -> list[list[str]]:
    """Return the reasons against a valid input with each value in turn. None means allowed."""
    verdicts = _verdicts([json.dumps(VALID_INPUT | {field: value}) for value in values])
    for verdict in verdicts:
        assert verdict["allow"] is (verdict["deny"] == [])
    return [verdict["deny"] for verdict in verdicts]


@needs_ast_grep
def test_every_banned_package_is_refused_in_every_kind_of_import(tmp_path: Path) -> None:
    forms = (
        "import {}",
        "import os, {}.utils as x",
        "from {} import x",
        "from mlflow import {}",
        'importlib.import_module("{}")',
        "import_module('{}.utils')",
        'importlib.import_module(name="mlflow.{}")',
        'importlib.import_module(".utils", package="{}")',
        'importlib.import_module(f"{}.{{name}}")',
        '__import__("{}")',
        'builtins.__import__("mlflow", fromlist=["{}"])',
        'pytest.importorskip("{}", minversion="1")',
        'pytest.importorskip("{}", None, "the tests need a browser")',
        'pytest.importorskip("{0}", None, "{0}.js tests need a browser")',
        'pytest.importorskip(  # a browser\n    "{}", None, "needed")',
        'pytest.importorskip(reason="needed", modname="{}")',
        'pytest.importorskip(*["{}", None, "needed"])',
        '(pytest.importorskip)(("{}.utils"), None, "needed")',
        # Python reads the full-width letter as `i`.
        'importlib.\uff49mport_module("{}")',
        '(importlib.import_module)("{}")',
        'importlib.import_module(name or "{}")',
        'importlib.import_module(name := "{}")',
        'importlib.import_module(\uff4eame="{}")',
        'importlib.import_module("{}" if new else "json")',
    )
    files = {
        f"src/{module}_{number}.py": f"{form.format(module)}\n"
        for module in _modules()
        for number, form in enumerate(forms)
    }
    assert len(files) == len(_modules()) * len(forms)
    code, found = _scan(tmp_path, files)
    assert code == 1
    assert found == {name: {IMPORTS} for name in files}


@needs_ast_grep
def test_a_name_that_only_looks_banned_is_accepted(tmp_path: Path) -> None:
    lines = [
        line
        for module in _modules()
        for line in (
            f'importlib.import_module("my_{module}")',
            f'importlib.import_module("{module}_x.utils")',
            f'__import__("json", fromlist=["x{module}"])',
            f'importlib.util.find_spec("{module}")',
            f'describe(import_module("json"), "{module}")',
            f'pytest.importorskip("json", reason="{module} is banned")',
            f"import json as {module}",
            # Each of these can name another module, or uses the name as a key.
            f'importlib.import_module(f"{module}{{number}}")',
            f'importlib.import_module(f"{{prefix}}{module}")',
            f'importlib.import_module("{module}" + suffix)',
            f'importlib.import_module("{module}" "_x")',
            f'importlib.import_module(names["{module}"])',
            f'importlib.import_module(names.get("{module}"))',
            f'importlib.import_module("json" if name == "{module}" else "csv")',
            f'pytest.importorskip("json", reason="{module}")',
            f'pytest.importorskip("json", None, "{module}.js tests need a browser")',
            f'pytest.importorskip("json", None, "{module}")',
            f'pytest.importorskip("json", "1", ("{module}"))',
            f'pytest.importorskip(modname="json", minversion=None, reason="{module}")',
            f'pytest.importorskip(*["json", None, "{module}"])',
            f'pr\u00fcfe("{module}")',
            # As long as `__import__`, `importorskip` and `import_module`.
            f'\u043e\u0442\u043e\u0431\u0440\u0430\u0436\u0430\u0442\u044c("{module}")',
            f'\u043e\u0442\u043e\u0431\u0440\u0430\u0436\u0430\u0435\u0442\u0441\u044f("{module}")',
            f'\u043f\u043e\u043b\u0443\u0447\u0438_module("{module}")',
            f'remote_module("{module}")',
            f'TEXT = "import {module}"',
        )
    ]
    # Each line has a file of its own, so a syntax error in one can't hide a match in another.
    code, found = _scan(tmp_path, {f"src/{n}.py": f"{line}\n" for n, line in enumerate(lines)})
    assert (code, found) == (0, {})


def _respelled(chars: str) -> set[str]:
    """Put each character in each place of the names of the import functions."""
    return {
        f"{name[:at]}{char}{name[at + 1 :]}"
        for name in ("import_module", "__import__", "importorskip")
        for at in range(len(name))
        for char in chars
    }


@needs_ast_grep
def test_an_import_function_is_found_in_every_spelling_that_python_accepts(tmp_path: Path) -> None:
    # Python normalizes names with NFKC, so these are all the letters that it reads as ASCII.
    chars = "".join(
        char
        for char in map(chr, range(0x80, sys.maxunicode + 1))
        if len(ascii_char := unicodedata.normalize("NFKC", char)) == 1 and ascii_char.isascii()
    )
    spellings = sorted(name for name in _respelled(chars) if name.isidentifier())
    names = {"import_module", "__import__", "importorskip"}
    same = [name for name in spellings if unicodedata.normalize("NFKC", name) in names]
    other = [name for name in spellings if name not in same]
    assert len(same) > 500 and len(other) > 10_000
    files = {f"same/{number}.py": f'{name}("dash")\n' for number, name in enumerate(same)}
    code, found = _scan(
        tmp_path, files | {"other.py": "".join(f'{name}("dash")\n' for name in other)}
    )
    assert code == 1
    assert found == {name: {IMPORTS} for name in files}


@needs_ast_grep
def test_an_import_function_is_found_with_letters_that_only_look_the_same(tmp_path: Path) -> None:
    looks = {
        "d": "\u0501",
        "e": "\u0435",
        "i": "\u0456\u03b9\u0131",
        "l": "\u04cf",
        "o": "\u043e\u03bf",
        "p": "\u0440\u03c1",
        "r": "\u0433",
        "s": "\u0455",
        "u": "\u03c5",
    }
    spellings = [
        f"{name[:at]}{look}{name[at + 1 :]}"
        for name in ("import_module", "__import__", "importorskip")
        for at, letter in enumerate(name)
        for look in looks.get(letter, "")
    ]
    spellings += ["\u0456m\u0440\u043e\u0433t_m\u043e\u0501\u03c5\u04cf\u0435"]
    files = {f"{number}.py": f'{name}("dash")\n' for number, name in enumerate(spellings)}
    code, found = _scan(tmp_path, files)
    assert code == 1
    assert found == {name: {IMPORTS} for name in files}


# ast-grep finds these suffixes in lower case only, so it doesn't scan `service.YAML`.
SCANNED_SUFFIXES = (".yaml", ".yml", ".py", ".pyi")


def _hidden_by_case(names: list[str]) -> list[str]:
    """Return the files that have one of the scanned suffixes in another case."""
    suffixes = {name: PurePosixPath(name).suffix for name in names}
    return [
        name
        for name, suffix in suffixes.items()
        if suffix not in SCANNED_SUFFIXES and suffix.lower() in SCANNED_SUFFIXES
    ]


@needs_ast_grep
def test_ast_grep_finds_files_by_a_lower_case_suffix_only(tmp_path: Path) -> None:
    imports, bind = "import dash\n", "a: 0.0.0.0\n"
    # No two names differ only in case, because the disk of a Mac may treat them as one.
    scanned = {"a.yaml": bind, "b.yml": bind, "c.py": imports, "d.pyi": imports}
    skipped = {"e.YAML": bind, "f.Yaml": bind, "g.YML": bind, "h.PY": imports, "i.PYI": imports}
    code, found = _scan(tmp_path, scanned | skipped | {"j.pyw": imports})
    assert code == 1
    assert found == {name: {IMPORTS if ".py" in name else WILDCARD} for name in scanned}
    assert _hidden_by_case([*scanned, *skipped]) == list(skipped)


def test_no_tracked_file_is_hidden_from_ast_grep_by_the_case_of_its_suffix() -> None:
    assert _hidden_by_case(["configs/service.YAML", "x.Py", "configs/service.TOML"]) == [
        "configs/service.YAML",
        "x.Py",
    ]
    assert _hidden_by_case(_git_tracked_files()) == []


@needs_ast_grep
def test_a_wildcard_bind_is_refused_in_every_yaml_scalar(tmp_path: Path) -> None:
    scalars = (
        "a: 0.0.0.0\n",
        "a: '0.0.0.0:80'\n",
        'a: "http://0.0.0.0:80"\n',
        "a: [127.0.0.1, 0.0.0.0]\n",
        "0.0.0.0: a\n",
        "a: |\n  serve \\\n    --host 0.0.0.0\n",
        "a: |2-\n    serve --host 0.0.0.0\n",
        "a: >\n  serve\n  --host 0.0.0.0\n",
        "- >-\n  serve --host 0.0.0.0\n",
    )
    files = {f"configs/{number}.yaml": text for number, text in enumerate(scalars)}
    files |= {"compose.yml": scalars[0], "tests/compose.yml": scalars[0]}
    code, found = _scan(tmp_path, files)
    assert code == 1
    assert found == {name: {WILDCARD} for name in files}


@needs_ast_grep
def test_a_loopback_bind_or_a_yaml_comment_is_accepted(tmp_path: Path) -> None:
    files = {
        "configs/a.yaml": "a: 127.0.0.1:80\nb: '::1' # never 0.0.0.0\n",
        "configs/b.yaml": "# 0.0.0.0\na: | # 0.0.0.0\n  serve --host 127.0.0.1\n",
    }
    assert _scan(tmp_path, files) == (0, {})


@needs_ast_grep
def test_only_the_rule_tests_may_contain_what_the_rules_ban(tmp_path: Path) -> None:
    imports, bind = 'import_module("litellm")\n', "a: 0.0.0.0\n"
    refused = {
        "tests/test_x.py": imports,
        "tests/ast-grep/x.py": imports,
        "tests/ast_grep/x.yml": bind,
        "tests/ast-grep/x-test.yml": bind,
        "x/tests/ast-grep/zero_legacy_and_self_invention-test.yml": bind,
        "x/rules/x.yml": bind,
    }
    # The scan also accepts the copied rule file, which has the address in a message.
    accepted = {"tests/ast-grep/zero_legacy_and_self_invention-test.yml": bind}
    code, found = _scan(tmp_path, refused | accepted)
    assert code == 1
    assert found == {name: {IMPORTS if name.endswith(".py") else WILDCARD} for name in refused}


def _strings(value: object) -> list[str]:
    if isinstance(value, dict):
        return [text for item in value.items() for part in item for text in _strings(part)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return [value] if isinstance(value, str) else []


def _is_toml(name: str) -> bool:
    return name.lower().endswith(".toml")


def _wildcards_in_toml(text: str) -> list[str]:
    # Some tracked files use TOML 1.1, which tomllib of Python 3.13 can't read.
    return [found for found in _strings(tomli.loads(text)) if ANY_HOST in found]


def test_no_tracked_toml_file_has_a_wildcard_bind() -> None:
    # ast-grep 0.51.4 has no built-in TOML parser, so the rule for YAML can't do this.
    tracked = [name for name in _git_tracked_files() if _is_toml(name)]
    assert {"mise.toml", "configs/memory/xerj.sota-harness.toml"} <= set(tracked)
    assert _is_toml("configs/service.TOML") and not _is_toml("configs/service.yaml")
    found = {
        name: _wildcards_in_toml((REPO_ROOT / name).read_text(encoding="utf-8")) for name in tracked
    }
    assert found == {name: [] for name in tracked}


@pytest.mark.parametrize(
    "text",
    [
        'a = "0.0.0.0"',
        "a = '0.0.0.0:80'",
        'a = """\nserve \\\n  --host 0.0.0.0\n"""',
        'a = ["127.0.0.1", "0.0.0.0"]',
        'a = { b = "http://0.0.0.0:80" }',
        '[[a]]\nb.c = "0.0.0.0"',
        '"0.0.0.0" = 1',
        r'a = "\u0030.0.0.0"',
    ],
)
def test_a_wildcard_bind_is_found_in_every_toml_string(text: str) -> None:
    assert len(_wildcards_in_toml(text)) == 1
    assert _wildcards_in_toml('a = "127.0.0.1" # 0.0.0.0') == []


def test_opa_refuses_every_spelling_of_a_wildcard_or_blank_host() -> None:
    hosts = ["::", "0::0", "[::]", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", ANY_HOST, "0", "*"]
    hosts += ["", " ", "\t", "\n", " ::1", "::1\n", "127.0.0.1 ", "127.0.0.1\0", "\u00a0::1"]
    want = [[f"non-loopback bind host forbidden: {host}"] for host in hosts]
    assert _denials("bind_hosts", [[host] for host in hosts]) == want
    # Next to a valid host, and twice.
    assert _denials("bind_hosts", [["::1", host, host] for host in hosts]) == want
    assert _denials("bind_hosts", [["127.0.0.1"], ["::1"], ["::1", "::1"]]) == [[], [], []]


def test_opa_accepts_only_the_number_ten_as_the_adr_count() -> None:
    # JSON has one kind of number, so 10.0 and 1e1 are the integer 10.
    spellings = {
        "10": [],
        "10.0": [],
        "1e1": [],
        "10.5": ["bounded ADR count must equal 10, got 10.5"],
        "9.99": ["bounded ADR count must equal 10, got 9.99"],
        "-10": ["bounded ADR count must equal 10, got -10"],
        **dict.fromkeys(
            ('"10"', '""', "null", "true", "[10]", "{}"),
            ["missing required numeric field: adr_count"],
        ),
    }
    rest = json.dumps({key: value for key, value in VALID_INPUT.items() if key != "adr_count"})
    verdicts = _verdicts([f'{rest[:-1]}, "adr_count": {text}}}' for text in spellings])
    assert [verdict["deny"] for verdict in verdicts] == list(spellings.values())
    assert [verdict["allow"] for verdict in verdicts] == [not deny for deny in spellings.values()]


def test_opa_refuses_a_forbidden_port_however_json_spells_it() -> None:
    rest = json.dumps({key: value for key, value in VALID_INPUT.items() if key != "bound_ports"})
    spellings = ("4001", "4001.0", "4001.00", "4.001e3", "4001, 4001")
    for verdict in _verdicts([f'{rest[:-1]}, "bound_ports": [{text}]}}' for text in spellings]):
        assert verdict == {"allow": False, "deny": ["forbidden broker/CDP port bound: 4001"]}


def test_opa_refuses_another_type_in_every_field() -> None:
    strings = ("non_test_script_files", "dependencies", "bind_hosts", "active_models")
    for field, kind in (*((name, "strings") for name in strings), ("bound_ports", "numbers")):
        whole = [None, True, 10, "x", {}]
        assert _denials(field, whole) == [[f"missing required array field: {field}"]] * len(whole)
        for deny in _denials(field, [[bad] for bad in (None, False, [], {})]):
            assert len(deny) == 1 and deny[0].startswith(f"{field} entries must be {kind}, got ")


def test_opa_gives_a_reason_for_an_unknown_field_or_no_object() -> None:
    unknown = [json.dumps(VALID_INPUT | {key: [ANY_HOST]}) for key in ("bind_host", "Bind_Hosts")]
    no_object = ["null", "[]", '"x"', "10", "false", f"[{json.dumps(VALID_INPUT)}]"]
    verdicts = _verdicts([json.dumps(VALID_INPUT), *unknown, *no_object])
    assert not any(verdict["allow"] for verdict in verdicts[1:])
    assert [verdict["deny"] for verdict in verdicts] == [
        [],
        ["unknown input field: bind_host"],
        ["unknown input field: Bind_Hosts"],
        *[["input must be an object"]] * len(no_object),
    ]


def test_opa_refuses_a_requirement_that_pypa_refuses() -> None:
    malformed = [
        "pytest==1, litellm",
        "pytest==1 litellm",
        "pytest; litellm",
        "pytest; litellm>=1",
        "pytest @ https://example.org/x.whl litellm",
        "pytest[a b]",
        "pytest[xdist",
        "pytest(>=9",
        "pytest>=",
        "pytest=9",
        "pytest>9<10",
        "pytest;",
        "pytest>=9 # comment",
        "pytest\n>=9",
        "pytest>=9\0",
        "pytest\u00a0",
        "\u212aeras>=3",
        "s\u0130x",
        "pytest==1,litellm",
        "pytest>=9;litellm",
        "pytest>=9/litellm",
        "pytest>=9(litellm",
        "pytest(litellm)",
        "pytest>=9#comment",
        "pytest>=$VERSION",
        "pytest>=9.",
        "pytest>=litellm",
        "pytest==.9",
        "pytest>=9-",
        "pytest==9+",
        "pytest>=9,,",
        "pytest[a],>=9",
        "pytest[a,]",
        "pytest[a][b]",
        "pytest[-a]",
        "pytest; '",
        "pytest; python_version",
        "pytest; python_version >=",
        "pytest; python_version >= '3.13",
        "pytest; python_version >= '3.13' and",
        "pytest; python_version >= '3.13\0'",
        "pytest; python_version >= '3.13' litellm",
        "pytest; python_version >= '3.13', litellm>=1",
        "pytest; python_version >= '3.13' ; litellm",
        "pytest; python_version >= '3.13' # comment",
        "pytest; langchain_core",
        "pytest; packaging",
        "pytest; litellm in 'x'",
        "pytest; litellm >= '1'",
        "pytest; Python_Version >= '3.13'",
        "pytest; python_version>='3.13'andos_name=='x'",
        "pytest; python_version not'3.13'",
        "pytest @ https://example.org/x.whl; python_version >= '3.13'",
        "pytest @ https://example.org/x.whl ; litellm",
    ]
    for line in malformed:
        with pytest.raises(InvalidRequirement):
            Requirement(line)
    assert _denials("dependencies", [["ruff", line] for line in malformed]) == [
        [f"malformed requirement in dependencies: {line}"] for line in malformed
    ]


def test_opa_accepts_every_mix_of_parts_that_pypa_accepts() -> None:
    versions = [
        *(
            "",
            ">=9",
            "< 10",
            "~=9.2",
            "==9.*",
            "!= 9.1",
            "===9.2.0",
            "===nightly",
            "=== a-b/c#d ,>=9",
            ">=9,",
            ">=9,<10",
            ">= 9 , != 9.1 , < 10",
        ),
        *("==1!9.2.0rc1.post2.dev3+Local.7", ">=v9.0-beta_1", "()", "(>=9)", "( >=9 , <10 )"),
    ]
    urls = ["@https://example.org/x.whl ", "@ git+https://example.org/x@v1#egg=x ", "@file:///x "]
    markers = [
        "",
        ";os_name=='x'",
        '; python_version >= "3.13"',
        """ ; (extra == "a" or 'b' not in os_name) and sys_platform != "win32\"""",
    ]
    names = ["x", "PyTest", "a.b_c--d9"]
    extras = ["", "[]", "[a]", "[ A , b_c.d ]"]
    parts = (["", " "], names, ["", " ", "\t"], extras, ["", " "], versions + urls, markers)
    lines = ["".join(mix) for mix in itertools.product(*parts)]
    for line in lines:
        Requirement(line)
    # A refused line would be named in the reasons.
    assert _denials("dependencies", [lines]) == [[]]


def test_opa_and_pypa_agree_on_what_may_follow_each_operator() -> None:
    operators = ["===", "==", "!=", "<=", ">=", "<", ">", "~=", "=", "=>", "=!", "~", "===="]
    versions = [
        *("9", "9.2", "v9.2", "V9.2", " 9.2", "1!9.2", "09.2.0.1", "9.2.*", "9.*", "9.2.*.*"),
        *("9.2a1", "9.2.RC-2", "9.2-alpha", "9.2_preview.3", "9.2c", "9.2pre", "9.2a-", "9a1"),
        *("9.2-1", "9.2.post1", "9.2-r4", "9.2POST", "9.2_rev", "9.2.po\u017ft1", "9.post1"),
        *("9.2.dev3", "9.2DEV", "9.2rc1.post2.dev3", "9.2.dev3rc1", "9.2rc1.*", "9.2.*rc1"),
        *("9.2+local.7", "9.2+a-b_c.1", "9.2rc1+a", "9.2+", "9.2+a..b", "9.2+a.*", "9.2.*+a"),
        *("", " ", "9.", ".9", "9..2", "9-", "9_2", "9.2x", "9!", "!9", "1!!9", "v", "vv9", "*"),
        *("nightly", " nightly", "litellm", "$VERSION", "../x", "a#b", "a(b", "a)b", "a)", "'a'"),
        *(
            "9 2",
            "nightly build",
            "9,litellm",
            "9, litellm",
            "9;litellm",
            "9,>=1",
            "9 , != 8",
            "9,",
        ),
        *("\u0669.2", "9.\u0662", "\u00fc", "9\u00a0", "9.2\0", "9\u200b", "9\u2028", "9 # x"),
    ]
    lines = [f"demo{operator}{version}" for operator in operators for version in versions]

    def refused(line: str) -> bool:
        try:
            Requirement(line)
        except InvalidRequirement:
            return True
        return False

    want = [
        [f"malformed requirement in dependencies: {line}"] if refused(line) else []
        for line in lines
    ]
    assert 100 < want.count([]) < len(want) - 100
    assert _denials("dependencies", [["ruff", line] for line in lines]) == want
