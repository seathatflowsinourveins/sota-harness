"""Contracts for orca.yaml, which tells Orca how to set up a new workspace.

`scripts.setup` is a command that Orca runs, so the parsed file is compared with the exact expected
values, and the `sync` recipe in the justfile has to have the same command.

A failed test must not print either file, because someone could have pasted a key into it. pytest
prints both sides of an assert, the arguments of the functions in a traceback, and the message of
each error, and PyYAML quotes the file in its messages. So the text stays inside
_orca_yaml_problems and _sync_problems, which describe a problem in fixed words.
"""

import contextlib
import errno
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from types import FunctionType

import pytest
import yaml

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _stub_parent

ORCA_YAML = REPO_ROOT / "orca.yaml"
JUSTFILE = REPO_ROOT / "justfile"
SETUP_COMMAND = "uv sync --locked --all-groups --no-progress"
EXPECTED_CONFIG = {
    "scripts": {"setup": SETUP_COMMAND},
    "setupAgentStartupPolicy": "wait-for-setup",
}
# A parameter without a default would make a plain `just sync` fail, and `[confirm]` would make it
# wait for an answer. An exported parameter such as `$UV_PYTHON` would also reach uv.
EXPECTED_SYNC = {"attributes": [], "body": [[SETUP_COMMAND]], "dependencies": [], "parameters": []}
# Top-level settings in the justfile that could change how `sync` runs or what environment uv gets.
EXPECTED_SETTINGS = {
    "dotenv_load": False,
    "dotenv_filename": None,
    "dotenv_path": None,
    "dotenv_command": [],
    "dotenv_override": False,
    "dotenv_required": False,
    "export": False,
    "fallback": False,
    "working_directory": None,
    "default_script": False,
    "no_cd": False,
    "positional_arguments": False,
    "windows_powershell": False,
    "windows_shell": None,
    "shell": {"command": "bash", "arguments": ["-euo", "pipefail", "-c"]},
}

# These read the raw text, so they also cover comments, which the YAML parser drops.
FORBIDDEN_TEXT = {
    "port": re.compile(r"(?<!\d)(?:4001|4002|7496|7497|8796|8798|9223)(?!\d)"),
    "wildcard": re.compile(r"(?<![\d.])0\.0\.0\.0(?![\d.])"),
    # The name of a secret or of a file that holds one, or the fixed start of a well-known key.
    "secret": re.compile(
        r"secret|token|passw(?:or)?d|credential|api[_-]?key|\.env\b|age\.txt|auth\.json"
        r"|\bsk-|\bgh[a-z]_|github_pat_|\bAKIA|\bAIza|\bxox[a-z]-|-----BEGIN",
        re.IGNORECASE,
    ),
}

VALID = f"scripts:\n  setup: {SETUP_COMMAND}\nsetupAgentStartupPolicy: wait-for-setup\n"
SET_SHELL = 'set shell := ["bash", "-euo", "pipefail", "-c"]\n'
BASE_JUSTFILE = f"{SET_SHELL}\nlint:\n    true\n\nsync:\n    {SETUP_COMMAND}\n"
PYTEST_CONFIG = '[tool.pytest.ini_options]\npythonpath = ["tests"]\n'
MARKER = "SYNTHETIC_API_KEY_MARKER"
# The pytest options that print the most.
LOUD_OPTIONS = ("-vvv", "--showlocals", "--full-trace")
VALID_DUMP = {
    "settings": EXPECTED_SETTINGS,
    "assignments": {},
    "unexports": [],
    "recipes": {"sync": EXPECTED_SYNC},
}
MARKED_DUMP = json.dumps(
    VALID_DUMP | {"recipes": {"sync": EXPECTED_SYNC | {"body": [[f"echo {MARKER}"]]}}}
)
MARKED_EXPORT_DUMP = json.dumps(
    VALID_DUMP | {"assignments": {"UV_PROJECT_ENVIRONMENT": {"export": True, "value": MARKER}}}
)


def _forbidden_text(text: str) -> list[str]:
    """Return the names of the FORBIDDEN_TEXT patterns that are found in the text."""
    return [name for name, pattern in FORBIDDEN_TEXT.items() if pattern.search(text)]


def _read_orca_yaml(path: Path) -> bytes:
    """Return the bytes of a regular file that is not a script. Only this reads orca.yaml here.

    O_NOFOLLOW makes the open itself fail on a symlink. The checks look at the opened file, so it
    can't be swapped for another one before the read. O_NONBLOCK keeps a named pipe from hanging.
    """
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        mode = os.fstat(file.fileno()).st_mode
        assert stat.S_ISREG(mode), "orca.yaml must be a regular file"
        assert mode & 0o111 == 0, f"orca.yaml must not be executable: {stat.filemode(mode)}"
        assert file.read(2) != b"#!", "orca.yaml must not have a shebang"
        file.seek(0)
        return file.read()


def _orca_yaml_problems(path: Path) -> list[str]:
    """Say in fixed words what is wrong with the file, without quoting it."""
    raw = _read_orca_yaml(path)
    try:
        # The repr of a UnicodeDecodeError has all the bytes, so it must not get out either.
        text = raw.decode("utf-8")
        config = _loads_yaml_strict(text, path.name)
    except Exception as error:  # PyYAML also lets a KeyError, TypeError or RecursionError out.
        return [f"not strict YAML: {type(error).__name__}"]
    problems = [f"forbidden {name}" for name in _forbidden_text(text)]
    if config != EXPECTED_CONFIG:
        problems.append("unexpected values")
    elif text != VALID:
        # Orca has its own YAML parser, which can refuse text that PyYAML reads.
        problems.append("non-canonical formatting")
    return problems


def _sync_problems(justfile: Path) -> list[str]:
    """Say in fixed words what could make `just sync` differ from SETUP_COMMAND, without quoting it.

    That is the recipe itself, and the top-level settings, assignments and unexports, which can
    change how it runs.

    An error that gets out of `run` would print the environment, which is one of its arguments. So
    `check` is False, and an OSError, such as for a missing interpreter, is caught.
    """
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    command = [just, "--justfile", str(justfile), "--dump", "--dump-format", "json"]
    # `just` can be a mise shim, which looks for its version in the working directory.
    try:
        dump = subprocess.run(
            command, cwd=REPO_ROOT, env=_clean_just_env(), capture_output=True, check=False
        )
    except OSError as error:
        return [f"just --dump failed to start: {type(error).__name__}"]
    if dump.returncode != 0:
        return [f"just --dump exited with {dump.returncode}"]
    try:
        # A traceback from here would print the dump, which has the whole justfile in it.
        data = json.loads(dump.stdout)
        settings, assignments, unexports = data["settings"], data["assignments"], data["unexports"]
        recipe = data["recipes"].get("sync", {})
        if not (
            all(isinstance(value, dict) for value in (settings, assignments, recipe))
            and isinstance(unexports, list)
        ):
            return ["just --dump printed unexpected JSON"]
        # The default also reports a setting that is not in the dump, even if None is expected.
        problems = [
            f"unexpected setting {key}"
            for key, expected in EXPECTED_SETTINGS.items()
            if settings.get(key, "missing") != expected
        ]
        # `just` evaluates every assignment before it runs the recipe, so even one that is not
        # exported can make `just sync` fail before uv starts.
        if assignments:
            problems.append("unexpected assignments")
        if unexports:
            problems.append("unexpected unexports")
        return problems + [
            f"unexpected {key}" for key in EXPECTED_SYNC if recipe.get(key) != EXPECTED_SYNC[key]
        ]
    except Exception:
        return ["just --dump printed unexpected JSON"]


def _run_check_in_copy(
    root: Path,
    check: FunctionType,
    files: dict[str, str],
    *options: str,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run pytest for one test of this file, in a copy of the tests that has its own config.

    The copy can be inside a repository, if TMPDIR or --basetemp is. Without its own config, pytest
    would take the one above it and name the tests from there. Only the one test is selected, so the
    copy can never run itself again.
    """
    this_file = f"tests/{Path(__file__).name}"
    (root / "tests").mkdir(parents=True)
    for rel in (this_file, "tests/test_harness_contracts.py"):
        shutil.copy(REPO_ROOT / rel, root / rel)
    defaults = {"pyproject.toml": PYTEST_CONFIG, "orca.yaml": VALID, "justfile": BASE_JUSTFILE}
    contents = defaults | files
    stub_body = contents.pop("bin/just", "#!/bin/sh\nexit 1\n")
    for rel, text in contents.items():
        (root / rel).write_bytes(text.encode("utf-8", errors="surrogateescape"))
    command = [sys.executable, "-m", "pytest", "-c", str(root / "pyproject.toml")]
    command += ["--rootdir", str(root), f"--basetemp={root / 'tmp'}", *options]
    with contextlib.ExitStack() as stack:
        if os.pathsep in str(root / "bin"):
            # PATH would split this folder, and the host's `just` would run instead of the stub.
            temp = tempfile.TemporaryDirectory(dir=_stub_parent())
            bin_dir = Path(stack.enter_context(temp))
        else:
            bin_dir = root / "bin"
            bin_dir.mkdir(parents=True)
        assert os.pathsep not in str(bin_dir), "PATH would split the stub folder"
        stub_path = bin_dir / "just"
        stub_path.write_bytes(stub_body.encode("utf-8", errors="surrogateescape"))
        stub_path.chmod(0o700)
        # PATH lookup skips a stub it cannot execute, and the host's `just` would run instead.
        assert os.access(stub_path, os.X_OK), f"Stub is not executable: {stub_path}"
        return subprocess.run(
            [*command, f"{this_file}::{check.__name__}"],
            cwd=root,
            # The output could show the environment, so the copy gets only a PATH, with the `just`
            # stub, and the synthetic values of the caller.
            env={"PATH": f"{bin_dir}{os.pathsep}{os.defpath}", **(extra_env or {})},
            text=True,
            capture_output=True,
            check=False,
        )


def _assert_fails_without_marker(
    result: subprocess.CompletedProcess[str], check: FunctionType, problem: str
) -> None:
    """Check that the one test failed with the problem, and that MARKER is nowhere in the output."""
    lines = (result.stdout + result.stderr).splitlines()
    assert result.returncode == 1
    node_id = f"tests/{Path(__file__).name}::{check.__name__}"
    summary = [line for line in lines if line.startswith(f"FAILED {node_id} ")]
    assert len(summary) == 1
    assert problem in summary[0]
    assert [line for line in lines if MARKER in line] == []


def test_orca_yaml_is_a_plain_file_with_exactly_the_expected_values() -> None:
    assert _orca_yaml_problems(ORCA_YAML) == []


def test_just_sync_runs_the_setup_command_and_takes_no_arguments() -> None:
    assert _sync_problems(JUSTFILE) == []


@pytest.mark.parametrize(
    ("text", "problems"),
    [
        (VALID, []),
        (VALID.replace("--locked", "--frozen"), ["unexpected values"]),
        (VALID.replace("wait-for-setup", "start-immediately"), ["unexpected values"]),
        (VALID.replace("  setup:", "  archive: x\n  setup:"), ["unexpected values"]),
        (f"{VALID}issueCommand: x\n", ["unexpected values"]),
        ("", ["unexpected values"]),
        (f"{VALID}# password: x\n", ["forbidden secret", "non-canonical formatting"]),
        # PyYAML reads the expected values from these, but another parser might refuse them.
        (VALID.replace("wait-for-setup", '"wait-for-setup"# wait'), ["non-canonical formatting"]),
        (VALID.replace("wait-for-setup", '"wait-for-setup"'), ["non-canonical formatting"]),
        (f"{VALID}\n", ["non-canonical formatting"]),
        (f"{VALID}# comment\n", ["non-canonical formatting"]),
        (f"{VALID}---\n", ["not strict YAML: ComposerError"]),
        ("!!bool x", ["not strict YAML: KeyError"]),
    ],
)
def test_orca_yaml_problems_are_found(tmp_path: Path, text: str, problems: list[str]) -> None:
    path = tmp_path / "orca.yaml"
    path.write_text(text, encoding="utf-8")
    assert _orca_yaml_problems(path) == problems


@pytest.mark.parametrize(
    "text",
    [
        f"setupAgentStartupPolicy: start-immediately\n{VALID}",
        f"scripts:\n  setup: x\n{VALID}",
        VALID.replace("  setup:", "  setup: x\n  setup:"),
    ],
)
def test_repeated_key_is_refused(tmp_path: Path, text: str) -> None:
    # The last value is the expected one, so a loader that keeps it would find nothing wrong.
    assert yaml.safe_load(text) == EXPECTED_CONFIG
    path = tmp_path / "orca.yaml"
    path.write_text(text, encoding="utf-8")
    assert _orca_yaml_problems(path) == ["not strict YAML: ValueError"]


@pytest.mark.parametrize("target_exists", [True, False])
def test_symlink_is_refused_without_reading_its_target(tmp_path: Path, target_exists: bool) -> None:
    target = tmp_path / "target"
    if target_exists:
        target.write_text(VALID, encoding="utf-8")
    link = tmp_path / "orca.yaml"
    link.symlink_to(target)
    # A missing target gives the same error, not ENOENT, so the open stops at the link itself.
    with pytest.raises(OSError) as error:
        _orca_yaml_problems(link)
    assert error.value.errno == errno.ELOOP


def test_executable_script_or_pipe_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "orca.yaml"
    path.write_text(VALID, encoding="utf-8")
    path.chmod(0o700)
    with pytest.raises(AssertionError, match="must not be executable"):
        _orca_yaml_problems(path)
    path.chmod(0o600)
    path.write_text(f"#!/bin/sh\n{VALID}", encoding="utf-8")
    with pytest.raises(AssertionError, match="must not have a shebang"):
        _orca_yaml_problems(path)
    path.unlink()
    os.mkfifo(path)
    with pytest.raises(AssertionError, match="must be a regular file"):
        _orca_yaml_problems(path)


@pytest.mark.parametrize(
    ("top", "recipe", "problems"),
    [
        (SET_SHELL, "sync:", []),
        (SET_SHELL, "sync $UV_PYTHON:", ["unexpected parameters"]),
        (SET_SHELL, 'sync $UV_PYTHON="3.12":', ["unexpected parameters"]),
        (SET_SHELL, "sync *arguments:", ["unexpected parameters"]),
        (SET_SHELL, "sync: lint", ["unexpected dependencies"]),
        (SET_SHELL, "[confirm]\nsync:", ["unexpected attributes"]),
        (SET_SHELL, "sync:\n    uv lock", ["unexpected body"]),
        (SET_SHELL, "sync", ["just --dump exited with 1"]),
        *(
            (f"{SET_SHELL}{assignment}\n", "sync:", ["unexpected assignments"])
            for assignment in (
                'UV_PROJECT_ENVIRONMENT := ".venv-alt"',
                'VERSION := env_var("SYNTHETIC_VERSION_NOT_SET")',
                'export UV_PROJECT_ENVIRONMENT := ".venv-alt"',
            )
        ),
        (
            f'{SET_SHELL}set export\nUV_PROJECT_ENVIRONMENT := ".venv-alt"\n',
            "sync:",
            ["unexpected setting export", "unexpected assignments"],
        ),
        (f"{SET_SHELL}unexport UV_INDEX\n", "sync:", ["unexpected unexports"]),
        (f"{SET_SHELL}set dotenv-load\n", "sync:", ["unexpected setting dotenv_load"]),
        (
            f'{SET_SHELL}set working-directory := "/tmp"\n',
            "sync:",
            ["unexpected setting working_directory"],
        ),
        (
            'set shell := ["env", "UV_PROJECT_ENVIRONMENT=.venv-alt", "bash", "-c"]\n',
            "sync:",
            ["unexpected setting shell"],
        ),
        ("", "sync:", ["unexpected setting shell"]),
    ],
)
def test_sync_problems_are_found(
    tmp_path: Path, top: str, recipe: str, problems: list[str]
) -> None:
    # The real justfile is not read here, because a traceback would print it if it is not UTF-8.
    text = BASE_JUSTFILE.replace(SET_SHELL, top).replace("\nsync:\n", f"\n{recipe}\n")
    (tmp_path / "justfile").write_text(text, encoding="utf-8")
    assert _sync_problems(tmp_path / "justfile") == problems


@pytest.mark.parametrize(
    ("check", "files", "problem"),
    [
        *(
            (
                test_orca_yaml_is_a_plain_file_with_exactly_the_expected_values,
                {"orca.yaml": text},
                problem,
            )
            for text, problem in (
                (VALID.replace(SETUP_COMMAND, f"echo {MARKER}"), "unexpected values"),
                (f"{VALID}# {MARKER}\n", "forbidden secret"),
                (f'scripts: "{MARKER}\n', "not strict YAML: ScannerError"),
                (f"{MARKER}: 1\n{MARKER}: 2\n", "not strict YAML: ValueError"),
                (f"#!{MARKER}\n{VALID}", "orca.yaml must not have a shebang"),
                # This is written as the byte 0xFF, which is not UTF-8.
                (f"# {MARKER} \udcff\n{VALID}", "not strict YAML: UnicodeDecodeError"),
            )
        ),
        *(
            (
                test_just_sync_runs_the_setup_command_and_takes_no_arguments,
                {
                    "justfile": f'export UV_PROJECT_ENVIRONMENT := "{MARKER}"\n'
                    f"sync:\n    echo {MARKER} \udcff\n",
                    "bin/just": f"#!/bin/sh\n{stub}\n",
                },
                problem,
            )
            for stub, problem in (
                (f"echo '{MARKED_DUMP}'", "['unexpected body']"),
                (f"echo '{MARKED_EXPORT_DUMP}'", "['unexpected assignments']"),
                (f"echo {MARKER}\necho {MARKER} >&2\nexit 1", "['just --dump exited with 1']"),
                (f"echo {MARKER}", "['just --dump printed unexpected JSON']"),
                (f"""echo '["{MARKER}"]'""", "['just --dump printed unexpected JSON']"),
                *(
                    (
                        f"echo '{json.dumps(VALID_DUMP | {key: MARKER})}'",
                        "['just --dump printed unexpected JSON']",
                    )
                    for key in VALID_DUMP
                ),
            )
        ),
    ],
)
def test_failed_checks_do_not_print_the_files(
    tmp_path: Path, check: FunctionType, files: dict[str, str], problem: str
) -> None:
    """Run the check in a copy with a marker, with the options that print the most."""
    result = _run_check_in_copy(tmp_path, check, files, *LOUD_OPTIONS)
    _assert_fails_without_marker(result, check, problem)


def test_just_that_cannot_start_does_not_print_the_environment(tmp_path: Path) -> None:
    """An OSError from `run` would show the environment, which is one of its arguments."""
    check = test_just_sync_runs_the_setup_command_and_takes_no_arguments
    files = {"bin/just": "#!/nonexistent/interpreter\n"}
    extra_env = {"SYNTHETIC_SECRET_ENV": MARKER}
    result = _run_check_in_copy(tmp_path, check, files, *LOUD_OPTIONS, extra_env=extra_env)
    _assert_fails_without_marker(result, check, "just --dump failed to start: FileNotFoundError")


def test_copy_in_a_folder_that_would_split_path_still_runs_the_stub(tmp_path: Path) -> None:
    check = test_just_sync_runs_the_setup_command_and_takes_no_arguments
    files = {"bin/just": f"#!/bin/sh\necho '{MARKED_DUMP}'\n"}
    result = _run_check_in_copy(tmp_path / "dir:with:colon", check, files, *LOUD_OPTIONS)
    _assert_fails_without_marker(result, check, "['unexpected body']")


def test_copy_inside_another_project_collects_only_the_one_check(tmp_path: Path) -> None:
    """A temporary folder inside the repository must not make the copy run its own tests again."""
    (tmp_path / "pyproject.toml").write_text(PYTEST_CONFIG, encoding="utf-8")
    check = test_just_sync_runs_the_setup_command_and_takes_no_arguments
    result = _run_check_in_copy(tmp_path / "nested", check, {}, "--collect-only", "-q")
    assert result.returncode == 0
    collected = [line for line in result.stdout.splitlines() if "::" in line]
    assert collected == [f"tests/{Path(__file__).name}::{check.__name__}"]


@pytest.mark.parametrize(
    ("line", "found"),
    [
        *((f"# port {port}", ["port"]) for port in (4001, 4002, 7496, 7497, 8796, 8798, 9223)),
        ("setup: serve --bind 0.0.0.0:8080", ["wildcard"]),
        ("setup: serve --bind 0.0.0.0:4001", ["port", "wildcard"]),
        ("setup: export API_KEY=x", ["secret"]),
        ("setup: source .env", ["secret"]),
        ("setup: source .env.local", ["secret"]),
        ("# password: x", ["secret"]),
        ("setup: login ghp_x", ["secret"]),
        ("setup: login sk-x", ["secret"]),
        # Loopback and longer numbers that only contain a forbidden port are fine.
        ("setup: serve --bind 127.0.0.1:14001", []),
        ("setup: serve --bind 10.0.0.0:40010", []),
        (f"setup: {SETUP_COMMAND}", []),
    ],
)
def test_forbidden_text_is_found(line: str, found: list[str]) -> None:
    assert _forbidden_text(line) == found
