"""Orca's worktree setup in orca.yaml and `just sync` must run the same pinned command."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tomllib
from pathlib import Path

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _real_just

ORCA_YAML = REPO_ROOT / "orca.yaml"
JUSTFILE = REPO_ROOT / "justfile"
# Inherited variables that could redirect `uv` to another project, environment, Python or config
# file, or change a sync or lock check.
UNEXPORTED_UV_VARS = (
    "UV_PROJECT_ENVIRONMENT",
    "UV_PROJECT",
    "UV_WORKING_DIR",
    "VIRTUAL_ENV",
    "UV_NO_DEV",
    "UV_NO_GROUP",
    "UV_NO_DEFAULT_GROUPS",
    "UV_FROZEN",
    "UV_ENV_FILE",
    "UV_ISOLATED",
    "UV_PYTHON",
    "UV_MANAGED_PYTHON",
    "UV_NO_MANAGED_PYTHON",
    "UV_PYTHON_DOWNLOADS",
    "UV_CONFIG_FILE",
    "UV_NO_CONFIG",
)
LOCKED_PYTHON = "3.13.18"
SETUP_COMMAND = (
    'test ! -L .venv && env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    "uv sync --python 3.13.18 --python-preference only-system --locked --all-groups --no-progress"
)
EXPECTED_ORCA_YAML = (
    f"scripts:\n  setup: {SETUP_COMMAND}\nsetupAgentStartupPolicy: wait-for-setup\n"
)
EXPECTED_CONFIG = {"scripts": {"setup": SETUP_COMMAND}, "setupAgentStartupPolicy": "wait-for-setup"}
EXPECTED_RECIPE = {
    "attributes": [],
    "body": [[SETUP_COMMAND]],
    "dependencies": [],
    "parameters": [],
}
# Every setting that just 1.59.0 reports. Only `shell` differs from the defaults.
EXPECTED_SETTINGS = {
    "allow_duplicate_recipes": False,
    "allow_duplicate_variables": False,
    "default_list": False,
    "default_script": False,
    "dotenv_command": [],
    "dotenv_filename": None,
    "dotenv_load": False,
    "dotenv_override": False,
    "dotenv_path": None,
    "dotenv_required": False,
    "export": False,
    "fallback": False,
    "guards": False,
    "ignore_comments": False,
    "indentation": None,
    "lazy": False,
    "lists": False,
    "no_cd": False,
    "no_exit_message": False,
    "positional_arguments": False,
    "quiet": False,
    "shell": {"command": "bash", "arguments": ["-euo", "pipefail", "-c"]},
    "tempdir": None,
    "unstable": False,
    "windows_powershell": False,
    "windows_shell": None,
    "working_directory": None,
}


def _uv_overrides(tmp_path: Path, ext_venv: Path) -> dict[str, str]:
    """Return a harmful value for each of the unexported variables."""
    poison_env = tmp_path / "poison.env"
    poison_env.write_text("PYTHONUTF8=not-a-mode\n", encoding="utf-8")
    overrides = {
        "UV_PROJECT_ENVIRONMENT": str(ext_venv),
        "UV_PROJECT": str(tmp_path),
        "UV_WORKING_DIR": str(tmp_path),
        "VIRTUAL_ENV": str(ext_venv),
        "UV_NO_DEV": "1",
        "UV_NO_GROUP": "dev",
        "UV_NO_DEFAULT_GROUPS": "1",
        "UV_FROZEN": "1",
        "UV_ENV_FILE": str(poison_env),
        "UV_ISOLATED": "1",
        "UV_PYTHON": "3.12",
        "UV_MANAGED_PYTHON": "1",
        "UV_NO_MANAGED_PYTHON": "1",
        "UV_PYTHON_DOWNLOADS": "automatic",
        "UV_CONFIG_FILE": str(tmp_path / "nonexistent.toml"),
        "UV_NO_CONFIG": "1",
    }
    assert sorted(overrides) == sorted(UNEXPORTED_UV_VARS)
    return overrides


def _project_copy(tmp_path: Path) -> tuple[Path, Path]:
    """Copy the project's lock inputs to a fresh directory, next to an empty foreign venv."""
    work, ext_venv = tmp_path / "work", tmp_path / "ext-venv"
    work.mkdir()
    ext_venv.mkdir()
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(REPO_ROOT / name, work / name)
    return work, ext_venv


def test_orca_yaml_is_plain_canonical_file() -> None:
    st = os.lstat(ORCA_YAML)
    assert stat.S_ISREG(st.st_mode), "orca.yaml must be a regular file"
    assert st.st_mode & 0o111 == 0, "orca.yaml must not be executable"
    with os.fdopen(os.open(ORCA_YAML, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        raw = file.read()
    assert not raw.startswith(b"#!")
    text = raw.decode("utf-8")
    assert text == EXPECTED_ORCA_YAML
    assert _loads_yaml_strict(text, "orca.yaml") == EXPECTED_CONFIG


def test_just_sync_matches_orca_yaml_setup() -> None:
    command = [_real_just(), "--justfile", str(JUSTFILE), "--dump", "--dump-format", "json"]
    res = subprocess.run(
        command, cwd=REPO_ROOT, env=_clean_just_env(), capture_output=True, text=True, check=False
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert sorted(data["unexports"]) == sorted(UNEXPORTED_UV_VARS)
    assert data["assignments"] == {}
    assert data["modules"] == {}
    assert data["settings"] == EXPECTED_SETTINGS
    for name in ("sync", "sync-all"):
        recipe = data["recipes"][name]
        assert {key: recipe[key] for key in EXPECTED_RECIPE} == EXPECTED_RECIPE, name
    mise_lock = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))
    assert mise_lock["tools"]["python"][0]["version"] == LOCKED_PYTHON


def test_setup_command_ignores_inherited_uv_env_overrides(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    env = os.environ | _uv_overrides(tmp_path, ext_venv) | {"FORCE_COLOR": "1"}
    env.pop("NO_COLOR", None)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run --output-format json"]
    res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert not (work / ".venv").is_symlink()
    # The reported path is compared as is: resolving it would hide a sync through a linked .venv.
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()
    assert data["sync"]["environment"]["python"]["version"] == LOCKED_PYTHON
    assert {"pytest", "ruff", "ty", "zensical"} <= {c["name"] for c in data["sync"]["changes"]}
    assert not (ext_venv / "bin").exists()


def test_setup_command_refuses_symlinked_venv(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    (work / ".venv").symlink_to(ext_venv)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run"]
    res = subprocess.run(command, cwd=work, capture_output=True, text=True, check=False)
    assert res.returncode != 0
    assert list(ext_venv.iterdir()) == []


def test_just_unexport_keeps_uv_run_on_repo_venv(tmp_path: Path) -> None:
    ext_venv = tmp_path / "ext-venv"
    ext_venv.mkdir()
    lines = JUSTFILE.read_text(encoding="utf-8").splitlines()
    unexports = [line for line in lines if line.startswith("unexport ")]
    code = (
        "import os, pathlib, pytest, sys; assert 'PYTHONUTF8' not in os.environ; "
        "print(pathlib.Path(sys.prefix).resolve())"
    )
    probe = tmp_path / "probe.just"
    probe.write_text(
        'set shell := ["bash", "-euo", "pipefail", "-c"]\n'
        + "\n".join(unexports)
        + f'\nprobe:\n    uv run --no-sync python -c "{code}"\n',
        encoding="utf-8",
    )
    command = [_real_just(), "--justfile", str(probe), "--working-directory", str(REPO_ROOT)]
    env = _clean_just_env() | _uv_overrides(tmp_path, ext_venv)
    assert not (REPO_ROOT / ".venv").is_symlink()
    # `just` echoes the recipe line to stderr, so stdout holds only what the probe prints.
    res = subprocess.run([*command, "probe"], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    assert Path(res.stdout.strip()) == (REPO_ROOT / ".venv").resolve()
