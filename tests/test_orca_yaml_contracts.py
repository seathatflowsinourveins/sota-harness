"""Orca's worktree setup in orca.yaml and `just sync` must run the same pinned command."""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess

import pytest

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _real_just

ORCA_YAML = REPO_ROOT / "orca.yaml"
JUSTFILE = REPO_ROOT / "justfile"
SETUP_COMMAND = (
    "env -u UV_PROJECT_ENVIRONMENT -u UV_PROJECT -u UV_WORKING_DIR -u VIRTUAL_ENV "
    "uv sync --locked --all-groups --no-progress"
)
EXPECTED_ORCA_YAML = (
    f"scripts:\n  setup: {SETUP_COMMAND}\nsetupAgentStartupPolicy: wait-for-setup\n"
)
EXPECTED_CONFIG = {"scripts": {"setup": SETUP_COMMAND}, "setupAgentStartupPolicy": "wait-for-setup"}
# Settings that could change the shell, folder, or environment in which a recipe runs.
EXPECTED_JUST_SETTINGS = {
    "export": False,
    "dotenv_load": False,
    "dotenv_filename": None,
    "dotenv_path": None,
    "dotenv_command": [],
    "dotenv_override": False,
    "dotenv_required": False,
    "fallback": False,
    "working_directory": None,
    "default_script": False,
    "no_cd": False,
    "positional_arguments": False,
    "windows_powershell": False,
    "windows_shell": None,
    "shell": {"command": "bash", "arguments": ["-euo", "pipefail", "-c"]},
}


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
    try:
        res = subprocess.run(
            command, cwd=REPO_ROOT, env=_clean_just_env(), capture_output=True, check=False
        )
    except OSError as exc:
        pytest.fail(f"just --dump did not start: {type(exc).__name__}", pytrace=False)
    if res.returncode != 0:
        pytest.fail(f"just --dump exited with {res.returncode}", pytrace=False)
    data = json.loads(res.stdout)
    assert data["assignments"] == {}
    assert data["unexports"] == []
    assert data["modules"] == {}
    assert {key: data["settings"][key] for key in EXPECTED_JUST_SETTINGS} == EXPECTED_JUST_SETTINGS
    for name in ("sync", "sync-all"):
        recipe = data["recipes"][name]
        assert recipe["body"] == [[SETUP_COMMAND]], name
        assert recipe["parameters"] == recipe["dependencies"] == recipe["attributes"] == [], name


def test_setup_command_ignores_inherited_uv_env_overrides() -> None:
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"} | {
        "UV_PROJECT_ENVIRONMENT": "/tmp/nonexistent-ext-venv",  # noqa: S108
        "UV_PROJECT": "/tmp",  # noqa: S108
        "UV_WORKING_DIR": "/tmp",  # noqa: S108
        "VIRTUAL_ENV": "/tmp/nonexistent-ext-venv",  # noqa: S108
    }
    command = [*shlex.split(SETUP_COMMAND), "--offline", "--dry-run"]
    res = subprocess.run(
        command, cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False
    )
    output = res.stdout + res.stderr
    assert res.returncode == 0, output
    assert "Would use project environment at: .venv" in output
