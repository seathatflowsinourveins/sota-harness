"""Contracts for orca.yaml, which tells Orca how to set up a new workspace.

`scripts.setup` is a command that Orca runs, so the parsed file is compared with the exact expected
values, and the command has to be the one that `just sync` runs.
"""

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
ORCA_YAML = REPO_ROOT / "orca.yaml"
SETUP_COMMAND = "uv sync --locked --all-groups --no-progress"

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


def _forbidden_text(text: str) -> list[str]:
    """Return the names of the FORBIDDEN_TEXT patterns that are found in the text."""
    return [name for name, pattern in FORBIDDEN_TEXT.items() if pattern.search(text)]


def _orca_config() -> dict[str, object]:
    config = yaml.safe_load(ORCA_YAML.read_text(encoding="utf-8"))
    assert isinstance(config, dict)
    return config


def test_orca_yaml_is_a_plain_file_and_not_a_script() -> None:
    # lstat does not follow a link, so a symlink to a regular file fails here.
    mode = ORCA_YAML.lstat().st_mode
    assert stat.S_ISREG(mode), "orca.yaml must be a regular file"
    assert mode & 0o111 == 0, f"orca.yaml must not be executable: {stat.filemode(mode)}"
    assert not ORCA_YAML.read_bytes().startswith(b"#!"), "orca.yaml must not have a shebang"


def test_orca_yaml_declares_only_the_setup_command_and_the_startup_policy() -> None:
    config = _orca_config()
    assert set(config) == {"scripts", "setupAgentStartupPolicy"}
    assert config["scripts"] == {"setup": SETUP_COMMAND}
    assert config["setupAgentStartupPolicy"] == "wait-for-setup"


def test_setup_command_is_what_just_sync_runs() -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    env = {name: value for name, value in os.environ.items() if not name.startswith("JUST_")}
    dump = subprocess.check_output(
        [just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=env
    )
    recipe = json.loads(dump)["recipes"]["sync"]
    assert recipe["body"] == [[SETUP_COMMAND]]
    assert recipe["dependencies"] == []
    assert _orca_config()["scripts"] == {"setup": recipe["body"][0][0]}


def test_orca_yaml_has_no_broker_port_wildcard_bind_or_secret() -> None:
    assert _forbidden_text(ORCA_YAML.read_text(encoding="utf-8")) == []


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
