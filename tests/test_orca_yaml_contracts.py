"""Contract tests for `orca.yaml`, the worktree setup config that Orca reads."""

from __future__ import annotations

import json
import os
import stat
import subprocess

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _real_just

ORCA_YAML = REPO_ROOT / "orca.yaml"
SETUP_COMMAND = "uv sync --locked --all-groups --no-progress"
EXPECTED_ORCA_YAML = f"""\
scripts:
  setup: {SETUP_COMMAND}
setupAgentStartupPolicy: wait-for-setup
"""


def test_orca_yaml_is_plain_canonical_file() -> None:
    st = os.lstat(ORCA_YAML)
    assert stat.S_ISREG(st.st_mode), "orca.yaml must be a regular file"
    assert st.st_mode & 0o111 == 0, "orca.yaml must not be executable"

    with os.fdopen(os.open(ORCA_YAML, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        raw = file.read()
    assert not raw.startswith(b"#!"), "orca.yaml must not have a shebang"
    text = raw.decode("utf-8")
    assert text == EXPECTED_ORCA_YAML
    assert _loads_yaml_strict(text, "orca.yaml") == {
        "scripts": {"setup": "uv sync --locked --all-groups --no-progress"},
        "setupAgentStartupPolicy": "wait-for-setup",
    }


def test_orca_yaml_matches_just_sync() -> None:
    justfile = str(REPO_ROOT / "justfile")
    result = subprocess.run(
        [_real_just(), "--justfile", justfile, "--dump", "--dump-format", "json"],
        cwd=REPO_ROOT,
        env=_clean_just_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    recipes = json.loads(result.stdout)["recipes"]
    assert recipes["sync"]["body"] == [[SETUP_COMMAND]]
    assert recipes["sync"]["dependencies"] == []
    assert recipes["sync"]["parameters"] == []
    assert recipes["sync"]["shebang"] is False
    assert recipes["sync-all"]["body"] == [[SETUP_COMMAND]]
