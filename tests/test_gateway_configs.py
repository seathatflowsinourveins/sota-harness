"""agentgateway itself checks both gateway configs. `just gateway-validate` runs only this file.

Each case is a test with its own name, because the check of pytest's report looks only at names.
"""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "UPSTREAM_MANIFEST.toml"
BASE = REPO_ROOT / "configs/gateway/agentgateway.yaml"
BANKED = REPO_ROOT / "configs/gateway/agentgateway.banked.yaml"
WHERE = ["mise", "where", "github:agentgateway/agentgateway"]
# agentgateway sees only these, so a real key can't get into it.
KEYS = dict.fromkeys(
    ("SOTA_GATEWAY_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"),
    "placeholder",
)

# Each program that starts: its command, its environment, and the content of the file it gets.
type Programs = list[tuple[list[str], Any, bytes | None]]


def validate(config: Path) -> subprocess.CompletedProcess[str]:
    """Let agentgateway check a config. It only runs if the manifest pins its SHA-256."""
    found = subprocess.run(WHERE, cwd=REPO_ROOT, check=False, capture_output=True, text=True)
    assert found.returncode == 0, f"Run `mise install`: {found.stderr}"
    gateway = Path(found.stdout.strip()) / "agentgateway"
    with gateway.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    system = f"{platform.system()}-{platform.machine()}"
    key = {"Darwin-arm64": "darwin_arm64", "Linux-x86_64": "linux_amd64"}[system]
    pins = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["layers"]["L5"]
    assert digest == pins["agentgateway_sha256"][key], f"{gateway} is not the pinned agentgateway"
    # The gateway writes into some files that it may write to, so it gets a copy.
    with tempfile.TemporaryDirectory() as folder:
        command = [str(gateway), "--validate-only", "-f", shutil.copy(config, folder)]
        return subprocess.run(command, env=KEYS, check=False, capture_output=True, text=True)


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> Programs:
    programs: Programs = []

    class Popen(subprocess.Popen):
        def __init__(self, args: list[str], **options: Any) -> None:
            file = Path(args[-1])
            programs.append(
                (args, options.get("env"), file.read_bytes() if file.is_file() else None)
            )
            super().__init__(args, **options)

    monkeypatch.setattr(subprocess, "Popen", Popen)
    return programs


def test_agentgateway_accepts_the_base_config() -> None:
    res = validate(BASE)
    assert res.returncode == 0, res.stderr


def test_agentgateway_accepts_the_banked_config() -> None:
    res = validate(BANKED)
    assert res.returncode == 0, res.stderr


def test_agentgateway_refuses_a_misspelled_field(tmp_path: Path) -> None:
    config = yaml.safe_load(BASE.read_text(encoding="utf-8"))
    (gateway,) = config["gateways"].values()
    gateway["bindAdress"] = gateway.pop("bindAddress")
    # JSON is also YAML.
    (tmp_path / BASE.name).write_text(json.dumps(config), encoding="utf-8")
    res = validate(tmp_path / BASE.name)
    assert res.returncode != 0
    assert "unknown field `bindAdress`" in res.stderr


def test_agentgateway_gets_a_copy_and_only_placeholder_keys(
    monkeypatch: pytest.MonkeyPatch, started: Programs
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "real")
    validate(BANKED)
    (where, _, _), (command, env, config) = started
    assert where == WHERE
    folder = subprocess.check_output(WHERE, cwd=REPO_ROOT, text=True).strip()
    copy = command[-1]
    assert command == [str(Path(folder) / "agentgateway"), "--validate-only", "-f", copy]
    assert config == BANKED.read_bytes()
    assert env == KEYS
    assert not Path(copy).resolve().is_relative_to(REPO_ROOT)
    assert not Path(copy).parent.exists(), "The copy was left behind"


def test_a_file_with_another_digest_never_runs(
    monkeypatch: pytest.MonkeyPatch, started: Programs, tmp_path: Path
) -> None:
    # `echo` takes the place of `mise where`, so the folder with another file is found.
    monkeypatch.setitem(globals(), "WHERE", ["echo", str(tmp_path)])
    (tmp_path / "agentgateway").write_bytes(b"another file")
    with pytest.raises(AssertionError, match="is not the pinned agentgateway"):
        validate(BANKED)
    assert started == [(["echo", str(tmp_path)], None, None)]
