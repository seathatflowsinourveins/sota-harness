"""agentgateway itself checks both gateway configs. `just gateway-validate` runs only this file."""

from __future__ import annotations

import hashlib
import platform
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
# agentgateway sees only these, so a real key can't get into it.
KEYS = dict.fromkeys(
    ("SOTA_GATEWAY_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"),
    "placeholder",
)


def pinned_agentgateway(folder: Path) -> Path:
    """Return the agentgateway in this folder if the manifest pins its SHA-256 for this system."""
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    system = f"{platform.system()}-{platform.machine()}"
    key = {"Darwin-arm64": "darwin_arm64", "Linux-x86_64": "linux_amd64"}[system]
    with (folder / "agentgateway").open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    pin = manifest["layers"]["L5"]["agentgateway_sha256"][key]
    assert digest == pin, f"The agentgateway in {folder} is not the pinned one"
    return folder / "agentgateway"


@pytest.fixture(scope="module")
def agentgateway() -> Path:
    command = ["mise", "where", "github:agentgateway/agentgateway"]
    res = subprocess.run(command, cwd=REPO_ROOT, check=False, capture_output=True, text=True)
    assert res.returncode == 0, f"Run `mise install`: {res.stderr}"
    return pinned_agentgateway(Path(res.stdout.strip()))


def validate(agentgateway: Path, config: Path) -> subprocess.CompletedProcess[str]:
    command = [agentgateway, "--validate-only", "-f", config]
    return subprocess.run(command, env=KEYS, check=False, capture_output=True, text=True)


@pytest.mark.parametrize("name", ["agentgateway.yaml", "agentgateway.banked.yaml"])
def test_agentgateway_accepts_the_config(agentgateway: Path, tmp_path: Path, name: str) -> None:
    # The gateway writes into some files that it may write to, so it gets a copy.
    config = tmp_path / name
    shutil.copy(REPO_ROOT / "configs/gateway" / name, config)
    res = validate(agentgateway, config)
    assert res.returncode == 0, res.stderr
    assert config.read_bytes() == (REPO_ROOT / "configs/gateway" / name).read_bytes()


def test_agentgateway_refuses_a_wrong_field(agentgateway: Path, tmp_path: Path) -> None:
    config = tmp_path / "agentgateway.yaml"
    text = (REPO_ROOT / "configs/gateway/agentgateway.yaml").read_text(encoding="utf-8")
    config.write_text(text.replace("bindAddress:", "bindAdress:"), encoding="utf-8")
    assert "bindAdress" in config.read_text(encoding="utf-8")
    assert validate(agentgateway, config).returncode != 0


def test_another_binary_is_refused(tmp_path: Path) -> None:
    (tmp_path / "agentgateway").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="is not the pinned one"):
        pinned_agentgateway(tmp_path)
