"""agentgateway itself checks both gateway configs. `just gateway-validate` runs only this file."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shlex
import shutil
import socket
import subprocess
import tempfile
import tomllib
from pathlib import Path

import httpx2
import pytest
import yaml
from tenacity import (
    Retrying,
    retry_if_exception_type,
    stop_after_attempt,
    stop_after_delay,
    wait_fixed,
)

from test_harness_contracts import _check_banked_gateway

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "UPSTREAM_MANIFEST.toml"
BASE, BANKED = (
    REPO_ROOT / "configs/gateway" / name
    for name in ("agentgateway.yaml", "agentgateway.banked.yaml")
)
# agentgateway sees only these, so a real key can't get into it.
KEYS = dict.fromkeys(
    ("SOTA_GATEWAY_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"),
    "placeholder",
)


def pinned_gateway(manifest: Path = MANIFEST) -> Path:
    """Return the path of agentgateway, but only if the manifest pins its SHA-256."""
    command = ["mise", "where", "github:agentgateway/agentgateway"]
    found = subprocess.run(command, cwd=REPO_ROOT, check=False, capture_output=True, text=True)
    assert found.returncode == 0, f"Run `mise install`: {found.stderr}"
    gateway = Path(found.stdout.strip()) / "agentgateway"
    with gateway.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    system = f"{platform.system()}-{platform.machine()}"
    key = {"Darwin-arm64": "darwin_arm64", "Linux-x86_64": "linux_amd64"}[system]
    pins = tomllib.loads(manifest.read_text(encoding="utf-8"))["layers"]["L5"]
    assert digest == pins["agentgateway_sha256"][key], f"{gateway} is not the pinned agentgateway"
    return gateway


def validate(config: Path, manifest: Path = MANIFEST) -> subprocess.CompletedProcess[str]:
    """Let agentgateway check a config."""
    gateway = pinned_gateway(manifest)
    # The gateway writes into some files that it may write to, so it gets a copy.
    with tempfile.TemporaryDirectory() as folder:
        command = [str(gateway), "--validate-only", "-f", shutil.copy(config, folder)]
        return subprocess.run(command, env=KEYS, check=False, capture_output=True, text=True)


def test_the_service_copies_the_checked_program() -> None:
    """mise names the folder of the program, so the service file must use the same names."""
    unit = REPO_ROOT / "configs/systemd/sota-agentgateway.service"
    installed = Path(*pinned_gateway().parts[-4:])
    source = f"ExecStartPre=/usr/bin/install -m 0500 %h/.local/share/mise/{installed} "
    assert source in unit.read_text(encoding="utf-8")


def test_agentgateway_accepts_the_base_config() -> None:
    res = validate(BASE)
    assert res.returncode == 0, res.stderr


def test_agentgateway_accepts_the_banked_config() -> None:
    res = validate(BANKED)
    assert res.returncode == 0, res.stderr


def test_banked_gateway_login_and_request_limit(tmp_path: Path) -> None:
    gateway = pinned_gateway()
    # Check every listener and route before starting even when this test runs alone.
    config = _check_banked_gateway(BANKED.read_text(encoding="utf-8"))
    copy = tmp_path / BANKED.name
    # Hold all three ports at once so the system gives us three different ones.
    with socket.socket() as api, socket.socket() as stats, socket.socket() as readiness:
        for listener in (api, stats, readiness):
            listener.bind(("127.0.0.1", 0))
        port = api.getsockname()[1]
        config["gateways"]["banked-api-loopback"]["port"] = port
        config["config"]["statsAddr"] = f"127.0.0.1:{stats.getsockname()[1]}"
        config["config"]["readinessAddr"] = f"127.0.0.1:{readiness.getsockname()[1]}"
        copy.write_text(json.dumps(config), encoding="utf-8")
        copy.chmod(0o400)

    process = subprocess.Popen([gateway, "-f", copy], env=KEYS)
    try:
        with httpx2.Client(
            base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=1
        ) as client:
            for attempt in Retrying(
                stop=stop_after_attempt(50) | stop_after_delay(5),
                wait=wait_fixed(0.1),
                retry=retry_if_exception_type(httpx2.HTTPError),
                reraise=True,
            ):
                assert process.poll() is None
                with attempt:
                    client.get("/healthz").raise_for_status()

            assert client.get("/v1/models").status_code == 401
            client.headers["Authorization"] = "Bearer placeholder"
            # GHSA-p599-486r-7964. CEL must see the header even with a non-UTF-8 value.
            for name in (b"x-api-key", b"x-goog-api-key", b"api-key", b"proxy-authorization"):
                headers = [(name, b"placeholder"), (name, b"\xff")]
                assert client.get("/v1/models", headers=headers).status_code == 403
            for _ in range(60):
                assert client.get("/v1/models").status_code == 200
            assert client.get("/v1/models").status_code == 429
            assert process.poll() is None
    finally:
        process.terminate()
        process.wait()


def test_agentgateway_refuses_a_misspelled_field(tmp_path: Path) -> None:
    config = yaml.safe_load(BASE.read_text(encoding="utf-8"))
    (gateway,) = config["gateways"].values()
    gateway["bindAdress"] = gateway.pop("bindAddress")
    # JSON is also YAML.
    (tmp_path / BASE.name).write_text(json.dumps(config), encoding="utf-8")
    res = validate(tmp_path / BASE.name)
    assert res.returncode != 0
    assert "unknown field `bindAdress`" in res.stderr


@pytest.fixture
def seen(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put stand-ins for `mise` and agentgateway in place. The second writes down its input."""
    seen = tmp_path / "seen"
    stubs = {
        "mise": f"echo {shlex.quote(str(tmp_path))}",
        "agentgateway": f'{{ printf "%s\\n" "$@"; cat "$3"; env; }} > {shlex.quote(str(seen))}',
    }
    for name, body in stubs.items():
        (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("OPENAI_API_KEY", "real")
    return seen


def pin(folder: Path, program: bytes) -> Path:
    """Write a manifest with the SHA-256 of `program` as the pinned one."""
    digest = hashlib.sha256(program).hexdigest()
    pins = f"darwin_arm64 = '{digest}'\nlinux_amd64 = '{digest}'\n"
    manifest = folder / "manifest.toml"
    manifest.write_text(f"[layers.L5.agentgateway_sha256]\n{pins}", encoding="utf-8")
    return manifest


def test_a_file_with_another_digest_never_runs(tmp_path: Path, seen: Path) -> None:
    with pytest.raises(AssertionError, match="is not the pinned agentgateway"):
        validate(BANKED, pin(tmp_path, b"another file"))
    assert not seen.exists(), "An agentgateway with another digest was run"


def test_agentgateway_gets_a_copy_and_only_placeholder_keys(tmp_path: Path, seen: Path) -> None:
    manifest = pin(tmp_path, (tmp_path / "agentgateway").read_bytes())
    assert validate(BANKED, manifest).returncode == 0
    *options, copy, rest = seen.read_text(encoding="utf-8").split("\n", 3)
    assert options == ["--validate-only", "-f"]
    assert not Path(copy).is_relative_to(REPO_ROOT)
    assert not Path(copy).parent.exists(), "The copy was left behind"
    config = BANKED.read_text(encoding="utf-8")
    assert rest.startswith(config)
    env = dict(line.split("=", 1) for line in rest.removeprefix(config).splitlines())
    # The shell of the stand-in adds its own variables.
    assert {
        name: value for name, value in env.items() if name not in {"PWD", "SHLVL", "_", "OLDPWD"}
    } == KEYS
