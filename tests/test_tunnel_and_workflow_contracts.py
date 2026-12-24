"""Contract tests for the gateway tunnel template and the DBOS workflow config."""

import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
TUNNEL_TEMPLATE = REPO_ROOT / "configs/gateway/local.sota.banked-gateway-tunnel.plist.template"
DBOS_CONFIG = REPO_ROOT / "configs/workflows/dbos-config.yaml"
TUNNEL_KEYS = {
    "Label",
    "ProgramArguments",
    "RunAtLoad",
    "KeepAlive",
    "ThrottleInterval",
    "StandardOutPath",
    "StandardErrorPath",
}


def _check_tunnel(plist: dict[str, Any]) -> None:
    # launchd runs `Program` instead of the first program argument, so an extra key matters too.
    assert set(plist) == TUNNEL_KEYS
    # Every local user can write to /tmp and could create the log file there first.
    assert not plist["StandardErrorPath"].startswith("/tmp/")  # noqa: S108
    assert plist["StandardErrorPath"] == "REPLACE_WITH_ERROR_LOG_PATH"
    assert plist["StandardOutPath"] == "/dev/null"
    # A bool is an int in Python, so `<true/>` would count as 1.
    assert type(plist["ThrottleInterval"]) is int
    assert plist["ThrottleInterval"] > 0


def _check_dbos(config: dict[str, Any]) -> None:
    assert set(config) == {"name", "language", "system_database_url"}
    assert config["name"] == "sota-harness"
    assert config["language"] == "python"
    url = config["system_database_url"]
    assert url.startswith("sqlite:///")
    # A host or a login would be in the netloc. SQLite can also read options from the query.
    parts = urlsplit(url)
    assert parts.path.strip("/")
    assert (parts.netloc, parts.query, parts.fragment) == ("", "", "")


def test_tunnel_template_has_only_the_reviewed_keys_and_a_private_error_log() -> None:
    _check_tunnel(plistlib.loads(TUNNEL_TEMPLATE.read_bytes()))


@pytest.mark.parametrize(
    "change",
    [
        {"Program": "/bin/sh"},
        {"EnvironmentVariables": {"SSH_AUTH_SOCK": "/other/agent"}},
        {"StandardErrorPath": "/tmp/sota-banked-gateway-tunnel.err.log"},  # noqa: S108
        {"StandardErrorPath": "~/Library/Logs/sota-banked-gateway-tunnel.err.log"},
        {"StandardOutPath": "REPLACE_WITH_ERROR_LOG_PATH"},
        {"ThrottleInterval": 0},
        {"ThrottleInterval": True},
        {"ThrottleInterval": "10"},
    ],
)
def test_a_changed_tunnel_template_is_refused(change: dict[str, Any]) -> None:
    plist = plistlib.loads(TUNNEL_TEMPLATE.read_bytes())
    with pytest.raises(AssertionError):
        _check_tunnel(plist | change)


@pytest.mark.skipif(sys.platform != "darwin", reason="plutil exists only on macOS")
def test_tunnel_template_passes_plutil() -> None:
    res = subprocess.run(
        ["/usr/bin/plutil", "-lint", str(TUNNEL_TEMPLATE)], capture_output=True, text=True
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_dbos_config_uses_only_a_local_sqlite_database() -> None:
    _check_dbos(yaml.safe_load(DBOS_CONFIG.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    "change",
    [
        {"name": "other"},
        {"language": "typescript"},
        {"database_url": "sqlite:///app.sqlite"},
        {"system_database_url": "postgresql:///dbos"},
        {"system_database_url": "sqlite://db.example.com/dbos.sqlite"},
        {"system_database_url": "sqlite:///dbos.sqlite?uri=true"},
        {"system_database_url": "sqlite:///"},
    ],
)
def test_a_changed_dbos_config_is_refused(change: dict[str, Any]) -> None:
    config = yaml.safe_load(DBOS_CONFIG.read_text(encoding="utf-8"))
    with pytest.raises(AssertionError):
        _check_dbos(config | change)
