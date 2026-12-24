"""Contract tests for the container resource limits and the hardening of the gateway unit."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE = REPO_ROOT / "configs/observability/compose.yaml"
GATEWAY_UNIT = REPO_ROOT / "configs/systemd/sota-agentgateway.service"
UNIT_HARDENING = {"LimitCORE": ["0"], "NoNewPrivileges": ["yes"]}


def _limit_errors(service: dict[str, Any]) -> list[str]:
    """Return the limits that are missing or that Docker would read as no limit, such as 0 or -1."""
    memory, cpus, pids = (service.get(key) for key in ("mem_limit", "cpus", "pids_limit"))
    errors = []
    if not isinstance(memory, str) or not re.fullmatch(r"[1-9][0-9]*[mg]", memory):
        errors.append("mem_limit")
    # A bool is an int in Python, so `true` would count as 1.
    if isinstance(cpus, bool) or not isinstance(cpus, int | float) or cpus <= 0:
        errors.append("cpus")
    if isinstance(pids, bool) or not isinstance(pids, int) or pids <= 0:
        errors.append("pids_limit")
    return errors


def _unit_hardening(text: str) -> dict[str, list[str]]:
    """Return every value of the hardening directives in [Service], because the last one wins."""
    values: dict[str, list[str]] = {name: [] for name in UNIT_HARDENING}
    section = ""
    for line in text.splitlines():
        if line.startswith("["):
            section = line
        name, _, value = line.partition("=")
        if section == "[Service]" and name in values:
            values[name].append(value)
    return values


def test_every_container_has_resource_limits() -> None:
    services = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]
    assert services
    errors = {name: _limit_errors(service) for name, service in services.items()}
    assert not any(errors.values()), f"Missing or unlimited: {errors}"


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"mem_limit": None}, "mem_limit"),
        ({"mem_limit": "0"}, "mem_limit"),
        ({"mem_limit": "0g"}, "mem_limit"),
        ({"cpus": None}, "cpus"),
        ({"cpus": 0}, "cpus"),
        ({"cpus": True}, "cpus"),
        ({"pids_limit": None}, "pids_limit"),
        ({"pids_limit": 0}, "pids_limit"),
        ({"pids_limit": -1}, "pids_limit"),
    ],
)
def test_a_missing_or_unlimited_value_is_refused(change: dict[str, Any], error: str) -> None:
    limits = {"mem_limit": "1g", "cpus": 2, "pids_limit": 200}
    assert _limit_errors(limits) == []
    assert _limit_errors(limits | change) == [error]


def test_gateway_unit_has_no_core_dumps_and_no_new_privileges() -> None:
    assert _unit_hardening(GATEWAY_UNIT.read_text(encoding="utf-8")) == UNIT_HARDENING


@pytest.mark.parametrize(
    "text",
    [
        "[Service]\nLimitCORE=0\n",
        "[Service]\nLimitCORE=infinity\nNoNewPrivileges=yes\n",
        "[Service]\nLimitCORE=0\nNoNewPrivileges=yes\nNoNewPrivileges=no\n",
        "[Unit]\nLimitCORE=0\nNoNewPrivileges=yes\n[Service]\nType=simple\n",
    ],
)
def test_a_weaker_gateway_unit_is_refused(text: str) -> None:
    assert _unit_hardening(text) != UNIT_HARDENING
