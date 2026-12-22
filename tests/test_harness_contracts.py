"""Lean contract tests for sota-harness pure-upstream invariants."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

LEGACY_PATTERN = re.compile(
    r"(?i)\b(?:opus[-_ ]?5[._-]5|sonnet[-_ ]?5[._-]5|fable[-_ ]?5[._-]2|"
    r"gemini[-_ ]?(?:2[._-]5|3[._-]8|4[-_ ]?argon)|gpt[-_ ]?6[._-]2|"
    r"mac-release-hygiene|mac-ci-sec|upstream-converger|"
    r"noesis-ci-medic|noesis-hygiene-sweep|native-agent-stack)\b"
)
FORBIDDEN_PORTS = {4001, 4002, 7496, 7497, 8796, 8798, 9223}
ALLOWED_HOSTS = {"127.0.0.1", "::1"}


def test_zero_non_test_python_files() -> None:
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=REPO_ROOT).decode()
    all_files = [p for p in tracked.split("\0") if p] if tracked else []
    if not all_files:
        all_files = [
            str(p.relative_to(REPO_ROOT))
            for p in REPO_ROOT.rglob("*.py")
            if ".venv" not in p.parts and ".git" not in p.parts
        ]
    non_test = [p for p in all_files if p.endswith(".py") and not p.startswith("tests/")]
    assert non_test == [], f"Unexpected non-test Python files: {non_test}"


def test_bounded_ten_madr_adrs() -> None:
    adrs = sorted((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))
    assert len(adrs) == 10, f"Expected exactly 10 ADRs, got {len(adrs)}"
    catalog = (REPO_ROOT / "docs" / "adrs" / "CATALOG.md").read_text(encoding="utf-8")
    for idx, adr in enumerate(adrs, start=1):
        assert adr.name.startswith(f"ADR-{idx:04d}-"), f"Misnumbered ADR: {adr.name}"
        text = adr.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"Missing YAML frontmatter in {adr.name}"
        assert adr.name in catalog, f"ADR missing from CATALOG.md: {adr.name}"


def test_configs_parse_and_stay_loopback_only() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["adr_count"] == 10
    assert manifest["mac_broker_ports"] == 0
    assert manifest["loopback_only_bind"] == "127.0.0.1"

    claude = json.loads(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8")
    )
    assert claude["model"] == "claude-opus-5-6"
    assert claude["fastMode"] is False
    assert "sandbox" not in claude
    deny = claude["permissions"]["deny"]
    assert not any(rule.startswith("Write(") for rule in deny)
    assert "Edit(//**/.env)" in deny

    codex = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    assert codex["model"] == "gpt-6.3-astra"
    assert codex["model_reasoning_effort"] == "high"
    assert codex["service_tier"] == "default"
    assert codex["features"]["fast_mode"] is False

    tomllib.loads(
        (REPO_ROOT / "configs" / "fnox" / "fnox.template.toml").read_text(encoding="utf-8")
    )
    fleet = tomllib.loads(
        (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    assert fleet["active_bot_cap"] == 13
    assert fleet["mac_broker_ports"] == 0

    gw = yaml.safe_load(
        (REPO_ROOT / "configs" / "gateway" / "agentgateway.yaml").read_text(encoding="utf-8")
    )
    for bind in gw["binds"]:
        assert bind["address"] in ALLOWED_HOSTS
        assert int(bind["port"]) not in FORBIDDEN_PORTS

    pf = yaml.safe_load(
        (REPO_ROOT / "configs" / "evals" / "promptfooconfig.yaml").read_text(encoding="utf-8")
    )
    assert pf["tests"]


def test_zero_legacy_references_in_active_surface() -> None:
    targets = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "AGENTS.md",
        REPO_ROOT / "CLAUDE.md",
        REPO_ROOT / "REVIEW.md",
        REPO_ROOT / "HANDOFF_BOOTSTRAP.md",
        REPO_ROOT / "UPSTREAM_MANIFEST.toml",
        REPO_ROOT / "mise.toml",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "zensical.toml",
        *sorted((REPO_ROOT / "docs").rglob("*.md")),
        *sorted((REPO_ROOT / "configs").rglob("*")),
    ]
    hits: list[str] = []
    for path in targets:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for match in LEGACY_PATTERN.finditer(text):
            hits.append(f"{path.relative_to(REPO_ROOT)}:{match.group(0)}")
    assert hits == [], f"Legacy references found in active surface: {hits}"


def test_zero_personal_home_literals() -> None:
    bad_home = "/Us" + "ers/"
    skip_dirs = {".git", ".venv", "site", ".pytest_cache", ".ruff_cache", ".hypothesis"}
    hits: list[str] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or any(part in skip_dirs for part in path.parts):
            continue
        if path.suffix in {".md", ".toml", ".yaml", ".yml", ".json", ".rego", ".py"}:
            if path.name == "test_harness_contracts.py":
                continue
            if bad_home in path.read_text(encoding="utf-8"):
                hits.append(str(path.relative_to(REPO_ROOT)))
    assert hits == [], f"Personal home path literal found: {hits}"


def test_opa_live_policy_allows_repo() -> None:
    opa = shutil.which("opa")
    if opa is None:
        return
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = sorted(
        {
            re.split(r"[<>=!~ ]", item, maxsplit=1)[0]
            for grp in pyproj.get("dependency-groups", {}).values()
            for item in grp
            if isinstance(item, str)
        }
    )
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    fm = manifest["frontier_models"]
    models = [
        v
        for v in fm.values()
        if isinstance(v, str) and not v.startswith("http") and v not in {"high", "default"}
    ]
    payload = {
        "non_test_py_files": [],
        "dependencies": deps,
        "bind_hosts": ["127.0.0.1"],
        "bound_ports": [11434, 20128],
        "adr_count": len(list((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))),
        "active_models": models,
    }
    res = subprocess.run(
        [
            opa,
            "eval",
            "--fail-defined",
            "--format",
            "raw",
            "-d",
            str(REPO_ROOT / "policy" / "sota_harness.rego"),
            "-I",
            "data.sota.harness.deny",
        ],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 1 or res.stdout.strip() == "[]", (
        f"OPA denied live repo: stdout={res.stdout} stderr={res.stderr}"
    )
    allow_res = subprocess.run(
        [
            opa,
            "eval",
            "--format",
            "raw",
            "-d",
            str(REPO_ROOT / "policy" / "sota_harness.rego"),
            "-I",
            "data.sota.harness.allow",
        ],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    assert allow_res.stdout.strip() == "true", f"OPA allow was {allow_res.stdout!r}"
