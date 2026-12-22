"""Lean contract tests for sota-harness pure-upstream invariants."""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
import plistlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import textwrap
import threading
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import pytest
import yaml
import yaml.resolver
from packaging.requirements import Requirement

REPO_ROOT = Path(__file__).resolve().parent.parent

ANTHROPIC_MODELS = {"claude-opus-5-6", "claude-sonnet-5-6"}
OPENAI_MODELS = {"gpt-6.3-astra"}
GOOGLE_MODELS = {"gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen"}
RUNTIME_MODELS = {
    "claude-code": ANTHROPIC_MODELS,
    "codex": OPENAI_MODELS,
    "antigravity": GOOGLE_MODELS,
}
CHAT_FRONTIER_MODELS = ANTHROPIC_MODELS | OPENAI_MODELS | GOOGLE_MODELS
EMBEDDING_MODELS = {"embeddinggemma-2:740m"}
FORBIDDEN_PORTS = {4001, 4002, 7496, 7497, 8796, 8798, 9223}
ALLOWED_HOSTS = {"127.0.0.1", "::1"}
BANNED_SCRIPT_EXTENSIONS = {
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
}
EXPECTED_CLAUDE_AGENT_PATHS = {
    ".claude/agents/sota-architect.md",
    ".claude/agents/adversarial-verifier.md",
    ".claude/agents/upstream-researcher.md",
}
EXPECTED_CLAUDE_AGENT_TOOLS = {
    "sota-architect": (["Read", "Grep", "Glob", "Bash", "Edit", "Write"], set()),
    "adversarial-verifier": (
        ["Read", "Grep", "Glob"],
        {"Edit", "Write", "NotebookEdit", "Bash"},
    ),
    "upstream-researcher": (
        ["Read", "Grep", "Glob", "WebSearch", "WebFetch"],
        {"Edit", "Write", "NotebookEdit", "Bash"},
    ),
}
REQUIRED_SECRET_DENY_RULES = {
    "Read(.env)",
    "Read(.env.*)",
    "Read(.env*)",
    "Read(**/.env)",
    "Read(**/.env.*)",
    "Read(**/.env*)",
    "Read(//**/.env)",
    "Read(//**/.env.*)",
    "Read(//**/.env*)",
    "Read(**/age.txt)",
    "Read(//**/age.txt)",
    "Read(**/live-age.txt)",
    "Read(//**/live-age.txt)",
    "Read(~/.ssh/id_*)",
    "Edit(.env)",
    "Edit(.env.*)",
    "Edit(.env*)",
    "Edit(**/.env)",
    "Edit(**/.env.*)",
    "Edit(**/.env*)",
    "Edit(//**/.env)",
    "Edit(//**/.env.*)",
    "Edit(//**/.env*)",
    "Edit(**/age.txt)",
    "Edit(//**/age.txt)",
    "Edit(**/live-age.txt)",
    "Edit(//**/live-age.txt)",
    "Edit(~/.ssh/id_*)",
}
EXPECTED_MCP_CONFIG = {
    "codebase-memory-mcp": {
        "type": "stdio",
        "command": "codebase-memory-mcp",
        "args": [],
    },
    "xerj": {
        "type": "stdio",
        "command": "xerj",
        "args": ["mcp", "--no-autostart", "--disable-feedback"],
        "env": {"XERJ_URL": "http://127.0.0.1:9200"},
    },
}
EXPECTED_CLAUDE_SETTINGS_KEYS = {
    "model",
    "fastMode",
    "effortLevel",
    "fallbackModel",
    "availableModels",
    "env",
    "permissions",
}
EXPECTED_CLAUDE_ENV_KEYS = {
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
}
EXPECTED_CLAUDE_AGENT_FRONTMATTER_KEYS = {
    "sota-architect": {"name", "description", "model", "effort", "tools"},
    "adversarial-verifier": {"name", "description", "model", "effort", "tools", "disallowedTools"},
    "upstream-researcher": {"name", "description", "model", "effort", "tools", "disallowedTools"},
}
EXPECTED_CLAUDE_AGENT_EFFORT = {
    "sota-architect": "xhigh",
    "adversarial-verifier": "xhigh",
    "upstream-researcher": "high",
}
EXPECTED_CODEX_PROFILES = {
    "fast": "low",
    "standard": "medium",
    "deep": "high",
    "adversarial": "xhigh",
}
BASE_GATEWAY = "configs/gateway/agentgateway.yaml"
BANKED_GATEWAY = "configs/gateway/agentgateway.banked.yaml"
GATEWAY_TUNNEL_TEMPLATE = "configs/gateway/local.sota.banked-gateway-tunnel.plist.template"
BANKED_EVAL = "configs/evals/promptfooconfig.banked.yaml"
GATEWAY_UNIT = "configs/systemd/sota-agentgateway.service"
OFFLINE_EVAL = "configs/evals/promptfooconfig.yaml"
ENV_REFERENCE_RE = re.compile(r"^\$[A-Z][A-Z0-9_]*$")
# agentgateway expands $ references in the raw text, comments included, before it parses the YAML.
GATEWAY_KEY_LINE_RE = re.compile(r'^ +(?:- key|apiKey): "\$[A-Z][A-Z0-9_]*"$')
GATEWAY_DATABASE_LINE = '    url: "sqlite://$STATE_DIRECTORY/budgets.db"'
EXPECTED_EFFORT_TASKS = {
    "low": "routine hygiene and checks",
    "medium": "straightforward edits and PRs",
    "high": "complex engineering and standard blind reviews",
    "xhigh": "deep architecture, security, concurrency, and high-stakes blind reviews",
}
EXPECTED_BASE_GATEWAY = {
    "config": {
        "enableIpv6": False,
        "adminAddr": "off",
        "statsAddr": "127.0.0.1:15020",
        "readinessAddr": "127.0.0.1:15021",
    },
    "gateways": {
        "banked-api-loopback": {"port": 20128, "bindAddress": "127.0.0.1", "protocol": "HTTP"}
    },
    "routes": [
        {
            "name": "health",
            "gateways": ["banked-api-loopback"],
            "matches": [{"path": {"exact": "/healthz"}}],
            "policies": {"directResponse": {"status": 200, "body": "ok"}},
        },
        {
            "name": "ollama-embeddings",
            "gateways": ["banked-api-loopback"],
            "matches": [{"path": {"pathPrefix": "/v1/embeddings"}}],
            "policies": {
                "requestHeaderModifier": {
                    "remove": ["authorization", "x-api-key", "x-goog-api-key"]
                }
            },
            "backends": [{"host": "127.0.0.1:11434"}],
        },
    ],
}
EXPECTED_BANKED_GATEWAY_CONFIG = {
    **EXPECTED_BASE_GATEWAY["config"],
    "database": {"url": "sqlite://$STATE_DIRECTORY/budgets.db"},
    "logging": {"database": {"enabled": False}},
}
BANKED_PROVIDER_MODELS = {
    "openai": ["gpt-6.3-astra"],
    "anthropic": ["claude-opus-5-6", "claude-sonnet-5-6"],
    "gemini": ["gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen"],
}
EXPECTED_BANKED_LLM = {
    "gateways": ["banked-api-loopback"],
    "policies": {
        "apiKey": {
            "mode": "strict",
            "keys": [
                {
                    "key": f"$GATEWAY_{provider.upper()}_API_KEY",
                    "metadata": {"name": f"{provider}-client"},
                    "allowedModels": [f"{provider}/{model}" for model in models],
                    "budgets": [
                        {
                            "name": f"{provider}-daily-tokens",
                            "limit": {"unit": "Tokens", "amount": 200000},
                            "window": {"rolling": "24h"},
                            "onBudgetExceeded": "Block",
                        }
                    ],
                }
                for provider, models in BANKED_PROVIDER_MODELS.items()
            ],
        },
        "authorization": {
            "rules": [
                {
                    "allow": 'request.method == "POST" && request.path in '
                    '["/v1/chat/completions", "/v1/messages", "/v1/responses"]'
                },
                {"allow": 'request.method == "GET" && request.path == "/v1/models"'},
                {"require": 'apiKey.key.unredacted().trim() != ""'},
                {
                    "require": '!["x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"]'
                    ".exists(name, name in request.headers)"
                },
                {"require": "default(llmRequest.background, false) == false"},
                {"require": "default(llmRequest.stream, false) == false"},
            ]
        },
    },
    "models": [
        {
            "name": f"{provider}/{model}",
            "provider": provider,
            "params": {"apiKey": f"${provider.upper()}_API_KEY"},
            "transformation": {"model": f'llmRequest.model.stripPrefix("{provider}/")'},
        }
        for provider, models in BANKED_PROVIDER_MODELS.items()
        for model in models
    ],
}
EVAL_BANKED_BODY = [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    'case "$1" in',
    "  openai/*) key=GATEWAY_OPENAI_API_KEY ;;",
    "  anthropic/*) key=GATEWAY_ANTHROPIC_API_KEY ;;",
    "  gemini/*) key=GATEWAY_GEMINI_API_KEY ;;",
    "esac",
    'exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    'BANKED_EVAL_MODEL="$1" BANKED_EVAL_KEY_NAME="$key" DOTENV_PATH=/dev/null '
    "NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true "
    'fnox --no-defaults --profile banked_api exec --only "$key" -- '
    f"promptfoo eval --config {BANKED_EVAL} --no-write --no-cache --no-share",
]
EVAL_BANKED_FIXED_ENV = {
    "DOTENV_PATH": "/dev/null",
    "NO_PROXY": "127.0.0.1",
    "no_proxy": "127.0.0.1",
    "PROMPTFOO_DISABLE_TELEMETRY": "true",
}
GATEWAY_CLIENT_KEYS = [f"GATEWAY_{provider.upper()}_API_KEY" for provider in BANKED_PROVIDER_MODELS]
GATEWAY_PROVIDER_KEYS = [f"{provider.upper()}_API_KEY" for provider in BANKED_PROVIDER_MODELS]
SYNTHETIC_KEYS = {
    name: f"synthetic-{number}"
    for number, name in enumerate(GATEWAY_CLIENT_KEYS + GATEWAY_PROVIDER_KEYS)
}
HOSTILE_EVAL_ENV = {
    "OPENAI_API_KEY": "placeholder",
    "ANTHROPIC_API_KEY": "placeholder",
    "GEMINI_API_KEY": "placeholder",
    "GOOGLE_API_KEY": "placeholder",
    "GOOGLE_GENERATIVE_AI_API_KEY": "placeholder",
    "PALM_API_KEY": "placeholder",
    "HTTP_PROXY": "http://proxy.invalid:8080",
    "HTTPS_PROXY": "http://proxy.invalid:8080",
    "ALL_PROXY": "socks5://proxy.invalid:1080",
    "http_proxy": "http://proxy.invalid:8080",
    "UNEXPECTED_SECRET": "leaked",
}
VALIDATE_RUNTIME_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "STATE_DIRECTORY": "/nonexistent",
    # Two equal client keys would count as one, so the placeholders differ.
    **{name: f"placeholder-{number}" for number, name in enumerate(GATEWAY_CLIENT_KEYS, 1)},
    "OPENAI_API_KEY": "placeholder",
    "ANTHROPIC_API_KEY": "placeholder",
    "GEMINI_API_KEY": "placeholder",
}
# A /bin/sh stub may set these for itself; `env -i` passes none of them.
SHELL_OWN_NAMES = {"PWD", "OLDPWD", "SHLVL", "_"}
EXPECTED_AGENTGATEWAY_SHA256 = {
    "darwin_arm64": "90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945",
    "linux_amd64": "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191",
}
EXPECTED_FLEET_BOT_COUNTS = {
    "target_ecosystem_front_door_bots": 1,
    "air_gapped_personal_bots": 1,
    "transition_freeze_active_bot_cap": 13,
}
# ADR-0010 custody values, pinned here so that editing both manifests together still fails.
CANONICAL_TRADING_REPO = "seathatflowsinourveins/noesis"
CANONICAL_FREEZE_UNTIL_UTC = "2026-12-22T21:00:00Z"
CANONICAL_FREEZE_LIFT_SIGNAL = "comment on seathatflowsinourveins/noesis#622"
EXPECTED_FLEET_KEYS = {
    "schema_version",
    "topology",
    "target_ecosystem_front_door_bots",
    "air_gapped_personal_bots",
    "transition_freeze_active_bot_cap",
    "ephemeral_worktree_lifecycle",
    "cold_start_opposite_family_review",
    "deterministic_sensor_gate",
    "mac_broker_ports",
    "lanes",
    "lead",
    "review_plane",
    "pools",
    "local_embeddings",
}
EXPECTED_FLEET_TABLE_KEYS = {
    "lanes": {"harness_l0_l10", "trading_l11", "air_gapped_personal"},
    "lead": {"name", "role", "host", "runtime", "model", "effort"},
    "review_plane": {
        "author_reviewer_rule",
        "same_family_waiver_permitted",
        "cold_start_required",
        "max_fix_rounds",
        "pass_threshold",
    },
    "pools": {"mac", "wsl"},
    "local_embeddings": {"runtime", "endpoint", "model", "local_chat_models"},
}
EXPECTED_FLEET_POOL_KEYS = {
    "mac": {"host", "worker_mode", "primary_models"},
    "wsl": {
        "host",
        "lead",
        "worker_mode",
        "primary_models",
        "trading_repo_isolation",
        "freeze_until_utc",
        "freeze_lift_signal",
    },
}
WORKTREE_RULE = (
    "only if it is clean and all its commits are merged or pushed. "
    "Count only commits reachable from a merged PR's final head or a branch or "
    "PR head still on the remote. Keep worktrees with uncommitted or unpushed work "
    "(including ignored results, excluding caches, virtual environments and build output) "
    "and flag them for owner review before removal."
)
REQUIRED_SOUL_BASE_REFS = (
    "AGENTS.md",
    "REVIEW.md",
    "UPSTREAM_MANIFEST.toml",
    "ORCA_FLEET_MANIFEST.toml",
    "just check",
    "MAC_BROKER_PORTS=0",
    "author_family != reviewer_family",
    "Execute each task in its own isolated ephemeral worktree. "
    f"Remove it on merge or close (`destroy_on_merge_or_close`) {WORKTREE_RULE}",
)
LEGACY_NEGATIVE_FIXTURE_FILES = {
    "policy/sota_harness.rego",
    "policy/sota_harness_test.rego",
    "rules/zero_legacy_and_self_invention.yml",
    "tests/test_harness_contracts.py",
}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MISE_LOCK_PLATFORMS = ("linux-x64", "macos-arm64")
FRONTMATTER_RE = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)
REQUIRED_MADR_SECTIONS = (
    "## Context and Problem Statement",
    "## Considered Options",
    "## Decision Outcome",
    "## Consequences",
    "## Primary-Source Evidence",
)
EVIDENCE_HEADING_RE = re.compile(r"^## Primary-Source Evidence[ \t]*$", re.MULTILINE)
ATX_HEADING_RE = re.compile(r"^ {0,3}#{1,6}\s", re.MULTILINE)
# Fences and comments share one alternation so whichever opens first wins; unclosed ones run to EOF.
HIDDEN_MARKDOWN_RE = re.compile(
    r"^ {0,3}(?P<ticks>`{3,})[^`\n]*(?:\n.*?(?:^ {0,3}(?P=ticks)`*[ \t]*$|\Z)|\Z)"
    r"|^ {0,3}(?P<tildes>~{3,})[^\n]*(?:\n.*?(?:^ {0,3}(?P=tildes)~*[ \t]*$|\Z)|\Z)"
    r"|<!--.*?(?:-->|\Z)",
    re.DOTALL | re.MULTILINE,
)
# Readers never see a link reference definition, so all are dropped and citations must be inline.
# One may sit in a list item or quote, and may wrap its destination or title onto the next line.
# Text after the destination that is not a single title makes the line visible prose instead.
LINK_TITLE = r"(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|\((?:\\.|[^()\\\n])*\))"
WRAPPED_LINE = r"[ \t]*\n[ \t]*(?:>[ \t]*)*"
REFERENCE_DEFINITION_RE = re.compile(
    r"^[ \t]*(?:(?:[-*+>]|[0-9]{1,9}[.)])[ \t]*)*\[[^\]]+\]:"
    rf"(?:{WRAPPED_LINE}|[ \t]*)(?:<[^<>\n]*>|[^\s<]\S*)"
    rf"(?:(?:{WRAPPED_LINE}|[ \t]+){LINK_TITLE})?[ \t]*$",
    re.MULTILINE,
)
# The whole authority must be a DNS name (alphabetic-initial TLD) plus an optional ASCII port. It
# must then end at a path, query, fragment, whitespace, EOF, or closing delimiter with no userinfo.
EVIDENCE_CITATION_RE = re.compile(
    r"https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
    r"[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9](?::[0-9]{1,5})?"
    r"(?=[/?#]|[.,;:!]*(?:\s|\Z|[)\]>\"'`|*](?![^\s/?#]*@)))",
    re.ASCII,
)
IPV6_HP_RE = re.compile(r"^\[([^\]]+)\]:(\d+)$")
IPV4_HP_RE = re.compile(r"^([^:]+):(\d+)$")


def _git_tracked_entries() -> list[tuple[str, str, str]]:
    """Return (mode, oid, path) for each index entry. Symlinks and unmerged entries fail."""
    out = subprocess.check_output(["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT).decode("utf-8")
    entries: list[tuple[str, str, str]] = []
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, rel = entry.split("\t", 1)
        mode, oid, stage = meta.split(" ")
        if mode == "120000":
            pytest.fail(f"Tracked symlink forbidden: {rel}", pytrace=False)
        if stage != "0":
            pytest.fail(f"Unmerged git index entry: {rel}", pytrace=False)
        entries.append((mode, oid, rel))
    return entries


def _git_tracked_files() -> list[str]:
    return [rel for _, _, rel in _git_tracked_entries()]


def _has_shebang(oid: str, path: Path) -> bool:
    """Check the git blob and, when it exists, the working-tree file."""
    if subprocess.check_output(["git", "cat-file", "blob", oid], cwd=REPO_ROOT)[:2] == b"#!":
        return True
    if not path.is_file():
        return False
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        return handle.read(2) == b"#!"


def _non_test_script_files() -> list[str]:
    scripts: list[str] = []
    for mode, oid, rel in _git_tracked_entries():
        if rel.startswith("tests/"):
            continue
        path = REPO_ROOT / rel
        assert not path.is_symlink() and path.resolve() == path, (
            f"Tracked file replaced by a symlink: {rel}"
        )
        if (
            mode == "100755"
            or rel.lower().endswith(tuple(BANNED_SCRIPT_EXTENSIONS))
            or _has_shebang(oid, path)
        ):
            scripts.append(rel)
    return scripts


def _split_host_port(addr: str) -> tuple[str, int]:
    match = IPV6_HP_RE.match(addr) or IPV4_HP_RE.match(addr)
    if match is None:
        raise ValueError(f"Invalid host:port address: {addr!r}")
    return match.group(1), int(match.group(2))


def _extract_evidence_section(text: str) -> str:
    """Return the visible evidence section, or an empty string when it is missing."""
    visible = HIDDEN_MARKDOWN_RE.sub(" ", text)
    heading = EVIDENCE_HEADING_RE.search(visible)
    if heading is None:
        return ""
    body = visible[heading.end() :]
    following = ATX_HEADING_RE.search(body)
    section = body[: following.start()] if following else body
    return REFERENCE_DEFINITION_RE.sub(" ", section)


def _is_claude_agent_path(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    return rel.endswith(".md") and any(
        parts[i : i + 2] == (".claude", "agents") for i in range(len(parts) - 1)
    )


class _StrictSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: _StrictSafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[object, object]:
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"Duplicate YAML mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _loads_json_strict(text: str, label: str) -> object:
    def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON mapping key {key!r} in {label}")
            obj[key] = value
        return obj

    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def _loads_yaml_strict(text: str, label: str) -> object:
    try:
        return yaml.load(text, Loader=_StrictSafeLoader)  # noqa: S506
    except ValueError as exc:
        raise ValueError(f"{exc} in {label}") from exc


def _load_yaml_mapping(rel: str) -> dict[Any, Any]:
    loaded = _loads_yaml_strict((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)
    assert isinstance(loaded, dict), f"{rel} must be a YAML mapping"
    return loaded


def _gateway_hosts_and_ports(rel: str) -> tuple[set[str], set[int]]:
    gw = _load_yaml_mapping(rel)
    assert gw.get("binds") is None, f"Legacy binds[] omits bindAddress in {rel}; use gateways[]"
    # An exact key set also rejects a runtime copy that carries a generated config.session.key.
    expected = (
        EXPECTED_BANKED_GATEWAY_CONFIG if rel == BANKED_GATEWAY else EXPECTED_BASE_GATEWAY["config"]
    )
    assert set(gw["config"]) == set(expected), rel
    assert gw["config"]["enableIpv6"] is False, rel
    assert gw["gateways"], f"gateways must be non-empty in {rel}"
    # Only the admin port may be off, and it must be. The others need a host and a port.
    assert gw["config"]["adminAddr"] == "off", rel
    addresses = [gw["config"][key] for key in ("statsAddr", "readinessAddr")]
    addresses += [b["host"] for route in gw["routes"] for b in route.get("backends", [])]
    pairs = [_split_host_port(address) for address in addresses]
    pairs += [(g["bindAddress"], int(g["port"])) for g in gw["gateways"].values()]
    return {host for host, _ in pairs}, {port for _, port in pairs}


def _banked_gateway_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _load_yaml_mapping(BANKED_GATEWAY)["llm"]["models"]:
        provider, _, model = entry["name"].partition("/")
        assert "*" not in entry["name"], f"Wildcard model route: {entry['name']!r}"
        assert provider == entry["provider"], f"Provider mismatch: {entry['name']!r}"
        pairs.append((provider, model))
    return pairs


def _run_just_with_stubs(
    recipe: str,
    stub_dir: Path,
    stubs: dict[str, str],
    env: dict[str, str],
    *args: str,
    root: Path = REPO_ROOT,
) -> subprocess.CompletedProcess[str]:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    for name, body in stubs.items():
        (stub_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (stub_dir / name).chmod(0o755)
    path = f"{stub_dir}{os.pathsep}{os.environ['PATH']}"
    # Host shell profiles (e.g., BASH_ENV on WSL) must not shadow tmp_path stubs.
    merged_env = {**os.environ, **env, "PATH": path}
    merged_env.pop("BASH_ENV", None)
    merged_env.pop("ENV", None)
    return subprocess.run(
        [just, "--justfile", str(root / "justfile"), "--working-directory", str(root)]
        + [recipe, *args],
        cwd=REPO_ROOT,
        env=merged_env,
        text=True,
        capture_output=True,
        check=False,
    )


def _validate_claude_settings(cfg: object, label: str) -> None:
    if not isinstance(cfg, dict):
        pytest.fail(f"{label} must be a JSON object", pytrace=False)
    if set(cfg.keys()) != EXPECTED_CLAUDE_SETTINGS_KEYS:
        pytest.fail(
            f"Unexpected top-level keys in {label}: {sorted(cfg.keys())}",
            pytrace=False,
        )
    model_val = cfg["model"]
    if not isinstance(model_val, str) or model_val not in ANTHROPIC_MODELS:
        pytest.fail(f"Disallowed value for 'model' in {label}", pytrace=False)
    if cfg["fastMode"] is not False:
        pytest.fail(f"fastMode must be false in {label}", pytrace=False)
    if cfg["effortLevel"] != "high":
        pytest.fail(f"effortLevel must be 'high' in {label}", pytrace=False)
    for field in ("fallbackModel", "availableModels"):
        vals = cfg[field]
        if (
            not isinstance(vals, list)
            or not vals
            or not all(isinstance(v, str) and v in ANTHROPIC_MODELS for v in vals)
        ):
            pytest.fail(f"Invalid or disallowed entries in {field!r} for {label}", pytrace=False)
    env = cfg["env"]
    if not isinstance(env, dict):
        pytest.fail(f"env must be an object in {label}", pytrace=False)
    if set(env.keys()) != EXPECTED_CLAUDE_ENV_KEYS:
        pytest.fail(
            f"Unexpected or missing env keys in {label}: {sorted(env.keys())!r}",
            pytrace=False,
        )
    for k, v in env.items():
        if not isinstance(v, str) or v not in ANTHROPIC_MODELS:
            pytest.fail(f"Disallowed env value for key {k!r} in {label}", pytrace=False)
    perms = cfg["permissions"]
    if not isinstance(perms, dict):
        pytest.fail(f"permissions must be an object in {label}", pytrace=False)
    if set(perms.keys()) != {"deny"}:
        pytest.fail(
            f"Unexpected permissions keys in {label}: {sorted(perms.keys())!r}",
            pytrace=False,
        )
    deny = perms["deny"]
    if not isinstance(deny, list) or not deny or not all(isinstance(r, str) and r for r in deny):
        pytest.fail(
            f"permissions.deny must be a non-empty list of strings in {label}", pytrace=False
        )
    if any(rule.startswith("Write(") for rule in deny):
        pytest.fail(f"Forbidden Write() rule in permissions.deny for {label}", pytrace=False)
    if not (set(deny) >= REQUIRED_SECRET_DENY_RULES):
        missing = sorted(REQUIRED_SECRET_DENY_RULES - set(deny))
        pytest.fail(f"Missing required secret deny rules in {label}: {missing}", pytrace=False)


def test_strict_loaders_reject_duplicate_keys() -> None:
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict('{"model": "gpt-6.3-astra", "model": "claude-opus-5-6"}', "test.json")
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict(
            '{"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "a", "CLAUDE_CODE_SUBAGENT_MODEL": "b"}}',
            "test-env.json",
        )
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict('{"mcpServers": {"xerj": {}, "xerj": {}}}', "test.mcp.json")
    with pytest.raises(ValueError, match="Duplicate YAML mapping key"):
        _loads_yaml_strict("model: gpt-6.3-astra\nmodel: claude-opus-5-6\n", "test.md")
    with pytest.raises(ValueError, match="Duplicate YAML mapping key"):
        _loads_yaml_strict("tools: [Read]\ntools: [Bash]\n", "test-tools.md")


def test_is_claude_agent_path_handles_newlines_and_nesting() -> None:
    assert _is_claude_agent_path(".claude/agents/a\nb.md")
    assert _is_claude_agent_path("pkg/.claude/agents/sub/x.md")
    assert not _is_claude_agent_path(".claude/agents/readme.txt")
    assert not _is_claude_agent_path("docs/agents/foo.md")


def test_split_host_port_supports_ipv4_and_ipv6() -> None:
    assert _split_host_port("127.0.0.1:15020") == ("127.0.0.1", 15020)
    assert _split_host_port("[::1]:15020") == ("::1", 15020)


def test_zero_non_test_scripts() -> None:
    scripts = _non_test_script_files()
    assert scripts == [], f"Unexpected non-test script files: {scripts}"


def test_script_detector_flags_every_banned_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path.resolve()
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", repo)
    (repo / "tests").mkdir()
    scripts = {"blob-shebang": "#!/bin/sh\n", "executable": "x\n", "UPPER.PY": "x\n"}
    clean = {"clean.txt": "x\n#!/bin/sh\n", "worktree-shebang": "x\n", "tests/t.sh": "#!/bin/sh\n"}
    for rel, text in (scripts | clean).items():
        (repo / rel).write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "update-index", "--chmod=+x", "executable"], cwd=repo, check=True)
    assert sorted(_non_test_script_files()) == sorted(scripts)
    (repo / "blob-shebang").write_text("x\n", encoding="utf-8")
    (repo / "worktree-shebang").write_text("#!/bin/sh\n", encoding="utf-8")
    assert sorted(_non_test_script_files()) == sorted([*scripts, "worktree-shebang"])


def test_governance_docs_enforce_evidence_and_script_ban() -> None:
    extensions = ".py, .sh, .bash, .zsh, .js, .mjs, .cjs, .ts, .rb, .pl"
    assert set(extensions.split(", ")) == BANNED_SCRIPT_EXTENSIONS
    script_ban = (extensions, "#!", "100755", "wrappers", "outside tests/")
    evidence = ("primary source", "createdAt/published_at", "SPDX license", "falsification table")
    for rel in ("AGENTS.md", "REVIEW.md", "HANDOFF_BOOTSTRAP.md", "configs/fleet/SOUL_BASE.md"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        text = text.replace("`", "").replace("rimary-source", "rimary source").lower()
        for phrase in (*script_ban, *evidence):
            assert phrase.lower() in text, f"Missing {phrase!r} in {rel}"


def test_bounded_ten_madr_adrs() -> None:
    adrs = sorted((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))
    assert len(adrs) == 10, f"Expected exactly 10 ADRs, got {len(adrs)}"
    catalog = (REPO_ROOT / "docs" / "adrs" / "CATALOG.md").read_text(encoding="utf-8")
    for idx, adr in enumerate(adrs, start=1):
        assert adr.name.startswith(f"ADR-{idx:04d}-"), f"Misnumbered ADR: {adr.name}"
        text = adr.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"Missing YAML frontmatter in {adr.name}"
        assert "\nstatus: accepted\n" in text, f"Missing accepted status in {adr.name}"
        assert "\ndate: " in text, f"Missing date frontmatter in {adr.name}"
        assert "\nlayer: " in text, f"Missing layer frontmatter in {adr.name}"
        for section in REQUIRED_MADR_SECTIONS:
            assert section in text, f"Missing MADR 4.0 section {section!r} in {adr.name}"
        assert EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), (
            f"Missing visible https:// upstream citation in {adr.name}"
        )
        assert adr.name in catalog, f"ADR missing from CATALOG.md: {adr.name}"


def test_evidence_section_citation_helper_rejects_false_positives() -> None:
    heading = "# ADR\n\n## Primary-Source Evidence"
    link = "https://github.com/jdx/mise"
    accepted = {
        "valid citation": f"{heading}\n\n| [mise]({link}) | MIT |\n",
        "trailing whitespace on heading": f"{heading} \t\n\n{link}\n",
        "citation after a closed fence": f"{heading}\n\n```sh\n# note\n```\n\n{link}\n",
        "citation after a closed comment": f"{heading}\n\n<!-- note -->\n{link}\n",
        "numeric port": f"{heading}\n\nhttps://example.org:8443/x\n",
        "citation at end of file": f"{heading}\n\nhttps://example.org",
        "visible link after a definition": f"{heading}\n\n[unused]: {link}\n[mise]({link})\n",
        "visible link before a definition": f"{heading}\n\n[mise]({link})\n\n[unused]: {link}\n",
        "bold link without a path": f"{heading}\n\n**[x](https://example.org)** is pinned.\n",
        "compact table cell": f"{heading}\n\n|[x](https://example.org)|MIT|\n",
        "italic bare link": f"{heading}\n\n*https://example.org*\n",
        "bold bare link": f"{heading}\n\n**https://example.org**\n",
        "prose after a label": f"{heading}\n\n[Source]: see [mise](https://example.org/docs)\n",
    }
    for ending in (")", ".", ",", ";", "]", ").", "],"):
        accepted[f"host followed by {ending!r}"] = f"{heading}\n\nhttps://example.org{ending}\n"
    rejected = {
        "missing section": f"# ADR\n\n## Consequences\n\n{link}\n",
        "bare scheme": f"{heading}\n\nhttps://\n",
        "hostname without a dot": f"{heading}\n\nhttps://localhost/x\n",
        "only in a comment": f"{heading}\n\n<!--\n{link}\n-->\n",
        "only in an unclosed comment": f"{heading}\n\n<!-- {link}\n",
        "only in a backtick fence": f"{heading}\n\n```text\n{link}\n```\n",
        "only in a tilde fence": f"{heading}\n\n~~~\n{link}\n~~~\n",
        "only in an unclosed fence": f"{heading}\n\n```\n{link}\n",
        "section only in a fence": f"# ADR\n\n```\n## Primary-Source Evidence\n{link}\n```\n",
        "under an adjacent h1": f"{heading}\n# Other\n{link}\n",
        "under an adjacent h2": f"{heading}\n## Other\n{link}\n",
        "under an adjacent h3": f"{heading}\n### Other\n{link}\n",
        "inside an adjacent heading": f"{heading}\n### {link}\n",
        "under an indented heading": f"{heading}\n   ## Other\n{link}\n",
        "backtick fence with a mixed closer": f"{heading}\n\n```\n```~\n{link}\n```\n",
        "tilde fence with a mixed closer": f"{heading}\n\n~~~\n~~~`\n{link}\n~~~\n",
        "only in a definition": f"{heading}\n\n[unused]: https://example.org/docs\n",
        "only in an indented definition": f"{heading}\n\n   [unused]: <{link}>\n",
        "only in a list item definition": f"{heading}\n\n- [unused]: {link}\n1. [other]: {link}\n",
        "only in a quoted definition": f"{heading}\n\n> [unused]: {link}\n",
        "definition with a wrapped destination": f"{heading}\n\n[unused]:\n  {link}\n",
        "wrapped destination and title": f'{heading}\n\n[unused]:\n  {link} "Docs"\n',
        "wrapped quoted definition": f"{heading}\n\n> [unused]:\n>   https://example.org/docs\n",
        "wrapped trailing space": f"{heading}\n\n[unused]:\n  https://example.org/docs   \n",
        "definition with a title": f'{heading}\n\n[unused]: {link} "Docs"  \n',
        "definition with a wrapped title": f'{heading}\n\n[unused]: /docs\n  "See {link}"\n',
    }
    for authority in (
        "127.0.0.1",
        "999.999.999.999",
        "example.org@localhost",
        "example.org:443@localhost",
        "example.org_bad",
        "example.org:bad",
        "example.org:80bad",
        "example.org.123",
        "example.org*info@127.0.0.1",
        "example.org(foo)@localhost",
        "example.org)@localhost",
        "example.org:\uff11\uff12\uff13",
        "example.org:123456",
    ):
        rejected[f"authority {authority}"] = f"{heading}\n\nhttps://{authority}\n"
        rejected[f"authority {authority} with path"] = f"{heading}\n\nhttps://{authority}/x\n"
    for label, text in accepted.items():
        assert EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), label
    for label, text in rejected.items():
        assert not EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), label


def test_configs_parse_and_stay_loopback_only() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["adr_count"] == 10
    assert type(manifest["mac_broker_ports"]) is int and manifest["mac_broker_ports"] == 0
    assert manifest["loopback_only_bind"] == "127.0.0.1"
    fm = manifest["frontier_models"]
    assert fm["anthropic_primary"] in ANTHROPIC_MODELS
    assert fm["anthropic_companion"] in ANTHROPIC_MODELS
    assert fm["openai_primary"] in OPENAI_MODELS
    assert fm["google_primary"] in GOOGLE_MODELS
    assert fm["google_long_horizon"] in GOOGLE_MODELS
    assert fm["google_fast"] in GOOGLE_MODELS
    assert fm["local_embedding_only"] in EMBEDDING_MODELS

    claude = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    _validate_claude_settings(claude, "configs/claude/settings.template.json")

    codex = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    assert codex["model"] in OPENAI_MODELS
    assert codex["agents"]["default_subagent_model"] in OPENAI_MODELS
    assert codex["model_reasoning_effort"] == "high"
    assert codex["service_tier"] == "default"
    assert codex["features"]["fast_mode"] is False

    tomllib.loads(
        (REPO_ROOT / "configs" / "fnox" / "fnox.template.toml").read_text(encoding="utf-8")
    )
    fleet_text = (REPO_ROOT / "configs/fleet/ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    assert (
        "# Remove only clean worktrees with all commits merged or pushed. "
        "Keep and flag others for owner review."
    ) in fleet_text.splitlines()
    fleet = tomllib.loads(fleet_text)
    l2 = manifest["layers"]["L2"]
    l10_l11 = manifest["layers"]["L10_L11"]
    assert fleet.keys() == EXPECTED_FLEET_KEYS
    for table, expected_keys in EXPECTED_FLEET_TABLE_KEYS.items():
        assert fleet[table].keys() == expected_keys, f"Unexpected keys in [{table}]"
    for pool_name, expected_keys in EXPECTED_FLEET_POOL_KEYS.items():
        pool_keys = fleet["pools"][pool_name].keys()
        assert pool_keys == expected_keys, f"Unexpected keys in [pools.{pool_name}]"
    assert fleet["schema_version"] == "2.0.0"
    assert "active_bot_cap" not in fleet
    assert "fleet_active_bots" not in l2
    assert fleet["topology"] == "stateless_ephemeral_workers"
    assert l2["fleet_topology"] == fleet["topology"]
    # bool is an int subclass and True == 1, so counts are checked by exact type as well as value.
    for key, expected in EXPECTED_FLEET_BOT_COUNTS.items():
        assert type(fleet[key]) is int and fleet[key] == expected, f"Fleet drift: {key}"
        assert type(l2[key]) is int and l2[key] == fleet[key], f"[layers.L2] drift: {key}"
    assert fleet["ephemeral_worktree_lifecycle"] == "destroy_on_merge_or_close"
    assert fleet["cold_start_opposite_family_review"] is True
    assert fleet["deterministic_sensor_gate"] == "just check"
    assert type(fleet["mac_broker_ports"]) is int and fleet["mac_broker_ports"] == 0

    lanes = fleet["lanes"]
    assert lanes["harness_l0_l10"] == "seathatflowsinourveins/sota-harness"
    assert lanes["harness_l0_l10"] == f"{manifest['owner']}/sota-harness"
    assert lanes["trading_l11"] == CANONICAL_TRADING_REPO
    assert lanes["air_gapped_personal"] == "noesis-atelier"

    lead = fleet["lead"]
    assert lead["name"] == "MASTER"
    assert lead["role"] == "thin_stateless_front_door_dispatcher"
    assert lead["host"] == "wsl"
    assert lead["runtime"] == "claude-code"
    assert lead["runtime"] in RUNTIME_MODELS
    assert lead["model"] == "claude-opus-5-6"
    assert lead["model"] in RUNTIME_MODELS[lead["runtime"]]
    assert lead["effort"] == "xhigh"

    review = fleet["review_plane"]
    assert review["author_reviewer_rule"] == "author_family != reviewer_family"
    assert review["same_family_waiver_permitted"] is False
    assert review["cold_start_required"] is True
    assert type(review["max_fix_rounds"]) is int and review["max_fix_rounds"] == 2
    assert review["pass_threshold"] == "P0=0 AND P1=0"  # noqa: S105

    for pool_name in ("mac", "wsl"):
        pool = fleet["pools"][pool_name]
        assert pool["worker_mode"] == "ephemeral_worktree"
        assert isinstance(pool["primary_models"], list) and pool["primary_models"]
        for model in pool["primary_models"]:
            assert model in CHAT_FRONTIER_MODELS
    wsl = fleet["pools"]["wsl"]
    assert fleet["pools"]["mac"]["host"] == "darwin-arm64"
    assert wsl["host"] == "linux-x86_64"
    assert wsl["lead"] == "MASTER"
    assert l10_l11["trading_repo"] == CANONICAL_TRADING_REPO
    assert wsl["trading_repo_isolation"] == CANONICAL_TRADING_REPO
    for custody in (l10_l11, wsl):
        assert custody["freeze_until_utc"] == CANONICAL_FREEZE_UNTIL_UTC
        assert custody["freeze_lift_signal"] == CANONICAL_FREEZE_LIFT_SIGNAL

    embeddings = fleet["local_embeddings"]
    assert embeddings["runtime"] == "ollama"
    assert embeddings["model"] == "embeddinggemma-2:740m"
    assert embeddings["local_chat_models"] is False
    assert embeddings["endpoint"] == "http://127.0.0.1:11434"

    soul = (REPO_ROOT / "configs" / "fleet" / "SOUL_BASE.md").read_text(encoding="utf-8")
    for ref in REQUIRED_SOUL_BASE_REFS:
        assert ref in soul, f"Missing {ref!r} in configs/fleet/SOUL_BASE.md"
    adr = REPO_ROOT / "docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md"
    assert f"Destroy the worktree on merge or close {WORKTREE_RULE}" in adr.read_text(
        encoding="utf-8"
    )

    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        hosts, ports = _gateway_hosts_and_ports(rel)
        assert hosts <= ALLOWED_HOSTS, f"Non-loopback host in {rel}: {sorted(hosts)}"
        assert not ports & FORBIDDEN_PORTS, f"Forbidden port in {rel}: {sorted(ports)}"

    assert _load_yaml_mapping(OFFLINE_EVAL)["providers"] == [{"id": "echo"}]
    for rel in (OFFLINE_EVAL, BANKED_EVAL):
        # `targets`, `defaultTest`, and model-graded assertions would call models unchecked here.
        pf = _load_yaml_mapping(rel)
        assert set(pf) == {"description", "providers", "prompts", "tests"}, rel
        assert pf["tests"], f"{rel} must define tests"
        for case in pf["tests"]:
            assert set(case) == {"vars", "assert"}, rel
            assert case["assert"], f"{rel} must define assertions"
            for assertion in case["assert"]:
                assert set(assertion) == {"type", "value"}, rel
                assert assertion["type"] in {"contains", "not-contains"}, rel


def test_zero_personal_home_literals_tracked_only() -> None:
    bad_homes = ("/Us" + "ers/", "/ho" + "me/")
    hits: list[str] = []
    for rel in _git_tracked_files():
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for bad_home in bad_homes:
            if bad_home in text:
                hits.append(f"{rel}:{bad_home}")
    assert hits == [], f"Personal home path literal found: {hits}"


def test_project_claude_settings_and_agents() -> None:
    template = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    project = _loads_json_strict(
        (REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"),
        ".claude/settings.json",
    )
    _validate_claude_settings(project, ".claude/settings.json")
    if project != template:
        if isinstance(project, dict) and isinstance(template, dict):
            diff_keys = sorted(
                k for k in set(project) | set(template) if project.get(k) != template.get(k)
            )
            pytest.fail(
                f".claude/settings.json diverges from template on keys: {diff_keys}",
                pytrace=False,
            )
        pytest.fail(
            ".claude/settings.json diverges from configs/claude/settings.template.json",
            pytrace=False,
        )

    tracked_agents = {p for p in _git_tracked_files() if _is_claude_agent_path(p)}
    assert tracked_agents == EXPECTED_CLAUDE_AGENT_PATHS, (
        f"Unexpected tracked Claude agents: {sorted(tracked_agents)}"
    )
    for rel in sorted(tracked_agents):
        agent_path = REPO_ROOT / rel
        text = agent_path.read_text(encoding="utf-8")
        match = FRONTMATTER_RE.match(text)
        assert match is not None, f"Invalid YAML frontmatter in {rel}"
        meta = _loads_yaml_strict(match.group(1), rel)
        body = match.group(2)
        assert isinstance(meta, dict), f"Frontmatter must be a mapping in {rel}"
        assert set(meta.keys()) == EXPECTED_CLAUDE_AGENT_FRONTMATTER_KEYS[agent_path.stem], (
            f"Unexpected frontmatter keys in {rel}: {sorted(meta.keys())}"
        )
        assert meta.get("name") == agent_path.stem
        assert isinstance(meta.get("description"), str) and meta["description"].strip()
        assert meta.get("model") == "claude-opus-5-6"
        assert meta.get("effort") == EXPECTED_CLAUDE_AGENT_EFFORT[agent_path.stem], rel
        expected_tools, expected_disallowed = EXPECTED_CLAUDE_AGENT_TOOLS[agent_path.stem]
        assert meta.get("tools") == expected_tools, f"Unexpected tools in {rel}"
        disallowed = meta.get("disallowedTools", [])
        assert isinstance(disallowed, list) and all(isinstance(t, str) for t in disallowed)
        assert sorted(disallowed) == sorted(expected_disallowed), (
            f"Unexpected disallowedTools in {rel}"
        )
        for ref in ("AGENTS.md", "REVIEW.md", "UPSTREAM_MANIFEST.toml"):
            assert ref in body, f"Missing {ref} reference in {rel}"


def test_project_mcp_json_strict_stdio_allowlist() -> None:
    raw = _loads_json_strict(
        (REPO_ROOT / ".mcp.json").read_text(encoding="utf-8"),
        ".mcp.json",
    )
    assert isinstance(raw, dict)
    assert set(raw.keys()) == {"mcpServers"}
    servers = raw["mcpServers"]
    assert isinstance(servers, dict)
    assert len(servers) <= 3
    assert set(servers.keys()) == set(EXPECTED_MCP_CONFIG.keys())
    assert servers == EXPECTED_MCP_CONFIG
    xerj_url = urlparse(servers["xerj"]["env"]["XERJ_URL"])
    assert xerj_url.scheme == "http"
    assert xerj_url.hostname in ALLOWED_HOSTS
    assert xerj_url.port == 9200
    assert xerj_url.port not in FORBIDDEN_PORTS


def test_task_matched_effort_routing() -> None:
    codex_dir = REPO_ROOT / "configs" / "codex"
    template = tomllib.loads((codex_dir / "config.template.toml").read_text(encoding="utf-8"))
    # A [profiles.<name>] table would make Codex refuse `-p <name>`.
    assert set(template) == {
        "model",
        "model_reasoning_effort",
        "service_tier",
        "features",
        "goals",
        "agents",
    }
    tracked = {p for p in _git_tracked_files() if p.startswith("configs/codex/")}
    expected = {f"configs/codex/{name}.config.toml" for name in EXPECTED_CODEX_PROFILES}
    assert tracked == expected | {"configs/codex/config.template.toml"}
    for name, effort in EXPECTED_CODEX_PROFILES.items():
        profile = tomllib.loads((codex_dir / f"{name}.config.toml").read_text(encoding="utf-8"))
        assert profile == {
            "model": "gpt-6.3-astra",
            "model_reasoning_effort": effort,
            "service_tier": "default",
        }, f"Unexpected Codex profile {name!r}"
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    routing = manifest["effort_routing"]
    assert set(routing) == {"default", "tasks", "claude_agents", "codex_profiles"}
    assert routing["default"] == "high"
    assert routing["tasks"] == EXPECTED_EFFORT_TASKS
    assert routing["claude_agents"] == EXPECTED_CLAUDE_AGENT_EFFORT
    assert routing["codex_profiles"] == EXPECTED_CODEX_PROFILES

    fm = manifest["frontier_models"]
    assert template["model"] == fm["openai_primary"]
    assert template["agents"]["default_subagent_model"] == fm["openai_primary"]
    assert template["model_reasoning_effort"] == fm["openai_reasoning_effort"]
    assert template["service_tier"] == fm["openai_service_tier"] == "default"
    assert template["features"]["fast_mode"] is False
    assert fm["openai_fast_mode"] is False
    assert routing["default"] == fm["openai_reasoning_effort"]
    claude = json.loads((REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert claude["effortLevel"] == routing["default"]


def _check_banked_gateway(text: str) -> None:
    """Fail unless `text` is a banked gateway config with exactly the expected content."""
    for number, line in enumerate(text.splitlines(), 1):
        if (
            "$" in line
            and not GATEWAY_KEY_LINE_RE.fullmatch(line)
            and line != GATEWAY_DATABASE_LINE
        ):
            pytest.fail(f"Unexpected $ reference in {BANKED_GATEWAY}:{number}", pytrace=False)
    expected = {
        **EXPECTED_BASE_GATEWAY,
        "config": EXPECTED_BANKED_GATEWAY_CONFIG,
        "llm": EXPECTED_BANKED_LLM,
    }
    # Unlike `==` on Python values, JSON text tells `false` from `0` and `200000` from `200000.0`.
    found = _loads_yaml_strict(text, BANKED_GATEWAY)
    if json.dumps(found, sort_keys=True) != json.dumps(expected, sort_keys=True):
        pytest.fail(f"Unexpected structure in {BANKED_GATEWAY}", pytrace=False)


def test_banked_gateway_and_eval_contract() -> None:
    for folder, expected in (
        ("configs/gateway/", {BASE_GATEWAY, BANKED_GATEWAY, GATEWAY_TUNNEL_TEMPLATE}),
        ("configs/evals/", {OFFLINE_EVAL, BANKED_EVAL}),
    ):
        tracked = {p for p in _git_tracked_files() if p.startswith(folder)}
        assert tracked == expected, f"Unexpected tracked files: {sorted(tracked ^ expected)}"
    base_text, banked_text = (
        (REPO_ROOT / rel).read_text(encoding="utf-8") for rel in (BASE_GATEWAY, BANKED_GATEWAY)
    )
    assert "$" not in base_text, f"Unexpected $ reference in {BASE_GATEWAY}"
    if _load_yaml_mapping(BASE_GATEWAY) != EXPECTED_BASE_GATEWAY:
        pytest.fail(f"Unexpected structure in {BASE_GATEWAY}", pytrace=False)
    _check_banked_gateway(banked_text)
    banked = _load_yaml_mapping(BANKED_GATEWAY)
    client_auth = banked["llm"]["policies"]["apiKey"]
    assert client_auth["mode"] == "strict", "Only strict mode rejects requests without a key"
    keys = [entry["key"] for entry in client_auth["keys"]]
    keys += [entry["params"]["apiKey"] for entry in banked["llm"]["models"]]
    for key in keys:
        if not isinstance(key, str) or not ENV_REFERENCE_RE.fullmatch(key):
            pytest.fail(f"Keys must be $ENV_VAR references in {BANKED_GATEWAY}", pytrace=False)
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["layers"]["L5"]["gateway_admin_addr"] == banked["config"]["adminAddr"] == "off"
    addresses = [banked["config"][key] for key in ("statsAddr", "readinessAddr")]
    assert manifest["layers"]["L5"]["gateway_stats_readiness_addrs"] == addresses
    assert manifest["layers"]["L5"]["gateway_bind"] == "127.0.0.1:20128"
    digest = hashlib.sha256((REPO_ROOT / BANKED_GATEWAY).read_bytes()).hexdigest()
    assert manifest["layers"]["L5"]["gateway_banked_config_sha256"] == digest

    fm = manifest["frontier_models"]
    approved = {
        ("openai", fm["openai_primary"]),
        ("anthropic", fm["anthropic_primary"]),
        ("anthropic", fm["anthropic_companion"]),
        ("gemini", fm["google_primary"]),
        ("gemini", fm["google_long_horizon"]),
        ("gemini", fm["google_fast"]),
    }
    routed = _banked_gateway_pairs()
    assert len(routed) == len(approved)
    assert set(routed) == approved
    # The model has no default: `just eval-banked` takes it from the command line.
    assert _load_yaml_mapping(BANKED_EVAL)["providers"] == [
        {
            "id": "openai:chat:{{env.BANKED_EVAL_MODEL}}",
            "config": {
                "apiBaseUrl": "http://127.0.0.1:20128/v1",
                "apiKeyEnvar": "{{env.BANKED_EVAL_KEY_NAME}}",
            },
        }
    ]


def test_gateway_tunnel_plist_template_forwards_data_port_only() -> None:
    plist = plistlib.loads((REPO_ROOT / GATEWAY_TUNNEL_TEMPLATE).read_bytes())
    assert plist["Label"] == "local.sota.banked-gateway-tunnel"
    assert plist["RunAtLoad"] is True
    assert plist["KeepAlive"] is True
    expected_args = [
        "/usr/bin/ssh",
        "-F",
        "none",
        "-N",
        "-T",
        "-p",
        "REPLACE_WITH_PORT",
        "-o",
        'IdentityFile="REPLACE_WITH_IDENTITY_FILE"',
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        'UserKnownHostsFile="REPLACE_WITH_KNOWN_HOSTS"',
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "GatewayPorts=no",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-L",
        "127.0.0.1:20128:127.0.0.1:20128",
        "REPLACE_WITH_USER@REPLACE_WITH_HOST",
    ]
    assert plist["ProgramArguments"] == expected_args


def test_install_hooks(tmp_path: Path) -> None:
    stub = 'echo "$*" >> "$HOME/calls"'
    res = _run_just_with_stubs("install-hooks", tmp_path, {"prek": stub}, {"HOME": str(tmp_path)})
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "calls").read_text().splitlines() == ["install"]


@pytest.mark.parametrize("kind", ["link", "dangling", "dir", "config", "hardlink", "home", "slash"])
def test_sync_preflight(tmp_path: Path, kind: str) -> None:
    dest = tmp_path / "profiles"
    dest.mkdir()
    config, last = dest / "config.toml", dest / "adversarial.config.toml"
    target = tmp_path / "target"
    target.write_text("original")
    if kind == "config":
        config.symlink_to(last)
    elif kind in {"home", "slash"}:
        (tmp_path / "alias").symlink_to(dest)
    elif kind == "dir":
        last.mkdir()
    elif kind == "hardlink":
        config.write_text("unchanged")
        last.hardlink_to(config)
    else:
        last.symlink_to(target if kind == "link" else dest / "missing")
    before = set(dest.iterdir())
    folder = str(tmp_path / "alias" if kind in {"home", "slash"} else dest)
    env = {"HOME": str(tmp_path), "CODEX_HOME": folder + ("/" if kind == "slash" else "")}
    res = _run_just_with_stubs("sync-codex-profiles", tmp_path, {}, env)
    assert res.returncode != 0
    assert "Refusing" in res.stderr or "Unsafe profile" in res.stderr
    assert target.read_text() == "original"
    assert set(dest.iterdir()) == before
    assert last.is_symlink() == (kind in {"link", "dangling"})


CHARTER_LINKS = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")


def _frontier_models() -> dict[str, Any]:
    text = (REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)["frontier_models"]


def _banked_config_pin() -> str:
    text = (REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)["layers"]["L5"]["gateway_banked_config_sha256"]


def _doctor_host(home: Path) -> dict[str, str]:
    """Create valid charter links in `home` and return stubs for the commands `just doctor` runs."""
    (home / ".agents").mkdir()
    (home / ".agents/CHARTER.md").write_text("charter")
    for link in CHARTER_LINKS:
        (home / link).parent.mkdir(exist_ok=True)
        (home / link).symlink_to(home / ".agents/CHARTER.md")
    pins = _frontier_models()
    digest = pins["local_embedding_digests"]["740m-q8_0"]
    tags = {"models": [{"name": pins["local_embedding_only"], "digest": digest}]}
    (home / "tags").write_text(json.dumps(tags))
    (home / "pins").write_text(json.dumps(pins))
    gateway = "echo gateway-called"
    gateway_digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    query = "-o=json .frontier_models UPSTREAM_MANIFEST.toml"
    curl = f"-q -fsS --noproxy * --max-time 5 {pins['local_embedding_endpoint']}/api/tags"
    return {
        "agentgateway": gateway,
        "prek": 'echo "prek-called $*"',
        "yq": f'case "$*" in "{query}") cat "$HOME/pins" ;; '
        f"*agentgateway_sha256*) echo {gateway_digest} ;; "
        f"*gateway_banked_config_sha256*) echo {_banked_config_pin()} ;; *) exit 9 ;; esac",
        "curl": f'[ "$*" = \'{curl}\' ] && cat "$HOME/tags"',
    }


@pytest.mark.parametrize(
    "case",
    list(EXPECTED_CODEX_PROFILES)
    + ["good", "codex", "claude", "link", "absent", "missing", "allow", "ask", "deny"]
    + ["sandbox", "bad", "multi"],
)
def test_host_doctor(tmp_path: Path, case: str) -> None:
    env = {"HOME": str(tmp_path), "CODEX_HOME": ""}
    dest = tmp_path / (".codex" if case in {"good", "claude"} else "other")
    claude = tmp_path / (".claude" if case in {"good", "codex"} else "settings")
    profile = dest / "fast.config.toml"
    if dest.name == "other":
        env["CODEX_HOME"] = str(dest)
        dest.mkdir()
        profile.write_text("old")
        (dest / "config.toml").write_text("keep")
    res = _run_just_with_stubs("sync-codex-profiles", tmp_path, {}, env)
    assert res.returncode == 0, res.stderr
    if env["CODEX_HOME"]:
        assert (dest / "config.toml").read_text() == "keep"
    for name in EXPECTED_CODEX_PROFILES:
        path = dest / f"{name}.config.toml"
        assert path.read_bytes() == (REPO_ROOT / "configs/codex" / path.name).read_bytes()
        assert path.stat().st_mode & 0o777 == 0o600

    marker = "fake-marker"
    cfg = json.loads((REPO_ROOT / "configs/claude/settings.template.json").read_text())
    cfg["env"]["SAMPLE"] = marker
    rules = cfg["permissions"]
    rules["deny"].append("Read(extra)")
    if case in EXPECTED_CODEX_PROFILES:
        (dest / f"{case}.config.toml").write_text("drift")
    elif case == "absent":
        profile.unlink()
    elif case == "link":
        profile.rename(tmp_path / "same")
        profile.symlink_to(tmp_path / "same")
    elif case == "missing":
        rules["deny"].pop(0)
    elif case in {"allow", "ask", "deny"}:
        rules.setdefault(case, []).append("Write(example)")
    elif case == "sandbox":
        cfg["sandbox"] = None
    elif case == "bad":
        rules["deny"] = marker
    env["CLAUDE_CONFIG_DIR"] = str(claude) if claude.name == "settings" else ""
    stubs = _doctor_host(tmp_path)
    claude.mkdir(exist_ok=True)
    (claude / "settings.json").write_text(json.dumps(cfg) * (2 if case == "multi" else 1))
    res = _run_just_with_stubs("doctor", tmp_path, stubs, env)
    assert marker not in res.stdout + res.stderr
    assert res.stdout.count("gateway-called") == 2
    assert "prek-called validate-config .pre-commit-config.yaml" in res.stdout
    if case in {"good", "codex", "claude"}:
        assert res.returncode == 0, res.stderr
        summary = r"comparison.*security.*Skipped hook.*claude.*codex.*effort.*teams.*ports.*races"
        assert re.search(summary, res.stdout.splitlines()[-1])
    elif case in {*EXPECTED_CODEX_PROFILES, "link", "absent"}:
        reason = {"link": "a link", "absent": "missing"}.get(case, "different")
        assert res.returncode and f"CODEX_HOME {dest}/" in res.stderr
        assert f"is {reason}" in res.stderr and "Orca" in res.stderr
    else:
        reason = "Write" if case in {"allow", "ask", "deny"} else case
        assert res.returncode and f"CLAUDE_CONFIG_DIR {claude}/settings.json" in res.stderr
        assert f"— {reason}" in res.stderr and "Write(example)" not in res.stderr


def _run_doctor_with_good_configs(
    home: Path, stubs: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    env = {"HOME": str(home), "CODEX_HOME": "", "CLAUDE_CONFIG_DIR": ""}
    for name in EXPECTED_CODEX_PROFILES:
        shutil.copy(REPO_ROOT / f"configs/codex/{name}.config.toml", home / ".codex")
    shutil.copy(REPO_ROOT / "configs/claude/settings.template.json", home / ".claude/settings.json")
    return _run_just_with_stubs("doctor", home, stubs, env)


@pytest.mark.parametrize(
    ("link", "kind"),
    [(link, "elsewhere") for link in CHARTER_LINKS]
    + [(CHARTER_LINKS[0], kind) for kind in ("absent", "hardlink", "dangling", "directory")],
)
def test_host_doctor_charter_links(tmp_path: Path, link: str, kind: str) -> None:
    stubs = _doctor_host(tmp_path)
    charter, path = tmp_path / ".agents/CHARTER.md", tmp_path / link
    (charter if kind in {"dangling", "directory"} else path).unlink()
    if kind == "hardlink":
        path.hardlink_to(charter)
    elif kind == "directory":
        charter.mkdir()
    elif kind == "elsewhere":
        (tmp_path / "other").write_text("charter")
        path.symlink_to(tmp_path / "other")
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert res.returncode != 0
    assert f"{path} is not a link to an existing file {charter}" in res.stderr


@pytest.mark.parametrize(
    ("models", "ok"),
    [
        ({"embeddinggemma-2:740m": "740m-q8_0", "embeddinggemma-2:740m-q8_0": "740m-q8_0"}, True),
        ({"embeddinggemma-2:740m": "740m-mxfp8"}, True),
        ({"embeddinggemma-2:740m-q8_0": "740m-q8_0"}, False),
        ({"embeddinggemma-2:740m": "740m-q8_0", "chat:1b": "0" * 64}, False),
        ({"embeddinggemma-2:740m": "0" * 64}, False),
        ({"embeddinggemma-2:740m": None}, False),
        ({}, False),
        (None, False),
    ],
)
def test_host_doctor_ollama_has_only_pinned_models(
    tmp_path: Path, models: dict[str, str | None] | None, ok: bool
) -> None:
    stubs = _doctor_host(tmp_path)
    if models is None:
        # Ollama did not answer: the text is valid, so only the exit code of curl can tell.
        stubs["curl"] += "; exit 7"
    else:
        pins = _frontier_models()["local_embedding_digests"]
        entries = [
            {"name": name} | ({} if tag is None else {"digest": pins.get(tag, tag)})
            for name, tag in models.items()
        ]
        (tmp_path / "tags").write_text(json.dumps({"models": entries}))
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert (res.returncode == 0) is ok, res.stderr
    assert ("Ollama on 127.0.0.1:11434 did not answer" in res.stderr) is not ok


@pytest.mark.parametrize("kind", ["two documents", "models is an object", "yq fails"])
def test_host_doctor_rejects_malformed_ollama_input(tmp_path: Path, kind: str) -> None:
    stubs = _doctor_host(tmp_path)
    tags = tmp_path / "tags"
    good = json.loads(tags.read_text())
    if kind == "two documents":
        chat = {"models": [{"name": "chat:1b", "digest": "0" * 64}]}
        tags.write_text(json.dumps(chat) + tags.read_text())
    elif kind == "models is an object":
        tags.write_text(json.dumps({"models": {"a": good["models"][0]}}))
    else:
        stubs["yq"] = stubs["yq"].replace('/pins" ;;', '/pins"; exit 7 ;;')
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert res.returncode != 0 and "Validated" not in res.stdout


def test_embedding_digests_match_the_adr() -> None:
    digests = _frontier_models()["local_embedding_digests"]
    assert set(digests) == {"740m-q8_0", "740m-mxfp8"}
    adr = next((REPO_ROOT / "docs/adrs").glob("ADR-0002-*.md")).read_text(encoding="utf-8")
    for tag, digest in digests.items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        assert re.search(rf"manifests/{tag}\) `sha256:{digest}`", adr), tag


def test_gateway_validate_never_runs_an_unpinned_binary(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    res = _run_just_with_stubs(
        "gateway-validate", tmp_path, {"agentgateway": f"touch '{marker}'"}, {}
    )
    assert res.returncode != 0
    assert "agentgateway SHA-256 mismatch" in res.stderr
    assert not marker.exists(), "An unpinned agentgateway binary was executed"


def test_gateway_validate_runs_the_pinned_binary_on_temporary_copies(tmp_path: Path) -> None:
    log = tmp_path / "calls"
    gateway = (
        f"printf '%s\\n' \"$*\" >> '{log}'\n"
        'cmp "$3" "configs/gateway/$(basename "$3")" || exit 1\n'
        'case "$3" in *banked*) [ "$GATEWAY_OPENAI_API_KEY" = placeholder-1 ] '
        '&& [ "$GATEWAY_ANTHROPIC_API_KEY" = placeholder-2 ] '
        '&& [ "$GATEWAY_GEMINI_API_KEY" = placeholder-3 ] '
        '&& [ "$STATE_DIRECTORY" = "$(dirname "$3")" ] ;; esac'
    )
    digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    yq = _yq_stub(digest)
    res = _run_just_with_stubs(
        "gateway-validate", tmp_path, {"agentgateway": gateway, "yq": yq}, {}
    )
    assert res.returncode == 0, res.stderr
    calls = [line.split(" ") for line in log.read_text(encoding="utf-8").splitlines()]
    assert [call[:2] for call in calls] == [["--validate-only", "-f"]] * 2
    copies = [Path(call[2]) for call in calls]
    assert [copy.name for copy in copies] == [Path(BASE_GATEWAY).name, Path(BANKED_GATEWAY).name]
    for copy in copies:
        assert not copy.resolve().is_relative_to(REPO_ROOT.resolve())
        assert not copy.exists(), "The temporary copy was left behind"


def _yq_stub(digest: str) -> str:
    """Answer only the two digest queries: `digest` for the binary, the pin for the config."""
    key = {"darwin": "darwin_arm64", "linux": "linux_amd64"}[sys.platform]
    query = "-r .layers.L5.{} UPSTREAM_MANIFEST.toml"
    return (
        f'case "$*" in "{query.format(f"agentgateway_sha256.{key}")}") echo {digest} ;; '
        f'"{query.format("gateway_banked_config_sha256")}") echo {_banked_config_pin()} ;; '
        "*) exit 9 ;; esac"
    )


def _run_gateway_validate_runtime(
    tmp_path: Path, exit_code: int = 0, case: str = "valid"
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """Run the recipe on staged copies. The fake gateway records its arguments and environment."""
    calls = tmp_path / "calls"
    calls.mkdir()
    runtime = tmp_path / "run time"
    runtime.mkdir()
    gateway, config = runtime / "agentgateway", runtime / Path(BANKED_GATEWAY).name
    # Values are recorded only for the fixed names, so a regression cannot write secrets to disk.
    fixed = "|".join(VALIDATE_RUNTIME_ENV)
    gateway.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{calls}/args'\n"
        f"env | cut -d= -f1 > '{calls}/names'\n"
        f"env | grep -E '^({fixed})=' > '{calls}/values'\nexit {exit_code}\n",
        encoding="utf-8",
    )
    digest = hashlib.sha256(gateway.read_bytes()).hexdigest()
    shutil.copyfile(REPO_ROOT / BANKED_GATEWAY, config)
    if case == "digest":
        digest = "0" * 64
    elif case == "drift":
        config.write_text(config.read_text(encoding="utf-8") + "# drift\n", encoding="utf-8")
    gateway.chmod({"bin-mode": 0o755, "bin-setuid": 0o4500}.get(case, 0o500))
    config.chmod({"config-mode": 0o644, "config-setuid": 0o4400}.get(case, 0o400))
    if case in {"bin-setuid", "config-setuid"}:
        path = gateway if case == "bin-setuid" else config
        if not path.stat().st_mode & 0o4000:
            pytest.skip("this filesystem drops the setuid bit")
    if case in {"bin-link", "config-link"}:
        path = gateway if case == "bin-link" else config
        path.symlink_to(path.rename(tmp_path / "target"))
    # The recipe must use the yq passed to it, not the first one in PATH.
    stubs = {"yq": "exit 1", "pinned yq": _yq_stub(digest)}
    hostile = dict.fromkeys(VALIDATE_RUNTIME_ENV.keys() - {"PATH"}, "inherited")
    env = {**HOSTILE_EVAL_ENV, **hostile, "ADMIN_ADDR": "192.0.2.1:15000"}
    binary = os.path.relpath(gateway, REPO_ROOT) if case == "relative" else str(gateway)
    args = (binary, str(config), str(tmp_path / "pinned yq"))
    res = _run_just_with_stubs("gateway-validate-runtime", tmp_path, stubs, env, *args)
    return res, calls, config


def test_gateway_validate_runtime_isolates_the_staged_binary(tmp_path: Path) -> None:
    res, calls, config = _run_gateway_validate_runtime(tmp_path)
    assert res.returncode == 0, res.stderr
    args = (calls / "args").read_text(encoding="utf-8").splitlines()
    assert args == ["--validate-only", "-f", str(config)]
    names = set((calls / "names").read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
    assert names == set(VALIDATE_RUNTIME_ENV)
    assert set((calls / "values").read_text(encoding="utf-8").splitlines()) == {
        f"{name}={value}" for name, value in VALIDATE_RUNTIME_ENV.items()
    }


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("bin-mode", "binary mode must be 500, got 755"),
        ("config-mode", "config mode must be 400, got 644"),
        ("bin-setuid", "binary mode must be 500, got 4500"),
        ("config-setuid", "config mode must be 400, got 4400"),
        ("bin-link", "binary is a link"),
        ("config-link", "config is a link"),
        ("digest", "agentgateway SHA-256 mismatch"),
        ("drift", "config differs from the tracked banked config"),
        ("relative", "binary path must be absolute"),
    ],
)
def test_gateway_validate_runtime_refuses_before_running(
    tmp_path: Path, case: str, reason: str
) -> None:
    res, calls, _ = _run_gateway_validate_runtime(tmp_path, case=case)
    assert res.returncode != 0
    assert reason in res.stderr
    assert list(calls.iterdir()) == [], "The gateway binary ran before every check passed"


def test_gateway_validate_runtime_keeps_the_exit_code(tmp_path: Path) -> None:
    res, calls, _ = _run_gateway_validate_runtime(tmp_path, exit_code=7)
    assert res.returncode == 7, res.stderr
    assert (calls / "args").exists()


BLANK_RULE = """        - require: 'apiKey.key.unredacted().trim() != ""'\n"""
HEADER_RULE = (
    """        - require: '!["x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"]"""
    """.exists(name, name in request.headers)'\n"""
)
STREAM_RULE = "        - require: 'default(llmRequest.stream, false) == false'\n"
BACKGROUND_RULE = "        - require: 'default(llmRequest.background, false) == false'\n"
BLOCK_LINE = "              onBudgetExceeded: Block\n"
BUDGET = """            - name: openai-daily-tokens
              limit:
                unit: Tokens
                amount: 200000
              window:
                rolling: 24h
              onBudgetExceeded: Block
"""
# Each entry replaces the first occurrence of the first text.
ALTERED_BANKED_CONFIGS = {
    "higher amount": ("amount: 200000", "amount: 999999"),
    "amount zero": ("amount: 200000", "amount: 0"),
    "amount as float": ("amount: 200000", "amount: 200000.0"),
    "amount null": ("amount: 200000", "amount: null"),
    "USD": ("unit: Tokens", "unit: USD"),
    "short window": ("rolling: 24h", "rolling: 1s"),
    "Audit": ("onBudgetExceeded: Block", "onBudgetExceeded: Audit"),
    "missing Block": (BLOCK_LINE, ""),
    "missing window": ("              window:\n                rolling: 24h\n", ""),
    "missing budget": ("          budgets:\n" + BUDGET, ""),
    "null budgets": ("          budgets:\n" + BUDGET, "          budgets: null\n"),
    "empty budgets": ("          budgets:\n" + BUDGET, "          budgets: []\n"),
    "two budgets": (BUDGET, BUDGET + BUDGET.replace("openai-daily", "second")),
    "duplicate field": (BLOCK_LINE, BLOCK_LINE + "          budgets: []\n"),
    "anchor and alias": ("onBudgetExceeded: Block", "onBudgetExceeded: &other Audit"),
    "scope of another provider": ('- "openai/gpt-6.3-astra"', '- "anthropic/claude-opus-5-6"'),
    "wildcard scope": ('- "openai/gpt-6.3-astra"', '- "*"'),
    "provider wildcard": ('- "openai/gpt-6.3-astra"', '- "openai/*"'),
    "missing scope": ('          allowedModels:\n            - "openai/gpt-6.3-astra"\n', ""),
    "missing name": ("          metadata:\n            name: openai-client\n", ""),
    "same key reference twice": ("$GATEWAY_ANTHROPIC_API_KEY", "$GATEWAY_OPENAI_API_KEY"),
    "extra key": ("      keys:\n", '      keys:\n        - key: "$GATEWAY_EXTRA_API_KEY"\n'),
    "wrong provider on a route": ("provider: openai\n", "provider: anthropic\n"),
    "optional mode": ("mode: strict", "mode: optional"),
    "blank rule out": (BLANK_RULE, ""),
    "header rule out": (HEADER_RULE, ""),
    "header rule as allow": (HEADER_RULE, HEADER_RULE.replace("require", "allow")),
    "x-api-key let through": ('["x-api-key", ', "["),
    "x-goog-api-key let through": ('"x-goog-api-key", "api-key"', '"api-key"'),
    "background rule out": (BACKGROUND_RULE, ""),
    "stream rule out": (STREAM_RULE, ""),
    "string stream let through": (STREAM_RULE, STREAM_RULE.replace("== false'", "!= true'")),
    "count in memory": ('"sqlite://$STATE_DIRECTORY/budgets.db"', '"sqlite::memory:"'),
    "request logging on": ("enabled: false", "enabled: true"),
    "key sent to embeddings": ("          - authorization\n", ""),
    "Google key sent to embeddings": ("          - x-goog-api-key\n", ""),
    "admin port default": ('  adminAddr: "off"\n', ""),
    "admin port on": ('adminAddr: "off"', 'adminAddr: "127.0.0.1:15010"'),
    "stats port off": ('statsAddr: "127.0.0.1:15020"', 'statsAddr: "off"'),
    "readiness port off": ('readinessAddr: "127.0.0.1:15021"', 'readinessAddr: "off"'),
    "base file only": ("\nllm:\n", "\nother:\n"),
}


@pytest.mark.parametrize("case", ["unchanged", *ALTERED_BANKED_CONFIGS])
def test_altered_banked_config_is_refused(tmp_path: Path, case: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    if case != "unchanged":
        old, new = ALTERED_BANKED_CONFIGS[case]
        assert old in text
        text = text.replace(old, new, 1)
        # With the pin changed along with the file, this check in the contract test must refuse it.
        with pytest.raises((pytest.fail.Exception, ValueError)):
            _check_banked_gateway(text)
    root, stubs = tmp_path / "root", tmp_path / "stubs"
    (root / "configs" / "gateway").mkdir(parents=True)
    stubs.mkdir()
    for rel in ("justfile", "UPSTREAM_MANIFEST.toml", BASE_GATEWAY):
        shutil.copyfile(REPO_ROOT / rel, root / rel)
    # Both copies carry the change, so only the pinned digest can refuse it.
    staged = tmp_path / "staged.yaml"
    for path in (root / BANKED_GATEWAY, staged):
        path.write_text(text, encoding="utf-8")
    staged.chmod(0o400)
    marker = tmp_path / "executed"
    gateway = tmp_path / "agentgateway"
    gateway.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    gateway.chmod(0o500)
    commands = {"yq": _yq_stub(hashlib.sha256(gateway.read_bytes()).hexdigest())}
    commands["agentgateway"] = f"touch '{marker}'"
    for recipe, *args in (
        ["gateway-validate"],
        ["gateway-validate-runtime", str(gateway), str(staged)],
    ):
        res = _run_just_with_stubs(recipe, stubs, commands, {}, *args, root=root)
        if case == "unchanged":
            assert res.returncode == 0 and marker.exists(), res.stderr
            marker.unlink()
        else:
            assert res.returncode != 0 and not marker.exists(), f"{recipe} accepted {case}"
            assert "SHA-256 mismatch: expected" in res.stderr


@pytest.mark.parametrize("source", ["unchanged", "changed", "missing"])
def test_gateway_validate_runtime_compares_the_source(tmp_path: Path, source: str) -> None:
    """A staged copy that still has the pinned digest must also be the file in the working copy."""
    root, stubs = tmp_path / "root", tmp_path / "stubs"
    (root / "configs" / "gateway").mkdir(parents=True)
    stubs.mkdir()
    for rel in ("justfile", "UPSTREAM_MANIFEST.toml", BANKED_GATEWAY):
        shutil.copyfile(REPO_ROOT / rel, root / rel)
    staged = tmp_path / "staged.yaml"
    shutil.copyfile(REPO_ROOT / BANKED_GATEWAY, staged)
    staged.chmod(0o400)
    if source == "changed":
        with (root / BANKED_GATEWAY).open("a", encoding="utf-8") as file:
            file.write("# edited after staging\n")
    elif source == "missing":
        (root / BANKED_GATEWAY).unlink()
    marker = tmp_path / "executed"
    gateway = tmp_path / "agentgateway"
    gateway.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    gateway.chmod(0o500)
    yq = _yq_stub(hashlib.sha256(gateway.read_bytes()).hexdigest())
    args = (str(gateway), str(staged))
    res = _run_just_with_stubs("gateway-validate-runtime", stubs, {"yq": yq}, {}, *args, root=root)
    if source == "unchanged":
        assert res.returncode == 0 and marker.exists(), res.stderr
    else:
        assert res.returncode != 0 and not marker.exists()
        assert "config differs from the tracked banked config" in res.stderr


def _budget_ids(keys: dict[str, str]) -> list[str]:
    """Return the ids under which agentgateway counts the budgets of the client keys in `keys`."""
    config = _load_yaml_mapping(BANKED_GATEWAY)["llm"]["policies"]["apiKey"]["keys"]
    return [
        f"api-key:64:{hashlib.sha256(value.encode()).hexdigest()}:{len(budget['name'])}:{budget['name']}"
        for entry in config
        if (value := keys[entry["key"].removeprefix("$")])
        for budget in entry["budgets"]
    ]


def _gateway_budgets(
    tmp_path: Path, action: str, database: Path | str, keys: dict[str, str] = SYNTHETIC_KEYS
) -> subprocess.CompletedProcess[str]:
    res = _run_just_with_stubs(
        "gateway-budgets", tmp_path, {}, {"SHELLOPTS": "xtrace", **keys}, action, str(database)
    )
    assert "+ set +x" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    for value in filter(str.strip, keys.values()):
        assert value not in res.stdout + res.stderr, "A key was printed"
    return res


def _issue_count_file(tmp_path: Path, keys: dict[str, str] = SYNTHETIC_KEYS) -> Path:
    database = tmp_path / "budgets.db"
    res = _gateway_budgets(tmp_path, "issue", database, keys)
    assert res.returncode == 0, res.stderr
    return database


def _use_count_file(database: Path, statement: str, *values: str) -> None:
    """Write like agentgateway, in WAL mode, and end like a killed one, so -wal and -shm stay."""
    code = (
        "import os, sqlite3, sys\n"
        "connection = sqlite3.connect(sys.argv[1])\n"
        "connection.execute('PRAGMA journal_mode = WAL')\n"
        "connection.execute(sys.argv[2], sys.argv[3:])\n"
        "connection.commit()\n"
        "os._exit(0)\n"
    )
    command = [sys.executable, "-I", "-c", code, str(database), statement, *values]
    subprocess.run(command, check=True)
    assert Path(f"{database}-wal").stat().st_size > 0


INSERT_USAGE = "INSERT INTO budget_usage VALUES (?, 0, 86400000, 'Tokens', 199990, 1)"


def _real_just(tmp_path: Path) -> str:
    """Return the path of the real binary, because a mise shim needs the caller's environment."""
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    probe = tmp_path / "probe.just"
    probe.write_text("path := just_executable()\n", encoding="utf-8")
    command = [just, "--justfile", str(probe), "--evaluate", "path"]
    return subprocess.check_output(command, cwd=REPO_ROOT, text=True)


def _write_fnox_stub(path: Path, keys: dict[str, str]) -> None:
    """Like the real fnox, record the arguments and start the command with the keys added."""
    values = " ".join(f"{name}='{value}'" for name, value in keys.items())
    path.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{path}.args'\n"
        f'while [ "$1" != "--" ]; do shift || exit 2; done; shift\n{values} exec "$@"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


def test_adr0005_command_issues_the_count_file_once(tmp_path: Path) -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0005-*.md")).read_text(encoding="utf-8")
    blocks = re.findall(r"^( *)```bash\n(.*?)^\1```$", adr, re.MULTILINE | re.DOTALL)
    assert len(blocks) == 1, "ADR-0005 must document exactly one command block"
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "just").symlink_to(_real_just(tmp_path))
    _write_fnox_stub(stubs / "fnox", SYNTHETIC_KEYS)
    env = {
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "XDG_STATE_HOME": str(tmp_path / "state home"),
        "SHELLOPTS": "xtrace",
    }
    command = ["bash", "-euo", "pipefail", "-c", textwrap.dedent(blocks[0][1])]
    first, second = (
        subprocess.run(command, cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False)
        for _ in range(2)
    )
    assert first.returncode == 0, first.stderr
    database = tmp_path / "state home" / "sota-agentgateway" / "budgets.db"
    assert [path.name for path in database.parent.iterdir()] == [database.name]
    assert database.parent.stat().st_mode & 0o777 == 0o700
    assert database.stat().st_mode & 0o777 == 0o600
    # A second run must not turn an emptied or foreign file into a fresh one.
    assert second.returncode != 0
    assert "refusing to touch an existing file" in second.stderr
    names = ",".join(SYNTHETIC_KEYS)
    arguments = f"--no-defaults --profile banked_api exec --only {names} -- just gateway-budgets"
    calls = (stubs / "fnox.args").read_text(encoding="utf-8").splitlines()
    assert calls == [f"{arguments} issue {database}"] * 2

    connection = sqlite3.connect(database)
    issued = [row[0] for row in connection.execute("SELECT budget_id FROM issued_budget")]
    assert sorted(issued) == sorted(_budget_ids(SYNTHETIC_KEYS)) and len(issued) == 3
    assert connection.execute("SELECT count(*) FROM budget_usage").fetchone() == (0,)
    connection.close()
    for value in SYNTHETIC_KEYS.values():
        assert value.encode() not in database.read_bytes(), "The count file holds a key"
        assert value not in first.stdout + first.stderr + second.stdout + second.stderr


def test_gateway_budgets_accepts_the_issued_count_file(tmp_path: Path) -> None:
    folder = tmp_path / "real space"
    folder.mkdir()
    keys = {**SYNTHETIC_KEYS, "GATEWAY_GEMINI_API_KEY": "", "GEMINI_API_KEY": ""}
    database = _issue_count_file(folder, keys)
    assert _gateway_budgets(tmp_path, "check", database, keys).returncode == 0
    # A killed gateway leaves its newest rows in -wal. The next one deletes rows of past windows.
    for statement, *values in ([INSERT_USAGE, _budget_ids(keys)[0]], ["DELETE FROM budget_usage"]):
        _use_count_file(database, statement, *values)
        assert _gateway_budgets(tmp_path, "check", database, keys).returncode == 0
        connection = sqlite3.connect(database)
        rows = connection.execute("SELECT used_amount FROM budget_usage").fetchall()
        connection.close()
        # Now the file is in WAL mode without a -wal, which `sqlite3 -readonly` can't open.
        assert not Path(f"{database}-wal").exists()
        res = _gateway_budgets(tmp_path, "check", database, keys)
        assert res.returncode == 0, res.stderr
        assert rows == ([(199990,)] if statement.startswith("INSERT") else []), "A check lost usage"


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("relative", "count file path must be absolute"),
        ("missing", "count file is a link, missing"),
        ("link", "count file is a link, missing"),
        ("directory", "count file is a link, missing"),
        ("empty", "count file was not created by gateway-budgets issue"),
        ("one byte", "count file"),
        ("text", "count file can't be read as an SQLite database"),
        ("other database", "count file was not created by gateway-budgets issue"),
        ("other application id", "count file was not created by gateway-budgets issue"),
        ("application id only", "count file was not created by gateway-budgets issue"),
        ("no issued table", "count file was not created by gateway-budgets issue"),
        ("extra trigger", "count file was not created by gateway-budgets issue"),
        ("other host", "has no issued budget openai-daily-tokens"),
        ("other host in use", "has no issued budget openai-daily-tokens"),
        ("other host with one same key", "has no issued budget anthropic-daily-tokens"),
        ("nothing issued", "has no issued budget openai-daily-tokens"),
        ("usage without issue", "has no issued budget openai-daily-tokens"),
    ],
)
def test_gateway_budgets_refuses_a_foreign_count_file(
    tmp_path: Path, case: str, reason: str
) -> None:
    keys = dict(SYNTHETIC_KEYS)
    if case.startswith("other host"):
        keys = {name: f"other-{value}" for name, value in keys.items()}
    if case == "other host with one same key":
        keys["GATEWAY_OPENAI_API_KEY"] = SYNTHETIC_KEYS["GATEWAY_OPENAI_API_KEY"]
    database = _issue_count_file(tmp_path, keys)
    statements = {
        "other application id": ["PRAGMA application_id = 1"],
        "no issued table": ["DROP TABLE issued_budget"],
        "extra trigger": [
            "CREATE TRIGGER reset AFTER INSERT ON budget_usage BEGIN DELETE FROM budget_usage; END"
        ],
        "other host in use": [INSERT_USAGE, _budget_ids(keys)[0]],
        "nothing issued": ["DELETE FROM issued_budget"],
    }
    files = {"empty": b"", "one byte": b"S", "text": b"SHGB" * 2000}
    if case in statements:
        _use_count_file(database, *statements[case])
    elif case == "usage without issue":
        # The gateway itself writes such a row for a key that nobody issued.
        _use_count_file(database, "DELETE FROM issued_budget")
        _use_count_file(database, INSERT_USAGE, _budget_ids(SYNTHETIC_KEYS)[0])
    elif case in files:
        database.write_bytes(files[case])
    elif case in {"other database", "application id only"}:
        database.unlink()
        connection = sqlite3.connect(database)
        if case == "other database":
            connection.execute("CREATE TABLE other (id INTEGER)")
        else:
            # This was the whole content of a new count file before budgets were recorded in it.
            connection.execute("PRAGMA application_id = 0x53484742")
        connection.close()
    elif case in {"missing", "link", "directory"}:
        content = database.rename(tmp_path / "moved")
        if case == "link":
            database.symlink_to(content)
        elif case == "directory":
            database.mkdir()
    path = os.path.relpath(database, REPO_ROOT) if case == "relative" else database
    res = _gateway_budgets(tmp_path, "check", path)
    assert res.returncode != 0
    assert reason in res.stderr
    assert case != "missing" or not database.exists(), "The check created the missing file"


def _equal_key_pairs() -> list[tuple[str, str]]:
    names = list(SYNTHETIC_KEYS)
    clients = len(GATEWAY_CLIENT_KEYS)
    return [(a, b) for i, a in enumerate(names[:clients]) for b in names[i + 1 :]]


@pytest.mark.parametrize(("first", "second"), _equal_key_pairs())
def test_gateway_budgets_refuses_equal_keys(tmp_path: Path, first: str, second: str) -> None:
    """Of two equal client keys the gateway keeps only the last, without a message."""
    keys = {**SYNTHETIC_KEYS, second: SYNTHETIC_KEYS[first]}
    # Both rows exist, so only the comparison of the keys can refuse them.
    database = _issue_count_file(tmp_path)
    connection = sqlite3.connect(database)
    rows = [(budget_id,) for budget_id in _budget_ids(keys)]
    connection.executemany("INSERT OR IGNORE INTO issued_budget VALUES (?)", rows)
    connection.commit()
    connection.close()
    for action, path in (("check", database), ("issue", tmp_path / "new.db")):
        res = _gateway_budgets(tmp_path, action, path, keys)
        assert res.returncode != 0
        assert f"{first} and {second} have the same value" in res.stderr
    assert not (tmp_path / "new.db").exists()


@pytest.mark.parametrize("name", ["GATEWAY_GEMINI_API_KEY", "OPENAI_API_KEY"])
@pytest.mark.parametrize(
    "value",
    # The gateway expands the first into a YAML string, where it becomes the value of another key.
    ["\\x73ynthetic-0", 'quote"0', "$HOME", " ", "synthetic 0", "synthetic-0\n", "synthetic-é"],
)
def test_gateway_budgets_refuses_keys_that_yaml_can_change(
    tmp_path: Path, name: str, value: str
) -> None:
    keys = {**SYNTHETIC_KEYS, name: value}
    res = _gateway_budgets(tmp_path, "issue", tmp_path / "new.db", keys)
    assert res.returncode != 0
    assert f"{name} may contain only letters, digits" in res.stderr
    assert not (tmp_path / "new.db").exists()


def test_gateway_budgets_needs_every_variable_and_one_client_key(tmp_path: Path) -> None:
    just, database = _real_just(tmp_path), _issue_count_file(tmp_path)
    command = [just, "--justfile", str(REPO_ROOT / "justfile"), "gateway-budgets", "check"]
    for name in SYNTHETIC_KEYS:
        env = {key: value for key, value in SYNTHETIC_KEYS.items() if key != name}
        env["PATH"] = os.environ["PATH"]
        res = subprocess.run(
            [*command, str(database)], env=env, capture_output=True, text=True, check=False
        )
        assert res.returncode != 0
        assert f"gateway-budgets: {name} is not set" in res.stderr
    keys = {**SYNTHETIC_KEYS, **dict.fromkeys(GATEWAY_CLIENT_KEYS, "")}
    res = _gateway_budgets(tmp_path, "check", database, keys)
    assert res.returncode != 0
    assert "every client key is empty" in res.stderr


def test_gateway_budgets_gives_no_program_a_key(tmp_path: Path) -> None:
    """Every program that the recipe starts records its arguments and environment here."""
    record = tmp_path / "record"
    programs = ["sqlite3", "cut", "mktemp", "ln", "rm"]
    programs += [name for name in ("sha256sum", "shasum") if shutil.which(name)]
    stubs = {
        name: f"{{ printf '%s\\n' '{name}' \"$*\"; /usr/bin/env; }} >> '{record}'\n"
        f"exec '{shutil.which(name)}' \"$@\""
        for name in programs
    }
    folder = tmp_path / "stubs"
    folder.mkdir()
    for action in ("issue", "check"):
        args = (action, str(tmp_path / "budgets.db"))
        res = _run_just_with_stubs("gateway-budgets", folder, stubs, SYNTHETIC_KEYS, *args)
        assert res.returncode == 0, res.stderr
    lines = record.read_text(encoding="utf-8").splitlines()
    assert {"sqlite3", "cut", "mktemp", "ln", "rm"} <= set(lines)
    assert {"sha256sum", "shasum"} & set(lines)
    leaked = [name for name, value in SYNTHETIC_KEYS.items() if any(value in x for x in lines)]
    assert leaked == [], "A program got a key"


@pytest.mark.parametrize(
    "folder",
    [
        "real%20space",
        "real?mode=memory",
        "real#space",
        "real\\x20space",
        'real"space',
        "real\nspace",
    ],
)
def test_gateway_budgets_checks_the_count_file_that_is_opened(tmp_path: Path, folder: str) -> None:
    """The gateway decodes the path: for `real%20space` it would open the file in `real space`."""
    database = _issue_count_file(tmp_path)
    (tmp_path / folder).mkdir()
    moved = database.rename(tmp_path / folder / database.name)
    res = _gateway_budgets(tmp_path, "check", moved)
    assert res.returncode != 0
    assert "count file path must be absolute and may contain only" in res.stderr


def test_systemd_gateway_unit_contract() -> None:
    tracked = {p for p in _git_tracked_files() if p.startswith("configs/systemd/")}
    assert tracked == {GATEWAY_UNIT}
    text = (REPO_ROOT / GATEWAY_UNIT).read_text(encoding="utf-8")
    assert "0.0.0.0" not in text  # noqa: S104
    assert "$" not in text, "Keys must come from fnox, not from the unit"
    assert FORBIDDEN_PORTS.isdisjoint(int(number) for number in re.findall(r"\d+", text))

    sections: dict[str, list[str]] = {}
    for line in filter(None, text.splitlines()):
        if line.startswith("["):
            assert line not in sections, f"Duplicate section {line} in {GATEWAY_UNIT}"
            sections[line] = []
        else:
            sections[next(reversed(sections))].append(line)
    # Without [Install] the unit can't be enabled. An automatic start after a crash or at boot could
    # open a used-up budget again, because agentgateway 1.8.1 writes the count late.
    assert list(sections) == ["[Unit]", "[Service]"]

    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    version = layers["L5"]["agentgateway_version"]
    description, *unit = sections["[Unit]"]
    assert description.startswith("Description=") and f"(agentgateway v{version}, " in description
    # The gateway would start a missing count file at zero, so systemd refuses first.
    state = "%S/sota-agentgateway"
    assert unit == ["After=network.target", f"AssertPathExists={state}/budgets.db"]
    just, yq, fnox = (
        f"%h/.local/share/mise/installs/{tool}/{layers['L0']['pins'][tool]}/{tool}"
        for tool in ("just", "yq", "fnox")
    )
    repo, runtime = "%h/sota-harness", "%t/sota-agentgateway"
    binary, config = f"{runtime}/agentgateway", f"{runtime}/agentgateway.banked.yaml"
    keys = ",".join(SYNTHETIC_KEYS)
    with_keys = f"{fnox} --no-defaults --profile banked_api exec --only {keys} --"
    run_just = f"{just} --justfile {repo}/justfile --working-directory {repo}"
    clean_env = "/usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=%h"
    # Comparing the whole section also rejects an added directive and a changed order.
    assert sections["[Service]"] == [
        "Type=simple",
        f"WorkingDirectory={repo}",
        "RuntimeDirectory=sota-agentgateway",
        "RuntimeDirectoryMode=0700",
        "StateDirectory=sota-agentgateway",
        "StateDirectoryMode=0700",
        "UMask=0077",
        "Environment=PATH=/usr/local/bin:/usr/bin:/bin",
        "Environment=NO_PROXY=127.0.0.1",
        "Environment=no_proxy=127.0.0.1",
        "UnsetEnvironment=JUST_DRY_RUN ADMIN_ADDR STATS_ADDR READINESS_ADDR "
        "HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy",
        f"ExecStartPre=/usr/bin/rm -f {binary} {config}",
        f"ExecStartPre=/usr/bin/install -m 0500 %h/.local/bin/agentgateway {binary}",
        f"ExecStartPre=/usr/bin/install -m 0400 {repo}/{BANKED_GATEWAY} {config}",
        f"ExecStartPre={clean_env} {run_just} gateway-validate-runtime {binary} {config} {yq}",
        f"ExecStartPre={clean_env} {with_keys} {run_just} gateway-budgets check {state}/budgets.db",
        f"ExecStart={clean_env} NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 "
        f"STATE_DIRECTORY={state} {with_keys} {binary} -f {config}",
        f"ExecStopPost=-/usr/bin/rm -f {binary} {config}",
        "Restart=no",
    ]


def _gateway_unit_command(step: str, tmp_path: Path) -> list[str]:
    """Return the only unit command that contains `step`, using tmp_path for %h, %t and %S."""
    lines = (REPO_ROOT / GATEWAY_UNIT).read_text(encoding="utf-8").splitlines()
    commands = [line.partition("=")[2] for line in lines if line.startswith("ExecStart")]
    (command,) = [command for command in commands if step in command]
    folders = {"%h": "home", "%t": "run", "%S": "state"}
    return re.sub("%[htS]", lambda match: str(tmp_path / folders[match[0]]), command).split()


def _unit_tool(argv: list[str], tool: str) -> Path:
    """Return the path of a mise tool in a unit command, in a folder that exists."""
    path = Path(next(arg for arg in argv if arg.endswith(f"/{tool}")))
    path.parent.mkdir(parents=True)
    return path


def test_systemd_unit_validation_ignores_an_inherited_dry_run(tmp_path: Path) -> None:
    argv = _gateway_unit_command("gateway-validate-runtime", tmp_path)
    _unit_tool(argv, "just").symlink_to(_real_just(tmp_path))
    (tmp_path / "home" / "sota-harness").symlink_to(REPO_ROOT)
    # The staged files do not exist, so the recipe must fail. A dry run would print it and exit 0.
    res = subprocess.run(
        argv, env={"JUST_DRY_RUN": "true"}, text=True, capture_output=True, check=False
    )
    assert res.returncode != 0, "An inherited JUST_DRY_RUN skipped the runtime validation"
    missing = tmp_path / "run" / "sota-agentgateway" / "agentgateway"
    assert f"binary is a link, missing, or not a regular file: {missing}" in res.stderr


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("good", ""),
        ("equal keys", "GATEWAY_OPENAI_API_KEY and GATEWAY_ANTHROPIC_API_KEY have the same value"),
        ("other host", "has no issued budget openai-daily-tokens"),
        ("missing", "count file is a link, missing"),
    ],
)
def test_systemd_unit_checks_keys_and_count_file_before_the_gateway(
    tmp_path: Path, case: str, reason: str
) -> None:
    argv = _gateway_unit_command("gateway-budgets", tmp_path)
    keys = dict(SYNTHETIC_KEYS)
    if case == "equal keys":
        keys["GATEWAY_ANTHROPIC_API_KEY"] = keys["GATEWAY_OPENAI_API_KEY"]
    _write_fnox_stub(_unit_tool(argv, "fnox"), keys)
    _unit_tool(argv, "just").symlink_to(_real_just(tmp_path))
    (tmp_path / "home" / "sota-harness").symlink_to(REPO_ROOT)
    state = tmp_path / "state" / "sota-agentgateway"
    state.mkdir(parents=True)
    if case != "missing":
        issued = {name: f"other-{value}" for name, value in keys.items()}
        _issue_count_file(state, issued if case == "other host" else SYNTHETIC_KEYS)
    # The unit's own PATH must be enough to find sqlite3 and the other programs.
    env = {"JUST_DRY_RUN": "true", "SHELLOPTS": "xtrace"}
    res = subprocess.run(argv, env=env, text=True, capture_output=True, check=False)
    assert (res.returncode == 0) is (case == "good"), res.stderr
    assert reason in res.stderr
    for value in keys.values():
        assert value not in res.stdout + res.stderr


def test_systemd_unit_gives_the_gateway_only_its_own_environment(tmp_path: Path) -> None:
    argv = _gateway_unit_command("agentgateway -f", tmp_path)
    fnox = _unit_tool(argv, "fnox")
    gateway = tmp_path / "run" / "sota-agentgateway" / "agentgateway"
    gateway.parent.mkdir(parents=True)
    fnox_env = {
        "PATH": VALIDATE_RUNTIME_ENV["PATH"],
        "HOME": str(tmp_path / "home"),
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
        "STATE_DIRECTORY": str(tmp_path / "state" / "sota-agentgateway"),
    }
    expected = {**VALIDATE_RUNTIME_ENV, **fnox_env}
    keys = " ".join(f"{name}={expected[name]}" for name in expected.keys() - fnox_env.keys())
    # Like the real fnox, the stub passes on whatever it inherits. Only the names are recorded, plus
    # the fixed values, and the caller's own environment is never used.
    stubs = {
        fnox: f"env | cut -d= -f1 > '{tmp_path}/fnox-names'\n"
        f'while [ "$1" != "--" ]; do shift || exit 2; done; shift\n{keys} exec "$@"',
        gateway: f"env | cut -d= -f1 > '{tmp_path}/names'\n"
        f"env | grep -E '^({'|'.join(expected)})=' > '{tmp_path}/values'",
    }
    for path, body in stubs.items():
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
    hostile = {
        **dict.fromkeys([*HOSTILE_EVAL_ENV, *expected], "inherited"),
        "CLAUDE_CODE_OAUTH_TOKEN": "sentinel",
        "ADMIN_ADDR": "192.0.2.1:15000",
    }
    res = subprocess.run(argv, env=hostile, text=True, capture_output=True, check=False)
    assert res.returncode == 0, res.stderr
    received = {
        name: set((tmp_path / name).read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
        for name in ("fnox-names", "names")
    }
    assert received == {"fnox-names": set(fnox_env), "names": set(expected)}
    assert set((tmp_path / "values").read_text(encoding="utf-8").splitlines()) == {
        f"{name}={value}" for name, value in expected.items()
    }


def test_eval_banked_recipe_is_unchanged() -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    dump = subprocess.check_output([just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT)
    recipe = json.loads(dump)["recipes"]["eval-banked"]
    # Every line counts: one before the last could swap the model or the key.
    assert recipe["body"] == [[line] for line in EVAL_BANKED_BODY]
    assert recipe["dependencies"] == []
    (model,) = recipe["parameters"]
    assert (model["name"], model["kind"], model["default"]) == ("model", "singular", None)
    argument, positional = recipe["attributes"]
    routed = _banked_gateway_pairs()
    assert positional == "positional-arguments"
    assert {name: value for name, value in argument["arg"].items() if value is not None} == {
        "name": "model",
        # Only the models that have a route in the banked gateway.
        "pattern": ["|".join(sorted("/".join(pair) for pair in routed)).replace(".", r"\.")],
    }


@pytest.mark.parametrize(
    ("provider", "name"),
    [(provider, name) for provider, names in BANKED_PROVIDER_MODELS.items() for name in names],
)
def test_eval_banked_passes_only_the_named_model_and_its_client_key(
    tmp_path: Path, provider: str, name: str
) -> None:
    model = f"{provider}/{name}"
    key = f"GATEWAY_{provider.upper()}_API_KEY"
    expected = {
        **EVAL_BANKED_FIXED_ENV,
        "BANKED_EVAL_MODEL": model,
        "BANKED_EVAL_KEY_NAME": key,
        key: f"placeholder-{provider}",
    }
    # Only the fixed values are recorded, so a regression cannot write real secrets to disk.
    fixed = "|".join(expected)
    record = f"printf '%s\\n' \"${{0##*/}} $*\" >> '{tmp_path}/args'\n"
    record_env = (
        f"env | cut -d= -f1 > '{tmp_path}/%s-names'\n"
        f"env | grep -E '^({fixed})=' > '{tmp_path}/%s-values'\n"
    )
    stubs = {
        # The first `env` in PATH is this one, so its arguments are recorded too.
        "env": f'{record}exec /usr/bin/env "$@"',
        "fnox": record
        + record_env.replace("%s", "fnox").replace("env |", "/usr/bin/env |")
        + 'while [ "$1" != "--" ]; do shift || exit 2; done; shift\n'
        + f'{key}=placeholder-{provider} exec "$@"',
        "promptfoo": record
        + record_env.replace("%s", "promptfoo").replace("env |", "/usr/bin/env |"),
    }
    hostile = {**HOSTILE_EVAL_ENV, key: "inherited", "SHELLOPTS": "xtrace"}
    res = _run_just_with_stubs("eval-banked", tmp_path, stubs, hostile, model)
    assert res.returncode == 0, res.stderr

    def lines(name: str) -> list[str]:
        return (tmp_path / name).read_text(encoding="utf-8").splitlines()

    # No process gets the key as an argument, and the inherited trace does not print it.
    first, *rest = lines("args")
    assert first.startswith("env -i PATH=")
    promptfoo = f"eval --config {BANKED_EVAL} --no-write --no-cache --no-share"
    assert rest == [
        f"fnox --no-defaults --profile banked_api exec --only {key} -- promptfoo {promptfoo}",
        f"promptfoo {promptfoo}",
    ]
    assert "+ exec env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    for text in (first, res.stdout, res.stderr):
        assert expected[key] not in text, "The client key left the environment"

    assert set(lines("promptfoo-values")) == {f"{name}={value}" for name, value in expected.items()}
    names = {"PATH", "HOME", "TMPDIR", *expected}
    assert set(lines("promptfoo-names")) - SHELL_OWN_NAMES == names
    assert set(lines("fnox-names")) - SHELL_OWN_NAMES == names - {key}


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("",),
        ("gemini",),
        ("other/model",),
        ("gemini/{{env.HOME}}",),
        ("gemini/gemini-4",),
        ("xopenai/gpt-6.3-astra",),
    ],
)
def test_eval_banked_needs_a_model_of_a_known_provider(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    marker = tmp_path / "executed"
    stubs = {"fnox": f"touch '{marker}'"}
    res = _run_just_with_stubs("eval-banked", tmp_path, stubs, {}, *args)
    assert res.returncode != 0
    assert not marker.exists(), "fnox ran without a valid model"


def test_eval_inspect_banked_offline_scoring_and_dotenv_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from inspect_ai import eval as inspect_eval
    from inspect_ai.model import ModelOutput, ModelUsage, get_model

    from eval_inspect_banked import banked_gateway_hydrogen_smoke

    connections: list[object] = []

    def refuse_connection(*args: object, **_: object) -> None:
        connections.append(args)
        raise ConnectionRefusedError("network access is not allowed in this test")

    monkeypatch.setattr(socket.socket, "connect", refuse_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse_connection)
    monkeypatch.setattr(socket.socket, "sendto", refuse_connection)
    monkeypatch.setattr(socket, "getaddrinfo", refuse_connection)
    for name in [name for name in os.environ if name.endswith("_API_KEY")]:
        monkeypatch.delenv(name)
    # Inspect loads the nearest .env at or above the working directory, so an empty one stops there.
    (tmp_path / ".env").touch(mode=0o400)
    monkeypatch.chdir(tmp_path)
    for name in ("HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("INSPECT_LOG_DIR", str(tmp_path / "logs"))
    # A cold cache makes any tiktoken use try the network, even on a machine that has the file.
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(tmp_path / "empty-tiktoken"))
    env_names = set(os.environ)

    exact = "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"
    cases = {
        exact: 1.0,
        f"{exact} done": 0.0,
        exact.upper(): 0.0,
        exact.replace("gemini-4-neon", "gemini-4 neon"): 0.0,
    }
    for completion, expected in cases.items():
        output = ModelOutput.from_content("mockllm/model", completion)
        # Without usage, mockllm counts tokens with tiktoken, which downloads its encoding file.
        output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        model = get_model("mockllm/model", memoize=False, custom_outputs=[output])
        logs = inspect_eval(banked_gateway_hydrogen_smoke(), model=model, display="none")
        assert logs[0].status == "success", logs[0].error
        assert logs[0].results is not None
        assert logs[0].results.scores[0].metrics["accuracy"].value == expected, completion
    assert len(list((tmp_path / "logs").iterdir())) == len(cases)
    assert set(os.environ) == env_names
    assert connections == []


# Without --no-defaults, fnox could add secrets of the default profile.
ADR0008_FNOX_OPTIONS = ["exec", "--no-defaults", "--profile", "banked_api"]
ADR0008_FNOX_OPTIONS += ["--only", "GATEWAY_GEMINI_API_KEY"]
# The budget doesn't count a request that ends in a 502 or that the client leaves.
ADR0008_LIMITS = ["--max-retries", "1", "-M", "max_retries=0"]
ADR0008_LIMITS += ["--attempt-timeout", "300", "--timeout", "300"]


@pytest.mark.parametrize(("answers", "requests"), [(True, 2), (False, 1)])
def test_adr0008_limits_bound_the_requests_of_inspect(
    tmp_path: Path, answers: bool, requests: int
) -> None:
    """The installed Inspect ends by itself when the gateway always sends 502 or never answers."""
    received: list[str] = []
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            if not answers:
                done.wait(60)
                return
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    # Only the length of the timeouts and of the wait before a retry differs from the real command.
    limits = [arg if answers else arg.replace("300", "2") for arg in ADR0008_LIMITS]
    code = (
        "import inspect_ai.model._retry as retry\n"
        "async def no_wait(seconds): pass\n"
        "assert callable(retry._sleep)\n"
        "retry._sleep = no_wait\n"
        "from inspect_ai._cli.main import main\n"
        "main()\n"
    )
    (tmp_path / ".env").touch(mode=0o400)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/v1"
        command = [sys.executable, "-c", code, "eval", f"{REPO_ROOT}/tests/eval_inspect_banked.py"]
        command += ["--model", "openai-api/gateway-gemini/gemini/gemini-4-hydrogen"]
        command += ["--model-base-url", url, *limits, "--log-dir", str(tmp_path / "logs")]
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "GATEWAY_GEMINI_API_KEY": "synthetic",
            "NO_PROXY": "127.0.0.1",
            "INSPECT_DISPLAY": "plain",
            "INSPECT_LOG_FORMAT": "json",
        }
        res = subprocess.run(
            command, cwd=tmp_path, env=env, text=True, capture_output=True, timeout=90, check=False
        )
        done.set()
        server.shutdown()
    assert received == ["/v1/chat/completions"] * requests, res.stdout + res.stderr
    (log,) = (tmp_path / "logs").glob("*.json")
    assert json.loads(log.read_text(encoding="utf-8"))["status"] == "error"


def test_adr0008_live_eval_command_isolates_env_and_hides_key(tmp_path: Path) -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0008-*.md")).read_text(encoding="utf-8")
    fences = re.findall(r"^( *)```bash\n(.*?)^\1```$", adr, re.MULTILINE | re.DOTALL)
    blocks = [textwrap.dedent(body) for _, body in fences if "inspect eval" in body]
    assert len(blocks) == 1, "ADR-0008 must document exactly one live inspect eval command"

    marker, base_url = "SYNTHETIC_KEY_MARKER", "http://127.0.0.1:20128/v1"
    fixed = {
        "GATEWAY_GEMINI_BASE_URL": base_url,
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
        "PYTHON_DOTENV_DISABLED": "1",
    }
    allowed = {"PATH", "HOME", "TMPDIR", *fixed}
    root = tmp_path.resolve()
    repo_tmp, stubs, tmp, home = (root / name for name in ("repo", "stubs", "tmp", "home"))
    for folder in (repo_tmp, stubs, tmp, home):
        folder.mkdir()
    for folder in (root, repo_tmp):
        (folder / ".env").write_text("INSPECT_LOG_DIR=canary\n", encoding="utf-8")
    report = root / "uv.json"
    # The stubs report environment names and comparison results only, never values.
    # macOS and Python add __CF_USER_TEXT_ENCODING and LC_CTYPE to every process on their own.
    prelude = (
        f"#!{sys.executable} -IS\n"
        "import json, os, stat, sys\n"
        "names = set(os.environ) - {'__CF_USER_TEXT_ENCODING', 'LC_CTYPE'}\n"
    )
    fnox = f"""\
if names != {allowed!r}:
    sys.exit(f"fnox got the wrong environment names: {{sorted(names ^ {allowed!r})}}")
options, command = sys.argv[1:sys.argv.index("--")], sys.argv[sys.argv.index("--") + 1:]
if options != {ADR0008_FNOX_OPTIONS!r}:
    sys.exit("fnox got unexpected options")
if command[0] != "uv":
    sys.exit("fnox must start uv directly, not through a shell or env")
os.execvpe("uv", command, {{**os.environ, "GATEWAY_GEMINI_API_KEY": {marker!r}}})
"""
    uv = f"""\
argv = sys.argv[1:]
os.chdir(argv[argv.index("--directory") + 1])  # Real uv changes directory itself.
folder = os.getcwd()  # Like Inspect, use the nearest .env at or above the working directory.
while not os.path.lexists(os.path.join(folder, ".env")):
    folder = os.path.dirname(folder)
dotenv = os.lstat(os.path.join(folder, ".env"))
with open({str(report)!r}, "w", encoding="utf-8") as file:
    json.dump({{
        "names": sorted(names),
        "key_matches": os.environ.get("GATEWAY_GEMINI_API_KEY") == {marker!r},
        "fixed_matches": all(os.environ.get(k) == v for k, v in {fixed!r}.items()),
        "key_in_argv": any({marker!r} in arg for arg in argv),
        "cwd": os.getcwd(),
        "dotenv_folder": folder,
        "dotenv": [stat.S_ISREG(dotenv.st_mode), stat.S_IMODE(dotenv.st_mode), dotenv.st_size],
        "argv": [arg.replace({marker!r}, "<key>") for arg in argv],
    }}, file)
"""
    for name, body in {"fnox": fnox, "uv": uv}.items():
        (stubs / name).write_text(prelude + body, encoding="utf-8")
        (stubs / name).chmod(0o755)

    # Nothing here comes from the real environment, so a failure cannot print any of it.
    res = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", blocks[0]],
        cwd=repo_tmp,
        env={
            "PATH": f"{stubs}:/usr/bin:/bin",
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "SHELLOPTS": "xtrace",
            "BASHOPTS": "xtrace",
            "PS4": "+ TRACE ",
            "INSPECT_EVAL_MODEL_BASE_URL": "http://127.0.0.1:30001/v1",
            "OPENAI_API_KEY": "hostile",
            "ANTHROPIC_API_KEY": "hostile",
            "GEMINI_API_KEY": "hostile",
            "GATEWAY_GEMINI_API_KEY": "hostile",
            "HTTP_PROXY": "http://proxy.invalid:8080",
            "HTTPS_PROXY": "http://proxy.invalid:8080",
            "ALL_PROXY": "socks5://proxy.invalid:1080",
        },
        text=True,
        capture_output=True,
        check=False,
    )
    output = res.stdout + res.stderr
    assert res.returncode == 0, output.replace(marker, "<key>")
    assert "fnox exec --no-defaults" in res.stderr, (
        "The inherited SHELLOPTS=xtrace did not trace the command"
    )
    assert marker not in output, "The key was printed"
    assert "hostile" not in output, "An inherited key was printed"

    got = json.loads(report.read_text(encoding="utf-8"))
    assert set(got["names"]) == allowed | {"GATEWAY_GEMINI_API_KEY"}
    assert got["key_matches"] and got["fixed_matches"] and not got["key_in_argv"]
    cwd = got["cwd"]
    assert Path(cwd).parent == tmp
    assert got["dotenv_folder"] == cwd and got["dotenv"] == [True, 0o400, 0]
    assert got["argv"] == [
        *("run", "--no-sync", "--project", str(repo_tmp), "--directory", cwd),
        *("inspect", "eval", f"{repo_tmp}/tests/eval_inspect_banked.py"),
        *("--model", "openai-api/gateway-gemini/gemini/gemini-4-hydrogen"),
        *("--model-base-url", base_url, *ADR0008_LIMITS, "--log-dir", f"{tmp}/inspect-logs"),
    ]
    assert list(tmp.iterdir()) == [], "The temporary directory was left behind"


def test_mlflow_client_scoped_sqlite_experiment(tmp_path: Path) -> None:
    from mlflow import MlflowClient

    client = MlflowClient(tracking_uri=f"sqlite:///{tmp_path / 'mlflow.db'}")
    experiment_id = client.create_experiment(
        "offline-contract", artifact_location=(tmp_path / "artifacts").as_uri()
    )
    run_id = client.create_run(experiment_id).info.run_id
    client.log_param(run_id, "effort", "high")
    client.log_metric(run_id, "accuracy", 1.0)
    client.set_terminated(run_id)
    run = client.get_run(run_id)
    assert run.info.status == "FINISHED"
    assert run.data.params == {"effort": "high"}
    assert run.data.metrics == {"accuracy": 1.0}


def test_banned_packages_not_importable_in_venv() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    names = manifest["banned_packages"]["names"]
    assert names, "[banned_packages].names must be non-empty"
    modules = {name.replace("-", new) for name in names for new in ("_", "")}
    assert {"ta_lib", "talib", "semantic_kernel", "langchain_core"} <= modules
    importable = sorted(m for m in modules if importlib.util.find_spec(m) is not None)
    assert importable == [], f"Banned packages importable in the environment: {importable}"


@pytest.mark.skipif(shutil.which("fnox") is None, reason="fnox CLI is not installed")
def test_fnox_template_is_valid_under_a_neutral_filename(tmp_path: Path) -> None:
    config = tmp_path / "fnox.toml"
    shutil.copyfile(REPO_ROOT / "configs" / "fnox" / "fnox.template.toml", config)
    # FNOX_CONFIG_DIR keeps the user's real fnox config out of this check.
    res = subprocess.run(
        ["fnox", "-c", str(config), "-P", "banked_api", "check"],
        cwd=REPO_ROOT,
        env={**os.environ, "FNOX_CONFIG_DIR": str(tmp_path / "global")},
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def test_agentgateway_sha256_digests_pinned() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    l5 = manifest["layers"]["L5"]
    assert l5["agentgateway_version"] == "1.8.1"
    digests = l5["agentgateway_sha256"]
    assert digests == EXPECTED_AGENTGATEWAY_SHA256
    adr5 = (
        REPO_ROOT / "docs" / "adrs" / "ADR-0005-L5-protocols-mcp-and-loopback-gateways.md"
    ).read_text(encoding="utf-8")
    for arch, digest in digests.items():
        assert isinstance(digest, str) and SHA256_HEX_RE.fullmatch(digest), (
            f"Invalid SHA-256 hex digest for {arch}: {digest!r}"
        )
        arch_label = arch.replace("_", "-")
        assert f"`{arch_label}`: `{digest}`" in adr5, (
            f"ADR-0005 missing exact {arch_label} digest mapping for {digest}"
        )


def test_zero_legacy_prose_in_tracked_surface() -> None:
    legacy_re = re.compile(
        r"(?i)(?:^|[^a-z0-9])(?:opus[-_ ]?5[._-]5|sonnet[-_ ]?5[._-]5|fable[-_ ]?5[._-]2|"
        r"gemini[-_ ]?(?:2[._-]5|3[._-]8|4[-_ ]?argon)|gpt[-_ ]?(?:4o|5|6[._-]2)|"
        r"mac-release-hygiene|mac-ci-sec|upstream-converger|"
        r"noesis-ci-medic|noesis-hygiene-sweep|native-agent-stack|"
        r"agy[-_ ]?sota[-_ ]?convergence|mac[-_ ]?sota[-_ ]?ecosystem)(?=$|[^a-z0-9])"
    )
    hits: list[str] = []
    for rel in _git_tracked_files():
        if rel in LEGACY_NEGATIVE_FIXTURE_FILES or rel == "uv.lock":
            continue
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for match in legacy_re.finditer(text):
            hits.append(f"{rel}:{match.group(0)}")
    assert hits == [], f"Legacy references found in tracked surface: {hits}"


def test_manifest_matches_locked_uv_versions() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {pkg["name"]: pkg["version"] for pkg in lock["package"]}
    expected_map = {
        "pydantic-ai-slim": manifest["layers"]["L3_L4"]["pins"]["pydantic_ai_slim"],
        "dbos": manifest["layers"]["L3_L4"]["pins"]["dbos"],
        "mcp": manifest["layers"]["L5"]["pins"]["mcp"],
        "inspect-ai": manifest["layers"]["L8"]["pins"]["inspect_ai"],
        "openai": manifest["layers"]["L8"]["pins"]["openai"],
        "pytest": manifest["layers"]["L8"]["pins"]["pytest"],
        "pytest-xdist": manifest["layers"]["L8"]["pins"]["pytest_xdist"],
        "hypothesis": manifest["layers"]["L8"]["pins"]["hypothesis"],
        "opentelemetry-api": manifest["layers"]["L9"]["pins"]["opentelemetry_api"],
        "opentelemetry-sdk": manifest["layers"]["L9"]["pins"]["opentelemetry_sdk"],
        "mlflow": manifest["layers"]["L9"]["pins"]["mlflow"],
        "zensical": manifest["layers"]["L9"]["pins"]["zensical"],
        "ruff": manifest["layers"]["L7"]["pins"]["ruff"],
        "ty": manifest["layers"]["L7"]["pins"]["ty"],
    }
    mismatches = {
        pkg: (want, locked.get(pkg))
        for pkg, want in expected_map.items()
        if locked.get(pkg) != want
    }
    assert mismatches == {}, f"UPSTREAM_MANIFEST.toml / uv.lock pin drift: {mismatches}"


def test_mise_lock_tracked_and_covers_all_tools() -> None:
    assert "mise.lock" in _git_tracked_files(), "mise.lock must be tracked in git"
    tools = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))["tools"]
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]
    assert tools, "mise.toml [tools] must be non-empty"
    assert set(locked) == set(tools), (
        f"mise.lock / mise.toml tool drift: {sorted(set(locked) ^ set(tools))}"
    )
    for tool, entries in locked.items():
        assert len(entries) == 1, f"Expected exactly 1 mise.lock entry for {tool!r}"
        for platform in MISE_LOCK_PLATFORMS:
            checksum = entries[0].get(f"platforms.{platform}", {}).get("checksum", "")
            algorithm, _, digest = checksum.partition(":")
            assert algorithm == "sha256" and SHA256_HEX_RE.fullmatch(digest), (
                f"mise.lock missing sha256 checksum for {tool!r} on {platform}"
            )


def test_opa_live_policy_allows_repo() -> None:
    opa = shutil.which("opa")
    assert opa is not None, "opa binary is required to verify policy/sota_harness.rego"
    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    raw_deps = list(pyproj.get("project", {}).get("dependencies", []))
    raw_deps.extend(pyproj.get("build-system", {}).get("requires", []))
    for grp in pyproj.get("project", {}).get("optional-dependencies", {}).values():
        raw_deps.extend(grp)
    for grp in pyproj.get("dependency-groups", {}).values():
        raw_deps.extend(i for i in grp if isinstance(i, str))
    deps = sorted({Requirement(item).name for item in raw_deps})

    hosts: set[str] = set()
    ports: set[int] = set()
    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        gw_hosts, gw_ports = _gateway_hosts_and_ports(rel)
        hosts |= gw_hosts
        ports |= gw_ports
    profile_models = [
        tomllib.loads(
            (REPO_ROOT / "configs" / "codex" / f"{name}.config.toml").read_text(encoding="utf-8")
        )["model"]
        for name in EXPECTED_CODEX_PROFILES
    ]

    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    fm = manifest["frontier_models"]
    claude = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    project_claude = _loads_json_strict(
        (REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"),
        ".claude/settings.json",
    )
    assert isinstance(claude, dict) and isinstance(project_claude, dict)
    agent_models: list[str] = []
    tracked_agents = sorted(p for p in _git_tracked_files() if _is_claude_agent_path(p))
    assert set(tracked_agents) == EXPECTED_CLAUDE_AGENT_PATHS
    for rel in tracked_agents:
        match = FRONTMATTER_RE.match((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert match is not None
        meta = _loads_yaml_strict(match.group(1), rel)
        assert isinstance(meta, dict)
        agent_models.append(meta["model"])
    codex = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    fleet = tomllib.loads(
        (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    models = sorted(
        {
            fm["anthropic_primary"],
            fm["anthropic_companion"],
            fm["openai_primary"],
            fm["google_primary"],
            fm["google_long_horizon"],
            fm["google_fast"],
            fm["local_embedding_only"],
            claude["model"],
            *claude["fallbackModel"],
            *claude["availableModels"],
            *claude["env"].values(),
            project_claude["model"],
            *project_claude["fallbackModel"],
            *project_claude["availableModels"],
            *project_claude["env"].values(),
            *agent_models,
            codex["model"],
            codex["agents"]["default_subagent_model"],
            *profile_models,
            *(model for _, model in _banked_gateway_pairs()),
            fleet["lead"]["model"],
            *fleet["pools"]["mac"]["primary_models"],
            *fleet["pools"]["wsl"]["primary_models"],
            fleet["local_embeddings"]["model"],
        }
    )

    payload = {
        "non_test_script_files": _non_test_script_files(),
        "dependencies": deps,
        "bind_hosts": sorted(hosts),
        "bound_ports": sorted(ports),
        "adr_count": len(list((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))),
        "active_models": models,
    }
    res = subprocess.run(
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
    assert res.stdout.strip() == "true", f"OPA denied live repo: {res.stdout!r}"


def test_adr0008_live_eval_uses_only_the_banked_profile() -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0008-*.md")).read_text(encoding="utf-8")
    commands = re.findall(r"^ *(fnox exec .*?) -- \\$", adr, re.MULTILINE)
    assert commands == [
        "fnox exec --no-defaults --profile banked_api --only GATEWAY_GEMINI_API_KEY"
    ]


def test_pyproject_floors_match_manifest_pins() -> None:
    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    groups = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "dependency-groups"
    ]
    floors = {
        req.name: [spec.version for spec in req.specifier if spec.operator == ">="]
        for req in (Requirement(dep) for deps in groups.values() for dep in deps)
    }
    for layer, pin in (
        ("L8", "hypothesis"),
        ("L8", "openai"),
        ("L9", "opentelemetry_api"),
        ("L9", "opentelemetry_sdk"),
    ):
        name = pin.replace("_", "-")
        assert floors[name] == [layers[layer]["pins"][pin]], f"pyproject.toml floor drift: {name}"


def test_soul_base_locks_scripts_upstream_use_and_freeze_gates() -> None:
    soul = (REPO_ROOT / "configs" / "fleet" / "SOUL_BASE.md").read_text(encoding="utf-8")
    bullets = dict(re.findall(r"^- \*\*(.+?):\*\* (.+)$", soul, re.MULTILINE))
    invention = bullets["Zero Self-Invention"]
    for phrase in (
        "outside `tests/`, zero custom script files",
        *(f"`{extension}`" for extension in BANNED_SCRIPT_EXTENSIONS),
        "`#!` shebang files",
        "`100755` executables",
        "Install, integrate, and reference SOTA upstream frameworks directly "
        "(never reimplement or wrap them)",
    ):
        assert phrase in invention, f"Missing {phrase!r} in Zero Self-Invention"
    gates = bullets["Primary-Source Evidence & Autonomous Execution"]
    freeze = (
        "active freeze gates (such as the `seathatflowsinourveins/noesis#622` freeze-lift comment)"
    )
    assert freeze in gates.partition("pause only for irreducible gates")[2]
