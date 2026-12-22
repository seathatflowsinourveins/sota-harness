"""Lean contract tests for sota-harness pure-upstream invariants."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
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
    "advisorModel",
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
BANKED_EVAL = "configs/evals/promptfooconfig.banked.yaml"
OFFLINE_EVAL = "configs/evals/promptfooconfig.yaml"
NON_TEST_SCRIPT_SUFFIXES = (
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
)
ENV_REFERENCE_RE = re.compile(r"^\$[A-Z][A-Z0-9_]*$")
# agentgateway expands $ references in the raw text, comments included, before it parses the YAML.
GATEWAY_KEY_LINE_RE = re.compile(r'^ +(?:- key|apiKey): "\$[A-Z][A-Z0-9_]*"$')
EXPECTED_EFFORT_TASKS = {
    "low": "routine hygiene and checks",
    "medium": "straightforward edits and PRs",
    "high": "complex engineering and standard blind reviews",
    "xhigh": "deep architecture, security, concurrency, and high-stakes blind reviews",
}
EXPECTED_BASE_GATEWAY = {
    "config": {
        "enableIpv6": False,
        "adminAddr": "127.0.0.1:15010",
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
            "backends": [{"host": "127.0.0.1:11434"}],
        },
    ],
}
EXPECTED_BANKED_LLM = {
    "gateways": ["banked-api-loopback"],
    "policies": {
        "apiKey": {"mode": "strict", "keys": [{"key": "$OMNIROUTE_MASTER_API_KEY"}]},
        "authorization": {
            "rules": [
                {
                    "allow": 'request.method == "POST" && request.path in '
                    '["/v1/chat/completions", "/v1/messages", "/v1/responses"]'
                },
                {"allow": 'request.method == "GET" && request.path == "/v1/models"'},
                {"require": 'apiKey.key.unredacted().trim() != ""'},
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
        for provider, model in (
            ("openai", "gpt-6.3-astra"),
            ("anthropic", "claude-opus-5-6"),
            ("anthropic", "claude-sonnet-5-6"),
            ("gemini", "gemini-4-neon"),
            ("gemini", "gemini-4-carbon"),
            ("gemini", "gemini-4-hydrogen"),
        )
    ],
}
EVAL_BANKED_BODY = [
    ["#!/usr/bin/env bash"],
    ["set -euo pipefail"],
    ['mise_bin="$(command -v mise || true)"'],
    ["resolve_real() {"],
    ['  local name="$1" p'],
    ['  p="$(command -v "$name")" || { echo "$name is not installed" >&2; exit 1; }'],
    ['  if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then p="$(mise which "$name")"; fi'],
    [
        '  if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then '
        'echo "refusing mise shim for $name: $p" >&2; exit 1; fi'
    ],
    ["  printf '%s\\n' \"$p\""],
    ["}"],
    ['fnox_bin="$(resolve_real fnox)"'],
    ['promptfoo_bin="$(resolve_real promptfoo)"'],
    ['node_bin="$(resolve_real node)"'],
    ["env_args=("],
    ['  "PATH=$(dirname "$node_bin"):/usr/local/bin:/usr/bin:/bin"'],
    ['  "HOME=$HOME"'],
    ['  "TMPDIR=${TMPDIR:-/tmp}"'],
    ['  "DOTENV_PATH=/dev/null"'],
    ['  "NO_PROXY=127.0.0.1"'],
    ['  "no_proxy=127.0.0.1"'],
    ['  "PROMPTFOO_DISABLE_TELEMETRY=true"'],
    [")"],
    ['if [[ -n "${FNOX_CONFIG_DIR:-}" ]]; then'],
    ['  env_args+=("FNOX_CONFIG_DIR=$FNOX_CONFIG_DIR")'],
    ["fi"],
    ['exec env -i "${env_args[@]}" \\'],
    ['  "$fnox_bin" --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- \\'],
    [
        '  "$promptfoo_bin" eval --config configs/evals/promptfooconfig.banked.yaml '
        "--no-write --no-cache --no-share"
    ],
]
EVAL_BANKED_FIXED_ENV = {
    "OMNIROUTE_MASTER_API_KEY": "placeholder",
    "DOTENV_PATH": "/dev/null",
    "NO_PROXY": "127.0.0.1",
    "no_proxy": "127.0.0.1",
    "PROMPTFOO_DISABLE_TELEMETRY": "true",
}
EVAL_INSPECT_BODY = [
    ["#!/usr/bin/env bash"],
    ["set -euo pipefail"],
    ['repo="$PWD"'],
    ['inspect_bin="$repo/.venv/bin/inspect"'],
    [
        '[[ -x "$inspect_bin" ]] || '
        '{ echo "missing locked $inspect_bin; run just sync" >&2; exit 1; }'
    ],
    ['mise_bin="$(command -v mise || true)"'],
    ["resolve_real() {"],
    ['  local name="$1" p'],
    ['  p="$(command -v "$name")" || { echo "$name is not installed" >&2; exit 1; }'],
    ['  if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then p="$(mise which "$name")"; fi'],
    [
        '  if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then '
        'echo "refusing mise shim for $name: $p" >&2; exit 1; fi'
    ],
    ["  printf '%s\\n' \"$p\""],
    ["}"],
    ['fnox_bin="$(resolve_real fnox)"'],
    ['jq_bin="$(resolve_real jq)"'],
    ['tmp="$(mktemp -d)"'],
    ["trap 'rm -rf \"$tmp\"' EXIT"],
    ['mkdir -p "$tmp/logs"'],
    ['install -m 400 /dev/null "$tmp/.env"'],
    ["env_args=("],
    ['  "PATH=/usr/local/bin:/usr/bin:/bin"'],
    ['  "HOME=$HOME"'],
    ['  "TMPDIR=${TMPDIR:-/tmp}"'],
    ['  "NO_PROXY=127.0.0.1"'],
    ['  "no_proxy=127.0.0.1"'],
    ['  "INSPECT_LOG_DIR=$tmp/logs"'],
    [")"],
    ['if [[ -n "${FNOX_CONFIG_DIR:-}" ]]; then'],
    ['  env_args+=("FNOX_CONFIG_DIR=$FNOX_CONFIG_DIR")'],
    ["fi"],
    ['env -i "${env_args[@]}" \\'],
    ['  "$fnox_bin" --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- \\'],
    ["  bash -euo pipefail -c '"],
    ['    export OPENAI_API_KEY="$OMNIROUTE_MASTER_API_KEY"'],
    ["    unset OMNIROUTE_MASTER_API_KEY"],
    ["    export OPENAI_BASE_URL=http://127.0.0.1:20128/v1"],
    ['    cd "$1"'],
    [
        '    exec "$3" eval "$2/tests/eval_inspect_banked.py" '
        "--model openai/gemini/gemini-4-hydrogen --log-format json --display plain"
    ],
    ['  \' _ "$tmp" "$repo" "$inspect_bin"'],
    ["shopt -s nullglob"],
    ['logs=("$tmp/logs"/*.json)'],
    [
        '[[ "${#logs[@]}" -eq 1 ]] || '
        '{ echo "expected exactly 1 inspect json log, got ${#logs[@]}" >&2; exit 1; }'
    ],
    [
        '"$jq_bin" -se \'length == 1 and .[0].status == "success" and '
        '(.[0].results.scores[0].metrics.accuracy.value == 1.0)\' "${logs[0]}" >/dev/null'
    ],
]
EVAL_INSPECT_FIXED_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "OPENAI_API_KEY": "placeholder",
    "OPENAI_BASE_URL": "http://127.0.0.1:20128/v1",
    "NO_PROXY": "127.0.0.1",
    "no_proxy": "127.0.0.1",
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


def _git_tracked_files() -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT).decode("utf-8")
    paths: list[str] = []
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, rel = entry.split("\t", 1)
        mode = meta.split(" ", 1)[0]
        if mode == "120000":
            pytest.fail(f"Tracked symlink forbidden: {rel}", pytrace=False)
        paths.append(rel)
    return paths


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
    assert set(gw["config"]) == {"enableIpv6", "adminAddr", "statsAddr", "readinessAddr"}, rel
    assert gw["config"]["enableIpv6"] is False, rel
    assert gw["gateways"], f"gateways must be non-empty in {rel}"
    addresses = [gw["config"][key] for key in ("adminAddr", "statsAddr", "readinessAddr")]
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


def _banked_eval_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _load_yaml_mapping(BANKED_EVAL)["providers"]:
        match = re.fullmatch(r"openai:chat:([^/\s]+)/(\S+)", entry["id"])
        assert match is not None, f"Unexpected banked eval provider: {entry['id']!r}"
        pairs.append((match.group(1), match.group(2)))
    return pairs


def _run_just_with_stubs(
    recipe: str, stub_dir: Path, stubs: dict[str, str], env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    for name, body in stubs.items():
        (stub_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (stub_dir / name).chmod(0o755)
    path = f"{stub_dir}{os.pathsep}{os.environ['PATH']}"
    return subprocess.run(
        [just, recipe],
        cwd=REPO_ROOT,
        env={**os.environ, **env, "PATH": path},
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
    for model_key in ("model", "advisorModel"):
        val = cfg[model_key]
        if not isinstance(val, str) or val not in ANTHROPIC_MODELS:
            pytest.fail(f"Disallowed value for {model_key!r} in {label}", pytrace=False)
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
    assert _split_host_port("127.0.0.1:15010") == ("127.0.0.1", 15010)
    assert _split_host_port("[::1]:15010") == ("::1", 15010)


def test_zero_non_test_python_files() -> None:
    non_test = [p for p in _git_tracked_files() if p.endswith(".py") and not p.startswith("tests/")]
    assert non_test == [], f"Unexpected non-test Python files: {non_test}"


def _non_test_shebang_files() -> list[str]:
    res = subprocess.run(
        ["git", "ls-files", "-z", "--", ":!tests/"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    )
    hits: list[str] = []
    for rel in res.stdout.decode("utf-8").split("\0"):
        if not rel:
            continue
        path = REPO_ROOT / rel
        if path.is_file():
            with path.open("rb") as fh:
                if fh.read(2) == b"#!":
                    hits.append(rel)
    return hits


def test_zero_non_test_script_files() -> None:
    non_test = [
        p
        for p in _git_tracked_files()
        if p.endswith(NON_TEST_SCRIPT_SUFFIXES) and not p.startswith("tests/")
    ]
    shebangs = _non_test_shebang_files()
    assert non_test == [] and shebangs == [], (
        f"Unexpected non-test script files: {sorted(set(non_test + shebangs))}"
    )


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


def test_banked_gateway_and_eval_contract() -> None:
    for folder, expected in (
        ("configs/gateway/", {BASE_GATEWAY, BANKED_GATEWAY}),
        ("configs/evals/", {OFFLINE_EVAL, BANKED_EVAL}),
    ):
        tracked = {p for p in _git_tracked_files() if p.startswith(folder)}
        assert tracked == expected, f"Unexpected tracked files: {sorted(tracked ^ expected)}"
    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        for number, line in enumerate(
            (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines(), 1
        ):
            if "$" in line and not GATEWAY_KEY_LINE_RE.fullmatch(line):
                pytest.fail(f"Only key lines may contain $ in {rel}:{number}", pytrace=False)
    if _load_yaml_mapping(BASE_GATEWAY) != EXPECTED_BASE_GATEWAY:
        pytest.fail(f"Unexpected structure in {BASE_GATEWAY}", pytrace=False)
    banked = _load_yaml_mapping(BANKED_GATEWAY)
    client_auth = banked["llm"]["policies"]["apiKey"]
    assert client_auth["mode"] == "strict", "Only strict mode rejects requests without a key"
    keys = [entry["key"] for entry in client_auth["keys"]]
    keys += [entry["params"]["apiKey"] for entry in banked["llm"]["models"]]
    for key in keys:
        if not isinstance(key, str) or not ENV_REFERENCE_RE.fullmatch(key):
            pytest.fail(f"Keys must be $ENV_VAR references in {BANKED_GATEWAY}", pytrace=False)
    if banked != {**EXPECTED_BASE_GATEWAY, "llm": EXPECTED_BANKED_LLM}:
        pytest.fail(f"Unexpected structure in {BANKED_GATEWAY}", pytrace=False)
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    admin = [banked["config"][key] for key in ("adminAddr", "statsAddr", "readinessAddr")]
    assert manifest["layers"]["L5"]["gateway_admin_addrs"] == admin
    assert manifest["layers"]["L5"]["gateway_bind"] == "127.0.0.1:20128"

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
    evaluated = _banked_eval_pairs()
    assert evaluated, f"{BANKED_EVAL} must name at least one provider"
    assert set(evaluated) <= approved, "Banked eval names a <provider>/<model> pair with no route"
    for provider in _load_yaml_mapping(BANKED_EVAL)["providers"]:
        if set(provider) != {"id", "config"} or provider["config"] != {
            "apiBaseUrl": "http://127.0.0.1:20128/v1",
            "apiKeyEnvar": "OMNIROUTE_MASTER_API_KEY",
        }:
            pytest.fail(f"Unexpected provider settings in {BANKED_EVAL}", pytrace=False)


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
    claude.mkdir()
    (claude / "settings.json").write_text(json.dumps(cfg) * (2 if case == "multi" else 1))
    gateway = "echo gateway-called"
    digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    stubs = {"agentgateway": gateway, "yq": f"echo {digest}", "prek": 'echo "prek-called $*"'}
    res = _run_just_with_stubs("doctor", tmp_path, stubs, env)
    assert marker not in res.stdout + res.stderr
    assert res.stdout.count("gateway-called") == 2
    assert "prek-called validate-config .pre-commit-config.yaml" in res.stdout
    if case in {"good", "codex", "claude"}:
        assert res.returncode == 0, res.stderr
        summary = r"comparison.*security.*Skipped hook.*claude.*codex.*effort.*teams.*Ollama.*races"
        assert re.search(summary, res.stdout.splitlines()[-1])
    elif case in {*EXPECTED_CODEX_PROFILES, "link", "absent"}:
        reason = {"link": "a link", "absent": "missing"}.get(case, "different")
        assert res.returncode and f"CODEX_HOME {dest}/" in res.stderr
        assert f"is {reason}" in res.stderr and "Orca" in res.stderr
    else:
        reason = "Write" if case in {"allow", "ask", "deny"} else case
        assert res.returncode and f"CLAUDE_CONFIG_DIR {claude}/settings.json" in res.stderr
        assert f"— {reason}" in res.stderr and "Write(example)" not in res.stderr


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
        'case "$3" in *banked*) [ "$OMNIROUTE_MASTER_API_KEY" = placeholder ] ;; esac'
    )
    digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    key = {"darwin": "darwin_arm64", "linux": "linux_amd64"}[sys.platform]
    query = f"-r .layers.L5.agentgateway_sha256.{key} UPSTREAM_MANIFEST.toml"
    yq = f"[ \"$*\" = '{query}' ] && echo {digest} || echo null"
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


def test_eval_banked_passes_only_the_gateway_client_key(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    dump = subprocess.check_output([just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT)
    recipe = json.loads(dump)["recipes"]["eval-banked"]
    assert recipe["body"] == EVAL_BANKED_BODY
    assert recipe["dependencies"] == []
    assert recipe["shebang"] is True
    fnox_args, fnox_names = tmp_path / "fnox_args", tmp_path / "fnox_names"
    names, values = tmp_path / "names", tmp_path / "values"
    fixed = "|".join(EVAL_BANKED_FIXED_ENV)
    res = _run_just_with_stubs(
        "eval-banked",
        tmp_path,
        {
            "fnox": f"printf '%s\\n' \"$@\" > '{fnox_args}'\n"
            f"env | cut -d= -f1 > '{fnox_names}'\n"
            'while [ "$1" != "--" ]; do shift; done; shift\n'
            'OMNIROUTE_MASTER_API_KEY=placeholder exec "$@"',
            "promptfoo": f"env | cut -d= -f1 > '{names}'\nenv | grep -E '^({fixed})=' > '{values}'",
            "node": "exit 0",
        },
        {**HOSTILE_EVAL_ENV, "TMPDIR": str(tmp_path), "FNOX_CONFIG_DIR": str(tmp_path / "fnox")},
    )
    assert res.returncode == 0, res.stderr
    assert fnox_args.read_text(encoding="utf-8").splitlines()[:7] == [
        "--no-defaults",
        "--profile",
        "banked_api",
        "exec",
        "--only",
        "OMNIROUTE_MASTER_API_KEY",
        "--",
    ]
    assert "placeholder" not in fnox_args.read_text(encoding="utf-8")
    fnox_received = set(fnox_names.read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
    assert fnox_received == {
        "PATH",
        "HOME",
        "TMPDIR",
        "DOTENV_PATH",
        "NO_PROXY",
        "no_proxy",
        "PROMPTFOO_DISABLE_TELEMETRY",
        "FNOX_CONFIG_DIR",
    }
    received = set(names.read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
    assert received == {"PATH", "HOME", "TMPDIR", "FNOX_CONFIG_DIR", *EVAL_BANKED_FIXED_ENV}
    assert set(values.read_text(encoding="utf-8").splitlines()) == {
        f"{name}={value}" for name, value in EVAL_BANKED_FIXED_ENV.items()
    }


def _isolate_inspect_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    parent_env = tmp_path / ".env"
    parent_env.write_text(
        "ANTHROPIC_API_KEY=leaked\n"
        "HTTP_PROXY=http://proxy.invalid:8080\n"
        "OPENAI_BASE_URL=https://evil.invalid/v1\n",
        encoding="utf-8",
    )
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    stopper = run_dir / ".env"
    stopper.write_text("", encoding="utf-8")
    stopper.chmod(0o400)
    for key in ("ANTHROPIC_API_KEY", "HTTP_PROXY", "OPENAI_BASE_URL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(run_dir)
    return run_dir


def test_eval_inspect_passes_only_the_gateway_client_key(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    dump = subprocess.check_output([just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT)
    recipe = json.loads(dump)["recipes"]["eval-inspect"]
    assert recipe["body"] == EVAL_INSPECT_BODY
    assert recipe["dependencies"] == []
    assert recipe["shebang"] is True

    # Missing locked .venv/bin/inspect must fail closed even if another inspect exists on PATH.
    bare_repo = tmp_path / "bare"
    bare_repo.mkdir()
    shutil.copyfile(REPO_ROOT / "justfile", bare_repo / "justfile")
    ext_bin = tmp_path / "ext"
    ext_bin.mkdir()
    ext_marker = tmp_path / "ext_called"
    (ext_bin / "inspect").write_text(f"#!/bin/sh\ntouch '{ext_marker}'\n", encoding="utf-8")
    (ext_bin / "inspect").chmod(0o755)
    res_missing = subprocess.run(
        [just, "eval-inspect"],
        cwd=bare_repo,
        env={**os.environ, "PATH": f"{ext_bin}{os.pathsep}{os.environ['PATH']}"},
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_missing.returncode != 0
    assert not ext_marker.exists(), "External inspect binary was executed"

    fnox_args, fnox_names = tmp_path / "fnox_args", tmp_path / "fnox_names"
    insp_args, insp_cwd, insp_env = tmp_path / "insp_args", tmp_path / "insp_cwd", tmp_path / "ie"
    names, values = tmp_path / "names", tmp_path / "values"
    fixed = "|".join(EVAL_INSPECT_FIXED_ENV)
    pass_json = json.dumps(
        {"status": "success", "results": {"scores": [{"metrics": {"accuracy": {"value": 1.0}}}]}}
    )
    fail_json = json.dumps(
        {"status": "success", "results": {"scores": [{"metrics": {"accuracy": {"value": 0.0}}}]}}
    )
    multi_json = f'{{"status":"error"}}\n{pass_json}'
    for label, payload, expect_rc in (
        ("pass", pass_json, 0),
        ("bad_score", fail_json, 1),
        ("bad_status", json.dumps({"status": "error"}), 1),
        ("multi_doc", multi_json, 1),
    ):
        case_dir = tmp_path / label
        case_repo = case_dir / "repo"
        venv_bin = case_repo / ".venv" / "bin"
        venv_bin.mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / "justfile", case_repo / "justfile")
        insp_stub = venv_bin / "inspect"
        insp_stub.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > '{insp_args}'\n"
            f"pwd > '{insp_cwd}'\n"
            "if [ -f .env ] && [ ! -s .env ]; then "
            f"stat -c '%a' .env 2>/dev/null || stat -f '%Lp' .env; fi > '{insp_env}'\n"
            f"env | cut -d= -f1 > '{names}'\n"
            f"env | grep -E '^({fixed})=' > '{values}'\n"
            f"printf '%s' '{payload}' > \"$INSPECT_LOG_DIR/run.json\"\n",
            encoding="utf-8",
        )
        insp_stub.chmod(0o755)
        fnox_stub = case_dir / "fnox"
        fnox_stub.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > '{fnox_args}'\n"
            f"env | cut -d= -f1 > '{fnox_names}'\n"
            'while [ "$1" != "--" ]; do shift; done; shift\n'
            'OMNIROUTE_MASTER_API_KEY=placeholder exec "$@"\n',
            encoding="utf-8",
        )
        fnox_stub.chmod(0o755)
        res = subprocess.run(
            [just, "eval-inspect"],
            cwd=case_repo,
            env={
                **os.environ,
                **HOSTILE_EVAL_ENV,
                "PATH": f"{case_dir}{os.pathsep}{os.environ['PATH']}",
                "TMPDIR": str(case_dir),
                "FNOX_CONFIG_DIR": str(case_dir / "fnox"),
            },
            text=True,
            capture_output=True,
            check=False,
        )
        assert (res.returncode == 0) == (expect_rc == 0), (label, res.returncode, res.stderr)
        if label == "pass":
            assert fnox_args.read_text(encoding="utf-8").splitlines()[:7] == [
                "--no-defaults",
                "--profile",
                "banked_api",
                "exec",
                "--only",
                "OMNIROUTE_MASTER_API_KEY",
                "--",
            ]
            assert "placeholder" not in fnox_args.read_text(encoding="utf-8")
            assert "placeholder" not in insp_args.read_text(encoding="utf-8")
            fnox_received = (
                set(fnox_names.read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
            )
            assert fnox_received == {
                "PATH",
                "HOME",
                "TMPDIR",
                "NO_PROXY",
                "no_proxy",
                "INSPECT_LOG_DIR",
                "FNOX_CONFIG_DIR",
            }
            assert insp_env.read_text(encoding="utf-8").strip() == "400"
            assert Path(insp_cwd.read_text(encoding="utf-8").strip()) != case_repo
            received = set(names.read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
            assert received == {
                "HOME",
                "TMPDIR",
                "INSPECT_LOG_DIR",
                "FNOX_CONFIG_DIR",
                *EVAL_INSPECT_FIXED_ENV,
            }
            assert "OMNIROUTE_MASTER_API_KEY" not in received
            assert set(values.read_text(encoding="utf-8").splitlines()) == {
                f"{name}={value}" for name, value in EVAL_INSPECT_FIXED_ENV.items()
            }


def test_eval_inspect_rejects_mise_dot_shim(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    repo = tmp_path / "repo"
    venv_bin = repo / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "justfile", repo / "justfile")
    (venv_bin / "inspect").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (venv_bin / "inspect").chmod(0o755)
    shims = tmp_path / "mise-home" / "shims"
    shims.mkdir(parents=True)
    fake_mise = tmp_path / "mise-bin"
    fake_mise.write_text(f"#!/bin/sh\necho '{shims}/fnox'\n", encoding="utf-8")
    fake_mise.chmod(0o755)
    os.link(fake_mise, shims / "fnox")
    os.symlink(fake_mise, tmp_path / "mise")
    dot_path = (
        f"{tmp_path}/mise-home/./shims{os.pathsep}{tmp_path}{os.pathsep}/usr/bin{os.pathsep}/bin"
    )
    res = subprocess.run(
        [just, "eval-inspect"],
        cwd=repo,
        env={**os.environ, "PATH": dot_path},
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode != 0
    assert "refusing mise shim for fnox" in res.stderr


def test_inspect_init_dotenv_blocked_by_empty_cwd_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_inspect_cwd(tmp_path, monkeypatch)
    dotenv_mod = importlib.import_module("inspect_ai._util.dotenv")
    dotenv_mod.init_dotenv()
    for key in ("ANTHROPIC_API_KEY", "HTTP_PROXY", "OPENAI_BASE_URL"):
        assert key not in os.environ, f"Parent .env leaked {key} past empty 0400 .env"


def test_eval_inspect_task_discovers_and_scores_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_inspect_cwd(tmp_path, monkeypatch)
    inspect_ai = importlib.import_module("inspect_ai")
    model_mod = importlib.import_module("inspect_ai.model")
    target = "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"
    task_file = str(REPO_ROOT / "tests" / "eval_inspect_banked.py")
    for label, output, expected in (
        ("exact", target, 1.0),
        ("extra_text", f"{target} extra", 0.0),
        ("extra_whitespace", f"\n\n{target}\t\n", 0.0),
        ("malformed_ids", "CLAUDE OPUS 5 6 GPT 6.3 ASTRA GEMINI 4 NEON", 0.0),
    ):
        mock = model_mod.get_model(
            "mockllm/model",
            custom_outputs=[
                model_mod.ModelOutput.from_content(model="mockllm/model", content=output)
            ],
        )
        logs = inspect_ai.eval(task_file, model=mock, log_dir=str(tmp_path / label), display="none")
        assert logs[0].results is not None
        assert logs[0].results.scores[0].metrics["accuracy"].value == expected, label
    for key in ("ANTHROPIC_API_KEY", "HTTP_PROXY", "OPENAI_BASE_URL"):
        assert key not in os.environ, f"Offline inspect eval leaked {key}"


def test_sota_upstream_frameworks_importable_and_clean(tmp_path: Path) -> None:
    for mod in (
        "inspect_ai",
        "openai",
        "mlflow",
        "pydantic_ai",
        "dbos",
        "mcp",
        "opentelemetry.sdk.trace",
    ):
        importlib.import_module(mod)
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    raw_banned = manifest["banned_packages"]["names"]
    assert len(raw_banned) >= 15
    banned = {name.lower().replace("-", "_") for name in raw_banned} | {"talib"}
    assert not (banned & set(sys.modules)), sorted(banned & set(sys.modules))
    mlflow = importlib.import_module("mlflow")
    prev_uri = mlflow.get_tracking_uri()
    prev_env = os.environ.get("MLFLOW_TRACKING_URI")
    try:
        mlflow.set_tracking_uri(f"sqlite:///{tmp_path / 'mlflow.db'}")
        assert isinstance(mlflow.search_experiments(), list)
    finally:
        mlflow.set_tracking_uri(prev_uri)
        if prev_env is None:
            os.environ.pop("MLFLOW_TRACKING_URI", None)
        else:
            os.environ["MLFLOW_TRACKING_URI"] = prev_env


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
    tracked = _git_tracked_files()
    non_test_py = [p for p in tracked if p.endswith(".py") and not p.startswith("tests/")]
    non_test_scripts = sorted(
        {
            *(
                p
                for p in tracked
                if p.endswith(NON_TEST_SCRIPT_SUFFIXES) and not p.startswith("tests/")
            ),
            *_non_test_shebang_files(),
        }
    )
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
    tracked_agents = sorted(p for p in tracked if _is_claude_agent_path(p))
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
            claude["advisorModel"],
            *claude["fallbackModel"],
            *claude["availableModels"],
            *claude["env"].values(),
            project_claude["model"],
            project_claude["advisorModel"],
            *project_claude["fallbackModel"],
            *project_claude["availableModels"],
            *project_claude["env"].values(),
            *agent_models,
            codex["model"],
            codex["agents"]["default_subagent_model"],
            *profile_models,
            *(model for _, model in _banked_gateway_pairs()),
            *(model for _, model in _banked_eval_pairs()),
            fleet["lead"]["model"],
            *fleet["pools"]["mac"]["primary_models"],
            *fleet["pools"]["wsl"]["primary_models"],
            fleet["local_embeddings"]["model"],
        }
    )

    payload = {
        "non_test_py_files": non_test_py,
        "non_test_script_files": non_test_scripts,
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
