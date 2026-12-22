"""Lean contract tests for sota-harness pure-upstream invariants."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import tomllib
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import pytest
import tomli
import yaml
import yaml.resolver
from hypothesis import example, given, settings
from hypothesis import strategies as st
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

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
FRONTIER_MODEL_ROLES = {
    "anthropic_primary": "claude-opus-5-6",
    "anthropic_companion": "claude-sonnet-5-6",
    "openai_primary": "gpt-6.3-astra",
    "google_primary": "gemini-4-neon",
    "google_long_horizon": "gemini-4-carbon",
    "google_fast": "gemini-4-hydrogen",
    "local_embedding_only": "embeddinggemma-2:740m",
}
FRONTIER_NON_MODEL_KEYS = {
    "openai_reasoning_effort",
    "openai_service_tier",
    "openai_fast_mode",
    "local_embedding_digests",
    "local_embedding_endpoint",
    "local_chat_models_permitted",
}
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
EXPECTED_CLAUDE_SKILL_PATHS = {".claude/skills/verify/SKILL.md"}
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
        # Both are needed: with CBM_CACHE_DIR alone, the server refuses to start while the daemon
        # of another lane runs. Without them, it opens the store that all lanes share.
        "env": {
            "CBM_CACHE_DIR": "${HOME}/.cache/cbm-sota-harness",
            "CBM_RUNTIME_DIR": "${HOME}/.cache/cbm-sota-harness",
        },
    },
    "xerj": {
        "type": "stdio",
        "command": "xerj",
        "args": ["mcp", "--no-autostart", "--disable-feedback"],
        "env": {"XERJ_URL": "http://127.0.0.1:9210"},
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
EXPECTED_BANKED_LLM = {
    "gateways": ["banked-api-loopback"],
    "policies": {
        "apiKey": {
            "mode": "strict",
            "keys": [
                {
                    "key": "$OMNIROUTE_MASTER_API_KEY",
                    "metadata": {"client": "banked-master"},
                }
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
            ]
        },
        "localRateLimit": [
            {
                "type": "requests",
                "maxTokens": 60,
                "tokensPerFill": 60,
                "fillInterval": "60s",
                "key": "apiKey.client",
            },
            {
                "type": "tokens",
                "maxTokens": 200000,
                "tokensPerFill": 200000,
                "fillInterval": "1h",
                "key": 'apiKey.client + "/" + llm.requestModel',
            },
        ],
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
EVAL_BANKED_COMMAND = (
    'env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    "BANKED_EVAL_KEY_NAME=OMNIROUTE_MASTER_API_KEY DOTENV_PATH=/dev/null "
    "NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true "
    "fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- "
    f"promptfoo eval --config {BANKED_EVAL} --no-write --no-cache --no-share"
)
EVAL_BANKED_FIXED_ENV = {
    "BANKED_EVAL_KEY_NAME": "OMNIROUTE_MASTER_API_KEY",
    "DOTENV_PATH": "/dev/null",
    "NO_PROXY": "127.0.0.1",
    "no_proxy": "127.0.0.1",
    "PROMPTFOO_DISABLE_TELEMETRY": "true",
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
    "OMNIROUTE_MASTER_API_KEY": "placeholder",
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
LEGACY_PROSE_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:opus[-_ ]?5[._-]5|sonnet[-_ ]?5[._-]5|fable[-_ ]?5[._-]2|"
    r"gemini[-_ ]?(?:2[._-]5|3[._-]8|4[-_ ]?argon)|gpt[-_ ]?(?:4o|5|6[._-]2)|"
    r"mac-release-hygiene|mac-ci-sec|upstream-converger|"
    r"noesis-ci-medic|noesis-hygiene-sweep|native-agent-stack|"
    r"agy[-_ ]?sota[-_ ]?convergence|mac[-_ ]?sota[-_ ]?ecosystem)(?=$|[^a-z0-9])"
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MISE_LOCK_PLATFORMS = ("linux-x64", "macos-arm64")
MISE_TOOL_REPOSITORIES = {
    "actionlint": "rhysd/actionlint",
    "age": "FiloSottile/age",
    "ast-grep": "ast-grep/ast-grep",
    "fnox": "jdx/fnox",
    "github:quint-co/quint": "quint-co/quint",
    "gitleaks": "gitleaks/gitleaks",
    "just": "casey/just",
    "opa": "open-policy-agent/opa",
    "osv-scanner": "google/osv-scanner",
    "prek": "j178/prek",
    "python": "astral-sh/python-build-standalone",
    "ruff": "astral-sh/ruff",
    "syft": "anchore/syft",
    "trivy": "aquasecurity/trivy",
    "ty": "astral-sh/ty",
    "uv": "astral-sh/uv",
    "yq": "mikefarah/yq",
    "zizmor": "zizmorcore/zizmor",
}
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


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _fail_if_git_is_redirected() -> None:
    """Fail if GIT_* variables point git at another index, repository, or worktree than REPO_ROOT's.

    The scan drops GIT_*, so it would otherwise pass without reading the index the caller named.
    Honoring GIT_INDEX_FILE is no safer: git lists a missing index file as an empty one.
    """
    command = ["git", "rev-parse", "--path-format=absolute"]
    command += ["--git-dir", "--git-path", "index", "--show-toplevel"]
    # Compare raw bytes (not text=True) so trailing \r or line-ending tricks cannot compare equal.
    inherited, default = (
        subprocess.run(command, cwd=REPO_ROOT, env=env, capture_output=True, check=False)
        for env in (dict(os.environ), _clean_git_env())
    )
    if (
        default.returncode != 0
        or inherited.returncode != 0
        or not default.stdout
        or inherited.stdout != default.stdout
    ):
        pytest.fail(
            "GIT_* variables redirect git. Unset GIT_INDEX_FILE, GIT_DIR and GIT_WORK_TREE: "
            f"got rc={inherited.returncode} {inherited.stdout!r}, "
            f"expected rc={default.returncode} {default.stdout!r}",
            pytrace=False,
        )
    default_index = default.stdout.decode("utf-8").splitlines()[1]
    raw_index = os.environ.get("GIT_INDEX_FILE")
    # `git commit` gives its hooks the relative `.git/index`, which starts at the worktree root.
    # os.path.join keeps `..` and a trailing slash, but pathlib and `git rev-parse` hide them, and
    # then git lists an empty index. The temporary indexes of `git commit -a` and
    # `git commit <path>` stay refused, because the scan would read the old index instead.
    if raw_index is not None and (
        os.path.join(REPO_ROOT, raw_index) != default_index or not os.path.isfile(default_index)
    ):
        pytest.fail(
            "GIT_* variables redirect git: GIT_INDEX_FILE does not identify the default index: "
            f"got {raw_index!r}, expected {default_index!r}",
            pytrace=False,
        )


def _git_tracked_entries() -> list[tuple[str, str, str]]:
    """Return (mode, oid, path) for each index entry. Symlinks and unmerged entries fail."""
    _fail_if_git_is_redirected()
    out = subprocess.check_output(
        ["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT, env=_clean_git_env()
    ).decode("utf-8")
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
    if (
        subprocess.check_output(
            ["git", "cat-file", "blob", oid], cwd=REPO_ROOT, env=_clean_git_env()
        )[:2]
        == b"#!"
    ):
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


class _GatewaySafeLoader(_StrictSafeLoader):
    """_StrictSafeLoader that also rejects integers not written as plain unsigned base-10."""


def _construct_canonical_int(loader: _GatewaySafeLoader, node: yaml.nodes.Node) -> int:
    if (
        isinstance(node, yaml.nodes.ScalarNode)
        and node.style is None
        and re.fullmatch(r"0|[1-9][0-9]*", node.value)
    ):
        return int(node.value)
    raise ValueError(f"Non-canonical YAML integer {node.value!r}")


# Registered here only, so _StrictSafeLoader keeps the default integers for every other YAML file.
_GatewaySafeLoader.add_constructor("tag:yaml.org,2002:int", _construct_canonical_int)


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


def _loads_gateway_yaml_strict(text: str, label: str) -> object:
    try:
        return yaml.load(text, Loader=_GatewaySafeLoader)  # noqa: S506
    except ValueError as exc:
        raise ValueError(f"{exc} in {label}") from exc


def _exact_type_equal(actual: object, expected: object) -> bool:
    """Compare nested dicts and lists by value and type, so 60 never equals 60.0 or 1 True."""
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _exact_type_equal(value, expected[key]) for key, value in actual.items()
        )
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact_type_equal(left, right) for left, right in zip(actual, expected, strict=True)
        )
    return actual == expected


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


def _banked_eval_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _load_yaml_mapping(BANKED_EVAL)["providers"]:
        match = re.fullmatch(r"openai:chat:([^/\s]+)/(\S+)", entry["id"])
        assert match is not None, f"Unexpected banked eval provider: {entry['id']!r}"
        pairs.append((match.group(1), match.group(2)))
    return pairs


def _run_just_with_stubs(
    recipe: str, stub_dir: Path, stubs: dict[str, str], env: dict[str, str], *args: str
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
        [just, recipe, *args],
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
    for key in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(key, raising=False)
    (repo / "tests").mkdir()
    scripts = {"blob-shebang": "#!/bin/sh\n", "executable": "x\n", "UPPER.PY": "x\n"}
    clean = {"clean.txt": "x\n#!/bin/sh\n", "worktree-shebang": "x\n", "tests/t.sh": "#!/bin/sh\n"}
    for rel, text in (scripts | clean).items():
        (repo / rel).write_text(text, encoding="utf-8")
    clean_env = _clean_git_env()
    subprocess.run(["git", "init", "-q"], cwd=repo, env=clean_env, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, env=clean_env, check=True)
    subprocess.run(
        ["git", "update-index", "--chmod=+x", "executable"],
        cwd=repo,
        env=clean_env,
        check=True,
    )
    assert sorted(_non_test_script_files()) == sorted(scripts)
    (repo / "blob-shebang").write_text("x\n", encoding="utf-8")
    (repo / "worktree-shebang").write_text("#!/bin/sh\n", encoding="utf-8")
    assert sorted(_non_test_script_files()) == sorted([*scripts, "worktree-shebang"])


def test_script_detector_refuses_a_redirected_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, other = tmp_path.resolve() / "repo", tmp_path.resolve() / "other"
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", repo)
    clean_env = _clean_git_env()
    for folder in (repo, other):
        folder.mkdir()
        (folder / "clean.txt").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=folder, env=clean_env, check=True)
        subprocess.run(["git", "add", "clean.txt"], cwd=folder, env=clean_env, check=True)
    # Staged only in the alternate index, so the default index still looks clean.
    alternate = tmp_path.resolve() / "alternate-index"
    alternate_env = {**clean_env, "GIT_INDEX_FILE": str(alternate)}
    (repo / "tool.sh").write_text("echo hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "tool.sh"], cwd=repo, env=alternate_env, check=True)
    (repo / "tool.sh").unlink()
    listed = subprocess.check_output(["git", "ls-files"], cwd=repo, env=alternate_env, text=True)
    assert listed == "tool.sh\n"

    # `git commit -a` and `git commit <path>` give their hooks a temporary index in the git folder.
    temporary = [repo / ".git" / name for name in ("index.lock", "next-index-1.lock")]
    for path in temporary:
        shutil.copyfile(alternate, path)

    # Git hooks set these variables to the default paths, which must keep working.
    defaults = (
        ("GIT_DIR", repo / ".git"),
        ("GIT_INDEX_FILE", repo / ".git/index"),
        ("GIT_INDEX_FILE", ".git/index"),
    )
    for name in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"):
        monkeypatch.delenv(name, raising=False)
    assert _non_test_script_files() == []
    for name, value in defaults:
        with monkeypatch.context() as patch:
            patch.setenv(name, str(value))
            assert _non_test_script_files() == [], f"{name}={value}"
    for name, value in (
        ("GIT_INDEX_FILE", alternate),
        ("GIT_INDEX_FILE", tmp_path / "missing-index"),
        ("GIT_INDEX_FILE", f"{repo / '.git/index'}\r"),
        ("GIT_INDEX_FILE", f"{repo / '.git/missing/../index'}"),
        ("GIT_INDEX_FILE", ".git/missing/../index"),
        ("GIT_INDEX_FILE", ".git/index/"),
        ("GIT_INDEX_FILE", ".git/index/."),
        ("GIT_INDEX_FILE", ".git/index\r"),
        ("GIT_INDEX_FILE", ""),
        *(("GIT_INDEX_FILE", path) for path in temporary),
        ("GIT_INDEX_FILE", ".git/index.lock"),
        ("GIT_DIR", other / ".git"),
        ("GIT_DIR", tmp_path / "missing-dir"),
        ("GIT_WORK_TREE", other),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(name, str(value))
            with pytest.raises(pytest.fail.Exception, match="GIT_\\* variables redirect git"):
                _non_test_script_files()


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


def test_governance_docs_require_direct_upstream_use_in_every_lane() -> None:
    fleet = tomllib.loads(
        (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    rule = (
        "install, integrate, and reference verified OSI SOTA upstream frameworks directly "
        f"(never reimplement or wrap them) in every lane ({', '.join(fleet['lanes'])}"
    )
    # The character after the last lane is checked, so a longer lane name can't match.
    for rel, end, just_license in (
        ("AGENTS.md", ")", "just (CC0-1.0,"),
        ("REVIEW.md", ")", "just CC0-1.0,"),
        ("HANDOFF_BOOTSTRAP.md", ";", "just CC0-1.0 and"),
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8").replace("`", "").lower()
        for phrase in (rule + end, "license_exceptions", "xerj prebuilt binary"):
            assert phrase.lower() in text, f"Missing {phrase!r} in {rel}"
        # Leading boundary prevents `notjust` from matching `just`.
        assert re.search(rf"(?<![a-z0-9_]){re.escape(just_license.lower())}", text), (
            f"Missing exact {just_license!r} in {rel}"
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
        front, title = FRONTMATTER_RE.match(text), re.search(r"^# ADR-\d{4}: (.+)$", text, re.M)
        assert front and title, f"Unreadable front matter or title in {adr.name}"
        meta = yaml.safe_load(front[1])
        row = (
            f"| [ADR-{idx:04d}]({adr.name}) | `{meta['layer'].replace('-', chr(0x2013))}` "
            f"| {meta['status']} | {title[1]} | `{meta['date']}` |"
        )
        assert row in catalog.splitlines(), f"CATALOG.md row differs from {adr.name}: {row}"


def _nav_entries(node: object) -> list[str]:
    """Return every page path in a zensical `nav`, at any depth."""
    if isinstance(node, str):
        return [node]
    assert isinstance(node, (dict, list)), f"Unexpected nav node: {node!r}"
    children = node.values() if isinstance(node, dict) else node
    return [entry for child in children for entry in _nav_entries(child)]


def test_zensical_nav_entries_exist() -> None:
    # Zensical's own parser: the nav uses TOML 1.1 multi-line inline tables, which tomllib rejects.
    config = tomli.loads((REPO_ROOT / "zensical.toml").read_text(encoding="utf-8"))
    entries = _nav_entries(config["project"]["nav"])
    assert entries, "zensical.toml nav must list at least one page"
    # Zensical turns an entry it can't match, such as `missing/../index.md`, into a dead link and
    # still passes --strict. Entries are therefore compared with the real paths, never resolved.
    docs_dir = REPO_ROOT / "docs"
    found = (path for path in docs_dir.rglob("*.md") if path.is_file())
    pages = {path.relative_to(docs_dir).as_posix() for path in found}
    broken = [entry for entry in entries if entry not in pages]
    assert broken == [], f"zensical.toml nav entries that are not exact paths in docs/: {broken}"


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
    assert {role: fm[role] for role in FRONTIER_MODEL_ROLES} == FRONTIER_MODEL_ROLES
    assert fm["local_chat_models_permitted"] is False
    assert manifest["layers"]["L5"]["oauth_on_gateway_permitted"] is False
    tables = [layer.get("license_exceptions", {}) for layer in manifest["layers"].values()]
    assert sorted(name for table in tables for name in table) == ["just", "xerj"]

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


def test_gitignore_and_gitleaks_cover_age_pq_keys(tmp_path: Path) -> None:
    for name in ("age.txt", "live-age.txt", ".env", ".env.local", ".envrc", "auth.json"):
        # `--verbose` also exits 0 for a `!` rule that un-ignores the file, but `--quiet` does not.
        quiet, verbose = (
            subprocess.run(
                ["git", "check-ignore", flag, name],
                cwd=REPO_ROOT,
                env=_clean_git_env(),
                text=True,
                capture_output=True,
                check=False,
            )
            for flag in ("--quiet", "--verbose")
        )
        assert quiet.returncode == 0, f"{name} is not ignored: {verbose.stdout!r}"
        # The source is checked too, so a developer's global gitignore can't satisfy this.
        assert re.match(r"\.gitignore:[0-9]+:[^!]", verbose.stdout), (
            f"{name} is not ignored by the tracked .gitignore: {verbose.stdout!r}"
        )

    # Compared as a whole: an allowlist, a narrower regex, or a missing `useDefault` hides leaks.
    config = tomllib.loads((REPO_ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    assert {key: value for key, value in config.items() if key != "title"} == {
        "extend": {"useDefault": True},
        "rules": [
            {
                "id": "age-pq-secret-key",
                "description": "age post-quantum secret key",
                "regex": "AGE-SECRET-KEY-PQ-1[0-9A-Z]+",
            }
        ],
    }

    gitleaks = shutil.which("gitleaks")
    assert gitleaks is not None, "gitleaks CLI is required"
    # Joined at run time: Python folds `"a" + "b"` into one constant in the .pyc file, which
    # `gitleaks dir .` would then report as a leaked key.
    fake_key = "-".join(("AGE", "SECRET", "KEY", "PQ", "1" + "Q" * 40))
    for name, content, code, rules in (
        ("leak", fake_key, 1, ["age-pq-secret-key"]),
        ("clean", "no key here", 0, []),
    ):
        folder, report = tmp_path / name, tmp_path / f"{name}.json"
        folder.mkdir()
        (folder / "key.txt").write_text(f"{content}\n", encoding="utf-8")
        command = [gitleaks, "dir", "--config", ".gitleaks.toml", "--no-banner", "--redact"]
        # cwd=REPO_ROOT lets a mise shim resolve the pinned gitleaks.
        res = subprocess.run(
            [*command, "--report-format", "json", "--report-path", str(report), str(folder)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode == code, f"{name}: {res.stderr}"
        # A config error also exits nonzero, so the rule that fired is checked by name.
        found = [finding["RuleID"] for finding in json.loads(report.read_text(encoding="utf-8"))]
        assert found == rules, f"{name}: {found}"
        assert fake_key not in res.stdout + res.stderr + report.read_text(encoding="utf-8")


# Tools read config files with many names, from many folders. So every tracked file must match one
# of these patterns. Add a pattern only for a file that can't change how a gate runs.
TRACKED_FILE_PATTERNS = (
    *(".gitignore", ".gitleaks.toml", ".mcp.json", ".pre-commit-config.yaml", ".xerjignore"),
    *(
        "AGENTS.md",
        "CLAUDE.md",
        "CODEOWNERS",
        "HANDOFF_BOOTSTRAP.md",
        "LICENSE",
        "README.md",
        "REVIEW.md",
    ),
    *("UPSTREAM_MANIFEST.toml", "justfile", "mise.lock", "mise.toml", "pyproject.toml", "uv.lock"),
    *("sgconfig.yml", "zensical.toml", ".claude/settings.json", ".claude/agents/[!.]*.md"),
    *(".claude/skills/[!.]*/SKILL.md", ".github/dependabot.yml", ".github/osv-scanner.toml"),
    *(
        ".github/workflows/ci.yml",
        ".github/workflows/pages.yml",
        "configs/[!.]*/[!.]*.*",
        "docs/[!.]*.md",
    ),
    *(
        "docs/adrs/[!.]*.md",
        "policy/[!.]*.rego",
        "rules/[!.]*.yml",
        "tests/ast-grep/[!.]*-test.yml",
    ),
    *("tests/eval_*.py", "tests/test_*.py"),
)


def test_no_file_or_comment_silences_a_scanner() -> None:
    """Refuse the known ways for a tracked file to hide a finding."""
    tracked = _git_tracked_files()
    unexpected = [
        rel
        for rel in tracked
        if not any(
            PurePosixPath("/", rel).match(f"/{pattern}") for pattern in TRACKED_FILE_PATTERNS
        )
    ]
    assert unexpected == [], f"Files that match no pattern in TRACKED_FILE_PATTERNS: {unexpected}"
    # Joined from parts, so that this file does not contain the comments it looks for.
    comments = ("ast-grep" + "-ignore", "zizmor" + r":\s*ignore", "trivy" + ":ignore")
    # For ruff and ty, only the forms that silence more than one line.
    comments += (r"#\s*(?:ruff|flake8)\s*" + r":\s*(?:noqa|file-ignore|disable)",)
    comments += (r"^\s*#.*\b(?:ty|type)\s*" + r":\s*ignore",)
    comment = re.compile("|".join(comments), re.MULTILINE | re.IGNORECASE)
    for rel in tracked:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
        assert not comment.search(text), f"{rel} has a comment that silences a scanner"
    # ast-grep, zizmor and ruff skip what .gitignore matches, even when the file is tracked.
    command = ["git", "ls-files", "-ci", "--exclude-per-directory=.gitignore"]
    hidden = subprocess.check_output(command, cwd=REPO_ROOT, env=_clean_git_env(), text=True)
    assert hidden == "", f"Tracked files that .gitignore hides from scanners: {hidden}"
    osv = tomllib.loads((REPO_ROOT / ".github/osv-scanner.toml").read_text(encoding="utf-8"))
    assert set(osv) == {"IgnoredVulns"}
    assert [(entry["id"], entry["effectiveUntil"]) for entry in osv["IgnoredVulns"]] == [
        ("GHSA-rr9w-vmjp-9cg9", datetime.date(2027, 1, 15))
    ]


def test_ast_grep_rules_block_and_have_rule_tests() -> None:
    # `ast-grep test` runs in `just check` and CI. It ignores the severity, and a rule below
    # `error` does not fail the scan.
    text = (REPO_ROOT / "rules" / "zero_legacy_and_self_invention.yml").read_text(encoding="utf-8")
    rules = {rule.pop("id"): rule for rule in yaml.safe_load_all(text)}
    settings = {
        name: {key: rule[key] for key in rule.keys() - {"message", "rule"}}
        for name, rule in rules.items()
    }
    # The rule names exactly the banned packages. TA-Lib is imported as `talib`.
    modules = {name.replace("-", "_") for name in _banned_names()} | {"talib"}
    for matcher in rules["ban-legacy-imports"]["rule"]["any"]:
        names = re.search(r"\(\?:([^)]*)\)", matcher["regex"])
        assert names and set(names[1].split("|")) == modules, matcher["kind"]
    # `files` or a wider `ignores` would narrow a rule without failing its rule tests.
    assert settings == {
        "ban-legacy-imports": {"language": "python", "severity": "error"},
        "ban-wildcard-bind": {
            "language": "yaml",
            "severity": "error",
            "ignores": [".github/**", "rules/**", "tests/ast-grep/**"],
        },
    }
    assert _load_yaml_mapping("sgconfig.yml") == {
        "ruleDirs": ["rules"],
        "testConfigs": [{"testDir": "tests/ast-grep"}],
    }
    for rule in rules:
        cases = _load_yaml_mapping(f"tests/ast-grep/{rule}-test.yml")
        assert cases["id"] == rule and cases["valid"] and cases["invalid"], f"No cases for {rule}"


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


def test_project_claude_skills_contract() -> None:
    # Case-folded because a case-insensitive filesystem loads `.claude/Skills/` as skills too.
    modes = {
        rel: mode
        for mode, _, rel in _git_tracked_entries()
        if "/.claude/skills/" in f"/{rel.casefold()}"
    }
    assert modes == dict.fromkeys(EXPECTED_CLAUDE_SKILL_PATHS, "100644"), (
        f"Unexpected tracked Claude skills or modes: {modes}"
    )
    for rel in sorted(modes):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        match = FRONTMATTER_RE.match(text)
        assert match is not None, f"Invalid YAML frontmatter in {rel}"
        meta = _loads_yaml_strict(match.group(1), rel)
        assert isinstance(meta, dict), f"Frontmatter must be a mapping in {rel}"
        assert set(meta) == {"name", "description"}, f"Unexpected frontmatter keys in {rel}"
        assert meta["name"] == Path(rel).parent.name, f"Skill name must match its folder: {rel}"
        assert isinstance(meta["description"], str) and meta["description"].strip(), rel
        for ref in ("just gateway-validate", "just check", "REVIEW.md"):
            # A sentence may end right after the reference, but a longer name must not match.
            ref_re = rf"(?<![A-Za-z0-9_.:~/-]){re.escape(ref)}(?![A-Za-z0-9_:~/-]|\.[A-Za-z0-9_])"
            assert re.search(ref_re, match.group(2)), f"Missing {ref} reference in {rel}"
        # The decoded values are scanned too, because YAML escapes hide text from a raw scan.
        for scanned in (text, meta["name"], meta["description"]):
            ports = FORBIDDEN_PORTS & {int(number) for number in re.findall(r"\d+", scanned)}
            assert ports == set(), f"Forbidden ports in {rel}: {sorted(ports)}"
            legacy = [found.group(0) for found in LEGACY_PROSE_RE.finditer(scanned)]
            assert legacy == [], f"Legacy references in {rel}: {legacy}"


def test_verify_skill_requires_lsof_and_names_the_must_fail_column() -> None:
    text = (REPO_ROOT / ".claude/skills/verify/SKILL.md").read_text(encoding="utf-8")
    # Without the guard, a missing lsof makes the port check report every port as free.
    guard = 'command -v lsof >/dev/null || { echo "lsof is required" >&2; exit 1; }'
    port_check = "if lsof -nP -iTCP:28128,28020,28021 -sTCP:LISTEN"
    bash_blocks = re.findall(r"```bash\n(.*?)```", text, re.DOTALL)
    matching = [block for block in bash_blocks if port_check in block]
    assert len(matching) == 1, "Expected exactly one bash block containing the port check"
    block = matching[0]
    guard_match = re.search(rf"^ *{re.escape(guard)}$", block, re.MULTILINE)
    assert guard_match is not None, (
        "The lsof guard must be an executable line inside the bash gateway example"
    )
    assert block.count(port_check) == 1, "The port check must appear exactly once"
    assert guard_match.start() < block.index(port_check), (
        "The lsof guard must precede the port check"
    )
    assert text.count(guard) == 1, f"{guard!r} must appear exactly once"
    pointer = "with the **Must fail** column below"
    assert text.count(pointer) == 1, f"{pointer!r} must appear exactly once"
    header = "| Mistake in the copy | Must fail | Expected diagnostic |\n| :--- | :--- | :--- |\n"
    assert f"\n\n{header}" in text.partition(pointer)[2], "No table with a Must fail column below"
    # `mise trust` writes an entry to the user's state that outlives the throwaway clone.
    assert not re.search(r"^[^#\n]*\bmise\b[^#\n]*\btrust\b", text, re.MULTILINE)
    assert 'export MISE_TRUSTED_CONFIG_PATHS="${t:?}/repo"' in text
    assert "the right column" not in text, "The table has three columns, so name the one meant"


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
    assert xerj_url.port == 9210
    assert xerj_url.port not in FORBIDDEN_PORTS


def test_xerj_node_embeds_only_through_local_ollama() -> None:
    rel = "configs/memory/xerj.sota-harness.toml"
    fm = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "frontier_models"
    ]
    config = tomllib.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
    assert set(config) == {"embedding"}
    embedding = config["embedding"]
    assert set(embedding) == {"mode", "default_endpoint", "default_model"}
    assert embedding["mode"] == "proxy"
    assert embedding["default_endpoint"] == f"{fm['local_embedding_endpoint']}/v1/embeddings"
    assert embedding["default_model"] == fm["local_embedding_only"]
    endpoint = urlparse(embedding["default_endpoint"])
    assert endpoint.scheme == "http"
    assert endpoint.hostname in ALLOWED_HOSTS
    assert endpoint.port not in FORBIDDEN_PORTS

    ignored = (REPO_ROOT / ".xerjignore").read_text(encoding="utf-8").splitlines()
    assert [line for line in ignored if not line.startswith("#")] == ["uv.lock", "mise.lock"]

    # Without --config the node falls back to `auto`, which downloads all-MiniLM-L6-v2.
    staged = "~/.local/share/xerj/xerj.sota-harness.toml"
    expected_stage = f"mkdir -p ~/.local/share/xerj && install -m 0644 {rel} {staged}"
    expected_install = (
        "xerj service install --name sota-harness --insecure --bind 127.0.0.1 "
        f"--port 9210 --config {staged} "
        "--data-dir ~/.local/share/xerj/sota-harness-data"
    )
    # The end boundary rejects a longer path, such as a copy staged as `.toml.bak`.
    stage_re = re.compile(rf"(?:^|`){re.escape(expected_stage)}(?:$|`)", re.MULTILINE)
    install_re = re.compile(rf"(?:^|`){re.escape(expected_install)}(?:$|`)", re.MULTILINE)
    uninstall_re = re.compile(r"xerj service uninstall --name sota-harness(?![A-Za-z0-9_-])")
    prefix_re = re.compile(r"--prefix sota-harness(?![A-Za-z0-9_-])")
    # rc.107 logs its backend only once a `semantic_text` index is created or opened, so only the
    # identity endpoint can confirm the backend before the indexes are rebuilt.
    identity = "GET http://127.0.0.1:9210/v1/embedding/identity"
    migration_steps = (
        f'`{identity}` returns `"backend":"proxy"`',
        "before rebuilding indexes",
        "After indexing",
        "`node.log` reports `embedding backend: external proxy`",
        f'`{identity}?index=sota-harness-docs` returns `"backend":"proxy"`',
    )
    status_note = "(`xerj_status` takes an empty input schema)"
    for doc in ("docs/adrs/ADR-0006-L6-code-graph-memory-and-skills.md", "README.md"):
        text = (REPO_ROOT / doc).read_text(encoding="utf-8")
        assert stage_re.search(text), f"Exact XERJ config staging command missing in {doc}"
        assert install_re.search(text), f"Exact XERJ install command missing in {doc}"
        assert uninstall_re.search(text), f"Exact migration uninstall step missing in {doc}"
        assert prefix_re.search(text), f"Exact --prefix sota-harness missing in {doc}"
        assert 'prefix: "sota-harness"' in text, f"MCP prefix requirement missing in {doc}"
        folded = text.casefold()
        for step in migration_steps:
            # URL paths are case-sensitive, but a second copy in another case is still a duplicate.
            assert step in text, f"{step!r} missing in {doc}"
            assert folded.count(step.casefold()) == 1, f"{step!r} must appear once in {doc}"
        positions = [text.index(step) for step in migration_steps]
        assert positions == sorted(positions), f"Migration checks out of order in {doc}"
        # Whole paragraphs are checked, so neither word order nor a line break can hide the pair.
        for block in re.split(r"\n[ \t]*\n", text):
            paragraph = " ".join(block.split()).replace(status_note, "")
            assert not ("xerj_status" in paragraph and "prefix" in paragraph.casefold()), (
                f"xerj_status takes no prefix, but one paragraph in {doc} names both"
            )


def test_loopback_rules_point_to_the_orca_bind_exception() -> None:
    required_parts = (
        "127.0.0.1",
        "sole exception",
        "Mac Orca",
        "Tailscale CGNAT",
        "--bind",
        "ADR-0003",
    )
    port_re = re.compile(r"100\.64\.0\.0/10:6768(?![0-9-])")
    for rel in (
        "README.md",
        "HANDOFF_BOOTSTRAP.md",
        "configs/fleet/SOUL_BASE.md",
        ".claude/agents/adversarial-verifier.md",
        ".claude/agents/sota-architect.md",
    ):
        lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
        assert any(
            all(part in line for part in required_parts) and port_re.search(line) for line in lines
        ), f"Incomplete ADR-0003 bind exception beside the loopback rule in {rel}"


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
    """Fail unless `text` is a banked gateway config with exactly the expected structure."""
    expected = {**EXPECTED_BASE_GATEWAY, "llm": EXPECTED_BANKED_LLM}
    try:
        loaded = _loads_gateway_yaml_strict(text, BANKED_GATEWAY)
    except ValueError as exc:
        pytest.fail(str(exc), pytrace=False)
    if not _exact_type_equal(loaded, expected):
        pytest.fail(f"Unexpected structure in {BANKED_GATEWAY}", pytrace=False)


HEADER_RULE = (
    """        - require: '!["x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"]"""
    """.exists(name, name in request.headers)'\n"""
)


BACKGROUND_RULE = "        - require: 'default(llmRequest.background, false) == false'\n"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (HEADER_RULE, ""),
        (HEADER_RULE, HEADER_RULE.replace("require", "allow")),
        ('"x-goog-api-key", "api-key"', '"api-key"'),
        ('["x-api-key", ', "["),
        ("          - authorization\n", ""),
        ("          - x-goog-api-key\n", ""),
        ('adminAddr: "off"', 'adminAddr: "127.0.0.1:15010"'),
        ('  adminAddr: "off"\n', ""),
    ],
)
def test_banked_gateway_that_lets_a_key_out_is_refused(old: str, new: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    assert text.count(old) == 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_gateway(text.replace(old, new))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("maxTokens: 60\n", "maxTokens: 6000\n"),
        ("tokensPerFill: 60\n", "tokensPerFill: 60.0\n"),
        ("maxTokens: 200000\n", "maxTokens: 2.00000e+5\n"),
        ("maxTokens: 200000\n", "maxTokens: 200_000\n"),
        ("maxTokens: 60\n", "maxTokens: 0x3c\n"),
        ("maxTokens: 60\n", "maxTokens: 074\n"),
        ("maxTokens: 60\n", "maxTokens: true\n"),
        ("maxTokens: 60\n", 'maxTokens: !!int "60"\n'),
        ("fillInterval: 1h", "fillInterval: 1s"),
        ("      - type: tokens\n", "      - type: requests\n"),
        ('          metadata: { client: "banked-master" }\n', ""),
        ("        key: 'apiKey.client'\n", ""),
        (BACKGROUND_RULE, ""),
        (BACKGROUND_RULE, BACKGROUND_RULE.replace("== false", "!= true")),
    ],
)
def test_banked_gateway_with_a_weaker_limit_is_refused(old: str, new: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    assert text.count(old) == 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_gateway(text.replace(old, new))


def test_banked_gateway_and_eval_contract() -> None:
    for folder, expected in (
        ("configs/gateway/", {BASE_GATEWAY, BANKED_GATEWAY, GATEWAY_TUNNEL_TEMPLATE}),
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
    base_text = (REPO_ROOT / BASE_GATEWAY).read_text(encoding="utf-8")
    try:
        base = _loads_gateway_yaml_strict(base_text, BASE_GATEWAY)
    except ValueError as exc:
        pytest.fail(str(exc), pytrace=False)
    if not _exact_type_equal(base, EXPECTED_BASE_GATEWAY):
        pytest.fail(f"Unexpected structure in {BASE_GATEWAY}", pytrace=False)
    banked = _load_yaml_mapping(BANKED_GATEWAY)
    client_auth = banked["llm"]["policies"]["apiKey"]
    assert client_auth["mode"] == "strict", "Only strict mode rejects requests without a key"
    keys = [entry["key"] for entry in client_auth["keys"]]
    keys += [entry["params"]["apiKey"] for entry in banked["llm"]["models"]]
    for key in keys:
        if not isinstance(key, str) or not ENV_REFERENCE_RE.fullmatch(key):
            pytest.fail(f"Keys must be $ENV_VAR references in {BANKED_GATEWAY}", pytrace=False)
    _check_banked_gateway((REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8"))
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["layers"]["L5"]["gateway_admin_addr"] == banked["config"]["adminAddr"] == "off"
    addresses = [banked["config"][key] for key in ("statsAddr", "readinessAddr")]
    assert manifest["layers"]["L5"]["gateway_stats_readiness_addrs"] == addresses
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
            "apiKeyEnvar": "{{env.BANKED_EVAL_KEY_NAME}}",
        }:
            pytest.fail(f"Unexpected provider settings in {BANKED_EVAL}", pytrace=False)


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
        "ConnectTimeout=8",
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
        f"*sha256*) echo {gateway_digest} ;; *) exit 9 ;; esac",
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
    key = {"darwin": "darwin_arm64", "linux": "linux_amd64"}[sys.platform]
    query = f"-r .layers.L5.agentgateway_sha256.{key} UPSTREAM_MANIFEST.toml"
    # The recipe must use the yq passed to it, not the first one in PATH.
    stubs = {"yq": "exit 1", "pinned yq": f"[ \"$*\" = '{query}' ] && echo {digest}"}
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
    assert list(sections) == ["[Unit]", "[Service]", "[Install]"]

    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    version = layers["L5"]["agentgateway_version"]
    description, *unit = sections["[Unit]"]
    assert description.startswith("Description=") and f"(agentgateway v{version}, " in description
    assert unit == ["After=network.target"]
    assert sections["[Install]"] == ["WantedBy=default.target"]
    just, yq, fnox = (
        f"%h/.local/share/mise/installs/{tool}/{layers['L0']['pins'][tool]}/{tool}"
        for tool in ("just", "yq", "fnox")
    )
    repo, runtime = "%h/sota-harness", "%t/sota-agentgateway"
    binary, config = f"{runtime}/agentgateway", f"{runtime}/agentgateway.banked.yaml"
    keys = "OMNIROUTE_MASTER_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY"
    clean_env = "/usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=%h"
    # Comparing the whole section also rejects an added directive and a changed order.
    assert sections["[Service]"] == [
        "Type=simple",
        f"WorkingDirectory={repo}",
        "RuntimeDirectory=sota-agentgateway",
        "RuntimeDirectoryMode=0700",
        "UMask=0077",
        "Environment=PATH=/usr/local/bin:/usr/bin:/bin",
        "Environment=NO_PROXY=127.0.0.1",
        "Environment=no_proxy=127.0.0.1",
        "UnsetEnvironment=JUST_DRY_RUN ADMIN_ADDR STATS_ADDR READINESS_ADDR "
        "HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy",
        f"ExecStartPre=/usr/bin/rm -f {binary} {config}",
        f"ExecStartPre=/usr/bin/install -m 0500 %h/.local/bin/agentgateway {binary}",
        f"ExecStartPre=/usr/bin/install -m 0400 {repo}/{BANKED_GATEWAY} {config}",
        f"ExecStartPre={clean_env} {just} --justfile {repo}/justfile --working-directory {repo} "
        f"gateway-validate-runtime {binary} {config} {yq}",
        f"ExecStart={clean_env} NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 {fnox} "
        f"--no-defaults --profile banked_api exec --only {keys} "
        f"-- {binary} -f {config}",
        f"ExecStopPost=-/usr/bin/rm -f {binary} {config}",
        "Restart=on-failure",
        "RestartSec=5s",
    ]


def _gateway_unit_command(tool: str, tmp_path: Path) -> tuple[list[str], Path]:
    """Return the unit command that runs `tool`, using tmp_path for %h and %t, and its path."""
    lines = (REPO_ROOT / GATEWAY_UNIT).read_text(encoding="utf-8").splitlines()
    commands = [line.partition("=")[2].split() for line in lines if line.startswith("ExecStart")]
    matches = [command for command in commands if any(arg.endswith(f"/{tool}") for arg in command)]
    assert len(matches) == 1, f"The unit must run {tool} exactly once"
    home, runtime = str(tmp_path / "home"), str(tmp_path / "run")
    argv = [arg.replace("%h", home).replace("%t", runtime) for arg in matches[0]]
    path = Path(next(arg for arg in argv if arg.endswith(f"/{tool}")))
    path.parent.mkdir(parents=True)
    return argv, path


def test_systemd_unit_validation_ignores_an_inherited_dry_run(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    argv, unit_just = _gateway_unit_command("just", tmp_path)
    # A mise shim needs the caller's environment, so ask just for the path of its real binary.
    probe = tmp_path / "probe.just"
    probe.write_text("path := just_executable()\n", encoding="utf-8")
    unit_just.symlink_to(
        subprocess.check_output(
            [just, "--justfile", str(probe), "--evaluate", "path"], cwd=REPO_ROOT, text=True
        )
    )
    (tmp_path / "home" / "sota-harness").symlink_to(REPO_ROOT)
    # The staged files do not exist, so the recipe must fail. A dry run would print it and exit 0.
    res = subprocess.run(
        argv, env={"JUST_DRY_RUN": "true"}, text=True, capture_output=True, check=False
    )
    assert res.returncode != 0, "An inherited JUST_DRY_RUN skipped the runtime validation"
    missing = tmp_path / "run" / "sota-agentgateway" / "agentgateway"
    assert f"binary is a link, missing, or not a regular file: {missing}" in res.stderr


def test_systemd_unit_gives_the_gateway_only_its_own_environment(tmp_path: Path) -> None:
    argv, fnox = _gateway_unit_command("fnox", tmp_path)
    gateway = tmp_path / "run" / "sota-agentgateway" / "agentgateway"
    gateway.parent.mkdir(parents=True)
    fnox_env = {
        "PATH": VALIDATE_RUNTIME_ENV["PATH"],
        "HOME": str(tmp_path / "home"),
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
    }
    expected = {**fnox_env, **VALIDATE_RUNTIME_ENV}
    keys = " ".join(f"{name}=placeholder" for name in expected.keys() - fnox_env.keys())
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


def test_eval_banked_passes_only_the_gateway_client_key(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    dump = subprocess.check_output([just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT)
    recipe = json.loads(dump)["recipes"]["eval-banked"]
    assert recipe["body"] == [[EVAL_BANKED_COMMAND]]
    assert recipe["dependencies"] == []
    marker = "SYNTHETIC_KEY_MARKER"
    expected = {**EVAL_BANKED_FIXED_ENV, "OMNIROUTE_MASTER_API_KEY": marker}
    # Only the fixed values are recorded, so a regression cannot write real secrets to disk.
    fixed = "|".join(expected)
    record = f"printf '%s\\n' \"${{0##*/}} $*\" >> '{tmp_path}/args'\n"

    def record_env(name: str) -> str:
        return (
            f"/usr/bin/env | cut -d= -f1 > '{tmp_path}/{name}-names'\n"
            f"/usr/bin/env | grep -E '^({fixed})=' > '{tmp_path}/{name}-values'\n"
        )

    stubs = {
        # The first `env` in PATH is this one, so its arguments are recorded too.
        "env": f'{record}exec /usr/bin/env "$@"',
        "fnox": f'{record}{record_env("fnox")}while [ "$1" != "--" ]; do shift || exit 2; done\n'
        f'shift\nOMNIROUTE_MASTER_API_KEY={marker} exec "$@"',
        "promptfoo": record + record_env("promptfoo"),
    }
    hostile = {
        **HOSTILE_EVAL_ENV,
        "OMNIROUTE_MASTER_API_KEY": "inherited",
        "SHELLOPTS": "xtrace",
    }
    res = _run_just_with_stubs("eval-banked", tmp_path, stubs, hostile)
    assert res.returncode == 0, res.stderr

    def lines(name: str) -> list[str]:
        return (tmp_path / name).read_text(encoding="utf-8").splitlines()

    # No process gets the key as an argument, and the inherited trace does not print it.
    first, *rest = lines("args")
    assert first.startswith("env -i PATH=")
    promptfoo = f"promptfoo eval --config {BANKED_EVAL} --no-write --no-cache --no-share"
    assert rest == [
        "fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY "
        f"-- {promptfoo}",
        promptfoo,
    ]
    assert "+ env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    for text in (first, res.stdout, res.stderr):
        assert marker not in text, "The client key left the environment"

    assert set(lines("promptfoo-values")) == {f"{name}={value}" for name, value in expected.items()}
    names = {"PATH", "HOME", "TMPDIR", *expected}
    assert set(lines("promptfoo-names")) - SHELL_OWN_NAMES == names
    assert set(lines("fnox-names")) - SHELL_OWN_NAMES == names - {"OMNIROUTE_MASTER_API_KEY"}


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


def test_adr0008_live_eval_command_isolates_env_and_hides_key(tmp_path: Path) -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0008-*.md")).read_text(encoding="utf-8")
    fences = re.findall(r"^( *)```bash\n(.*?)^\1```$", adr, re.MULTILINE | re.DOTALL)
    blocks = [textwrap.dedent(body) for _, body in fences if "inspect eval" in body]
    assert len(blocks) == 1, "ADR-0008 must document exactly one live inspect eval command"

    marker, base_url = "SYNTHETIC_KEY_MARKER", "http://127.0.0.1:20128/v1"
    fixed = {
        "OMNIROUTE_MASTER_BASE_URL": base_url,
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
if options != [
    "exec", "--no-defaults", "--profile", "banked_api", "--only", "OMNIROUTE_MASTER_API_KEY"
]:
    sys.exit("fnox got unexpected options")
if command[0] != "uv":
    sys.exit("fnox must start uv directly, not through a shell or env")
os.execvpe("uv", command, {{**os.environ, "OMNIROUTE_MASTER_API_KEY": {marker!r}}})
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
        "key_matches": os.environ.get("OMNIROUTE_MASTER_API_KEY") == {marker!r},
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
            "OMNIROUTE_MASTER_API_KEY": "hostile",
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
    assert "fnox exec" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the command"
    assert marker not in output, "The key was printed"
    assert "hostile" not in output, "An inherited key was printed"

    got = json.loads(report.read_text(encoding="utf-8"))
    assert set(got["names"]) == allowed | {"OMNIROUTE_MASTER_API_KEY"}
    assert got["key_matches"] and got["fixed_matches"] and not got["key_in_argv"]
    cwd = got["cwd"]
    assert Path(cwd).parent == tmp
    assert got["dotenv_folder"] == cwd and got["dotenv"] == [True, 0o400, 0]
    assert got["argv"] == [
        *("run", "--no-sync", "--project", str(repo_tmp), "--directory", cwd),
        *("inspect", "eval", f"{repo_tmp}/tests/eval_inspect_banked.py"),
        *("--model", "openai-api/omniroute-master/gemini/gemini-4-hydrogen"),
        *("--model-base-url", base_url, "--max-retries", "1", "-M", "max_retries=0"),
        *("--attempt-timeout", "300", "--timeout", "300", "--log-dir", f"{tmp}/inspect-logs"),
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
    hits: list[str] = []
    for rel in _git_tracked_files():
        if rel in LEGACY_NEGATIVE_FIXTURE_FILES or rel == "uv.lock":
            continue
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for match in LEGACY_PROSE_RE.finditer(text):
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
    # `exclude-newer` does not apply to a direct URL, so such a source would skip the cooldown.
    pypi = {"registry": "https://pypi.org/simple"}
    other = {pkg["name"] for pkg in lock["package"] if pkg["source"] != pypi}
    assert other == {"sota-harness"}, f"Packages from another source than PyPI: {other}"
    # Dependabot can't edit the manifest, so a grouped PR with one of these would fail above.
    updates = _load_yaml_mapping(".github/dependabot.yml")["updates"]
    group = next(u["groups"]["uv-lock"] for u in updates if u["package-ecosystem"] == "uv")
    assert sorted(group["exclude-patterns"]) == sorted(expected_map)


def test_manifest_matches_mise_tool_pins_and_cooldown() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    mise = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))
    pins = {**manifest["layers"]["L0"]["pins"], **manifest["layers"]["L7"]["pins"]}
    # mise can't install itself, and the manifest records Python only as a patch exemption.
    del pins["mise"]
    tools = {
        name.rpartition("/")[2].replace("-", "_"): version
        for name, version in mise["tools"].items()
        if name != "python"
    }
    assert tools == pins, (
        f"UPSTREAM_MANIFEST.toml / mise.toml pin drift: {tools.items() ^ pins.items()}"
    )
    # mise-action exports an [env] table to every later step, where it can turn a gate off. A table
    # for Python could run a `postinstall` command.
    assert set(mise) == {"settings", "tools"}
    assert mise["tools"]["python"] == "3.13"
    assert mise["settings"] == {
        "lockfile_platforms": ["linux-x64", "macos-arm64"],
        "minimum_release_age": "7d",
    }
    assert manifest["lockfile_cooldown_days"] == 7

    # CI names some versions itself instead of taking them from mise.toml.
    inputs = {"setup-uv": "uv", "zizmor-action": "zizmor", "trivy-action": "trivy"}
    found: set[tuple[str, str]] = set()
    for name in ("ci.yml", "pages.yml"):
        text = (REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
        found |= {("opa", v) for v in re.findall(r"/opa/releases/download/v([^/]+)/", text)}
        for job in yaml.safe_load(text)["jobs"].values():
            for step in job["steps"]:
                tool = inputs.get(step.get("uses", "").partition("@")[0].rpartition("/")[2])
                if tool is not None:
                    found.add((tool, step["with"]["version"].removeprefix("v")))
    assert found == {(tool, pins[tool]) for tool in ("opa", *inputs.values())}


def test_mise_lock_tracked_and_covers_all_tools() -> None:
    assert "mise.lock" in _git_tracked_files(), "mise.lock must be tracked in git"
    tools = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))["tools"]
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]
    assert tools, "mise.toml [tools] must be non-empty"
    assert set(locked) == set(tools), (
        f"mise.lock / mise.toml tool drift: {sorted(set(locked) ^ set(tools))}"
    )
    assert set(tools) == set(MISE_TOOL_REPOSITORIES), "Name the repository of each mise tool"
    for tool, entries in locked.items():
        assert len(entries) == 1, f"Expected exactly 1 mise.lock entry for {tool!r}"
        repository = MISE_TOOL_REPOSITORIES[tool]
        backend = entries[0]["backend"]
        assert backend == "core:python" or re.search(rf"[:/]{repository}$", backend), backend
        for platform in MISE_LOCK_PLATFORMS:
            artifact = entries[0].get(f"platforms.{platform}", {})
            url = artifact.get("url", "")
            assert url.startswith(f"https://github.com/{repository}/releases/download/"), url
            checksum = artifact.get("checksum", "")
            algorithm, _, digest = checksum.partition(":")
            assert algorithm == "sha256" and SHA256_HEX_RE.fullmatch(digest), (
                f"mise.lock missing sha256 checksum for {tool!r} on {platform}"
            )


def test_ci_mise_version_matches_manifest_pin() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    pin = manifest["layers"]["L0"]["pins"]["mise"]
    jobs = _load_yaml_mapping(".github/workflows/ci.yml")["jobs"]
    versions = {
        job_name: [
            step["with"]["version"]
            for step in job["steps"]
            if step.get("uses", "").startswith("jdx/mise-action@")
        ]
        for job_name, job in jobs.items()
    }
    assert len(versions) == 2, f"Expected the Linux and macOS jobs, got {sorted(versions)}"
    assert {job["runs-on"] for job in jobs.values()} == {"ubuntu-latest", "macos-15"}
    for job_name, found in versions.items():
        assert found == [pin], f"mise pin drift in {job_name}: {found} != [{pin!r}]"
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0001-*.md")).read_text(encoding="utf-8")
    # The closing parenthesis keeps a longer version, with an extra digit, from matching.
    assert f"https://github.com/jdx/mise/releases/tag/v{pin})" in adr
    decision = adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]
    assert f"`mise` (`{pin}`" in decision, f"mise {pin} missing in the ADR-0001 Decision Outcome"


JUST_CHECK, LINUX_JOB, MACOS_JOB = "just check", "ubuntu-latest", "macos-15"
CHECK_AND_LINUX = {JUST_CHECK, LINUX_JOB}
EVERYWHERE = {JUST_CHECK, LINUX_JOB, MACOS_JOB}
# Commands that must stop a commit or a merge when they fail, and where they must run.
REQUIRED_GATES = {
    "uv lock --check": EVERYWHERE,
    "mise lock --check --platform linux-x64,macos-arm64": EVERYWHERE,
    "uv run --no-sync ruff format --check tests": EVERYWHERE,
    "uv run --no-sync ruff check tests": EVERYWHERE,
    "uv run --no-sync ty check tests": EVERYWHERE,
    "uv run --no-sync zensical build --clean --strict": EVERYWHERE,
    "uv run --no-sync pytest -n auto --dist worksteal": EVERYWHERE,
    "ast-grep scan --config sgconfig.yml --no-ignore hidden": CHECK_AND_LINUX,
    "ast-grep test --config sgconfig.yml --skip-snapshot-tests": CHECK_AND_LINUX,
    "actionlint": CHECK_AND_LINUX,
    "opa test --fail-on-empty policy": CHECK_AND_LINUX,
    "osv-scanner scan source --config .github/osv-scanner.toml --lockfile uv.lock": CHECK_AND_LINUX,
    "gitleaks dir --redact --ignore-gitleaks-allow --config .gitleaks.toml": CHECK_AND_LINUX,
    "gitleaks git --redact --ignore-gitleaks-allow --config .gitleaks.toml": {LINUX_JOB},
    "zizmor --offline --strict-collection --persona=pedantic .": {JUST_CHECK},
    "uses: aquasecurity/trivy-action": {LINUX_JOB},
    "uses: zizmorcore/zizmor-action": {LINUX_JOB},
    "prek validate-config .pre-commit-config.yaml": {LINUX_JOB, MACOS_JOB},
}
# Fingerprints of the gate definitions. Whoever changes a gate must also change its fingerprint
# here, so a reviewer sees it. A test that tries to recognize every weaker form always misses some.
GATE_SHA256 = {
    "ci.yml": "c9c19d8781454974ce6793a03f9c5d3512ce8e1947525929c87c3fdf6d5d47d3",
    "justfile": "f8cd6e3877d421d0062786a970e812e886fe2b6d96a5bcc14722265615fbe40c",
}


def _ci_gates() -> dict[str, Any]:
    """Return ci.yml without what routine updates change: step names, and actions' versions."""
    workflow = _load_yaml_mapping(".github/workflows/ci.yml")
    workflow["on"] = workflow.pop(True)  # YAML 1.1 reads the key `on` as a boolean.
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            step.pop("name", None)
            if "uses" in step:
                step["uses"] = step["uses"].partition("@")[0]
                for key in ("version", "checksum"):
                    step.get("with", {}).pop(key, None)
    return workflow


def test_gates_change_only_together_with_this_file() -> None:
    just = shutil.which("just")
    assert just is not None, "just is required"
    # A dry run prints the commands of `just check` and runs none of them.
    command = [just, "--justfile", "justfile", "--dry-run", "check"]
    dry_run = subprocess.run(command, cwd=REPO_ROOT, text=True, capture_output=True, check=True)
    commands = {JUST_CHECK: dry_run.stderr.splitlines()}
    ci = _ci_gates()
    for job in ci["jobs"].values():
        lines = [line.strip() for s in job["steps"] for line in s.get("run", "").splitlines()]
        actions = [f"uses: {step['uses']}" for step in job["steps"] if "uses" in step]
        commands[job["runs-on"]] = lines + actions
    # Named one by one, so that a new fingerprint can't quietly bless a missing gate.
    setting, end = r"(?:[A-Z_]+=\S+ )?", r"(?:$| (?!-*version))"
    missing = [
        f"{place}: {gate}"
        for gate, places in REQUIRED_GATES.items()
        for place in sorted(places)
        if not any(re.match(setting + re.escape(gate) + end, line) for line in commands[place])
    ]
    assert missing == [], "Required gates are gone"
    justfile = (REPO_ROOT / "justfile").read_text(encoding="utf-8")
    found = {
        name: hashlib.sha256(text.encode()).hexdigest()
        for name, text in (("ci.yml", json.dumps(ci, sort_keys=True)), ("justfile", justfile))
    }
    assert found == GATE_SHA256, (
        f"A gate changed. If none got weaker, set GATE_SHA256 to {found} and explain it in the PR"
    )


def test_tool_settings_that_can_weaken_a_gate() -> None:
    tool = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]
    assert tool == {
        "ruff": {
            "line-length": 100,
            "src": ["tests"],
            "lint": {
                "select": ["E", "F", "UP", "B", "SIM", "I", "S"],
                "per-file-ignores": {"tests/*": ["S101", "S603", "S607"]},
            },
        },
        "ty": {"src": {"include": ["tests"]}},
        "pytest": {"ini_options": {"testpaths": ["tests"], "addopts": "-ra"}},
        # A per-package exception such as `exclude-newer-package` would undo the cooldown.
        "uv": {
            "default-groups": ["dev", "agents", "evals"],
            "exclude-newer": "7 days",
            "python-preference": "system",
            "environments": [
                "sys_platform == 'darwin' and platform_machine == 'arm64'",
                "sys_platform == 'linux' and platform_machine == 'x86_64'",
            ],
        },
    }


def _opa_verdict(**fields: list[str] | list[int]) -> dict[str, Any]:
    """Evaluate the live policy package on a compliant input with the given fields replaced."""
    opa = shutil.which("opa")
    assert opa is not None, "opa binary is required to verify policy/sota_harness.rego"
    payload = {
        "non_test_script_files": [],
        "dependencies": ["pytest"],
        "bind_hosts": ["127.0.0.1"],
        "bound_ports": [20128],
        "adr_count": 10,
        "active_models": ["claude-opus-5-6"],
        **fields,
    }
    policy = str(REPO_ROOT / "policy" / "sota_harness.rego")
    res = subprocess.run(
        [opa, "eval", "--format", "raw", "-d", policy, "-I", "data.sota.harness"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(res.stdout)


def _banned_names() -> list[str]:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    return manifest["banned_packages"]["names"]


def _requirement_lines() -> st.SearchStrategy[str]:
    """Respelled banned names, near misses such as `x-dash` and `talib`, and arbitrary names."""
    banned = "|".join(_banned_names()).replace("-", "[-_.]{0,3}")
    respelled = re.compile(rf"(?:x[-_.]?)?(?:{banned})(?:[-_.]x)?", re.IGNORECASE | re.ASCII)
    arbitrary = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,9}[A-Za-z0-9])?"
    tails = (
        "",
        " ",
        "[openai]",
        "[a,b]>=1,<2",
        "(>=1)",
        " == 1.0",
        "~=1.2",
        "!=1.3",
        "; python_version >= '3.13'",
        "@https://example.org/x-1.0-py3-none-any.whl",
    )
    names = st.from_regex(respelled, fullmatch=True) | st.from_regex(arbitrary, fullmatch=True)
    return st.builds("{}{}".format, names, st.sampled_from(tails))


@settings(max_examples=25, deadline=None, database=None, derandomize=True)
@given(deps=st.lists(st.deferred(_requirement_lines), min_size=1, max_size=8))
@example(deps=["LangChain_.Core[openai]>=1", "TA_Lib"])
@example(deps=["langchain-community", "talib", "dash-x"])
def test_opa_bans_exactly_the_manifest_packages_however_spelled(deps: list[str]) -> None:
    names = set(_banned_names())
    # PyPA's own parser and normalizer decide what each requirement line refers to.
    banned = {dep for dep in deps if canonicalize_name(Requirement(dep).name) in names}
    verdict = _opa_verdict(dependencies=deps)
    assert set(verdict["banned_packages"]) == names
    assert set(verdict["deny"]) == {f"banned package in dependencies: {dep}" for dep in banned}
    assert verdict["allow"] is (not banned)


def _forbidden_ports() -> list[int]:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    return manifest["layers"]["L10_L11"]["forbidden_ports"]


LOOPBACK_V4, LOOPBACK_V6 = IPv4Address("127.0.0.1"), IPv6Address("::1")
WILDCARD_V4, WILDCARD_V6 = IPv4Address(0), IPv6Address(0)


@settings(max_examples=25, deadline=None, database=None, derandomize=True)
@given(
    binds=st.lists(
        st.tuples(
            st.sampled_from([LOOPBACK_V4, LOOPBACK_V6, WILDCARD_V4, WILDCARD_V6])
            | st.ip_addresses(network="127.0.0.0/8")
            | st.ip_addresses(),
            st.deferred(lambda: st.sampled_from(_forbidden_ports())) | st.integers(1, 65535),
        ),
        min_size=1,
        max_size=4,
    )
)
@example(binds=[(LOOPBACK_V4, 20128), (LOOPBACK_V6, 15020)])
@example(binds=[(WILDCARD_V4, 20128), (WILDCARD_V6, 15020)])
@example(binds=[(LOOPBACK_V4, port) for port in sorted(FORBIDDEN_PORTS)])
def test_opa_allows_only_loopback_binds_on_permitted_ports(
    binds: list[tuple[IPv4Address | IPv6Address, int]],
) -> None:
    forbidden = set(_forbidden_ports())
    # Addresses go through the same parser as the tracked gateway configs.
    pairs = [_split_host_port(f"[{ip}]:{p}" if ip.version == 6 else f"{ip}:{p}") for ip, p in binds]
    assert pairs == [(str(ip), port) for ip, port in binds]
    hosts, ports = [host for host, _ in pairs], [port for _, port in pairs]
    verdict = _opa_verdict(bind_hosts=hosts, bound_ports=ports)
    assert set(verdict["allowed_hosts"]) == ALLOWED_HOSTS
    assert set(verdict["forbidden_ports"]) == forbidden == FORBIDDEN_PORTS
    assert set(verdict["deny"]) == {
        *(f"non-loopback bind host forbidden: {host}" for host in set(hosts) - ALLOWED_HOSTS),
        *(f"forbidden broker/CDP port bound: {port}" for port in forbidden.intersection(ports)),
    }
    assert verdict["allow"] is all(
        ip in (LOOPBACK_V4, LOOPBACK_V6) and port not in forbidden for ip, port in binds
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
    assert set(fm) == FRONTIER_MODEL_ROLES.keys() | FRONTIER_NON_MODEL_KEYS, sorted(fm)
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
            # Every key not listed as a non-model is sent, so OPA also sees a newly added model.
            *(value for key, value in fm.items() if key not in FRONTIER_NON_MODEL_KEYS),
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
            *(model for _, model in _banked_eval_pairs()),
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
        "fnox exec --no-defaults --profile banked_api --only OMNIROUTE_MASTER_API_KEY"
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


def test_prek_config_declares_all_non_test_script_hooks() -> None:
    cfg = _load_yaml_mapping(".pre-commit-config.yaml")
    assert set(cfg) == {"repos"}, "A top-level files or exclude key would narrow every hook"
    assert [repo["repo"] for repo in cfg["repos"]] == ["local", "builtin"]
    assert [h["id"] for h in cfg["repos"][0]["hooks"]] == [
        "ruff-format",
        "ruff-check",
        "ty-check",
        "ast-grep",
        "opa-test",
        "actionlint",
        "zizmor",
        "gitleaks",
        "ban-non-test-scripts",
        "ban-non-test-executables",
        "ban-tracked-symlinks",
    ]
    local_hooks = {h["id"]: h for h in cfg["repos"][0]["hooks"]}
    # Every key is compared, because files, types, exclude_types or stages can also skip a hook.
    gate_hooks = [h for h in local_hooks.values() if h["language"] != "fail"]
    whole = {"language": "system", "pass_filenames": False}
    python = {"language": "system", "types": ["python"]}
    ast_grep = "ast-grep scan --config sgconfig.yml --no-ignore hidden"
    zizmor = "env ZIZMOR_OFFLINE=true zizmor --offline --strict-collection --persona=pedantic ."
    gitleaks = "gitleaks dir --redact --ignore-gitleaks-allow --config .gitleaks.toml "
    gitleaks += "--no-banner --no-color ."
    assert {h["id"]: {k: h[k] for k in h.keys() - {"id", "name"}} for h in gate_hooks} == {
        "ruff-format": {"entry": "uv run --no-sync ruff format --check", **python},
        "ruff-check": {"entry": "uv run --no-sync ruff check", **python},
        "ty-check": {"entry": "uv run --no-sync ty check", **whole},
        "ast-grep": {"entry": ast_grep, **whole},
        "opa-test": {"entry": "opa test --fail-on-empty policy", **whole},
        "actionlint": {"entry": "actionlint", "files": r"^\.github/workflows/", **whole},
        "zizmor": {"entry": zizmor, **whole},
        "gitleaks": {"entry": gitleaks, **whole},
    }
    assert local_hooks["ban-non-test-scripts"] == {
        "id": "ban-non-test-scripts",
        "name": "ban non-test scripts outside tests/",
        "entry": (
            "Non-test scripts are forbidden outside tests/ (use native upstream configs/CLIs)."
        ),
        "language": "fail",
        "files": r"(?i)\.(py|sh|bash|zsh|js|mjs|cjs|ts|rb|pl)$",
        "types": [],
        "exclude": "^tests/",
    }
    assert local_hooks["ban-non-test-executables"] == {
        "id": "ban-non-test-executables",
        "name": "ban non-test executables outside tests/",
        "entry": (
            "Executable files are forbidden outside tests/ (use native upstream configs/CLIs)."
        ),
        "language": "fail",
        "types": ["executable"],
        "exclude": "^tests/",
    }
    assert local_hooks["ban-tracked-symlinks"] == {
        "id": "ban-tracked-symlinks",
        "name": "ban tracked symlinks",
        "entry": "Tracked symlinks are forbidden everywhere, including tests/.",
        "language": "fail",
        "types": ["symlink"],
    }
    assert cfg["repos"][1] == {
        "repo": "builtin",
        "hooks": [{"id": "check-shebang-scripts-are-executable", "exclude": "^tests/"}],
    }


def test_prek_enforces_all_non_test_script_hooks_live(tmp_path: Path) -> None:
    prek = shutil.which("prek")
    assert prek is not None, "prek CLI is required"
    git_env = _clean_git_env()

    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / ".pre-commit-config.yaml", repo / ".pre-commit-config.yaml")
    (repo / "UPPER.PY").write_text("x\n", encoding="utf-8")
    (repo / "exec-bin").write_text("x\n", encoding="utf-8")
    (repo / "exec-bin").chmod(0o755)
    (repo / "shebang-noexec").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (repo / "clean.txt").write_text("x\n#!/bin/sh\n", encoding="utf-8")
    (repo / "sym.py").symlink_to("clean.txt")
    (repo / "tests" / "allowed").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "tests" / "allowed").chmod(0o755)
    (repo / "tests" / "t.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "tests" / "sym").symlink_to("allowed")
    subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True)
    # prek reads staged files, so this needs no commit and no Git identity.
    subprocess.run(["git", "add", "."], cwd=repo, env=git_env, check=True)
    # Run with cwd=REPO_ROOT and --cd so a mise shim resolves the repo's pinned prek.
    res = subprocess.run(
        [prek, "--cd", str(repo), "run", "--all-files", "ban-non-test-scripts"],
        cwd=REPO_ROOT,
        env=git_env,
        text=True,
        capture_output=True,
        check=False,
    )
    out = res.stdout + res.stderr
    assert res.returncode == 1 and "UPPER.PY" in out and "sym.py" in out, out
    assert "clean.txt" not in out and "tests/allowed" not in out and "tests/t.sh" not in out
    for hook_id, expected_file in (
        ("ban-non-test-executables", "exec-bin"),
        ("check-shebang-scripts-are-executable", "shebang-noexec"),
        ("ban-tracked-symlinks", "sym.py"),
        ("ban-tracked-symlinks", "tests/sym"),
    ):
        hook_res = subprocess.run(
            [prek, "--cd", str(repo), "run", "--all-files", hook_id],
            cwd=REPO_ROOT,
            env=git_env,
            text=True,
            capture_output=True,
            check=False,
        )
        hook_out = hook_res.stdout + hook_res.stderr
        assert hook_res.returncode == 1 and expected_file in hook_out, f"{hook_id}: {hook_out}"
        assert (
            "clean.txt" not in hook_out
            and "tests/allowed" not in hook_out
            and "tests/t.sh" not in hook_out
        )
