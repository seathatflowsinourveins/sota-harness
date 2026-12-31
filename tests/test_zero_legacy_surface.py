import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF_REL = "tests/test_zero_legacy_surface.py"
EXCLUDED = frozenset({SELF_REL, "uv.lock"})
ADR_0002 = "docs/adrs/ADR-0002-L1-frontier-model-triad-and-local-embeddings.md"
ADR_0005 = "docs/adrs/ADR-0005-L5-protocols-mcp-and-loopback-gateways.md"
MANIFEST = "UPSTREAM_MANIFEST.toml"
HARNESS_TESTS = "tests/test_harness_contracts.py"

LEGACY_SURFACE_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(openclaw|clawhub|goose|omc|omx|opencode|master[-_ ]?bot|"
    r"claude[-_ ]?(?:opus|sonnet|haiku)[-_ ]?(?:3|4)|gpt[-_ ]?(?:3[._-]5|4[._-][015])|"
    r"gemini[-_ ]?(?:1[._-]5|2[._-]0|3(?:[._-]\d+)?)|"
    r"claude(?:[-_ ]?code)?[-_ ]+2\.1\.35[0-7])(?=$|[^a-z0-9])"
)
HAIKU_RE = re.compile(r"(?i)(?:^|[^a-z0-9])(claude[-_ ]?haiku[-_ ]?5[._-]5)(?=$|[^a-z0-9])")
PROXY_RE = re.compile(r"(?i)(?:^|[^a-z0-9])(cliproxy(?:api)?)(?=$|[^a-z0-9])")
LEGACY_REJECTION_ONLY = (HAIKU_RE, PROXY_RE)

OMNIROUTE_SHIM_ALLOWLIST = frozenset(
    {
        ".claude/skills/verify/SKILL.md",
        ".github/workflows/ci.yml",
        "configs/agents/claim-checker.yaml",
        "configs/agents/pin-verifier.yaml",
        "configs/agents/review-triager.yaml",
        "configs/fnox/fnox.template.toml",
        "configs/gateway/agentgateway.banked.yaml",
        "configs/systemd/sota-agentgateway.service",
        "docs/adrs/ADR-0004-L3-L4-agentic-sdks-and-durable-workflows.md",
        ADR_0005,
        "docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md",
        "justfile",
        HARNESS_TESTS,
        "tests/test_sdk_contracts.py",
    }
)
SHIM_TOKENS = ("OMNIROUTE_MASTER_BASE_URL", "OMNIROUTE_MASTER_API_KEY", "omniroute-master")


def _load_tracked_files() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    result = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, env=env, capture_output=True, check=True
    )
    return {
        rel: (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for rel in result.stdout.decode("utf-8").split("\0")
        if rel and rel not in EXCLUDED
    }


def _is_allowed_cliproxy_line(rel: str, line: str) -> bool:
    if rel == MANIFEST:
        return line.startswith("rejected =")
    if rel == ADR_0002:
        return (
            line.startswith("| `consumer-oauth-proxy`") and "Rejected on policy (ADR-0005)." in line
        )
    return rel == ADR_0005 and (
        line.startswith("- **Rejected:**")
        or line.startswith("- **Consumer-OAuth proxying (`CLIProxyAPI`)** — Rejected")
        or (line.startswith("| [router-for-me/CLIProxyAPI]") and "| Rejected." in line)
        or (
            line.startswith("Mixing consumer OAuth credentials")
            and "forwards consumer OAuth." in line
        )
    )


def find_legacy_surface_hits(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel in EXCLUDED:
            continue
        # Line zero is the path and never qualifies for a rejection exception.
        for lineno, line in enumerate([rel, *text.splitlines()]):
            for pattern in (LEGACY_SURFACE_RE, *LEGACY_REJECTION_ONLY):
                if lineno and pattern is HAIKU_RE and rel == ADR_0002 and "Rejected:" in line:
                    continue
                if lineno and pattern is PROXY_RE and _is_allowed_cliproxy_line(rel, line):
                    continue
                hits.extend(f"{rel}:{lineno}:{m.group(1)}" for m in pattern.finditer(line))
    return hits


def _valid_shim_token(rel: str, line: str, start: int) -> bool:
    prev = line[start - 1] if start else ""
    escaped_newline = rel == HARNESS_TESTS and start >= 2 and line[start - 2 : start] == r"\n"
    if (prev.isalnum() or prev == "_") and not escaped_newline:
        return False

    tokens = SHIM_TOKENS
    if rel == ADR_0005 and "post-freeze rename" in line:
        tokens = (*tokens, "omniroute")
    for token in tokens:
        if line.startswith(token, start):
            end = start + len(token)
            return end == len(line) or not (line[end].isalnum() or line[end] in "_-")
    return False


def find_omniroute_violations(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel in EXCLUDED:
            continue
        if re.search(r"(?i)omniroute", rel):
            hits.append(f"{rel}:0:omniroute-in-path")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in re.finditer(r"(?i)omniroute", line):
                if rel not in OMNIROUTE_SHIM_ALLOWLIST:
                    hits.append(f"{rel}:{lineno}:unexpected-file")
                elif not _valid_shim_token(rel, line, m.start()):
                    hits.append(f"{rel}:{lineno}:unauthorized-omniroute-token")
    return hits


def test_zero_legacy_surface_in_tracked_repo() -> None:
    tracked = _load_tracked_files()
    hits = find_legacy_surface_hits(tracked)
    assert hits == [], "\n".join(hits)


def test_omniroute_shim_ratchet_in_tracked_repo() -> None:
    tracked = _load_tracked_files()
    violations = find_omniroute_violations(tracked)
    assert violations == [], "\n".join(violations)
    assert set(tracked) >= OMNIROUTE_SHIM_ALLOWLIST


@pytest.mark.parametrize(
    ("rel", "text", "lineno", "token"),
    [
        *(
            ("README.md", f"heading\n[{name}]", 2, name)
            for name in (
                "openclaw",
                "clawhub",
                "goose",
                "omc",
                "omx",
                "opencode",
                "master_bot",
                "claude-sonnet-4",
                "claude-haiku-4",
                "gpt-3.5",
                "gpt-4.1",
                "gpt-4.5",
                "gemini-1.5",
                "gemini-2.0",
                "gemini-3.5",
                "Claude Code 2.1.354",
            )
        ),
        ("README.md", "claude-opus-4-1", 1, "claude-opus-4"),
        ("configs/openclaw.yaml", "", 0, "openclaw"),
        ("configs/claude-haiku-5-5.yaml", "", 0, "claude-haiku-5-5"),
        ("configs/CLIProxy.yaml", "", 0, "CLIProxy"),
        ("README.md", "Rejected: claude-haiku-5-5", 1, "claude-haiku-5-5"),
        (ADR_0002, "Rejected:\nclaude-haiku-5-5", 2, "claude-haiku-5-5"),
        ("README.md", "- **Rejected:** CLIProxyAPI", 1, "CLIProxyAPI"),
        (MANIFEST, ' rejected = ["CLIProxyAPI"]', 1, "CLIProxyAPI"),
        (ADR_0005, "Rejected: CLIProxyAPI", 1, "CLIProxyAPI"),
        (ADR_0002, "| `consumer-oauth-proxy` (CLIProxyAPI) | MIT |", 1, "CLIProxyAPI"),
        (ADR_0005, "Use CLIProxyAPI", 1, "CLIProxyAPI"),
        (ADR_0005, "| [router-for-me/CLIProxyAPI] | MIT | — | Adopted.", 1, "CLIProxyAPI"),
        (ADR_0005, "Mixing consumer OAuth credentials with CLIProxyAPI", 1, "CLIProxyAPI"),
    ],
)
def test_legacy_surface_scanner_catches_every_banned_class(
    rel: str, text: str, lineno: int, token: str
) -> None:
    assert find_legacy_surface_hits({rel: text}) == [f"{rel}:{lineno}:{token}"]


@pytest.mark.parametrize(
    ("rel", "line"),
    [
        (
            ADR_0002,
            "| `consumer-oauth-proxy` (for example [CLIProxyAPI]"
            "(https://github.com/router-for-me/CLIProxyAPI)) "
            "| MIT | Rejected on policy (ADR-0005).",
        ),
        (ADR_0005, "Mixing consumer OAuth credentials ... `CLIProxyAPI` forwards consumer OAuth."),
        (ADR_0005, "- **Consumer-OAuth proxying (`CLIProxyAPI`)** — Rejected because of policy."),
        (ADR_0005, "| [router-for-me/CLIProxyAPI] | MIT | — | Rejected. Checked 2026-12-25."),
    ],
)
def test_legacy_surface_allows_cliproxy_policy_context(rel: str, line: str) -> None:
    assert find_legacy_surface_hits({rel: line}) == []


def test_legacy_surface_allows_active_models_and_rejection_rows() -> None:
    files = {
        "README.md": "claude-opus-5-6 Claude Code 2.1.358 gpt-6.3-astra gemini-4-neon",
        ADR_0002: "| claude-haiku-5-5 | Rejected: unavailable |",
        MANIFEST: 'rejected = ["CLIProxyAPI"]',
        ADR_0005: "- **Rejected:** CLIProxy and CLIProxyAPI",
        SELF_REL: "openclaw",
        "uv.lock": "goose",
    }
    assert find_legacy_surface_hits(files) == []


def test_omniroute_ratchet_rejects_new_files_paths_and_unauthorized_tokens() -> None:
    for rel in (
        "AGENTS.md",
        "configs/fleet/ORCA_FLEET_MANIFEST.toml",
        "configs/gateway/extra.yaml",
    ):
        assert find_omniroute_violations({rel: "omniroute"}) == [f"{rel}:1:unexpected-file"]
    path = "configs/omniroute.yaml"
    assert find_omniroute_violations({path: ""}) == [f"{path}:0:omniroute-in-path"]

    for token in (
        "omniroute_proxy",
        "OMNIROUTE_URL",
        "myomniroute",
        "omniroute",
        r"\nOMNIROUTE_MASTER_API_KEY",
        "omniroute-master-v2",
        "OMNIROUTE_MASTER_API_KEY_2",
        "_omniroute-master",
        "éomniroute-master",
        "omniroute-masteré",
        "OMNIROUTE-MASTER",
    ):
        assert find_omniroute_violations({"justfile": token}) == [
            "justfile:1:unauthorized-omniroute-token"
        ]

    files = {
        ADR_0005: (
            "OMNIROUTE_MASTER_API_KEY OMNIROUTE_MASTER_BASE_URL\n"
            "openai-api/omniroute-master/gemini/gemini-4-hydrogen\n"
            "post-freeze rename: omniroute and omniroute-master"
        ),
        HARNESS_TESTS: r"\nOMNIROUTE_MASTER_API_KEY",
        SELF_REL: "omniroute",
        "uv.lock": "omniroute",
    }
    assert find_omniroute_violations(files) == []
    assert find_omniroute_violations({ADR_0005: "post-freeze rename\nomniroute"}) == [
        f"{ADR_0005}:2:unauthorized-omniroute-token"
    ]
    assert find_omniroute_violations(dict.fromkeys(OMNIROUTE_SHIM_ALLOWLIST, "")) == []
