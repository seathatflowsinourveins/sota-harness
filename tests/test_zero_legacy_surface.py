import os
import re
import stat
import subprocess
import unicodedata
from collections.abc import Mapping
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF_REL = "tests/test_zero_legacy_surface.py"
OMNIROUTE_EXCLUDED = frozenset({SELF_REL})
ADR_0002 = "docs/adrs/ADR-0002-L1-frontier-model-triad-and-local-embeddings.md"
ADR_0003 = "docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md"
ADR_0005 = "docs/adrs/ADR-0005-L5-protocols-mcp-and-loopback-gateways.md"
ADR_0008 = "docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md"
MANIFEST = "UPSTREAM_MANIFEST.toml"
HARNESS_TESTS = "tests/test_harness_contracts.py"

LEGACY_SURFACE_RE = re.compile(
    r"(?i)(?<![a-z0-9])(openclaw|clawhub|goose|omc|omx|opencode|master[-_ ]?bot|"
    r"claude[-_ ]?(?:opus|sonnet|haiku)[-_ ]?[34]|"
    r"claude[-_ ]?(?:3(?:[._-]?[57])?|4)[-_ ]?(?:opus|sonnet|haiku)|"
    r"gpt[-_ ]?(?:3[._-]5|4(?:[._-](?:[015]|turbo))?)|"
    r"gemini[-_ ]?(?:1[._-][05]|2[._-]0|3(?:[._-]\d+)?)|"
    r"claude[-_ ]+2\.1\.35[0-7])(?=$|[^a-z0-9])"
)
STALE_VERSION = r"(?:2\.1\.(?:35[0-7]|3[0-4]\d|[0-2]\d{2}|\d{1,2})|2\.0\.\d+|1\.\d+\.\d+)"
# A zero-width boundary keeps a preceding newline on the previous line.
CLAUDE_CODE_STALE_RE = re.compile(
    r"(?i)(?<![a-z0-9])(claude[-_\s`]*code(?:[\s`=:()\"'@v-]{1,8}|/releases/tag/v)"
    rf"{STALE_VERSION})(?=$|[^a-z0-9])"
)
# ADR-0003 repeats the version in a separate column, independent of the label or tag.
CLAUDE_CODE_COLUMN_RE = re.compile(
    r"(?i)^\| (?:\[anthropics/claude-code\]\(|Offline probe of Claude Code )[^|]*\|[^|]*\|"
    rf"\s*`?({STALE_VERSION})`?\s*\|"
)
HAIKU_RE = re.compile(r"(?i)(?<![a-z0-9])(claude[-_ ]?haiku[-_ ]?5[._-]5)(?=$|[^a-z0-9])")
PROXY_RE = re.compile(r"(?i)(?<![a-z0-9])(cliproxy(?:api)?)(?=$|[^a-z0-9])")
OMNIROUTE_RE = re.compile(r"(?i)omniroute")
INVISIBLE_CHARS = str.maketrans("", "", "\u200b\u200c\u200d\u2060\ufeff")

HISTORICAL_VERSIONS = (
    "It needs Claude Code `2.1.346` or later",
    "since Claude Code `2.1.333`, so the lifecycle above stands.",
)
HAIKU_PREFIX = "| [claude-haiku-5-5]("
L5_REJECTION = 'rejected = ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]'
ADR_0002_PROXY_PREFIX = (
    "| `consumer-oauth-proxy` (for example [CLIProxyAPI]"
    "(https://github.com/router-for-me/CLIProxyAPI)) | MIT | Rejected on policy (ADR-0005)."
)
ADR_0005_PROXY_PREFIXES = (
    "Mixing consumer OAuth credentials onto shared proxy gateways violates fail-closed account "
    "boundaries. Each of the other LLM proxies considered here has a problem of its own: "
    "`litellm` had malicious releases and critical advisories, `tensorzero` is archived, "
    "`Portkey-AI/gateway` has had no release since 2026-01-12, and `CLIProxyAPI` forwards "
    "consumer OAuth.",
    "- **Consumer-OAuth proxying (`CLIProxyAPI`)** — Rejected because consumer OAuth stays "
    "strictly inside first-party native CLIs.",
    "- **Rejected:** `litellm` (malicious releases, critical advisories), archived "
    "`tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.",
    "| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | — | "
    "Rejected. Checked 2026-12-25. On policy: its "
    "[README](https://github.com/router-for-me/CLIProxyAPI/blob/v8.1.37/README.md)",
)

KEY_ONLY = frozenset({"OMNIROUTE_MASTER_API_KEY"})
INSPECT_TOKENS = KEY_ONLY | {"OMNIROUTE_MASTER_BASE_URL", "omniroute-master"}
OMNIROUTE_FILE_TOKENS: dict[str, frozenset[str]] = {
    ".claude/skills/verify/SKILL.md": KEY_ONLY,
    ".github/workflows/ci.yml": INSPECT_TOKENS,
    "configs/agents/claim-checker.yaml": KEY_ONLY,
    "configs/agents/pin-verifier.yaml": KEY_ONLY,
    "configs/agents/review-triager.yaml": KEY_ONLY,
    "configs/fnox/fnox.template.toml": KEY_ONLY,
    "configs/gateway/agentgateway.banked.yaml": KEY_ONLY,
    "configs/systemd/sota-agentgateway.service": KEY_ONLY,
    "docs/adrs/ADR-0004-L3-L4-agentic-sdks-and-durable-workflows.md": KEY_ONLY,
    ADR_0005: KEY_ONLY | {"omniroute"},
    ADR_0008: INSPECT_TOKENS,
    "justfile": INSPECT_TOKENS,
    HARNESS_TESTS: INSPECT_TOKENS,
    "tests/test_sdk_contracts.py": KEY_ONLY,
}


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _fail_if_git_is_redirected() -> None:
    command = ["git", "rev-parse", "--path-format=absolute"]
    command += ["--git-dir", "--git-path", "index", "--show-toplevel"]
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
            "GIT_* variables redirect git. Unset GIT_INDEX_FILE, GIT_DIR and GIT_WORK_TREE.",
            pytrace=False,
        )
    default_index = default.stdout.decode("utf-8").splitlines()[1]
    raw_index = os.environ.get("GIT_INDEX_FILE")
    if raw_index is not None:
        raw_path = Path(raw_index)
        if (
            raw_index != default_index
            or ".." in raw_path.parts
            or "\r" in raw_index
            or "\n" in raw_index
            or not raw_path.is_file()
            or not os.path.samefile(raw_path, default_index)
        ):
            pytest.fail("GIT_* variables redirect git to a non-default index.", pytrace=False)


def _read_tracked_file(rel: str) -> str:
    # Resolve each component relative to its open parent, including after a directory rename.
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts:
        pytest.fail(f"Invalid tracked path: {rel}", pytrace=False)
    flags = os.O_RDONLY | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            parent = os.open(REPO_ROOT, flags | os.O_DIRECTORY)
            stack.callback(os.close, parent)
            for part in path.parts[:-1]:
                parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
                stack.callback(os.close, parent)
            fd = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=parent)
            stack.callback(os.close, fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                pytest.fail(f"Not a regular file: {rel}", pytrace=False)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read().decode("utf-8")
    except OSError as exc:
        pytest.fail(f"Cannot safely read {rel}: {exc}", pytrace=False)


def _load_tracked_files() -> dict[str, str]:
    _fail_if_git_is_redirected()
    out = subprocess.check_output(
        ["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT, env=_clean_git_env()
    ).decode("utf-8")
    files = {}
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, rel = entry.split("\t", 1)
        mode, _oid, stage = meta.split()
        if mode == "120000":
            pytest.fail(f"Tracked symlink forbidden: {rel}", pytrace=False)
        if stage != "0":
            pytest.fail(f"Unmerged git index entry: {rel}", pytrace=False)
        if rel != SELF_REL:
            files[rel] = _read_tracked_file(rel)
    return files


def _normalize(text: str) -> str:
    # NFKC maps non-breaking spaces to spaces and preserves line breaks.
    return unicodedata.normalize("NFKC", text.translate(INVISIBLE_CHARS))


def _historical_version(match: re.Match[str]) -> bool:
    for phrase in HISTORICAL_VERSIONS:
        offset = phrase.index("Claude Code")
        start = match.start() - offset
        if (
            start >= 0
            and match.string.startswith(phrase, start)
            and match.end() <= start + len(phrase)
        ):
            return True
    return False


def _allowed_rejection(rel: str, section: str, match: re.Match[str]) -> bool:
    line = match.string
    if match.re is HAIKU_RE:
        return (
            rel == ADR_0002
            and line.startswith(HAIKU_PREFIX)
            and match.end() <= len(HAIKU_PREFIX)
            and "| Rejected:" in line
        )
    if rel == MANIFEST:
        return section == "[layers.L5]" and line == L5_REJECTION
    if rel == ADR_0002:
        return line.startswith(ADR_0002_PROXY_PREFIX) and match.end() <= len(ADR_0002_PROXY_PREFIX)
    return rel == ADR_0005 and any(
        line.startswith(prefix) and match.end() <= len(prefix) for prefix in ADR_0005_PROXY_PREFIXES
    )


def find_legacy_surface_hits(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel == SELF_REL:
            continue
        path = _normalize(rel)
        for pattern in (LEGACY_SURFACE_RE, HAIKU_RE, PROXY_RE, CLAUDE_CODE_STALE_RE):
            hits.extend(f"{rel}:0:{m.group(1)}" for m in pattern.finditer(path))

        normalized = _normalize(text)
        for match in CLAUDE_CODE_STALE_RE.finditer(normalized):
            if rel == ADR_0008 and _historical_version(match):
                continue
            lineno = normalized.count("\n", 0, match.start()) + 1
            hits.append(f"{rel}:{lineno}:{match.group(1)}")

        section = ""
        for lineno, line in enumerate(normalized.split("\n"), start=1):
            if rel == MANIFEST and line.lstrip().startswith("["):
                section = line.partition("#")[0].strip()
            if rel == ADR_0003 and (column := CLAUDE_CODE_COLUMN_RE.match(line)):
                hits.append(f"{rel}:{lineno}:{column.group(1)}")
            for pattern in (LEGACY_SURFACE_RE, HAIKU_RE, PROXY_RE):
                for match in pattern.finditer(line):
                    if pattern is not LEGACY_SURFACE_RE and _allowed_rejection(rel, section, match):
                        continue
                    hits.append(f"{rel}:{lineno}:{match.group(1)}")
    return hits


def _valid_shim_token(rel: str, line: str, start: int) -> bool:
    if start and (line[start - 1].isalnum() or line[start - 1] in "_-"):
        if rel != HARNESS_TESTS or start < 2 or line[start - 2 : start] != r"\n":
            return False
        # Count backslashes before the escape. Each pair represents one literal backslash.
        extra = 0
        i = start - 3
        while i >= 0 and line[i] == "\\":
            extra += 1
            i -= 1
        if extra % 2:
            return False

    for name in OMNIROUTE_FILE_TOKENS.get(rel, ()):
        if not line.startswith(name, start):
            continue
        end = start + len(name)
        if end < len(line) and (line[end].isalnum() or line[end] in "_-"):
            continue
        if name == "omniroute":
            suffix = "and `noesis` exits `omniroute`."
            return (
                line.startswith("  - **Legacy env var name (post-freeze rename):**")
                and line.endswith(suffix)
                and start == len(line) - len(suffix) + suffix.index(name)
            )
        return True
    return False


def find_omniroute_violations(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel in OMNIROUTE_EXCLUDED:
            continue
        if OMNIROUTE_RE.search(_normalize(rel)):
            hits.append(f"{rel}:0:omniroute-in-path")
        for lineno, line in enumerate(_normalize(text).split("\n"), start=1):
            for m in OMNIROUTE_RE.finditer(line):
                if rel not in OMNIROUTE_FILE_TOKENS:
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
    assert "uv.lock" in tracked
    violations = find_omniroute_violations(tracked)
    assert violations == [], "\n".join(violations)
    assert tracked.keys() >= OMNIROUTE_FILE_TOKENS.keys()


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
                "claude-3-5-sonnet",
                "claude-3.5-sonnet",
                "claude-4-opus",
                "gpt-3.5",
                "gpt-4",
                "gpt-4-turbo",
                "gpt-4.1",
                "gpt-4.5",
                "gemini-1.0",
                "gemini-1.5",
                "gemini-2.0",
                "gemini-3.5",
                "Claude Code 2.1.354",
            )
        ),
        ("README.md", "claude-opus-4-1", 1, "claude-opus-4"),
        ("README.md", "claude-3-5-sonnet-20241022", 1, "claude-3-5-sonnet"),
        ("README.md", "claude-3-7-sonnet-20250219", 1, "claude-3-7-sonnet"),
        ("README.md", "claude-3-opus-20240229", 1, "claude-3-opus"),
        ("README.md", "claude-3-5-haiku-20241022", 1, "claude-3-5-haiku"),
        ("README.md", "gpt-4-0613", 1, "gpt-4"),
        ("README.md", "gemini-1.0-pro", 1, "gemini-1.0"),
        ("README.md", "open\u200bclaw", 1, "openclaw"),
        ("configs/open\u2060claw.yaml", "", 0, "openclaw"),
        ("uv.lock", "goose", 1, "goose"),
        ("uv.lock", "Claude Code 2.0.1", 1, "Claude Code 2.0.1"),
        ("configs/claude-code@2.1.346.yaml", "", 0, "claude-code@2.1.346"),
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
    "reference",
    [
        'claude_code = "2.1.357',
        "Claude Code `2.1.357",
        "Claude Code` (`2.1.357",
        "claude-code@2.1.354",
        "claude-code v2.1.354",
        "claude-code:2.1.354",
        "claude-code=2.1.354",
        "claude-code/releases/tag/v2.1.357",
        "Claude Code\n2.1.354",
        "Claude\nCode 2.1.354",
        *(
            f"Claude Code {v}"
            for v in (
                "1.4.1",
                "2.0.99",
                "2.1.1",
                "2.1.99",
                "2.1.299",
                "2.1.300",
                "2.1.349",
                "2.1.350",
            )
        ),
    ],
)
def test_stale_claude_code_reports_start_line(reference: str) -> None:
    assert find_legacy_surface_hits({"doc": f"heading\n{reference}\n"}) == [f"doc:2:{reference}"]


@pytest.mark.parametrize(
    "label",
    [
        "[anthropics/claude-code](https://github.com/anthropics/claude-code/releases/tag/v2.1.358)",
        "Offline probe of Claude Code `2.1.358`",
    ],
)
def test_claude_code_version_column_can_drift_independently(label: str) -> None:
    rows = f"| Other tool | MIT | `1.2.3` |\n| {label} | Terms | `2.1.357` |"
    assert find_legacy_surface_hits({ADR_0003: rows}) == [f"{ADR_0003}:2:2.1.357"]


@pytest.mark.parametrize(
    ("phrase", "token"),
    [
        ("It needs Claude Code `2.1.346` or later", "Claude Code `2.1.346"),
        ("since Claude Code `2.1.333`, so the lifecycle above stands.", "Claude Code `2.1.333"),
    ],
)
def test_historical_versions_are_span_and_path_specific(phrase: str, token: str) -> None:
    assert find_legacy_surface_hits({ADR_0008: f"{token}` {phrase} {token}`"}) == [
        f"{ADR_0008}:1:{token}",
        f"{ADR_0008}:1:{token}",
    ]
    assert find_legacy_surface_hits({"doc": phrase}) == [f"doc:1:{token}"]
    assert find_legacy_surface_hits({phrase: ""}) == [f"{phrase}:0:{token}"]


@pytest.mark.parametrize(
    ("rel", "prefix"),
    [
        (
            ADR_0002,
            "| `consumer-oauth-proxy` (for example [CLIProxyAPI]"
            "(https://github.com/router-for-me/CLIProxyAPI)) "
            "| MIT | Rejected on policy (ADR-0005).",
        ),
        *((ADR_0005, prefix) for prefix in ADR_0005_PROXY_PREFIXES),
    ],
)
def test_proxy_exemptions_never_cover_the_whole_line(rel: str, prefix: str) -> None:
    assert find_legacy_surface_hits({rel: prefix}) == []
    assert find_legacy_surface_hits({rel: prefix + "; adopt CLIProxyAPI"}) == [
        f"{rel}:1:CLIProxyAPI"
    ]
    if "Rejected." in prefix:
        adopted = prefix.replace("Rejected.", "Adopted | Rejected.")
        assert find_legacy_surface_hits({rel: adopted})


def test_haiku_exemption_covers_only_the_rejected_link_label() -> None:
    prefix = "| [claude-haiku-5-5](url) | Rejected: unavailable |"
    assert find_legacy_surface_hits({ADR_0002: prefix}) == []
    for line in (prefix + " claude-haiku-5-5", "| claude-haiku-5-5 | Rejected: unavailable |"):
        assert find_legacy_surface_hits({ADR_0002: line}) == [f"{ADR_0002}:1:claude-haiku-5-5"]


def test_manifest_rejection_requires_exact_line_and_section() -> None:
    row = 'rejected = ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]'
    allowed = f"[layers.L5]\nname = 'gateways'\n{row}"
    assert find_legacy_surface_hits({MANIFEST: allowed}) == []
    for text in (row, f"[layers.L5]\n[layers.L6]\n{row}", allowed + " # comment"):
        assert len(find_legacy_surface_hits({MANIFEST: text})) == 1
    assert len(find_legacy_surface_hits({MANIFEST: allowed + " # adopt CLIProxyAPI"})) == 2


def test_legacy_surface_allows_active_models() -> None:
    files = {
        "README.md": "claude-opus-5-6 Claude Code 2.1.358 gpt-6.3-astra gemini-4-neon",
        MANIFEST: 'claude_code = "2.1.358"',
        ADR_0002: "Claude Code `2.1.358` claude-code/releases/tag/v2.1.358",
        ADR_0003: "`Claude Code` (`2.1.358`, ...)",
        ADR_0008: "Claude Code `2.1.358`",
        "doc": "Claude Code 2.1.3580 Claude Code 2.2.0 Claude Code 3.0.0",
        SELF_REL: "openclaw",
    }
    assert find_legacy_surface_hits(files) == []


def test_omniroute_ratchet_rejects_new_files_paths_and_unauthorized_tokens() -> None:
    for rel in (
        "AGENTS.md",
        "uv.lock",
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
        "-omniroute-master",
        "omniroute-master-",
        "-OMNIROUTE_MASTER_API_KEY",
        "éomniroute-master",
        "omniroute-masteré",
        "OMNIROUTE-MASTER",
    ):
        assert find_omniroute_violations({"justfile": token}) == [
            "justfile:1:unauthorized-omniroute-token"
        ]

    files = {
        "justfile": "openai-api/omniroute-master/gemini/gemini-4-hydrogen",
        HARNESS_TESTS: r"\nOMNIROUTE_MASTER_API_KEY \\\nOMNIROUTE_MASTER_API_KEY",
        SELF_REL: "omniroute",
    }
    assert find_omniroute_violations(files) == []
    assert find_omniroute_violations({HARNESS_TESTS: r"\\nOMNIROUTE_MASTER_API_KEY"}) == [
        f"{HARNESS_TESTS}:1:unauthorized-omniroute-token"
    ]


def test_omniroute_tokens_are_file_specific() -> None:
    for rel in OMNIROUTE_FILE_TOKENS:
        assert find_omniroute_violations({rel: "OMNIROUTE_MASTER_API_KEY"}) == []
        for token in ("OMNIROUTE_MASTER_BASE_URL", "omniroute-master"):
            hits = find_omniroute_violations({rel: token})
            if rel in {".github/workflows/ci.yml", ADR_0008, "justfile", HARNESS_TESTS}:
                assert hits == []
            else:
                assert hits == [f"{rel}:1:unauthorized-omniroute-token"]


def test_bare_omniroute_requires_exact_rename_context_and_span() -> None:
    prefix = "  - **Legacy env var name (post-freeze rename):**"
    suffix = "and `noesis` exits `omniroute`."
    assert find_omniroute_violations({ADR_0005: f"{prefix} ... {suffix}"}) == []
    for line in (
        suffix,
        f"{prefix} omniroute",
        f"{prefix} omniroute {suffix}",
        f"{prefix} {suffix} trailing",
    ):
        assert find_omniroute_violations({ADR_0005: line}) == [
            f"{ADR_0005}:1:unauthorized-omniroute-token"
        ]


def test_unicode_normalization_preserves_line_numbers() -> None:
    path = "configs/ｏｍｎｉｒｏｕｔｅ.yaml"
    assert find_omniroute_violations({path: "ｏｍｎｉｒｏｕｔｅ\nomni\u200croute"}) == [
        f"{path}:0:omniroute-in-path",
        f"{path}:1:unexpected-file",
        f"{path}:2:unexpected-file",
    ]
    assert find_legacy_surface_hits(
        {"doc": "heading\nClaude\u00a0Code\u00a02.1.354\nopen\u200d\ufeffclaw"}
    ) == ["doc:2:Claude Code 2.1.354", "doc:3:openclaw"]


def test_load_tracked_files_rejects_redirected_index(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_INDEX_FILE", "/dev/null")
    with pytest.raises(pytest.fail.Exception, match="redirect git"):
        _load_tracked_files()


def test_only_exact_default_index_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    index = subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-path", "index"],
        cwd=REPO_ROOT,
        env=_clean_git_env(),
        text=True,
    ).strip()
    monkeypatch.setenv("GIT_INDEX_FILE", index)
    _fail_if_git_is_redirected()
    for alias in (f"{index}/../index", index + "\r", index + "\n"):
        monkeypatch.setenv("GIT_INDEX_FILE", alias)
        with pytest.raises(pytest.fail.Exception, match="redirect git"):
            _fail_if_git_is_redirected()


@pytest.mark.parametrize(
    ("mode", "stage", "reason"),
    [("120000", "0", "Tracked symlink"), ("100644", "2", "Unmerged git index entry")],
)
def test_index_checks_precede_self_exclusion(mode: str, stage: str, reason: str) -> None:
    entry = f"{mode} {'a' * 40} {stage}\t{SELF_REL}\0".encode()
    with (
        patch.object(subprocess, "check_output", return_value=entry),
        pytest.raises(pytest.fail.Exception, match=reason),
    ):
        _load_tracked_files()


def test_tracked_reads_reject_symlinks_and_nonregular_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(globals(), "REPO_ROOT", tmp_path.resolve())
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir/file").write_text("clean", encoding="utf-8")
    (tmp_path / "leaf").symlink_to("dir/file")
    (tmp_path / "parent").symlink_to("dir", target_is_directory=True)
    assert _read_tracked_file("dir/file") == "clean"
    for rel in ("leaf", "parent/file"):
        with pytest.raises(pytest.fail.Exception, match="Cannot safely read"):
            _read_tracked_file(rel)
    with pytest.raises(pytest.fail.Exception, match="Not a regular file"):
        _read_tracked_file("dir")
