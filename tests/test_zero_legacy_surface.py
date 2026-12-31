import os
import re
import stat
import subprocess
import tomllib
import unicodedata
from collections.abc import Mapping
from contextlib import ExitStack
from pathlib import Path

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

STALE_VERSION = r"(?:2\.1\.(?:35[0-7]|3[0-4]\d|[0-2]\d{2}|\d{1,2})|2\.0\.\d+|[01]\.\d+\.\d+)"
LEGACY_SURFACE_RE = re.compile(
    r"(?i)(?<![a-z0-9])(openclaw|clawhub|goose|omc|omx|opencode|master[-_ ]?bot|"
    r"claude[-_ ]?(?:opus|sonnet|haiku)[-_ ]?[34]|"
    r"claude[-_ ]?(?:3(?:[._-]?[57])?|4(?:[._-]?[567])?)[-_ ]?(?:opus|sonnet|haiku)|"
    r"gpt[-_ ]?(?:3[._-]5|4(?:[._-](?:[015]|turbo))?)|"
    r"gemini[-_ ]?(?:1[._-][05]|2[._-]0|3(?:[._-]\d+)?)|"
    rf"claude[-_ ]+{STALE_VERSION})(?=$|[^a-z0-9])"
)
SEPARATORS = r"""[\s`*_'"=:()\[\]{}@|,v./-]{0,24}"""
# A zero-width boundary keeps a preceding newline on the previous line.
CLAUDE_CODE_STALE_RE = re.compile(
    r"(?i)(?<![a-z0-9])(claude[-_\s`]*code(?:[-_\s`*]*cli)?"
    rf"(?:/(?:releases/(?:tag|download)|blob|tree|compare)/v|"
    rf"{SEPARATORS}(?:version{SEPARATORS})?)"
    rf"{STALE_VERSION})(?=$|[^a-z0-9])"
)
# ADR-0003 repeats the version in a separate column, independent of the label or tag.
CLAUDE_CODE_COLUMN_RE = re.compile(
    r"(?i)^\s*\|\s*(?:\[`?anthropics/claude-code`?\]\(|Offline probe of Claude Code\b)"
    rf"[^|]*\|[^|]*\|[\s`*_]*(?:v\.?\s*)?({STALE_VERSION})(?![a-z0-9])[^|]*\|"
)
HAIKU_RE = re.compile(r"(?i)(?<![a-z0-9])(claude[-_ ]?haiku[-_ ]?5[._-]5)(?=$|[^a-z0-9])")
PROXY_RE = re.compile(r"(?i)(?<![a-z0-9])(cliproxy(?:api)?)(?=$|[^a-z0-9])")
OMNIROUTE_RE = re.compile(r"(?i)omniroute")
SCAN_TRANSLATION = str.maketrans(
    "аеорсухѕіјһкмтАВЕКМНОРСТХЅІЈ"
    "αεορυχκιντΑΒΕΗΙΚΜΝΟΡΤΥΧΖ"
    "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d",
    "aeopcyxsijhkmtABEKMHOPCTXSIJaeopuxkivtABEHIKMNOPTYXZ----------",
)

HISTORICAL_VERSIONS = (
    "It needs Claude Code `2.1.346` or later",
    "since Claude Code `2.1.333`, so the lifecycle above stands.",
)
ADR_0005_LEGACY_LINE = (
    "  - **Legacy env var name (post-freeze rename):** `OMNIROUTE_MASTER_API_KEY` is retained "
    "temporarily for backward compatibility with the live `fnox` `banked_api` profile and "
    "`just eval-banked`. Rename to a gateway-neutral secret key in a coordinated post-freeze PR "
    "once `noesis#622` lifts and `noesis` exits `omniroute`."
)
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


def _invisible(ch: str) -> bool:
    return (
        unicodedata.category(ch) in {"Cf", "Mn", "Me"}
        or ord(ch) in {0x034F, 0x180E}
        or 0xFE00 <= ord(ch) <= 0xFE0F
        or 0xE0000 <= ord(ch) <= 0xE007F
    )


def _normalize_for_scan(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii():
        return text
    # Strip marks before composition can hide them in a letter, and again after NFKC.
    visible = "".join(ch for ch in text if not _invisible(ch))
    return "".join(
        " " if unicodedata.category(ch) == "Zs" else ch
        for ch in unicodedata.normalize("NFKC", visible)
        if not _invisible(ch)
    ).translate(SCAN_TRANSLATION)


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


def _manifest_rejection_line(text: str) -> int | None:
    try:
        rejected = tomllib.loads(text)["layers"]["L5"]["rejected"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    if rejected != ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]:
        return None

    # A real header or assignment starts after a complete TOML document. Let the
    # parser track multiline strings, escaped quotes, comments and open arrays.
    section = ""
    lines = text.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        if line != L5_REJECTION and not line.lstrip().startswith("["):
            continue
        try:
            tomllib.loads("\n".join(lines[:i]))
        except tomllib.TOMLDecodeError:
            continue
        if line == L5_REJECTION:
            if section == "[layers.L5]":
                return i + 1
        else:
            section = line.partition("#")[0].strip()
    return None


def _haiku_rejection(line: str) -> bool:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return (
        len(cells) == 3
        and cells[0].startswith("[claude-haiku-5-5](")
        and cells[1] == "2026-10-07"
        and cells[2].startswith("Rejected:")
        and len(HAIKU_RE.findall(line)) == 1
    )


def _proxy_rejection(rel: str, match: re.Match[str]) -> bool:
    line = match.string
    if rel == ADR_0002:
        return line.startswith(ADR_0002_PROXY_PREFIX) and match.end() <= len(ADR_0002_PROXY_PREFIX)
    return rel == ADR_0005 and any(
        line.startswith(prefix) and match.end() <= len(prefix) for prefix in ADR_0005_PROXY_PREFIXES
    )


def _exempt_starts(rel: str, raw: str, pattern: re.Pattern[str]) -> set[int]:
    # Match only raw evidence, then map its start into the normalized line.
    # Extra matches, including identical spellings, cannot reuse that exemption.
    if pattern is CLAUDE_CODE_STALE_RE and rel == ADR_0008:
        allowed = (m for m in pattern.finditer(raw) if _historical_version(m))
    elif pattern is PROXY_RE and rel in {ADR_0002, ADR_0005}:
        allowed = (m for m in pattern.finditer(raw) if _proxy_rejection(rel, m))
    else:
        return set()
    return {len(_normalize_for_scan(raw[: m.start()])) for m in allowed}


def find_legacy_surface_hits(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel == SELF_REL:
            continue
        path = _normalize_for_scan(rel)
        for pattern in (LEGACY_SURFACE_RE, HAIKU_RE, PROXY_RE, CLAUDE_CODE_STALE_RE):
            hits.extend(f"{rel}:0:{m.group(1)}" for m in pattern.finditer(path))

        raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        normalized = _normalize_for_scan(text)
        for match in CLAUDE_CODE_STALE_RE.finditer(normalized):
            lineno = normalized.count("\n", 0, match.start()) + 1
            start = match.start() - normalized.rfind("\n", 0, match.start()) - 1
            if start in _exempt_starts(rel, raw_lines[lineno - 1], CLAUDE_CODE_STALE_RE):
                continue
            hits.append(f"{rel}:{lineno}:{match.group(1)}")

        rejection_line = _manifest_rejection_line(text) if rel == MANIFEST else None
        pairs = zip(raw_lines, normalized.split("\n"), strict=True)
        for lineno, (raw, line) in enumerate(pairs, start=1):
            if rel == ADR_0003 and (column := CLAUDE_CODE_COLUMN_RE.match(line)):
                hits.append(f"{rel}:{lineno}:{column.group(1)}")
            hits.extend(f"{rel}:{lineno}:{m.group(1)}" for m in LEGACY_SURFACE_RE.finditer(line))
            labels = HAIKU_RE.findall(line)
            if not (rel == ADR_0002 and len(labels) == 1 and _haiku_rejection(raw)):
                hits.extend(f"{rel}:{lineno}:{label}" for label in labels)
            if lineno == rejection_line:
                continue
            allowed = _exempt_starts(rel, raw, PROXY_RE)
            for match in PROXY_RE.finditer(line):
                if match.start() not in allowed:
                    hits.append(f"{rel}:{lineno}:{match.group(1)}")
    return hits


def _joins_token(ch: str) -> bool:
    return ch.isalnum() or _invisible(ch) or _normalize_for_scan(ch) in {"_", "-"}


def _valid_shim_token(rel: str, line: str, start: int, unique_rename: bool) -> bool:
    if start and _joins_token(line[start - 1]):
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
        if end < len(line) and _joins_token(line[end]):
            continue
        if name == "omniroute":
            return unique_rename and line == ADR_0005_LEGACY_LINE and line[start:] == "omniroute`."
        return True
    return False


def find_omniroute_violations(files: Mapping[str, str]) -> list[str]:
    hits: list[str] = []
    for rel, text in files.items():
        if rel in OMNIROUTE_EXCLUDED:
            continue
        if OMNIROUTE_RE.search(_normalize_for_scan(rel)):
            hits.append(f"{rel}:0:omniroute-in-path")
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        unique_rename = rel == ADR_0005 and lines.count(ADR_0005_LEGACY_LINE) == 1
        for lineno, raw in enumerate(lines, start=1):
            count = len(OMNIROUTE_RE.findall(_normalize_for_scan(raw)))
            if not count:
                continue
            if rel not in OMNIROUTE_FILE_TOKENS:
                hits.extend([f"{rel}:{lineno}:unexpected-file"] * count)
                continue
            valid = sum(
                _valid_shim_token(rel, raw, m.start(), unique_rename)
                for m in OMNIROUTE_RE.finditer(raw)
            )
            if count != valid:
                hits.extend([f"{rel}:{lineno}:unauthorized-omniroute-token"] * abs(count - valid))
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
                "claude-4.5-sonnet",
                "claude-4-5-sonnet",
                "claude-4-6-opus",
                "claude_4_7_haiku",
                "claude-2.1.349",
                "claude-2.1.300",
                "claude-1.0.99",
                "claude-0.2.100",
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
        "claude-code/releases/download/v2.1.357",
        "claude-code/blob/v2.1.357",
        "claude-code/tree/v2.1.357",
        "claude-code/compare/v2.1.357",
        "Claude Code** **2.1.357",
        "Claude Code__ __v.2.1.357",
        "Claude Code` [v2.1.357",
        "Claude Code {2.1.357",
        "Claude Code (version 2.1.357",
        "Claude Code version: `v.2.1.357",
        "Claude Code | `2.1.357",
        "Claude Code, 2.1.357",
        "claude_code_cli = '0.2.100",
        "claude-code-cli@2.1.357",
        "Claude Code CLI version v2.1.357",
        "Claude Code v. 2.1.357",
        "Claude Code v**2.1.357",
        "Claude Code** CLI version 2.1.357",
        "Claude Code" + " " * 24 + "2.1.357",
        "Claude Code\n2.1.354",
        "Claude\nCode 2.1.354",
        *(
            f"Claude Code {v}"
            for v in (
                "0.2.100",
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
    "reference",
    [
        "**Claude Code** **2.1.357**",
        "__Claude Code__ __2.1.357__",
        "`Claude Code` [v.2.1.357]",
        "[Claude Code] {2.1.357}",
        "Claude Code — 2.1.357",
        "Claude Code – version 2.1.357",
        "Claude Code_2.1.357",
        "Claude Code | 2.1.357 |",
        "https://github.com/anthropics/claude-code/releases/download/v2.1.357/archive",
    ],
)
def test_formatted_versions_in_text_and_paths(reference: str) -> None:
    hits = find_legacy_surface_hits({reference: f"heading\r\n{reference}"})
    assert len(hits) == 2
    assert hits[0].startswith(f"{reference}:0:")
    assert hits[1].startswith(f"{reference}:2:")


@pytest.mark.parametrize(
    "row",
    [
        "| [anthropics/claude-code](https://github.com/anthropics/claude-code/releases/tag/"
        "v2.1.358) | MIT | `v2.1.357` |",
        "| Offline probe of Claude Code `2.1.358` | Own test | `v2.1.357` |",
        "| [anthropics/claude-code](...v2.1.358) | MIT | **2.1.357** |",
        "| [anthropics/claude-code](...v2.1.358) | MIT | `2.1.357` (old) |",
        "|[anthropics/claude-code](...) | MIT | `2.1.357` |",
        "  | [anthropics/claude-code](...) | MIT | `2.1.357` |",
        "| [`anthropics/claude-code`](...) | MIT | `2.1.357` |",
        "| [anthropics/claude-code](...) | MIT | __v.2.1.3\u00ad57__ |",
    ],
)
def test_formatted_version_column(row: str) -> None:
    assert find_legacy_surface_hits({ADR_0003: row}) == [f"{ADR_0003}:1:2.1.357"]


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
    prefix = "| [claude-haiku-5-5](url) | 2026-10-07 | Rejected: unavailable |"
    assert find_legacy_surface_hits({ADR_0002: prefix}) == []
    for line in (
        "| claude-haiku-5-5 | 2026-10-07 | Rejected: unavailable |",
        "| [claude-haiku-5-5](u) | Adopted | Rejected: fake |",
        "| [claude-haiku-5-5](u) | 2026-10-07 | Adopted (not | Rejected: x) |",
        prefix.replace("5-5", "5-\u00ad5"),
        prefix.replace("5-5", "5\u20115"),
    ):
        assert find_legacy_surface_hits({ADR_0002: line}) == [f"{ADR_0002}:1:claude-haiku-5-5"]
    assert len(find_legacy_surface_hits({ADR_0002: prefix + " claude-haiku-5-5"})) == 2


def test_manifest_rejection_requires_exact_line_and_section() -> None:
    row = 'rejected = ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]'
    allowed = f"[layers.L5]\nname = 'gateways'\n{row}"
    assert find_legacy_surface_hits({MANIFEST: allowed}) == []
    assert find_legacy_surface_hits({MANIFEST: allowed.replace("\n", "\r\n") + "\r\n"}) == []
    for text in (row, f"[layers.L5]\n[layers.L6]\n{row}", allowed + " # comment"):
        assert len(find_legacy_surface_hits({MANIFEST: text})) == 1
    assert len(find_legacy_surface_hits({MANIFEST: allowed + " # adopt CLIProxyAPI"})) == 2


@pytest.mark.parametrize("quotes", ['"""', "'''"])
def test_manifest_multiline_content_cannot_authorize_a_rejection(quotes: str) -> None:
    row = 'rejected = ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]'
    fake_section = f"[layers.L6]\nnote = {quotes}\n[layers.L5]\n{quotes}\n{row}"
    fake_row = f"[layers.L5]\nnote = {quotes}\n{row}\n{quotes}"
    assert find_legacy_surface_hits({MANIFEST: fake_section}) == [f"{MANIFEST}:5:CLIProxyAPI"]
    assert find_legacy_surface_hits({MANIFEST: fake_row}) == [f"{MANIFEST}:3:CLIProxyAPI"]
    # A genuine assignment elsewhere must not authorize a lookalike inside a string.
    assert find_legacy_surface_hits({MANIFEST: f"{fake_row}\n{row}"}) == [
        f"{MANIFEST}:3:CLIProxyAPI"
    ]
    allowed = (
        f"[layers.L5] # {quotes}\nnote = {quotes}\n[layers.L6]\n{quotes}\n"
        f"short = {quotes}# text{quotes} # {quotes}\n{row}"
    )
    assert find_legacy_surface_hits({MANIFEST: allowed}) == []


def test_manifest_escaped_quotes_and_malformed_toml() -> None:
    text = '[layers.L5]\nnote = """\n\\"\\"\\"\n[layers.L6]\n"""\n' + L5_REJECTION
    assert find_legacy_surface_hits({MANIFEST: text}) == []
    assert find_legacy_surface_hits({MANIFEST: text + "\nbroken ="}) == [
        f"{MANIFEST}:6:CLIProxyAPI"
    ]


def test_legacy_surface_allows_active_models() -> None:
    files = {
        "README.md": "claude-opus-5-6 Claude Code 2.1.358 gpt-6.3-astra gemini-4-neon",
        MANIFEST: 'claude_code = "2.1.358"',
        ADR_0002: "Claude Code `2.1.358` claude-code/releases/tag/v2.1.358",
        ADR_0003: "`Claude Code` (`2.1.358`, ...)",
        ADR_0008: "Claude Code `2.1.358`",
        "doc": "Claude Code 2.1.3580 Claude Code 2.2.0 Claude Code 3.0.0",
        "tools": "Claude Code | uv 0.13.11 | Python 1.2.3\nClaude Code. See 2.1.357.",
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
    original = (REPO_ROOT / ADR_0005).read_text(encoding="utf-8").splitlines()[66]
    assert find_omniroute_violations({ADR_0005: original}) == []
    assert find_omniroute_violations({ADR_0005: f"{original}\r\n{original}"}) == [
        f"{ADR_0005}:{i}:unauthorized-omniroute-token" for i in (1, 2)
    ]
    for line in (
        f"{prefix} ... {suffix}",
        original.replace("temporarily", "permanently"),
        original.replace("omniroute", "omni\u00adroute"),
        suffix,
        f"{prefix} omniroute",
        f"{prefix} {suffix} trailing",
    ):
        assert find_omniroute_violations({ADR_0005: line}) == [
            f"{ADR_0005}:1:unauthorized-omniroute-token"
        ]
    assert len(find_omniroute_violations({ADR_0005: f"{prefix} omniroute {suffix}"})) == 2


@pytest.mark.parametrize(
    "mark",
    [
        "\u00ad",
        "\u034f",
        "\u061c",
        "\u180e",
        "\u200e",
        "\u202a",
        "\ufe00",
        "\U000e0020",
        "\u20dd",
        "\u0301",
    ],
)
def test_invisible_characters_in_text_and_paths(mark: str) -> None:
    path = f"configs/open{mark}claw.yaml"
    assert find_legacy_surface_hits(
        {path: f"head\r\nopen{mark}claw\rClaude Co{mark}de 0.2.100"}
    ) == [
        f"{path}:0:openclaw",
        f"{path}:3:Claude Code 0.2.100",
        f"{path}:2:openclaw",
    ]
    path = f"configs/omni{mark}route.yaml"
    assert find_omniroute_violations({path: ""}) == [f"{path}:0:omniroute-in-path"]
    assert find_omniroute_violations({"justfile": f"omni{mark}route-master"}) == [
        "justfile:1:unauthorized-omniroute-token"
    ]


@pytest.mark.parametrize(
    "token",
    [
        "x\u0301omniroute-master",
        "omniroute-master\u0300x",
        "\u0301OMNIROUTE_MASTER_API_KEY",
        "omniroute-master\u00adx",
        "omniroute-master\u200ex",
        "\u043emniroute-master",
        "\u03bfmniroute-master",
        "omniroute\u2010master",
        "omniroute\u2011master",
        "omniroute-master\u2011v2",
        "ｏｍｎｉｒｏｕｔｅ-master",
    ],
)
def test_shim_requires_ascii_spelling_and_raw_boundaries(token: str) -> None:
    clean = "It’s valid — `omniroute-master`"
    assert find_omniroute_violations({ADR_0008: clean}) == []
    assert find_omniroute_violations({ADR_0008: f"{clean} {token}"}) == [
        f"{ADR_0008}:1:unauthorized-omniroute-token"
    ]


def test_normalized_matches_cannot_borrow_raw_exemptions() -> None:
    prefix = ADR_0005_PROXY_PREFIXES[1]
    disguised = prefix.replace("CLIProxyAPI", "CLIProxy\u00adAPI")
    for line in (disguised, prefix + " CLIProxy\u00adAPI"):
        assert find_legacy_surface_hits({ADR_0005: line}) == [f"{ADR_0005}:1:CLIProxyAPI"]
    for phrase in HISTORICAL_VERSIONS:
        for altered in ("Cl\u0430ude", "Cl\u03b1ude", "Clau\u200bde", "Ｃlaude"):
            line = "— " + phrase + " " + phrase.replace("Claude", altered)
            assert len(find_legacy_surface_hits({ADR_0008: line})) == 1


@pytest.mark.parametrize("dash", "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d")
def test_unicode_dashes_and_homoglyphs(dash: str) -> None:
    path = f"configs/claude{dash}4.5{dash}s\u043ennet.yaml"
    assert find_legacy_surface_hits({path: "\u039fpenCl\u0430w"}) == [
        f"{path}:0:claude-4.5-sonnet",
        f"{path}:1:OpenClaw",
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
def test_index_checks_precede_self_exclusion(
    mode: str, stage: str, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = f"{mode} {'a' * 40} {stage}\t{SELF_REL}\0".encode()
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: entry)
    with pytest.raises(pytest.fail.Exception, match=reason):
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
