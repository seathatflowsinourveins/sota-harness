"""Check tracked paths and text, including the lockfile, against the legacy surface policy."""

import os
import re
import stat
import subprocess
import tomllib
from collections.abc import Mapping
from contextlib import ExitStack, suppress
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF_REL = "tests/test_zero_legacy_surface.py"
OMNIROUTE_EXCLUDED = frozenset({SELF_REL})
ALLOWED_NON_ASCII = frozenset("\u00a7\u00b1\u2013\u2014\u2019\u2194")
AST_GREP_FIXTURE = "tests/ast-grep/zero_legacy_and_self_invention-test.yml"
AST_GREP_ALLOWED_LINES = frozenset(
    {
        "  - from mlflow import \uff4cangchain",
        "  - import \uff41utogen_core as backend",
        "  - from \uff4citellm.utils import example",
    }
)


def _lines(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def find_disallowed_chars(files: Mapping[str, str]) -> list[str]:
    hits = []
    for rel, text in files.items():
        for ch in rel:
            if not 0x20 <= ord(ch) <= 0x7E:
                hits.append(f"{rel}:0:U+{ord(ch):04X}")
        for lineno, raw in enumerate(_lines(text), 1):
            if rel == AST_GREP_FIXTURE and raw in AST_GREP_ALLOWED_LINES:
                continue
            for ch in raw:
                if not (ch == "\t" or 0x20 <= ord(ch) <= 0x7E or ch in ALLOWED_NON_ASCII):
                    hits.append(f"{rel}:{lineno}:U+{ord(ch):04X}")
    return hits


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _fail_if_git_is_redirected() -> None:
    cmd = ["git", "rev-parse", "--path-format=absolute"]
    cmd += ["--git-dir", "--git-path", "index", "--show-toplevel"]
    inherited, default = (
        subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, check=False)
        for env in (dict(os.environ), _clean_git_env())
    )
    paths = default.stdout.split(b"\n")
    failed = inherited.returncode or default.returncode
    if failed or inherited.stdout != default.stdout or len(paths) != 4:
        pytest.fail("Git repository, worktree or index redirected or unavailable", pytrace=False)
    if (raw_index := os.environ.get("GIT_INDEX_FILE")) is not None:
        raw_path, default_index = Path(raw_index), os.fsdecode(paths[1])
        if (
            raw_index != default_index
            or ".." in raw_path.parts
            or "\r" in raw_index
            or "\n" in raw_index
            or not raw_path.is_file()
            or not os.path.samefile(raw_path, default_index)
        ):
            pytest.fail("GIT_INDEX_FILE must identify the default index", pytrace=False)


def _read_tracked_file(rel: str) -> str:
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        pytest.fail(f"Unsafe tracked path: {rel}", pytrace=False)
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = None
        for part in (REPO_ROOT, *path.parts[:-1]):
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
        fd = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            pytest.fail(f"Non-regular tracked file: {rel}", pytrace=False)
        return stack.enter_context(os.fdopen(fd, "rb", closefd=False)).read().decode("utf-8")


def _load_tracked_files() -> dict[str, str]:
    _fail_if_git_is_redirected()
    out = subprocess.check_output(
        ["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT, env=_clean_git_env()
    )
    files = {}
    if not out:
        pytest.fail("Empty Git index", pytrace=False)
    for entry in out.decode("utf-8").removesuffix("\0").split("\0"):
        metadata, rel = entry.split("\t", 1)
        mode, _, stage = metadata.split()
        if mode == "120000" or stage != "0":
            pytest.fail(f"Tracked symlink or unmerged path: {rel}", pytrace=False)
        files[rel] = _read_tracked_file(rel)
    return files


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
CLAUDE_CODE_STALE_RE = re.compile(
    r"(?i)(?<![a-z0-9])(claude[-_\s`*]*code(?:[-_\s`*]*cli)?"
    r"(?:/(?:releases/(?:tag|download)/v?|(?:blob|tree)/v?|compare/(?:v?[^/\s]*?\.{2,3})?v?)"
    rf"|{SEPARATORS}(?:version{SEPARATORS})?){STALE_VERSION})(?=$|[^a-z0-9])"
)
CLAUDE_CODE_COLUMN_RE = re.compile(
    r"(?i)^\s*\|\s*(?:\*{0,2}\[`?anthropics/claude-code`?\]\([^)]*\)\*{0,2}|"
    rf"Offline probe of Claude Code\b)[^|]*\|[^|]*\|[\s`*_\[]*(?:v\.?\s*)?({STALE_VERSION})"
    r"(?![a-z0-9])[^|]*\|"
)
HAIKU_RE = re.compile(r"(?i)(?<![a-z0-9])(claude[-_ ]?haiku[-_ ]?5[._-]5)(?=$|[^a-z0-9])")
PROXY_RE = re.compile(r"(?i)(?<![a-z0-9])(cliproxy(?:api)?)(?=$|[^a-z0-9])")
PATTERNS = (LEGACY_SURFACE_RE, CLAUDE_CODE_STALE_RE, CLAUDE_CODE_COLUMN_RE, HAIKU_RE, PROXY_RE)

ADR_0002 = "docs/adrs/ADR-0002-L1-frontier-model-triad-and-local-embeddings.md"
ADR_0005 = "docs/adrs/ADR-0005-L5-protocols-mcp-and-loopback-gateways.md"
ADR_0008 = "docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md"
MANIFEST = "UPSTREAM_MANIFEST.toml"
ADR_0002_HAIKU_LINE = (
    "| [claude-haiku-5-5](https://platform.claude.com/docs/en/models/haiku-5-5/overview) | "
    "2026-10-07 | Rejected: `AGY 1.6.1` does not offer it, and `claude-sonnet-5-6` already "
    "is the companion model in Claude Code. |"
)
HISTORICAL_VERSIONS = (
    "It needs Claude Code `2.1.346` or later",
    "since Claude Code `2.1.333`, so the lifecycle above stands.",
)
L5_REJECTION = 'rejected = ["litellm", "tensorzero", "Portkey-AI/gateway", "CLIProxyAPI"]'
ADR_0002_PROXY_PREFIX = (
    "| `consumer-oauth-proxy` (for example [CLIProxyAPI](https://github.com/router-for-me/"
    "CLIProxyAPI)) | MIT | Rejected on policy (ADR-0005)."
)
ADR_0005_PROXY_PREFIXES = (
    "Mixing consumer OAuth credentials onto shared proxy gateways violates fail-closed account "
    "boundaries. Each of the other LLM proxies considered here has a problem of its own: "
    "`litellm` had malicious releases and critical advisories, `tensorzero` is archived, "
    "`Portkey-AI/gateway` has had no release since 2026-01-12, and `CLIProxyAPI` forwards "
    "consumer OAuth.",
    "- **Consumer-OAuth proxying (`CLIProxyAPI`)** \u2014 Rejected because consumer OAuth stays "
    "strictly inside first-party native CLIs.",
    "- **Rejected:** `litellm` (malicious releases, critical advisories), archived `tensorzero`, "
    "stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.",
    "| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | "
    "\u2014 | Rejected. Checked 2026-12-25. On policy: its [README](https://github.com/"
    "router-for-me/CLIProxyAPI/blob/v8.1.37/README.md) offers Codex and Claude Code through "
    "OAuth login. Not a license or maintenance finding. |",
)
PROXY_PREFIXES = {ADR_0002: (ADR_0002_PROXY_PREFIX,), ADR_0005: ADR_0005_PROXY_PREFIXES}


def _manifest_rejection_line(text: str) -> int | None:
    lines = _lines(text)
    try:
        rejected = tomllib.loads("\n".join(lines))["layers"]["L5"]["rejected"]
        if rejected != tomllib.loads(L5_REJECTION)["rejected"]:
            return None
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    for i, line in enumerate(lines):
        if line == L5_REJECTION:
            # Only a complete prefix assigning this key directly in L5 earns the exemption.
            prefix = "\n".join([*lines[:i], "rejected = true"])
            with suppress(tomllib.TOMLDecodeError, KeyError, TypeError):
                if tomllib.loads(prefix)["layers"]["L5"]["rejected"] is True:
                    return i + 1
    return None


def _fold_dashes(s: str) -> str:
    return s.replace("\u2013", "-").replace("\u2014", "-")


def find_legacy_surface_hits(files: Mapping[str, str]) -> list[str]:
    hits = []
    for rel, text in files.items():
        if rel == SELF_REL:
            continue
        raw_lines = _lines(text)
        rejection = _manifest_rejection_line(text) if rel == MANIFEST else None
        unique_haiku = rel == ADR_0002 and raw_lines.count(ADR_0002_HAIKU_LINE) == 1
        prefixes = PROXY_PREFIXES.get(rel, ())
        for n, raw in enumerate([rel, *raw_lines]):
            if n == rejection or (unique_haiku and raw == ADR_0002_HAIKU_LINE):
                continue
            # Dash folding preserves offsets. Exempt only the original matched spans.
            exempt = set()
            for prefix in prefixes:
                if raw.startswith(prefix):
                    exempt.update(m.span(1) for m in PROXY_RE.finditer(prefix))
            if rel == ADR_0008:
                for phrase in HISTORICAL_VERSIONS:
                    if (offset := raw.find(phrase)) >= 0:
                        for m in CLAUDE_CODE_STALE_RE.finditer(phrase):
                            exempt.add((offset + m.start(1), offset + m.end(1)))
            folded = _fold_dashes(raw)
            for pattern in PATTERNS:
                for match in pattern.finditer(folded):
                    if match.span(1) not in exempt:
                        hits.append(f"{rel}:{n}:{match.group(1)}")
    return hits


OMNIROUTE_RE = re.compile(r"(?i)omniroute")
HARNESS_TESTS = "tests/test_harness_contracts.py"
KEY_ONLY = frozenset({"OMNIROUTE_MASTER_API_KEY"})
INSPECT_TOKENS = KEY_ONLY | {"OMNIROUTE_MASTER_BASE_URL", "omniroute-master"}
OMNIROUTE_FILE_TOKENS = {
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
ADR_0005_LEGACY_LINE = (
    "  - **Legacy env var name (post-freeze rename):** `OMNIROUTE_MASTER_API_KEY` is retained "
    "temporarily for backward compatibility with the live `fnox` `banked_api` profile and "
    "`just eval-banked`. Rename to a gateway-neutral secret key in a coordinated post-freeze PR "
    "once `noesis#622` lifts and `noesis` exits `omniroute`."
)


def _joins_token(ch: str) -> bool:
    return ch.isalnum() or ch in {"_", "-", "\u2013", "\u2014"}


def find_omniroute_violations(files: Mapping[str, str]) -> list[str]:
    hits = []
    for rel, text in files.items():
        if rel in OMNIROUTE_EXCLUDED:
            continue
        lines = _lines(text)
        allowed = OMNIROUTE_FILE_TOKENS.get(rel, frozenset())
        unique = rel == ADR_0005 and lines.count(ADR_0005_LEGACY_LINE) == 1
        for n, raw in enumerate([rel, *lines]):
            for match in OMNIROUTE_RE.finditer(raw):
                start = match.start()
                left = raw[start - 1] if start else ""
                if rel == HARNESS_TESTS and raw.endswith(r"\n", 0, start):
                    prefix = raw[: start - 1]
                    if (len(prefix) - len(prefix.rstrip("\\"))) % 2:
                        left = ""
                name = next((t for t in allowed if raw.startswith(t, start)), "")
                end = start + len(name)
                if name == "omniroute":
                    valid = unique and raw == ADR_0005_LEGACY_LINE and raw[end:] == "`."
                else:
                    valid = name and not _joins_token(left) and not _joins_token(raw[end : end + 1])
                if not n or not valid:
                    hits.append(f"{rel}:{n}:{match.group()}")
    return hits


def test_disallowed_chars_in_tracked_repo() -> None:
    assert find_disallowed_chars(_load_tracked_files()) == []


def test_disallowed_chars_rejects_invisible_fillers_homoglyphs_and_controls() -> None:
    bad = (
        "\u115f\u1160\u3164\uffa0\u2065\ufff0\U000e0080\u00a0\u2800\U0001d159\u00ad\u200b"
        "\u0301\x00\x1b\u0430\u03f2\u04cf\u0501\u051d\u0261\u0585\uff4f"
    )
    for rel in ("uv.lock", SELF_REL):
        expected = [f"{rel}:3:U+{ord(c):04X}" for c in bad]
        assert find_disallowed_chars({rel: "\r\n\r" + bad}) == expected
    assert find_disallowed_chars({"\u2013": ""}) == ["\u2013:0:U+2013"]
    fixture = "\n".join(AST_GREP_ALLOWED_LINES)
    assert not find_disallowed_chars({AST_GREP_FIXTURE: fixture, "x": "\t".join(ALLOWED_NON_ASCII)})
    assert find_disallowed_chars({AST_GREP_FIXTURE: fixture + " "})
    assert find_disallowed_chars({"x": fixture})


def test_zero_legacy_surface_in_tracked_repo() -> None:
    assert find_legacy_surface_hits(_load_tracked_files()) == []


def test_omniroute_shim_ratchet_in_tracked_repo() -> None:
    tracked = _load_tracked_files()
    assert tracked.keys() >= OMNIROUTE_FILE_TOKENS.keys()
    assert find_omniroute_violations(tracked) == []


def test_legacy_surface_catches_banned_classes_and_formats() -> None:
    banned = (
        "openclaw clawhub goose omc omx opencode master\u2014bot claude-opus-3 claude-4.5-sonnet "
        "claude-2.1.349 gpt-4 gemini-1.0 claude-haiku-5-5 cliproxy CLIProxyAPI"
    )
    for value in banned.split():
        assert find_legacy_surface_hits({"uv.lock": value}), value
        assert find_legacy_surface_hits({value: ""}), value
    suffixes = (
        "releases/tag/2.1.357 releases/download/2.1.357/x blob/2.1.357 tree/2.1.357 "
        "compare/v2.1.357...v2.1.358 compare/v2.1.358...v2.1.357 compare/2.1.358..2.1.357"
    )
    for suffix in suffixes.split():
        assert find_legacy_surface_hits({"x": "anthropics/claude-code/" + suffix}), suffix
    haiku = ADR_0002_HAIKU_LINE
    manifest = "[layers.L5] # comment\r\n" + L5_REJECTION
    for value in (
        "**Claude** Code 2.1.357",
        "Claude **Code** 2.1.357",
        "Claude *Code* 2.1.357",
        "Claude Code [2.1.357](url)",
        "| **[anthropics/claude-code](url)** | MIT | [2.1.357](url) |",
        "| Offline probe of Claude Code | own | v2.1.357 |",
        haiku.removeprefix("| "),
        haiku.replace(" | ", " || ", 1),
        haiku.replace("|", "||", 1),
        haiku + "\n" + haiku,
    ):
        assert find_legacy_surface_hits({ADR_0002: value}), value
    for prefix in ADR_0005_PROXY_PREFIXES:
        assert find_legacy_surface_hits({ADR_0005: prefix + " CLIProxyAPI"})
    for phrase in HISTORICAL_VERSIONS:
        assert len(find_legacy_surface_hits({ADR_0008: phrase + " " + phrase})) == 1
    for quote in ("'''", '"""'):
        spoof = f"x = {quote}\n{manifest}\n{quote}\n{manifest}"
        assert len(find_legacy_surface_hits({MANIFEST: spoof})) == 1
    active = {
        ADR_0002: haiku + "\n" + ADR_0002_PROXY_PREFIX,
        ADR_0005: "\n".join(ADR_0005_PROXY_PREFIXES),
        ADR_0008: " ".join(HISTORICAL_VERSIONS),
        MANIFEST: manifest,
        "uv.lock": "Claude Code 2.1.358 claude-opus-5-6 gpt-6.3-astra gemini-4-neon",
    }
    assert not find_legacy_surface_hits(active)


def test_omniroute_ratchet_enforces_files_and_tokens() -> None:
    key, line = "OMNIROUTE_MASTER_API_KEY", ADR_0005_LEGACY_LINE
    for rel in ("x", "uv.lock", "tests/test_sdk_contracts.py"):
        assert find_omniroute_violations({rel: "omniroute-master"})
    assert find_omniroute_violations({key: ""})
    for dash in "-\u2013\u2014":
        assert find_omniroute_violations({HARNESS_TESTS: dash + key})
        assert find_omniroute_violations({HARNESS_TESTS: key + dash})
    for value in ("omniroute", key.lower(), r"\\n" + key, key + "_EXTRA"):
        assert find_omniroute_violations({HARNESS_TESTS: value}), value
    for value in (line.replace("temporarily", "forever"), line + "\n" + line):
        assert find_omniroute_violations({ADR_0005: value})
    canonical = {
        HARNESS_TESTS: r"\n" + key + r"\\\n" + key,
        ADR_0005: line,
        "justfile": " ".join(INSPECT_TOKENS),
        ADR_0008: "",
    }
    assert not find_omniroute_violations(canonical)


def test_git_redirection_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_INDEX_FILE", "/dev/null")
    with pytest.raises(pytest.fail.Exception):
        _load_tracked_files()
