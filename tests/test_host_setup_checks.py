"""Tests the checks of `just doctor` on made-up hosts, because CI has no machine that is set up."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest

import host_setup
from host_setup import REPO_ROOT, TEMPLATE

PINS = host_setup.PINS["frontier_models"]
# Not imported: a test has to fail if `just doctor` no longer looks at one of these.
PROFILES = [f"{name}.config.toml" for name in ("fast", "standard", "deep", "adversarial")]
LINKS = [".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"]
NO_FILE = "is missing, a link, or not a file"


def good_host(home: Path, codex: str = ".codex", claude: str = ".claude") -> None:
    for folder in {".agents", ".claude", ".codex", ".gemini", codex, claude}:
        (home / folder).mkdir()
    for name in PROFILES:
        shutil.copyfile(REPO_ROOT / "configs/codex" / name, home / codex / name)
    shutil.copyfile(TEMPLATE, home / claude / "settings.json")
    (home / ".agents/CHARTER.md").write_text("charter", encoding="utf-8")
    for link in LINKS:
        (home / link).symlink_to(home / ".agents/CHARTER.md")


def run(home: Path, *options: str, **env: str) -> subprocess.CompletedProcess[str]:
    """Run every check but the one for Ollama."""
    command = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-k", "not ollama"]
    return subprocess.run(
        [*command, *options, "tests/host_setup.py"],
        cwd=REPO_ROOT,
        env={"HOME": str(home), **env},
        text=True,
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize("folders", [{}, {"codex": "my codex", "claude": "my claude"}])
def test_a_good_host_passes(tmp_path: Path, folders: dict[str, str]) -> None:
    good_host(tmp_path, **folders)
    names = {"codex": "CODEX_HOME", "claude": "CLAUDE_CONFIG_DIR"}
    # Both tools take an empty variable for a missing one.
    env = {name: str(tmp_path / folders[key]) if folders else "" for key, name in names.items()}
    res = run(tmp_path, **env)
    assert res.returncode == 0, res.stdout
    assert "3 passed, 1 deselected" in res.stdout


def test_a_bad_host_fails_every_check_and_every_problem_is_listed(tmp_path: Path) -> None:
    good_host(tmp_path)
    (tmp_path / "other").write_text("charter", encoding="utf-8")
    bad = [tmp_path / ".claude/settings.json"]
    bad[0].unlink()
    for name in PROFILES:
        bad.append(tmp_path / ".codex" / name)
        bad[-1].write_text("other", encoding="utf-8")
    for link in LINKS:
        bad.append(tmp_path / link)
        bad[-1].unlink()
        bad[-1].symlink_to(tmp_path / "other")
    res = run(tmp_path)
    assert "3 failed, 1 deselected" in res.stdout
    assert [path for path in bad if f"{path} is " not in res.stdout] == []


def test_a_profile_that_cannot_be_read_is_a_problem(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fail(*args: object, **options: object) -> bool:
        raise PermissionError(13, "Permission denied")

    path = tmp_path / PROFILES[0]
    path.write_text("profile", encoding="utf-8")
    monkeypatch.setattr(host_setup.filecmp, "cmp", fail)
    assert host_setup.profile_problem(path) == "can't be read: [Errno 13] Permission denied"


def test_an_error_never_shows_what_is_in_the_file(tmp_path: Path) -> None:
    good_host(tmp_path)
    for bad in (
        '{"env": {"KEY": "my-secret"}}',
        TEMPLATE.read_text(encoding="utf-8") + "my-secret",
        '{"permissions": "my-secret"}',
    ):
        (tmp_path / ".claude/settings.json").write_text(bad, encoding="utf-8")
        # With these options, pytest also shows the values of all variables.
        res = run(tmp_path, "-vvl", "--full-trace")
        assert "1 failed, 2 passed, 1 deselected" in res.stdout
        assert "my-secret" not in res.stdout + res.stderr


@pytest.mark.parametrize("kind", ["missing", "link", "pipe", "folder"])
def test_only_a_file_counts(tmp_path: Path, kind: str) -> None:
    for source, check in (
        (REPO_ROOT / "configs/codex" / PROFILES[0], host_setup.profile_problem),
        (TEMPLATE, host_setup.settings_problem),
    ):
        path = tmp_path / source.name
        if kind == "link":
            path.symlink_to(source)
        elif kind == "pipe":
            os.mkfifo(path)
        elif kind == "folder":
            path.mkdir()
        assert check(path) == NO_FILE


def test_codex_home_is_the_folder_that_codex_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex follows `link` before `..`."""
    (tmp_path / "real/child").mkdir(parents=True)
    (tmp_path / "link").symlink_to("real/child")
    monkeypatch.setenv("CODEX_HOME", f"{tmp_path}/link/..")
    for name in PROFILES:
        shutil.copyfile(REPO_ROOT / "configs/codex" / name, tmp_path / name)
    with pytest.raises(pytest.fail.Exception, match=r"link/\.\./fast\.config\.toml is missing"):
        host_setup.test_codex_profiles()
    for name in PROFILES:
        (tmp_path / name).rename(tmp_path / "real" / name)
    host_setup.test_codex_profiles()


def settings(**permissions: Any) -> dict[str, Any]:
    good = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    return good | {"permissions": good["permissions"] | permissions}


DENY = settings()["permissions"]["deny"]


@pytest.mark.parametrize(
    ("bad", "problem"),
    [
        (settings() | {"sandbox": None}, "has the key sandbox"),
        (settings(deny=DENY[1:]), f"lacks these deny rules: {DENY[:1]}"),
        (settings(deny=[*DENY, "Write(x)"]), "has a Write( rule"),
        (settings(allow=["Write(x)"]), "has a Write( rule"),
        (settings(ask=["Write(x)"]), "has a Write( rule"),
        (settings(deny="Read(x)"), "permissions.deny"),
        (settings(deny=None), "permissions.deny"),
        (settings(allow=[*DENY, 1]), "permissions.allow."),
        (settings(ask={}), "permissions.ask"),
        ({"permissions": {}}, "permissions.deny"),
        ({}, "permissions"),
        ([], "Settings"),
    ],
)
def test_bad_settings(tmp_path: Path, bad: object, problem: str) -> None:
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    assert problem in str(host_setup.settings_problem(path))


def test_settings_are_one_json_document_and_may_have_more_rules(tmp_path: Path) -> None:
    path, text = tmp_path / "settings.json", TEMPLATE.read_text(encoding="utf-8")
    path.write_text(json.dumps(settings(deny=["Read(x)", *DENY], ask=["Bash"])), encoding="utf-8")
    assert host_setup.settings_problem(path) is None
    for bad in ("", text * 2, text.replace("{", "{,", 1), text.replace("{", r'{"x": "\ud800",', 1)):
        path.write_text(bad, encoding="utf-8")
        assert "can't be read" in str(host_setup.settings_problem(path))


@pytest.mark.parametrize(
    "kind", ["absent", "hard link", "dangling", "folder", "slash at the end", "other, no charter"]
)
def test_bad_charter_link(tmp_path: Path, kind: str) -> None:
    link, charter, other = (tmp_path / name for name in ("CLAUDE.md", "CHARTER.md", "other"))
    charter.write_text("charter", encoding="utf-8")
    if kind == "hard link":
        link.hardlink_to(charter)
    elif kind == "slash at the end":
        os.symlink(f"{charter}/", link)
    elif kind != "absent":
        link.symlink_to(other if kind == "other, no charter" else charter)
        charter.rename(other)
    if kind == "folder":
        charter.mkdir()
    assert "is not a link to an existing file" in str(host_setup.link_problem(link, charter))


NAME, DIGEST = PINS["local_embedding_only"], PINS["local_embedding_digests"]["740m-q8_0"]
GOOD = {"name": NAME, "digest": DIGEST}


@pytest.mark.parametrize(
    ("models", "problem"),
    [
        ([GOOD, GOOD | {"name": f"{NAME}-q8_0"}], None),
        ([GOOD | {"digest": PINS["local_embedding_digests"]["740m-mxfp8"]}], None),
        ([GOOD | {"name": f"{NAME}-q8_0"}], f"doesn't have {NAME}"),
        ([], f"doesn't have {NAME}"),
        ([GOOD, {"name": "chat:1b", "digest": "0" * 64}], "without a pinned digest: ['chat:1b']"),
        ([GOOD | {"digest": "0" * 64}], f"without a pinned digest: ['{NAME}']"),
        ([{"name": NAME}], "models.0.digest"),
        ([GOOD, None], "models.1"),
        ({"a": GOOD}, "models"),
    ],
)
def test_ollama_models(models: object, problem: str | None) -> None:
    found = host_setup.models_problem(json.dumps({"models": models}).encode(), PINS)
    assert found is None if problem is None else problem in str(found)


@pytest.mark.parametrize("case", ["good", "offline", "redirect", "error", "two documents"])
def test_ollama_request(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    def get(url: str, **options: object) -> httpx2.Response:
        assert (url, options) == (
            "http://127.0.0.1:11434/api/tags",
            {"timeout": 5, "trust_env": False},
        )
        if case == "offline":
            raise httpx2.ConnectError("offline")
        text = json.dumps({"models": [GOOD]}) * (2 if case == "two documents" else 1)
        status = {"redirect": 302, "error": 500}.get(case, 200)
        return httpx2.Response(status, text=text, request=httpx2.Request("GET", url))

    monkeypatch.setattr(httpx2, "get", get)
    if case == "good":
        host_setup.test_ollama_has_only_the_pinned_models()
        return
    with pytest.raises(pytest.fail.Exception, match="Ollama on 127.0.0.1:11434"):
        host_setup.test_ollama_has_only_the_pinned_models()
