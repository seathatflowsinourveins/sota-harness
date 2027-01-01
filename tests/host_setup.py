"""Compares this machine with the repository. Only `just doctor` runs this: CI has no such machine.

It doesn't prove security. It leaves out hooks, `claude doctor`, `codex doctor`, model and effort
overrides, agent teams, listening ports, and files that change while it runs.
"""

from __future__ import annotations

import filecmp
import os
import tomllib
from pathlib import Path
from typing import Any

import httpx2
import pytest
from pydantic import BaseModel, ConfigDict, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = REPO_ROOT / "configs/claude/settings.template.json"
PINS = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
PROFILES = [f"{name}.config.toml" for name in ("fast", "standard", "deep", "adversarial")]
LINKS = [".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"]


class Permissions(BaseModel):
    deny: list[str]
    allow: list[str] = []
    ask: list[str] = []


class Settings(BaseModel):
    # An error must not show what is in the file, because a secret can be in it.
    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)
    permissions: Permissions


class Model(BaseModel):
    name: str
    digest: str


class Tags(BaseModel):
    models: list[Model]


def profile_problem(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return "is missing, a link, or not a file"
    try:
        same = filecmp.cmp(path, REPO_ROOT / "configs/codex" / path.name, shallow=False)
    except OSError as exc:
        return f"can't be read: {exc}"
    return None if same else "is different from the one in configs/codex"


def settings_problem(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return "is missing, a link, or not a file"
    try:
        settings = Settings.model_validate_json(path.read_bytes())
    except (OSError, ValidationError) as exc:
        return f"can't be read: {exc}"
    rules = settings.permissions
    if "sandbox" in (settings.model_extra or {}):
        return "has the key sandbox"
    if any(rule.startswith("Write(") for rule in rules.deny + rules.allow + rules.ask):
        return "has a Write( rule"
    template = Settings.model_validate_json(TEMPLATE.read_bytes())
    missing = [rule for rule in template.permissions.deny if rule not in rules.deny]
    return f"lacks these deny rules: {missing}" if missing else None


def link_problem(link: Path, charter: Path) -> str | None:
    both_exist = link.is_symlink() and link.is_file() and charter.is_file()
    good = both_exist and link.samefile(charter)
    return None if good else f"is not a link to an existing file {charter}"


def models_problem(answer: bytes, pins: dict[str, Any]) -> str | None:
    try:
        models = Tags.model_validate_json(answer).models
    except ValidationError as exc:
        return f"gave an answer that can't be read: {exc}"
    other = [
        model.name
        for model in models
        if model.digest not in pins["local_embedding_digests"].values()
    ]
    if other:
        return f"has models without a pinned digest: {other}"
    wanted = pins["local_embedding_only"]
    return None if wanted in [model.name for model in models] else f"doesn't have {wanted}"


def fail_if_any(problems: dict[object, str | None], hint: str = "") -> None:
    lines = [f"{place} {problem}" for place, problem in problems.items() if problem]
    if lines:
        # Without a traceback, pytest shows only this message and nothing that is in a file.
        pytest.fail("\n".join([*lines, hint]), pytrace=False)


# The report check at the end of `just doctor` can't see a missing case of a parametrized test.
# So each test here looks at all its places itself.
def test_codex_profiles() -> None:
    folder = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    hint = (
        "`just sync-codex-profiles` puts the profiles in place. An Orca session has its own Codex "
        "folder: use an ordinary shell or set CODEX_HOME."
    )
    fail_if_any({folder / name: profile_problem(folder / name) for name in PROFILES}, hint)


def test_claude_settings() -> None:
    path = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "settings.json"
    fail_if_any({path: settings_problem(path)})


def test_charter_links() -> None:
    charter = Path.home() / ".agents/CHARTER.md"
    fail_if_any({Path.home() / link: link_problem(Path.home() / link, charter) for link in LINKS})


def test_ollama_has_only_the_pinned_models() -> None:
    # The address is fixed here, so that no edit of the manifest can send the request elsewhere.
    url = "http://127.0.0.1:11434/api/tags"
    try:
        answer = httpx2.get(url, timeout=5, trust_env=False).raise_for_status().content
    except httpx2.HTTPError as exc:
        pytest.fail(f"Ollama on 127.0.0.1:11434 did not answer: {exc}", pytrace=False)
    fail_if_any({"Ollama on 127.0.0.1:11434": models_problem(answer, PINS["frontier_models"])})
