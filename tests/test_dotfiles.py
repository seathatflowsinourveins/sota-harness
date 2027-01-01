"""mise puts the files named in `mise.toml` in place. Here it does so in made-up home folders."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILES = {path.name: path.read_text() for path in REPO_ROOT.glob("configs/codex/*.config.toml")}
LINKS = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")


def dot(home: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    """Run `mise dot` with another home folder. Nobody can answer its questions."""
    base = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "MISE_OFFLINE": "1",
        "MISE_TRUSTED_CONFIG_PATHS": str(REPO_ROOT),
        # Otherwise mise also reads the configs in the folders above the repository.
        "MISE_CEILING_PATHS": str(REPO_ROOT.parent),
    }
    return subprocess.run(
        ["mise", "dot", *args],
        cwd=REPO_ROOT,
        env=base | env,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )


def state(home: Path) -> dict[str, tuple[int, str]]:
    """Return the type, the mode, and the text or target of everything but mise's own files."""
    found = {}
    for path in home.rglob("*"):
        name = path.relative_to(home)
        if name.parts[0] not in {".cache", ".local", "Library"}:
            text = path.read_text() if path.is_file() else ""
            text = str(path.readlink()) if path.is_symlink() else text
            found[str(name)] = (path.lstat().st_mode, text)
    return found


def check_profiles(folder: Path) -> None:
    for name, text in PROFILES.items():
        assert (folder / name).lstat().st_mode == stat.S_IFREG | 0o600, name
        assert (folder / name).read_text() == text


def check_nothing_changes(home: Path, name: str, *args: str) -> None:
    before = state(home)
    res = dot(home, "apply", *args)
    assert res.returncode != 0
    assert f"~/{name}" in res.stderr
    assert state(home) == before


def check_difference(home: Path, name: str) -> None:
    res = dot(home, "status", "--missing")
    assert res.returncode != 0
    assert f"~/{name}" in res.stdout


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """Return a home folder with a charter and two other files in the Codex folder."""
    files = {
        ".agents/CHARTER.md": "charter",
        ".codex/config.toml": "a",
        ".codex/my.config.toml": "b",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    return tmp_path


@pytest.fixture
def ready(home: Path) -> Path:
    """Return a home folder in which everything is in place."""
    assert dot(home, "apply").returncode == 0
    return home


def test_apply_puts_everything_in_place_and_changes_nothing_else(home: Path) -> None:
    before = state(home)
    assert dot(home, "status", "--missing").returncode != 0
    res = dot(home, "apply")
    assert res.returncode == 0, res.stderr
    check_profiles(home / ".codex")
    for link in LINKS:
        assert (home / link).readlink() == home / ".agents/CHARTER.md"
    after = state(home)
    assert before.items() <= after.items()
    profiles = {f".codex/{name}" for name in PROFILES}
    assert after.keys() - before.keys() == {*LINKS, *profiles, ".claude", ".gemini"}
    assert dot(home, "status", "--missing").returncode == 0


def test_codex_home_with_a_blank(home: Path) -> None:
    folder = home / "my codex"
    assert dot(home, "apply", CODEX_HOME=str(folder)).returncode == 0
    check_profiles(folder)
    assert not (home / ".codex/fast.config.toml").exists()
    assert dot(home, "status", "--missing", CODEX_HOME=str(folder)).returncode == 0
    check_difference(home, ".codex/fast.config.toml")


def test_relative_codex_home(home: Path) -> None:
    folder = os.path.relpath(home / "codex", REPO_ROOT)
    assert dot(home, "apply", CODEX_HOME=folder).returncode == 0
    check_profiles(home / "codex")


def test_empty_codex_home_counts_as_none(home: Path) -> None:
    assert dot(home, "apply", CODEX_HOME="").returncode == 0
    check_profiles(home / ".codex")


def test_apply_follows_a_linked_codex_folder_as_codex_does(home: Path) -> None:
    (home / "folder").mkdir()
    (home / "link").symlink_to("folder")
    assert dot(home, "apply", CODEX_HOME=str(home / "link")).returncode == 0
    check_profiles(home / "folder")
    assert (home / "link").is_symlink()


def test_apply_corrects_a_link_to_another_file(home: Path) -> None:
    (home / "other").write_text("mine")
    for link in LINKS:
        (home / link).parent.mkdir(exist_ok=True)
        (home / link).symlink_to(home / "other")
    assert dot(home, "apply").returncode == 0
    for link in LINKS:
        assert (home / link).readlink() == home / ".agents/CHARTER.md"
    assert (home / "other").read_text() == "mine"


@pytest.mark.parametrize("name", PROFILES)
def test_apply_keeps_a_profile_with_other_text(home: Path, name: str) -> None:
    (home / ".codex" / name).write_text("mine")
    check_nothing_changes(home, f".codex/{name}")


def test_apply_keeps_a_link(home: Path) -> None:
    (home / "target").write_text(PROFILES["fast.config.toml"])
    (home / ".codex/fast.config.toml").symlink_to(home / "target")
    check_nothing_changes(home, ".codex/fast.config.toml")


def test_apply_keeps_a_link_to_nothing(home: Path) -> None:
    (home / ".codex/fast.config.toml").symlink_to(home / "missing")
    check_nothing_changes(home, ".codex/fast.config.toml")


@pytest.mark.parametrize("args", [(), ("--yes",)], ids=["apply", "apply --yes"])
def test_apply_keeps_a_folder(home: Path, args: tuple[str, ...]) -> None:
    (home / ".codex/standard.config.toml").mkdir()
    check_nothing_changes(home, ".codex/standard.config.toml", *args)


@pytest.mark.parametrize("args", [(), ("--yes",)], ids=["apply", "apply --yes"])
@pytest.mark.parametrize("link", LINKS)
def test_apply_keeps_a_file_where_a_link_belongs(
    home: Path, link: str, args: tuple[str, ...]
) -> None:
    (home / link).parent.mkdir(exist_ok=True)
    (home / link).write_text("mine")
    check_nothing_changes(home, link, *args)


@pytest.mark.parametrize("args", [(), ("--yes",)], ids=["apply", "apply --yes"])
def test_apply_needs_the_charter(home: Path, args: tuple[str, ...]) -> None:
    (home / ".agents/CHARTER.md").unlink()
    check_nothing_changes(home, ".agents/CHARTER.md", *args)


@pytest.mark.parametrize("name", ["CI", "MISE_YES"])
def test_some_variables_answer_yes(home: Path, name: str) -> None:
    (home / ".codex/fast.config.toml").write_text("mine")
    assert dot(home, "apply", **{name: "1"}).returncode == 0
    check_profiles(home / ".codex")


def test_one_profile_needs_no_charter(home: Path) -> None:
    (home / ".agents/CHARTER.md").unlink()
    profile = home / ".codex/fast.config.toml"
    assert dot(home, "apply", str(profile)).returncode == 0
    assert profile.read_text() == PROFILES["fast.config.toml"]
    assert not (home / ".codex/deep.config.toml").exists()


def test_yes_replaces_a_link_and_keeps_its_target(home: Path) -> None:
    (home / ".codex/fast.config.toml").symlink_to("config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "a"


@pytest.mark.parametrize("name", ["Fast.config.toml", "fa\u017ft.config.toml"])
def test_yes_keeps_the_target_of_a_link_with_a_similar_name(home: Path, name: str) -> None:
    """macOS takes the capital F and the long s for the same name. Linux doesn't."""
    (home / ".codex" / name).symlink_to("config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "a"


def test_yes_replaces_a_hard_link_and_keeps_the_other_name(home: Path) -> None:
    (home / ".codex/fast.config.toml").hardlink_to(home / ".codex/config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "a"


@pytest.mark.parametrize("name", PROFILES)
def test_status_finds_other_text(ready: Path, name: str) -> None:
    with (ready / ".codex" / name).open("a") as file:
        file.write("\n")
    check_difference(ready, f".codex/{name}")


@pytest.mark.parametrize("name", PROFILES)
def test_status_finds_a_missing_profile(ready: Path, name: str) -> None:
    (ready / ".codex" / name).unlink()
    check_difference(ready, f".codex/{name}")


def test_status_finds_another_mode_and_apply_repairs_it(ready: Path) -> None:
    (ready / ".codex/fast.config.toml").chmod(0o644)
    check_difference(ready, ".codex/fast.config.toml")
    assert dot(ready, "apply").returncode == 0
    check_profiles(ready / ".codex")


def test_status_finds_a_link_to_the_same_text(ready: Path) -> None:
    profile = ready / ".codex/fast.config.toml"
    profile.symlink_to(profile.rename(ready / "same"))
    check_difference(ready, ".codex/fast.config.toml")


@pytest.mark.parametrize("link", LINKS)
def test_status_finds_a_missing_link(ready: Path, link: str) -> None:
    (ready / link).unlink()
    check_difference(ready, link)


@pytest.mark.parametrize("link", LINKS)
def test_status_finds_a_link_to_another_file(ready: Path, link: str) -> None:
    (ready / link).unlink()
    (ready / "other").write_text("charter")
    (ready / link).symlink_to(ready / "other")
    check_difference(ready, link)


def test_status_finds_a_hard_link_to_the_charter(ready: Path) -> None:
    (ready / LINKS[0]).unlink()
    (ready / LINKS[0]).hardlink_to(ready / ".agents/CHARTER.md")
    check_difference(ready, LINKS[0])


def test_status_finds_a_missing_charter(ready: Path) -> None:
    (ready / ".agents/CHARTER.md").unlink()
    for link in LINKS:
        check_difference(ready, link)
