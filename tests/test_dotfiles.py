"""mise puts the files named in `mise.toml` in place. Here it does so in made-up home folders."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
# The names are written out here, so that a missing profile fails these tests.
PROFILES = {
    f"{name}.config.toml": (REPO_ROOT / f"configs/codex/{name}.config.toml").read_text()
    for name in ("fast", "standard", "deep", "adversarial")
}
LINKS = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")
CHARTER = ".agents/CHARTER.md"
BOTH = pytest.mark.parametrize("args", [(), ("--yes",)], ids=["apply", "apply --yes"])


def dot(home: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    """Run `mise dot` in the copy next to `home`. Nobody can answer its questions."""
    base = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "MISE_OFFLINE": "1",
        "MISE_TRUSTED_CONFIG_PATHS": str(home.parent),
        # Otherwise mise also reads the configs in the folders above.
        "MISE_CEILING_PATHS": str(home.parent),
    }
    return subprocess.run(
        ["mise", "dot", *args],
        cwd=home.parent / "repo",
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


def check_nothing_changes(home: Path, reason: str, *args: str) -> None:
    before = state(home)
    res = dot(home, "apply", *args)
    assert res.returncode != 0
    assert reason in res.stderr
    assert state(home) == before


def check_difference(home: Path, place: str, **env: str) -> None:
    res = dot(home, "status", "--missing", **env)
    assert res.returncode != 0
    assert place in res.stdout + res.stderr


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """Return a home folder with a charter and two other files in the Codex folder.

    The folder `repo` next to it has what mise reads. A `mise.local.toml` of a developer stays out.
    """
    shutil.copytree(REPO_ROOT / "configs/codex", tmp_path / "repo/configs/codex")
    shutil.copy(REPO_ROOT / "mise.toml", tmp_path / "repo")
    for name, text in {
        CHARTER: "a",
        ".codex/config.toml": "b",
        ".codex/my.config.toml": "c",
    }.items():
        (tmp_path / "home" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "home" / name).write_text(text)
    return tmp_path / "home"


@pytest.fixture
def ready(home: Path) -> Path:
    """Return a home folder in which everything is in place."""
    assert dot(home, "apply").returncode == 0
    return home


def test_mise_runs_only_two_plain_commands() -> None:
    config = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))
    # A section such as `hooks`, `tasks`, or `env` could also start a program.
    assert set(config) == {"settings", "tools", "dotfiles", "vars", "bootstrap"}
    folder = "${CODEX_HOME:-$HOME/.codex}"
    commands = [f'mkdir -p -- "{folder}"', f'test ! -L "{folder}/config.toml"']
    assert config["bootstrap"] == {"hooks": {"pre-dotfiles": commands}}


def test_apply_puts_everything_in_place_and_changes_nothing_else(home: Path) -> None:
    (home.parent / "repo/configs/codex/other.config.toml").write_text("other")
    before = state(home)
    assert dot(home, "status", "--missing").returncode != 0
    res = dot(home, "apply")
    assert res.returncode == 0, res.stderr
    check_profiles(home / ".codex")
    for link in LINKS:
        assert (home / link).readlink() == home / CHARTER
    after = state(home)
    assert before.items() <= after.items()
    profiles = {f".codex/{name}" for name in PROFILES}
    assert after.keys() - before.keys() == {*LINKS, *profiles, ".claude", ".gemini"}
    assert dot(home, "status", "--missing").returncode == 0


def test_apply_makes_a_missing_codex_folder(home: Path) -> None:
    shutil.rmtree(home / ".codex")
    assert dot(home, "apply").returncode == 0
    check_profiles(home / ".codex")


@pytest.mark.parametrize("name", ["my codex", "a[one]*"])
def test_codex_home_can_have_a_strange_name(home: Path, name: str) -> None:
    folder = home / name
    assert dot(home, "apply", CODEX_HOME=str(folder)).returncode == 0
    check_profiles(folder)
    assert not (home / ".codex/fast.config.toml").exists()
    assert dot(home, "status", "--missing", CODEX_HOME=str(folder)).returncode == 0
    (folder / "deep.config.toml").write_text("other")
    check_difference(home, "deep.config.toml", CODEX_HOME=str(folder))


def test_relative_codex_home(home: Path) -> None:
    assert dot(home, "apply", CODEX_HOME="../codex").returncode == 0
    check_profiles(home.parent / "codex")


def test_empty_codex_home_counts_as_none(home: Path) -> None:
    assert dot(home, "apply", CODEX_HOME="").returncode == 0
    check_profiles(home / ".codex")


@pytest.mark.parametrize("path", ["link", "link/child/.."])
def test_codex_home_follows_links_as_codex_does(home: Path, path: str) -> None:
    (home / "folder").mkdir()
    (home / "real").mkdir()
    (home / "link").symlink_to("folder")
    (home / "folder/child").symlink_to("../real/child")
    (home / "real/child").mkdir()
    assert dot(home, "apply", CODEX_HOME=f"{home}/{path}").returncode == 0
    real = (home / path).resolve()
    assert real == home.resolve() / ("folder" if path == "link" else "real")
    check_profiles(real)
    assert (home / "link").is_symlink()
    # `just doctor` names the files like this.
    for name in PROFILES:
        res = dot(home, "status", "--missing", str(real / name), CODEX_HOME=f"{home}/{path}")
        assert res.returncode == 0, res.stderr


def test_apply_corrects_a_link_to_another_file(home: Path) -> None:
    (home / "other").write_text("mine")
    for link in LINKS:
        (home / link).parent.mkdir(exist_ok=True)
        (home / link).symlink_to(home / "other")
    assert dot(home, "apply").returncode == 0
    for link in LINKS:
        assert (home / link).readlink() == home / CHARTER
    assert (home / "other").read_text() == "mine"


@pytest.mark.parametrize("name", PROFILES)
def test_apply_keeps_a_profile_with_other_text(home: Path, name: str) -> None:
    (home / ".codex" / name).write_text("mine")
    check_nothing_changes(home, f"/.codex/{name}")


def test_apply_keeps_a_link(home: Path) -> None:
    (home / "target").write_text(PROFILES["fast.config.toml"])
    (home / ".codex/fast.config.toml").symlink_to(home / "target")
    check_nothing_changes(home, "/.codex/fast.config.toml")


def test_apply_keeps_a_link_to_nothing(home: Path) -> None:
    (home / ".codex/fast.config.toml").symlink_to(home / "missing")
    check_nothing_changes(home, "/.codex/fast.config.toml")


@BOTH
def test_apply_keeps_a_folder(home: Path, args: tuple[str, ...]) -> None:
    (home / ".codex/standard.config.toml").mkdir()
    check_nothing_changes(home, "/.codex/standard.config.toml", *args)


@BOTH
@pytest.mark.parametrize("link", LINKS)
def test_apply_keeps_a_file_where_a_link_belongs(
    home: Path, link: str, args: tuple[str, ...]
) -> None:
    (home / link).parent.mkdir(exist_ok=True)
    (home / link).write_text("mine")
    check_nothing_changes(home, f"~/{link}", *args)


@BOTH
def test_apply_needs_a_config_that_is_no_link(home: Path, args: tuple[str, ...]) -> None:
    """Otherwise a new text in the profile would also be the new text of the config."""
    (home / ".codex/config.toml").rename(home / ".codex/fast.config.toml")
    (home / ".codex/config.toml").symlink_to("fast.config.toml")
    check_nothing_changes(home, "/config.toml", *args)


@BOTH
def test_apply_needs_the_charter(home: Path, args: tuple[str, ...]) -> None:
    (home / CHARTER).unlink()
    check_nothing_changes(home, f"~/{CHARTER}", *args)


@BOTH
@pytest.mark.parametrize("name", PROFILES)
def test_apply_needs_every_profile(home: Path, name: str, args: tuple[str, ...]) -> None:
    (home.parent / "repo/configs/codex" / name).unlink()
    check_nothing_changes(home, f"configs/codex/{name}", *args)


def test_one_profile_needs_no_charter(home: Path) -> None:
    (home / CHARTER).unlink()
    profile = home / ".codex/fast.config.toml"
    assert dot(home, "apply", str(profile)).returncode == 0
    assert profile.read_text() == PROFILES["fast.config.toml"]
    assert not (home / ".codex/deep.config.toml").exists()


def test_without_a_name_both_commands_cover_your_own_dotfiles(ready: Path) -> None:
    (ready / ".config/mise").mkdir(parents=True)
    mine = '[dotfiles]\n"~/mine" = { source = "~/.agents/CHARTER.md", mode = "symlink" }\n'
    (ready / ".config/mise/config.toml").write_text(mine)
    for name in (*LINKS, *(f".codex/{name}" for name in PROFILES)):
        for command in (("apply",), ("status", "--missing")):
            assert dot(ready, *command, str(ready / name)).returncode == 0
    assert not (ready / "mine").exists()
    check_difference(ready, "~/mine")
    assert dot(ready, "apply").returncode == 0
    assert (ready / "mine").is_symlink()


def test_status_refuses_a_name_that_it_does_not_know(ready: Path) -> None:
    unknown = str(ready / ".codex/my.config.toml")
    res = dot(ready, "status", "--missing", unknown)
    assert res.returncode != 0
    assert unknown in res.stderr


@pytest.mark.parametrize("name", ["CI", "MISE_YES"])
def test_some_variables_answer_yes(home: Path, name: str) -> None:
    (home / ".codex/fast.config.toml").write_text("mine")
    assert dot(home, "apply", **{name: "1"}).returncode == 0
    check_profiles(home / ".codex")


def test_yes_replaces_a_link_and_keeps_its_target(home: Path) -> None:
    (home / ".codex/fast.config.toml").symlink_to("config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "b"


@pytest.mark.parametrize("name", ["Fast.config.toml", "fa\u017ft.config.toml"])
def test_yes_keeps_the_target_of_a_link_with_a_similar_name(home: Path, name: str) -> None:
    """macOS takes the capital F and the long s for the same name. Linux doesn't."""
    (home / ".codex" / name).symlink_to("config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "b"


def test_yes_replaces_a_hard_link_and_keeps_the_other_name(home: Path) -> None:
    (home / ".codex/fast.config.toml").hardlink_to(home / ".codex/config.toml")
    assert dot(home, "apply", "--yes").returncode == 0
    check_profiles(home / ".codex")
    assert (home / ".codex/config.toml").read_text() == "b"


@pytest.mark.parametrize("name", PROFILES)
def test_status_finds_other_text(ready: Path, name: str) -> None:
    with (ready / ".codex" / name).open("a") as file:
        file.write("\n")
    check_difference(ready, f"/.codex/{name}")


@pytest.mark.parametrize("name", PROFILES)
def test_status_finds_a_missing_profile(ready: Path, name: str) -> None:
    (ready / ".codex" / name).unlink()
    check_difference(ready, f"/.codex/{name}")


@pytest.mark.parametrize("name", PROFILES)
def test_status_needs_every_profile(ready: Path, name: str) -> None:
    (ready.parent / "repo/configs/codex" / name).unlink()
    check_difference(ready, f"/.codex/{name}")


def test_status_needs_the_codex_folder(ready: Path) -> None:
    check_difference(ready, "fast.config.toml", CODEX_HOME=str(ready / "missing"))


def test_status_finds_another_mode_and_apply_repairs_it(ready: Path) -> None:
    (ready / ".codex/fast.config.toml").chmod(0o644)
    check_difference(ready, "/.codex/fast.config.toml")
    assert dot(ready, "apply").returncode == 0
    check_profiles(ready / ".codex")


def test_status_finds_a_folder(ready: Path) -> None:
    (ready / ".codex/fast.config.toml").unlink()
    (ready / ".codex/fast.config.toml").mkdir()
    check_difference(ready, "/.codex/fast.config.toml")


def test_status_finds_a_link_to_the_same_text(ready: Path) -> None:
    profile = ready / ".codex/fast.config.toml"
    profile.symlink_to(profile.rename(ready / "same"))
    check_difference(ready, "/.codex/fast.config.toml")


@pytest.mark.parametrize("link", LINKS)
def test_status_finds_a_missing_link(ready: Path, link: str) -> None:
    (ready / link).unlink()
    check_difference(ready, f"~/{link}")


@pytest.mark.parametrize("link", LINKS)
def test_status_finds_a_link_to_another_file(ready: Path, link: str) -> None:
    (ready / link).unlink()
    (ready / "other").write_text("a")
    (ready / link).symlink_to(ready / "other")
    check_difference(ready, f"~/{link}")


def test_status_finds_a_hard_link_to_the_charter(ready: Path) -> None:
    (ready / LINKS[0]).unlink()
    (ready / LINKS[0]).hardlink_to(ready / CHARTER)
    check_difference(ready, f"~/{LINKS[0]}")


def test_status_finds_a_missing_charter(ready: Path) -> None:
    (ready / CHARTER).unlink()
    for link in LINKS:
        check_difference(ready, f"~/{link}")
