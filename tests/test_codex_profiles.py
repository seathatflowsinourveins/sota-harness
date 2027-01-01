"""The first step of `just sync-codex-profiles`: it stops the copy if anything unsafe is in the way.

The recipe runs this file as a plain Python program, so nothing in pytest can leave the check out.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

PROFILES = [f"{name}.config.toml" for name in ("fast", "standard", "deep", "adversarial")]


def unsafe_places(folder: Path) -> list[Path]:
    """Return each link, and anything else that is not a file although it has the name of one."""
    files = [folder / name for name in ("config.toml", *PROFILES)]
    others = [path for path in files if path.exists() and not path.is_file()]
    return [path for path in (folder, *files) if path.is_symlink()] + others


@pytest.mark.parametrize("name", ["codex", "-codex", "my codex\n", PROFILES[0]])
def test_any_folder_name_is_fine_but_a_link_is_not(tmp_path: Path, name: str) -> None:
    folder, link = tmp_path / "x" / name, tmp_path / "y" / name
    for path in (folder, link):
        path.parent.mkdir()
        assert unsafe_places(path) == []
    folder.mkdir()
    assert unsafe_places(folder) == []
    link.symlink_to(folder)
    for end in ("", "/", "//", "/."):
        assert unsafe_places(Path(f"{link}{end}")) == [link]


def test_names_are_compared_by_the_file_system(tmp_path: Path) -> None:
    (tmp_path / "Fast.config.toml").symlink_to("missing")
    path = tmp_path / "fast.config.toml"
    # macOS usually ignores capitals, and Linux does not.
    assert unsafe_places(tmp_path) == ([path] if path.is_symlink() else [])


if __name__ == "__main__":
    # `Path` drops a slash and a dot at the end, which would make every check follow a link.
    unsafe = unsafe_places(Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex"))
    if unsafe:
        places = ", ".join(map(str, unsafe))
        sys.exit(f"Nothing was copied, because these are links or not files: {places}")
