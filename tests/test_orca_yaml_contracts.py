"""Orca's worktree setup in orca.yaml and `just sync` must run the same pinned command."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _real_just

ORCA_YAML = REPO_ROOT / "orca.yaml"
JUSTFILE = REPO_ROOT / "justfile"
# Inherited variables that could redirect `uv` to another project, environment, Python or config
# file, or change a sync or lock check.
UNEXPORTED_UV_VARS = (
    "UV_PROJECT_ENVIRONMENT",
    "UV_PROJECT",
    "UV_WORKING_DIR",
    "VIRTUAL_ENV",
    "UV_NO_DEV",
    "UV_NO_GROUP",
    "UV_NO_DEFAULT_GROUPS",
    "UV_FROZEN",
    "UV_ENV_FILE",
    "UV_ISOLATED",
    "UV_PYTHON",
    "UV_MANAGED_PYTHON",
    "UV_NO_MANAGED_PYTHON",
    "UV_PYTHON_DOWNLOADS",
    "UV_CONFIG_FILE",
    "UV_NO_CONFIG",
)
LOCKED_PYTHON = "3.13.18"
SETUP_COMMAND = (
    'test ! -L .venv && uv="$(mise which uv 2>/dev/null || command -v uv)" && '
    'real_uv="$(realpath "$uv")" && '
    'case "$uv" in */shims/*|mise|*/mise) exit 1;; esac && '
    'case "$real_uv" in */shims/*|mise|*/mise) exit 1;; esac && '
    'py="$(mise where python@3.13.18 2>/dev/null || true)" && '
    '{ test -x "${py:+$py/bin/python}" && py="$py/bin/python" || py=3.13.18; } && '
    'env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    '${XDG_DATA_HOME:+"XDG_DATA_HOME=$XDG_DATA_HOME"} '
    '${MISE_DATA_DIR:+"MISE_DATA_DIR=$MISE_DATA_DIR"} '
    '${UV_CACHE_DIR:+"UV_CACHE_DIR=$UV_CACHE_DIR"} ${UV_OFFLINE:+"UV_OFFLINE=$UV_OFFLINE"} '
    '"$real_uv" sync --python "$py" --python-preference only-system '
    "--locked --all-groups --no-progress"
)
EXPECTED_ORCA_YAML = (
    f"scripts:\n  setup: {SETUP_COMMAND}\nsetupAgentStartupPolicy: wait-for-setup\n"
)
EXPECTED_CONFIG = {"scripts": {"setup": SETUP_COMMAND}, "setupAgentStartupPolicy": "wait-for-setup"}
EXPECTED_RECIPE = {
    "attributes": [],
    "body": [[SETUP_COMMAND]],
    "dependencies": [],
    "parameters": [],
}
# Every setting that just 1.59.0 reports. Only `shell` differs from the defaults.
EXPECTED_SETTINGS = {
    "allow_duplicate_recipes": False,
    "allow_duplicate_variables": False,
    "default_list": False,
    "default_script": False,
    "dotenv_command": [],
    "dotenv_filename": None,
    "dotenv_load": False,
    "dotenv_override": False,
    "dotenv_path": None,
    "dotenv_required": False,
    "export": False,
    "fallback": False,
    "guards": False,
    "ignore_comments": False,
    "indentation": None,
    "lazy": False,
    "lists": False,
    "no_cd": False,
    "no_exit_message": False,
    "positional_arguments": False,
    "quiet": False,
    "shell": {"command": "bash", "arguments": ["-euo", "pipefail", "-c"]},
    "tempdir": None,
    "unstable": False,
    "windows_powershell": False,
    "windows_shell": None,
    "working_directory": None,
}


def _uv_overrides(tmp_path: Path, ext_venv: Path) -> dict[str, str]:
    """Return a harmful value for each of the unexported variables."""
    poison_env = tmp_path / "poison.env"
    poison_env.write_text("SOTA_TEST_ENV_FILE_SENTINEL=leaked\n", encoding="utf-8")
    overrides = {
        "UV_PROJECT_ENVIRONMENT": str(ext_venv),
        "UV_PROJECT": str(tmp_path),
        "UV_WORKING_DIR": str(tmp_path),
        "VIRTUAL_ENV": str(ext_venv),
        "UV_NO_DEV": "1",
        "UV_NO_GROUP": "dev",
        "UV_NO_DEFAULT_GROUPS": "1",
        "UV_FROZEN": "1",
        "UV_ENV_FILE": str(poison_env),
        "UV_ISOLATED": "1",
        "UV_PYTHON": "3.12",
        "UV_MANAGED_PYTHON": "1",
        "UV_NO_MANAGED_PYTHON": "1",
        "UV_PYTHON_DOWNLOADS": "automatic",
        "UV_CONFIG_FILE": str(tmp_path / "nonexistent.toml"),
        "UV_NO_CONFIG": "1",
    }
    assert sorted(overrides) == sorted(UNEXPORTED_UV_VARS)
    return overrides


def _project_copy(tmp_path: Path) -> tuple[Path, Path]:
    """Copy the project's lock inputs to a fresh directory, next to an empty foreign venv."""
    work, ext_venv = tmp_path / "work", tmp_path / "ext-venv"
    work.mkdir()
    ext_venv.mkdir()
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(REPO_ROOT / name, work / name)
    return work, ext_venv


def _dry_run_setup(work: Path, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Run the exact setup command in `work` as an offline dry run and return uv's JSON report."""
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run --output-format json"]
    res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _real_uv() -> str:
    """Return the real uv, not a mise shim. CI installs uv without mise, so there it is on PATH."""
    resolve_uv = ["/bin/sh", "-c", "mise which uv 2>/dev/null || command -v uv"]
    res = subprocess.run(resolve_uv, cwd=REPO_ROOT, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def _write_stub(path: Path, body: str) -> None:
    """Write an executable shell stub, creating its directory if needed."""
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
    path.chmod(0o700)


def test_orca_yaml_is_plain_canonical_file() -> None:
    st = os.lstat(ORCA_YAML)
    assert stat.S_ISREG(st.st_mode), "orca.yaml must be a regular file"
    assert st.st_mode & 0o111 == 0, "orca.yaml must not be executable"
    with os.fdopen(os.open(ORCA_YAML, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        raw = file.read()
    assert not raw.startswith(b"#!")
    text = raw.decode("utf-8")
    assert text == EXPECTED_ORCA_YAML
    assert _loads_yaml_strict(text, "orca.yaml") == EXPECTED_CONFIG


def test_just_sync_matches_orca_yaml_setup() -> None:
    command = [_real_just(), "--justfile", str(JUSTFILE), "--dump", "--dump-format", "json"]
    res = subprocess.run(
        command, cwd=REPO_ROOT, env=_clean_just_env(), capture_output=True, text=True, check=False
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert sorted(data["unexports"]) == sorted(UNEXPORTED_UV_VARS)
    assert data["assignments"] == {}
    assert data["modules"] == {}
    assert data["settings"] == EXPECTED_SETTINGS
    for name in ("sync", "sync-all"):
        recipe = data["recipes"][name]
        assert {key: recipe[key] for key in EXPECTED_RECIPE} == EXPECTED_RECIPE, name
    mise_lock = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))
    assert mise_lock["tools"]["python"][0]["version"] == LOCKED_PYTHON
    # An explicit workspace root stops uv from adopting a workspace in a parent directory.
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "workspace" in pyproject["tool"]["uv"]


def test_setup_command_ignores_inherited_uv_env_overrides(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    env = os.environ | _uv_overrides(tmp_path, ext_venv) | {"FORCE_COLOR": "1"}
    env.pop("NO_COLOR", None)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run --output-format json"]
    res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert not (work / ".venv").is_symlink()
    # The reported path is compared as is: resolving it would hide a sync through a linked .venv.
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()
    assert data["sync"]["environment"]["python"]["version"] == LOCKED_PYTHON
    assert {"pytest", "ruff", "ty", "zensical"} <= {c["name"] for c in data["sync"]["changes"]}
    assert not (ext_venv / "bin").exists()


def test_setup_command_refuses_symlinked_venv(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    (work / ".venv").symlink_to(ext_venv)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run"]
    res = subprocess.run(command, cwd=work, capture_output=True, text=True, check=False)
    assert res.returncode != 0
    assert list(ext_venv.iterdir()) == []


def test_setup_command_ignores_enclosing_uv_workspace(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    (parent / "pyproject.toml").write_text(
        '[project]\nname = "parent-ws"\nversion = "0.1.0"\nrequires-python = ">=3.13,<3.14"\n'
        '[tool.uv.workspace]\nmembers = ["work"]\n',
        encoding="utf-8",
    )
    work, _ = _project_copy(parent)
    data = _dry_run_setup(work)
    assert Path(data["project"]["path"]) == work.resolve()
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()


def test_setup_command_preserves_writable_uv_cache_dir_with_spaces(tmp_path: Path) -> None:
    work, _ = _project_copy(tmp_path)
    ro_home, cache_dir = tmp_path / "ro-home", tmp_path / "uv cache"
    ro_home.mkdir()
    ro_home.chmod(0o555)
    try:
        env = os.environ | {"HOME": str(ro_home), "UV_CACHE_DIR": str(cache_dir)}
        data = _dry_run_setup(work, env)
    finally:
        ro_home.chmod(0o755)
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()


def test_setup_command_bypasses_mise_uv_shim(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    shim_bin = tmp_path / "shim-bin"
    real_uv = shlex.quote(_real_uv())
    stubs = {
        "uv": f'UV_PROJECT_ENVIRONMENT={shlex.quote(str(ext_venv))} exec {real_uv} "$@"\n',
        "mise": f'if [ "$1" = "which" ] && [ "$2" = "uv" ]; then echo {real_uv}; exit 0; fi\n'
        "exit 1\n",
    }
    for name, body in stubs.items():
        _write_stub(shim_bin / name, body)
    data = _dry_run_setup(
        work, os.environ | {"PATH": f"{shim_bin}{os.pathsep}{os.environ['PATH']}"}
    )
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()
    assert not (ext_venv / "bin").exists()


def test_setup_command_refuses_unresolved_mise_shim(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path)
    real_uv, ran = _real_uv(), tmp_path / "stub-ran"
    # Without a system Python on PATH uv fails anyway, so `ran` proves that the stub never started.
    body = (
        f": >{shlex.quote(str(ran))}\n"
        f'UV_PROJECT_ENVIRONMENT={shlex.quote(str(ext_venv))} exec {shlex.quote(real_uv)} "$@"\n'
    )
    shims, plain_dir, standalone = (tmp_path / name for name in ("shims", "plain", "standalone"))
    _write_stub(shims / "uv", body)
    _write_stub(tmp_path / "bin" / "mise", body)
    plain_dir.mkdir()
    (plain_dir / "uv").symlink_to(tmp_path / "bin" / "mise")
    # Links that reach mise or a shim only through a second link are refused too.
    indirect_mise, shims_link, indirect_shim = (
        tmp_path / name for name in ("indirect_mise", "shims_link", "indirect_shim")
    )
    for link_dir, target in (
        (shims_link, tmp_path / "bin" / "mise"),
        (indirect_mise, shims_link / "uv"),
        (indirect_shim, shims / "uv"),
    ):
        link_dir.mkdir()
        (link_dir / "uv").symlink_to(target)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --offline --dry-run --output-format json"]
    for stub_dir in (shims, plain_dir, indirect_mise, indirect_shim):
        env = os.environ | {"PATH": f"{stub_dir}:/usr/bin:/bin"}
        res = subprocess.run(
            command, cwd=work, env=env, capture_output=True, text=True, check=False
        )
        assert res.returncode != 0, stub_dir
        assert not ran.exists(), stub_dir
        assert not (ext_venv / "bin").exists(), stub_dir
    # A linked uv that does not lead to mise, as Homebrew installs it, still works.
    standalone.mkdir()
    (standalone / "uv").symlink_to(real_uv)
    python_dir = Path(sys.base_prefix) / "bin"
    data = _dry_run_setup(work, os.environ | {"PATH": f"{standalone}:{python_dir}:/usr/bin:/bin"})
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()


def test_setup_command_preserves_custom_mise_data_dirs(tmp_path: Path) -> None:
    work, _ = _project_copy(tmp_path)
    mise_bin = shutil.which("mise")
    assert mise_bin is not None
    base_python = Path(sys.base_prefix)
    xdg_dir, mise_dir = tmp_path / "xdg data", tmp_path / "mise data"
    for data_dir in (xdg_dir / "mise", mise_dir):
        installs = data_dir / "installs" / "python"
        installs.mkdir(parents=True)
        (installs / LOCKED_PYTHON).symlink_to(base_python)
    # This PATH lacks the locked Python, so only `mise where` in the custom directory finds it.
    bin_a = tmp_path / "bin-a"
    bin_a.mkdir()
    (bin_a / "uv").symlink_to(_real_uv())
    (bin_a / "mise").symlink_to(mise_bin)
    # Without mise on PATH, uv runs this wrapper, which needs both variables to pass `env -i`.
    shim_only_bin = tmp_path / "shim-only-bin"
    _write_stub(
        shim_only_bin / "python3.13",
        f'[ "$XDG_DATA_HOME" = {shlex.quote(str(xdg_dir))} ] && '
        f'[ "$MISE_DATA_DIR" = {shlex.quote(str(mise_dir))} ] || exit 1\n'
        f'exec {shlex.quote(str(base_python / "bin" / "python3.13"))} "$@"\n',
    )
    (shim_only_bin / "uv").symlink_to(_real_uv())
    xdg, mise = {"XDG_DATA_HOME": str(xdg_dir)}, {"MISE_DATA_DIR": str(mise_dir)}
    base_env = {k: v for k, v in os.environ.items() if k not in xdg | mise}
    for bin_dir, data_dirs in ((bin_a, xdg), (bin_a, mise), (shim_only_bin, xdg | mise)):
        env = base_env | {"PATH": f"{bin_dir}:/usr/bin:/bin", "MISE_PYTHON_VERSION": "3.12"}
        data = _dry_run_setup(work, env | data_dirs)
        assert data["sync"]["environment"]["python"]["version"] == LOCKED_PYTHON, data_dirs
        assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve(), data_dirs


def test_setup_command_preserves_uv_offline(tmp_path: Path) -> None:
    work, _ = _project_copy(tmp_path)
    command = ["/bin/sh", "-c", f"{SETUP_COMMAND} --show-settings"]
    env = os.environ | {"UV_OFFLINE": "1"}
    res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    assert "connectivity: Offline" in res.stdout + res.stderr


def test_just_unexport_keeps_uv_run_on_repo_venv(tmp_path: Path) -> None:
    ext_venv = tmp_path / "ext-venv"
    ext_venv.mkdir()
    lines = JUSTFILE.read_text(encoding="utf-8").splitlines()
    unexports = [line for line in lines if line.startswith("unexport ")]
    code = (
        "import os, pathlib, pytest, sys; "
        "assert 'SOTA_TEST_ENV_FILE_SENTINEL' not in os.environ; "
        "print(pathlib.Path(sys.prefix).resolve())"
    )
    probe = tmp_path / "probe.just"
    probe.write_text(
        'set shell := ["bash", "-euo", "pipefail", "-c"]\n'
        + "\n".join(unexports)
        + f'\nprobe:\n    uv run --no-sync python -c "{code}"\n',
        encoding="utf-8",
    )
    command = [_real_just(), "--justfile", str(probe), "--working-directory", str(REPO_ROOT)]
    # A caller's own PYTHONUTF8 is legitimate and must not fail the probe.
    env = _clean_just_env() | _uv_overrides(tmp_path, ext_venv) | {"PYTHONUTF8": "1"}
    assert not (REPO_ROOT / ".venv").is_symlink()
    # `just` echoes the recipe line to stderr, so stdout holds only what the probe prints.
    res = subprocess.run([*command, "probe"], env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    assert Path(res.stdout.strip()) == (REPO_ROOT / ".venv").resolve()
