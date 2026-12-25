"""Orca's worktree setup runs `uv sync` through mise, which the settings here keep on `.venv`."""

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

import pytest

from test_harness_contracts import REPO_ROOT, _clean_just_env, _loads_yaml_strict, _real_just

ORCA_YAML = REPO_ROOT / "orca.yaml"
JUSTFILE = REPO_ROOT / "justfile"
# Inherited variables that could redirect `uv` to another project, environment or Python, hide the
# caller's uv config, or change what a sync installs. `justfile` and `mise.toml` both drop them, in
# this order. Both keep UV_CONFIG_FILE, so a caller's own config, such as `offline = true`, applies,
# and UV_PYTHON_DOWNLOADS and UV_NO_MANAGED_PYTHON, so a caller can still forbid Python downloads.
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
    "UV_PYTHON_PREFERENCE",
    "UV_MANAGED_PYTHON",
    "UV_NO_CONFIG",
    "UV_NO_PROJECT",
    "UV_NO_INSTALL_WORKSPACE",
    "UV_NO_INSTALL_PROJECT",
    "UV_NO_INSTALL_LOCAL",
    "UV_NO_SOURCES",
)
LOCKED_PYTHON = "3.13.18"
JUST_SYNC_COMMAND = "just --no-dotenv --justfile justfile --working-directory . sync"
UV_SYNC_COMMAND = (
    f"uv sync --python {LOCKED_PYTHON} --no-managed-python --locked --all-groups --no-progress"
)
# The variables outrank a global mise config. They keep `mise.toml` loaded and its [env] applied,
# and stop mise from making a venv of its own.
SETUP_COMMAND = (
    "test ! -L .venv && env -u MISE_NO_CONFIG -u MISE_NO_ENV "
    "MISE_OVERRIDE_CONFIG_FILENAMES=mise.toml MISE_IGNORED_CONFIG_PATHS= MISE_CEILING_PATHS= "
    "MISE_PYTHON_UV_VENV_AUTO=false mise exec --fresh-env -- " + UV_SYNC_COMMAND
)
DRY_RUN_FLAGS = "--offline --dry-run --output-format json"
DRY_RUN_COMMAND = f"{UV_SYNC_COMMAND} {DRY_RUN_FLAGS}"
SETUP_DRY_RUN_COMMAND = f"{SETUP_COMMAND} {DRY_RUN_FLAGS}"
# The first makes `just` only print its recipes, and the second conflicts with `--no-dotenv`, so the
# setup does not run `just`.
JUST_BREAKING_VARS = {"JUST_DRY_RUN": "true", "JUST_DOTENV_COMMAND": "true"}
EXPECTED_ORCA_YAML = (
    f"scripts:\n  setup: {SETUP_COMMAND}\nsetupAgentStartupPolicy: wait-for-setup\n"
)
EXPECTED_CONFIG = {"scripts": {"setup": SETUP_COMMAND}, "setupAgentStartupPolicy": "wait-for-setup"}
EXPECTED_RECIPE = {
    "attributes": [],
    "body": [["test ! -L .venv"], [UV_SYNC_COMMAND]],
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


def _run(
    command: list[str], cwd: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, check=False)


def _mise() -> str:
    mise = shutil.which("mise")
    assert mise is not None, "mise CLI must be installed"
    return mise


def _mise_uv() -> str | None:
    """Return the uv that mise installed, or None on CI, where setup-uv installs it instead."""
    res = _run([_mise(), "which", "uv"], REPO_ROOT)
    if res.returncode == 0:
        return res.stdout.strip()
    assert "uv is not a mise bin" in res.stderr, res.stderr
    return None


# Host settings that are legitimate but would change what the probes print, run or cache.
CLEARED_HOST_VARS = (
    "JUST_QUIET",
    "UV_NO_CACHE",
    "JUST_DRY_RUN",
    "JUST_NO_DEPS",
    "JUST_DOTENV_COMMAND",
    "JUST_DOTENV_PATH",
    "JUST_DOTENV_FILENAME",
    "JUST_JUSTFILE",
    "JUST_WORKING_DIRECTORY",
    "UV_CONFIG_FILE",
)


@pytest.fixture(autouse=True)
def _isolated_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep mise off its real trust store and installs, and put real tools, not shims, on PATH."""
    trusted = ((tmp_path / "work").resolve(), REPO_ROOT.resolve())
    monkeypatch.setenv("MISE_TRUSTED_CONFIG_PATHS", os.pathsep.join(map(str, trusted)))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    for name in ("MISE_STATE_DIR", *CLEARED_HOST_VARS):
        monkeypatch.delenv(name, raising=False)
    for name in (
        "MISE_AUTO_INSTALL",
        "MISE_EXEC_AUTO_INSTALL",
        "MISE_NOT_FOUND_AUTO_INSTALL",
        "MISE_PYTHON_UV_VENV_AUTO",
    ):
        monkeypatch.setenv(name, "false")
    uv = _mise_uv() or shutil.which("uv")
    assert uv is not None, "uv CLI must be installed"
    tools = (Path(uv).parent, Path(_real_just()).parent, Path(sys.base_prefix) / "bin")
    path = os.pathsep.join([*map(str, tools), os.environ["PATH"]])
    monkeypatch.setenv("PATH", path)


def _uv_overrides(tmp_path: Path, ext_venv: Path) -> dict[str, str]:
    """Return a harmful value for each of the unexported variables."""
    poison_env = tmp_path / "poison.env"
    poison_env.write_text("SOTA_TEST_ENV_FILE_SENTINEL=leaked\n", encoding="utf-8")
    overrides = dict.fromkeys(UNEXPORTED_UV_VARS, "1") | {
        "UV_PROJECT_ENVIRONMENT": str(ext_venv),
        "UV_PROJECT": str(tmp_path),
        "UV_WORKING_DIR": str(tmp_path),
        "VIRTUAL_ENV": str(ext_venv),
        "UV_NO_GROUP": "dev",
        "UV_ENV_FILE": str(poison_env),
        "UV_PYTHON": "3.12",
        "UV_PYTHON_PREFERENCE": "only-managed",
    }
    assert tuple(overrides) == UNEXPORTED_UV_VARS
    return overrides


def _project_copy(parent: Path, *extra: str) -> tuple[Path, Path]:
    """Copy the project's lock inputs to a fresh directory, next to an empty foreign venv."""
    work, ext_venv = parent / "work", parent / "ext-venv"
    work.mkdir()
    ext_venv.mkdir()
    for name in ("pyproject.toml", "uv.lock", *extra):
        shutil.copy(REPO_ROOT / name, work / name)
    return work, ext_venv


def _global_mise_config(
    tmp_path: Path,
    variables: dict[str, str],
    settings: dict[str, str | bool | list[str]] | None = None,
) -> str:
    """Write a global mise config with these variables and settings. Return its MISE_CONFIG_DIR."""
    cfg = tmp_path / "mise-cfg"
    cfg.mkdir()
    # A JSON string, boolean or list of strings is also valid TOML.
    lines = ["[settings]", *(f"{k} = {json.dumps(v)}" for k, v in (settings or {}).items())]
    lines += ["[env]", *(f"{name} = {json.dumps(value)}" for name, value in variables.items())]
    (cfg / "config.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(cfg)


def _unexport_lines() -> list[str]:
    lines = JUSTFILE.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.startswith("unexport ")]


def _just_probe(
    tmp_path: Path, cwd: Path, command: str, env: dict[str, str], *, check: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run `command` in `cwd` as a recipe under the justfile's own `unexport` lines.

    `just` echoes the recipe to stderr, so stdout holds only what the command prints.
    """
    probe = tmp_path / "probe.just"
    text = "\n".join([*_unexport_lines(), "probe:", f"    {command}"])
    probe.write_text(f"{text}\n", encoding="utf-8")
    just = [_real_just(), "--justfile", str(probe), "--working-directory", str(cwd), "probe"]
    res = _run(just, cwd, env)
    assert not check or res.returncode == 0, res.stderr
    return res


def _run_setup(command: str, work: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run a setup command from `orca.yaml` as one shell line, the way Orca does."""
    return _run(["/bin/sh", "-c", command], work, env)


def _assert_targets_own_venv(stdout: str, work: Path) -> dict[str, Any]:
    """Check uv's JSON report. Resolving its path would hide a sync through a linked .venv."""
    data = json.loads(stdout)
    assert Path(data["sync"]["environment"]["path"]) == (work / ".venv").resolve()
    assert data["sync"]["environment"]["python"]["version"] == LOCKED_PYTHON
    return data


def _assert_refused_linked_venv(res: subprocess.CompletedProcess[str], ext_venv: Path) -> None:
    """Check that `sync` itself stopped at the link, not that `just` or a mise shim failed."""
    assert res.returncode != 0
    assert "test ! -L .venv" in res.stderr, res.stderr
    assert "recipe `sync` failed" in res.stderr, res.stderr
    assert "uv sync" not in res.stderr
    assert list(ext_venv.iterdir()) == []


def _assert_setup_refused_linked_venv(
    res: subprocess.CompletedProcess[str], ext_venv: Path
) -> None:
    """Check that the setup's own `test` stopped it. That is silent, unlike a mise or uv error."""
    assert (res.returncode, res.stdout, res.stderr) == (1, "", "")
    assert list(ext_venv.iterdir()) == []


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


def test_just_sync_and_mise_env_lockstep() -> None:
    command = [_real_just(), "--justfile", str(JUSTFILE), "--dump", "--dump-format", "json"]
    res = _run(command, REPO_ROOT, _clean_just_env())
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert _unexport_lines() == [f"unexport {name}" for name in UNEXPORTED_UV_VARS]
    assert sorted(data["unexports"]) == sorted(UNEXPORTED_UV_VARS)
    assert data["assignments"] == {}
    assert data["modules"] == {}
    assert data["settings"] == EXPECTED_SETTINGS
    for name in ("sync", "sync-all"):
        recipe = data["recipes"][name]
        assert {key: recipe[key] for key in EXPECTED_RECIPE} == EXPECTED_RECIPE, name
    mise_env = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))["env"]
    # `false` makes mise unset a variable. The integer 0 would equal False but set it to "0".
    assert all(value is False for value in mise_env.values())
    assert tuple(mise_env) == UNEXPORTED_UV_VARS
    mise_lock = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))
    assert mise_lock["tools"]["python"][0]["version"] == LOCKED_PYTHON
    # An explicit workspace root stops uv from adopting a workspace in a parent directory.
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "workspace" in pyproject["tool"]["uv"]


def test_setup_ignores_inherited_overrides_and_refuses_linked_venv(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path, "justfile", "mise.toml", "mise.lock")
    env = _clean_just_env() | _uv_overrides(tmp_path, ext_venv) | {"FORCE_COLOR": "1"}
    env.pop("NO_COLOR", None)
    # The probe is a recipe itself, so only the setup can run with JUST_BREAKING_VARS.
    setup_env = env | JUST_BREAKING_VARS
    setup = _run_setup(SETUP_DRY_RUN_COMMAND, work, setup_env)
    assert setup.returncode == 0, setup.stderr
    for res in (_just_probe(tmp_path, work, DRY_RUN_COMMAND, env), setup):
        data = _assert_targets_own_venv(res.stdout, work)
        assert {"pytest", "ruff", "ty", "zensical"} <= {c["name"] for c in data["sync"]["changes"]}
    assert not (work / ".venv").is_symlink()
    assert not (ext_venv / "bin").exists()

    # Each of these, inherited or global, could hide mise.toml, drop its [env], reuse an old
    # environment, or make mise create a venv.
    setup_env["MISE_CONFIG_DIR"] = _global_mise_config(
        tmp_path,
        {"UV_PROJECT_ENVIRONMENT": str(ext_venv), **JUST_BREAKING_VARS},
        {
            "override_config_filenames": ["custom.toml"],
            "ignored_config_paths": [str(work)],
            "ceiling_paths": [str(work)],
            "env_cache": True,
            "python.uv_venv_auto": "create|source",
        },
    )
    hostile_env = setup_env | {
        "MISE_OVERRIDE_CONFIG_FILENAMES": "custom.toml",
        "MISE_NO_CONFIG": "1",
        "MISE_NO_ENV": "1",
        "MISE_IGNORED_CONFIG_PATHS": str(work),
        "MISE_CEILING_PATHS": str(work),
        "MISE_ENV_CACHE": "1",
        "MISE_PYTHON_UV_VENV_AUTO": "create|source",
    }
    # `mise exec` trusts an untrusted mise.toml by itself, so the setup still applies its [env].
    untrusted_env = hostile_env | {
        "MISE_TRUSTED_CONFIG_PATHS": str(REPO_ROOT.resolve()),
        "XDG_STATE_HOME": str(tmp_path / "untrusted-state"),
        "MISE_PARANOID": "false",
    }
    # Two variables would hide the global `python.uv_venv_auto`: the fixture's own `false`, and
    # UV_MANAGED_PYTHON, which uv rejects next to UV_PYTHON_PREFERENCE, so mise could make no venv.
    hiding = {"MISE_PYTHON_UV_VENV_AUTO", "UV_MANAGED_PYTHON"}
    global_only_env = {k: v for k, v in setup_env.items() if k not in hiding}
    for mise_env in (global_only_env, hostile_env, untrusted_env):
        res = _run_setup(SETUP_DRY_RUN_COMMAND, work, mise_env)
        assert res.returncode == 0, res.stderr
        _assert_targets_own_venv(res.stdout, work)
        # mise would have created the venv for real, in spite of uv's `--dry-run`.
        assert not (work / ".venv").exists()
        assert list(ext_venv.iterdir()) == []

    # Only paranoid mode turns that automatic trust off, and then the setup fails before uv runs.
    # A missing mise.toml is not tested, because it does not fail closed: if uv and Python come from
    # outside mise, `mise exec` still runs uv, with the inherited UV_PROJECT_ENVIRONMENT.
    paranoid_env = untrusted_env | {
        "XDG_STATE_HOME": str(tmp_path / "paranoid-state"),
        "MISE_PARANOID": "true",
    }
    res = _run_setup(SETUP_DRY_RUN_COMMAND, work, paranoid_env)
    assert res.returncode != 0
    assert res.stdout == ""
    assert "are not trusted" in res.stderr, res.stderr
    assert not (work / ".venv").exists()
    assert list(ext_venv.iterdir()) == []

    (work / ".venv").symlink_to(ext_venv)
    _assert_setup_refused_linked_venv(_run_setup(SETUP_COMMAND, work, setup_env), ext_venv)
    just_sync = [_real_just(), *shlex.split(JUST_SYNC_COMMAND)[1:]]
    _assert_refused_linked_venv(_run(just_sync, work, _clean_just_env()), ext_venv)


def test_setup_ignores_enclosing_uv_workspace(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    (parent / "pyproject.toml").write_text(
        '[project]\nname = "parent-ws"\nversion = "0.1.0"\nrequires-python = ">=3.13,<3.14"\n'
        '[tool.uv.workspace]\nmembers = ["work"]\n',
        encoding="utf-8",
    )
    work, _ = _project_copy(parent)
    res = _just_probe(tmp_path, work, DRY_RUN_COMMAND, _clean_just_env())
    data = _assert_targets_own_venv(res.stdout, work)
    assert Path(data["project"]["path"]) == work.resolve()


def test_setup_preserves_xdg_offline_cache_and_mise_dirs(tmp_path: Path) -> None:
    work, _ = _project_copy(tmp_path, "mise.toml", "mise.lock")
    base = _clean_just_env()
    for name in ("UV_OFFLINE", "UV_CACHE_DIR", "XDG_CACHE_HOME"):
        base.pop(name, None)

    xdg_config = tmp_path / "xdg-config"
    (xdg_config / "uv").mkdir(parents=True)
    (xdg_config / "uv" / "uv.toml").write_text("offline = true\n", encoding="utf-8")
    # Only the read-only HOME cases below may use the default cache. The rest must not need HOME.
    cached = base | {"UV_CACHE_DIR": str(tmp_path / "offline-cache")}
    for offline in ({"XDG_CONFIG_HOME": str(xdg_config)}, {"UV_OFFLINE": "1"}):
        res = _just_probe(tmp_path, work, f"{UV_SYNC_COMMAND} --show-settings", cached | offline)
        assert "connectivity: Offline" in res.stdout, offline

    # UV_CONFIG_FILE replaces the project's [tool.uv] settings, so without the same `exclude-newer`
    # `--locked` would reject uv.lock. The command line still wins over `only-managed`.
    cfg_file = tmp_path / "uv-offline.toml"
    cfg_file.write_text(
        'offline = true\npython-preference = "only-managed"\nexclude-newer = "7 days"\n',
        encoding="utf-8",
    )
    cached["MISE_CONFIG_DIR"] = _global_mise_config(tmp_path, {})

    def through_just(command: str, env: dict[str, str]) -> str:
        return _just_probe(tmp_path, work, command, env).stdout

    def through_mise(command: str, env: dict[str, str]) -> str:
        res = _run([_mise(), "exec", "--", *shlex.split(command)], work, env)
        assert res.returncode == 0, res.stderr
        return res.stdout

    config_env = cached | {"UV_CONFIG_FILE": str(cfg_file)}
    no_downloads = {"UV_PYTHON_DOWNLOADS": "never", "UV_NO_MANAGED_PYTHON": "1"}
    show = "printf '%s\\n' " + " ".join(f'"${name}"' for name in no_downloads)
    for through in (through_just, through_mise):
        assert "connectivity: Offline" in through(f"{UV_SYNC_COMMAND} --show-settings", config_env)
        _assert_targets_own_venv(through(DRY_RUN_COMMAND, config_env), work)
        kept = through(shlex.join(["sh", "-c", show]), cached | no_downloads)
        assert kept.splitlines() == list(no_downloads.values())

    # `--no-managed-python` is compatible with UV_NO_MANAGED_PYTHON=1, which uv rejects next to
    # `--python-preference`. It still overrides `only-managed` in UV_CONFIG_FILE.
    for env in (cached | no_downloads, config_env | no_downloads):
        for through in (through_just, through_mise):
            _assert_targets_own_venv(through(DRY_RUN_COMMAND, env), work)
        res = _run_setup(SETUP_DRY_RUN_COMMAND, work, env)
        assert res.returncode == 0, res.stderr
        _assert_targets_own_venv(res.stdout, work)

    # With no Python to find, uv must report the caller's `never` instead of downloading one.
    bare_bin = tmp_path / "bare-bin"
    bare_bin.mkdir()
    for tool in ("sh", "uv"):
        real = shutil.which(tool)
        assert real is not None, tool
        (bare_bin / tool).symlink_to(real)
    no_python = {
        "PATH": str(bare_bin),
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_PYTHON_INSTALL_DIR": str(tmp_path / "no-pythons"),
    }
    res = _just_probe(tmp_path, work, "uv lock --check", cached | no_python, check=False)
    assert res.returncode != 0
    assert "never" in res.stderr, res.stderr
    assert not (tmp_path / "no-pythons").exists()

    ro_home = tmp_path / "ro-home"
    ro_home.mkdir()
    ro_home.chmod(0o555)
    try:
        for name in ("XDG_CACHE_HOME", "UV_CACHE_DIR"):
            cache = tmp_path / f"{name} cache"
            env = base | {"HOME": str(ro_home), name: str(cache)}
            res = _just_probe(tmp_path, work, DRY_RUN_COMMAND, env)
            _assert_targets_own_venv(res.stdout, work)
            assert cache.is_dir(), name
    finally:
        ro_home.chmod(0o755)

    dirs = {name: str(tmp_path / f"{name} dir") for name in ("XDG_DATA_HOME", "MISE_DATA_DIR")}
    show = "printf '%s\\n' " + " ".join(f'"${name}"' for name in dirs)
    res = _just_probe(tmp_path, work, show, base | dirs)
    assert res.stdout.splitlines() == list(dirs.values())


def test_mise_env_blocks_global_mise_uv_overrides_in_sync_and_uv_run(tmp_path: Path) -> None:
    work, ext_venv = _project_copy(tmp_path, "mise.toml", "mise.lock", "justfile")
    shims = tmp_path / "shims"
    shims.mkdir()
    variables = {"UV_PROJECT_ENVIRONMENT": str(ext_venv), **JUST_BREAKING_VARS}
    cfg = _global_mise_config(tmp_path, variables)
    # The autouse fixture has already isolated mise's state and trusted `work` and REPO_ROOT.
    env = os.environ | {"MISE_CONFIG_DIR": cfg, "UV_PROJECT_ENVIRONMENT": str(ext_venv)}
    shim_env = env | {"PATH": f"{shims}{os.pathsep}{env['PATH']}"}

    res = _run_setup(SETUP_DRY_RUN_COMMAND, work, env)
    assert res.returncode == 0, res.stderr
    _assert_targets_own_venv(res.stdout, work)
    assert not (ext_venv / "bin").exists()

    (shims / "just").symlink_to(_mise())
    dry_run_env = shim_env | {"JUST_DRY_RUN": "true"}
    # mise.toml must not drop JUST_DRY_RUN for the whole project: a caller's preview stays one.
    marker, marker_just = tmp_path / "marker", tmp_path / "marker.just"
    marker_just.write_text(f"touch:\n    touch {shlex.quote(str(marker))}\n", encoding="utf-8")
    preview = [str(shims / "just"), "--justfile", str(marker_just), "--working-directory", "."]
    res = _run([*preview, "touch"], work, dry_run_env)
    assert res.returncode == 0, res.stderr
    assert str(marker) in res.stderr
    assert not marker.exists()
    # The setup does not run `just`, so neither JUST_* setting can affect its check for a link.
    (work / ".venv").symlink_to(ext_venv)
    _assert_setup_refused_linked_venv(_run_setup(SETUP_COMMAND, work, dry_run_env), ext_venv)

    repo_venv = REPO_ROOT / ".venv"
    assert not repo_venv.is_symlink()
    code = (
        "import os, sys; assert 'SOTA_TEST_ENV_FILE_SENTINEL' not in os.environ; print(sys.prefix)"
    )
    uv_run = ["uv", "run", "--no-sync", "python", "-c", code]
    # A caller's own PYTHONUTF8 is legitimate and must not fail the probe.
    overrides = _uv_overrides(tmp_path, ext_venv) | {"PYTHONUTF8": "1"}
    res = _just_probe(tmp_path, REPO_ROOT, shlex.join(uv_run), _clean_just_env() | overrides)
    assert Path(res.stdout.strip()) == repo_venv.resolve()
    runs = [([_mise(), "exec", "--", *uv_run], env)]
    if _mise_uv() is not None:
        (shims / "uv").symlink_to(_mise())
        runs.append(([str(shims / "uv"), *uv_run[1:]], shim_env))
        # Also test standalone `just` invoking the mise `uv` shim directly.
        res = _just_probe(tmp_path, REPO_ROOT, shlex.join(uv_run), _clean_just_env() | shim_env)
        assert Path(res.stdout.strip()) == repo_venv.resolve()
    for command, run_env in runs:
        res = _run(command, REPO_ROOT, run_env)
        assert res.returncode == 0, res.stderr
        assert Path(res.stdout.strip()) == repo_venv.resolve(), command[0]
