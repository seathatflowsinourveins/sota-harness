"""Contracts for the Codex and fnox templates, ignored fnox files, and the GitHub App token rule.

Every secret here is synthetic and joined at run time. Python folds constants into the .pyc file,
which `gitleaks dir .` would otherwise report as a leak.
"""

import json
import os
import py_compile
import re
import shutil
import string
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FNOX_TEMPLATE = REPO_ROOT / "configs" / "fnox" / "fnox.template.toml"
# The public example recipient in the README of age 1.3.1.
AGE_RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"


def _tool(name: str) -> str:
    """Return the pinned program itself, because a mise shim finds no version in a temp folder."""
    found = shutil.which(name)
    assert found is not None, f"{name} CLI is required"
    # A shim is a link to mise, which can be missing from PATH.
    mise = shutil.which("mise") or str(Path(found).resolve())
    if Path(mise).name != "mise":
        return found
    res = subprocess.run(
        [mise, "which", name], cwd=REPO_ROOT, text=True, capture_output=True, check=False
    )
    return res.stdout.strip() if res.returncode == 0 else found


def _clean_env(**extra: str) -> dict[str, str]:
    """Drop variables that point git at another repository or gitleaks at another config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITLEAKS_"))}
    return env | extra


def _app_token(app_id: str, part: str) -> str:
    return "_".join(("ghs", app_id, "ey" + "J" + ".".join((part, part, part))))


def test_codex_template_pins_the_subagent_defaults() -> None:
    template = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    # Codex loads a misspelled effort without an error, so the exact value is compared here.
    assert template["agents"] == {
        "default_subagent_model": manifest["frontier_models"]["openai_primary"],
        "default_subagent_reasoning_effort": manifest["effort_routing"]["default"],
        "max_concurrent_threads_per_session": 6,
    }


def _fnox_set(root: Path, template: str, project: str, command: str) -> tuple[bool, bool]:
    """Store a synthetic key. Return if it is in plain text, and if the entry is only age."""
    home, folder = root / "home", root / "project" / "sub"
    config = home / "config.toml"
    folder.mkdir(parents=True)
    home.mkdir()
    # fnox looks for a config in every folder up to the first one with this setting.
    (root / "fnox.toml").write_text("root = true\n", encoding="utf-8")
    config.write_text(template, encoding="utf-8")
    if project:
        # In the parent folder, because fnox reads the configs of all of them.
        (folder.parent / "fnox.toml").write_text(project, encoding="utf-8")
    key = "-".join(("synthetic", "fnox", "value", "0123456789"))
    args = [str(config) if arg == "~/.config/fnox/config.toml" else arg for arg in command.split()]
    res = subprocess.run(
        [_tool("fnox"), *args[1:]],
        cwd=folder,
        env={"PATH": os.environ["PATH"], "HOME": str(home), "FNOX_CONFIG_DIR": str(home)},
        input=key,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert key not in res.stdout + res.stderr, "fnox must not print the key"
    in_plain_text = any(key in path.read_text(encoding="utf-8") for path in root.rglob("*.toml"))
    # The gateway reads its keys from this profile, so an entry anywhere else doesn't count.
    profile = tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]["banked_api"]
    entry = profile["secrets"].get("OPENAI_API_KEY", {})
    # fnox falls back to a `default`, so there must be none. The Base64 text is "age-encryption".
    only_age = entry.keys() == {"provider", "value"} and entry["provider"] == "age"
    only_age = only_age and entry["value"].startswith(("-----BEGIN AGE", "YWdlLWVuY3J5cHRpb24"))
    return in_plain_text, only_age


def test_fnox_template_keeps_keys_out_of_plain_text(tmp_path: Path) -> None:
    template = FNOX_TEMPLATE.read_text(encoding="utf-8")
    profile = tomllib.loads(template)["profiles"]["banked_api"]
    assert profile == {"default_provider": "age", "secrets": {}}
    [documented] = re.findall(r"^# `(fnox .+) <NAME>`", template, re.MULTILINE)
    documented += " OPENAI_API_KEY"
    short = "fnox -P banked_api set --global OPENAI_API_KEY"
    template = template.replace("REPLACE_WITH_AGE_PUBLIC_RECIPIENT", AGE_RECIPIENT)
    unfixed = template.replace('\ndefault_provider = "age"\n', "\n")
    assert unfixed != template
    second = f'[providers.team]\ntype = "age"\nrecipients = ["{AGE_RECIPIENT}"]\n'
    plain = 'default_provider = "p"\n\n[providers.p]\ntype = "plain"\n'
    same_profile = (
        '[providers.p]\ntype = "plain"\n\n[profiles.banked_api]\ndefault_provider = "p"\n'
    )
    same_name = '[providers.age]\ntype = "plain"\n'
    # An entry of another provider, which only `-p age` replaces.
    table = "\n[profiles.banked_api.secrets]\n"
    other = template.replace(table, f'{table}OPENAI_API_KEY = {{ provider = "p", value = "x" }}\n')
    plain_text, encrypted, elsewhere = (True, False), (False, True), (False, False)
    for name, text, project, command, stored in (
        ("documented", template, "", documented, encrypted),
        ("documented-second", template, second, documented, encrypted),
        ("documented-same-profile", template, same_profile, documented, encrypted),
        ("documented-same-name", template, same_name, documented, encrypted),
        ("documented-other-provider", other, "", documented, encrypted),
        ("short", template, "", short, encrypted),
        ("short-second", template, second, short, encrypted),
        ("short-plain", template, plain, short, encrypted),
        # Controls: mistakes in the profile, what the default prevents, and what `-c` prevents.
        ("wrong-profile", template, "", documented.replace("banked_api", "banked_aip"), elsewhere),
        ("no-profile", template, "", documented.replace(" -P banked_api", ""), elsewhere),
        ("no-default", unfixed, second, short, plain_text),
        ("short-same-profile", template, same_profile, short, plain_text),
        ("short-same-name", template, same_name, f"{short} -p age", plain_text),
    ):
        assert _fnox_set(tmp_path / name, text, project, command) == stored, name
    with pytest.raises(AssertionError, match="Provider 'p' not found"):
        _fnox_set(tmp_path / "no-provider", other, "", documented.replace(" -p age", ""))


@pytest.mark.parametrize("folder", ["", "configs/"])
@pytest.mark.parametrize("file", ["fnox.local.toml", ".fnox.local.toml"])
def test_local_fnox_files_are_ignored(file: str, folder: str) -> None:
    name = folder + file
    res = subprocess.run(
        ["git", "check-ignore", "--verbose", "--no-index", name],
        cwd=REPO_ROOT,
        env=_clean_env(),
        text=True,
        capture_output=True,
        check=False,
    )
    # The source is checked too, so a developer's global gitignore can't satisfy this.
    assert re.match(r"\.gitignore:[0-9]+:[^!]", res.stdout), f"{name}: {res.stdout!r}"


def _tracked_fnox_files(repo: Path) -> list[str]:
    # On a Mac, fnox also loads a file whose name has other upper and lower case letters.
    names = (":(icase,glob)**/fnox.local.toml", ":(icase,glob)**/.fnox.local.toml")
    # Unlike _git, this keeps the developer's settings, such as a safe.directory for REPO_ROOT.
    command = ["git", "ls-files", "--", *names]
    return subprocess.check_output(command, cwd=repo, env=_clean_env(), text=True).splitlines()


def _git(folder: Path, *args: str) -> None:
    env = _clean_env(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", *args], cwd=folder, env=env, capture_output=True, check=True)


def test_no_local_fnox_file_is_tracked(tmp_path: Path) -> None:
    # The test above can't see this, and git never ignores a file that it already tracks.
    assert _tracked_fnox_files(REPO_ROOT) == []
    repo = tmp_path / "repo"
    _git(tmp_path, "init", "--quiet", str(repo))
    shutil.copyfile(REPO_ROOT / ".gitignore", repo / ".gitignore")
    # One folder for each spelling, because a Mac can't keep two of them in the same one.
    names = [".fnox.local.toml", "a/Fnox.local.toml", "b/.FNOX.LOCAL.TOML", "c/fnox.local.toml"]
    names.append("fnox.local.toml")
    for name in names:
        (repo / name).parent.mkdir(exist_ok=True)
        (repo / name).touch()
    _git(repo, "add", "--force", "--all")
    assert _tracked_fnox_files(repo) == names


def _scan(folder: Path, report: Path) -> set[tuple[str, str]]:
    command = [_tool("gitleaks"), "dir", "--redact", "--ignore-gitleaks-allow", "--no-banner"]
    command += ["--config", ".gitleaks.toml", "--exit-code", "0"]
    res = subprocess.run(
        [*command, "--report-format", "json", "--report-path", str(report), str(folder)],
        cwd=REPO_ROOT,
        env=_clean_env(),
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    findings = json.loads(report.read_text(encoding="utf-8"))
    return {(Path(finding["File"]).name, finding["RuleID"]) for finding in findings}


def test_gitleaks_finds_app_installation_tokens(tmp_path: Path) -> None:
    dummy = "ghs_1234567_" + "ey" + "Jxxxxxxxx.xxxxxxxx.xxxxxxxx"
    leaks, harmless = tmp_path / "leaks", tmp_path / "harmless"
    leaks.mkdir()
    harmless.mkdir()
    lines = ("token = '{}'\n", "token: {}\n", "Use `{}` here.\n", "GH_TOKEN={}\n", '{{"t":"{}"}}\n')
    # Eight tokens with the shortest parts, which together have every character in every part.
    # GitHub only calls the ID APPID, so the rule allows letters as well as digits.
    every = string.ascii_letters + string.digits + "-_"
    parts = [every[i : i + 8] for i in range(0, len(every), 8)]
    tokens = [_app_token(part.strip("-_"), part) for part in parts]
    # A long one. It is backwards, because gitleaks skips a text that has the alphabet in it.
    tokens.append(_app_token("1234567890", every[::-1] * 3))
    expected: set[tuple[str, str]] = set()
    for i, line in enumerate(lines):
        for j, token in enumerate(tokens):
            (leaks / f"{j}-{i}.md").write_text(line.format(token))
            expected.add((f"{j}-{i}.md", "github-app-installation-token"))
        for j, text in enumerate((dummy, "ghs_APPID_JWT")):
            (harmless / f"{j}-{i}.md").write_text(line.format(text))
    # `gitleaks dir .` also reads the .pyc file of these tests.
    py_compile.compile(__file__, cfile=str(harmless / "tests.pyc"), doraise=True)
    assert _scan(leaks, tmp_path / "leaks.json") == expected
    assert _scan(harmless, tmp_path / "harmless.json") == set()
