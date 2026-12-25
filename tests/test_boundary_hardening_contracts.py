"""Contracts for the Codex and fnox templates, ignored fnox files, and the gitleaks scans.

Every secret here is synthetic and joined at run time. Python folds constants into the .pyc file,
which `gitleaks dir .` would otherwise report as a leak.
"""

import json
import os
import py_compile
import re
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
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
    """Drop variables that redirect git, load a shell profile, or set an option of a tool here."""
    prefixes = ("GIT_", "JUST_", "FNOX_", "GITLEAKS_", "BASH_ENV", "BASH_FUNC_", "MISE_QUIET")
    env = {k: v for k, v in os.environ.items() if not k.startswith(prefixes)}
    # TMPDIR can be relative to the folder where pytest was started.
    return env | {"TMPDIR": tempfile.gettempdir()} | extra


def _app_token(app_id: str = "1234567") -> str:
    header, claims = "ey" + "J" + "hbGciOiJSUzI1NiJ9", "ey" + "J" + "pc3MiOiJ4In0" * 6
    return "_".join(("ghs", app_id, ".".join((header, claims, "s1-G_" * 60))))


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
    """Store a synthetic key. Return if a file then holds it as plain text, and as age."""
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
    written = [path.read_text(encoding="utf-8") for path in root.rglob("*.toml")]
    encrypted = re.compile(
        r"^OPENAI_API_KEY *= *\{.*-----BEGIN AGE|^OPENAI_API_KEY.*YWdlLWVuY3J5", re.M
    )
    return any(key in text for text in written), any(encrypted.search(text) for text in written)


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
    plain_text, encrypted = (True, False), (False, True)
    for name, text, project, command, stored in (
        ("documented", template, "", documented, encrypted),
        ("documented-second", template, second, documented, encrypted),
        ("documented-same-profile", template, same_profile, documented, encrypted),
        ("documented-same-name", template, same_name, documented, encrypted),
        ("short", template, "", short, encrypted),
        ("short-second", template, second, short, encrypted),
        ("short-plain", template, plain, short, encrypted),
        # Controls: what the default prevents, and why the documented command names the file.
        ("no-default", unfixed, second, short, plain_text),
        ("short-same-profile", template, same_profile, short, plain_text),
        ("short-same-name", template, same_name, f"{short} -p age", plain_text),
    ):
        assert _fnox_set(tmp_path / name, text, project, command) == stored, name


@pytest.mark.parametrize("name", ["fnox.local.toml", ".fnox.local.toml", "configs/fnox.local.toml"])
def test_local_fnox_files_are_ignored(name: str) -> None:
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


def test_no_local_fnox_file_is_tracked(tmp_path: Path) -> None:
    # The test above can't see this, and git never ignores a file that it already tracks.
    assert _tracked_fnox_files(REPO_ROOT) == []
    repo = _new_repo(tmp_path / "repo")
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
    expected: set[tuple[str, str]] = set()
    for i, line in enumerate(lines):
        # GitHub only calls the ID APPID, so the rule allows letters as well as digits.
        for app_id in ("1234567", "Iv23" + "liAbCd"):
            (leaks / f"{app_id}-{i}.md").write_text(line.format(_app_token(app_id)))
            expected.add((f"{app_id}-{i}.md", "github-app-installation-token"))
        for j, text in enumerate((dummy, "ghs_APPID_JWT")):
            (harmless / f"{j}-{i}.md").write_text(line.format(text))
    # `gitleaks dir .` also reads the .pyc file of these tests.
    py_compile.compile(__file__, cfile=str(harmless / "tests.pyc"), doraise=True)
    assert _scan(leaks, tmp_path / "leaks.json") == expected
    assert _scan(harmless, tmp_path / "harmless.json") == set()


def _git(repo: Path, *args: str) -> str:
    identity = ("-c", "user.name=test", "-c", "user.email=" + "@".join(("test", "example.org")))
    return subprocess.run(
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=_clean_env(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_NO_LAZY_FETCH="1",
            # Two tests read or write a ref file by hand.
            GIT_DEFAULT_REF_FORMAT="files",
        ),
        text=True,
        capture_output=True,
        check=True,
    ).stdout


def _commit(repo: Path, message: str, **files: str | None) -> None:
    for stem, text in files.items():
        names = {"attributes": ".gitattributes", "lock": "package-lock.json"}
        path = repo / names.get(stem, f"{stem}.toml")
        path.unlink() if text is None else path.write_text(text, encoding="utf-8")
    _git(repo, "add", "--all")
    _git(repo, "commit", "--quiet", "--allow-empty", "--message", message)


def _new_repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "--quiet", "--initial-branch=main")
    return path


def _audit(
    repo: Path, *path_first: str, start: Path | None = None, **extra: str
) -> tuple[int, str]:
    if any(os.pathsep in folder for folder in path_first):
        pytest.skip("PATH can't hold the folder of the stub")
    # The recipe scans the repository of its own justfile, so it runs from a copy.
    for name in ("justfile", ".gitleaks.toml"):
        shutil.copyfile(REPO_ROOT / name, repo / name)
    # A mise shim would not find the pinned tools there.
    tools = [
        str(Path(tool).parent)
        for name in ("gitleaks", "jq")
        if (tool := _tool(name)) != shutil.which(name)
    ]
    path = os.pathsep.join((*path_first, *tools, os.environ["PATH"]))
    # The recipe drops every GIT_ variable, so an empty home keeps the developer's git settings out.
    home = repo.parent / "home"
    home.mkdir(exist_ok=True)
    res = subprocess.run(
        [_tool("just"), "audit-secrets"],
        cwd=start or repo,
        env=_clean_env(PATH=path, HOME=str(home), XDG_CONFIG_HOME=str(home), LC_ALL="C", **extra),
        text=True,
        capture_output=True,
        check=False,
    )
    return res.returncode, res.stdout + res.stderr


def _removed_secret(repo: Path) -> None:
    # The comment would hide the secret if the recipe obeyed it.
    ignore = "gitleaks" + ":allow"
    _commit(repo, "add", app=f"u = '{_app_token()}' # {ignore}\n")
    _commit(repo, "remove", app="a = 1\n")


def _secret_behind_a_tag(repo: Path) -> None:
    _commit(repo, "one", app="a = 1\n")
    _git(repo, "switch", "--quiet", "--create", "side")
    _removed_secret(repo)
    _git(repo, "tag", "old")
    _git(repo, "switch", "--quiet", "main")
    _git(repo, "branch", "--quiet", "--delete", "--force", "side")


def _secret_in_file_without_diff(repo: Path) -> None:
    _commit(repo, "attributes", attributes="*.toml -diff\n")
    _removed_secret(repo)


def _secret_in_merge_commit(repo: Path) -> None:
    _commit(repo, "one", app="a = 1\n")
    _git(repo, "switch", "--quiet", "--create", "side")
    _commit(repo, "side", side="b = 1\n")
    _git(repo, "switch", "--quiet", "main")
    _commit(repo, "main", app="a = 2\n")
    _git(repo, "merge", "--quiet", "--no-commit", "--no-ff", "side")
    _commit(repo, "merge", evil=f"u = '{_app_token()}'\n")
    _commit(repo, "remove", evil=None)


def _secret_behind_replacement(repo: Path) -> None:
    _commit(repo, "one", app="a = 1\n")
    _removed_secret(repo)
    _git(repo, "replace", "--graft", "HEAD", "HEAD~2")


def _secret_behind_graft(repo: Path) -> None:
    _commit(repo, "one", app="a = 1\n")
    _removed_secret(repo)
    head = (repo / ".git" / "refs" / "heads" / "main").read_text(encoding="utf-8")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    # The last commit now has no parent, and git no longer warns about the old file format.
    (repo / ".git" / "info" / "grafts").write_text(head, encoding="utf-8")
    _git(repo, "config", "advice.graftFileDeprecated", "false")


def _secret_in_renamed_file(repo: Path) -> None:
    # gitleaks skips package-lock.json by its name, and git shows a plain rename without content.
    _commit(repo, "add", lock=f"u = '{_app_token()}'\n")
    (repo / "package-lock.json").rename(repo / "app.toml")
    _commit(repo, "rename")
    _commit(repo, "overwrite", app="a = 1\n")


def _secret_hidden_by_settings(repo: Path) -> None:
    # The first commit has the secret. A converter prints something else instead of the file.
    quoted = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,9 +1,9 @@\n"
    _commit(repo, "one", attributes="*.toml diff=toml\n", app=f"u = '{_app_token()}'\n")
    _commit(repo, quoted, app="a = 1\n")
    for name, value in (
        ("log.showRoot", "false"),
        ("diff.toml.textconv", "wc"),
        # gitleaks skips every file in a folder with this name.
        ("diff.dstPrefix", "b/node_modules/"),
        ("diff.srcPrefix", "a/node_modules/"),
        ("color.ui", "always"),
        # Without an indent, the message above is a broken diff, and gitleaks stops there.
        ("format.pretty", "%B"),
        ("log.date", f"format:{quoted.replace(chr(10), '%n')}"),
    ):
        _git(repo, "config", name, value)


@pytest.mark.parametrize(
    "build",
    [
        _removed_secret,
        _secret_behind_a_tag,
        # git shows neither of these two by default.
        _secret_in_file_without_diff,
        _secret_in_merge_commit,
        _secret_behind_replacement,
        _secret_behind_graft,
        _secret_in_renamed_file,
        _secret_hidden_by_settings,
    ],
)
def test_audit_secrets_finds_a_removed_secret(
    build: Callable[[Path], None], tmp_path: Path
) -> None:
    repo = _new_repo(tmp_path / "repo")
    build(repo)
    code, output = _audit(repo)
    assert (code, "leaks found: 1" in output) == (1, True), output
    assert _app_token() not in output, "The scan must not print the secret"


def test_audit_secrets_passes_a_clean_history(tmp_path: Path) -> None:
    repo = _new_repo(tmp_path / "repo")
    key = tmp_path / "signing"
    keygen = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)]
    subprocess.run(keygen, stdin=subprocess.DEVNULL, capture_output=True, check=True)
    signed = ("-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "--gpg-sign")
    _git(repo, *signed, "--quiet", "--allow-empty", "--message", "signed")
    _commit(repo, "one", app="a = 1\n")
    # gitleaks can't parse this address, and would then print it.
    password = "%".join(("Zq8vRt2m", "Lx"))
    _git(repo, "remote", "add", "origin", f"https://l10:{password}@git.example.org/app.git")
    # git can't check the signature without a list of keys, and would complain about it. gitleaks
    # complains about short commit IDs.
    for name, value in (
        ("log.showSignature", "true"),
        ("log.abbrevCommit", "true"),
        ("core.abbrev", "4"),
    ):
        _git(repo, "config", name, value)
    (repo / "tmp").mkdir()
    clean = (0, f"No leaks in the history of 2 commits in {repo}\n")
    # Git writes its event log only to an absolute path.
    for start, folder in ((repo, str(tmp_path)), (repo, "."), (repo, "tmp/"), (repo / "tmp", ".")):
        assert _audit(repo, start=start, TMPDIR=folder) == clean, (start, folder)
    assert not [*tmp_path.rglob("git-events")], "The temporary file must be gone"
    # Any other output is a failure, but a mise shim writes notes unless it is told not to.
    shim = tmp_path / "bin" / "gitleaks"
    shim.parent.mkdir()
    shim.write_text(
        f'#!/bin/sh\n[ "$MISE_QUIET" = 1 ] || echo note >&2\nexec "{_tool("gitleaks")}" "$@"\n'
    )
    shim.chmod(0o755)
    assert _audit(repo, str(shim.parent)) == clean


def _broken_ref(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    (repo / ".git" / "refs" / "heads" / "broken").write_text("1234567890" * 4 + "\n")
    return repo


def _git_warning(repo: Path) -> Path:
    # git only warns about this pattern and ends with 0, but then gitleaks can stop early.
    _commit(repo, "one", attributes="!docs/** text\n", app="a = 1\n")
    return repo


def _shallow_clone(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    _commit(repo, "two", app="a = 2\n")
    _git(repo.parent, "clone", "--quiet", "--depth=1", repo.as_uri(), "shallow")
    return repo.parent / "shallow"


def _missing_object(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    _commit(repo, "two", app="a = 2\n")
    blob = _git(repo, "rev-parse", "HEAD~1:app.toml").strip()
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    return repo


def _copy_in_another_repository(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    (repo / "copy").mkdir()
    return repo / "copy"


def _ignore_file(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    (repo / ".gitleaksignore").write_text(
        "app.toml:github-app-installation-token:1\n", encoding="utf-8"
    )
    return repo


def _no_repository(repo: Path) -> Path:
    folder = repo.parent / "plain"
    folder.mkdir()
    return folder


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (_broken_ref, "bad object refs/heads/broken"),
        (_git_warning, "can't confirm that gitleaks read the full history"),
        # The repository has no commit yet.
        (lambda repo: repo, "found no commits"),
        (_shallow_clone, "not a shallow clone"),
        (_missing_object, "can't confirm that gitleaks read the full history"),
        (_ignore_file, "does not allow a .gitleaksignore file"),
        (_no_repository, "in the top folder of its own Git repository"),
        (_copy_in_another_repository, "in the top folder of its own Git repository"),
    ],
)
def test_audit_secrets_fails_if_it_cannot_read_the_whole_history(
    build: Callable[[Path], Path], message: str, tmp_path: Path
) -> None:
    code, output = _audit(build(_new_repo(tmp_path / "repo")))
    assert code != 0 and message in output, f"exit {code}: {output}"
    assert "no leaks" not in output.lower(), output


def test_audit_secrets_reads_the_repository_of_its_own_folder(tmp_path: Path) -> None:
    repo, other = _new_repo(tmp_path / "repo"), _new_repo(tmp_path / "other")
    _commit(repo, "one", app="a = 1\n")
    _removed_secret(other)
    for name in ("repo", "other"):
        _git(tmp_path / name, "worktree", "add", "--quiet", "--detach", f"../{name}-linked")
        assert (tmp_path / f"{name}-linked" / ".git").is_file()
    # git sets GIT_DIR for its hooks, and `git rev-parse --show-toplevel` then prints any folder.
    for name in ("repo", "repo-linked"):
        expected = (0, f"No leaks in the history of 1 commits in {tmp_path / name}\n")
        assert _audit(tmp_path / name, GIT_DIR=str(other / ".git")) == expected, name
    for name in ("other", "other-linked"):
        code, output = _audit(tmp_path / name, GIT_DIR=str(repo / ".git"))
        assert (code, "leaks found: 1" in output) == (1, True), (name, output)


@pytest.mark.parametrize("variable", ["GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL"])
def test_audit_secrets_never_fetches_a_missing_object(variable: str, tmp_path: Path) -> None:
    source = _new_repo(tmp_path / "source")
    _commit(source, "one", app="a = 1\n")
    _commit(source, "two", app="a = 2\n")
    server = "--upload-pack=git -c uploadpack.allowFilter=true upload-pack"
    clone = ("clone", "--quiet", "--no-checkout", "--filter=blob:none", server)
    _git(tmp_path, *clone, source.as_uri(), "p")
    partial = tmp_path / "p"
    # The filter alone is enough for git to fetch what is missing.
    _git(partial, "config", "--unset", "remote.origin.promisor")
    find_missing = ("rev-list", "--all", "--objects", "--missing=print")
    missing = [line for line in _git(partial, *find_missing).splitlines() if line[0] == "?"]
    assert len(missing) == 2
    # Either variable is enough, but git before 2.45 can ignore the first one.
    version = [int(number) for number in re.findall(r"[0-9]+", _git(partial, "version"))]
    if variable == "GIT_ALLOW_PROTOCOL" and version[:2] < [2, 45]:
        pytest.skip("This git can ignore GIT_NO_LAZY_FETCH")
    git = shutil.which("git")
    assert git is not None, "git CLI is required"
    stub = tmp_path / "bin" / "git"
    stub.parent.mkdir()
    stub.write_text(f'#!/bin/sh\nunset {variable}\nexec "{git}" "$@"\n')
    stub.chmod(0o755)
    code, output = _audit(partial, str(stub.parent))
    assert code != 0 and "can't confirm that gitleaks read the full history" in output, output
    assert [line for line in _git(partial, *find_missing).splitlines() if line[0] == "?"] == missing


# `git log` loses its reader, fails, or never runs. Another git command ends well, and nothing is
# reported.
@pytest.mark.parametrize(
    "ending", ['"{git}" "$@" | head -n 40', '"{git}" "$@" --no-such-option 2>/dev/null', ":"]
)
def test_audit_secrets_fails_if_git_dies_without_a_message(ending: str, tmp_path: Path) -> None:
    repo = _new_repo(tmp_path / "repo")
    for number in range(3):
        # More than a pipe holds, so git can't end before all of it is read.
        _commit(repo, str(number), app=f"a = {number}\n" * 30_000)
    git = shutil.which("git")
    assert git is not None, "git CLI is required"
    stub = tmp_path / "bin" / "git"
    stub.parent.mkdir()
    for log, expected in (
        (f'exec "{git}" "$@"', (0, f"No leaks in the history of 3 commits in {repo}\n")),
        (
            f'"{git}" version >/dev/null; {ending.format(git=git)}; exit 0',
            (1, "audit-secrets can't confirm that gitleaks read the full history\n"),
        ),
    ):
        stub.write_text(f'#!/bin/sh\ncase " $* " in *" log "*) {log};; esac\nexec "{git}" "$@"\n')
        stub.chmod(0o755)
        code, output = _audit(repo, str(stub.parent))
        assert (code, output.split("error: recipe")[0]) == expected, output
