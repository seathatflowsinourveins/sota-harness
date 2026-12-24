"""Contracts for the Codex and fnox templates, ignored fnox files, and the gitleaks scans.

Every secret here is synthetic and joined at run time. Python folds constants into the .pyc file,
which `gitleaks dir .` would otherwise report as a leak.
"""

import json
import os
import re
import shutil
import subprocess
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
    found, mise = shutil.which(name), shutil.which("mise")
    assert found is not None, f"{name} CLI is required"
    if mise is None:
        return found
    res = subprocess.run(
        [mise, "which", name], cwd=REPO_ROOT, text=True, capture_output=True, check=False
    )
    return res.stdout.strip() if res.returncode == 0 else found


def _clean_env(**extra: str) -> dict[str, str]:
    """Drop variables that redirect git or set an option of just, fnox, or gitleaks."""
    prefixes = ("GIT_", "JUST_", "FNOX_", "GITLEAKS_")
    return {k: v for k, v in os.environ.items() if not k.startswith(prefixes)} | extra


def _synthetic_secrets() -> dict[str, str]:
    jwt = ".".join(
        ("ey" + "J" + "hbGciOiJSUzI1NiJ9", "ey" + "J" + "pc3MiOiJ4In0" * 6, "s1-G_" * 60)
    )
    url = "://".join
    return {
        "github-app-installation-token": "_".join(("ghs", "1234567", jwt)),
        "postgres-url-password": url(("postgresql", "l10:" + "Qx7" * 8 + "@127.0.0.1:5432/l10")),
    }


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


def test_gitleaks_finds_app_tokens_and_postgres_passwords(tmp_path: Path) -> None:
    secrets = _synthetic_secrets()
    token, address = secrets["github-app-installation-token"], "@db.example.org:5432/app"
    samples = [("github-app-installation-token", token)]
    samples.append(("github-app-installation-token", token.replace("1234567", "Iv23" + "liAbCd")))
    # `$u...` is no variable of ours, and `:-` gives a real default.
    passwords = ("Qx7" * 8, "ab/cd+ef==", "p%40ss-w0rd", "$uperSecret1", "${PW:-realdefault1}")
    # The part before an "@" or a "/" must not pass for a placeholder or a port.
    passwords += ("Pass@123Zq8", "password@123", "48/Zq8vRt2mLx+=", "48/Zq8!vRt2mLx+=", "5432/a?b")
    # SQLAlchemy also accepts a raw space.
    passwords += ("two words", "password one", "2024 winter sale", "a, b; c")
    # A colon in a template does not end the user name.
    templates = ("${PGUSER:-postgres}", "${A:-${B}}", "$env:PGUSER", "{{ user }}", "{user}")
    for scheme in ("postgres", "postgresql", "postgresql+psycopg", "POSTGRESQL"):
        for user in ("l10", "", "admin@srv", *templates):
            samples += [
                ("postgres-url-password", f"{scheme}://{user}:{password}{address}")
                for password in (*passwords, "postgres", "hunter2")
            ]
    spaced = "two words"
    for host in ("db/app", "db:5432", "db?a=b", "/app?host=/run", "[::1]:5432", "{h}:5432", "db'"):
        samples.append(("postgres-url-password", f"postgresql://l10:{spaced}@{host}"))
    # A URL without a password must not hide the password of the next one.
    bare, full = "postgresql://db:5432/app?a=b", "postgresql://l10:{}@db:5432/app"
    samples.append(("postgres-url-password", f"{bare},{full.format(passwords[0])}"))
    placeholders = (
        *("$PGPASSWORD", "${PGPASSWORD}", "${PGPASSWORD:?not set}", "$L10_READER_PASSWORD"),
        *("$${PGPASSWORD}", "${PGPASSWORD:-}", "${PGPASSWORD:}", "${A:-$B}", "${A:-${B}}"),
        *("$$L10_PASSWORD", "\\$L10_PASSWORD", "${!PW_NAME}", "$this->password"),
        *("${encodeURIComponent(password)}", "${process.env.PW!}", "#{password}", "'+pw+'"),
        *("${process.env['PW']}", "${await getPassword()}", "${random_password.l10-reader.result}"),
        *("$env:PgPassword", "${env:PGPASSWORD}", "$([uri]::EscapeDataString($env:PGPASSWORD))"),
        *("$(</run/secrets/pw)", "$(pass show db)", "%[2]s", "%2$s", ".*", r"\S+", "]+:)[^@]+"),
        *("{password}", "{}", "{{password}}", "{{ pw }}", "${{ secrets.PW }}", "{quote(password)}"),
        *("<password>", "<your password>", "[password]", "%s", "%(password)s", "%PGPASSWORD%"),
        *("password", "your-password-here", "your password", "$password", "app_password"),
        *("YOUR_L10_PASSWORD", "REPLACE_ME", "REPLACE_WITH_L10_PASSWORD", "__L10_PASSWORD__"),
        *("db_password", "changeme", "example", "xxxx", "********", "...", "…", "REDACTED", ""),
    )
    clean = [
        f"postgresql://{user}:{placeholder}{address}"
        for user in ("l10", *templates)
        for placeholder in placeholders
    ]
    clean += [f"postgresql://{user}{address}" for user in ("l10", *templates)]
    clean += ["postgresql://$env:PGUSER@db/app", "postgresql://db.example.org:5432/app"]
    # A port with a query and a later "@" only looks like a password.
    clean += [f"postgresql://db.example.org:5432/app?user=a{address}", "ghs_APPID_JWT"]
    clean += ["postgresql://db:5432?user=a@b", "postgresql://h1:5432,h2:5433/app?user=a@b"]
    clean.append("jdbc:postgresql://db:5432/{your_database}?user=me@srv&password={your_password}")
    # So does one with a later email address, package, image digest, or URL.
    mail = "@".join(("a", "example.org"))
    clean += [f"postgresql://db:5432 or {mail}", f"postgresql://db:5432/app, or {mail}."]
    clean += [f"postgresql://db:5432/app,{mail},prod", f"postgresql://db:5432/app','{mail}"]
    clean += ["postgresql://db:5432 npx @scope/tool", "postgresql://db:9999 app@sha256:0123abcd"]
    clean += [f"postgresql://db/app {full.format('$PW')}", f"{bare},{full.format('$PW')}"]
    # The syntax as the PostgreSQL manual once wrote it.
    clean.append("postgresql://[user[:password]@][host][:port][/dbname]")

    # The second-to-last one has an escaped line break, and the last one escaped slashes.
    lines = ("url = '{}'\n", "url: {}\n", "Use `{}` here.\n", "DATABASE_URL={}\n", '{{"u":"{}"}}\n')
    lines += ('{{"u":"a\\n{}"}}\n', '{{"v":"{}"}}\n')
    leaks, harmless = tmp_path / "leaks", tmp_path / "harmless"
    leaks.mkdir()
    harmless.mkdir()
    expected: set[tuple[str, str]] = set()
    for j, line in enumerate(lines):
        for i, (rule, secret) in enumerate(samples):
            text = secret.replace("/", "\\/") if line == lines[-1] else secret
            (leaks / f"{i}-{j}.md").write_text(line.format(text), encoding="utf-8")
            expected.add((f"{i}-{j}.md", rule))
        for i, harmless_text in enumerate(clean):
            text = harmless_text.replace("/", "\\/") if line == lines[-1] else harmless_text
            (harmless / f"{i}-{j}.md").write_text(line.format(text), encoding="utf-8")
    assert _scan(leaks, tmp_path / "leaks.json") == expected
    assert _scan(harmless, tmp_path / "harmless.json") == set()


def _git(repo: Path, *args: str) -> None:
    identity = ("-c", "user.name=test", "-c", "user.email=" + "@".join(("test", "example.org")))
    subprocess.run(
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=_clean_env(GIT_CONFIG_GLOBAL=os.devnull),
        capture_output=True,
        check=True,
    )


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
    shutil.copyfile(REPO_ROOT / ".gitleaks.toml", path / ".gitleaks.toml")
    return path


def _audit(repo: Path, *path_first: str) -> tuple[int, str]:
    # just runs the recipe in `repo`, where a mise shim would not find the pinned gitleaks.
    path = os.pathsep.join((*path_first, str(Path(_tool("gitleaks")).parent), os.environ["PATH"]))
    command = [_tool("just"), "--justfile", str(REPO_ROOT / "justfile")]
    res = subprocess.run(
        [*command, "--working-directory", str(repo), "audit-secrets"],
        cwd=REPO_ROOT,
        env=_clean_env(PATH=path, GIT_CONFIG_GLOBAL=os.devnull),
        text=True,
        capture_output=True,
        check=False,
    )
    return res.returncode, res.stdout + res.stderr


def _removed_secret(repo: Path, rule: str) -> None:
    # The comment would hide the secret if the recipe obeyed it.
    ignore = "gitleaks" + ":allow"
    _commit(repo, "add", app=f"u = '{_synthetic_secrets()[rule]}' # {ignore}\n")
    _commit(repo, "remove", app="a = 1\n")


def _secret_in_file_without_diff(repo: Path, rule: str) -> None:
    _commit(repo, "attributes", attributes="*.toml -diff\n")
    _removed_secret(repo, rule)


def _secret_in_merge_commit(repo: Path, rule: str) -> None:
    _commit(repo, "one", app="a = 1\n")
    _git(repo, "switch", "--quiet", "--create", "side")
    _commit(repo, "side", side="b = 1\n")
    _git(repo, "switch", "--quiet", "main")
    _commit(repo, "main", app="a = 2\n")
    _git(repo, "merge", "--quiet", "--no-commit", "--no-ff", "side")
    _commit(repo, "merge", evil=f"u = '{_synthetic_secrets()[rule]}'\n")
    _commit(repo, "remove", evil=None)


def _secret_behind_replacement(repo: Path, rule: str) -> None:
    _commit(repo, "one", app="a = 1\n")
    _removed_secret(repo, rule)
    _git(repo, "replace", "--graft", "HEAD", "HEAD~2")


def _secret_behind_graft(repo: Path, rule: str) -> None:
    _commit(repo, "one", app="a = 1\n")
    _removed_secret(repo, rule)
    head = (repo / ".git" / "refs" / "heads" / "main").read_text(encoding="utf-8")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    # The last commit now has no parent, and git no longer warns about the old file format.
    (repo / ".git" / "info" / "grafts").write_text(head, encoding="utf-8")
    _git(repo, "config", "advice.graftFileDeprecated", "false")


def _secret_in_renamed_file(repo: Path, rule: str) -> None:
    # gitleaks skips package-lock.json by its name, and git shows a plain rename without content.
    _commit(repo, "add", lock=f"u = '{_synthetic_secrets()[rule]}'\n")
    (repo / "package-lock.json").rename(repo / "app.toml")
    _commit(repo, "rename")
    _commit(repo, "overwrite", app="a = 1\n")


def _secret_hidden_by_settings(repo: Path, rule: str) -> None:
    # The first commit has the secret. A converter prints something else instead of the file.
    _commit(
        repo, "one", attributes="*.toml diff=toml\n", app=f"u = '{_synthetic_secrets()[rule]}'\n"
    )
    _commit(repo, "remove", app="a = 1\n")
    _git(repo, "config", "log.showRoot", "false")
    _git(repo, "config", "diff.toml.textconv", "wc")
    # gitleaks skips every file in a folder with this name.
    _git(repo, "config", "diff.dstPrefix", "b/node_modules/")


@pytest.mark.parametrize(
    ("build", "rule"),
    [
        (_removed_secret, "github-app-installation-token"),
        (_removed_secret, "postgres-url-password"),
        # git shows neither of these two by default.
        (_secret_in_file_without_diff, "postgres-url-password"),
        (_secret_in_merge_commit, "postgres-url-password"),
        (_secret_behind_replacement, "postgres-url-password"),
        (_secret_behind_graft, "postgres-url-password"),
        (_secret_in_renamed_file, "postgres-url-password"),
        (_secret_hidden_by_settings, "postgres-url-password"),
    ],
)
def test_audit_secrets_finds_a_removed_secret(
    build: Callable[[Path, str], None], rule: str, tmp_path: Path
) -> None:
    repo = _new_repo(tmp_path / "repo")
    build(repo, rule)
    code, output = _audit(repo)
    assert (code, "leaks found: 1" in output) == (1, True), output
    assert _synthetic_secrets()[rule] not in output, "The scan must not print the secret"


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
    # gitleaks reads what `git log` prints, so common display settings must not change it.
    for name, value in (
        ("color.ui", "always"),
        ("format.pretty", "oneline"),
        ("log.date", "relative"),
        ("log.showSignature", "true"),
    ):
        _git(repo, "config", name, value)
    code, output = _audit(repo)
    assert (code, "no leaks found" in output) == (0, True), output
    assert " DBG " not in output, "The debug log can show scanned text"
    assert password not in output, "The scan must not print the remote URL"


def _broken_ref(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    (repo / ".git" / "refs" / "heads" / "broken").write_text("1234567890" * 4 + "\n")
    return repo


def _git_warning(repo: Path) -> Path:
    # git only warns about this pattern, but then gitleaks can stop before the end.
    _commit(repo, "one", attributes="!docs/** text\n", app="a = 1\n")
    return repo


def _shallow_clone(repo: Path) -> Path:
    _commit(repo, "one", app="a = 1\n")
    _commit(repo, "two", app="a = 2\n")
    _git(repo.parent, "clone", "--quiet", "--depth=1", repo.as_uri(), "shallow")
    return repo.parent / "shallow"


def _no_repository(repo: Path) -> Path:
    folder = repo.parent / "plain"
    folder.mkdir()
    return folder


@pytest.mark.parametrize(
    ("build", "message"),
    [
        (_broken_ref, "gitleaks could not read the full git history"),
        (_git_warning, "gitleaks could not read the full git history"),
        # The repository has no commit yet.
        (lambda repo: repo, "gitleaks could not read the full git history"),
        (_shallow_clone, "not a shallow clone"),
        (_no_repository, "not a git repository"),
    ],
)
def test_audit_secrets_fails_if_it_cannot_read_the_whole_history(
    build: Callable[[Path], Path], message: str, tmp_path: Path
) -> None:
    code, output = _audit(build(_new_repo(tmp_path / "repo")))
    assert code != 0 and message in output, f"exit {code}: {output}"


def test_audit_secrets_fails_if_git_is_killed(tmp_path: Path) -> None:
    repo = _new_repo(tmp_path / "repo")
    for number in range(9):
        _commit(repo, str(number), app=f"a = {number}\n")
    git = shutil.which("git")
    assert git is not None, "git CLI is required"
    stub = tmp_path / "bin" / "git"
    stub.parent.mkdir()
    # Prints some whole commits and then dies without a message, as if memory had run out.
    killed = f'"{git}" "$@" | head -n 40; kill -9 $$'
    stub.write_text(f'#!/bin/sh\ncase " $* " in *" log "*) {killed};; esac\nexec "{git}" "$@"\n')
    stub.chmod(0o755)
    code, output = _audit(repo, str(stub.parent))
    # A scan of nothing would fail another check, so this makes sure that a part was read.
    assert re.search(r" INF [1-8] commits scanned", output), output
    assert (code, "could not read the full git history" in output) == (1, True), output
