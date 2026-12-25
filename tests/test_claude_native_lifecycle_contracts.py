"""Contracts for the allow rules, deny rules and hook in .claude/settings.json (ADR-0003).

tests/test_harness_contracts.py and ci.yml compare the allow rules and the hook with an exact copy.
The tests here check what every such copy has to satisfy, so one bad edit made in all of them fails.

An allow rule skips the permission prompt and the auto mode classifier, so every rule has to be one
exact command. A wildcard also matches extra arguments: `Bash(just check:*)` would approve
`just check eval-banked`, which calls the live gateway.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SETTINGS = REPO_ROOT / ".claude" / "settings.json"

SECRET_PATHS = [
    ".env",
    ".env.*",
    ".env*",
    "**/.env",
    "**/.env.*",
    "**/.env*",
    "//**/.env",
    "//**/.env.*",
    "//**/.env*",
    "**/age.txt",
    "//**/age.txt",
    "**/live-age.txt",
    "//**/live-age.txt",
    "~/.ssh/id_*",
]
# One exact command: no `*`, no `:*`, and no character that a shell would act on.
EXACT_BASH_RULE_RE = re.compile(r"Bash\(([A-Za-z0-9][A-Za-z0-9 ._/=-]*)\)")
DANGEROUS_RE = re.compile(
    r"(?<![\w-])(?:rm|rmdir|sudo|doas|dd|chmod|chown|curl|wget|ssh|eval|exec|sh|bash|zsh|env"
    r"|push|reset|clean|checkout|restore|rebase|commit|merge|stash|fnox|age|doctor"
    r"|eval-\w+|sync\S*|install\S*|gateway-\S+|-f|-U|-c|-p"
    r"|--(?:no-verify|admin|force\S*|fix\S*|hard|output\S*|no-index|ext-diff|basetemp\S*"
    r"|update-all|unsafe-fixes))(?![\w-])"
    r"|\.env|age\.txt|\.ssh|id_rsa|secret|token|credential|auth\.json|\.claude|\.codex",
    re.IGNORECASE,
)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in pairs]
    assert len(keys) == len(set(keys)), f"Duplicate JSON key in {keys}"
    return dict(pairs)


def _settings() -> dict:
    return json.loads(SETTINGS.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)


def _unsafe_allow_rules(rules: list[str]) -> list[str]:
    return [
        rule
        for rule in rules
        if (match := EXACT_BASH_RULE_RE.fullmatch(rule)) is None or DANGEROUS_RE.search(match[1])
    ]


def test_settings_have_only_allow_and_deny_rules_and_no_mode_override() -> None:
    settings = _settings()
    assert set(settings["permissions"]) == {"allow", "deny"}
    # `ultracode` stays a choice for one session, because it starts many agents for every task.
    assert not {"sandbox", "ultracode", "disableAllHooks", "autoMode"} & set(settings)


def test_every_secret_deny_rule_is_kept() -> None:
    deny = _settings()["permissions"]["deny"]
    original = [f"{tool}({path})" for tool in ("Read", "Edit") for path in SECRET_PATHS]
    assert len(original) == 28
    assert [rule for rule in original if rule not in deny] == []
    assert len(deny) == len(set(deny))


def test_allow_rules_are_exact_commands_without_a_dangerous_part() -> None:
    allow = _settings()["permissions"]["allow"]
    assert allow and len(allow) == len(set(allow))
    assert _unsafe_allow_rules(allow) == []


def test_allowed_commands_are_what_just_check_runs() -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    env = {name: value for name, value in os.environ.items() if not name.startswith("JUST_")}
    dump = subprocess.check_output(
        [just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=env
    )
    recipes = json.loads(dump)["recipes"]
    names = [dependency["recipe"] for dependency in recipes["check"]["dependencies"]]
    ran = {"git status", "git diff", "git log", "just check", *(f"just {name}" for name in names)}
    # A line is a list of parts, and a line with a `{{ value }}` has a part that is not a string.
    lines = [line for name in names for line in recipes[name]["body"]]
    ran |= {line[0] for line in lines if len(line) == 1 and isinstance(line[0], str)}
    allow = _settings()["permissions"]["allow"]
    assert [rule for rule in allow if rule not in {f"Bash({command})" for command in ran}] == []


@pytest.mark.parametrize(
    "rule",
    [
        "Bash",
        "Bash(*)",
        "Read",
        "Read(.env)",
        "Write(tests/a.py)",
        "mcp__xerj__*",
        "Bash(just check:*)",
        "Bash(just test *)",
        "Bash(git status:*)",
        "Bash(git diff:*)",
        "Bash(git log *)",
        "Bash(uv run --no-sync pytest:*)",
        "Bash(ruff:*)",
        "Bash(ty:*)",
        "Bash(opa test:*)",
        "Bash(ast-grep:*)",
        "Bash(just check eval-banked)",
        "Bash(just eval-inspect)",
        "Bash(just sync-codex-profiles)",
        "Bash(just check && git push)",
        "Bash(just check; ls)",
        "Bash(just check > out.txt)",
        "Bash(git diff --output=out.txt)",
        "Bash(git diff --no-index a b)",
        "Bash(uv run --no-sync pytest --basetemp=out)",
        "Bash(ruff check --fix tests)",
        "Bash(ast-grep run -p a -r b -U)",
        "Bash(rm -rf site)",
        "Bash(sudo ls)",
        "Bash(git commit --no-verify)",
        "Bash(git push --force)",
        "Bash(git push --force-with-lease)",
        "Bash(git push -f)",
        "Bash(gh pr merge 1 --admin)",
        "Bash(git reset --hard)",
        "Bash(git clean -fd)",
        "Bash(cat .env)",
        "Bash(cat age.txt)",
        "Bash(FOO=$HOME ls)",
    ],
)
def test_unsafe_allow_rules_are_found(rule: str) -> None:
    assert _unsafe_allow_rules([rule]) == [rule]


def _hook_handlers() -> list[dict]:
    hooks = _settings()["hooks"]
    assert set(hooks) == {"PostToolUse"}
    return [handler for group in hooks["PostToolUse"] for handler in group["hooks"]]


def test_the_hook_starts_only_the_pinned_ruff_without_a_script_or_shell() -> None:
    assert [group["matcher"] for group in _settings()["hooks"]["PostToolUse"]] == ["Edit|Write"]
    pin = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))["tools"]["ruff"]
    # With `args`, Claude Code starts ruff itself. Without it, a shell gets the command. Other tools
    # can start a shell too: `just lint` runs every line of the recipe in bash.
    # `Edit(...)` in an `if` does not match the Write tool, so both tools need a handler.
    # The hook takes the first ruff in PATH, so it has to refuse every version but the pinned one.
    assert _hook_handlers() == [
        {
            "type": "command",
            "if": f"{tool}(tests/**/*.py)",
            "command": "ruff",
            "args": ["format", "--config", f'required-version = "=={pin}"', "tests"],
            "timeout": 30,
        }
        for tool in ("Edit", "Write")
    ], "A new ruff version in mise.toml also has to go into the hook and its copies"


def test_each_hook_command_formats_and_reports_what_went_wrong(tmp_path: Path) -> None:
    # With its own config in the folder, ruff ignores the one in the user's home.
    shutil.copy(REPO_ROOT / "pyproject.toml", tmp_path)
    source = tmp_path / "tests" / "nested" / "a.py"
    source.parent.mkdir(parents=True)

    def run(command: str, args: list[str], text: str) -> tuple[int, str, str]:
        # The locked program next to this Python, because a mise shim finds no version here.
        program = shutil.which(command, path=str(Path(sys.executable).parent))
        assert program is not None, command
        source.write_text(text, encoding="utf-8")
        res = subprocess.run(
            [program, *args], cwd=tmp_path, text=True, capture_output=True, check=False
        )
        return res.returncode, res.stderr, source.read_text(encoding="utf-8")

    unformatted = "x = {  'a':1 }\n"
    for handler in _hook_handlers():
        command, args = handler["command"], handler["args"]
        code, _, after = run(command, args, unformatted)
        assert (code, after) == (0, 'x = {"a": 1}\n'), handler
        # Without `onFailure`, Claude sees the message of this hook only after exit status 2.
        code, message, _ = run(command, args, "def f(:\n")
        assert code == 2 and "Failed to parse" in message, handler
        # The locked ruff is the wrong version once the hook asks for another one.
        other = [re.sub(r"==[\d.]+", "==0.0.1", arg) for arg in args]
        assert other != args, handler
        code, message, after = run(command, other, unformatted)
        assert (code, after) == (2, unformatted), handler
        assert "Required version `==0.0.1` does not match the running version" in message, handler
