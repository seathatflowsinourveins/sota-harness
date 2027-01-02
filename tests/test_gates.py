"""The checks that `just policy` runs, and CI once more without `just`.

Both run this file as a plain Python program, because pytest could leave out a check and still exit
with 0. Plain Python shows only the message of an assertion, so each one here needs a message.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from eval_inspect_banked import banked_gateway_hydrogen_smoke
from test_harness_contracts import (
    REPO_ROOT,
    _just_dump,
    _live_policy_verdict,
    _load_yaml_mapping,
)


def test_opa_live_policy_allows_repo() -> None:
    assert len(banked_gateway_hydrogen_smoke().dataset), "the live eval asks nothing"
    verdict = _live_policy_verdict()
    assert verdict["deny"] == [], verdict["deny"]
    assert verdict["allow"] is True, verdict


def test_ci_and_just_check_run_the_policies_and_every_contract_test() -> None:
    """Nothing else does what these recipes do, so both CI jobs and `just check` must run them.

    `just policy` and `just test` run this check, and so does a step of its own in each CI job,
    which doesn't go through `just`. So one wrong line can't switch this check off together with a
    gate. It also compares the recipes that need Docker or a machine that is set up, and the steps
    with osv-scanner and gitleaks.
    """
    # With JUST_DRY_RUN, for example, `just` only prints the commands.
    options = [name for name in os.environ if name.startswith("JUST_")]
    assert not options, options
    # With -E, Python ignores its own variables. PYTHONOPTIMIZE would take out every assertion.
    gates = "uv run --no-sync python -E tests/test_gates.py"
    sbom = "SYFT_CHECK_FOR_APP_UPDATE=false syft file:uv.lock -o cyclonedx-json -q"
    stack, gateway = "tests/observability_stack.py", "tests/test_gateway_configs.py"
    host = "tests/host_setup.py"
    report = "uv run --no-sync python -E tests/test_report.py .pytest_cache/report.xml"
    evaluate = "opa eval --fail --strict-builtin-errors --stdin-input -d policy"
    osv = "osv-scanner scan source --config .github/osv-scanner.toml --lockfile uv.lock"
    leaks = "--redact --ignore-gitleaks-allow --config .gitleaks.toml --no-banner --no-color"
    lines = [
        'set shell := ["bash", "-euo", "pipefail", "-c"]',
        # pytest also reads options and plugins from these, and options from `addopts` in its
        # settings, which this empties. The last line of `test` reads the report.
        'export PYTEST_ADDOPTS := "-ra -o addopts= --junitxml=.pytest_cache/report.xml"',
        'export PYTEST_PLUGINS := ""',
        "check: lint policy security docs test",
        "lint:",
        "    uv run --no-sync ruff format --check tests",
        "    uv run --no-sync ruff check tests",
        "    uv run --no-sync ty check tests",
        "    ast-grep scan --config sgconfig.yml",
        "    ast-grep test --config sgconfig.yml --skip-snapshot-tests",
        "    actionlint",
        "lock-sources:",
        f"    yq -p=toml -o=json uv.lock | {evaluate}/sota_lock.rego "
        "'data.sota.lock.allow = true' --format=discard",
        "security: lock-sources",
        "    uv lock --check --refresh --no-build",
        "    MISE_LOCKFILE=1 mise lock --check --platform linux-x64,macos-arm64",
        "    ZIZMOR_OFFLINE=true zizmor --offline --strict-collection --persona=pedantic .",
        f"    {osv}",
        f"    gitleaks dir {leaks} .",
        "docs:",
        "policy:",
        "    opa test --fail-on-empty policy -v",
        f"    {sbom} | {evaluate} 'data.sota.sbom.allow = true'",
        f"    {gates}",
        "test:",
        "    uv run --no-sync pytest -n auto --dist worksteal -q",
        f"    {report}",
        "observability:",
        f"    uv run --no-sync pytest -q {stack}",
        f"    {report} {stack}",
        "gateway-validate:",
        f"    uv run --no-sync pytest -q {gateway}",
        f"    {report} {gateway}",
        "prek-validate:",
        "    prek validate-config .pre-commit-config.yaml",
        "doctor: gateway-validate prek-validate",
        f"    uv run --no-sync pytest -q {host}",
        f"    {report} {host}",
    ]
    with tempfile.TemporaryDirectory() as folder:
        reviewed = Path(folder) / "justfile"
        reviewed.write_text("\n".join(lines), encoding="utf-8")
        expected = _just_dump(reviewed)
    actual = _just_dump(REPO_ROOT / "justfile")
    for part in ("settings", "assignments"):
        assert actual[part] == expected[part], f"{part} of the justfile: {actual[part]}"
    pinned = ("check", "lint", "lock-sources", "security", "policy", "test", "observability")
    for name in (*pinned, "gateway-validate", "prek-validate", "doctor"):
        recipe = {**actual["recipes"][name], "doc": None}
        assert recipe == expected["recipes"][name], f"recipe {name}: {recipe}"
    workflow = _load_yaml_mapping(".github/workflows/ci.yml")
    assert "defaults" not in workflow, "ci.yml must not set defaults for its steps"
    for name in ("linux-gates", "macos-arm64-native"):
        job = workflow["jobs"][name]
        keys = {"name", "runs-on", "timeout-minutes", "permissions", "steps"}
        assert job.keys() == keys, f"job {name}: {sorted(job)}"
        linux = ["just lint", "just observability"] if name == "linux-gates" else []
        for command in (gates, "just policy", "just test", *linux):
            # Anything more in the step, such as `if` or another line, needs a review here first.
            steps = [s for s in job["steps"] if s == {"name": s.get("name"), "run": command}]
            assert len(steps) == 1, f"{name} must have one step that runs only {command}"
    sbom_file = '"cyclonedx-json=${RUNNER_TEMP}/sota-harness-sbom.cdx.json"'
    for scans in (
        (osv, f"SYFT_CHECK_FOR_APP_UPDATE=false syft dir:. --exclude './.venv/**' -o {sbom_file}"),
        (f'gitleaks git {leaks} -v --log-opts="--all" .', f"gitleaks dir {leaks} -v ."),
    ):
        step = {"shell": "bash", "run": "\n".join(("set -euo pipefail", *scans, ""))}
        steps = workflow["jobs"]["linux-gates"]["steps"]
        found = [s for s in steps if s == {"name": s.get("name"), **step}]
        assert len(found) == 1, f"linux-gates must have one step that runs only {scans}"


if __name__ == "__main__":
    test_opa_live_policy_allows_repo()
    test_ci_and_just_check_run_the_policies_and_every_contract_test()
