"""Contract tests for policy/cooldown.rego, strict OPA hygiene, and L0/L7 CI guard preservation."""

import copy
import json
import shutil
import subprocess
import tomllib
from typing import Any

import pytest

from test_harness_contracts import REPO_ROOT, _clean_just_env, _load_yaml_mapping, _real_just

POLICY_DIR = REPO_ROOT / "policy"
COOLDOWN_REGO = POLICY_DIR / "cooldown.rego"
COOLDOWN_TEST_REGO = POLICY_DIR / "cooldown_test.rego"
ADR_0001 = REPO_ROOT / "docs/adrs/ADR-0001-L0-toolchain-secrets-and-zero-self-invention.md"
ADR_0007 = REPO_ROOT / "docs/adrs/ADR-0007-L7-policy-formal-verification-and-supply-chain.md"


def _opa() -> str:
    opa = shutil.which("opa")
    assert opa is not None, "opa binary is required"
    return opa


def _eval_cooldown_fail(
    payload: Any,
    query: str = (
        "data.sota.cooldown.allow = true "
        "with http.send as data.sota.cooldown_test.reply "
        "with data.sota.cooldown.now_ns as data.sota.cooldown_test.now"
    ),
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            _opa(),
            "eval",
            "--strict-builtin-errors",
            "--fail",
            "--format",
            "raw",
            "--data",
            str(COOLDOWN_REGO),
            "--data",
            str(COOLDOWN_TEST_REGO),
            "--stdin-input",
            query,
        ],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )


def _cooldown_base_fixture() -> dict[str, Any]:
    res = subprocess.run(
        [
            _opa(),
            "eval",
            "--strict-builtin-errors",
            "--format",
            "raw",
            "--data",
            str(COOLDOWN_REGO),
            "--data",
            str(COOLDOWN_TEST_REGO),
            "data.sota.cooldown_test.base",
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    loaded = json.loads(res.stdout)
    assert isinstance(loaded, dict)
    return loaded


def test_opa_fmt_strict_check_and_tests_pass() -> None:
    opa = _opa()
    fmt = subprocess.run(
        [opa, "fmt", "-d", "--fail", str(POLICY_DIR)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert fmt.returncode == 0, f"opa fmt diff:\n{fmt.stdout}\n{fmt.stderr}"
    chk = subprocess.run(
        [opa, "check", "--strict", str(POLICY_DIR)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert chk.returncode == 0, f"opa check --strict failed:\n{chk.stdout}\n{chk.stderr}"
    tst = subprocess.run(
        [opa, "test", "--fail-on-empty", "--strict-builtin-errors", str(POLICY_DIR)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert tst.returncode == 0, f"opa test failed:\n{tst.stdout}\n{tst.stderr}"


def test_cooldown_tool_specs_cover_all_manifest_pins_and_mise_lock_tools() -> None:
    res = subprocess.run(
        [
            _opa(),
            "eval",
            "--strict-builtin-errors",
            "--format",
            "raw",
            "--data",
            str(COOLDOWN_REGO),
            "data.sota.cooldown.tool_specs",
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    specs: dict[str, dict[str, Any]] = json.loads(res.stdout)
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]

    expected_locked = set(locked)
    assert {name for name, spec in specs.items() if spec["locked"]} == expected_locked
    assert {name for name, spec in specs.items() if not spec["locked"]} == {"mise"}

    for layer in ("L0", "L7"):
        pins = set(manifest["layers"][layer]["pins"])
        mapped = {
            spec["manifest_key"]
            for spec in specs.values()
            if spec["layer"] == layer and spec["manifest_key"]
        }
        assert mapped == pins, f"tool_specs drift for {layer}: {mapped ^ pins}"


def test_cooldown_positive_authorization_and_negative_controls() -> None:
    base = _cooldown_base_fixture()

    # Valid baseline returns RC 0.
    ok = _eval_cooldown_fail(base)
    assert ok.returncode == 0 and ok.stdout.strip() == "true", ok.stderr

    # Undefined package typo returns RC 1 under --fail (P1-04).
    typo = _eval_cooldown_fail(
        base,
        query=(
            "data.sota.cooldwon.allow = true "
            "with http.send as data.sota.cooldown_test.reply "
            "with data.sota.cooldown.now_ns as data.sota.cooldown_test.now"
        ),
    )
    assert typo.returncode == 1, f"Undefined package typo must fail: {typo.stdout!r}"

    # P1-01 counterexample: bump both prek versions to 0.6.2 while retaining v0.6.1 URL.
    mismatched_tag = copy.deepcopy(base)
    mismatched_tag["manifest"]["layers"]["L0"]["pins"]["prek"] = "0.6.2"
    mismatched_tag["mise"]["tools"]["prek"][0]["version"] = "0.6.2"
    assert _eval_cooldown_fail(mismatched_tag).returncode == 1

    # P1-02 counterexamples: missing manifest-pinned tool from mise.lock; registry package without
    # wheels or sdist.
    partial_mise = copy.deepcopy(base)
    del partial_mise["mise"]["tools"]["prek"]
    assert _eval_cooldown_fail(partial_mise).returncode == 1

    partial_uv = copy.deepcopy(base)
    partial_uv["uv"]["package"].append(
        {"name": "ghost-pkg", "version": "1.0.0", "source": {"registry": "https://pypi.org/simple"}}
    )
    assert _eval_cooldown_fail(partial_uv).returncode == 1


@pytest.mark.parametrize("bad_ghsas", [[""], [None], "TBD", ["TBD"], []])
def test_cooldown_rejects_invalid_exemptions_via_fail_eval(bad_ghsas: object) -> None:
    base = _cooldown_base_fixture()
    doc = copy.deepcopy(base)
    doc["manifest"]["layers"]["L0"]["pins"]["mise"] = "2026.12.17"
    doc["manifest"]["layers"]["L0"]["mise_security_patch_exemption"] = {
        "version": "2026.12.17",
        "published_utc": "2026-12-24T22:37:48Z",
        "cooldown_complete_utc": "2026-12-31T22:37:48Z",
        "ghsas_fixed": bad_ghsas,
        "verified_applicability": "Confirmed host runs git-sourced tool exposed to advisory.",
    }
    assert _eval_cooldown_fail(doc).returncode == 1


def test_ci_and_justfile_wire_cooldown_positively_and_preserve_l0_l7_guards() -> None:
    ci = _load_yaml_mapping(".github/workflows/ci.yml")
    linux_steps: list[dict[str, Any]] = ci["jobs"]["linux-gates"]["steps"]

    # P1-05: explicit Linux OPA SHA-256 verification preserved.
    opa_install = [s for s in linux_steps if "open-policy-agent/opa/releases/" in s.get("run", "")]
    assert len(opa_install) == 1
    assert "sha256sum -c -" in opa_install[0]["run"]

    # P1-06: Git-index script check + data.sota.harness.allow evaluation + strict OPA checks.
    policy_steps = [s for s in linux_steps if "data.sota.harness.allow" in s.get("run", "")]
    assert len(policy_steps) == 1
    policy_run = policy_steps[0]["run"]
    for snippet in (
        "opa fmt -d --fail policy/",
        "opa check --strict policy/",
        "opa test --fail-on-empty --strict-builtin-errors policy -v",
        "git ls-files -s -z",
        "data.sota.harness.allow",
        "data.sota.harness.deny",
    ):
        assert snippet in policy_run, f"Missing {snippet!r} in OPA policy step"

    # P1-04: positive authorization cooldown step with step-scoped GITHUB_TOKEN.
    cooldown_steps = [s for s in linux_steps if "policy/cooldown.rego" in s.get("run", "")]
    assert len(cooldown_steps) == 1
    cd_step = cooldown_steps[0]
    assert cd_step.get("env") == {"GITHUB_TOKEN": "${{ github.token }}"}
    cd_run = cd_step["run"]
    assert "--fail-defined" not in cd_run
    for snippet in (
        "yq ea -p toml -o json '.' mise.lock uv.lock UPSTREAM_MANIFEST.toml",
        "--strict-builtin-errors --fail --format raw",
        "--data policy/cooldown.rego",
        "'data.sota.cooldown.allow = true'",
        "'data.sota.cooldown.deny'",
    ):
        assert snippet in cd_run, f"Missing {snippet!r} in CI cooldown step"

    # P1-07: directory-wide ruff/ty and post-build gitleaks preserved.
    all_runs = "\n".join(s.get("run", "") for s in linux_steps)
    for snippet in (
        "uv run --no-sync ruff format --check tests",
        "uv run --no-sync ruff check tests",
        "uv run --no-sync ty check tests",
        "gitleaks git --redact --ignore-gitleaks-allow --config .gitleaks.toml",
        "gitleaks dir --redact --ignore-gitleaks-allow --config .gitleaks.toml",
    ):
        assert snippet in all_runs, f"Missing preserved L0/L7 guard {snippet!r} in ci.yml"
    assert all_runs.index("zensical build --clean --strict") < all_runs.index("gitleaks dir")

    # just policy enforces fmt, strict check, and strict-builtin-errors tests.
    dump = subprocess.run(
        [
            _real_just(),
            "--justfile",
            str(REPO_ROOT / "justfile"),
            "--dump",
            "--dump-format",
            "json",
        ],
        cwd=REPO_ROOT,
        env=_clean_just_env(),
        text=True,
        capture_output=True,
        check=True,
    )
    policy_body = [
        line for parts in json.loads(dump.stdout)["recipes"]["policy"]["body"] for line in parts
    ]
    assert policy_body == [
        "opa fmt -d --fail policy/",
        "opa check --strict policy/",
        "opa test --fail-on-empty --strict-builtin-errors policy -v",
    ]


def test_adr0001_and_adr0007_preserve_bounded_10_adrs_and_exact_evidence() -> None:
    adrs = sorted((REPO_ROOT / "docs/adrs").glob("ADR-*.md"))
    assert len(adrs) == 10, f"Expected exactly 10 bounded ADRs, got {len(adrs)}"

    adr1 = ADR_0001.read_text(encoding="utf-8")
    adr7 = ADR_0007.read_text(encoding="utf-8")

    assert "policy/cooldown.rego" in adr1
    assert "--fail" in adr1 and "data.sota.cooldown.allow = true" in adr1

    # P1-09, P2-01, P2-02, and cooldown documentation in ADR-0007.
    for phrase in (
        "policy/cooldown.rego",
        "data.sota.cooldown.allow = true",
        "2026-12-16T19:21:58Z",
        "2026-12-23T19:21:58Z",
        "2026-12-05T00:30:25.707241Z",
        "2026-12-12T00:30:25.707241Z",
        "2026-12-05T00:30:34.114730Z",
        "2026-12-12T00:30:34.114730Z",
        "explicit `unsat` output line for every obligation",
        "The scoped `noesis#622` lift recorded in ADR-0010",
    ):
        assert phrase in adr7, f"ADR-0007 missing required convergence record: {phrase!r}"
