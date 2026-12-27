"""Contract tests for policy/cooldown.rego, strict OPA hygiene, and L0/L7 CI guard preservation."""

import copy
import json
import re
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


def _eval_rego_data(expr: str) -> Any:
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
            expr,
        ],
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(res.stdout)


def _cooldown_base_fixture() -> dict[str, Any]:
    loaded = _eval_rego_data("data.sota.cooldown_test.base")
    assert isinstance(loaded, dict)
    return loaded


def _check_ci_cooldown_step(cd_step: dict[str, Any]) -> None:
    """Verify the CI cooldown step cannot be skipped, ignored, early-exited, or negative."""
    assert "if" not in cd_step, "Cooldown CI step must not carry an `if:` condition"
    assert "continue-on-error" not in cd_step, "Cooldown CI step must not set `continue-on-error`"
    assert cd_step.get("env") == {"GITHUB_TOKEN": "${{ github.token }}"}
    cd_run = cd_step.get("run", "")
    assert isinstance(cd_run, str) and cd_run
    assert "--fail-defined" not in cd_run
    assert not re.search(r"(?:^|[;&|]\s*)exit\s+0(?:\b|$)", cd_run, re.MULTILINE), (
        "Cooldown CI step must not contain an `exit 0` short-circuit"
    )
    for snippet in (
        "git ls-files -z",
        "yq ea -p toml -o json '.' mise.lock uv.lock UPSTREAM_MANIFEST.toml pyproject.toml",
        "https://cveawg.mitre.org/api/cve/",
        "https://api.github.com/repos/${REPO}/security-advisories/${id}",
        "affected_repos",
        "fixed_versions",
        "advisory_records",
        "tracked_files",
        "--strict-builtin-errors --fail --format raw",
        "--data policy/cooldown.rego",
        "'data.sota.cooldown.allow = true'",
        "'data.sota.cooldown.deny'",
    ):
        assert snippet in cd_run, f"Missing {snippet!r} in CI cooldown step"
    denial_branch = re.search(
        r"if ! opa eval --strict-builtin-errors --fail --format raw[\s\S]*?"
        r"'data\.sota\.cooldown\.allow = true'; then[\s\S]*?\n\s*exit 1\n\s*fi",
        cd_run,
    )
    assert denial_branch is not None, "Cooldown CI denial branch must preserve `exit 1`"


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


def test_cooldown_tool_specs_and_python_pins_cover_live_manifests_and_locks() -> None:
    specs: dict[str, dict[str, Any]] = _eval_rego_data("data.sota.cooldown.tool_specs")
    py_specs: dict[str, dict[str, str]] = _eval_rego_data(
        "data.sota.cooldown.manifest_python_pin_specs"
    )
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]
    uv_lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))

    assert {name for name, spec in specs.items() if spec["locked"]} == set(locked)
    assert {name for name, spec in specs.items() if not spec["locked"]} == {"mise"}

    for layer in ("L0", "L7"):
        pins = set(manifest["layers"][layer]["pins"])
        mapped = {
            spec["manifest_key"]
            for spec in specs.values()
            if spec["layer"] == layer and spec["manifest_key"]
        }
        assert mapped == pins, f"tool_specs drift for {layer}: {mapped ^ pins}"

    uv_versions = {
        pkg["name"]: pkg["version"]
        for pkg in uv_lock["package"]
        if pkg.get("source", {}).get("registry")
    }
    for pkg_name, spec in py_specs.items():
        pin = manifest["layers"][spec["layer"]]["pins"][spec["manifest_key"]]
        assert uv_versions.get(pkg_name) == pin, f"Python pin drift for {pkg_name}: {pin}"


def test_cooldown_positive_authorization_and_round1_negative_controls() -> None:
    base = _cooldown_base_fixture()

    # Valid canonical baseline returns RC 0.
    ok = _eval_cooldown_fail(base)
    assert ok.returncode == 0 and ok.stdout.strip() == "true", ok.stderr

    # Undefined package typo returns RC 1 under --fail.
    typo = _eval_cooldown_fail(
        base,
        query=(
            "data.sota.cooldwon.allow = true "
            "with http.send as data.sota.cooldown_test.reply "
            "with data.sota.cooldown.now_ns as data.sota.cooldown_test.now"
        ),
    )
    assert typo.returncode == 1, f"Undefined package typo must fail: {typo.stdout!r}"

    # Mismatched prek tag/URL (0.6.2 retaining v0.6.1 URL).
    mismatched_tag = copy.deepcopy(base)
    mismatched_tag["manifest"]["layers"]["L0"]["pins"]["prek"] = "0.6.2"
    mismatched_tag["mise"]["tools"]["prek"][0]["version"] = "0.6.2"
    assert _eval_cooldown_fail(mismatched_tag).returncode == 1

    # Round-1 P1-01: Expired exemption at 2026-12-31T12:00:01Z + replacement asset at 11:59:59Z,
    # and future-dated asset inside active exemption window.
    bumped_opa = _eval_rego_data("data.sota.cooldown_test.bumped_opa_base")
    assert _eval_cooldown_fail(bumped_opa).returncode == 0
    expired_q = (
        "data.sota.cooldown.allow = true "
        "with http.send as data.sota.cooldown_test.reply_opa_expired_replacement "
        'with data.sota.cooldown.now_ns as time.parse_rfc3339_ns("2026-12-31T12:00:01Z")'
    )
    assert _eval_cooldown_fail(bumped_opa, query=expired_q).returncode == 1
    future_q = (
        "data.sota.cooldown.allow = true "
        "with http.send as data.sota.cooldown_test.reply_opa_future_asset "
        "with data.sota.cooldown.now_ns as data.sota.cooldown_test.now"
    )
    assert _eval_cooldown_fail(bumped_opa, query=future_q).returncode == 1

    # Round-1 P1-04: All 5 partial lock inventory mutations must return RC 1.
    no_prek_both = copy.deepcopy(base)
    del no_prek_both["manifest"]["layers"]["L0"]["pins"]["prek"]
    del no_prek_both["mise"]["tools"]["prek"]
    assert _eval_cooldown_fail(no_prek_both).returncode == 1

    no_ruff_uv = copy.deepcopy(base)
    no_ruff_uv["uv"]["package"] = [p for p in no_ruff_uv["uv"]["package"] if p["name"] != "ruff"]
    assert _eval_cooldown_fail(no_ruff_uv).returncode == 1

    one_reg_uv = copy.deepcopy(base)
    one_reg_uv["uv"]["package"] = one_reg_uv["uv"]["package"][:2]
    assert _eval_cooldown_fail(one_reg_uv).returncode == 1

    no_root_uv = copy.deepcopy(base)
    no_root_uv["uv"]["package"] = [
        p for p in no_root_uv["uv"]["package"] if p["name"] != "sota-harness"
    ]
    assert _eval_cooldown_fail(no_root_uv).returncode == 1

    unresolved_uv = copy.deepcopy(base)
    unresolved_uv["uv"]["package"][1]["dependencies"] = [{"name": "missing-dep"}]
    assert _eval_cooldown_fail(unresolved_uv).returncode == 1

    partial_uv = copy.deepcopy(base)
    partial_uv["uv"]["package"].append(
        {"name": "ghost-pkg", "version": "1.0.0", "source": {"registry": "https://pypi.org/simple"}}
    )
    assert _eval_cooldown_fail(partial_uv).returncode == 1

    # Round-1 P1-05: PyPI wheel/sdist filename identity attacks.
    for bad_wheel_url in (
        "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1.tar.gz",
        "https://files.pythonhosted.org/packages/aa/bb/alembic-0.9.0-py3-none-any.whl",
        "https://files.pythonhosted.org/packages/aa/bb/aiobotocore-1.20.1-py3-none-any.whl",
    ):
        bad_wheel = copy.deepcopy(base)
        bad_wheel["uv"]["package"][1]["wheels"][0]["url"] = bad_wheel_url
        assert _eval_cooldown_fail(bad_wheel).returncode == 1

    # Round-1 P1-06: Replace Quint Linux url_api with non-canonical URL.
    bad_url_api = copy.deepcopy(base)
    bad_url_api["mise"]["tools"]["github:quint-co/quint"][0]["platforms.linux-x64"]["url_api"] = (
        "https://example.org/old-asset"
    )
    assert _eval_cooldown_fail(bad_url_api).returncode == 1


def test_cooldown_round2_negative_controls() -> None:
    base = _cooldown_base_fixture()
    bumped_opa = _eval_rego_data("data.sota.cooldown_test.bumped_opa_base")

    # Round-2 P1-02: Unrelated CVE-2021-44228 (Apache Log4j) cited for jdx/mise 2026.12.18 -> RC 1.
    log4j_doc = copy.deepcopy(base)
    log4j_doc["manifest"]["layers"]["L0"]["pins"]["mise"] = "2026.12.18"
    log4j_doc["manifest"]["layers"]["L0"]["mise_security_patch_exemption"] = {
        "version": "2026.12.18",
        "published_utc": "2026-12-25T10:46:39Z",
        "cooldown_complete_utc": "2027-01-01T10:46:39Z",
        "cves_fixed": ["CVE-2021-44228"],
        "applicability_confirmed": True,
        "verified_applicability": "Confirmed mise runtime invoked in ci.yml and local shells.",
        "affected_surface": "mise.toml",
        "advisory_url": "https://www.cve.org/CVERecord?id=CVE-2021-44228",
    }
    log4j_doc["advisory_records"] = {
        "CVE-2021-44228": {
            "id": "CVE-2021-44228",
            "affected_repos": ["apache/logging-log4j2"],
            "fixed_versions": ["2.15.0"],
            "status": "PUBLISHED",
            "rejected": False,
            "withdrawn": False,
        }
    }
    assert _eval_cooldown_fail(log4j_doc).returncode == 1

    # Round-2 P1-02: Previous patch GHSA (fixes 2026.12.17) reused for 2026.12.18 -> RC 1.
    stale_ghsa = copy.deepcopy(base)
    stale_ghsa["manifest"]["layers"]["L0"]["pins"]["mise"] = "2026.12.18"
    stale_ghsa["manifest"]["layers"]["L0"]["mise_security_patch_exemption"] = {
        **_eval_rego_data("data.sota.cooldown_test.valid_mise_exemption"),
        "version": "2026.12.18",
        "published_utc": "2026-12-25T10:46:39Z",
        "cooldown_complete_utc": "2027-01-01T10:46:39Z",
    }
    stale_ghsa["advisory_records"] = _eval_rego_data(
        "data.sota.cooldown_test.valid_mise_advisory_records"
    )
    assert _eval_cooldown_fail(stale_ghsa).returncode == 1

    # Round-2 P1-03: applicability_confirmed == false and nonexistent affected_surface -> RC 1.
    unconfirmed = copy.deepcopy(bumped_opa)
    unconfirmed["manifest"]["layers"]["L7"]["opa_security_patch_exemption"][
        "applicability_confirmed"
    ] = False
    assert _eval_cooldown_fail(unconfirmed).returncode == 1

    for bad_surface in ("tests/deleted_policy.py", "old-mise.toml.bak"):
        bad_surf_doc = copy.deepcopy(bumped_opa)
        bad_surf_doc["manifest"]["layers"]["L7"]["opa_security_patch_exemption"][
            "affected_surface"
        ] = bad_surface
        assert _eval_cooldown_fail(bad_surf_doc).returncode == 1

    # Round-2 P1-04: (a) remove psycopg[binary] optional-dep + psycopg-binary,
    # (b) typo pydantic-ai-slim extra openai -> opneai, (c) mismatched dependency source -> RC 1.
    no_psycopg_extra = copy.deepcopy(base)
    no_psycopg_extra["uv"]["package"] = [
        {
            k: v
            for k, v in p.items()
            if not (p["name"] == "psycopg" and k == "optional-dependencies")
        }
        for p in no_psycopg_extra["uv"]["package"]
        if p["name"] != "psycopg-binary"
    ]
    assert _eval_cooldown_fail(no_psycopg_extra).returncode == 1

    typo_extra = copy.deepcopy(base)
    typo_extra["uv"]["package"][0]["dev-dependencies"]["agents"][4]["extra"] = ["opneai"]
    assert _eval_cooldown_fail(typo_extra).returncode == 1

    bad_dep_source = copy.deepcopy(base)
    bad_dep_source["uv"]["package"][1]["dependencies"] = [
        {"name": "sqlalchemy", "source": {"registry": "https://evil.example/simple"}}
    ]
    assert _eval_cooldown_fail(bad_dep_source).returncode == 1

    # Round-2 P1-05: (a) strip packaging/pydantic/pyyaml/tomli from root dev-dependencies.dev,
    # (b) reduced 16-package lock with stripped root declarations -> RC 1.
    stripped_dev = copy.deepcopy(base)
    stripped_dev["uv"]["package"][0]["dev-dependencies"]["dev"] = [
        d
        for d in stripped_dev["uv"]["package"][0]["dev-dependencies"]["dev"]
        if d["name"] not in {"packaging", "pydantic", "pyyaml", "tomli"}
    ]
    assert _eval_cooldown_fail(stripped_dev).returncode == 1

    keep_16 = set(_eval_rego_data("data.sota.cooldown_test.python_pin_versions"))
    reduced_16 = copy.deepcopy(base)
    reduced_16["uv"]["package"] = [
        {
            "name": "sota-harness",
            "version": "1.0.0",
            "source": {"virtual": "."},
            "dev-dependencies": {"dev": [{"name": "ruff"}]},
        },
        *[p for p in reduced_16["uv"]["package"] if p["name"] in keep_16],
    ]
    assert _eval_cooldown_fail(reduced_16).returncode == 1

    # Round-2 P1-06: .zip sdist and malformed wheel compatibility tag (%) -> RC 1.
    zip_sdist = copy.deepcopy(base)
    zip_sdist["uv"]["package"][1]["sdist"]["url"] = (
        "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1.zip"
    )
    assert _eval_cooldown_fail(zip_sdist).returncode == 1

    bad_tag_whl = copy.deepcopy(base)
    bad_tag_whl["uv"]["package"][1]["wheels"][0]["url"] = (
        "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1-%-none-any.whl"
    )
    assert _eval_cooldown_fail(bad_tag_whl).returncode == 1


@pytest.mark.parametrize("bad_ghsas", [[""], [None], "TBD", ["TBD"], []])
def test_cooldown_rejects_invalid_ghsa_exemptions_via_fail_eval(bad_ghsas: object) -> None:
    doc = copy.deepcopy(_cooldown_base_fixture())
    doc["manifest"]["layers"]["L0"]["pins"]["mise"] = "2026.12.17"
    doc["manifest"]["layers"]["L0"]["mise_security_patch_exemption"] = {
        "version": "2026.12.17",
        "published_utc": "2026-12-24T22:37:48Z",
        "cooldown_complete_utc": "2026-12-31T22:37:48Z",
        "ghsas_fixed": bad_ghsas,
        "applicability_confirmed": True,
        "verified_applicability": "Confirmed host runs mise exposed to GHSA-88vw-p7pp-r9v8.",
        "affected_surface": "mise.toml",
        "advisory_url": "https://github.com/jdx/mise/security/advisories/GHSA-88vw-p7pp-r9v8",
    }
    doc["advisory_records"] = _eval_rego_data("data.sota.cooldown_test.valid_mise_advisory_records")
    assert _eval_cooldown_fail(doc).returncode == 1


@pytest.mark.parametrize(
    "bad_applicability",
    [
        "This repository is not affected.",
        "Applicability has not been verified.",
        "Not yet verified",
        "Not applicable",
        "To be determined",
        "TBD: awaiting confirmation",
    ],
)
def test_cooldown_rejects_negative_and_placeholder_applicability_phrases(
    bad_applicability: str,
) -> None:
    doc = copy.deepcopy(_eval_rego_data("data.sota.cooldown_test.bumped_opa_base"))
    doc["manifest"]["layers"]["L7"]["opa_security_patch_exemption"]["verified_applicability"] = (
        bad_applicability
    )
    assert _eval_cooldown_fail(doc).returncode == 1


@pytest.mark.parametrize(
    ("cve_id", "record"),
    [
        (
            "CVE-2026-01234",
            {
                "id": "CVE-2026-01234",
                "affected_repos": ["open-policy-agent/opa"],
                "fixed_versions": ["1.23.4"],
                "status": "PUBLISHED",
                "rejected": False,
                "withdrawn": False,
            },
        ),
        (
            "CVE-2099-1234",
            {
                "id": "CVE-2099-1234",
                "affected_repos": ["open-policy-agent/opa"],
                "fixed_versions": ["1.23.4"],
                "status": "PUBLISHED",
                "rejected": False,
                "withdrawn": False,
            },
        ),
        (
            "CVE-2014-10000",
            {
                "id": "CVE-2014-10000",
                "affected_repos": ["open-policy-agent/opa"],
                "fixed_versions": ["1.23.4"],
                "status": "REJECTED",
                "rejected": True,
                "withdrawn": True,
            },
        ),
    ],
)
def test_cooldown_rejects_bad_cve_syntax_future_year_and_rejected_records(
    cve_id: str, record: dict[str, object]
) -> None:
    doc = copy.deepcopy(_eval_rego_data("data.sota.cooldown_test.bumped_opa_base"))
    ex = doc["manifest"]["layers"]["L7"]["opa_security_patch_exemption"]
    ex["cves_fixed"] = [cve_id]
    ex["advisory_url"] = f"https://www.cve.org/CVERecord?id={cve_id}"
    doc["advisory_records"] = {cve_id: record}
    assert _eval_cooldown_fail(doc).returncode == 1


def test_ci_and_justfile_wire_cooldown_positively_and_preserve_l0_l7_guards() -> None:
    ci = _load_yaml_mapping(".github/workflows/ci.yml")
    linux_steps: list[dict[str, Any]] = ci["jobs"]["linux-gates"]["steps"]

    # Explicit Linux OPA SHA-256 verification preserved.
    opa_install = [s for s in linux_steps if "open-policy-agent/opa/releases/" in s.get("run", "")]
    assert len(opa_install) == 1
    assert "sha256sum -c -" in opa_install[0]["run"]

    # Git-index script check + data.sota.harness.allow evaluation + strict OPA checks.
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

    # Positive authorization cooldown step with no skip condition, no exit 0, and preserved exit 1.
    cooldown_steps = [s for s in linux_steps if "policy/cooldown.rego" in s.get("run", "")]
    assert len(cooldown_steps) == 1
    _check_ci_cooldown_step(cooldown_steps[0])

    # Directory-wide ruff/ty and post-build gitleaks preserved.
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


@pytest.mark.parametrize(
    "mutation",
    [
        {"if": "false"},
        {"continue-on-error": True},
        {"drop_exit_1": True},
        {"prepend_exit_0": True},
    ],
)
def test_ci_cooldown_step_contract_refuses_skip_or_missing_exit_1(
    mutation: dict[str, Any],
) -> None:
    ci = _load_yaml_mapping(".github/workflows/ci.yml")
    linux_steps: list[dict[str, Any]] = ci["jobs"]["linux-gates"]["steps"]
    [cd_step] = [s for s in linux_steps if "policy/cooldown.rego" in s.get("run", "")]
    bad = copy.deepcopy(cd_step)
    if mutation.get("drop_exit_1"):
        bad["run"] = bad["run"].replace("exit 1", "true")
    elif mutation.get("prepend_exit_0"):
        bad["run"] = "exit 0\n" + bad["run"]
    else:
        bad.update(mutation)
    with pytest.raises(AssertionError):
        _check_ci_cooldown_step(bad)


def test_adr0001_and_adr0007_preserve_bounded_10_adrs_and_exact_evidence() -> None:
    adrs = sorted((REPO_ROOT / "docs/adrs").glob("ADR-*.md"))
    assert len(adrs) == 10, f"Expected exactly 10 bounded ADRs, got {len(adrs)}"

    adr1 = ADR_0001.read_text(encoding="utf-8")
    adr7 = ADR_0007.read_text(encoding="utf-8")

    assert "policy/cooldown.rego" in adr1
    assert "--fail" in adr1 and "data.sota.cooldown.allow = true" in adr1
    assert "32/36" in adr1 and "fnox" in adr1 and "python" in adr1
    assert "just check stays offline" not in adr7

    for phrase in (
        "policy/cooldown.rego",
        "data.sota.cooldown.allow = true",
        "32/36",
        "omitted on `fnox` and `python`",
        "PEP 625 `.tar.gz`-only",
        "PEP 427 wheel compatibility tags",
        "pyproject.toml",
        "optional-dependencies[extra]",
        "applicability_confirmed == true",
        "tracked_files",
        "affected_repos",
        "fixed_versions",
        "url_api",
        "advisory_records",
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
