"""Contract tests for offline `policy/sota_review.rego` and CI PR-trigger/concurrency settings."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import textwrap
import tomllib
from pathlib import Path
from typing import Any

import pytest

from test_harness_contracts import REPO_ROOT, _load_yaml_mapping

REVIEW_POLICY = REPO_ROOT / "policy" / "sota_review.rego"
ADR_0008 = REPO_ROOT / "docs" / "adrs" / "ADR-0008-L8-adversarial-review-and-eval-loops.md"
MANIFEST = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
FLEET = tomllib.loads(
    (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
)

HEAD_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
BASE_SHA = "a3b87d4b519e1111111111111111111111111111"
OTHER_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _opa_binary() -> str:
    opa = shutil.which("opa")
    assert opa is not None, "opa binary is required to verify policy/sota_review.rego"
    return opa


def _eval_review_raw(raw_json: str) -> dict[str, Any]:
    """Evaluate `data.sota.review` via `opa eval` using an exact raw JSON input string."""
    res = subprocess.run(
        [
            _opa_binary(),
            "eval",
            "--strict-builtin-errors",
            "--format",
            "raw",
            "-d",
            str(REVIEW_POLICY),
            "-I",
            "data.sota.review",
        ],
        input=raw_json,
        text=True,
        capture_output=True,
        check=True,
    )
    payload = json.loads(res.stdout)
    assert isinstance(payload, dict)
    return payload


def _eval_review(receipt: dict[str, Any]) -> dict[str, Any]:
    return _eval_review_raw(json.dumps(receipt))


def _valid_receipt(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "head": HEAD_SHA,
        "sensor_head": HEAD_SHA,
        "reviewed_head": HEAD_SHA,
        "base": BASE_SHA,
        "reviewed_base": BASE_SHA,
        "authors": ["claude-opus-5-6"],
        "reviewer": "gpt-6.3-astra",
        "reviewer_effort": "high",
        "read_only": True,
        "cold_start": True,
        "blind": True,
        "linux_ci_passed": True,
        "macos_ci_passed": True,
        "local_sensors_passed": True,
        "fix_rounds": 0,
        "p0": 0,
        "p1": 0,
        "verdict_comment": (
            f"Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | "
            f"Head: {HEAD_SHA} | P0=0 P1=0\n\nVerified read-only on fresh checkout."
        ),
    }
    return base | overrides


def _documented_cli_pipeline() -> str:
    adr_text = ADR_0008.read_text(encoding="utf-8")
    blocks = re.findall(r"^( *)```bash\n(.*?)^\1```$", adr_text, re.MULTILINE | re.DOTALL)
    assert len(blocks) == 1, f"Expected 1 documented bash pipeline in ADR-0008, got {len(blocks)}"
    cmd = textwrap.dedent(blocks[0][1]).strip()
    # Structural single-read, single-pipe TOCTOU guarantee:
    assert "set -o pipefail" in cmd
    assert "python3 -I -c" in cmd
    assert cmd.count("receipt.json") == 1, "Pipeline must open receipt.json exactly once"
    assert "< receipt.json |" in cmd
    assert "opa eval --fail --strict-builtin-errors --stdin-input" in cmd
    assert "policy/sota_review.rego" in cmd
    return cmd


def test_review_policy_matches_manifest_and_fleet_invariants() -> None:
    verdict = _eval_review(_valid_receipt())
    fm = MANIFEST["frontier_models"]
    expected_families = {
        fm["anthropic_primary"]: "anthropic",
        fm["anthropic_companion"]: "anthropic",
        fm["openai_primary"]: "openai",
        fm["google_primary"]: "google",
        fm["google_long_horizon"]: "google",
        fm["google_fast"]: "google",
        fm["google_executor"]: "google",
    }
    assert verdict["model_families"] == expected_families
    assert fm["local_embedding_only"] not in verdict["model_families"]
    assert verdict["barred_reviewer_models"] == [fm["google_executor"]]
    assert verdict["same_family_waiver_permitted"] is False
    assert FLEET["review_plane"]["same_family_waiver_permitted"] is False
    assert verdict["max_fix_rounds"] == FLEET["review_plane"]["max_fix_rounds"] == 2
    assert sorted(verdict["allowed_reviewer_efforts"]) == ["high", "xhigh"]


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {
            "authors": ["gpt-6.3-astra"],
            "reviewer": "claude-opus-5-6",
            "reviewer_effort": "xhigh",
            "verdict_comment": (
                f"Reviewer: anthropic claude-opus-5-6 xhigh | Author: openai gpt-6.3-astra | "
                f"Head: {HEAD_SHA} | P0=0 P1=0"
            ),
        },
        {
            "authors": ["claude-opus-5-6", "gpt-6.3-astra"],
            "reviewer": "gemini-4-neon",
            "reviewer_effort": "xhigh",
            "fix_rounds": 2,
            "verdict_comment": (
                "Reviewer: Google gemini-4-neon xhigh | "
                "Author: Anthropic claude-opus-5-6, OpenAI gpt-6.3-astra | "
                f"Head: {HEAD_SHA} | P0=0 P1=0\n\nP2=1: minor nit."
            ),
        },
        {
            "authors": ["gemini-helium"],
            "reviewer": "claude-sonnet-5-6",
            "reviewer_effort": "high",
            "verdict_comment": (
                f"Reviewer: Anthropic claude-sonnet-5-6 high | Author: Google gemini-helium | "
                f"Head: {HEAD_SHA} | P0=0 P1=0"
            ),
        },
        {
            "replaces_pr": 155,
            "inherited_fix_rounds": 1,
            "inherited_open_p0": 0,
            "inherited_open_p1": 0,
            "fix_rounds": 1,
            "design_removed_verified_by_first_reviewer": False,
        },
        {
            "replaces_pr": 155,
            "inherited_fix_rounds": 2,
            "inherited_open_p0": 1,
            "inherited_open_p1": 2,
            "fix_rounds": 2,
            "design_removed_verified_by_first_reviewer": True,
        },
    ],
)
def test_review_policy_allows_valid_receipts(overrides: dict[str, Any]) -> None:
    verdict = _eval_review(_valid_receipt(**overrides))
    assert verdict["allow"] is True
    assert verdict["deny"] == []


@pytest.mark.parametrize(
    ("overrides", "expected_fragment"),
    [
        ({"unknown_field": "x"}, 'unknown top-level receipt field forbidden: "unknown_field"'),
        ({"reviewed_base": OTHER_SHA}, "stale base rejected"),
        ({"sensor_head": OTHER_SHA}, "must equal sensor_head SHA"),
        ({"reviewed_head": OTHER_SHA}, "must equal reviewed_head SHA"),
        ({"base": HEAD_SHA, "reviewed_base": HEAD_SHA}, "must differ from base SHA"),
        ({"reviewer_effort": "low"}, "reviewer_effort must be one of high or xhigh"),
        ({"reviewer_effort": "medium"}, "reviewer_effort must be one of high or xhigh"),
        ({"read_only": False}, "required review gate condition must be true: read_only"),
        ({"cold_start": False}, "required review gate condition must be true: cold_start"),
        ({"blind": False}, "required review gate condition must be true: blind"),
        (
            {"linux_ci_passed": False},
            "required review gate condition must be true: linux_ci_passed",
        ),
        (
            {"macos_ci_passed": False},
            "required review gate condition must be true: macos_ci_passed",
        ),
        (
            {"local_sensors_passed": False},
            "required review gate condition must be true: local_sensors_passed",
        ),
        (
            {
                "reviewer": "gemini-helium",
                "verdict_comment": (
                    f"Reviewer: Google gemini-helium high | Author: Anthropic claude-opus-5-6 | "
                    f"Head: {HEAD_SHA} | P0=0 P1=0"
                ),
            },
            "focused executor tasks only",
        ),
        (
            {
                "authors": ["claude-opus-5-6"],
                "reviewer": "claude-sonnet-5-6",
                "verdict_comment": (
                    "Reviewer: Anthropic claude-sonnet-5-6 high | "
                    f"Author: Anthropic claude-opus-5-6 | Head: {HEAD_SHA} | P0=0 P1=0"
                ),
            },
            "opposite-family review required",
        ),
        ({"same_family_waiver_permitted": True}, "same_family_waiver_permitted must be false"),
        ({"same_family_waiver_permitted": None}, "same_family_waiver_permitted must be false"),
        ({"verdict_comment": ""}, "verdict_comment must be a non-empty PR comment"),
        ({"verdict_comment": "LGTM"}, "verdict_comment must start with REVIEW.md header"),
        (
            {
                "verdict_comment": (
                    f"Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | "
                    f"Head: {HEAD_SHA} | P0=0 P1=0 P2=1"
                )
            },
            "verdict_comment must start with REVIEW.md header",
        ),
        (
            {
                "verdict_comment": (
                    f"Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | "
                    f"Head: {OTHER_SHA} | P0=0 P1=0"
                )
            },
            "does not match receipt head SHA",
        ),
        (
            {
                "p0": 1,
                "verdict_comment": (
                    f"Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | "
                    f"Head: {HEAD_SHA} | P0=1 P1=0"
                ),
            },
            "blocking P0 findings must be 0",
        ),
        (
            {
                "p1": 1,
                "verdict_comment": (
                    f"Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | "
                    f"Head: {HEAD_SHA} | P0=0 P1=1"
                ),
            },
            "blocking P1 findings must be 0",
        ),
        ({"fix_rounds": 3}, "exceeds max_fix_rounds (2) circuit breaker"),
        (
            {
                "replaces_pr": 42,
                "inherited_fix_rounds": 1,
                "inherited_open_p0": 1,
                "inherited_open_p1": 0,
                "design_removed_verified_by_first_reviewer": False,
            },
            "inherits 1 unresolved P0 finding(s)",
        ),
        (
            {
                "replaces_pr": 42,
                "inherited_fix_rounds": 1,
                "inherited_open_p0": 0,
                "inherited_open_p1": 1,
                "design_removed_verified_by_first_reviewer": False,
            },
            "inherits 1 unresolved P1 finding(s)",
        ),
        (
            {"replaces_pr": 42, "inherited_fix_rounds": 1},
            "requires strict non-negative integer field: inherited_open_p0",
        ),
        (
            {
                "replaces_pr": 155,
                "inherited_fix_rounds": 2,
                "inherited_open_p0": 0,
                "inherited_open_p1": 0,
                "fix_rounds": 0,
                "design_removed_verified_by_first_reviewer": False,
            },
            "inherits exhausted fix-round budget",
        ),
        (
            {
                "replaces_pr": 155,
                "inherited_fix_rounds": 1,
                "inherited_open_p0": 0,
                "inherited_open_p1": 0,
                "fix_rounds": 2,
                "design_removed_verified_by_first_reviewer": False,
            },
            "effective fix_rounds (1 inherited + 2 current = 3) exceeds max_fix_rounds",
        ),
        (
            {
                "replaces_pr": 155,
                "inherited_fix_rounds": 2,
                "inherited_open_p0": 0,
                "inherited_open_p1": 0,
                "fix_rounds": 3,
                "design_removed_verified_by_first_reviewer": True,
            },
            "after design-removal reset exceeds max_fix_rounds",
        ),
        (
            {"replaces_pr": None},
            "field replaces_pr must be a strict positive JSON integer PR number, got null",
        ),
        (
            {"inherited_fix_rounds": None},
            'replacement-PR field "inherited_fix_rounds" is forbidden unless replaces_pr is set',
        ),
        (
            {"inherited_open_p0": None},
            'replacement-PR field "inherited_open_p0" is forbidden unless replaces_pr is set',
        ),
        (
            {"inherited_open_p1": None},
            'replacement-PR field "inherited_open_p1" is forbidden unless replaces_pr is set',
        ),
        (
            {"design_removed_verified_by_first_reviewer": None},
            'replacement-PR field "design_removed_verified_by_first_reviewer" is forbidden',
        ),
        (
            {"inherited_fix_rounds": 0},
            'replacement-PR field "inherited_fix_rounds" is forbidden unless replaces_pr is set',
        ),
        (
            {
                "replaces_pr": 42,
                "inherited_fix_rounds": 1,
                "inherited_open_p0": 0,
                "inherited_open_p1": None,
            },
            "field inherited_open_p1 must be a strict non-negative JSON integer",
        ),
        (
            {
                "replaces_pr": 42,
                "inherited_fix_rounds": 1,
                "inherited_open_p0": 0,
                "inherited_open_p1": 0,
                "design_removed_verified_by_first_reviewer": None,
            },
            "field design_removed_verified_by_first_reviewer must be a boolean, got null",
        ),
    ],
)
def test_review_policy_denies_invalid_receipts(
    overrides: dict[str, Any], expected_fragment: str
) -> None:
    verdict = _eval_review(_valid_receipt(**overrides))
    assert verdict["allow"] is False
    assert any(expected_fragment in msg for msg in verdict["deny"]), verdict["deny"]


@pytest.mark.parametrize(
    ("field", "raw_token"),
    [
        ("p0", "0.0"),
        ("p1", "0.0"),
        ("fix_rounds", "0.0"),
        ("fix_rounds", "1.0"),
        ("fix_rounds", "1.5"),
        ("fix_rounds", "1e0"),
        ("p0", "-0"),
        ("fix_rounds", "-1"),
    ],
)
def test_review_policy_rejects_raw_json_floats_and_non_canonical_numbers(
    field: str, raw_token: str
) -> None:
    receipt = _valid_receipt()
    receipt[field] = 999999
    raw_json = json.dumps(receipt).replace(f'"{field}": 999999', f'"{field}": {raw_token}', 1)
    assert f'"{field}": {raw_token}' in raw_json
    verdict = _eval_review_raw(raw_json)
    assert verdict["allow"] is False
    assert any(
        f"field {field} must be a strict non-negative JSON integer" in msg and raw_token in msg
        for msg in verdict["deny"]
    ), verdict["deny"]


def test_documented_strict_json_cli_pipeline_enforces_rfc8259_and_single_read(
    tmp_path: Path,
) -> None:
    _opa_binary()
    pipeline = _documented_cli_pipeline()
    (tmp_path / "policy").mkdir()
    shutil.copyfile(REVIEW_POLICY, tmp_path / "policy" / "sota_review.rego")
    # Plant a local json.py to prove `python3 -I` ignores cwd shadowing.
    (tmp_path / "json.py").write_text('raise RuntimeError("cwd shadowed stdlib json")\n')

    def run_pipeline(raw_receipt: bytes) -> subprocess.CompletedProcess[str]:
        (tmp_path / "receipt.json").write_bytes(raw_receipt)
        return subprocess.run(
            ["/bin/bash", "-euo", "pipefail", "-c", pipeline],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            check=False,
        )

    valid_json = json.dumps(_valid_receipt())
    assert run_pipeline(valid_json.encode("utf-8")).returncode == 0

    # Valid non-ASCII emoji surrogate pair on line 2 stays valid UTF-8 RFC 8259 JSON.
    valid_surrogate_pair = valid_json.replace("Verified", "Verified \\uD83D\\uDE00", 1)
    assert run_pipeline(valid_surrogate_pair.encode("utf-8")).returncode == 0

    negative_payloads: list[tuple[str, bytes]] = [
        # Non-RFC-8259 numeric spellings that jq 1.8.2 accepted and OPA YAML fallback normalized:
        ("leading_zero_01", valid_json.replace('"fix_rounds": 0', '"fix_rounds": 01', 1).encode()),
        ("plus_sign_1", valid_json.replace('"fix_rounds": 0', '"fix_rounds": +1', 1).encode()),
        ("trailing_dot_1", valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1.', 1).encode()),
        (
            "neg_leading_zero",
            valid_json.replace('"fix_rounds": 0', '"fix_rounds": -00', 1).encode(),
        ),
        (
            "mixed_p1_00_and_rounds_1.0",
            valid_json.replace('"p1": 0', '"p1": 00', 1)
            .replace('"fix_rounds": 0', '"fix_rounds": 1.0', 1)
            .encode(),
        ),
        # Valid RFC 8259 non-integer numeric tokens rejected by strict OPA int rules or allow_nan:
        ("rfc_float_1.0", valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1.0', 1).encode()),
        ("rfc_float_0.0", valid_json.replace('"p0": 0', '"p0": 0.0', 1).encode()),
        ("rfc_neg_zero", valid_json.replace('"p0": 0', '"p0": -0', 1).encode()),
        ("rfc_sci_1e0", valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1e0', 1).encode()),
        (
            "rfc_overflow_1e1000",
            valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1e1000', 1).encode(),
        ),
        (
            "rfc_underflow_1e-1000",
            valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1e-1000', 1).encode(),
        ),
        # Duplicate keys, YAML comments, multi-doc, non-object, constants, BOM, surrogates:
        ("dup_key_p1", valid_json.replace('"p1": 0', '"p1": 1, "p1": 0', 1).encode()),
        (
            "dup_key_unicode_escape",
            valid_json.replace('"p1": 0', '"\\u00701": 1, "p1": 0', 1).encode(),
        ),
        (
            "yaml_trailing_comment",
            (
                valid_json.replace('"fix_rounds": 0', '"fix_rounds": 1.0', 1) + " # receipt\n"
            ).encode(),
        ),
        ("concat_objects", (valid_json + "\n" + valid_json).encode()),
        ("non_object_array", b"[]"),
        ("nan_constant", valid_json.replace('"fix_rounds": 0', '"fix_rounds": NaN', 1).encode()),
        (
            "infinity_constant",
            valid_json.replace('"fix_rounds": 0', '"fix_rounds": Infinity', 1).encode(),
        ),
        ("utf8_bom", b"\xef\xbb\xbf" + valid_json.encode("utf-8")),
        (
            "lone_surrogate",
            valid_json.replace("Verified", "Verified \\uD800", 1).encode("utf-8"),
        ),
        ("trailing_nul_byte", valid_json.encode("utf-8") + b"\x00"),
        ("empty_file", b""),
        # Valid strict JSON with unresolved inherited P1 blocker denied by OPA:
        (
            "inherited_open_p1",
            json.dumps(
                _valid_receipt(
                    replaces_pr=42,
                    inherited_fix_rounds=1,
                    inherited_open_p0=0,
                    inherited_open_p1=1,
                    design_removed_verified_by_first_reviewer=False,
                )
            ).encode("utf-8"),
        ),
    ]
    for name, payload in negative_payloads:
        res = run_pipeline(payload)
        assert res.returncode != 0, f"Expected failure for {name}, got rc=0"


def test_review_policy_cli_fail_flag_distinguishes_allow_from_deny() -> None:
    query = "data.sota.review.allow = true"
    allow_res = subprocess.run(
        [
            _opa_binary(),
            "eval",
            "--fail",
            "--strict-builtin-errors",
            "--stdin-input",
            "-d",
            str(REVIEW_POLICY),
            query,
        ],
        input=json.dumps(_valid_receipt()),
        text=True,
        capture_output=True,
        check=False,
    )
    assert allow_res.returncode == 0, allow_res.stderr

    deny_res = subprocess.run(
        [
            _opa_binary(),
            "eval",
            "--fail",
            "--strict-builtin-errors",
            "--stdin-input",
            "-d",
            str(REVIEW_POLICY),
            query,
        ],
        input=json.dumps(_valid_receipt(reviewed_base=OTHER_SHA)),
        text=True,
        capture_output=True,
        check=False,
    )
    assert deny_res.returncode == 1

    undef_res = subprocess.run(
        [
            _opa_binary(),
            "eval",
            "--fail",
            "--strict-builtin-errors",
            "-d",
            str(REVIEW_POLICY),
            "data.sota.review.undefined_rule = true",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert undef_res.returncode == 1


def test_ci_workflow_pr_trigger_types_and_pr_only_cancel_in_progress() -> None:
    ci = _load_yaml_mapping(".github/workflows/ci.yml")
    triggers = ci.get(True) or ci["on"]
    assert triggers["push"] == {"branches": ["main"]}
    assert triggers["pull_request"] == {
        "branches": ["main"],
        "types": ["opened", "synchronize", "reopened", "ready_for_review"],
    }
    assert "workflow_dispatch" in triggers
    assert ci["permissions"] == {}
    assert ci["concurrency"] == {
        "group": "sota-harness-ci-${{ github.ref }}-${{ github.event_name }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
    }
    linux_checkout = next(
        step
        for step in ci["jobs"]["linux-gates"]["steps"]
        if step.get("uses", "").startswith("actions/checkout@")
    )
    assert linux_checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    macos_checkout = next(
        step
        for step in ci["jobs"]["macos-arm64-native"]["steps"]
        if step.get("uses", "").startswith("actions/checkout@")
    )
    assert macos_checkout["with"] == {"persist-credentials": False}
