"""Contract tests for the workflows (pins, triggers, permissions) and the compose image digests.

zizmor and actionlint check the workflows too. These tests add the exact reviewed permissions, the
version comment behind each SHA, the harden-runner step, and the quality firewall. No ignore
comment switches them off.
They work offline, so they can't tell whether a SHA or digest belongs to the version next to it.
"""

import re
import tomllib
from collections.abc import Iterator
from typing import Any

import pytest
import yaml

from test_harness_contracts import (
    COMPOSE,
    REPO_ROOT,
    _firewalled_repos,
    _load_yaml_mapping,
    _loads_yaml_strict,
)

WORKFLOWS = {
    path.name: path.read_text(encoding="utf-8")
    for path in sorted((REPO_ROOT / ".github/workflows").iterdir())
    if path.name.endswith((".yml", ".yaml"))
}
# Every job of every workflow, so a new file, job, or permission needs a review here first.
READ_ONLY = {"contents": "read"}
JOB_PERMISSIONS = {
    "ci.yml": {"linux-gates": READ_ONLY, "macos-arm64-native": READ_ONLY},
    "codeql.yml": {"analyze": {"contents": "read", "security-events": "write"}},
    "pages.yml": {"build": READ_ONLY, "deploy": {"pages": "write", "id-token": "write"}},
    "zizmor-online.yml": {"zizmor-online": READ_ONLY},
}
# The comment names a full version, because a tag such as `v7` moves from release to release. The
# value stands on its own line, so an anchor before it or a flow mapping around it is refused.
PINNED_USE = re.compile(r"""(["']?)[\w-]+/[\w./-]+@[0-9a-f]{40}\1 +# v\d+\.\d+\.\d+ *""", re.ASCII)
PINNED_IMAGE = re.compile(r"[\w./:-]+@sha256:[0-9a-f]{64}", re.ASCII)
SHA = "0123456789abcdef0123456789abcdef01234567"
HARDENED = {"uses": f"step-security/harden-runner@{SHA}", "with": {"egress-policy": "audit"}}


def _workflow(text: str) -> dict[Any, Any]:
    workflow = _loads_yaml_strict(text, "workflow")
    assert isinstance(workflow, dict)
    return workflow


def _entries(node: yaml.Node | None) -> dict[Any, yaml.Node]:
    return {k.value: v for k, v in node.value} if isinstance(node, yaml.MappingNode) else {}


def _steps(node: yaml.Node | None) -> Iterator[yaml.Node]:
    """Yield every step, also inside `parallel` groups. A group in itself is a RecursionError."""
    for step in node.value if isinstance(node, yaml.SequenceNode) else []:
        yield step
        yield from _steps(_entries(step).get("parallel"))


def _uses(text: str) -> list[str]:
    """Return the `uses` of each job and step with the rest of its line, as YAML drops comments."""
    jobs = _entries(_entries(yaml.compose(text, Loader=yaml.SafeLoader))["jobs"]).values()
    users = [user for job in jobs for user in (job, *_steps(_entries(job).get("steps")))]
    starts = [user["uses"].start_mark.index for user in map(_entries, users) if "uses" in user]
    return [text[start:].partition("\n")[0] for start in starts]


def _firewalled_workflow_uses(text: str, blocked_repos: set[str]) -> list[str]:
    """Return every `uses` from a blocked repo, also one of a workflow or folder inside the repo."""
    hits = []
    for use in _uses(text):
        ref = use.split("@", 1)[0].strip().strip("\"'")
        owner, sep, rest = ref.partition("/")
        repo = rest.partition("/")[0]
        if sep and repo and f"{owner}/{repo}".casefold() in blocked_repos:
            hits.append(use)
    return hits


def _zizmor_action_versions(text: str) -> list[Any]:
    """Return the `version` input of every zizmor-action step, or None where it is missing."""
    versions: list[Any] = []

    def walk(steps: Any) -> None:
        for step in steps if isinstance(steps, list) else []:
            if not isinstance(step, dict):
                continue
            uses, inputs = step.get("uses"), step.get("with")
            # GitHub ignores the case of an owner and repository name.
            if isinstance(uses, str) and uses.strip().casefold().startswith(
                "zizmorcore/zizmor-action@"
            ):
                versions.append(inputs.get("version") if isinstance(inputs, dict) else None)
            walk(step.get("parallel"))

    for job in _workflow(text)["jobs"].values():
        walk(job.get("steps"))
    return versions


def _zizmor_version_drifts(text: str, expected: str) -> list[Any]:
    return [version for version in _zizmor_action_versions(text) if version != expected]


def _runs_on_pull_request_target(text: str) -> bool:
    workflow = _workflow(text)
    # PyYAML reads a bare `on` as True. The value is an event name, a list, or a mapping.
    return "pull_request_target" in (workflow.get(True) or workflow["on"])


def _starts_hardened(job: dict[str, Any]) -> bool:
    first = (job.get("steps") or [{}])[0]
    return (
        first.get("uses", "").startswith("step-security/harden-runner@")
        # `if` could skip the step, `continue-on-error` would hide that it failed, and `background`
        # would start the next step too early. Any other key needs a review here first.
        and first.keys() <= {"name", "uses", "with"}
        # harden-runner accepts no other value.
        and (first.get("with") or {}).get("egress-policy") in {"audit", "block"}
    )


@pytest.mark.parametrize("name", WORKFLOWS)
def test_every_use_is_pinned_to_a_sha_with_its_version(name: str) -> None:
    uses = _uses(WORKFLOWS[name])
    assert uses and [use for use in uses if not PINNED_USE.fullmatch(use)] == []


@pytest.mark.parametrize(
    "prefix",
    [
        "",
        "steps:\n      - ",
        "steps:\n      - name: x\n        ",
        "steps:\n      - parallel:\n          - ",
    ],
)
@pytest.mark.parametrize(
    "uses",
    [
        "a/b",
        "a/b@main",
        "a/b@v1.2.3",
        "a/b@v1.2.3 # v1.2.3",
        f"a/b@{SHA}",
        f"a/b@{SHA} # main",
        f"a/b@{SHA} # v1",
        f"a/b@{SHA} # 1.2.3",
        f"a/b@{SHA}# v1.2.3",
        f"a/b@{SHA}\n# v1.2.3",
        f"a/b@{SHA[:-1]} # v1.2.3",
        f"a/b@{SHA}0 # v1.2.3",
        f"a/b@{SHA.upper()} # v1.2.3",
        f"\u0430/b@{SHA} # v1.2.3",
        f'"a/b@{SHA}"',
        f'"a/b@{SHA} # v1.2.3"',
        "./.github/actions/a # v1.2.3",
        f"./.github/actions/a@{SHA} # v1.2.3",
        "docker://a:1.2.3 # v1.2.3",
    ],
)
def test_an_unpinned_use_is_refused(prefix: str, uses: str) -> None:
    job = f"jobs:\n  a:\n    {prefix}uses: "
    for ref in (f"a/b@{SHA}", f"'a/b@{SHA}'", f'"a/b/.github/workflows/c.yml@{SHA}"'):
        [pinned] = _uses(f"{job}{ref} # v1.2.3\n")
        assert PINNED_USE.fullmatch(pinned)
    [unpinned] = _uses(f"{job}{uses}\n")
    assert not PINNED_USE.fullmatch(unpinned)


def test_every_uses_of_a_job_or_step_is_found_and_no_other() -> None:
    text = """
jobs:
  a:
    env: {uses: x}
    steps:
      - uses: a/b@1
      - run: |
          - uses: x # v1.2.3
      - parallel:
          - uses: a/b@2
          - uses: a/b@3 # v3
  b:
    uses: a/b@4
"""
    assert _uses(text) == ["a/b@1", "a/b@2", "a/b@3 # v3", "a/b@4"]


def test_a_step_that_contains_itself_does_not_hang() -> None:
    assert _uses("jobs:\n  a:\n    steps: &a [*a]\n") == []
    with pytest.raises(RecursionError):
        _uses("jobs:\n  a:\n    steps:\n      - &a\n        parallel: [*a]\n")


def test_no_workflow_uses_a_firewalled_repository() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    blocked_repos = _firewalled_repos(manifest)
    for name, text in WORKFLOWS.items():
        assert _firewalled_workflow_uses(text, blocked_repos) == [], name

    workflow = WORKFLOWS["ci.yml"]
    sha = "ea584f4502babc6f60d9bc799dbbb13c1caa9ee6"
    for use in (
        f"slsa-framework/slsa-verifier/actions/installer@{sha} # v2.7.1",
        f'"SLSA-Framework/slsa-verifier@{sha}" # v2.7.1',
    ):
        changed = workflow.replace(_uses(workflow)[0], use, 1)
        assert _firewalled_workflow_uses(changed, blocked_repos) == [use]


def test_every_zizmor_action_matches_manifest_pin() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    expected = manifest["layers"]["L7"]["pins"]["zizmor"]
    found = {name: _zizmor_action_versions(text) for name, text in WORKFLOWS.items()}
    assert found["ci.yml"] == [expected]
    assert found["zizmor-online.yml"] == [expected]
    # Every workflow counts, so a new one can't bring its own zizmor version.
    assert all(_zizmor_version_drifts(text, expected) == [] for text in WORKFLOWS.values())


@pytest.mark.parametrize(
    "replacement", ['version: "1.33.0"', 'version: "latest"', 'version: "v1.33.1"', ""]
)
def test_zizmor_online_version_drift_is_refused(replacement: str) -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    expected = manifest["layers"]["L7"]["pins"]["zizmor"]
    workflow = WORKFLOWS["zizmor-online.yml"]
    mutated = workflow.replace(f'version: "{expected}"', replacement, 1)
    assert mutated != workflow, "The replacement changed nothing"
    assert len(_zizmor_version_drifts(mutated, expected)) == 1


def test_zizmor_version_drift_is_found_in_any_case_and_in_parallel_steps() -> None:
    text = f"""
jobs:
  a:
    steps:
      - parallel:
          - uses: ZizmorCore/zizmor-action@{SHA}
            with: {{version: "1.33.0"}}
"""
    assert _zizmor_version_drifts(text, "1.33.1") == ["1.33.0"]


@pytest.mark.parametrize("name", WORKFLOWS)
def test_no_workflow_runs_on_pull_request_target(name: str) -> None:
    assert not _runs_on_pull_request_target(WORKFLOWS[name])


@pytest.mark.parametrize(
    "text",
    [
        "on: pull_request_target",
        "on: [push, pull_request_target]",
        "on:\n  push:\n  pull_request_target:\n    branches: [main]",
        '"on":\n  "pull_request_target":',
    ],
)
def test_every_spelling_of_pull_request_target_is_found(text: str) -> None:
    assert _runs_on_pull_request_target(text)
    assert not _runs_on_pull_request_target(text.replace("_target", ""))


def test_only_reviewed_jobs_may_write() -> None:
    workflows = {name: _workflow(text) for name, text in WORKFLOWS.items()}
    # Without the key, a job that sets no permissions would get the repository's default token.
    top_level = {name: workflow.get("permissions") for name, workflow in workflows.items()}
    assert top_level == {name: {} for name in JOB_PERMISSIONS}
    assert {
        name: {job: spec.get("permissions") for job, spec in workflow["jobs"].items()}
        for name, workflow in workflows.items()
    } == JOB_PERMISSIONS


@pytest.mark.parametrize("name", WORKFLOWS)
def test_every_job_starts_with_harden_runner(name: str) -> None:
    jobs = _workflow(WORKFLOWS[name])["jobs"]
    assert jobs and [job for job, spec in jobs.items() if not _starts_hardened(spec)] == []


@pytest.mark.parametrize(
    "job",
    [
        {"uses": f"a/b/.github/workflows/c.yml@{SHA}"},
        {"steps": []},
        {"steps": [{"run": "true"}, HARDENED]},
        {"steps": [{"uses": HARDENED["uses"]}]},
        {"steps": [HARDENED | {"uses": f"a/harden-runner@{SHA}"}]},
        {"steps": [HARDENED | {"with": None}]},
        {"steps": [HARDENED | {"with": {"egress-policy": None}}]},
        {"steps": [HARDENED | {"with": {"egress-policy": "allow"}}]},
        {"steps": [HARDENED | {"with": {"egress_policy": "audit"}}]},
        {"steps": [HARDENED | {"if": "runner.os == 'Linux'"}]},
        {"steps": [HARDENED | {"continue-on-error": True}]},
        {"steps": [HARDENED | {"background": True}]},
        {"steps": [{"parallel": [HARDENED]}]},
    ],
)
def test_a_job_that_does_not_start_with_harden_runner_is_refused(job: dict[str, Any]) -> None:
    for policy in ("audit", "block"):
        first = HARDENED | {"with": {"egress-policy": policy}}
        assert _starts_hardened({"steps": [first, {"run": "true"}]})
    assert not _starts_hardened(job)


def test_every_compose_image_is_pinned_by_digest() -> None:
    services = _load_yaml_mapping(COMPOSE)["services"]
    images = {name: service.get("image") for name, service in services.items()}
    assert images
    assert {
        name for name, image in images.items() if not PINNED_IMAGE.fullmatch(image or "")
    } == set()


@pytest.mark.parametrize(
    "image",
    [
        "",
        "a/b",
        "a/b:latest",
        "a/b:1.2.3",
        f"a/b:1.2.3@sha1:{'a' * 64}",
        f"\u0430/b:1.2.3@sha256:{'a' * 64}",
        f"a/b:1.2.3@sha256:{'a' * 63}",
        f"a/b:1.2.3@sha256:{'a' * 65}",
        f"a/b:1.2.3@sha256:{'A' * 64}",
        f"a/b:1.2.3@sha256:{'a' * 64}\n",
        f"@sha256:{'a' * 64}",
    ],
)
def test_a_floating_image_is_refused(image: str) -> None:
    assert PINNED_IMAGE.fullmatch(f"ghcr.io/a/b:1.2.3@sha256:{'a' * 64}")
    assert not PINNED_IMAGE.fullmatch(image)
