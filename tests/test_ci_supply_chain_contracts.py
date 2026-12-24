"""Contract tests for the workflows (pins, triggers, permissions) and the compose image digests.

zizmor and actionlint check the workflows too. These tests add the exact reviewed permissions, the
version comment behind each SHA, and the harden-runner step. No ignore comment switches them off.
They work offline, so they can't tell whether a SHA or digest belongs to the version next to it.
"""

import re
from typing import Any

import pytest
import yaml

from test_harness_contracts import COMPOSE, REPO_ROOT, _load_yaml_mapping, _loads_yaml_strict

WORKFLOWS = {
    path.name: path.read_text(encoding="utf-8")
    for path in sorted((REPO_ROOT / ".github/workflows").iterdir())
    if path.suffix in {".yml", ".yaml"}
}
# Every job of every workflow, so a new file, job, or permission needs a review here first.
READ_ONLY = {"contents": "read"}
JOB_PERMISSIONS = {
    "ci.yml": {"linux-gates": READ_ONLY, "macos-arm64-native": READ_ONLY},
    "pages.yml": {"build": READ_ONLY, "deploy": {"pages": "write", "id-token": "write"}},
}
# The comment names a full version, because a tag such as `v7` moves from release to release.
PINNED_USE = re.compile(r"[\w-]+/[\w./-]+@[0-9a-f]{40} +# v\d+\.\d+\.\d+ *", re.ASCII)
PINNED_IMAGE = re.compile(r"[\w./:-]+@sha256:[0-9a-f]{64}", re.ASCII)
SHA = "0123456789abcdef0123456789abcdef01234567"
HARDENED = {"uses": f"step-security/harden-runner@{SHA}", "with": {"egress-policy": "audit"}}


def _workflow(text: str) -> dict[Any, Any]:
    workflow = _loads_yaml_strict(text, "workflow")
    assert isinstance(workflow, dict)
    return workflow


def _uses(text: str) -> list[str]:
    """Return every `uses` value at any depth with the rest of its line, as YAML drops comments."""
    found, nodes = [], [yaml.compose(text, Loader=yaml.SafeLoader)]
    while nodes:
        node = nodes.pop()
        if isinstance(node, yaml.SequenceNode):
            nodes += node.value
        elif isinstance(node, yaml.MappingNode):
            nodes += [value for _, value in node.value]
            starts = [value.start_mark.index for key, value in node.value if key.value == "uses"]
            found += [text[start:].partition("\n")[0] for start in starts]
    return found


def _runs_on_pull_request_target(text: str) -> bool:
    workflow = _workflow(text)
    # PyYAML reads a bare `on` as True. The value is an event name, a list, or a mapping.
    return "pull_request_target" in (workflow.get(True) or workflow["on"])


def _starts_hardened(job: dict[str, Any]) -> bool:
    first = (job.get("steps") or [{}])[0]
    return (
        first.get("uses", "").startswith("step-security/harden-runner@")
        # `if` could skip the step, `continue-on-error` would hide that it failed, and `background`
        # would start the next step too early.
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
        "./.github/actions/a # v1.2.3",
        f"./.github/actions/a@{SHA} # v1.2.3",
        "docker://a:1.2.3 # v1.2.3",
    ],
)
def test_an_unpinned_use_is_refused(prefix: str, uses: str) -> None:
    job = f"jobs:\n  a:\n    {prefix}uses: "
    [pinned], [unpinned] = _uses(f"{job}a/b@{SHA} # v1.2.3\n"), _uses(f"{job}{uses}\n")
    assert PINNED_USE.fullmatch(pinned)
    assert not PINNED_USE.fullmatch(unpinned)


def test_a_version_comment_in_a_script_does_not_count() -> None:
    step = f"- uses: a/b@{SHA}"
    text = f"jobs:\n  a:\n    steps:\n      {step}\n      - run: |\n          {step} # v1.2.3\n"
    assert _uses(text) == [f"a/b@{SHA}"]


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


def test_only_the_pages_deployment_may_write() -> None:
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
    assert _starts_hardened({"steps": [HARDENED, {"run": "true"}]})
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
        f"a/b:1.2.3@sha1:{SHA}",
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
