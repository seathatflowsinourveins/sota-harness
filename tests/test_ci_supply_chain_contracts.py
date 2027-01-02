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
    "trivy-images.yml": {
        "discover": READ_ONLY,
        "scan": {"contents": "read", "security-events": "write"},
    },
    "zizmor-online.yml": {"zizmor-online": READ_ONLY},
}
# `audit` doesn't enforce an allowlist. macOS runners can't block, and the Pages build runs only on
# main, so no pull request can test its endpoints with a cold cache.
EGRESS_POLICIES = {
    "ci.yml": {"linux-gates": "block", "macos-arm64-native": "audit"},
    "codeql.yml": {"analyze": "block"},
    "pages.yml": {"build": "audit", "deploy": "block"},
    "trivy-images.yml": {"discover": "block", "scan": "block"},
    "zizmor-online.yml": {"zizmor-online": "block"},
}
# A run with a warm cache can pass without these, so it wouldn't show that one was removed.
REQUIRED_BLOCK_ENDPOINTS: dict[tuple[str, str], frozenset[str]] = {
    ("ci.yml", "linux-gates"): frozenset(
        {
            "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443",
            "get.trivy.dev:443",
            "mirror.gcr.io:443",
            "mise-versions.jdx.dev:443",
            "release-assets.githubusercontent.com:443",
            "tuf-repo-cdn.sigstore.dev:443",
        }
    ),
    ("codeql.yml", "analyze"): frozenset({"release-assets.githubusercontent.com:443"}),
    ("trivy-images.yml", "discover"): frozenset(
        {
            "mise-versions.jdx.dev:443",
            "release-assets.githubusercontent.com:443",
            "tuf-repo-cdn.sigstore.dev:443",
        }
    ),
    ("trivy-images.yml", "scan"): frozenset(
        {
            "api.github.com:443",
            "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443",
            "get.trivy.dev:443",
            "github.com:443",
            "mirror.gcr.io:443",
            "release-assets.githubusercontent.com:443",
            "uploads.github.com:443",
        }
    ),
}
TRIVY = "aquasecurity/trivy-action"
ZIZMOR = "zizmorcore/zizmor-action"
_DELETE = object()
# The comment names a full version, because a tag such as `v7` moves from release to release. The
# value stands on its own line, so an anchor before it or a flow mapping around it is refused.
PINNED_USE = re.compile(r"""(["']?)[\w-]+/[\w./-]+@[0-9a-f]{40}\1 +# v\d+\.\d+\.\d+ *""", re.ASCII)
PINNED_IMAGE = re.compile(r"[\w./:-]+@sha256:[0-9a-f]{64}", re.ASCII)
SHA = "0123456789abcdef0123456789abcdef01234567"
HARDENED = {"uses": f"step-security/harden-runner@{SHA}", "with": {"egress-policy": "audit"}}
BLOCK = {"egress-policy": "block", "allowed-endpoints": "api.github.com:443 github.com:443"}
JOB_CONTAINER = (
    "ghcr.io/mlflow/mlflow:v3.19.0"
    "@sha256:a4d5f76fe30e96644497b5d9ec8956364b73f4a5e6164806df1536926437a056"
)
# harden-runner passes even when its agent times out, so the next step has to fail then.
VERIFY_INIT_STEP = {
    "name": "Verify Harden runner initialized",
    "shell": "bash",
    "run": (
        "systemctl is-active --quiet agent.service"
        ' && dir="$(systemctl show -p WorkingDirectory --value agent.service)"'
        ' && test -n "$dir"'
        ' && test "$(cat "$dir/agent.status")" = "Initialized"'
        ' && grep -Fq "Allowed domains:" "$dir/agent.log"'
    ),
}
FORBIDDEN_PORTS: frozenset[int] = frozenset(
    tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))["layers"][
        "L10_L11"
    ]["forbidden_ports"]
)
# A lowercase host name and a port, so no scheme, path, wildcard, or trailing dot.
ENDPOINT = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]:([1-9][0-9]{0,4})"
)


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


def _action_steps(workflow: dict[Any, Any], repo: str) -> Iterator[dict[str, Any]]:
    """Yield every step that uses the action, also inside `parallel` groups."""

    def walk(steps: Any) -> Iterator[dict[str, Any]]:
        for step in steps if isinstance(steps, list) else []:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            # GitHub ignores the case of an owner and repository name.
            if isinstance(uses, str) and uses.strip().casefold().startswith(f"{repo}@".casefold()):
                yield step
            yield from walk(step.get("parallel"))

    yield from (step for job in workflow["jobs"].values() for step in walk(job.get("steps")))


def _action_versions(text: str, repo: str) -> list[Any]:
    """Return the `version` input of every step of the action, or None where it is missing."""
    inputs = [step.get("with") for step in _action_steps(_workflow(text), repo)]
    return [found.get("version") if isinstance(found, dict) else None for found in inputs]


def _version_drifts(text: str, repo: str, expected: str) -> list[Any]:
    return [version for version in _action_versions(text, repo) if version != expected]


def _with_version(text: str, repo: str, value: object) -> str:
    """Return the workflow with another `version` in its only step of the action."""
    workflow = _workflow(text)
    steps = list(_action_steps(workflow, repo))
    assert len(steps) == 1, f"Expected exactly one {repo} step, got {len(steps)}"
    if value is _DELETE:
        del steps[0]["with"]["version"]
    else:
        steps[0]["with"]["version"] = value
    # PyYAML reads a bare `on` as True and would write it back as `true`.
    renamed = {"on" if key is True else key: item for key, item in workflow.items()}
    return yaml.safe_dump(renamed, sort_keys=False)


def _l7_pin(tool: str) -> str:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    return manifest["layers"]["L7"]["pins"][tool]


def _runs_on_pull_request_target(text: str) -> bool:
    workflow = _workflow(text)
    # PyYAML reads a bare `on` as True. The value is an event name, a list, or a mapping.
    return "pull_request_target" in (workflow.get(True) or workflow["on"])


def _valid_endpoint(endpoint: str) -> bool:
    if not ENDPOINT.fullmatch(endpoint):
        return False
    host, _, port = endpoint.rpartition(":")
    return (
        # The length limits of RFC 1035, as no resolver could look up a longer name or label.
        len(host) <= 253
        and all(len(label) <= 63 for label in host.split("."))
        and 1 <= int(port) <= 65535
        and int(port) not in FORBIDDEN_PORTS
    )


def _valid_allowed_endpoints(value: object) -> bool:
    """Accept sorted, unique `host:port` endpoints with one space between them."""
    # harden-runner splits only at spaces, so a tab or newline would join two endpoints.
    endpoints = value.split(" ") if isinstance(value, str) else []
    return (
        bool(endpoints)
        and all(map(_valid_endpoint, endpoints))
        and endpoints == sorted(set(endpoints))
    )


def _block_enforced(job: dict[str, Any]) -> bool:
    """Accept a `block` job only on a runner that can block, and with the check right after."""
    return (
        # harden-runner can't block on macOS or Windows, and other labels need a review here first.
        job.get("runs-on") == "ubuntu-latest"
        # harden-runner doesn't install its agent when the job runs in a container.
        and "container" not in job
        # The workflow could pass even when the check fails.
        and "continue-on-error" not in job
        # An exact match also refuses `if`, `continue-on-error`, and any other key.
        and job["steps"][1:2] == [VERIFY_INIT_STEP]
    )


def _missing_required_endpoints(key: tuple[str, str], allowed: str) -> frozenset[str]:
    return REQUIRED_BLOCK_ENDPOINTS[key] - set(allowed.split(" "))


def _starts_hardened(job: dict[str, Any]) -> bool:
    first = (job.get("steps") or [{}])[0]
    inputs = first.get("with") or {}
    return (
        first.get("uses", "").startswith("step-security/harden-runner@")
        # `if` could skip the step, `continue-on-error` would hide that it failed, and `background`
        # would start the next step too early. Any other key needs a review here first.
        and first.keys() <= {"name", "uses", "with"}
        # harden-runner accepts no other policy, and `audit` would ignore a list of endpoints.
        and (
            inputs == {"egress-policy": "audit"}
            or (
                inputs.keys() == BLOCK.keys()
                and inputs["egress-policy"] == "block"
                and _valid_allowed_endpoints(inputs["allowed-endpoints"])
                and _block_enforced(job)
            )
        )
    )


def _block_job(
    inputs: dict[str, Any] = BLOCK, guard: dict[str, Any] = VERIFY_INIT_STEP
) -> dict[str, Any]:
    """Return a job that is accepted as it is, so a test can break exactly one thing in it."""
    return {
        "runs-on": "ubuntu-latest",
        "steps": [HARDENED | {"with": inputs}, guard, {"run": "true"}],
    }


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
    expected = _l7_pin("zizmor")
    assert _action_versions(WORKFLOWS["ci.yml"], ZIZMOR) == [expected]
    assert _action_versions(WORKFLOWS["zizmor-online.yml"], ZIZMOR) == [expected]
    # Every workflow counts, so a new one can't bring its own zizmor version.
    assert all(_version_drifts(text, ZIZMOR, expected) == [] for text in WORKFLOWS.values())


def test_every_trivy_action_matches_manifest_pin() -> None:
    expected = f"v{_l7_pin('trivy')}"
    assert _action_versions(WORKFLOWS["ci.yml"], TRIVY) == [expected]
    assert _action_versions(WORKFLOWS["trivy-images.yml"], TRIVY) == [expected]
    assert all(_version_drifts(text, TRIVY, expected) == [] for text in WORKFLOWS.values())


@pytest.mark.parametrize("value", ["1.33.0", "latest", "v1.33.1", None, _DELETE])
def test_zizmor_online_version_drift_is_refused(value: object) -> None:
    mutated = _with_version(WORKFLOWS["zizmor-online.yml"], ZIZMOR, value)
    drifts = _version_drifts(mutated, ZIZMOR, _l7_pin("zizmor"))
    assert drifts == [None if value is _DELETE else value]


@pytest.mark.parametrize("value", ["v0.76.0", "0.77.0", "latest", None, _DELETE])
def test_trivy_images_version_drift_is_refused(value: object) -> None:
    mutated = _with_version(WORKFLOWS["trivy-images.yml"], TRIVY, value)
    drifts = _version_drifts(mutated, TRIVY, f"v{_l7_pin('trivy')}")
    assert drifts == [None if value is _DELETE else value]


@pytest.mark.parametrize("version", ['"1.33.1"', "'1.33.1'", "1.33.1", '"1.33.1" # pinned'])
def test_version_mutation_ignores_yaml_quotes_and_comments(version: str) -> None:
    text = f"""
on: push
jobs:
  a:
    steps:
      - parallel:
          - uses: ZizmorCore/zizmor-action@{SHA}
            with:
              version: {version}
"""
    assert _version_drifts(text, ZIZMOR, "1.33.1") == []
    mutated = _with_version(text, ZIZMOR, "1.33.0")
    assert _workflow(mutated)["on"] == "push"
    assert _version_drifts(mutated, ZIZMOR, "1.33.1") == ["1.33.0"]


def test_zizmor_version_drift_is_found_in_any_case_and_in_parallel_steps() -> None:
    text = f"""
jobs:
  a:
    steps:
      - parallel:
          - uses: ZizmorCore/zizmor-action@{SHA}
            with: {{version: "1.33.0"}}
"""
    assert _version_drifts(text, ZIZMOR, "1.33.1") == ["1.33.0"]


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
    assert macos_checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}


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


def test_every_reviewed_job_has_an_egress_policy() -> None:
    assert set(EGRESS_POLICIES) == set(JOB_PERMISSIONS)
    for name, jobs in JOB_PERMISSIONS.items():
        assert set(EGRESS_POLICIES[name]) == set(jobs), name


@pytest.mark.parametrize("name", WORKFLOWS)
def test_every_job_starts_with_harden_runner(name: str) -> None:
    jobs = _workflow(WORKFLOWS[name])["jobs"]
    assert jobs and [job for job, spec in jobs.items() if not _starts_hardened(spec)] == []
    policies = {job: spec["steps"][0]["with"]["egress-policy"] for job, spec in jobs.items()}
    assert policies == EGRESS_POLICIES[name]


def test_block_jobs_include_required_cold_cache_and_aws_endpoints() -> None:
    for key, required in REQUIRED_BLOCK_ENDPOINTS.items():
        name, job = key
        assert EGRESS_POLICIES[name][job] == "block"
        first = _workflow(WORKFLOWS[name])["jobs"][job]["steps"][0]
        allowed = first["with"]["allowed-endpoints"]
        assert _missing_required_endpoints(key, allowed) == set(), key
        # Each endpoint counts, so the removal of any single one is found.
        for endpoint in required:
            rest = " ".join(other for other in allowed.split(" ") if other != endpoint)
            assert _missing_required_endpoints(key, rest) == {endpoint}


def test_ci_does_not_fetch_agent_skills() -> None:
    # With a cold cache, `mise install` fails if it fetches them, because linux-gates blocks their
    # host. A run with a warm cache would not show that. A job or step could override the setting,
    # so the file may name it only once.
    ci = WORKFLOWS["ci.yml"]
    assert _workflow(ci)["env"]["MISE_SKILLS_FETCH"] == "false"
    assert ci.count("MISE_SKILLS_FETCH") == 1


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
        _block_job({"egress-policy": "block"}),
        _block_job(BLOCK | {"egress-policy": "audit"}),
        _block_job(BLOCK | {"disable-sudo": True}),
        {"steps": [HARDENED | {"with": {"egress-policy": "audit", "disable-sudo": True}}]},
        *(
            _block_job(BLOCK | {"allowed-endpoints": endpoints})
            for endpoints in (
                None,
                ["github.com:443"],
                "",
                "*.github.com:443",
                "https://github.com:443",
                "github.com:443/a",
                "github.com",
                "github.com:0",
                "github.com:65536",
                "github.com.:443",
                "GitHub.com:443",
                "g\u0456thub.com:443",
                " github.com:443",
                "github.com:443 ",
                "github.com:443\n",
                "github.com:443 github.com:443",
                "github.com:443 api.github.com:443",
                "api.github.com:443  github.com:443",
                "a" * 64 + ".com:443",
                ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 62]) + ":443",
                *(f"api.github.com:{port}" for port in sorted(FORBIDDEN_PORTS)),
            )
        ),
        {"steps": _block_job()["steps"]},
        *(
            _block_job() | {"runs-on": runner}
            for runner in ("macos-15", "windows-latest", "ubuntu-slim")
        ),
        *(
            _block_job() | {"container": container}
            for container in (JOB_CONTAINER, {"image": JOB_CONTAINER}, None)
        ),
        *(_block_job() | {"continue-on-error": value} for value in (True, False, "${{ true }}")),
        {"runs-on": "ubuntu-latest", "steps": _block_job()["steps"][:1]},
        {"runs-on": "ubuntu-latest", "steps": [HARDENED | {"with": BLOCK}, {"run": "true"}]},
        # The check comes too late when another step runs before it.
        {
            "runs-on": "ubuntu-latest",
            "steps": [HARDENED | {"with": BLOCK}, {"run": "true"}, VERIFY_INIT_STEP],
        },
        *(
            _block_job(guard=VERIFY_INIT_STEP | change)
            for change in (
                {"if": "always()"},
                {"continue-on-error": True},
                {"shell": "sh"},
                {"run": "true"},
                {"run": VERIFY_INIT_STEP["run"] + " || true"},
            )
        ),
    ],
)
def test_a_job_that_does_not_start_with_harden_runner_is_refused(job: dict[str, Any]) -> None:
    assert _starts_hardened({"steps": [HARDENED, {"run": "true"}]})
    for endpoints in (
        BLOCK["allowed-endpoints"],
        "a.b-c.io:65535",
        "a" * 63 + ".com:443",
        ".".join(["a" * 63, "a" * 63, "a" * 63, "a" * 61]) + ":443",
    ):
        assert _starts_hardened(_block_job(BLOCK | {"allowed-endpoints": endpoints}))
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
