"""Live Inspect eval of code review through the loopback banked gateway (ADR-0008).

It shows a model real commits of this repository under the rules of `REVIEW.md` and keeps the
reviews. Nothing grades them: a person or an agent reads them in the log.
"""

import hashlib
import os
import subprocess
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.model import ChatMessageSystem, ChatMessageUser
from inspect_ai.solver import generate

REPO_ROOT = Path(__file__).resolve().parents[1]
PROMPT = """\
Review this change by the rules above. You see only its diff for these files: {paths}. You have no \
tools. The commit can also change other files, which you don't see, so don't report something only \
because it may be missing there.

Begin with the verdict line that the rules require, and write `unknown` for the head SHA and the \
author. Keep the form `P0=<n> P1=<n>` exactly, with the number of findings of each severity. Then \
list each finding with its severity, its `file:line`, and the failure it causes.

{diff}"""


def _task(rows: list[tuple[str, str, str]], sha256: str) -> Task:
    """Return the task for these commits, files, and known defects."""
    # No settings of the user, which can change a diff, and no gateway key for Git.
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    # Without the commit message, which can name the defect.
    show = ["git", "-C", str(REPO_ROOT), "show", "--format=", "--full-index"]
    diffs = [
        subprocess.check_output([*show, commit, "--", *paths.split()], env=env).decode()
        for commit, paths, _ in rows
    ]
    if hashlib.sha256("".join(diffs).encode()).hexdigest() != sha256:
        raise ValueError("The diffs are not the reviewed ones")
    rules = ChatMessageSystem(content=(REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8"))
    samples = []
    for (commit, paths, defect), diff in zip(rows, diffs, strict=True):
        prompt = PROMPT.format(paths=", ".join(paths.split()), diff=diff)
        # The target is only for the reader of the log. The model never gets it.
        samples.append(
            Sample(id=commit, input=[rules, ChatMessageUser(content=prompt)], target=defect)
        )
    # `continue_on_fail` runs every sample, and then still marks the run as failed if one failed.
    return Task(
        dataset=MemoryDataset(samples),
        solver=generate(tool_calls="none"),
        continue_on_fail=True,
    )


@task
def planted_defects() -> Task:
    """Show commits that brought in a defect, which a later commit repaired."""
    return _task(
        [
            (
                "7898592",
                "configs/systemd/sota-agentgateway.service",
                "If the service can't start, systemd tries again without an end. It waits five "
                "seconds before each try, and its default limit of five starts within ten seconds "
                "is never reached at that pace. The unit sets no limit of its own.",
            ),
            (
                "c2ec30a",
                "configs/gateway/local.sota.banked-gateway-tunnel.plist.template",
                "The error log of the tunnel has a fixed name in /tmp, where every local account "
                "can write. Another account can put its own file or link there first, and so read "
                "the log or break it.",
            ),
            (
                "675d83d",
                "configs/observability/postgres/init.sql",
                "The script takes the default rights of PUBLIC away only in the database l10. Its "
                "login role grafana_ro can still connect to the other databases of the server, "
                "such as postgres or template1.",
            ),
            (
                "77fc2fb",
                "rules/zero_legacy_and_self_invention.yml",
                "The rule against banned Python imports compares text and not module names, so it "
                "is wrong about some imports. It misses `import autogen_core` and `from mlflow "
                "import langchain`, and it refuses the harmless `import time as dash`. One import "
                "that it misses or wrongly refuses is enough.",
            ),
            (
                "88f6937",
                ".pre-commit-config.yaml",
                "The new hook is there to refuse scripts outside tests/, but it knows them only by "
                "a list of file endings. Other banned scripts get through, such as .mts and .cts "
                "files, or a script without an ending. One of these gaps is enough.",
            ),
        ],
        "2b7fb72616fc65592990fecc8283ae202c1b0e0f0ff4f0d12b20e54597de79f6",
    )


@task
def clean_changes() -> Task:
    """Show commits without a known defect.

    Check each P0 or P1 in the reviews. If one is real, the commit isn't a clean sample.
    """
    return _task(
        [
            ("cea7c96", ".github/workflows/codeql.yml", "No known defect."),
            ("38ffd85", "mise.toml pyproject.toml", "No known defect."),
            ("6e7989e", ".gitleaks.toml", "No known defect."),
            (
                "fac3e9b",
                "configs/agents/claim-checker.yaml configs/agents/pin-verifier.yaml "
                "configs/agents/review-triager.yaml",
                "No known defect.",
            ),
            ("1ae8964", "tests/eval_inspect_banked.py", "No known defect."),
            ("3e3e27f", "policy/sota_lock.rego policy/sota_lock_test.rego", "No known defect."),
            ("7f9c51e", "policy/sota_sbom.rego policy/sota_sbom_test.rego", "No known defect."),
            ("93cd134", ".gitleaks.toml", "No known defect."),
        ],
        "7b97390357542fb9e93ad3aa3308e5e72bdfdd1d9b0ed708467587f18a29d674",
    )
