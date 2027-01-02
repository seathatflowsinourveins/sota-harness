"""Live Inspect evals of code review through the loopback banked gateway (ADR-0008).

They show a model real commits of this repository under the rules of `REVIEW.md`. There is no pass
mark. The model sees only a diff, while a real reviewer has a checkout and tools.
"""

import hashlib
import os
import re
import subprocess
from collections.abc import Callable
from math import nan
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.event import ModelEvent
from inspect_ai.log import transcript
from inspect_ai.model import (
    ChatMessageSystem,
    ChatMessageUser,
    GenerateConfig,
    get_model,
)
from inspect_ai.scorer import (
    Score,
    Scorer,
    Target,
    accuracy,
    ci_wilson,
    model_graded_fact,
    pattern,
    scorer,
)
from inspect_ai.solver import TaskState, generate

REPO_ROOT = Path(__file__).resolve().parents[1]
GATEWAY = "openai-api/sota-gateway/"
# Every model that may review or grade, and its family.
FAMILIES = {
    "anthropic/claude-opus-5-6": "Anthropic",
    "anthropic/claude-sonnet-5-6": "Anthropic",
    "openai/gpt-6.3-astra": "OpenAI",
    "gemini/gemini-4-neon": "Google",
    "gemini/gemini-4-hydrogen": "Google",
}
PROMPT = """\
Review this change by the rules above. You see only its diff for these files: {paths}. You have no \
tools. The commit can also change other files, which you don't see, so don't report something only \
because it may be missing there.

Begin with the verdict line that the rules require, and write `unknown` for the head SHA and the \
author. Keep the form `P0=<n> P1=<n>` exactly, with the number of findings of each severity. Then \
list each finding with its severity, its `file:line`, and the failure it causes.

{diff}"""
QUESTIONS = {
    "found": " The submission reports this defect. The severity that it gives it does not matter.",
    "rated_p0_or_p1": " The submission reports this defect as P0 or P1.",
}
# These are a P1 only with a fact that the diff doesn't show, so their severity isn't counted:
# ADR-0005 says that each restart refills the rate limits, and the log needs a second local account.
ARGUABLE = {"7898592", "c2ec30a"}
# The first line that isn't empty, in the form that `REVIEW.md` requires. It can be bold.
VERDICT = (
    r"\A\s*[*_`]*Reviewer: [^|=\s][^|=\n]*\| Author: [^|=\s][^|=\n]*\| Head: [^|=\s][^|=\n]*"
    r"\| P0=(0|[1-9][0-9]*),? P1=(0|[1-9][0-9]*)(?:,? P2=(?:0|[1-9][0-9]*))?[*_`\s]*?(?:\n|\Z)"
)
# The last line of a grade. Inspect's own pattern reads "GRADE: I can't decide" as an I.
GRADE = r"(?m)^[*_`]*GRADE:[*_`\s]*([CI])[*_`.\s]*\Z"


def _check_answers() -> None:
    """Fail the sample if an answer so far is cut off, refused, or empty. Inspect would score it."""
    for event in transcript().events:
        if isinstance(event, ModelEvent):
            who, output = event.role or "reviewer", event.output
            if output.stop_reason != "stop":
                raise ValueError(f"The {who}'s answer is not complete: {output.stop_reason}")
            content = output.message.content
            if not isinstance(content, str) and any(getattr(c, "refusal", None) for c in content):
                raise ValueError(f"The {who}'s answer is a refusal")
            if not output.completion.strip():
                raise ValueError(f"The {who}'s answer is empty")


def _check_review(state: TaskState) -> None:
    """Fail the sample if its review is incomplete or doesn't begin with a verdict line."""
    _check_answers()
    if not re.search(VERDICT, state.output.completion):
        raise ValueError("The first line is not a verdict")


@scorer(metrics={name: [accuracy(), ci_wilson()] for name in QUESTIONS})
def known_defect() -> Scorer:
    """Ask a grader whether the review reports the known defect, and whether as a P0 or P1."""
    grade = model_graded_fact(grade_pattern=GRADE)

    async def score(state: TaskState, target: Target) -> Score:
        _check_review(state)
        value: dict[str, str | int | float | bool | None] = {}
        for name, question in QUESTIONS.items():
            result = await grade(state, Target(target.text + question))
            _check_answers()
            if result is None or result.value not in ("C", "I"):
                raise ValueError("The grade can't be read")
            value[name] = str(result.value)
        if value == {"found": "I", "rated_p0_or_p1": "C"}:
            raise ValueError("The grades contradict each other")
        if state.sample_id in ARGUABLE:
            value["rated_p0_or_p1"] = nan  # Inspect leaves it out of the metrics.
        return Score(value=value)

    return score


@scorer(metrics=[accuracy(), ci_wilson()])
def no_false_alarm() -> Scorer:
    """Read from the verdict line whether the review reports no P0 and no P1."""
    read = pattern(VERDICT, ignore_case=False, match_all=True)

    async def score(state: TaskState, target: Target) -> Score | None:
        _check_review(state)
        return await read(state, target)

    return score


def _task(
    reviewer: str,
    grader: str,
    rows: list[tuple[str, str, str]],
    sha256: str,
    scorer: Callable[[], Scorer],
) -> Task:
    """Return the task for these commits, files, and targets. Nothing here calls a model."""
    # Inspect makes a list or a mapping of a name with a comma or a colon.
    if not {str(reviewer), str(grader)} <= FAMILIES.keys() or (
        FAMILIES[reviewer] == FAMILIES[grader]
    ):
        raise ValueError(f"{reviewer} and {grader} are not two allowed models of two families")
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
    for (commit, paths, target), diff in zip(rows, diffs, strict=True):
        prompt = PROMPT.format(paths=", ".join(paths.split()), diff=diff)
        samples.append(
            Sample(id=commit, input=[rules, ChatMessageUser(content=prompt)], target=target)
        )
    # Of the options on the command line, the grader gets only `--max-retries`.
    config = GenerateConfig(reasoning_effort="high", max_tokens=8192, attempt_timeout=300)
    return Task(
        dataset=MemoryDataset(samples),
        solver=generate(tool_calls="none"),
        scorer=scorer(),
        # `max_retries` is that of the OpenAI client, which would send a failed request again.
        model=get_model(f"{GATEWAY}{reviewer}", max_retries=0),
        model_roles={"grader": get_model(f"{GATEWAY}{grader}", config=config, max_retries=0)},
        # Runs every sample, and then still marks the run as failed if one had an error.
        continue_on_fail=True,
    )


@task
def planted_defects(reviewer: str, grader: str) -> Task:
    """Show commits that brought in a defect, which a later commit repaired."""
    return _task(
        reviewer,
        grader,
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
        known_defect,
    )


@task
def clean_changes(reviewer: str, grader: str) -> Task:
    """Show commits without a known defect, so a P0 or P1 in the verdict line is a false alarm.

    A person must still read every review. If a finding is real, the commit isn't a clean sample.
    """
    return _task(
        reviewer,
        grader,
        [
            ("cea7c96", ".github/workflows/codeql.yml", "0"),
            ("38ffd85", "mise.toml pyproject.toml", "0"),
            ("6e7989e", ".gitleaks.toml", "0"),
            (
                "fac3e9b",
                "configs/agents/claim-checker.yaml configs/agents/pin-verifier.yaml "
                "configs/agents/review-triager.yaml",
                "0",
            ),
            ("1ae8964", "tests/eval_inspect_banked.py", "0"),
            ("3e3e27f", "policy/sota_lock.rego policy/sota_lock_test.rego", "0"),
            ("7f9c51e", "policy/sota_sbom.rego policy/sota_sbom_test.rego", "0"),
            ("93cd134", ".gitleaks.toml", "0"),
        ],
        "7b97390357542fb9e93ad3aa3308e5e72bdfdd1d9b0ed708467587f18a29d674",
        no_false_alarm,
    )
