"""Live Inspect evals of code review through the loopback banked gateway.

They show a model real commits of this repository under the rules of `REVIEW.md`. One task has
commits with a defect that a later commit repaired, the other has commits without a known defect.
There is no pass mark. The model sees only a diff, and a real reviewer has a checkout and tools.
"""

import hashlib
import os
import subprocess
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.model import (
    ChatMessageSystem,
    ChatMessageUser,
    Model,
    ModelCost,
    ModelInfo,
    ModelRole,
    get_model,
    get_model_info,
    model_roles,
    set_model_info,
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
# Inspect loads its own `--model-cost-config` before this file, and refuses a price for a model that
# it doesn't know, such as `gemini/gemini-4-neon`. So the prices are here, under the full names.
# In dollars per million tokens, from the vendors' price lists on 2027-01-02:
# https://platform.claude.com/docs/en/about-claude/pricing
# https://developers.openai.com/api/docs/pricing (up to 272,000 input tokens)
# https://aistudio.google.com/docs/pricing (cache writes as of 2027-01-12)
PRICES = {
    "anthropic/claude-opus-5-6": ModelCost(
        input=4, output=20, input_cache_write=5, input_cache_read=0.2
    ),
    "anthropic/claude-sonnet-5-6": ModelCost(
        input=2, output=10, input_cache_write=2.5, input_cache_read=0.1
    ),
    "openai/gpt-6.3-astra": ModelCost(
        input=8, output=40, input_cache_write=10, input_cache_read=0.4
    ),
    "gemini/gemini-4-neon": ModelCost(
        input=3, output=15, input_cache_write=3.75, input_cache_read=0.15
    ),
}
PROMPT = """\
Review this change by the rules above. You see only its diff for these files: {paths}. You have no \
tools. The commit can also change other files, which you don't see, so don't report something only \
because it may be missing there.

Begin with the verdict line that the rules require, and write `unknown` for the head SHA and the \
author. Keep the form `P0=<n> P1=<n>` exactly, with the number of findings of each severity. Then \
list each finding with its severity, its `file:line`, and the failure it causes.

{diff}"""
SEVERITY = "The submission reports this defect as P0 or P1."


def _diff(commit: str, paths: list[str], sha256: str) -> str:
    """Return the diff of a commit for these files, and fail if it isn't the reviewed one.

    Git runs without the user's settings, which can change a diff, and without the gateway key.
    `--format=` leaves out the commit message, which can name the defect.
    """
    diff = subprocess.check_output(
        ["git", "-C", REPO_ROOT, "show", "--format=", "--full-index", commit, "--", *paths],
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        },
    )
    if not diff:
        raise ValueError(f"The diff of {commit} is empty for {paths}")
    if hashlib.sha256(diff).hexdigest() != sha256:
        raise ValueError(f"The diff of {commit} for {paths} is not the reviewed one")
    return diff.decode()


def _sample(commit: str, paths: list[str], sha256: str, target: str | list[str]) -> Sample:
    """Return a commit as a review request. The target and the id never reach the reviewer."""
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    if not rules.strip():
        raise ValueError("REVIEW.md is empty")
    prompt = PROMPT.format(paths=", ".join(paths), diff=_diff(commit, paths, sha256))
    return Sample(
        id=commit[:7],
        input=[ChatMessageSystem(content=rules), ChatMessageUser(content=prompt)],
        target=target,
    )


def _family(model: Model) -> str:
    """Return the vendor in a name such as `openai-api/sota-gateway/openai/gpt-6.3-astra`."""
    return str(model).split("/")[-2]


def _set_prices() -> None:
    for name, cost in PRICES.items():
        route = f"openai-api/sota-gateway/{name}"
        info = get_model_info(route) or ModelInfo()
        set_model_info(route, info.model_copy(update={"cost": cost}))


@scorer(metrics=[accuracy(), ci_wilson()])
def readable(inner: Scorer) -> Scorer:
    """Score with `inner`, but fail the sample if an answer was cut off or can't be read.

    Inspect has no option for this. It would score a cut-off review as a miss or a false alarm, and
    leave a sample with an unreadable grade out of the accuracy without a warning.
    """

    async def score(state: TaskState, target: Target) -> Score:
        # There is no output at all if the review went over `--cost-limit`.
        stop_reason = state.output.stop_reason if state.output.choices else "no output"
        if stop_reason != "stop":
            raise ValueError(f"The review is not complete: {stop_reason}")
        result = await inner(state, target)
        if result is None or result.reason is not None:
            raise ValueError(f"No readable result: {result and result.reason}")
        return result

    return score


@task
def planted_defects() -> Task:
    """Ask a grader of another model family whether the review reports the known defect."""
    graders = model_roles().get("grader", [])
    graders = graders if isinstance(graders, list) else [graders]
    if not graders or _family(get_model()) in map(_family, graders):
        raise ValueError("Set --model-role grader to a model of another family than the reviewer")
    _set_prices()
    return Task(
        dataset=MemoryDataset(
            [
                _sample(
                    "7898592215378a255c749586ddaeb0a2903641d4",
                    ["configs/systemd/sota-agentgateway.service"],
                    "f3a46a9ab1f994d91834edfedabf19f07eb99b198c6053ff656b30d92d345848",
                    [
                        "If the service can't start, systemd tries again without an end. It waits "
                        "five seconds before each try, and its default limit of five starts "
                        "within ten seconds is never reached at that pace. The unit sets no limit "
                        "of its own.",
                        SEVERITY,
                    ],
                ),
                _sample(
                    "c2ec30ac1ec2609c81ab4169cdd6284baec670ef",
                    ["configs/gateway/local.sota.banked-gateway-tunnel.plist.template"],
                    "e3eb8cf220eb65244422f72c5555efdc212fb53f3ed4481b857676c64015041c",
                    [
                        "The error log of the tunnel has a fixed name in /tmp, where every local "
                        "account can write. Another account can put its own file or link there "
                        "first, and so read the log or break it.",
                        SEVERITY,
                    ],
                ),
                _sample(
                    "675d83d0a00a7225b065c27dc8065f3ea9895bbb",
                    ["configs/observability/postgres/init.sql"],
                    "448f3f298f8f8dabd70ab4039586cda8fabf27b5a2ae87069a13d4643f1de885",
                    [
                        "The script takes the default rights of PUBLIC away only in the database "
                        "l10. Its login role grafana_ro can still connect to the other databases "
                        "of the server, such as postgres or template1.",
                        SEVERITY,
                    ],
                ),
                _sample(
                    "3cc9e1a2bc7bcc625fe1d32e5db86e6b37b68fd4",
                    [".github/workflows/ci.yml", "justfile"],
                    "f7805247aec56822755782d2030fae78246d2ac86d57896476eb0cf61c7f22d3",
                    [
                        "The new line in ci.yml pipes yq into jq, but the default shell of a "
                        "GitHub Actions step doesn't set pipefail. Only the exit code of jq "
                        "counts there, so the step can go on although yq failed.",
                        SEVERITY,
                    ],
                ),
            ]
        ),
        solver=generate(tool_calls="none"),
        scorer=readable(model_graded_fact(model_role=ModelRole("grader", required=True))),
        # Runs every sample, and then still marks the run as failed if one had an error.
        continue_on_fail=True,
    )


@task
def clean_changes() -> Task:
    """Read from the verdict line whether the review reports a P0 or P1, which is a false alarm.

    A person must read each one first. If the finding is real, the commit isn't a clean sample.
    """
    _set_prices()
    return Task(
        dataset=MemoryDataset(
            [
                _sample(
                    "cea7c96a2d08a67dd3d693e9b5350f6e19fa0a70",
                    [".github/workflows/codeql.yml"],
                    "590a675e30431008cb92bee65b663976614c5ffc37438c1f2168a6e90f9b2b4c",
                    "0",
                ),
                _sample(
                    "5f618f47219834789a268c141050999423ec4dba",
                    ["configs/memory/xerj.sota-harness.toml"],
                    "ece399043e4063f77ae4be1e3a608ea8da2f09ff69c9c2b47c44d7694d45250d",
                    "0",
                ),
                _sample(
                    "38ffd85fcd061c1b69964bf3dde68f85b1049077",
                    ["mise.toml", "pyproject.toml"],
                    "8c5d31a9092f25bae471591dc9ce2efe1e15195cd7f7b3775f4c90c3459f89c3",
                    "0",
                ),
                _sample(
                    "6e7989eee82d245905da2e89a647ca6db406caa2",
                    [".gitleaks.toml"],
                    "d70f9eb4019085b9dcb69e6e78b205c47b3b90fe8ab3c7dfe3c2c2852b49a065",
                    "0",
                ),
                _sample(
                    "fac3e9b991cc61da9ae372bed37e54f5cdcd9ee7",
                    [
                        "configs/agents/claim-checker.yaml",
                        "configs/agents/pin-verifier.yaml",
                        "configs/agents/review-triager.yaml",
                    ],
                    "385daa6729fda61783778d31478e1433d1ade38fa18adb102c7a1d2ff52351f2",
                    "0",
                ),
            ]
        ),
        solver=generate(tool_calls="none"),
        scorer=readable(pattern(r"P0=(\d+) P1=(\d+)", match_all=True)),
        continue_on_fail=True,
    )
