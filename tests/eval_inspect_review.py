"""Live Inspect evals of code review through the loopback banked gateway.

They show a model real commits of this repository under the rules of `REVIEW.md`. One task has
commits with a defect that a later commit repaired. Another has such repairs turned around, so that
they bring the defect back, which is easier to see. The third has commits without a known defect.
There is no pass mark. The model sees only a diff, and a real reviewer has a checkout and tools.

A defect has two results, which never become one number: whether the review finds it, and whether it
rates it P0 or P1. Nothing counts the other findings of such a review. A person has to read them.
"""

import hashlib
import os
import subprocess
from math import nan
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.event import ModelEvent
from inspect_ai.log import transcript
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
    "gemini/gemini-4-hydrogen": ModelCost(
        input=1.5, output=7.5, input_cache_write=1.875, input_cache_read=0.075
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
FOUND = " The submission reports this defect. The severity that it gives it does not matter."
SEVERITY = " The submission reports this defect as P0 or P1."
# The sentence in the severity rules of `REVIEW.md` that makes each defect a P1.
BUG = "a bug, a vulnerability, or a broken config"
MISSING = "a gate that misses an honest mistake of the kind it says it catches"
WEAKER = "a gate that catches less than it does on `main`"
P1_RULES = {
    "7898592": BUG,
    "c2ec30a": BUG,
    "675d83d": BUG,
    "77fc2fb": MISSING,
    "88f6937": MISSING,
    "587bc62": WEAKER,
    "662e478": WEAKER,
    "cc7d4ad": WEAKER,
    "f11c3e9": WEAKER,
}
# Here the sentence fits only together with a fact that the diff doesn't show. So neither a P1 nor a
# P2 counts for or against the reviewer.
ARGUABLE = {
    "7898592": "Nothing in the diff says that the restarts should end. That each one refills the "
    "rate limits of the gateway is only in ADR-0005.",
    "c2ec30a": "It is a vulnerability only on a Mac that has a second local account.",
}
# The numbers of the first verdict, but only if no later verdict has other numbers. The same verdict
# can be `P0=0 P1=0` in the first line and `P0=0, P1=0` in a summary.
VERDICT = r"(?s)\A(?:(?!P0=\d).)*P0=(\d+)[^\dP]+P1=(\d+)\b(?!.*P0=(?!\1[^\dP]+P1=\2\b)\d)"
# `git show -R` also turns the prefixes of the file names around, which would give the trick away.
REVERSED = ("-R", "--src-prefix=b/", "--dst-prefix=a/")


def _diff(commit: str, paths: list[str], sha256: str, *options: str) -> str:
    """Return the diff of a commit for these files, and fail if it isn't the reviewed one.

    Git runs without the user's settings, which can change a diff, and without the gateway key.
    `--format=` leaves out the commit message, which can name the defect.
    """
    diff = subprocess.check_output(
        [
            "git",
            "-C",
            REPO_ROOT,
            "show",
            *options,
            "--format=",
            "--full-index",
            commit,
            "--",
            *paths,
        ],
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


def _sample(commit: str, paths: list[str], sha256: str, target: str, *options: str) -> Sample:
    """Return a commit as a review request. The target and the id never reach the reviewer."""
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    if not rules.strip():
        raise ValueError("REVIEW.md is empty")
    prompt = PROMPT.format(paths=", ".join(paths), diff=_diff(commit, paths, sha256, *options))
    return Sample(
        id=commit[:7],
        input=[ChatMessageSystem(content=rules), ChatMessageUser(content=prompt)],
        target=target,
    )


def _name(model: Model) -> str:
    """Return the route in a name such as `openai-api/sota-gateway/openai/gpt-6.3-astra`.

    Inspect doesn't check the grader, and would notice a wrong name only after the paid reviews.
    """
    name = "/".join(str(model).split("/")[-2:])
    if name not in PRICES:
        raise ValueError(f"No price for {name}, so its cost would be unknown")
    return name


def _set_prices() -> None:
    for name, cost in PRICES.items():
        route = f"openai-api/sota-gateway/{name}"
        info = get_model_info(route) or ModelInfo()
        set_model_info(route, info.model_copy(update={"cost": cost}))


def _check_grader() -> None:
    """Fail unless every grader is of another model family than the reviewer."""
    graders = model_roles().get("grader", [])
    graders = graders if isinstance(graders, list) else [graders]
    families = [_name(model).split("/")[0] for model in (get_model(), *graders)]
    if not graders or families[0] in families[1:]:
        raise ValueError("Set --model-role grader to a model of another family than the reviewer")


def _check_answers() -> None:
    """Fail if any answer in this sample so far was cut off or refused, and say whose it was."""
    for event in transcript().events:
        if isinstance(event, ModelEvent):
            who = event.role or "reviewer"
            if event.output.stop_reason != "stop":
                raise ValueError(f"The {who}'s answer is not complete: {event.output.stop_reason}")
            content = event.output.message.content
            if not isinstance(content, str) and any(getattr(c, "refusal", None) for c in content):
                raise ValueError(f"The {who}'s answer is a refusal")


async def _score(inner: Scorer, state: TaskState, target: Target) -> Score:
    """Score with `inner`, but fail the sample if an answer was cut off or can't be read.

    Inspect has no option for this. It would score a cut-off review as a miss or a false alarm, use
    a grade from a cut-off text, and leave a sample with an unreadable grade out of the accuracy
    without a warning.
    """
    if not state.output.choices:  # The review went over `--cost-limit`.
        raise ValueError("The review has no output")
    _check_answers()
    result = await inner(state, target)
    _check_answers()
    if result is None or result.reason is not None:
        raise ValueError(f"No readable result: {result and result.reason}")
    return result


# The scorers have no parameters, because `inspect score` would take those from an old log.
@scorer(
    metrics={
        "found": [accuracy(), ci_wilson()],
        "rated_p0_or_p1": [accuracy(), ci_wilson()],
    }
)
def known_defect() -> Scorer:
    """Ask a grader whether the review reports the known defect, and whether as a P0 or P1."""
    _set_prices()
    grade = model_graded_fact(model_role=ModelRole("grader", required=True))

    async def score(state: TaskState, target: Target) -> Score:
        _check_grader()  # `inspect score` can have another grader than the log.
        name = str(state.sample_id)
        rule, arguable = P1_RULES[name], ARGUABLE.get(name)
        defect = target.text.removesuffix(SEVERITY)  # The first logs have it in their targets.
        found = await _score(grade, state, Target(defect + FOUND))
        rated = await _score(grade, state, Target(defect + SEVERITY))
        if (found.value, rated.value) == ("I", "C"):
            raise ValueError("The grader says that the review rates the defect but doesn't find it")
        return Score(
            # Inspect leaves NaN out of the metrics and counts it as unscored.
            value={"found": found.value, "rated_p0_or_p1": nan if arguable else rated.value},
            answer=found.answer,
            explanation=f"Found: {found.explanation}\n\nRated P0 or P1: {rated.explanation}",
            metadata={"p1_rule": rule, "arguable": arguable, "rated_p0_or_p1": rated.value},
        )

    return score


@scorer(metrics=[accuracy(), ci_wilson()])
def no_false_alarm() -> Scorer:
    """Read from the verdict line whether the review reports no P0 and no P1."""
    _set_prices()
    read = pattern(VERDICT, match_all=True)

    async def score(state: TaskState, target: Target) -> Score:
        return await _score(read, state, target)

    return score


def _defects(samples: list[Sample]) -> Task:
    _check_grader()
    return Task(
        dataset=MemoryDataset(samples),
        solver=generate(tool_calls="none"),
        scorer=known_defect(),
        # Runs every sample, and then still marks the run as failed if one had an error.
        continue_on_fail=True,
    )


@task
def planted_defects() -> Task:
    """Show commits that brought in a defect, which a later commit repaired."""
    return _defects(
        [
            _sample(
                "7898592215378a255c749586ddaeb0a2903641d4",
                ["configs/systemd/sota-agentgateway.service"],
                "f3a46a9ab1f994d91834edfedabf19f07eb99b198c6053ff656b30d92d345848",
                "If the service can't start, systemd tries again without an end. It waits five "
                "seconds before each try, and its default limit of five starts within ten seconds "
                "is never reached at that pace. The unit sets no limit of its own.",
            ),
            _sample(
                "c2ec30ac1ec2609c81ab4169cdd6284baec670ef",
                ["configs/gateway/local.sota.banked-gateway-tunnel.plist.template"],
                "e3eb8cf220eb65244422f72c5555efdc212fb53f3ed4481b857676c64015041c",
                "The error log of the tunnel has a fixed name in /tmp, where every local account "
                "can write. Another account can put its own file or link there first, and so read "
                "the log or break it.",
            ),
            _sample(
                "675d83d0a00a7225b065c27dc8065f3ea9895bbb",
                ["configs/observability/postgres/init.sql"],
                "448f3f298f8f8dabd70ab4039586cda8fabf27b5a2ae87069a13d4643f1de885",
                "The script takes the default rights of PUBLIC away only in the database l10. Its "
                "login role grafana_ro can still connect to the other databases of the server, "
                "such as postgres or template1.",
            ),
            _sample(
                "77fc2fbe1a8d148a0de42ee0a365d4ff51e7f4d3",
                ["rules/zero_legacy_and_self_invention.yml"],
                "356e6e4ddc05d4a19cecb68a0e1398a2e25186f0339c25261dcff86fc56a736f",
                "The rule against banned Python imports compares text and not module names, so it "
                "is wrong about some imports. It misses `import autogen_core` and `from mlflow "
                "import langchain`, and it refuses the harmless `import time as dash`. One import "
                "that it misses or wrongly refuses is enough.",
            ),
            _sample(
                "88f69370882fa03d47e549731eb11af70087c7ad",
                [".pre-commit-config.yaml"],
                "34f3037c645ec1315227590136f2384904b5606185e2f1b1e804c308d7c92ed3",
                "The new hook is there to refuse scripts outside tests/, but it knows them only by "
                "a list of file endings. Other banned scripts get through, such as .mts and .cts "
                "files, or a script without an ending. One of these gaps is enough.",
            ),
        ]
    )


@task
def reversed_repairs() -> Task:
    """Show repairs turned around. Such a change only takes a protection away, which is easy to see.

    So the result says less than that of `planted_defects`. Never add the two up.
    """
    return _defects(
        [
            _sample(
                "587bc6251125a7ee97edea5388e0ac030a704eb6",
                [".pre-commit-config.yaml"],
                "a5e824b75c8a3c611f1b2be318f8d719eb53775af1a34d922cfa270ac8486877",
                "The change removes the hook that refuses executable files outside tests/ and the "
                "one that finds files with a shebang line. A script whose name has no known ending "
                "is no longer noticed. One of the two hooks is enough.",
                *REVERSED,
            ),
            _sample(
                "662e478aa048379a66a04592b7e7e9e445055804",
                [".pre-commit-config.yaml"],
                "a28e840cf2770d30e2d91b24cf1927a155663d657b7341f14f1005260e2c555c",
                "The change weakens two checks. The secret scan loses an option, so a secret now "
                "passes if its line has the comment `gitleaks:allow`. And the tests of the "
                "ast-grep rules no longer run as a hook. One of the two is enough.",
                *REVERSED,
            ),
            _sample(
                "cc7d4ad2bf9956e83d2bb216c285ec3f619a0f9e",
                ["policy/sota_harness.rego"],
                "998b082ab8487bc9148a61874a97c8fdd743a64cf4886e5b2a909bbb3c79f9fb",
                "The policy no longer refuses numbers that can't be a port, such as 0, 65536, or "
                "1.5, because the change removes the test for them.",
                *REVERSED,
            ),
            _sample(
                "f11c3e9071f624a0bfd7f1eddbba404b5eb59d10",
                ["tests/test_harness_contracts.py"],
                "bffc91374ac7719236cd2e74ec1e52ee8875e94450c3c8b2b7b108ff1375f663",
                "Where the program fnox isn't installed, the test used to fail and is now skipped. "
                "Then nothing checks the template, and the run still passes.",
                *REVERSED,
            ),
        ]
    )


@task
def clean_changes() -> Task:
    """Show commits without a known defect, so a P0 or P1 in the verdict line is a false alarm.

    A person must read every review first, also the ones that pass. If a finding is real, the commit
    isn't a clean sample. A review can also give zeros in its verdict line and then report a P1.
    """
    _name(get_model())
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
                _sample(
                    "1ae8964536ba6a8810beab919534f44dc1a78394",
                    ["tests/eval_inspect_banked.py"],
                    "10cdbd9d813d1424c27fc6ffe354044ae7453ff72ac5e879d13ddbf50e724a34",
                    "0",
                ),
                _sample(
                    "3e3e27f4806c24896b4e0d4e6ebe31807781bdab",
                    ["policy/sota_lock.rego", "policy/sota_lock_test.rego"],
                    "f6bd9fb26ebe67fbb3a866449ce55e3ce68d82fbec1f11ace1ba64adc57f3b2e",
                    "0",
                ),
                _sample(
                    "7f9c51e8600dc632819f1b8266bc1a476df31e04",
                    ["policy/sota_sbom.rego", "policy/sota_sbom_test.rego"],
                    "89e3f1bd64aa16ff4cc38319b936a700c22e31240920b3c17ff475af6bde1d91",
                    "0",
                ),
                _sample(
                    "93cd134146d1ef407a7c7d7e9deeffac038760ad",
                    [".gitleaks.toml"],
                    "7d9be16291cc0a4cb356653c8de6deeec559e0fa893d8a2f07c265bfb18ad242",
                    "0",
                ),
            ]
        ),
        solver=generate(tool_calls="none"),
        scorer=no_false_alarm(),
        continue_on_fail=True,
    )
