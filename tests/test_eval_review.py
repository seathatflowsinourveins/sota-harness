"""Offline tests of the review evals in `eval_inspect_review.py` and of their recipe."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from inspect_ai import Task
from inspect_ai import eval as inspect_eval
from inspect_ai.log import EvalLog
from inspect_ai.model import (
    ChatMessageAssistant,
    ContentText,
    GenerateConfig,
    Model,
    ModelOutput,
    ModelUsage,
    StopReason,
    get_model,
)

import eval_inspect_review as review
from test_harness_contracts import (
    EVAL_INSPECT_COMMAND,
    REPO_ROOT,
    _banked_gateway_pairs,
    _just_dump,
    _run_just_with_stubs,
    refused_connections,  # noqa: F401 (the fixture below uses it)
)

GPT, GEMINI = "openai/gpt-6.3-astra", "gemini/gemini-4-neon"
LINE = "Reviewer: OpenAI unknown unknown | Author: unknown | Head: unknown | "
CLEAN = f"{LINE}P0=0 P1=0"
CUT_OFF: tuple[StopReason, ...] = ("max_tokens", "model_length", "content_filter", "unknown")
Reply = tuple[str, StopReason]


@pytest.fixture(autouse=True)
def offline(
    refused_connections: list[object],  # noqa: F811
) -> Iterator[None]:
    yield
    assert refused_connections == []


def _model(name: str, reply: Callable[[str], Reply | ModelOutput], asked: list[str]) -> Any:
    def respond(messages: list[Any], *_: object) -> ModelOutput:
        asked.append("\n".join(message.text for message in messages))
        answer = reply(messages[-1].text)
        if isinstance(answer, tuple):
            answer = ModelOutput.from_content(name, answer[0], stop_reason=answer[1])
        # Without usage, mockllm counts tokens with tiktoken, which downloads its encoding file.
        answer.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return answer

    return get_model(name, custom_outputs=respond)


def _run(
    task: Callable[[str, str], Task],
    answer: Reply | ModelOutput = (CLEAN, "stop"),
    found: Reply = ("GRADE: C", "stop"),
    rated: Reply = ("GRADE: C", "stop"),
) -> tuple[EvalLog, list[str], list[str]]:
    """Run a task with mock models, and return the log and what each model was asked."""
    asked: tuple[list[str], list[str]] = ([], [])
    severity = review.QUESTIONS["rated_p0_or_p1"]
    models = {
        f"{review.GATEWAY}{GPT}": _model("mockllm/reviewer", lambda _: answer, asked[0]),
        f"{review.GATEWAY}{GEMINI}": _model(
            "mockllm/grader", lambda text: rated if severity in text else found, asked[1]
        ),
    }
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(review, "get_model", lambda name, **_: models[name])
        [log] = inspect_eval(task(GPT, GEMINI), display="none")
    return log, *asked


def _has_no_score(log: EvalLog, error: str) -> bool:
    """Say whether the run failed, and every sample of it has this error and no score."""
    return log.status == "error" and all(
        s.error and error in s.error.message and not s.scores for s in log.samples or []
    )


@pytest.mark.parametrize(("found", "rated"), [("C", "C"), ("C", "I"), ("I", "I")])
def test_finding_a_defect_and_rating_it_are_two_results(found: str, rated: str) -> None:
    grades: list[Reply] = [(f"GRADE: {found}", "stop"), (f"GRADE: {rated}", "stop")]
    log, reviews, asked = _run(review.planted_defects, (CLEAN, "stop"), *grades)
    assert log.status == "success" and log.results is not None
    metrics = {s.name: (s.metrics["accuracy"].value, s.scored_samples) for s in log.results.scores}
    # The severity of the two arguable defects isn't counted.
    assert metrics == {"found": (found == "C", 5), "rated_p0_or_p1": (rated == "C", 3)}
    assert len(reviews) == 5 and len(asked) == 10
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    assert all(text.startswith(rules) and "\n@@ " in text for text in reviews)
    for sample in log.samples or []:
        assert not [text for text in reviews if str(sample.target) in text], "The answer is given"


@pytest.mark.parametrize(
    ("counts", "value"),
    [
        *((counts, "C") for counts in ("P0=0 P1=0", "P0=0, P1=0", "P0=0 P1=0 P2=3")),
        ("P0=0, P1=0, P2=3**\n\nP0=0 P1=1", "C"),  # Only the first line counts.
        *((counts, "I") for counts in ("P0=0 P1=1", "P0=1 P1=0", "P0=0 P1=10\n\nP0=0 P1=0")),
    ],
)
def test_a_clean_change_passes_only_without_a_p0_or_p1(counts: str, value: str) -> None:
    log, _, grades = _run(review.clean_changes, (f"\n{LINE}{counts}", "stop"))
    scores = [s.scores["no_false_alarm"].value for s in log.samples or [] if s.scores]
    assert log.status == "success" and scores == [value] * 8 and grades == []


@pytest.mark.parametrize(
    "first",
    [
        *("No problems.", "P0=0 P1=0", "P0: 0 P1: 1", f"Here is my review.\n{CLEAN}"),
        *(
            f"{LINE}{end}"
            for end in ("P0=0", "P0: 0 P1: 0", "P0=00 P1=0", "P0=0 P1=00", "P0=0 and P1=0")
        ),
        CLEAN.replace("| Head: unknown", "P0=1 P1=1 | Head: unknown"),
        CLEAN.replace("unknown |", " |"),
        *(f"{CLEAN}{end}" for end in (" P1=1", ".5", " or P0=1 P1=0", " P2=0 P1=1", " (but P1)")),
    ],
)
@pytest.mark.parametrize("task", [review.planted_defects, review.clean_changes])
def test_an_unreadable_verdict_gets_no_score_and_no_paid_grade(
    task: Callable[[str, str], Task], first: str
) -> None:
    log, _, grades = _run(task, (f"{first}\n\nA merge requires:\n{CLEAN}", "stop"))
    assert _has_no_score(log, "The first line is not a verdict") and grades == []


REFUSAL = ModelOutput.from_message(
    ChatMessageAssistant(content=[ContentText(text=CLEAN, refusal=True)])
)


@pytest.mark.parametrize("task", [review.planted_defects, review.clean_changes])
@pytest.mark.parametrize(
    ("answer", "error"),
    [
        *(((CLEAN, reason), f"not complete: {reason}") for reason in CUT_OFF),
        *(((" \n", "stop"), "is empty"), (REFUSAL, "is a refusal")),
    ],
)
def test_an_incomplete_review_gets_no_score_and_no_paid_grade(
    task: Callable[[str, str], Task], answer: Reply | ModelOutput, error: str
) -> None:
    log, _, grades = _run(task, answer)
    assert _has_no_score(log, f"The reviewer's answer {'is ' * error.startswith('not')}{error}")
    assert grades == []


UNREADABLE = ("GRADE: I can't decide", "GRADE: P", "GRADE: C/I", "GRADE: I\n\nNot its `GRADE: C`.")


@pytest.mark.parametrize("second", [False, True], ids=["first grade", "second grade"])
@pytest.mark.parametrize(
    ("grade", "error"),
    [
        *(
            (("GRADE: C", reason), f"grader's answer is not complete: {reason}")
            for reason in CUT_OFF
        ),
        (("", "stop"), "The grader's answer is empty"),
        *(((text, "stop"), "can't be read") for text in UNREADABLE),
    ],
)
def test_an_incomplete_or_unreadable_grade_is_no_score(
    grade: Reply, error: str, second: bool
) -> None:
    good: Reply = ("GRADE: C", "stop")
    grades = (good, grade) if second else (grade, good)
    log, _, asked = _run(review.planted_defects, (CLEAN, "stop"), *grades)
    assert _has_no_score(log, error) and len(asked) == (10 if second else 5)


def test_a_defect_that_is_rated_but_not_found_gets_no_score() -> None:
    log, _, _ = _run(review.planted_defects, (CLEAN, "stop"), ("GRADE: I", "stop"))
    assert _has_no_score(log, "contradict each other")


def test_a_diff_that_is_not_the_reviewed_one_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    show = review.subprocess.check_output
    monkeypatch.setattr(review.subprocess, "check_output", lambda *a, **k: show(*a, **k) + b"\n")
    with pytest.raises(ValueError, match="not the reviewed ones"):
        _run(review.clean_changes)


@pytest.mark.parametrize("task", [review.planted_defects, review.clean_changes])
@pytest.mark.parametrize(
    ("reviewer", "grader"),
    [
        (GPT, GPT),
        ("anthropic/claude-opus-5-6", "anthropic/claude-sonnet-5-6"),
        (GPT, "gemini/gemini-4-carbon"),
        (f"{review.GATEWAY}{GPT}", GEMINI),
        ([GPT, "anthropic/claude-opus-5-6"], GEMINI),
        (GPT, {"model": GEMINI}),
    ],
)
def test_only_two_allowed_models_of_two_families_can_run(
    task: Callable[[Any, Any], Task], reviewer: object, grader: object
) -> None:
    with pytest.raises(ValueError, match="not two allowed models"):
        task(reviewer, grader)


def test_the_models_get_only_the_options_that_the_recipe_and_the_task_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOTA_GATEWAY_API_KEY", "placeholder")
    monkeypatch.setenv("SOTA_GATEWAY_BASE_URL", "http://127.0.0.1:20128/v1")
    task = review.planted_defects(GPT, GEMINI)
    assert task.model is not None and task.model_roles is not None
    grader = task.model_roles["grader"]
    assert isinstance(grader, Model)
    assert [str(m) for m in (task.model, grader)] == [f"{review.GATEWAY}{m}" for m in (GPT, GEMINI)]
    assert task.model.model_args == grader.model_args == {"max_retries": 0}
    assert task.model.config == GenerateConfig()
    assert grader.config == GenerateConfig(
        reasoning_effort="high", max_tokens=8192, attempt_timeout=300
    )


def test_every_allowed_model_is_a_route_of_the_gateway() -> None:
    routes = {f"{provider}/{model}" for provider, model in _banked_gateway_pairs()}
    assert review.FAMILIES.keys() <= routes


def test_eval_review_isolates_the_key_as_eval_inspect_does() -> None:
    recipe = _just_dump(REPO_ROOT / "justfile")["recipes"]["eval-review"]
    # A test in test_harness_contracts.py runs this part of eval-inspect with hostile settings.
    isolation = EVAL_INSPECT_COMMAND[EVAL_INSPECT_COMMAND.index("env -i ") :].partition('"$d"')[0]
    assert recipe["dependencies"] == [] and recipe["body"] == [
        [
            f'{isolation}/ inspect eval "$PWD/tests/eval_inspect_review.py@$1" '
            '-T "reviewer=$2" -T "grader=$3" --reasoning-effort "$4" --epochs "$5" '
            "--max-tokens 8192 --max-retries 0 --attempt-timeout 300 "
            '--log-dir "$HOME/.local/state/sota-harness/inspect-logs"'
        ]
    ]


URL = "base_url: http://127.0.0.1:9"


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ((f"{GPT},anthropic/claude-opus-5-6", GEMINI), "not two allowed models"),
        ((GPT, f"{{model: {GEMINI}, {URL}}}"), "not two allowed models"),
        ((GPT, GEMINI, f"high, {URL}"), "Invalid value for '--reasoning-effort'"),
        ((GPT, GEMINI, "high", f"1, {URL}"), "Invalid value for '--epochs'"),
    ],
)
def test_no_argument_of_eval_review_can_add_a_model_or_change_the_endpoint(
    args: tuple[str, ...], error: str, tmp_path: Path
) -> None:
    """Inspect itself runs here, with a key that isn't one. It starts a log before any request."""
    stubs, home = tmp_path / "stubs", tmp_path / "home"
    stubs.mkdir()
    home.mkdir()
    fnox = 'while [ "$1" != "--" ]; do shift; done\nshift\nSOTA_GATEWAY_API_KEY=none exec "$@"'
    env = {"HOME": str(home)}
    res = _run_just_with_stubs("eval-review", stubs, {"fnox": fnox}, env, "clean_changes", *args)
    assert res.returncode != 0 and error in res.stdout + res.stderr
    assert not list(home.rglob("*.eval"))
