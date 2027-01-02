"""Offline tests of the review evals in `eval_inspect_review.py` and of their recipe."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner
from inspect_ai import Task
from inspect_ai import eval as inspect_eval
from inspect_ai._cli import score as score_cli
from inspect_ai.log import EvalLog, read_eval_log, write_eval_log
from inspect_ai.model import (
    ChatMessageAssistant,
    ContentText,
    GenerateConfig,
    ModelCost,
    ModelInfo,
    ModelOutput,
    ModelUsage,
    StopReason,
    get_model,
    get_model_info,
    set_model_info,
)
from inspect_ai.model._model_info import clear_model_info_cache

import eval_inspect_review as review
from test_harness_contracts import (
    EVAL_INSPECT_COMMAND,
    HOSTILE_EVAL_ENV,
    REPO_ROOT,
    SHELL_OWN_NAMES,
    _banked_gateway_pairs,
    _just_dump,
    _real_just,
    _run_just_with_stubs,
    refused_connections,  # noqa: F401 (the fixture below uses it)
)

DEFECTS = {"7898592", "c2ec30a", "675d83d", "77fc2fb", "88f6937"}
REVERSED = {"587bc62", "662e478", "cc7d4ad", "f11c3e9"}
CLEAN = {"cea7c96", "38ffd85", "6e7989e", "fac3e9b", "1ae8964", "3e3e27f", "7f9c51e", "93cd134"}
SAMPLES: dict[Any, set[str]] = {
    review.planted_defects: DEFECTS,
    review.reversed_repairs: REVERSED,
    review.clean_changes: CLEAN,
}
NO_FINDING = "Reviewer: unknown | Author: unknown | Head: unknown | P0=0 P1=0"
REPAIR = "662e478aa048379a66a04592b7e7e9e445055804"
Reply = tuple[str, StopReason]
Reviewer = Callable[[str], Reply]


@pytest.fixture(scope="module", autouse=True)
def _find_just_first() -> None:
    """A mise shim of `just` needs the real HOME, which the next fixture replaces."""
    _real_just()


@pytest.fixture(autouse=True)
def offline(refused_connections: list[object]) -> Iterator[None]:  # noqa: F811
    yield
    assert refused_connections == []


def _model(name: str, reply: Reviewer, asked: list[list[Any]]) -> Any:
    def respond(messages: list[Any], *_: object) -> ModelOutput:
        asked.append(messages)
        text, stop_reason = reply(messages[-1].text)
        output = ModelOutput.from_content(name, text, stop_reason=stop_reason)
        # Without usage, mockllm counts tokens with tiktoken, which downloads its encoding file.
        output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return output

    return get_model(name, memoize=False, custom_outputs=respond)


def _run(
    task: Callable[[], Task], reviewer: Reviewer, grade: Reviewer = lambda _: ("GRADE: C", "stop")
) -> tuple[EvalLog, list[list[Any]], list[list[Any]]]:
    """Run a task with a reviewer and a grader of two families, and return what each was asked."""
    asked: tuple[list[list[Any]], list[list[Any]]] = ([], [])
    model = _model("mockllm/openai/gpt-6.3-astra", reviewer, asked[0])
    grader = _model("mockllm/gemini/gemini-4-neon", grade, asked[1])
    [log] = inspect_eval(task, model=model, model_roles={"grader": grader}, display="none")
    return log, *asked


def _values(log: EvalLog) -> dict[str, object]:
    """Return the score of each sample that has one."""
    return {
        str(s.id): score.value for s in log.samples or [] for score in (s.scores or {}).values()
    }


def _counted(names: set[str], found: str, rated: str) -> dict[str, Any]:
    """Return the two results of each defect. The severity of an arguable one has no value."""
    return {
        name: {"found": found, "rated_p0_or_p1": None if name in review.ARGUABLE else rated}
        for name in names
    }


def _defect_values(log: EvalLog) -> dict[str, Any]:
    """Return the two results of each defect, with None for NaN, which doesn't equal itself."""
    return {
        name: {key: None if part != part else part for key, part in value.items()}
        for name, value in _values(log).items()
        if isinstance(value, dict)
    }


def _metrics(log: EvalLog) -> dict[str, tuple[float, int, int]]:
    """Return the accuracy of each result, and how many samples it counts and leaves out."""
    assert log.results is not None
    return {
        score.name: (
            float(score.metrics["accuracy"].value),
            score.scored_samples or 0,
            score.unscored_samples or 0,
        )
        for score in log.results.scores
    }


def _errors(log: EvalLog) -> dict[str, str]:
    return {str(s.id): s.error.message for s in log.samples or [] if s.error}


def _grade(found: str, rated: str) -> Reviewer:
    """Answer the two questions of the grader differently."""
    return lambda prompt: (f"GRADE: {rated if review.SEVERITY in prompt else found}", "stop")


@pytest.mark.parametrize(("found", "rated"), [("C", "C"), ("C", "I"), ("I", "I")])
@pytest.mark.parametrize("task", [review.planted_defects, review.reversed_repairs])
def test_finding_a_defect_and_rating_it_are_two_results(
    task: Callable[[], Task], found: str, rated: str
) -> None:
    log, reviews, grades = _run(task, lambda _: ("A review", "stop"), _grade(found, rated))
    names = SAMPLES[task]
    assert log.status == "success" and _defect_values(log) == _counted(names, found, rated)
    arguable = len(names & review.ARGUABLE.keys())
    assert _metrics(log) == {
        "found": (found == "C", len(names), 0),
        "rated_p0_or_p1": (rated == "C", len(names) - arguable, arguable),
    }
    assert len(reviews) == len(names) and len(grades) == 2 * len(names)
    for prompt in (messages[-1].text for messages in grades):
        assert (review.FOUND in prompt) != (review.SEVERITY in prompt)
    for sample in log.samples or []:
        [score] = (sample.scores or {}).values()
        assert score.metadata is not None and score.metadata["rated_p0_or_p1"] == rated
        assert score.explanation == f"Found: GRADE: {found}\n\nRated P0 or P1: GRADE: {rated}"


def test_a_defect_that_is_rated_but_not_found_is_an_error_of_the_grader() -> None:
    log, _, _ = _run(review.planted_defects, lambda _: ("A review", "stop"), _grade("I", "C"))
    assert log.status == "error" and _values(log) == {} and _errors(log).keys() == DEFECTS
    assert all("The grader says" in error for error in _errors(log).values())


def test_every_defect_names_the_rule_that_makes_it_a_p1() -> None:
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    [p1] = re.findall(r"^- \*\*`P1`:\*\*.*?(?=^- \*\*`P2`)", rules, re.MULTILINE | re.DOTALL)
    assert review.P1_RULES.keys() == DEFECTS | REVERSED
    assert all(f"  - {rule}" in p1 for rule in review.P1_RULES.values())
    assert review.ARGUABLE.keys() <= review.P1_RULES.keys()


def test_the_reviewer_sees_the_rules_and_the_diff_and_nothing_that_gives_the_answer_away() -> None:
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    for task, names in SAMPLES.items():
        log, reviews, _ = _run(task, lambda _: (NO_FINDING, "stop"))
        samples = {str(sample.id): sample for sample in log.samples or []}
        assert samples.keys() == names
        prompts = {messages[1].text for messages in reviews}
        assert len(prompts) == len(reviews) == len(names), "Ask about each sample exactly once"
        for messages in reviews:
            assert [message.role for message in messages] == ["system", "user"]
            assert messages[0].text == rules
            headers = re.findall(r"^diff --git .*", messages[1].text, re.MULTILINE)
            # A reversed diff with b/ before a/ would tell the model what it is.
            assert headers and all(re.fullmatch(r"diff --git a/(.+) b/\1", h) for h in headers)
        for name, sample in samples.items():
            show = ["git", "-C", str(REPO_ROOT), "show", "-s", "--format=%H%n%s", name]
            commit, subject = subprocess.check_output(show, text=True).splitlines()
            [_, user] = sample.input
            assert not isinstance(user, str) and user.text in prompts
            hidden = [commit, name, subject, review.SEVERITY, review.FOUND]
            hidden += [text for text in str(sample.target).split(". ") if text != "0"]
            assert not [text for text in hidden if text in user.text], name


@pytest.mark.parametrize(
    ("answer", "value"),
    [
        (NO_FINDING, "C"),
        ("P0=0 P1=1\n\nP1 a.toml:1: a false alarm", "I"),
        ("P0=1 P1=0", "I"),
        ("P0=0 P1=10", "I"),
        (f"**{NO_FINDING} P2=3**\n\nThe rules ask for P0=<n> P1=<n>.\n\n{NO_FINDING}", "C"),
        ("P0=0 P1=10\n\nP0=0 P1=10", "I"),
        # A real review by claude-opus-5-6 of cea7c96 on 2027-01-02.
        (f"{NO_FINDING}\n\n**No findings (P0=0, P1=0, P2=0).**", "C"),
        (f"{NO_FINDING}\n\nSo P0=0 and P1=0.", "C"),
        ("P0=0 P1=1\n\nResult (P0=0, P1=1, P2=0)", "I"),
        *((f"{zeros}\n\nNo findings.", "C") for zeros in ("P0=0, P1=0", "**P0=0** **P1=0**")),
    ],
)
def test_a_clean_change_passes_only_without_a_p0_or_p1(answer: str, value: str) -> None:
    log, _, grades = _run(review.clean_changes, lambda _: (answer, "stop"))
    assert log.status == "success" and _values(log) == dict.fromkeys(CLEAN, value)
    assert _metrics(log) == {"no_false_alarm": (value == "C", len(CLEAN), 0)}
    assert not grades


CUT_OFF: tuple[StopReason, ...] = ("max_tokens", "model_length", "content_filter", "unknown")


@pytest.mark.parametrize(
    ("task", "marker", "answer", "reason"),
    [
        *(
            (task, marker, (NO_FINDING, reason), f"The reviewer's answer is not complete: {reason}")
            for task, marker in (
                (review.planted_defects, "b/configs/systemd/"),
                (review.clean_changes, "b/mise.toml"),
            )
            for reason in CUT_OFF
        ),
        (
            review.planted_defects,
            "b/configs/systemd/",
            (" \n", "stop"),
            "No readable result: no_response",
        ),
        (review.clean_changes, "b/mise.toml", ("", "stop"), "No readable result: no_response"),
        *(
            (review.clean_changes, "b/mise.toml", (text, "stop"), "No readable result: invalid_")
            for text in (
                *("No problems.", "P0=0", "P0=0, P2=0", "P0=<n> P1=<n>"),
                # Which of two different verdicts counts is not for a pattern to decide.
                "P0=0 P1=0\n\nP1 a.toml:1: bad\n\nCorrected: P0=0 P1=1",
                "P0=0 P1=1\n\nCorrected: P0=0 P1=10",
                "P0=0 P1=0\n\nFindings (P0=0, P1=1, P2=0)",
                "P0=0 P1=0\n\nFindings (P0=1, P1=0, P2=0)",
                "P0=0, P1=1\n\nP0=0 P1=0",
            )
        ),
    ],
)
def test_an_answer_that_is_cut_off_or_unreadable_fails_the_run_and_gets_no_score(
    task: Callable[[], Task], marker: str, answer: Reply, reason: str
) -> None:
    """Every other sample still gets its score, so a paid run isn't lost."""
    good = (NO_FINDING, "stop")
    log, reviews, grades = _run(task, lambda prompt: answer if marker in prompt else good)
    [(name, error)] = _errors(log).items()
    assert reason in error
    assert log.status == "error", "The run must not look like a success"
    names = SAMPLES[task]
    if task is review.clean_changes:
        assert _values(log) == dict.fromkeys(names - {name}, "C")
    else:
        assert _defect_values(log) == _counted(names - {name}, "C", "C")
    assert len(reviews) == len(names)
    assert log.results is not None
    assert log.results.total_samples - log.results.completed_samples == 1
    if answer[1] != "stop":
        assert len(grades) <= 2 * (len(names) - 1), "No grade is paid for an incomplete review"


@pytest.mark.parametrize("grade", ["", "I can't decide.", "GRADE: X", "GRADE: P", "GRADE:"])
def test_an_unreadable_grade_fails_the_run_and_gets_no_score(grade: str) -> None:
    log, _, _ = _run(
        review.planted_defects, lambda _: (NO_FINDING, "stop"), lambda _: (grade, "stop")
    )
    assert log.status == "error" and _values(log) == {}
    assert _errors(log) == dict.fromkeys(DEFECTS, "ValueError('No readable result: grader_failed')")


@pytest.mark.parametrize("stop_reason", CUT_OFF)
@pytest.mark.parametrize("grade", ["", "GRADE: C", "GRADE: I", "I'd answer GRADE: C if"])
@pytest.mark.parametrize("second", [False, True], ids=["first grade", "second grade"])
def test_a_grade_from_a_cut_off_answer_does_not_count(
    grade: str, stop_reason: StopReason, second: bool
) -> None:
    """The error names the grader. A review that ended normally must not look cut off."""
    log, _, grades = _run(
        review.planted_defects,
        lambda _: ("A review", "stop"),
        lambda prompt: (
            (grade, stop_reason) if (review.SEVERITY in prompt) == second else ("GRADE: C", "stop")
        ),
    )
    assert log.status == "error" and _values(log) == {}
    assert len(grades) == (1 + second) * len(DEFECTS)
    error = f'ValueError("The grader\'s answer is not complete: {stop_reason}")'
    assert _errors(log) == dict.fromkeys(DEFECTS, error)


@pytest.mark.parametrize("task", SAMPLES)
def test_a_refusal_is_not_a_review(task: Callable[[], Task]) -> None:
    def respond(*_: object) -> ModelOutput:
        refusal = ContentText(text=NO_FINDING, refusal=True)
        output = ModelOutput.from_message(ChatMessageAssistant(content=[refusal]))
        output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return output

    model = get_model("mockllm/openai/gpt-6.3-astra", memoize=False, custom_outputs=respond)
    grades: list[list[Any]] = []
    grader = _model("mockllm/gemini/gemini-4-neon", lambda _: ("GRADE: C", "stop"), grades)
    [log] = inspect_eval(task, model=model, model_roles={"grader": grader}, display="none")
    assert log.status == "error" and _values(log) == {} and grades == []
    assert all("The reviewer's answer is a refusal" in error for error in _errors(log).values())


def test_repeats_do_not_make_the_interval_narrower() -> None:
    """Inspect averages the repeats of a sample first, so they don't look like more samples."""
    intervals = []
    for epochs in (1, 5):
        model = _model("mockllm/openai/gpt-6.3-astra", lambda _: (NO_FINDING, "stop"), [])
        [log] = inspect_eval(review.clean_changes, model=model, epochs=epochs, display="none")
        assert log.results is not None and len(log.samples or []) == epochs * len(CLEAN)
        [score] = log.results.scores
        intervals.append({name: metric.value for name, metric in score.metrics.items()})
    assert intervals[0] == intervals[1]


@pytest.mark.parametrize(
    ("reviewer", "grader"),
    [
        ("mockllm/openai/gpt-6.3-astra", "mockllm/google/gemini-4-neon"),
        ("mockllm/openai/gpt-6.3-astra", "mockllm/opanai/gpt-6.3-astra"),
        ("mockllm/openai/gpt-6.3-astra", "mockllm/gemini/gemini-4-carbon"),
        ("mockllm/openai/gpt-9", "mockllm/gemini/gemini-4-neon"),
    ],
)
def test_a_model_without_a_price_is_refused_before_the_first_call(
    reviewer: str, grader: str
) -> None:
    asked: list[list[Any]] = []
    model = _model(reviewer, lambda _: (NO_FINDING, "stop"), asked)
    with pytest.raises(ValueError, match="No price for"):
        roles = {"grader": grader}
        inspect_eval(review.planted_defects, model=model, model_roles=roles, display="none")
    assert asked == []


@pytest.mark.parametrize(
    "graders",
    [
        None,
        "mockllm/openai/gpt-6.3-astra",
        ["mockllm/gemini/gemini-4-neon", "mockllm/openai/gpt-6.3-astra"],
    ],
    ids=["no grader", "same family", "one of two from the same family"],
)
def test_a_grader_of_another_family_is_required_before_the_first_call(graders: Any) -> None:
    asked: list[list[Any]] = []
    model = _model("mockllm/openai/gpt-6.3-astra", lambda _: (NO_FINDING, "stop"), asked)
    roles = {"grader": graders} if graders else None
    with pytest.raises(ValueError, match="a model of another family than the reviewer"):
        inspect_eval(review.planted_defects, model=model, model_roles=roles, display="none")
    assert asked == []


@pytest.mark.parametrize("task", SAMPLES)
def test_a_review_over_the_cost_limit_gets_no_grade_and_no_score(task: Callable[[], Task]) -> None:
    def respond(*_: object) -> ModelOutput:
        output = ModelOutput.from_content(name, NO_FINDING)
        output.usage = ModelUsage(input_tokens=0, output_tokens=100, total_tokens=100)
        return output

    name = "mockllm/openai/gpt-6.3-astra"
    price = ModelCost(input=0, output=10_000, input_cache_write=0, input_cache_read=0)
    set_model_info(name, ModelInfo(cost=price))  # So a review costs one dollar.
    grades: list[list[Any]] = []
    roles = {
        "grader": _model("mockllm/gemini/gemini-4-neon", lambda _: ("GRADE: C", "stop"), grades)
    }
    model = get_model(name, memoize=False, custom_outputs=respond)
    [log] = inspect_eval(task, model=model, model_roles=roles, cost_limit=0.5, display="none")
    assert log.status == "error" and _values(log) == {} and grades == []
    errors = _errors(log).values()
    assert len(errors) == len(SAMPLES[task])
    assert all("The review has no output" in error for error in errors)


# A small clean sample. Each case below changes one part of it.
COMMIT = "6e7989eee82d245905da2e89a647ca6db406caa2"
PATHS = [".gitleaks.toml"]
SHA256 = "d70f9eb4019085b9dcb69e6e78b205c47b3b90fe8ab3c7dfe3c2c2852b49a065"


@pytest.mark.parametrize(
    ("change", "error", "message"),
    [
        ({"paths": ["gitleaks.toml"]}, ValueError, "is empty"),
        ({"paths": ["tests/../README.md"]}, ValueError, "is empty"),
        ({"commit": f"{COMMIT}^"}, ValueError, "is empty"),
        ({"commit": "HEAD:REVIEW.md"}, ValueError, "is not the reviewed one"),
        ({"commit": "0" * 40}, subprocess.CalledProcessError, "non-zero exit status 128"),
        ({"commit": "48213a5"}, ValueError, "is not the reviewed one"),
        ({"paths": [".gitleaks.toml", "tests"], "commit": "48213a5"}, ValueError, "is not the"),
        ({"sha256": "0" * 64}, ValueError, "is not the reviewed one"),
    ],
)
def test_an_empty_or_wrong_diff_is_refused(
    change: dict[str, Any], error: type[Exception], message: str
) -> None:
    sample: dict[str, Any] = {"commit": COMMIT, "paths": PATHS, "sha256": SHA256}
    assert review._diff(**sample).startswith("diff --git a/.gitleaks.toml b/.gitleaks.toml\n")
    with pytest.raises(error, match=message):
        review._diff(**{**sample, **change})


def test_a_reversed_repair_looks_like_an_ordinary_change() -> None:
    sha256 = "a28e840cf2770d30e2d91b24cf1927a155663d657b7341f14f1005260e2c555c"
    path = ".pre-commit-config.yaml"
    diff = review._diff(REPAIR, [path], sha256, *review.REVERSED)
    header = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}"]
    lines = diff.splitlines()
    assert [lines[0], *lines[2:4]] == header
    flag = "--ignore-gitleaks-allow"
    [with_flag] = [line for line in lines if flag in line]
    assert with_flag.startswith("-"), "The repair added the flag, so the reversed one removes it"


def test_git_settings_of_the_user_do_not_change_a_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = "[diff]\nnoprefix = true\ncontext = 0\nexternal = false\n[color]\nui = always\n"
    (tmp_path / ".gitconfig").write_text(settings, encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_DIR", str(tmp_path))
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "false")
    assert review._diff(COMMIT, PATHS, SHA256)


@pytest.mark.parametrize("task", SAMPLES)
@pytest.mark.parametrize("rules", [None, "", " \n"], ids=["missing", "empty", "blank"])
def test_missing_rules_stop_a_task_before_the_first_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, task: Callable[[], Task], rules: str | None
) -> None:
    if rules is not None:
        (tmp_path / "REVIEW.md").write_text(rules, encoding="utf-8")
    monkeypatch.setattr(review, "REPO_ROOT", tmp_path)
    asked: list[list[Any]] = []
    with pytest.raises((FileNotFoundError, ValueError), match="REVIEW.md"):
        _run(task, lambda prompt: asked.append([prompt]) or (NO_FINDING, "stop"))
    assert asked == []


@pytest.mark.parametrize("task", SAMPLES)
def test_every_reviewer_has_a_route_and_a_price(task: Callable[[], Task]) -> None:
    routes = {f"{provider}/{model}" for provider, model in _banked_gateway_pairs()}
    assert review.PRICES.keys() <= routes
    clear_model_info_cache()  # Another test may have run the task in this process.
    _run(task, lambda _: (NO_FINDING, "stop"))
    for name, cost in review.PRICES.items():
        info = get_model_info(f"openai-api/sota-gateway/{name}")
        assert info is not None and info.cost == cost
        assert cost.input_cache_read < cost.input <= cost.input_cache_write < cost.output


@pytest.mark.parametrize("task", SAMPLES)
def test_a_tool_call_is_not_answered_with_another_paid_call(task: Callable[[], Task]) -> None:
    asked: list[object] = []

    def respond(messages: object, *_: object) -> ModelOutput:
        asked.append(messages)
        output = ModelOutput.for_tool_call("mockllm/openai/gpt-6.3-astra", "bash", {})
        output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return output if len(asked) <= len(SAMPLES[task]) else pytest.fail("Asked again")

    model = get_model("mockllm/openai/gpt-6.3-astra", memoize=False, custom_outputs=respond)
    grader = _model("mockllm/gemini/gemini-4-neon", lambda _: ("GRADE: C", "stop"), [])
    [log] = inspect_eval(task, model=model, model_roles={"grader": grader}, display="none")
    assert len(asked) == len(SAMPLES[task])
    assert log.status == "error" and _values(log) == {}


def test_no_review_can_cost_as_much_as_the_cost_limit() -> None:
    """So the limit stops only a run whose token limit doesn't work."""
    recipe = (REPO_ROOT / "justfile").read_text(encoding="utf-8")
    [limit] = re.findall(r"--cost-limit (\S+)", recipe)
    sizes = []
    for task in SAMPLES:
        _, reviews, _ = _run(task, lambda _: (NO_FINDING, "stop"))
        sizes += [sum(len(message.text) for message in messages) for messages in reviews]
    # No review of 2027-01-02 had fewer than 2.5 characters per token, so 2 is on the safe side.
    dearest = max(sizes) / 2 * 10e-6 + 8192 * 40e-6  # The prices of GPT, with a cache write.
    assert dearest < float(limit) < 1.25 * dearest  # REVIEW.md can still grow.


@pytest.mark.parametrize(
    ("more", "effort", "epochs"), [((), "high", "1"), (("medium", "5"), "medium", "5")]
)
def test_eval_review_isolates_the_key_as_eval_inspect_does(
    tmp_path: Path, more: tuple[str, ...], effort: str, epochs: str
) -> None:
    recipe = _just_dump(REPO_ROOT / "justfile")["recipes"]["eval-review"]
    [[command]] = recipe["body"]
    assert recipe["dependencies"] == []
    # A test in test_harness_contracts.py runs this part of eval-inspect with hostile settings.
    isolation = EVAL_INSPECT_COMMAND[EVAL_INSPECT_COMMAND.index("env -i ") :].partition('"$d"')[0]
    assert command.startswith(f"{isolation}/ inspect eval "), "Inspect must look for .env only in /"

    marker, home, tmp = "SYNTHETIC_KEY_MARKER", tmp_path / "home", tmp_path / "tmp"
    stub_dir, got = tmp_path / "stubs", tmp_path / "got"
    for folder in (home, tmp, stub_dir, got):
        folder.mkdir()
    names = f"/usr/bin/env | cut -d= -f1 > {shlex.quote(str(got))}"
    stubs = {
        "fnox": f'{names}/fnox\nwhile [ "$1" != "--" ]; do shift || exit 2; done\n'
        f'shift\nSOTA_GATEWAY_API_KEY={marker} exec "$@"',
        "uv": f"{names}/uv\nprintf '%s\\0' \"$@\" > {shlex.quote(str(got / 'args'))}",
    }
    hostile = {
        **HOSTILE_EVAL_ENV,
        **{"SOTA_GATEWAY_API_KEY": "inherited", "INSPECT_LOG_DIR": "inherited"},
        **{"HOME": str(home), "TMPDIR": str(tmp), "SHELLOPTS": "xtrace"},
    }
    chosen = ("planted_defects", "openai/gpt-6.3-astra", "gemini/gemini-4-neon", *more)
    res = _run_just_with_stubs("eval-review", stub_dir, stubs, hostile, *chosen)
    assert res.returncode == 0, res.stderr
    assert "+ env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    assert marker not in res.stdout + res.stderr and "inherited" not in res.stdout + res.stderr

    passed = {"PATH", "HOME", "TMPDIR", "SOTA_GATEWAY_BASE_URL", "NO_PROXY", "no_proxy"}
    passed |= {"PYTHON_DOTENV_DISABLED"}
    for name, expected in (("fnox", passed), ("uv", passed | {"SOTA_GATEWAY_API_KEY"})):
        found = set((got / name).read_text(encoding="utf-8").split())
        assert found - SHELL_OWN_NAMES - {"__CF_USER_TEXT_ENCODING"} == expected

    args = (got / "args").read_text(encoding="utf-8").split("\0")[:-1]
    options = args[args.index("eval") + 1 :]
    assert marker not in args
    file, _, task = options[0].partition("@")
    assert Path(file).samefile(review.__file__) and task == "planted_defects"
    given = dict(zip(options[1::2], options[2::2], strict=True))
    spec = yaml.safe_load(given.pop("--model-spec"))
    role, _, config = given.pop("--model-role").partition("=")
    grader = yaml.safe_load(config)
    assert spec == {
        "model": "openai-api/sota-gateway/openai/gpt-6.3-astra",
        "base_url": "http://127.0.0.1:20128/v1",
        "reasoning_effort": effort,
        "model_args": {"max_retries": 0},
    }
    # Inspect gives a role no token limit and no time limit per attempt from the command line.
    assert role == "grader" and grader == {
        "model": "openai-api/sota-gateway/gemini/gemini-4-neon",
        "reasoning_effort": "high",
        "max_tokens": 8192,
        "attempt_timeout": 300,
        "max_retries": 0,
        "model_args": {"max_retries": 0},
    }
    for fields in (spec, grader):
        known = set(GenerateConfig.model_fields) | {"model", "base_url", "model_args"}
        assert fields.keys() <= known, json.dumps(fields)
    log_dir = Path(given.pop("--log-dir"))
    assert log_dir == home / ".local/state/sota-harness/inspect-logs"
    assert not log_dir.is_relative_to(REPO_ROOT) and not log_dir.is_relative_to(tmp)
    assert given == {
        "--epochs": epochs,
        "--max-tokens": "8192",
        "--max-retries": "0",
        "--attempt-timeout": "300",
        "--timeout": "300",
        "--cost-limit": "0.50",
    }
    assert os.listdir(tmp) == []


def test_eval_review_score_uses_the_same_isolation_and_the_same_grader() -> None:
    recipes = _just_dump(REPO_ROOT / "justfile")["recipes"]
    [[review_command]] = recipes["eval-review"]["body"]
    [[command]] = recipes["eval-review-score"]["body"]
    isolation, _, rest = review_command.partition("inspect eval ")
    [grader] = re.findall(r'--model-role "[^"]+"', rest)
    # Inspect makes the log folder even if it doesn't use it. It can't make its default, `./logs`,
    # in `/`.
    [log_dir] = re.findall(r'--log-dir "[^"]+"', rest)
    assert command == (
        f'{isolation}inspect score "$1" --scorer "$PWD/tests/eval_inspect_review.py@$2" '
        f'{grader} --action overwrite {log_dir} --output-file "$4"'
    )
    assert recipes["eval-review-score"]["attributes"] == ["positional-arguments"]
    names = [parameter["name"] for parameter in recipes["eval-review-score"]["parameters"]]
    assert names == ["log", "scorer", "grader", "output"], "`$3` is the grader in both recipes"


def _score_again(log: EvalLog, scorer: str, grader: Any, folder: Path) -> EvalLog:
    """Do what `just eval-review-score` does, with the command's own functions."""
    old, new = folder / "old.eval", folder / "new.eval"
    write_eval_log(log, str(old))
    before = old.read_bytes()
    with pytest.MonkeyPatch.context() as patch:
        # The command takes only the name of a model, so it can't get the answers of a mock model.
        patch.setattr(score_cli, "parse_model_role_cli_args", lambda _: {"grader": grader})
        command = [str(old), "--scorer", f"{review.__file__}@{scorer}", "--model-role", "grader=x"]
        command += ["--action", "overwrite", "--output-file", str(new)]
        result = CliRunner().invoke(score_cli.score_command, command)
    assert old.read_bytes() == before, "The old log must stay as it is"
    if result.exception:
        assert not new.exists()
        raise result.exception
    return read_eval_log(str(new))


def _asked_again() -> tuple[Any, list[list[Any]]]:
    asked: list[list[Any]] = []
    return _model("mockllm/anthropic/claude-opus-5-6", _grade("C", "I"), asked), asked


def test_an_old_log_gets_both_results_without_a_new_review(tmp_path: Path) -> None:
    log, _, _ = _run(review.planted_defects, lambda _: ("A review", "stop"), _grade("I", "I"))
    grader, asked = _asked_again()
    again = _score_again(log, "known_defect", grader, tmp_path)
    assert _defect_values(again) == _counted(DEFECTS, "C", "I")
    arguable = len(DEFECTS & review.ARGUABLE.keys())
    assert _metrics(again) == {
        "found": (1, len(DEFECTS), 0),
        "rated_p0_or_p1": (0, len(DEFECTS) - arguable, arguable),
    }
    prompts = [messages[-1].text for messages in asked]
    assert len(prompts) == 2 * len(DEFECTS), "Only the grader may be asked again"
    assert sorted(prompt.count(review.SEVERITY) for prompt in prompts) == [0] * 5 + [1] * 5


def test_an_old_log_of_clean_changes_is_read_again_without_any_call(tmp_path: Path) -> None:
    log, _, _ = _run(review.clean_changes, lambda _: (NO_FINDING, "stop"))
    [first, *_] = log.samples or []
    first.scores = None  # As in the log whose summary the old pattern refused.
    grader, asked = _asked_again()
    again = _score_again(log, "no_false_alarm", grader, tmp_path)
    assert _metrics(again) == {"no_false_alarm": (1, len(CLEAN), 0)} and asked == []


def test_a_log_with_a_cut_off_review_is_not_scored_again(tmp_path: Path) -> None:
    log, _, _ = _run(
        review.planted_defects,
        lambda prompt: ("A rev", "max_tokens" if "b/configs/systemd/" in prompt else "stop"),
    )
    with pytest.raises(BaseException) as error:
        _score_again(log, "known_defect", _asked_again()[0], tmp_path)
    assert "The reviewer's answer is not complete: max_tokens" in repr(error.value)


def test_an_old_log_is_not_graded_by_the_family_of_the_reviewer(tmp_path: Path) -> None:
    log, _, _ = _run(review.planted_defects, lambda _: ("A review", "stop"))
    asked: list[list[Any]] = []
    grader = _model("mockllm/openai/gpt-6.3-astra", _grade("C", "C"), asked)
    with pytest.raises(BaseException) as error:
        _score_again(log, "known_defect", grader, tmp_path)
    assert "a model of another family than the reviewer" in repr(error.value) and asked == []
