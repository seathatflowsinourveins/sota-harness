"""Offline tests of the review eval in `eval_inspect_review.py` and of its recipe."""

from __future__ import annotations

import os
import re
import subprocess
from typing import Any

import pytest

from test_harness_contracts import (
    EVAL_INSPECT_COMMAND,
    REPO_ROOT,
    _banked_gateway_pairs,
    _just_dump,
    refused_connections,  # noqa: F401 (the test below uses it)
)


def test_the_model_gets_the_rules_and_the_diff_but_not_the_known_defect(
    refused_connections: list[object],  # noqa: F811
) -> None:
    from inspect_ai import eval as inspect_eval
    from inspect_ai.model import ModelOutput, ModelUsage, get_model

    import eval_inspect_review as review

    asked = []

    def respond(messages: list[Any], *_: object) -> ModelOutput:
        asked.append("\n".join(message.text for message in messages))
        # The first answer also calls a tool, which must not lead to a second request.
        call = ModelOutput.for_tool_call("mockllm/reviewer", "bash", {}, content="My review")
        text = ModelOutput.from_content("mockllm/reviewer", "My review")
        answer = call if len(asked) == 1 else text
        # Without usage, mockllm counts tokens with tiktoken, which downloads its encoding file.
        answer.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
        return answer

    logs = inspect_eval(
        [review.planted_defects(), review.clean_changes()],
        model=get_model("mockllm/reviewer", custom_outputs=respond),
        display="none",
    )
    samples = [sample for log in logs for sample in log.samples or []]
    assert [log.status for log in logs] == ["success"] * 2
    assert len(samples) == len(asked) == 13 and refused_connections == []
    rules = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    # Built here again, without the user's Git settings, so that no part of a prompt can be wrong.
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for sample in samples:
        paths = sample.messages[1].text.partition("these files: ")[2].partition(". You have")[0]
        show = ["git", "-C", str(REPO_ROOT), "show", "--format=", "--full-index", str(sample.id)]
        diff = subprocess.check_output([*show, "--", *paths.split(", ")], env=env, text=True)
        files = re.findall(r"^diff --git a/(.+) b/", diff, re.MULTILINE)
        assert sorted(paths.split(", ")) == sorted(files), "The prompt names other files"
        assert f"{rules}\n{review.PROMPT.format(paths=paths, diff=diff)}" in asked, "Another prompt"
        assert sample.target and sample.output.completion == "My review"
        assert not [text for text in asked if str(sample.target) in text], "The answer is given"


def test_a_diff_that_is_not_the_reviewed_one_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    import eval_inspect_review as review

    show = review.subprocess.check_output
    monkeypatch.setattr(review.subprocess, "check_output", lambda *a, **k: show(*a, **k) + b"\n")
    for task in (review.planted_defects, review.clean_changes):
        with pytest.raises(ValueError, match="not the reviewed ones"):
            task()


def test_eval_review_has_one_model_and_isolates_the_key_as_eval_inspect_does() -> None:
    recipe = _just_dump(REPO_ROOT / "justfile")["recipes"]["eval-review"]
    # A test in test_harness_contracts.py runs this part of eval-inspect with hostile settings.
    isolation = EVAL_INSPECT_COMMAND[EVAL_INSPECT_COMMAND.index("env -i ") :].partition('"$d"')[0]
    assert ("openai", "gpt-6.3-astra") in _banked_gateway_pairs()
    assert recipe["dependencies"] == recipe["parameters"] == []
    assert recipe["body"] == [
        [
            f'{isolation}/ inspect eval "$PWD/tests/eval_inspect_review.py@planted_defects" '
            '"$PWD/tests/eval_inspect_review.py@clean_changes" '
            "--model openai-api/sota-gateway/openai/gpt-6.3-astra "
            "--model-base-url http://127.0.0.1:20128/v1 --reasoning-effort high "
            "--max-tokens 8192 --max-retries 0 -M max_retries=0 --attempt-timeout 300 "
            '--log-dir "$HOME/.local/state/sota-harness/inspect-logs"'
        ]
    ]
