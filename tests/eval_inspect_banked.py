"""Pure-upstream Inspect AI smoke eval for single-route (gemini-4-hydrogen) gateway forwarding."""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import pattern
from inspect_ai.solver import generate


@task
def banked_gateway_hydrogen_smoke() -> Task:
    return Task(
        dataset=[
            Sample(
                input=(
                    "Repeat this line exactly and add nothing: "
                    "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"
                ),
                target="claude-opus-5-6 gpt-6.3-astra gemini-4-neon",
            )
        ],
        solver=generate(),
        scorer=pattern(
            r"^\s*(claude-opus-5-6 gpt-6\.3-astra gemini-4-neon)\s*$",
            ignore_case=False,
        ),
    )
