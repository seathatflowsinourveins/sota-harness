"""Pure-upstream Inspect AI eval verifying Frontier Triad routing through the banked gateway."""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import includes
from inspect_ai.solver import generate


@task
def banked_gateway_triad() -> Task:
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
        scorer=includes(),
    )
