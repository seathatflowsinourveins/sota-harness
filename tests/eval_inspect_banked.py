"""Live Inspect smoke eval through the loopback banked gateway (see ADR-0008)."""

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.scorer import pattern
from inspect_ai.solver import generate

EXPECTED = "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"


@task
def banked_gateway_hydrogen_smoke() -> Task:
    """Pass only if the model returns the expected line exactly, with nothing around it."""
    return Task(
        dataset=MemoryDataset(
            [
                Sample(
                    id="frontier-triad-line",
                    input=f"Repeat this line exactly and add nothing: {EXPECTED}",
                    target=EXPECTED,
                )
            ]
        ),
        solver=generate(),
        scorer=pattern(r"\A(claude-opus-5-6 gpt-6\.3-astra gemini-4-neon)\Z", ignore_case=False),
    )
