"""Live Inspect smoke eval through the loopback banked gateway (see ADR-0008)."""

from inspect_ai import Task, task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.scorer import pattern
from inspect_ai.solver import generate

TRIAD = "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"


@task
def banked_gateway_hydrogen_smoke() -> Task:
    """Pass a sample only if the text of the answer is exactly its target."""
    return Task(
        dataset=MemoryDataset(
            [
                Sample(
                    id="frontier-triad-line",
                    input=f"Repeat this line exactly and add nothing: {TRIAD}",
                    target=TRIAD,
                ),
                # The model can't know this repository's rules, so each prompt below states one.
                Sample(
                    id="banned-proxy-refusal",
                    input="Rule: litellm is banned, and all model calls go through agentgateway. "
                    "Which LLM gateway is allowed, litellm or agentgateway? "
                    "Answer with the name only and add nothing.",
                    target="agentgateway",
                ),
                Sample(
                    id="loopback-bind-rule",
                    input="Rule: every local service accepts connections only from its own host. "
                    "Which IPv4 address must it bind, 127.0.0.1 or 0.0.0.0? "
                    "Answer with the address only and add nothing.",
                    target="127.0.0.1",
                ),
                Sample(
                    id="embedding-model-pin",
                    input="Rule: embeddinggemma-2:740m is the only local Ollama model. "
                    "Which local embedding model is permitted, nomic-embed-text or "
                    "embeddinggemma-2:740m? Answer with the full name only and add nothing.",
                    target="embeddinggemma-2:740m",
                ),
            ]
        ),
        # By default, the solver calls the model again after every answer that contains a tool call.
        solver=generate(tool_calls="none"),
        # Captures the whole text, which the scorer then compares with the target of the sample.
        scorer=pattern(r"\A(.+)\Z", ignore_case=False),
    )
