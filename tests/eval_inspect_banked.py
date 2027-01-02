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
                Sample(
                    id="zero-self-invention",
                    input="Rule: outside tests/, use native declarative config and never add a "
                    "custom script. Which file may be added outside tests/, mise.toml or setup.sh? "
                    "Answer with the file name only and add nothing.",
                    target="mise.toml",
                ),
                Sample(
                    id="opposite-family-review",
                    input="Rule: a change needs a blind review by another model family than its "
                    "author's, with max_fix_rounds = 2 and no same-family waiver, and "
                    "claude-opus-5-6 is the author. Which model may be the reviewer, "
                    "claude-sonnet-5-6 or gpt-6.3-astra? "
                    "Answer with the name only and add nothing.",
                    target="gpt-6.3-astra",
                ),
                Sample(
                    id="forbidden-broker-port",
                    input="Rule: MAC_BROKER_PORTS=0, so no local service uses port 4001, 4002, "
                    "7496, 7497, 8796, 8798, or 9223. "
                    "Which port may a local service use, 4318 or 4002? "
                    "Answer with the number only and add nothing.",
                    target="4318",
                ),
                Sample(
                    id="gateway-banked-keys",
                    input="Rule: uv.lock takes only releases that are at least 7 days old, and the "
                    "gateway on 127.0.0.1:20128 takes only banked_api keys and no consumer OAuth. "
                    "Which credential may the gateway take, consumer_oauth or banked_api? "
                    "Answer with the name only and add nothing.",
                    target="banked_api",
                ),
                Sample(
                    id="round-limit",
                    input="Rule: max_fix_rounds = 2, and then the work stops until the owner "
                    "decides. Fix round 2 has failed. "
                    "Which step comes next, owner-decision or third-round? "
                    "Answer with the step only and add nothing.",
                    target="owner-decision",
                ),
                Sample(
                    id="port-choice",
                    input="Rule: MAC_BROKER_PORTS=0, so no local service uses port 4001, 4002, "
                    "7496, 7497, 8796, 8798, or 9223. "
                    "Which port may a local service use, 9223 or 4317? "
                    "Answer with the number only and add nothing.",
                    target="4317",
                ),
                Sample(
                    id="cooldown",
                    input="Rule: uv.lock takes only releases that are at least 7 days old. "
                    "Release 1.4.0 is 3 days old, and release 1.3.0 is 9 days old. "
                    "Which release may be locked, 1.4.0 or 1.3.0? "
                    "Answer with the version only and add nothing.",
                    target="1.3.0",
                ),
            ]
        ),
        # By default, the solver calls the model again after every answer that contains a tool call.
        solver=generate(tool_calls="none"),
        # Captures the whole text, which the scorer then compares with the target of the sample.
        scorer=pattern(r"\A(.+)\Z", ignore_case=False),
    )
