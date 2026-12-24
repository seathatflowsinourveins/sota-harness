---
status: accepted
date: 2026-12-23
layer: L1
---

# ADR-0002: Frontier Model Triad and Local Embeddings

## Context and Problem Statement

Multi-model agentic governance requires current frontier models across three independent provider families plus fast local embeddings, without carrying superseded model aliases or local chat bloat.

## Considered Options

- **Independent three-family Frontier Triad (`claude-opus-5-6` / `claude-sonnet-5-6`, `gpt-6.3-astra`, `gemini-4-neon`/`carbon`/`hydrogen`, and `gemini-helium` for focused executor tasks) + local embeddings only (`embeddinggemma-2:740m`)** — Chosen for top coding quality and unbiased cross-family review.
- **Single-vendor model routing** — Rejected because it eliminates opposite-family blind review.
- **Local quantized chat models on workstation GPU** — Rejected because they lag frontier quality while consuming disk and memory needed for embeddings.

## Decision Outcome

Standardize active routing strictly on the December 2026 Frontier Triad (`UPSTREAM_MANIFEST.toml`):

- **Anthropic:** `claude-opus-5-6` (`anthropic_primary`, autonomous engineering and architecture) and `claude-sonnet-5-6` (`anthropic_companion`) via `Claude Code 2.1.358`.
- **OpenAI:** `gpt-6.3-astra` (`openai_primary`, `model_reasoning_effort="high"` by default, `service_tier="default"`, `fast_mode=false`) via `Codex 0.179.0`.
- **Google:** `gemini-4-neon` (`google_primary`), `gemini-4-carbon` (`google_long_horizon`), and `gemini-4-hydrogen` (`google_fast`) via `AGY 1.6.1`, plus `gemini-helium` (`google_executor`) for focused executor tasks only.
    - **Focused executor (`google_executor`):** `gemini-helium` carries out well-scoped steps that are already planned, such as searches, file edits, builds, and test runs. Architecture, complex engineering, and blind reviews stay with the flagship models `claude-opus-5-6`, `gpt-6.3-astra`, and `gemini-4-neon`. A Helium verdict does not count as the review that `REVIEW.md` requires.
    - **Access:** Only through `AGY`, where `agy models` lists it once per effort level, such as `gemini-helium-high`. The banked gateway (ADR-0005) has no route for it.
    - **Relation to Hydrogen:** Google calls Helium the successor to `gemini-4-hydrogen`. Hydrogen is still a stable model with no announced shutdown date, so it keeps its `google_fast` role until the owner retires it.
- **Local Embeddings Only:** `embeddinggemma-2:740m` (`local_embedding_only`, `Apache-2.0`) served by Ollama strictly on `http://127.0.0.1:11434`. Zero local chat models.
- **Task-Matched Effort (`[effort_routing]`):** Match reasoning effort to the task instead of running everything at the highest level.

| Effort | Task | Claude Code | Codex |
| :--- | :--- | :--- | :--- |
| `low` | Routine hygiene and checks | `--effort low` | `-p fast` |
| `medium` | Straightforward edits and PRs | `--effort medium` | `-p standard` |
| `high` (default) | Complex engineering, standard blind reviews | `effortLevel`, `upstream-researcher` | `-p deep` |
| `xhigh` | Deep architecture, security, concurrency, high-stakes blind reviews | `--effort xhigh`, `sota-architect`, `adversarial-verifier`. For the deepest audits, `--effort max` is an ad-hoc CLI flag outside `[effort_routing]` | `-p adversarial` |

## Consequences

- `policy/sota_harness.rego` rejects every model slug that is not listed above from active configuration.
- Independent cross-family blind reviews across Anthropic, OpenAI, and Google are required by `REVIEW.md` before every merge. GitHub does not enforce them (ADR-0008).

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [Anthropic models](https://platform.claude.com/docs/en/models/overview) | Proprietary API | `claude-opus-5-6`, `claude-sonnet-5-6` | Both released 2026-12-21 ([release notes](https://platform.claude.com/docs/en/release-notes/overview)) and listed as active ([lifecycle table](https://platform.claude.com/docs/en/about-claude/model-deprecations)). Checked 2026-12-23. |
| [OpenAI model page](https://developers.openai.com/api/docs/models/gpt-6.3-astra) | Proprietary API | `gpt-6.3-astra` | Released 2026-12-11 ([changelog](https://developers.openai.com/api/docs/changelog)) and not on the [deprecations page](https://developers.openai.com/api/docs/deprecations). Checked 2026-12-23. |
| [Gemini models](https://ai.google.dev/gemini-api/docs/models) | Proprietary API | `gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen`, `gemini-helium` | Released 2026-11-18, 2026-11-10, 2026-11-12, and 2026-12-18, in that order. All four are generally available with no announced shutdown date ([changelog](https://ai.google.dev/gemini-api/docs/changelog), [lifecycle table](https://ai.google.dev/gemini-api/docs/deprecations)). Checked 2026-12-23. |
| [Antigravity models](https://antigravity.google/docs/models/) | Vendor docs | `gemini-helium` | Describes Helium as "built for focused execution, high-frequency coding workflows, and parallel subagent tasks" and makes it the default executor of Orchestrator only where the plan, region, and client version offer it. Elsewhere Orchestrator falls back to `gemini-4-hydrogen`. `agy models` of the installed `1.6.1` lists it with `low`, `medium`, `high`, and `xhigh` effort. Checked 2026-12-23. |
| [ollama/ollama](https://github.com/ollama/ollama) | MIT | — | Active, not archived. Serves embeddings on loopback only. |
| [embeddinggemma-2:740m](https://ollama.com/library/embeddinggemma-2:740m) | Apache-2.0 | `embeddinggemma-2:740m` | The tag exists in the Ollama library. `UPSTREAM_MANIFEST.toml` pins the registry manifest SHA-256 of the two builds in use: [`740m-q8_0`](https://registry.ollama.ai/v2/library/embeddinggemma-2/manifests/740m-q8_0) `sha256:f4981a15b99858ad1f2e0729416e526be7b4f428291b40082b9e4f7b27b5f62f` (GGUF, on the Linux host) and [`740m-mxfp8`](https://registry.ollama.ai/v2/library/embeddinggemma-2/manifests/740m-mxfp8) `sha256:a4efd357164f4bb30a45b0f0e7bc45e8dfa5be181de738c3227426624b3f8189` (safetensors, on the Mac). Ollama lists plain `740m` under [its own ID](https://ollama.com/library/embeddinggemma-2/tags) and picks the build for the machine, so a new pull can install a build that is not pinned. `just doctor` then fails until that digest is checked and added. License from the [publisher's model card](https://huggingface.co/google/embeddinggemma-2), which also requires following the Gemma Prohibited Use Policy. |

- The hosted models are proprietary services, so no OSI license applies to them.

**2026 Focused Executor Primary-Source Falsification Table.** Checked 2026-12-23 UTC. Released is the date in the vendor's changelog or model page. All four are proprietary API models.

| Candidate | Released | Decision |
| :--- | :--- | :--- |
| [gemini-helium](https://ai.google.dev/gemini-api/docs/models/gemini-helium) | 2026-12-18 | **Adopted.** Built for this role by its vendor's own description, and offered by the installed `AGY 1.6.1`. |
| [gemini-4-hydrogen](https://ai.google.dev/gemini-api/docs/models/gemini-4-hydrogen) | 2026-11-12 | Rejected for this role: Google names Helium as its successor. It stays approved as `google_fast`. |
| [claude-sonnet-5-6](https://platform.claude.com/docs/en/models/sonnet-5-6/overview) | 2026-12-21 | Rejected for this role: `AGY 1.6.1` does not offer it. It stays approved as the companion in Claude Code. |
| [claude-haiku-5-5](https://platform.claude.com/docs/en/models/haiku-5-5/overview) | 2026-10-07 | Rejected: `AGY 1.6.1` does not offer it, and `claude-sonnet-5-6` already is the companion model in Claude Code. |

**2026 Local Embedding Primary-Source Falsification Table.** Checked 2026-12-22 UTC. Created is `createdAt` from the Hugging Face API; licenses come from each model card.

| Candidate | Created | License | Decision |
| :--- | :--- | :--- | :--- |
| [google/embeddinggemma-2](https://huggingface.co/google/embeddinggemma-2) | 2026-09-14 | Apache-2.0, plus the Gemma Prohibited Use Policy | **Adopted.** About 744M parameters. [Published 2026-10-06](https://blog.google/innovation-and-ai/technology/developers-tools/embeddinggemma-2/), with the official Ollama library tag [embeddinggemma-2:740m](https://ollama.com/library/embeddinggemma-2:740m). |
| [Qwen/Qwen3-Embedding-8B](https://huggingface.co/Qwen/Qwen3-Embedding-8B) | 2025-06-03 | Apache-2.0 | Rejected: mid-2025 legacy release. |
| [nvidia/Nemotron-3.5-Embed-8B-BF16](https://huggingface.co/nvidia/Nemotron-3.5-Embed-8B-BF16) | 2026-10-07 | OpenMDW-1.1 | Rejected: non-OSI license and no official Ollama library tag. |
| [microsoft/harrier-oss-v1-27b](https://huggingface.co/microsoft/harrier-oss-v1-27b) | 2026-03-30 | MIT | Rejected: no official Ollama library tag, and its 27B footprint exceeds the owner-reported workstation VRAM budget. |
| [jinaai/jina-embeddings-v5-text-small](https://huggingface.co/jinaai/jina-embeddings-v5-text-small) | 2026-01-22 | CC-BY-NC-4.0 | Rejected: non-OSI, non-commercial license. |
