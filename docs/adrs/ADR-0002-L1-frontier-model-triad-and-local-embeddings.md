---
status: accepted
date: 2026-12-21
layer: L1
---

# ADR-0002: Frontier Model Triad and Local Embeddings

## Context and Problem Statement

Multi-model agentic governance requires current frontier models across three independent provider families plus fast local embeddings, without carrying superseded model aliases or local chat bloat.

## Considered Options

- **Independent three-family Frontier Triad (`claude-opus-5-6` / `claude-sonnet-5-6`, `gpt-6.3-astra`, `gemini-4-neon`/`carbon`/`hydrogen`) + local embeddings only (`embeddinggemma-2:740m`)** — Chosen for top coding quality and unbiased cross-family review.
- **Single-vendor model routing** — Rejected because it eliminates opposite-family blind review.
- **Local quantized chat models on workstation GPU** — Rejected because they lag frontier quality while consuming disk and memory needed for embeddings.

## Decision Outcome

Standardize active routing strictly on the December 2026 Frontier Triad (`UPSTREAM_MANIFEST.toml`):

- **Anthropic:** `claude-opus-5-6` (primary autonomous engineering and architecture) and `claude-sonnet-5-6` (companion) via `Claude Code 2.1.355`.
- **OpenAI:** `gpt-6.3-astra` (`model_reasoning_effort="high"` by default, `service_tier="default"`, `fast_mode=false`) via `Codex 0.179.0`.
- **Google:** `gemini-4-neon`, `gemini-4-carbon`, and `gemini-4-hydrogen` via `AGY 1.6.1`.
- **Local Embeddings Only:** `embeddinggemma-2:740m` (`Apache-2.0`) served by Ollama strictly on `http://127.0.0.1:11434`. Zero local chat models.
- **Task-Matched Effort (`[effort_routing]`):** Match reasoning effort to the task instead of running everything at the highest level.

| Effort | Task | Claude Code | Codex |
| :--- | :--- | :--- | :--- |
| `low` | Routine hygiene and checks | `--effort low` | `-p fast` |
| `medium` | Straightforward edits and PRs | `--effort medium` | `-p standard` |
| `high` (default) | Complex engineering, standard blind reviews | `effortLevel`, `upstream-researcher` | `-p deep` |
| `xhigh` | Deep architecture, security, concurrency, high-stakes blind reviews | `--effort xhigh` (or Claude Code's `max` for the deepest audits), `sota-architect`, `adversarial-verifier` | `-p adversarial` |

## Consequences

- `policy/sota_harness.rego` rejects any superseded model slug from active configuration.
- Independent cross-family blind reviews remain guaranteed across Anthropic, OpenAI, and Google.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [Anthropic models](https://platform.claude.com/docs/en/models/overview) | Proprietary API | `claude-opus-5-6`, `claude-sonnet-5-6` | Both identifiers are listed on the vendor page. |
| [OpenAI model page](https://developers.openai.com/api/docs/models/gpt-6.3-astra) | Proprietary API | `gpt-6.3-astra` | The identifier has its own vendor page. |
| [Gemini models](https://ai.google.dev/gemini-api/docs/models) | Proprietary API | `gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen` | All three identifiers are listed on the vendor page. |
| [ollama/ollama](https://github.com/ollama/ollama) | MIT | — | Active, not archived. Serves embeddings on loopback only. |
| [embeddinggemma-2:740m](https://ollama.com/library/embeddinggemma-2:740m) | Apache-2.0 | `embeddinggemma-2:740m` | Chosen newest official Ollama-native OSI embedding model (HF created `2026-09-14`, released `2026-10-06`; `#2` newest in Ollama embedding library behind domain-specific `embeddinggemma-biomed`). License from the [publisher's model card](https://huggingface.co/google/embeddinggemma-2), which also requires following the Gemma Prohibited Use Policy. |
| [Qwen/Qwen3-Embedding-8B](https://huggingface.co/Qwen/Qwen3-Embedding-8B) | Apache-2.0 | — | Rejected as superseded mid-2025 release (HF created `2025-06-03`, last modified `2025-07-07`). |
| [microsoft/harrier-oss-v1-27b](https://huggingface.co/microsoft/harrier-oss-v1-27b) | MIT | — | Not adopted (HF created `2026-03-30`): no official Ollama library tag (`404`) and 27B exceeds the owner-reported WSL RTX 4090 `15.7 GiB` free VRAM (2026-12-22, not reproduced in CI). |
| [nvidia/Nemotron-3.5-Embed-8B-BF16](https://huggingface.co/nvidia/Nemotron-3.5-Embed-8B-BF16) | OpenMDW-1.1 | — | Excluded (HF created `2026-10-07`): non-OSI license and no official Ollama library tag (`404`). |
| [jinaai/jina-embeddings-v5-text-small](https://huggingface.co/jinaai/jina-embeddings-v5-text-small) | cc-by-nc-4.0 | — | Excluded (HF created `2026-01-22`): non-OSI non-commercial license. |

- The hosted models are proprietary services, so no OSI license applies to them.
