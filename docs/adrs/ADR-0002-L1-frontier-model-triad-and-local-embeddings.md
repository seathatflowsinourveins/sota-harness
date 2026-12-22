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

- **Anthropic:** `claude-opus-5-6` (primary autonomous engineering and architecture) and `claude-sonnet-5-6` (companion) via `Claude Code 2.1.354`.
- **OpenAI:** `gpt-6.3-astra` (`model_reasoning_effort="high"`, `service_tier="default"`, `fast_mode=false`) via `Codex 0.179.0`.
- **Google:** `gemini-4-neon`, `gemini-4-carbon`, and `gemini-4-hydrogen` via `AGY 1.6.1`.
- **Local Embeddings Only:** `embeddinggemma-2:740m` (`Apache-2.0`) served by Ollama strictly on `http://127.0.0.1:11434`. Zero local chat models.

## Consequences

- `policy/sota_harness.rego` rejects any superseded model slug from active configuration.
- Independent cross-family blind reviews remain guaranteed across Anthropic, OpenAI, and Google.
