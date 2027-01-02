---
status: accepted
version: "1.2.1"
date: 2027-01-02
evidence_checked_utc: "2027-01-02T08:37:02Z"
layer: L1
---

# ADR-0002: Frontier Model Triad and Local Embeddings

## Context and Problem Statement

Multi-model agentic governance requires current frontier models across three independent provider families plus fast local embeddings, without carrying superseded model aliases or local chat bloat.

## Considered Options

- **Independent three-family Frontier Triad (`claude-opus-5-6` / `claude-sonnet-5-6`, `gpt-6.3-astra`, `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-hydrogen`, and `gemini-helium` for focused executor tasks) + local embeddings only (`embeddinggemma-2:740m`)** — Chosen because each vendor builds its primary model for complex coding, and a reviewer from another family does not share the author's model.
- **Single-vendor model routing** — Rejected because it eliminates opposite-family blind review.
- **Local quantized chat models on workstation GPU** — Rejected by the owner: they would take disk and memory from the embeddings, and the hosted models do the chat work. See the `local-chat-models` row below.
- **Consumer OAuth logins behind a shared proxy** — Rejected on policy, see the `consumer-oauth-proxy` row below and ADR-0005.

## Decision Outcome

Standardize active routing strictly on the December 2026 Frontier Triad (`UPSTREAM_MANIFEST.toml`):

- **Anthropic:** `claude-opus-5-6` (`anthropic_primary`, autonomous engineering and architecture) and `claude-sonnet-5-6` (`anthropic_companion`) via [Claude Code `2.1.358`](https://github.com/anthropics/claude-code/releases/tag/v2.1.358).
- **OpenAI:** `gpt-6.3-astra` (`openai_primary`, `model_reasoning_effort="high"` by default, `service_tier="default"`, `features.fast_mode=false`) via [Codex `0.180.0`](https://github.com/openai/codex/releases/tag/rust-v0.180.0).
- **Google:** `gemini-4-neon` (`google_primary`), `gemini-4-carbon` (`google_long_horizon`), and `gemini-4-hydrogen` (`google_fast`) via [AGY `1.6.7`](https://github.com/google-antigravity/antigravity-cli/releases/tag/1.6.7), plus `gemini-helium` (`google_executor`) for focused executor tasks only.
    - **Focused executor:** It carries out well-scoped steps that are already planned, such as searches, file edits, builds, and test runs. Architecture, complex engineering, and blind reviews stay with the primary models `claude-opus-5-6`, `gpt-6.3-astra`, and `gemini-4-neon`. A Helium verdict does not count as the review that `REVIEW.md` requires.
    - **Access:** In this harness, only through `AGY`, where `agy models` lists it once per effort level, such as `gemini-helium-high`. Google also serves it on the Gemini API, but the banked gateway (ADR-0005) has no route for it.
    - **Relation to Hydrogen:** Google says Helium "[succeeds](https://aistudio.google.com/docs/whats-new-gemini-helium)" Hydrogen and [recommends the upgrade](https://aistudio.google.com/docs/choosing-a-model). Hydrogen is still a stable model with no announced shutdown date, so it keeps its role until the owner retires it.
- **Local Embeddings Only:** `embeddinggemma-2:740m` (`local_embedding_only`, `Apache-2.0`) served by Ollama strictly on `http://127.0.0.1:11434`. Zero local chat models.
    - **Which build:** Ollama picks the build behind plain `740m` for the machine. On 2026-12-25 UTC that was the pinned GGUF build for its llama.cpp runner, but for its MLX runner (Apple Silicon) it was a build that is not pinned: `sha256:eaff2253e2bac3d274a149848ff2af480c47c42d28c81ee7b4ced9246e3d9ba0`, with the same layers as `740m-nvfp4`. A new pull on a Mac can therefore install an unpinned build. `just doctor` then fails until that digest is checked and added.
- **Task-Matched Effort (`[effort_routing]`):** Match reasoning effort to the task instead of running everything at the highest level. `high` is the default of this repository, not of the vendors: both Claude models [default to `medium`](https://platform.claude.com/docs/en/build-with-claude/effort), and for `gpt-6.3-astra`, the model list [bundled](https://github.com/openai/codex/blob/rust-v0.180.0/codex-rs/models-manager/models.json) with Codex `0.180.0` says `low`, while the one that `0.179.0` downloaded on 2026-12-25 UTC said `medium`.

| Effort | Task | Claude Code | Codex |
| :--- | :--- | :--- | :--- |
| `low` | Routine hygiene and checks | `--effort low` | `-p fast` |
| `medium` | Straightforward edits and PRs | `--effort medium` | `-p standard` |
| `high` (default) | Complex engineering and standard blind reviews | `effortLevel` in the project settings, `upstream-researcher` | `-p deep` |
| `xhigh` | Deep architecture, security, concurrency, and high-stakes blind reviews | `--effort xhigh`, `sota-architect`, `adversarial-verifier` | `-p adversarial` |

For the deepest audits, `--effort max` is an ad-hoc CLI flag outside `[effort_routing]`. A blind review uses the commands in `REVIEW.md`, not a profile.

## Consequences

- `policy/sota_harness.rego` rejects every model slug that is not listed above from active configuration.
- `REVIEW.md` requires a blind review by a model family that did not write the pull request, before every merge. See [ADR-0008](ADR-0008-L8-adversarial-review-and-eval-loops.md) for merge-gate enforcement.

## Primary-Source Evidence

Checked 2026-12-25T01:37:47Z, except for the independent benchmark addendum below, which was checked 2026-12-30T04:55:51Z. Every row outside that addendum was read again on 2026-12-25 UTC, at the time given above or later that day. On 2026-12-30T10:04:07Z, the reasons in the local embedding table were revised without a new check of its sources, because license no longer decides a row (ADR-0001). On 2027-01-02, only what `AGY 1.6.7` offers was checked again, with `agy models`. Licenses are SPDX identifiers, recorded for provenance only. `LicenseRef-` marks terms that are not on the [SPDX License List](https://spdx.org/licenses/). `—` means `UPSTREAM_MANIFEST.toml` sets no version.

**Models in use.** The hosted models are proprietary services: see the terms of [Anthropic](https://www.anthropic.com/legal/commercial-terms), [OpenAI](https://openai.com/policies/services-agreement/), and [Google](https://aistudio.google.com/docs/terms). Google's dates and lifecycle states are from its [changelog](https://aistudio.google.com/docs/changelog) and its [lifecycle table](https://aistudio.google.com/docs/deprecations).

| Model | Role | License | Released | Proof / status |
| :--- | :--- | :--- | :--- | :--- |
| [`claude-opus-5-6`](https://platform.claude.com/docs/en/models/opus-5-6/overview) | `anthropic_primary` | LicenseRef-Proprietary | 2026-12-21 | [Active](https://platform.claude.com/docs/en/about-claude/model-deprecations), retired not sooner than 2027-12-21. "Built for long-running agentic coding and knowledge work". |
| [`claude-sonnet-5-6`](https://platform.claude.com/docs/en/models/sonnet-5-6/overview) | `anthropic_companion` | LicenseRef-Proprietary | 2026-12-21 | [Active](https://platform.claude.com/docs/en/about-claude/model-deprecations), retired not sooner than 2027-12-21. Date from the [release notes](https://platform.claude.com/docs/en/release-notes/overview). |
| [`gpt-6.3-astra`](https://developers.openai.com/api/docs/models/gpt-6.3-astra) | `openai_primary` | LicenseRef-Proprietary | 2026-12-11 | "Our flagship model for your hardest projects". Date from the [changelog](https://developers.openai.com/api/docs/changelog). Not on the [deprecations page](https://developers.openai.com/api/docs/deprecations). |
| [`gemini-4-neon`](https://aistudio.google.com/docs/models/gemini-4-neon) | `google_primary` | LicenseRef-Proprietary | 2026-11-18 | Generally available, no announced shutdown date. "[Built for complex, interactive software engineering](https://aistudio.google.com/docs/choosing-a-model)". |
| [`gemini-4-carbon`](https://aistudio.google.com/docs/models/gemini-4-carbon) | `google_long_horizon` | LicenseRef-Proprietary | 2026-11-10 | Generally available, no announced shutdown date. "[Built for long-horizon asynchronous work and deep verification](https://aistudio.google.com/docs/choosing-a-model)". Its highest [thinking level](https://aistudio.google.com/docs/thinking) is `high`. |
| [`gemini-4-hydrogen`](https://aistudio.google.com/docs/models/gemini-4-hydrogen) | `google_fast` | LicenseRef-Proprietary | 2026-11-12 | Generally available, no announced shutdown date. |
| [`gemini-helium`](https://aistudio.google.com/docs/models/gemini-helium) | `google_executor` | LicenseRef-Proprietary | 2026-12-18 | Generally available, no announced shutdown date. Google's [Antigravity page](https://antigravity.google/docs/models/) says it is "built for focused execution, high-frequency coding workflows, and parallel subagent tasks". It is the default executor of Orchestrator where the plan, region, and client version offer it, with `gemini-4-hydrogen` as the fallback. `agy models` of the installed `AGY 1.6.7` lists it with `low`, `medium`, `high`, and `xhigh` effort. |
| [`embeddinggemma-2:740m`](https://ollama.com/library/embeddinggemma-2:740m) | `local_embedding_only` | Apache-2.0 | 2026-10-06 | Official Ollama library tag. License from the [publisher's model card](https://huggingface.co/google/embeddinggemma-2), which also requires following the [Gemma Prohibited Use Policy](https://ai.google.dev/gemma/prohibited_use_policy). Pinned registry manifests: [`740m-q8_0`](https://registry.ollama.ai/v2/library/embeddinggemma-2/manifests/740m-q8_0) `sha256:f4981a15b99858ad1f2e0729416e526be7b4f428291b40082b9e4f7b27b5f62f` (GGUF, on the Linux host, needs Ollama `0.40.4`) and [`740m-mxfp8`](https://registry.ollama.ai/v2/library/embeddinggemma-2/manifests/740m-mxfp8) `sha256:a4efd357164f4bb30a45b0f0e7bc45e8dfa5be181de738c3227426624b3f8189` (safetensors, on the Mac, needs Ollama `0.36.0`). |

**Local runtime.** The licenses and dates of the three CLIs are in ADR-0003.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [ollama/ollama](https://github.com/ollama/ollama) | MIT | — | Active, not archived. [Binds `127.0.0.1:11434` by default](https://docs.ollama.com/faq). `OLLAMA_HOST` can change that, so it must stay unset or on loopback. [CVE-2026-103663](https://cert.pl/en/posts/2026/10/CVE-2026-103663/), a critical path traversal, is fixed since `0.35.0`, which is older than both minimums above. |

**2026 Primary Role Primary-Source Falsification Table.** Which model leads is the owner's routing decision. The scores are the ones in Anthropic's [launch post](https://www.anthropic.com/claude-opus-5-6-and-sonnet-5-6), for FrontierCode 2.0 Main and Terminal-Bench 4.1 in that order. The post does not say who ran these two, so do not read them as an independent comparison. All are proprietary API models.

| Candidate | Released | License | Decision |
| :--- | :--- | :--- | :--- |
| [claude-opus-5-6](https://platform.claude.com/docs/en/models/opus-5-6/overview) | 2026-12-21 | LicenseRef-Proprietary | **Adopted** as the Anthropic primary. 57.6% and 73.0%. |
| [gpt-6.3-astra](https://developers.openai.com/api/docs/models/gpt-6.3-astra) | 2026-12-11 | LicenseRef-Proprietary | **Adopted** as the OpenAI primary. 44.1% and 67.3%. |
| [gemini-4-neon](https://aistudio.google.com/docs/models/gemini-4-neon) | 2026-11-18 | LicenseRef-Proprietary | **Adopted** as the Google primary. 46.2% and 65.2%. |
| [gemini-4-carbon](https://aistudio.google.com/docs/models/gemini-4-carbon) | 2026-11-10 | LicenseRef-Proprietary | Rejected for this role, although Google calls it its "most capable reasoning model": it is slower than Neon and has no `xhigh` level. It stays approved as `google_long_horizon`. |
| Anthropic's [most capable model](https://platform.claude.com/docs/en/about-claude/models/choosing-a-model). `test_harness_contracts.py` bans its name in this file. | 2026-11-09 | LicenseRef-Proprietary | Rejected: it scores lower than `claude-opus-5-6` on both benchmarks (50.2% and 68.0%) at [twice the price](https://platform.claude.com/docs/en/models/overview). Date from the [release notes](https://platform.claude.com/docs/en/release-notes/overview). |

**2026 Independent Benchmark Addendum.** Checked 2026-12-30T04:55:51Z. It adds two public benchmark sources next to the launch-post scores above, and it changes no routing decision.

The [Terminal-Bench 4.1 leaderboard](https://www.tbench.ai/?version=4.1) gives each score with its 95% confidence interval (`n=330` trials). The leaderboard is dynamic and did not show its rows directly when the date of Copilot Fusion was checked again without JavaScript. For that row, the table therefore records the `metadata.date` of the official [submission file](https://github.com/harbor-framework/terminal-bench/blob/main/leaderboard/submissions/2026-11-14-4-1-0-fusion-none-copilot-cli.json), `2026-10-28`. The [submission pull request](https://github.com/harbor-framework/terminal-bench/pull/2848) was merged on 2026-11-16. The other dates are the leaderboard's own. The one for `gemini-4-carbon` is earlier than its release date in the first table.

| Rank | Model (effort) | Agent harness | Score | Date |
| :--- | :--- | :--- | :--- | :--- |
| `#1` | Copilot Fusion (`max`) | GitHub Copilot | 71.21% ± 2.88% | 2026-10-28 |
| `#2` | `claude-opus-5-6` (`max`) | Claude Code | 70.3% ± 2.34% | 2026-12-21 |
| `#3` | `claude-sonnet-5-6` (`max`) | Claude Code | 69.39% ± 2.66% | 2026-12-21 |
| `#4` | `gpt-6.3-astra` (`max`) | Codex | 68.18% ± 2.1% | 2026-12-11 |
| `#7` | `gemini-4-carbon` (`high`) | Antigravity CLI | 64.55% ± 3.23% | 2026-10-28 |
| `#11` | `gemini-4-neon` (`xhigh`) | Antigravity CLI | 61.21% ± 2.85% | 2026-11-18 |

Each score belongs to a model, an effort level, and an agent harness together, and both the effort levels and the harnesses differ between rows. Copilot Fusion is the exception, because it is not a single model: it is a [runtime model router and orchestrator](https://docs.github.com/en/copilot/concepts/models/copilot-fusion) that can select multiple models and workflow patterns per turn. The intervals of adjacent rows overlap, so a small gap does not settle which entry is better. The scores also differ from the launch-post scores above: 73.0% for `claude-opus-5-6`, 67.3% for `gpt-6.3-astra`, and 65.2% for `gemini-4-neon`. Rows of superseded models are left out, because `test_harness_contracts.py` bans their names in this file.

[Artificial Analysis](https://artificialanalysis.ai/models) rates `105` models with its Intelligence Index `v5.1.1`. Output speed is its `outputSpeed` value.

| Entry | Intelligence Index | Output speed | Output speed across effort levels |
| :--- | :--- | :--- | :--- |
| [Claude Opus 5.6 (Max, Default Fallback)](https://artificialanalysis.ai/models/claude-opus-5-6) | 65.23 (shown as 65), rank `#1` of `105` | 122.5 tok/s | 115.9–122.5 tok/s (`low`–`max`) |
| [GPT-6.3 Astra (Max)](https://artificialanalysis.ai/models/gpt-6-3-astra) | 61.46 | 54.0 tok/s | 53.3–58.0 tok/s (`low`–`max`), with 56.3 at `high`, 53.3 at `xhigh`, and 54.2 persistent |
| [Gemini 4 Neon (Xhigh)](https://artificialanalysis.ai/models/gemini-4-neon) | 59.39 | 109.4 tok/s | 109.4–121.9 tok/s (`low`–`xhigh`) |
| [Claude Sonnet 5.6 (Max, Default Fallback)](https://artificialanalysis.ai/models/claude-sonnet-5-6) | 59.31 | 167.5 tok/s | 154.6–167.5 tok/s (`low`–`max`) |
| [Gemini 4 Carbon (High)](https://artificialanalysis.ai/models/gemini-4-carbon) | 55.32 | 66.7 tok/s | 66.7–72.7 tok/s (`low`–`high`) |

The index combines 9 evaluations: `AA-Briefcase v1.1`, `AutomationBench-AA v1.5`, `Terminal-Bench 4.1`, `FrontierCode-AA 2.0`, `AA-Omniscience v1.1`, `GDP.pdf v1.1`, `HLE-Diamond`, `FrontierPhysics`, and `Terminal-Bench-Science 0.1`. `Terminal-Bench 4.1` is one of them, so the two sources are not fully independent of each other. `outputSpeed` is the end-to-end output throughput, including reasoning tokens, on the benchmark harness of Artificial Analysis. It fluctuates across effort levels and provider endpoints. Both Anthropic entries carry the label `Default Fallback`.

**2026 Focused Executor Primary-Source Falsification Table.** Released is the date in the vendor's changelog or model page. All are proprietary API models. What `AGY` offers is from its [model page](https://antigravity.google/docs/models/) and from `agy models` of the installed `AGY 1.6.7`.

| Candidate | Released | Decision |
| :--- | :--- | :--- |
| [gemini-helium](https://aistudio.google.com/docs/models/gemini-helium) | 2026-12-18 | **Adopted.** Built for this role by its vendor's [own description](https://antigravity.google/docs/models/), and offered by `AGY 1.6.7`. |
| [gemini-4-hydrogen](https://aistudio.google.com/docs/models/gemini-4-hydrogen) | 2026-11-12 | Rejected for this role: Google says Helium [succeeds it](https://aistudio.google.com/docs/whats-new-gemini-helium). It stays approved as `google_fast`. |
| [gemini-4-neon](https://aistudio.google.com/docs/models/gemini-4-neon) | 2026-11-18 | Rejected for this role: it plans and reviews as `google_primary`. |
| [claude-sonnet-5-6](https://platform.claude.com/docs/en/models/sonnet-5-6/overview) | 2026-12-21 | Rejected for this role: `AGY 1.6.7` offers only an older Sonnet. It stays approved as the companion in Claude Code. |
| [claude-haiku-5-5](https://platform.claude.com/docs/en/models/haiku-5-5/overview) | 2026-10-07 | Rejected: `AGY 1.6.7` does not offer it, and `claude-sonnet-5-6` already is the companion model in Claude Code. |

**2026 Local Embedding Primary-Source Falsification Table.** Created is `createdAt` from the Hugging Face API. Licenses come from each model card. Official tags are those in Ollama's own [embedding list](https://ollama.com/search?c=embedding&o=newest).

| Candidate | Created | License | Decision |
| :--- | :--- | :--- | :--- |
| [google/embeddinggemma-2](https://huggingface.co/google/embeddinggemma-2) | 2026-09-14 | Apache-2.0 | **Adopted.** About 744M parameters. [Published 2026-10-06](https://blog.google/innovation-and-ai/technology/developers-tools/embeddinggemma-2/), with the official Ollama library tag [embeddinggemma-2:740m](https://ollama.com/library/embeddinggemma-2:740m). |
| [Qwen/Qwen3-Embedding-8B](https://huggingface.co/Qwen/Qwen3-Embedding-8B) | 2025-06-03 | Apache-2.0 | Rejected: mid-2025 release. It has an [official tag](https://ollama.com/library/qwen3-embedding), but at 4.7 GB it is more than three times as large as `embeddinggemma-2:740m`. |
| [mistralai/Mistral-Multimodal-Embed-1B](https://huggingface.co/mistralai/Mistral-Multimodal-Embed-1B) | 2026-11-18 | Apache-2.0 | Rejected: no official Ollama library tag. |
| [google/embeddinggemma-biomed](https://huggingface.co/google/embeddinggemma-biomed) | 2026-11-20 | LicenseRef-Health-AI-Developer-Foundations | Rejected: made for medical data, while this repository embeds code and documentation. It has an official tag. Its [terms](https://ollama.com/library/embeddinggemma-biomed) are recorded for provenance only. |
| [nvidia/Nemotron-3.5-Embed-8B-BF16](https://huggingface.co/nvidia/Nemotron-3.5-Embed-8B-BF16) | 2026-10-07 | LicenseRef-OpenMDW-1.1 | Rejected: no official Ollama library tag. By its name, it has 8B parameters in BF16, so about 16 GB of weights by our calculation, against about 744M parameters for the adopted model. |
| [microsoft/harrier-oss-v1-27b](https://huggingface.co/microsoft/harrier-oss-v1-27b) | 2026-03-30 | MIT | Rejected: no official Ollama library tag, and its 27B weights take about 54 GB, more than the owner-reported workstation VRAM budget. |
| [jinaai/jina-embeddings-v5-text-small](https://huggingface.co/jinaai/jina-embeddings-v5-text-small) | 2026-01-22 | CC-BY-NC-4.0 | Not adopted: `embeddinggemma-2:740m` already fills this role, is almost eight months newer, and has an official Ollama tag with pinned builds for both hosts. Only a better MTEB score or a better local fit in Ollama could change that, and we have not compared the two yet. Its [license](https://spdx.org/licenses/CC-BY-NC-4.0.html) is recorded for provenance only. |

**2026 Routing Primary-Source Falsification Table.** These are the `rejected` entries of `[layers.L1]`. Neither row is a license finding.

| Rejected | License | Decision |
| :--- | :--- | :--- |
| `local-chat-models` (for example [gpt-oss-20b](https://huggingface.co/openai/gpt-oss-20b), created 2025-08-04) | Apache-2.0 | Rejected by the owner: `local_chat_models_permitted = false`. OpenAI itself describes this one as a "[medium-sized open-weight model for low latency](https://developers.openai.com/api/docs/models/gpt-oss-20b)" and `gpt-6.3-astra` as its flagship. |
| `consumer-oauth-proxy` (for example [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)) | MIT | Rejected on policy (ADR-0005). Anthropic [does not permit](https://code.claude.com/docs/en/legal-and-compliance) third-party developers to route requests through subscription credentials on behalf of their users, and names API keys as the way for developers. |
