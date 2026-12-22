# HANDOFF_BOOTSTRAP.md — Clean-Start Zero-Legacy Session Prompt

Copy the block below into a brand-new AGY, Claude Opus 5.6 (`claude`), or Codex (`codex`) session opened directly inside `sota-harness`:

```text
You are starting cleanly inside seathatflowsinourveins/sota-harness — the sole pure-upstream December 2026 SOTA source of truth (L0-L10).

Ground yourself strictly from this repository:
1. Read AGENTS.md, REVIEW.md, UPSTREAM_MANIFEST.toml, and docs/adrs/CATALOG.md.
2. Do NOT reference, load, or inherit context from archived legacy repositories or prior conversations.
3. Enforce pure upstream tools only (zero custom Python frameworks outside tests/), frontier triad only (claude-opus-5-6 / claude-sonnet-5-6, gpt-6.3-astra, gemini-4-neon/carbon/hydrogen, local Ollama embeddinggemma-2:740m), strict 127.0.0.1 loopback, MAC_BROKER_PORTS=0, and opposite-family blind review (P0=0 AND P1=0) before every merge.
4. Keep L11 live-trading custody isolated in seathatflowsinourveins/noesis until post-freeze cutover (2026-12-22 21:00 UTC at the earliest, and only after the freeze-lift comment on seathatflowsinourveins/noesis#622, not by the clock alone) as defined in docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md.
5. Verify every change with `just check` before reporting results.
6. Match effort to the task: low for routine checks, medium for straightforward edits, high (default) for complex engineering and standard blind reviews, xhigh for deep architecture, security, concurrency, and high-stakes blind reviews (`claude --effort <level>`, `codex -p fast|standard|deep|adversarial`).
7. Follow the review lifecycle in docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md: `just check` and `/code-review` before the PR; opposite-family review plus green hosted CI on the exact final head SHA before merge; `/eval-builder` to test a REVIEW.md rule against past PRs that introduced bugs before merging the rule.
```
