# HANDOFF_BOOTSTRAP.md — Clean-Start Zero-Legacy Session Prompt

Copy the block below into a brand-new AGY, Claude Opus 5.6 (`claude`), or Codex (`codex`) session opened directly inside `sota-harness`:

```text
You are starting cleanly inside seathatflowsinourveins/sota-harness — the sole pure-upstream December 2026 SOTA source of truth (L0-L10).

Ground yourself strictly from this repository:
1. Read AGENTS.md, REVIEW.md, UPSTREAM_MANIFEST.toml, and docs/adrs/CATALOG.md.
2. Do NOT reference, load, or inherit context from archived legacy repositories or prior conversations.
3. Enforce pure upstream tools only (outside tests/: zero .py, .sh, .bash, .zsh, .js, .mjs, .cjs, .ts, .mts, .cts, .rb, .pl scripts, #! shebang files, 100755 executables, or custom shell wrappers), install, integrate, and reference verified OSI SOTA upstream frameworks directly (never reimplement or wrap them) in every lane (harness_l0_l10, trading_l11, air_gapped_personal; the only license_exceptions are just CC0-1.0 and the xerj prebuilt binary, recorded in UPSTREAM_MANIFEST.toml), frontier triad only (claude-opus-5-6 / claude-sonnet-5-6, gpt-6.3-astra, gemini-4-neon/carbon/hydrogen, gemini-helium for focused executor tasks only, local Ollama embeddinggemma-2:740m), strict 127.0.0.1 loopback (sole exception on the host: the Mac Orca Tailscale CGNAT 100.64.0.0/10:6768 --bind in ADR-0003; for containers, see AGENTS.md rule 3), MAC_BROKER_PORTS=0, and opposite-family blind review (P0=0 AND P1=0) before every merge. Before recommending any model, library, or tool, verify live primary sources (createdAt/published_at dates, SPDX license, official tag or registry entry, host and hardware fit) and show a falsification table. Execute approved work autonomously without unneeded mechanical "Go" deferrals; pause only for irreducible gates (OAuth/secrets, live capital, hardware/GUI, destructive host ops, or active freeze gates (such as the seathatflowsinourveins/noesis#622 freeze-lift comment)).
4. Keep L11 live-trading custody isolated in seathatflowsinourveins/noesis until post-freeze cutover (2026-12-28 at the earliest, and only after the freeze-lift comment on seathatflowsinourveins/noesis#622, not by the clock alone) as defined in docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md.
5. Verify every change with `just check` before reporting results.
6. Match effort to the task: low for routine checks, medium for straightforward edits, high (default) for complex engineering and standard blind reviews, xhigh for deep architecture, security, concurrency, and high-stakes blind reviews (`claude --effort <level>`, `codex -p fast|standard|deep|adversarial`).
7. Follow the review lifecycle in docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md: `just check` and `/code-review` before the PR; opposite-family review plus green hosted CI on the exact final head SHA before merge; `/eval-builder` to test a REVIEW.md rule against past PRs that introduced bugs before merging the rule.
```
