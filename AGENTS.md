# AGENTS.md — Canonical Pure-Upstream Charter

This repository (`seathatflowsinourveins/sota-harness`) is the sole declarative `L0`–`L10` source of truth.

## Non-Negotiable Rules

1. **Zero Self-Invention:** Use verified OSI upstream tools and native declarative configs (`mise.toml`, `pyproject.toml`, `justfile`, `.pre-commit-config.yaml`, OPA Rego, `ast-grep`, `systemd`, `launchd`, GitHub Actions, native CLI tools). Never add custom `.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.rb`, or `.pl` frameworks, wrappers, or validator scripts outside `tests/`. Every action must install, declaratively configure, integrate, or reference verified upstream SOTA sources. Only two bounded personal-workspace license exceptions apply: `just` (`CC0-1.0`, ADR-0001) and the `xerj` prebuilt binary (ADR-0006), recorded as `license_exceptions` in `UPSTREAM_MANIFEST.toml`.
2. **Frontier Triad Only:** Route active work exclusively to:
   - Anthropic: `claude-opus-5-6` (primary autonomous coding & architecture), `claude-sonnet-5-6` (fast companion) via `Claude Code 2.1.355`.
   - OpenAI: `gpt-6.3-astra` (`model_reasoning_effort="high"` by default, `service_tier="default"`, `fast_mode=false`) via `Codex 0.179.0`.
   - Google: `gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen` via `AGY 1.6.1`.
   - Local embeddings only: `embeddinggemma-2:740m` (`Apache-2.0`) on `http://127.0.0.1:11434`.
   - Task-matched effort: `low` for routine checks, `medium` for straightforward edits, `high` (default) for complex engineering and standard blind reviews, `xhigh` for deep architecture, security, concurrency, and high-stakes blind reviews. Use `claude --effort <level>` or `codex -p fast|standard|deep|adversarial`, as recorded in `UPSTREAM_MANIFEST.toml` `[effort_routing]`.
3. **Fail-Closed Secret & Network Hygiene:** Never read, print, or commit `.env*`, `age.txt`, tokens, or credentials. Bind every local service strictly to `127.0.0.1` (or `::1`). Keep `MAC_BROKER_PORTS=0` (forbidden ports: `4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`).
4. **Supply-Chain Discipline:** Lockfiles enforce `exclude-newer = "7 days"`, dual-OS `uv.lock` (`darwin/arm64` + `linux/x86_64`), SHA-pinned GitHub Actions, `osv-scanner`, `trivy`, `syft`, `zizmor --offline --strict-collection --persona=pedantic`, `actionlint`, and `gitleaks`.
5. **Opposite-Family Review Gate:** Follow [REVIEW.md](REVIEW.md) on every PR (`author_family != reviewer_family`, `same_family_waiver_permitted = false`, `P0=0 AND P1=0` on exact final head SHA, hard 2-round fix circuit breaker).
6. **Live Trading Boundary (`L11`):** Live trading runtime custody stays isolated in `seathatflowsinourveins/noesis` under freeze until `2026-12-22 21:00 UTC` at the earliest; the freeze ends only with the freeze-lift comment on `seathatflowsinourveins/noesis#622`, not by the clock alone. Never touch live trading services or broker ports from `sota-harness`. See [docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md](docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md).
7. **Verification Before Assertions:** Run `just check` and inspect real CLI output before claiming completion. Never use `--admin`, `--no-verify`, or force-push.
