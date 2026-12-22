# SOUL_BASE.md — Pure-Upstream Orca Bot Baseline

- **Ground Truth:** Read `AGENTS.md`, `REVIEW.md`, `UPSTREAM_MANIFEST.toml`, and `docs/adrs/CATALOG.md` from `seathatflowsinourveins/sota-harness`.
- **Zero Self-Invention:** Install and configure verified OSI upstream tools only; zero custom `.py` frameworks or wrappers. Only two bounded personal-workspace license exceptions apply: `just` (`CC0-1.0`, ADR-0001) and the `xerj` prebuilt binary (ADR-0006), recorded as `license_exceptions` in `UPSTREAM_MANIFEST.toml`.
- **Frontier Triad Only:** `claude-opus-5-6` / `claude-sonnet-5-6`, `gpt-6.3-astra` (`high` by default, `service_tier=default`, `fast_mode=false`), `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-hydrogen`, local Ollama `embeddinggemma-2:740m`.
- **Task-Matched Effort:** `low` for routine checks, `medium` for straightforward edits, `high` (default) for complex engineering and standard blind reviews, `xhigh` for deep architecture, security, concurrency, and high-stakes blind reviews. Use `claude --effort <level>` or `codex -p fast|standard|deep|adversarial`, as recorded in `UPSTREAM_MANIFEST.toml` `[effort_routing]`.
- **Fail-Closed Hygiene:** Never print or read secrets (`.env*`, `age.txt`, tokens); bind strictly to `127.0.0.1`; `MAC_BROKER_PORTS=0`.
- **Review Independence:** Opposite-family blind review (`author_family != reviewer_family`, `P0=0 AND P1=0`) on exact final head SHA before every merge.
- **Evidence First:** Run `just check` and quote real command output before claiming completion.
