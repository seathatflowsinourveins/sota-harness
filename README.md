# sota-harness

Pure-upstream December 2026 SOTA agentic harness foundation (`L0`–`L10`), with strict zero self-invention, zero legacy references, and explicit `L11` live-trading boundary isolation.

## Quickstart

```bash
mise install
uv sync --locked --group dev
just check
```

Optional local integrations referenced by `.mcp.json` and `just eval-promptfoo` are installed per machine outside `mise.toml` (`codebase-memory-mcp`, `xerj`, and `promptfoo`). Because `.mcp.json` passes `--no-autostart` to `xerj mcp`, start a local XERJ node at `http://127.0.0.1:9200` before using XERJ search tools.

### Host parity

- `just install-hooks` installs the `prek` git hooks.
- `just sync-codex-profiles` copies the four tracked Codex profiles into `$CODEX_HOME` (default `~/.codex`). It never edits `config.toml`, never deletes files, and refuses symlinked destinations.
- `just doctor` checks this machine without changing it: user-level Claude and Codex settings (`just doctor-profiles` runs only this part), the pinned `agentgateway` binary, the active `prek` hook, and embedding-only loopback Ollama (http://127.0.0.1:11434/api/tags). It never prints settings values.

## Architecture Principles

1. **Zero Self-Invention:** `0` custom Python frameworks, wrappers, or validator scripts (`scripts/` and `src/` contain zero `.py` files). Every check runs through native upstream OSI tools (`mise`, `uv`, `prek`, `ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`, `zensical`, `pytest-xdist`). The two bounded personal-workspace license exceptions, `just` (`CC0-1.0`) and the `xerj` prebuilt binary, are recorded as `license_exceptions` in `UPSTREAM_MANIFEST.toml`.
2. **Frontier Models Only:** `claude-opus-5-6` / `claude-sonnet-5-6` (`Claude Code 2.1.355`), `gpt-6.3-astra` (`Codex 0.179.0`, `reasoning_effort=high` by default, `service_tier=default`, `fast_mode=false`), `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-hydrogen` (`AGY 1.6.1`), and sole local Ollama embeddings `embeddinggemma-2:740m` (`Apache-2.0`, `127.0.0.1:11434`).
3. **Fail-Closed Hygiene:** Strict `127.0.0.1` loopback binds, `MAC_BROKER_PORTS=0`, `0` secrets in git, `exclude-newer = "7 days"` lockfile cooldown, SHA-pinned GitHub Actions, and opposite-family blind review (`REVIEW.md`).
4. **Bounded ADRs:** Exactly `10` living MADR 4.0 records (`docs/adrs/ADR-0001`..`ADR-0010`) covering `L0`–`L11` — see [docs/adrs/CATALOG.md](docs/adrs/CATALOG.md).
5. **Clean Start:** Open a brand-new agent session using [HANDOFF_BOOTSTRAP.md](HANDOFF_BOOTSTRAP.md).
