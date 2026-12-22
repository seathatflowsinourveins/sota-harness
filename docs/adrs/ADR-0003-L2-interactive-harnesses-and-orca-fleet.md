---
status: accepted
date: 2026-12-21
layer: L2
---

# ADR-0003: Interactive Harnesses and Consolidated Orca Fleet

## Context and Problem Statement

Interactive agent CLIs auto-update independently of lockfile cooldowns, and fragmented bot rosters create routing confusion and stale profile drift.

## Considered Options

- **Upstream-stable per-machine interactive harnesses (`orca`, `claude`, `codex`, `agy`) + `13`-bot consolidated fleet + clean `Read`/`Edit` denies** — Chosen to stop profile drift and modal friction while keeping live auto-updates decoupled from lockfile cooldowns.
- **Lockfile-freezing interactive CLIs on a 7-day lag** — Rejected because desktop/CLI harnesses update independently and create false-red drift.
- **Nested Seatbelt sandbox wrappers over SSH workflows** — Rejected because they broke legitimate remote SSH and GitHub CLI operations.

## Decision Outcome

- Classify interactive harnesses as **upstream-stable per machine** (distinct from 7-day-cooled lockfiles):
  - `stablyai/orca` (observed Mac `1.4.315`)
  - `Claude Code` (`2.1.354`, `configs/claude/settings.template.json` and project-level `.claude/settings.json`)
  - `Codex CLI` (`0.179.0`, `configs/codex/config.template.toml`)
  - `Antigravity` (`AGY 1.6.1`)
- Commit native Claude Code `2.1.354` declarative project assets at the repository root:
  - `.claude/settings.json` pinning `claude-opus-5-6` / `claude-sonnet-5-6`, `effortLevel: "high"`, `fastMode: false`, exact `env` routing keys, zero `sandbox` key, and the `Read`/`Edit` secret-deny baseline matching `configs/claude/settings.template.json` (zero `Write()` rules across `permissions`). Note that project-level `availableModels` requires managed settings for hard runtime enforcement, and that Claude Code ignores a top-level `effortLevel` in user settings for these models. A copy installed at user level needs [`modelSettings`](https://code.claude.com/docs/en/settings-reference) or `/effort` instead.
  - `.claude/agents/sota-architect.md`, `.claude/agents/adversarial-verifier.md`, and `.claude/agents/upstream-researcher.md` pinned to `model: claude-opus-5-6` with a native `effort` field (`xhigh`, `xhigh`, and `high` respectively) and grounded in `AGENTS.md`, `REVIEW.md`, and `UPSTREAM_MANIFEST.toml`.
  - `.mcp.json` strictly wiring `codebase-memory-mcp` and `xerj` over local `stdio` (`<= 3` eager server cap, zero broker/CDP servers).
- Ship Codex task-matched profiles as native `configs/codex/{fast,standard,deep,adversarial}.config.toml` files, copied to `$CODEX_HOME/` and selected with `codex -p <name>`. Codex `0.179.0` refuses `-p <name>` when `config.toml` still has a `[profiles.<name>]` table, so the template has none. The effort matrix is in ADR-0002.
- Cap the cross-host fleet at strictly `13` active Orca bots (`configs/fleet/ORCA_FLEET_MANIFEST.toml`), with `MASTER` (WSL, `claude-opus-5-6` `xhigh`) as single human-facing lead, `MAC MASter` as Mac orchestrator, and `ASTRA-SOTA-ORCHESTRATOR` as Codex orchestrator.
- Disable broken Seatbelt sandbox wrappers in favor of clean native OS isolation plus explicit `Read`/`Edit` secret-deny baselines (covering `.env*`, `age.txt`, `live-age.txt`, and `~/.ssh/id_*`, with zero deprecated `Write()` rules) in the committed repository settings and templates. Installed Mac/WSL profile parity is verified separately, and file-permission rules do not replace shell/OS isolation against indirect shell operations.

## Consequences

- Minimal startup modal friction (Claude Code may still prompt once for first-use project `.mcp.json` approval per native client rules), zero stale bot references, and a version-controlled secret-deny baseline ready to propagate to Mac and WSL Claude profiles.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [stablyai/orca](https://github.com/stablyai/orca/releases/tag/v1.4.315) | MIT | `1.4.315` | Released 2026-12-19. |
| [anthropics/claude-code](https://github.com/anthropics/claude-code/releases/tag/v2.1.354) | Not OSI: [Anthropic Commercial Terms](https://www.anthropic.com/legal/commercial-terms), per its `LICENSE.md` | `2.1.354` | Released 2026-12-21. First-party vendor CLI. |
| [openai/codex](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | Apache-2.0 | `0.179.0` | Released 2026-12-17. |
| [google-antigravity/antigravity-cli](https://github.com/google-antigravity/antigravity-cli/releases/tag/1.6.1) | None declared on GitHub | `1.6.1` | Released 2026-12-18. First-party vendor CLI. |
| [Claude Code permissions](https://code.claude.com/docs/en/permissions) | Vendor docs | — | States that file rules do not cover a subprocess that opens files itself. The vendor's [Bash sandbox](https://code.claude.com/docs/en/sandboxing) is off by default, is not enabled here, and is described there as not being a security boundary. The subprocess gap stays open at repository level. |
| [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) | Vendor docs | — | Documents the `effort` frontmatter field, which overrides the session level. `CLAUDE_CODE_EFFORT_LEVEL` overrides both. |
| [Codex advanced config](https://learn.chatgpt.com/docs/config-file/config-advanced) | Vendor docs | — | Documents profile files. The refusal of a same-name `[profiles.<name>]` table was reproduced with Codex `0.179.0` on 2026-12-22. |

- Versions are the Mac observations in `[layers.L2].observed_mac`, not lockfile pins.
- `Claude Code` and `Antigravity` are not OSI-licensed. They are used as first-party vendor harnesses for their own model families.
