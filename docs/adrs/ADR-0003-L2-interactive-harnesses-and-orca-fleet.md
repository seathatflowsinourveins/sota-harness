---
status: accepted
date: 2026-12-22
layer: L2
---

# ADR-0003: Interactive Harnesses and Stateless Agentic Loops

## Context and Problem Statement

Interactive agent CLIs auto-update independently of lockfile cooldowns. Long-lived, stateful multi-bot rosters add a second problem: each bot's chat history becomes an unversioned source of truth that drifts from the repository, creates routing confusion, and cannot be reviewed or reproduced.

## Considered Options

- **Upstream-stable per-machine interactive harnesses (`orca`, `claude`, `codex`, `agy`) + stateless task-bound loops in ephemeral worktrees + clean `Read`/`Edit` denies** — Chosen to keep all persistent state in git, GitHub, and ADRs, give every task a cold start, and keep live auto-updates decoupled from lockfile cooldowns.
- **Long-lived stateful `13`-bot consolidated fleet (the previous decision in this ADR)** — Superseded because standing bots accumulate private chat state, stale profiles, and routing overhead, and a reviewer that shares that history is not blind. `13` survives only as a temporary transition cap while the `seathatflowsinourveins/noesis#622` freeze is active.
- **Lockfile-freezing interactive CLIs on a 7-day lag** — Rejected because desktop/CLI harnesses update independently and create false-red drift.
- **Nested Seatbelt sandbox wrappers over SSH workflows** — Rejected because they broke legitimate remote SSH and GitHub CLI operations.

## Decision Outcome

- Classify interactive harnesses as **upstream-stable per machine** (distinct from 7-day-cooled lockfiles):
  - `stablyai/orca` (observed Mac `1.4.315`)
  - `Claude Code` (`2.1.355`, `configs/claude/settings.template.json` and project-level `.claude/settings.json`)
  - `Codex CLI` (`0.179.0`, `configs/codex/config.template.toml`)
  - `Antigravity` (`AGY 1.6.1`)
- Commit native Claude Code `2.1.355` declarative project assets at the repository root:
  - `.claude/settings.json` pinning `claude-opus-5-6` / `claude-sonnet-5-6`, `effortLevel: "high"`, `fastMode: false`, exact `env` routing keys, zero `sandbox` key, and the `Read`/`Edit` secret-deny baseline matching `configs/claude/settings.template.json` (zero `Write()` rules across `permissions`). Note that project-level `availableModels` requires managed settings for hard runtime enforcement, and that Claude Code ignores a top-level `effortLevel` in user settings for these models. A copy installed at user level needs [`modelSettings`](https://code.claude.com/docs/en/settings-reference) or `/effort` instead.
  - `.claude/agents/sota-architect.md`, `.claude/agents/adversarial-verifier.md`, and `.claude/agents/upstream-researcher.md` pinned to `model: claude-opus-5-6` with a native `effort` field (`xhigh`, `xhigh`, and `high` respectively) and grounded in `AGENTS.md`, `REVIEW.md`, and `UPSTREAM_MANIFEST.toml`.
  - `.mcp.json` strictly wiring `codebase-memory-mcp` and `xerj` over local `stdio` (`<= 3` eager server cap, zero broker/CDP servers).
- Ship Codex task-matched profiles as native `configs/codex/{fast,standard,deep,adversarial}.config.toml` files, copied to `$CODEX_HOME/` and selected with `codex -p <name>`. Codex `0.179.0` refuses `-p <name>` when `config.toml` still has a `[profiles.<name>]` table, so the template has none. The effort matrix is in ADR-0002.
- Adopt the **4-plane stateless task-bound agentic loop architecture** (December 2026), declared in `configs/fleet/ORCA_FLEET_MANIFEST.toml` (`topology = "stateless_ephemeral_workers"`):
  1. **Externalized control plane:** The repository, GitHub, and ADRs are the sole persistent state: `AGENTS.md`, `REVIEW.md`, `UPSTREAM_MANIFEST.toml`, and the bounded `ADR-0001`..`ADR-0010`. Bot chats and session memory are never authoritative.
  2. **Deterministic sensor plane (zero LLM):** `just check`, GitHub Actions CI, and OPA decide pass or fail. Scheduling and durable triggers belong to deterministic runners (DBOS per ADR-0004, or Dagster and systemd where a lane already operates them), never to a standing chat agent. This ADR adds no new runtime dependency.
  3. **Ephemeral worker and review plane:** Each task runs in its own isolated worktree (`ephemeral_worktree_lifecycle = "destroy_on_merge_or_close"`), followed by a cold-start opposite-family blind review per ADR-0008 and `REVIEW.md`: `author_family != reviewer_family`, `same_family_waiver_permitted = false`, `cold_start_required = true`, `max_fix_rounds = 2`, and `pass_threshold = "P0=0 AND P1=0"`. Destroy the worktree on merge or close only if it is clean and all its commits are merged or pushed. Count only commits reachable from a merged PR's final head or a branch or PR head still on the remote. Keep worktrees with uncommitted or unpushed work (including ignored results, excluding caches, virtual environments and build output) and flag them for owner review before removal.
     Use the merged PR's final head even after a squash merge and branch deletion. Closing a PR alone is insufficient. `git merge-base --is-ancestor HEAD <head-sha>` must exit 0 for at least one qualifying head. This checks only `HEAD`, so repeat it for each commit left behind on a detached `HEAD`. Fetch the final head first if needed (`git fetch origin refs/pull/<N>/head`) and keep the worktree on any nonzero exit.
  4. **Lane isolation and minimal front door:** `seathatflowsinourveins/sota-harness` owns `L0`–`L10`, `seathatflowsinourveins/noesis` owns `L11`, and `noesis-atelier` is air-gapped. The target topology is `1` thin stateless ecosystem front-door dispatcher (`MASTER`, WSL, `claude-opus-5-6` `xhigh`) plus `1` air-gapped personal studio bot (`ATELIER-MASTER`).
- Bound the transition: `transition_freeze_active_bot_cap = 13` is a ceiling, not a target, and applies strictly while the `seathatflowsinourveins/noesis#622` freeze is active (ADR-0010). Consolidation to the target topology starts only after the explicit freeze-lift comment on `seathatflowsinourveins/noesis#622`, not by the clock alone.
- Use subagents for task-bound delegation inside a session. Claude Code agent teams are experimental and disabled by default upstream, and the committed settings do not enable them; `openai/symphony` stays an architectural reference only (ADR-0004).
- Disable broken Seatbelt sandbox wrappers in favor of clean native OS isolation plus explicit `Read`/`Edit` secret-deny baselines (covering `.env*`, `age.txt`, `live-age.txt`, and `~/.ssh/id_*`, with zero deprecated `Write()` rules) in the committed repository settings and templates, and keep `mac_broker_ports = 0`. Installed Mac/WSL profile parity is verified separately, and file-permission rules do not replace shell/OS isolation against indirect shell operations.

## Consequences

- `just install-hooks` runs `prek install`, and `just sync-codex-profiles` assumes an idle destination. `just doctor` compares profiles and Claude permission settings and validates gateway and prek configs. It also checks that `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md` and `~/.gemini/GEMINI.md` are links to the one host charter `~/.agents/CHARTER.md`, that Ollama serves the pinned embedding model and no model with another digest (ADR-0002), and, on the Mac only, that the current user has no listener on a forbidden broker port (ADR-0010) and none outside loopback on Ollama's port. It does not check the charter in a `CODEX_HOME` or `CLAUDE_CONFIG_DIR` folder, the listeners of other users, or any listener on the WSL host. It cannot establish runtime enforcement.
- Any worker can be destroyed and replaced without losing state, and every decision is reviewable in git. Each task re-reads its context from the repository. Worktrees with uncommitted or unpushed work stay in place for owner review even after merge or close.
- Long-lived multi-bot rosters no longer define the architecture. Up to `13` existing bots may stay active until the freeze-lift comment on `seathatflowsinourveins/noesis#622`, so live `L11` protection is not disturbed by fleet consolidation. After that comment, a follow-up PR retires the transition cap and its contract assertions.
- The contract tests and CI verify the declared topology and its parity with `UPSTREAM_MANIFEST.toml`. They do not observe which bots or worktrees are actually running on Mac or WSL.
- Minimal startup modal friction (Claude Code may still prompt once for first-use project `.mcp.json` approval per native client rules), zero stale bot references, and a version-controlled secret-deny baseline ready to propagate to Mac and WSL Claude profiles.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [stablyai/orca](https://github.com/stablyai/orca/releases/tag/v1.4.315) | MIT | `1.4.315` | Released 2026-12-19. |
| [anthropics/claude-code](https://github.com/anthropics/claude-code/releases/tag/v2.1.355) | Not OSI: [Anthropic Commercial Terms](https://www.anthropic.com/legal/commercial-terms), per its `LICENSE.md` | `2.1.355` | Released 2026-12-22. First-party vendor CLI. |
| [openai/codex](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | Apache-2.0 | `0.179.0` | Released 2026-12-17. |
| [google-antigravity/antigravity-cli](https://github.com/google-antigravity/antigravity-cli/releases/tag/1.6.1) | None declared on GitHub | `1.6.1` | Released 2026-12-18. First-party vendor CLI. |
| [Claude Code permissions](https://code.claude.com/docs/en/permissions) | Vendor docs | — | States that file rules do not cover a subprocess that opens files itself. The vendor's [Bash sandbox](https://code.claude.com/docs/en/sandboxing) is off by default, is not enabled here, and is described there as not being a security boundary. The subprocess gap stays open at repository level. |
| [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) | Vendor docs | — | Isolated context and task-bound subagent execution; documents the `effort` frontmatter field, which overrides the session level (`CLAUDE_CODE_EFFORT_LEVEL` overrides both). |
| [Codex advanced config](https://learn.chatgpt.com/docs/config-file/config-advanced) | Vendor docs | — | Documents profile files. The refusal of a same-name `[profiles.<name>]` table was reproduced with Codex `0.179.0` on 2026-12-22. |
| [Claude Code agent teams](https://code.claude.com/docs/en/agent-teams) | Vendor docs | — | Coordinator-dispatched multi-agent team patterns. |
| [OpenAI Harness Engineering](https://openai.com/index/harness-engineering/) | Vendor engineering report | — | Repository-as-system-of-record, deterministic checks, and ephemeral agent loop practices. |
| [openai/symphony](https://github.com/openai/symphony) | Apache-2.0 | — | Architectural reference only (pushed 2026-09-15); not adopted as a runtime dependency per ADR-0004. |

- Versions are the Mac observations in `[layers.L2].observed_mac`, not lockfile pins.
- `Claude Code` and `Antigravity` are not OSI-licensed. They are used as first-party vendor harnesses for their own model families.
