---
status: accepted
date: 2026-12-23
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
  - `stablyai/orca` (observed Mac `1.4.319`)
  - `Claude Code` (`2.1.357`, `configs/claude/settings.template.json` and project-level `.claude/settings.json`)
  - `Codex CLI` (`0.179.0`, `configs/codex/config.template.toml`)
  - `Antigravity` (`AGY 1.6.1`)
- Commit native Claude Code `2.1.357` declarative project assets at the repository root:
  - `.claude/settings.json` pinning `claude-opus-5-6` / `claude-sonnet-5-6`, `effortLevel: "high"`, `fastMode: false`, exact `env` routing keys, zero `sandbox` key, zero deprecated `advisorModel` key (retired upstream starting `2027-01-05 UTC` per [vendor advisor docs](https://code.claude.com/docs/en/advisor)), and the `Read`/`Edit` secret-deny baseline matching `configs/claude/settings.template.json` (zero `Write()` rules across `permissions`). Broad literal `Bash(*:<port>*)` denies are intentionally omitted: upstream permission docs note literal Bash rules are not a security boundary, and our repo assessment treats bare port wildcards as fragile (miss variable expansion and block benign text such as longer port numbers), so OS/network isolation plus `mac_broker_ports = 0` remain the boundary. Note that `availableModelsMatch` is managed-only (`"exact"` makes each model ID permit only the version it names, whereas the default `"prefix"` also permits later versions that extend it). Separately, `enforceAvailableModels: true` applies a non-empty `availableModels` list to the `/model` `Default` option (scope: any file, or managed-only when managed settings are deployed), and Claude Code ignores a top-level `effortLevel` in user settings for these models; a copy installed at user level needs [`modelSettings`](https://code.claude.com/docs/en/settings-reference) or `/effort` instead.
  - `.claude/agents/sota-architect.md`, `.claude/agents/adversarial-verifier.md`, and `.claude/agents/upstream-researcher.md` pinned to `model: claude-opus-5-6` with a native `effort` field (`xhigh`, `xhigh`, and `high` respectively) and grounded in `AGENTS.md`, `REVIEW.md`, and `UPSTREAM_MANIFEST.toml`.
  - `.mcp.json` strictly wiring `codebase-memory-mcp` and `xerj` over local `stdio` (`<= 3` eager server cap, zero broker/CDP servers).
- Match each rule to the native Claude Code `2.1.357` layer built for it, following current vendor guidance:
    1. `CLAUDE.md` holds standing facts. Here it only imports `AGENTS.md`.
    2. `.claude/skills/` holds workflows loaded on demand. The committed one is the verification workflow, `.claude/skills/verify/SKILL.md` (ADR-0008). Claude can skip a skill, so CI stays the gate.
    3. `.claude/agents/` holds subagents that run in isolated context (the three above).
    4. `settings.json` and the `prek` Git hooks hold deterministic rules. The committed settings enforce permission denies and define no Claude Code `hooks`.
    5. `/code-review` checks each change, and `/eval-builder` tests `REVIEW.md` rules against past bugs once there are enough past PRs (ADR-0008). Neither replaces the opposite-family review.
- Ship Codex task-matched profiles as native `configs/codex/{fast,standard,deep,adversarial}.config.toml` files, copied to `$CODEX_HOME/` and selected with `codex -p <name>`. Codex `0.179.0` refuses `-p <name>` when `config.toml` still has a `[profiles.<name>]` table, so the template has none. The effort matrix is in ADR-0002.
- Adopt the **4-plane stateless task-bound agentic loop architecture** (December 2026), declared in `configs/fleet/ORCA_FLEET_MANIFEST.toml` (`topology = "stateless_ephemeral_workers"`):
  1. **Externalized control plane:** The repository, GitHub, and ADRs are the sole persistent state: `AGENTS.md`, `REVIEW.md`, `UPSTREAM_MANIFEST.toml`, and the bounded `ADR-0001`..`ADR-0010`. Bot chats and session memory are never authoritative.
  2. **Deterministic sensor plane (zero LLM):** `just check`, GitHub Actions CI, and OPA decide pass or fail. Scheduling and durable triggers belong to deterministic runners (DBOS per ADR-0004, or Dagster and systemd where a lane already operates them), never to a standing chat agent. This ADR adds no new runtime dependency.
  3. **Ephemeral worker and review plane:** Each task runs in its own isolated worktree (`ephemeral_worktree_lifecycle = "destroy_on_merge_or_close"`), followed by a cold-start opposite-family blind review per ADR-0008 and `REVIEW.md`: `author_family != reviewer_family`, `same_family_waiver_permitted = false`, `cold_start_required = true`, `max_fix_rounds = 2`, and `pass_threshold = "P0=0 AND P1=0"`. Destroy the worktree on merge or close only if it is clean and all its commits are merged or pushed. Count only commits reachable from a merged PR's final head or a branch or PR head still on the remote. Keep worktrees with uncommitted or unpushed work (including ignored results, excluding caches, virtual environments and build output) and flag them for owner review before removal.
     Use the merged PR's final head even after a squash merge and branch deletion. Closing a PR alone is insufficient. `git merge-base --is-ancestor HEAD <head-sha>` must exit 0 for at least one qualifying head. This checks only `HEAD`, so repeat it for each commit left behind on a detached `HEAD`. Fetch the final head first if needed (`git fetch origin refs/pull/<N>/head`) and keep the worktree on any nonzero exit.
  4. **Lane isolation and minimal front door:** `seathatflowsinourveins/sota-harness` owns `L0`–`L10`, `seathatflowsinourveins/noesis` owns `L11`, and `noesis-atelier` is air-gapped. The target topology is `1` thin stateless ecosystem front-door dispatcher (`MASTER`, WSL, `claude-opus-5-6` `xhigh`) and `0` standing air-gapped bots. The owner archived the personal studio bot (`ATELIER-MASTER`) on 2026-12-22 and can reopen it. The `noesis-atelier` lane stays declared and air-gapped.
- **Mac Orca paired-runtime bind exception:** the Orca runtime on the Mac may listen on port `6768` of the host's private Tailscale `utun` interface (CGNAT `100.64.0.0/10`), never on `0.0.0.0` or a LAN address. This is the only `L2` exception to the loopback-only rule, and it exists solely for paired Mac↔WSL remote orchestration. `mac_broker_ports = 0` still holds, with zero broker or CDP ports.
    - Pin the address: `orca serve --port 6768 --bind <tailscale-ip> --no-pairing --refuse-public`.
    - The pin is required. Without `--bind`, `orca serve` `1.4.319` listens on `0.0.0.0` from startup. The desktop app without `serve` starts on loopback, but moves to `0.0.0.0` as soon as a network pairing link is created, and starts there once such a device has connected. Both states are outside this exception.
    - The exception is defined only here. `AGENTS.md` rule 3 and the `REVIEW.md` bind check point to it.
- Bound the transition: `transition_freeze_active_bot_cap = 13` is a ceiling, not a target, and applies strictly while the `seathatflowsinourveins/noesis#622` freeze is active (ADR-0010). Consolidation of the remaining bots to the target topology starts only after the explicit freeze-lift comment on `seathatflowsinourveins/noesis#622`, not by the clock alone. The archive of `ATELIER-MASTER` is an owner decision in another lane, outside this hold.
- Use subagents for task-bound delegation inside a session. Claude Code agent teams are experimental and disabled by default upstream, and the committed settings do not enable them; `openai/symphony` stays an architectural reference only (ADR-0004).
- Disable broken Seatbelt sandbox wrappers in favor of clean native OS isolation plus explicit `Read`/`Edit` secret-deny baselines (covering `.env*`, `age.txt`, `live-age.txt`, and `~/.ssh/id_*`, with zero deprecated `Write()` rules) in the committed repository settings and templates, and keep `mac_broker_ports = 0`. Installed Mac/WSL profile parity is verified separately, and file-permission rules do not replace shell/OS isolation against indirect shell operations.

## Consequences

- `just install-hooks` runs `prek install`, and `just sync-codex-profiles` assumes an idle destination. `just doctor` compares profiles and Claude permission settings and validates gateway and prek configs. It also checks that `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md` and `~/.gemini/GEMINI.md` are links to the one host charter `~/.agents/CHARTER.md`, and that the local Ollama has the pinned embedding model and only models with a pinned digest (ADR-0002). It does not check the charter in a `CODEX_HOME` or `CLAUDE_CONFIG_DIR` folder, or any listening port. It cannot establish runtime enforcement.
- Any worker can be destroyed and replaced without losing state, and every decision is reviewable in git. Each task re-reads its context from the repository. Worktrees with uncommitted or unpushed work stay in place for owner review even after merge or close.
- Long-lived multi-bot rosters no longer define the architecture. Up to `13` existing bots may stay active until the freeze-lift comment on `seathatflowsinourveins/noesis#622`, so live `L11` protection is not disturbed by fleet consolidation. After that comment, a follow-up PR retires the transition cap and its contract assertions.
- The contract tests and CI verify the declared topology and its parity with `UPSTREAM_MANIFEST.toml`. They do not observe which bots or worktrees are actually running on Mac or WSL.
- Minimal startup modal friction (Claude Code may still prompt once for first-use project `.mcp.json` approval per native client rules), zero stale bot references, and a version-controlled secret-deny baseline ready to propagate to Mac and WSL Claude profiles.

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [stablyai/orca](https://github.com/stablyai/orca/releases/tag/v1.4.319) | MIT | `1.4.319` | Observed Mac version (released 2026-12-22T11:31:19Z). |
| [Orca remote servers](https://github.com/stablyai/orca/blob/v1.4.319/docs/site/content/docs/remote-servers.mdx) | MIT | `1.4.319` | Documents Tailscale pairing, `--bind <literal-ip>`, and `--refuse-public`. The source shows that a [pinned bind is never widened](https://github.com/stablyai/orca/blob/v1.4.319/src/main/runtime/rpc/server/runtime-rpc-network-exposure.ts) and what an unpinned start uses, both [by default](https://github.com/stablyai/orca/blob/v1.4.319/src/main/startup/serve-launch/serve-pinned-bind-host.ts) and [after a device has connected](https://github.com/stablyai/orca/blob/v1.4.319/src/main/runtime/rpc/server/runtime-rpc-lifecycle.ts). On 2026-12-22 the Mac runtime was running with these flags, and its only listener on `6768` was the Tailscale address. |
| [anthropics/claude-code](https://github.com/anthropics/claude-code/releases/tag/v2.1.357) | Not OSI: [Anthropic Commercial Terms](https://www.anthropic.com/legal/commercial-terms), per its `LICENSE.md` | `2.1.357` | Checked 2026-12-23. Released 2026-12-23T03:05:04Z. First-party vendor CLI. |
| [openai/codex](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | Apache-2.0 | `0.179.0` | Released 2026-12-17T22:51:58Z. |
| [google-antigravity/antigravity-cli](https://github.com/google-antigravity/antigravity-cli/releases/tag/1.6.1) | None declared on GitHub | `1.6.1` | Observed Mac version (released 2026-12-18). Upstream latest as of 2026-12-22: [`1.6.2`](https://github.com/google-antigravity/antigravity-cli/releases/tag/1.6.2) (`2026-12-22T07:01:46Z`). |
| [Claude Code advisor deprecation](https://code.claude.com/docs/en/advisor) | Vendor docs | — | Deprecated; turns off `2027-01-05 UTC` for Claude subscriptions and Console accounts (`2027-01-20 UTC` Enterprise AWS Marketplace / cloud). `advisorModel` removed from both templates. |
| [Getting the most out of Opus 5.6](https://claude.dev/blog/getting-the-most-out-of-opus-5-6/) | Vendor article | — | Published 2026-12-21; informs task-matched effort routing and explicit verification caps. |
| [Rethinking Claude Code best practices](https://claude.dev/blog/rethinking-claude-code-best-practices/) | Vendor article | — | Published 2026-12-16; setup-level deterministic gates and deny rules over prompt rituals. |
| [Unhobbling agent harnesses](https://claude.dev/blog/unhobbling-agent-harnesses/) | Vendor article | — | Published 2026-12-08; prune verification-ritual scaffolding (`double-check` overhead) on frontier models. |
| [Claude Code permissions](https://code.claude.com/docs/en/permissions) | Vendor docs | — | States that file rules do not cover a subprocess that opens files itself. The vendor's [Bash sandbox](https://code.claude.com/docs/en/sandboxing) is off by default, is not enabled here, and is described there as not being a security boundary. The subprocess gap stays open at repository level. |
| [Claude Code subagents](https://code.claude.com/docs/en/sub-agents) | Vendor docs | — | Isolated context and task-bound subagent execution; documents the `effort` frontmatter field, which overrides the session level (`CLAUDE_CODE_EFFORT_LEVEL` overrides both). |
| [Extend Claude Code](https://code.claude.com/docs/en/features-overview) | Vendor docs | — | Says when to use `CLAUDE.md`, skills, subagents, and hooks. States that an instruction in `CLAUDE.md` or a skill is a request, while a blocking hook is enforcement. |
| [/code-review](https://code.claude.com/docs/en/code-review-local) and [/eval-builder](https://code.claude.com/docs/en/eval-builder) | Vendor docs | — | Local review of a branch, and evals that replay past pull requests to tune `REVIEW.md`. `/eval-builder` is in public beta. |
| [Codex advanced config](https://learn.chatgpt.com/docs/config-file/config-advanced) | Vendor docs | — | Documents profile files. The refusal of a same-name `[profiles.<name>]` table was reproduced with Codex `0.179.0` on 2026-12-22. |
| [Claude Code agent teams](https://code.claude.com/docs/en/agent-teams) | Vendor docs | — | Coordinator-dispatched multi-agent team patterns. |
| [OpenAI Harness Engineering](https://openai.com/index/harness-engineering/) | Vendor engineering report | — | Repository-as-system-of-record, deterministic checks, and ephemeral agent loop practices. |
| [openai/symphony](https://github.com/openai/symphony) | Apache-2.0 | — | Architectural reference only (pushed 2026-09-15); not adopted as a runtime dependency per ADR-0004. |

- Versions are the Mac observations in `[layers.L2].observed_mac`, not lockfile pins.
- `Claude Code` and `Antigravity` are not OSI-licensed. They are used as first-party vendor harnesses for their own model families.
