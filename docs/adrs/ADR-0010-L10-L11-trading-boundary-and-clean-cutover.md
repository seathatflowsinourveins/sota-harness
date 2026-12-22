---
status: accepted
date: 2026-12-21
layer: L10-L11
---

# ADR-0010: Visualization, Live-Trading Boundary, and Clean Cutover

## Context and Problem Statement

Live trading execution services run on WSL2 and are protected under an active switch freeze until `2026-12-22 21:00 UTC`. Merging foundation resets into live trading prematurely risks disrupting active 24/5 lossless position protection.

## Considered Options

- **Keep `L11` live trading isolated in `seathatflowsinourveins/noesis` until post-freeze (`> 2026-12-22 21:00 UTC`), then cut over cleanly** — Chosen to protect active 24/5 lossless position supervision while launching `sota-harness` immediately.
- **Force immediate repo reset/cutover during active freeze** — Rejected because it risks disrupting live position protection and paper-switch verification.
- **Retain the 5-container MySQL 8.0 `workspace-local` stack permanently** — Rejected in favor of pure `perspective-dev/perspective` + Grafana + Official TradingView Cloud MCP post-freeze.

## Decision Outcome

- **Strict Isolation Today:** `sota-harness` remains completely broker-free (`MAC_BROKER_PORTS=0`; forbidden ports `4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`). Live trading custody stays isolated in `seathatflowsinourveins/noesis` untouched until `2026-12-22 21:00 UTC`.
- **Visualization Winners:** `perspective-dev/perspective` (`Apache-2.0`) + Grafana + Official TradingView Cloud MCP (`https://mcp.tradingview.com/mcp`, zero CDP `:9223`).
- **Staged Post-Freeze Cutover Checklist (`> 2026-12-22 21:00 UTC`):**
  1. Drain open `noesis` draft PRs cleanly and re-enable WSL `orca-cooled-sync.timer` + `tier0-wsl-env-sync.timer`.
  2. Close the `9` open funded lossless-supervisor P1 findings and replace confusing `LIVE_EXECUTION_ENABLED=false` naming friction with clean `TIER0_LIVE_*` 24/5 lossless-protection switches.
  3. Retire the heavy 5-container `workspace-local` MySQL 8.0 stack (`~1.41 GiB` RAM) in favor of pure `perspective-dev/perspective` + Grafana + Official TradingView MCP.
  4. Decide final clean `noesis-trading` (`L10`–`L11`) repository layout once live cutover proof passes.

## Consequences

- Zero disruption to active 24/5 live lossless protection or ungated 24/5 paper lanes while `sota-harness` establishes a clean zero-legacy `L0`–`L10` foundation immediately.
