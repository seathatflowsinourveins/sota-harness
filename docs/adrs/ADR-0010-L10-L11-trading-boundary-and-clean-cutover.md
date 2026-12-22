---
status: accepted
date: 2026-12-21
layer: L10-L11
---

# ADR-0010: Visualization, Live-Trading Boundary, and Clean Cutover

## Context and Problem Statement

Live trading execution services run on WSL2 and are protected under an active switch freeze until `2026-12-22 21:00 UTC` at the earliest, ending only with the freeze-lift comment on `seathatflowsinourveins/noesis#622`. Merging foundation resets into live trading prematurely risks disrupting active 24/5 lossless position protection.

## Considered Options

- **Keep `L11` live trading isolated in `seathatflowsinourveins/noesis` until post-freeze (`2026-12-22 21:00 UTC` at the earliest, and only after the freeze-lift comment on `seathatflowsinourveins/noesis#622`), then cut over cleanly** — Chosen to protect active 24/5 lossless position supervision while launching `sota-harness` immediately.
- **Force immediate repo reset/cutover during active freeze** — Rejected because it risks disrupting live position protection and paper-switch verification.
- **Retain the 5-container MySQL 8.0 `workspace-local` stack permanently** — Rejected in favor of pure `perspective-dev/perspective` + Grafana + Official TradingView Cloud MCP post-freeze.

## Decision Outcome

- **Strict Isolation Today:** `sota-harness` remains completely broker-free (`MAC_BROKER_PORTS=0`; forbidden ports `4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`). Live trading custody stays isolated in `seathatflowsinourveins/noesis`, untouched until the freeze-lift comment on `seathatflowsinourveins/noesis#622` (`2026-12-22 21:00 UTC` at the earliest).
- **Freeze-End Signal:** The end of the `noesis` freeze is announced by a comment on `seathatflowsinourveins/noesis#622`, not by the clock alone. Passing `2026-12-22 21:00 UTC` without that comment does not lift the freeze.
- **Visualization Winners:** `perspective-dev/perspective` (`Apache-2.0`) + Grafana + Official TradingView Cloud MCP (`https://mcp.tradingview.com/mcp`, zero CDP `:9223`).
- **Staged Post-Freeze Cutover Checklist (starts only after the freeze-lift comment on `seathatflowsinourveins/noesis#622`):**
  1. Wait for the freeze-lift comment on `seathatflowsinourveins/noesis#622`. Do NOT bulk-drain or close open `noesis` draft PRs; they land in their own reviewed order, starting with the live-supervisor fix. Submit any `sota-harness`-side dependency updates or follow-ups to `noesis` as draft PRs, and coordinate re-enabling WSL `orca-cooled-sync.timer` + `tier0-wsl-env-sync.timer` once `noesis` clears its queue.
  2. Leave live-trading switches alone: `sota-harness` does NOT rename, remove, or alter `noesis` live-trading switches (`LIVE_EXECUTION_ENABLED`). Any live-trading switch change requires an explicit owner decision, its own PR in `seathatflowsinourveins/noesis`, and its own ADR/record inside `noesis`. Resolution of the open live-supervisor P1 findings is scoped solely to the reviewed PR queue inside `noesis`.
  3. Retire the heavy 5-container `workspace-local` MySQL 8.0 stack (`~1.41 GiB` RAM) in favor of pure `perspective-dev/perspective` + Grafana + Official TradingView MCP.
  4. Decide final clean `noesis-trading` (`L10`–`L11`) repository layout once live cutover proof passes.

## Consequences

- Zero disruption to active 24/5 live lossless protection or ungated 24/5 paper lanes while `sota-harness` establishes a clean zero-legacy `L0`–`L10` foundation immediately.
