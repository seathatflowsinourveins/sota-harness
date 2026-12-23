---
status: accepted
date: 2026-12-23
layer: L10-L11
---

# ADR-0010: Visualization, Live-Trading Boundary, and Clean Cutover

## Context and Problem Statement

Live trading execution services run on WSL2 and are protected under an active switch freeze until `2026-12-22 21:00 UTC` at the earliest, ending only with the freeze-lift comment on `seathatflowsinourveins/noesis#622`. Merging foundation resets into live trading prematurely risks disrupting active 24/5 lossless position protection.

## Considered Options

- **Keep `L11` live trading isolated in `seathatflowsinourveins/noesis` until post-freeze (`2026-12-22 21:00 UTC` at the earliest, and only after the freeze-lift comment on `seathatflowsinourveins/noesis#622`), then cut over cleanly** — Chosen to protect active 24/5 lossless position supervision while launching `sota-harness` immediately.
- **Force immediate repo reset/cutover during active freeze** — Rejected because it risks disrupting live position protection and paper-switch verification.
- **Retain the 5-container MySQL 8.0 `workspace-local` stack permanently** — Rejected in favor of pure `perspective-dev/perspective` + Grafana post-freeze, with Official TradingView Cloud MCP for personal interactive chart inspection only.

## Decision Outcome

- **Strict Isolation Today:** `sota-harness` remains completely broker-free (`MAC_BROKER_PORTS=0`; forbidden ports `4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`). Live trading custody stays isolated in `seathatflowsinourveins/noesis`, untouched until the freeze-lift comment on `seathatflowsinourveins/noesis#622` (`2026-12-22 21:00 UTC` at the earliest).
- **Freeze-End Signal:** The end of the `noesis` freeze is announced by a comment on `seathatflowsinourveins/noesis#622`, not by the clock alone. Passing `2026-12-22 21:00 UTC` without that comment does not lift the freeze.
- **Visualization Winners:** `perspective-dev/perspective` (`Apache-2.0`) + Grafana + Official TradingView Cloud MCP (`https://mcp.tradingview.com/mcp`, zero CDP `:9223`, personal interactive chart inspection only).
- **Perspective is not deployed:** The container stack in ADR-0009 leaves it out. We found no container image for upstream `5.13.1`, and its command-line tool stops at start. Its server libraries need a host program, for which upstream has [examples](https://github.com/perspective-dev/perspective/tree/v5.13.1/examples) but no package. Its widget and file viewer are made for notebook tools such as JupyterLab. So a shared dashboard would need a program of our own or a copied example. It stays the preferred library, but item 3 of the checklist below needs a new decision if that has not changed by then.
- **TradingView MCP Scope:** Official TradingView Cloud MCP is limited to personal interactive chart inspection. Automated ingestion, shared dashboards, data feeds, and automated or machine-driven trading decisions are prohibited, matching [TradingView's MCP terms](https://www.tradingview.com/mcp/docs/). It must not supply data to Perspective, Grafana, or any `L11` service.
- **Staged Post-Freeze Cutover Checklist (starts only after the freeze-lift comment on `seathatflowsinourveins/noesis#622`):**
  1. Wait for the freeze-lift comment on `seathatflowsinourveins/noesis#622`. Do NOT bulk-drain or close open `noesis` draft PRs; they land in their own reviewed order, starting with the live-supervisor fix. Submit any `sota-harness`-side dependency updates or follow-ups to `noesis` as draft PRs, and coordinate re-enabling WSL `orca-cooled-sync.timer` + `tier0-wsl-env-sync.timer` once `noesis` clears its queue.
  2. Leave live-trading switches alone: `sota-harness` does NOT rename, remove, or alter `noesis` live-trading switches (`LIVE_EXECUTION_ENABLED`). Any live-trading switch change requires an explicit owner decision, its own PR in `seathatflowsinourveins/noesis`, and its own ADR/record inside `noesis`. Resolution of the open live-supervisor P1 findings is scoped solely to the reviewed PR queue inside `noesis`.
  3. Retire the heavy 5-container `workspace-local` MySQL 8.0 stack (`~1.41 GiB` RAM) in favor of pure `perspective-dev/perspective` + Grafana. Official TradingView MCP stays limited to personal interactive chart inspection and does not replace any data feed or shared dashboard.
  4. Decide final clean `noesis-trading` (`L11`) repository layout once live cutover proof passes.
  5. Any live-switch progression needs the owner authorization in item 2 and happens only inside `seathatflowsinourveins/noesis`, strictly through its own `noesis` PR and ADR, after the freeze-lift comment on `seathatflowsinourveins/noesis#622` and queue clearance in the reviewed order of item 1. It is gated on end-to-end verified 24/5 lossless protection (`unprotected_shares_count == 0`, open funded lossless-supervisor P1 findings closed), paired with evidence-backed compounding fine-tuning manifests and living handbook compounding across `SIM -> ungated 24/5 PAPER -> LIVE`. No LLM runs on the synchronous execution hot path; all reflection and handbook compounding stays off it.

## Consequences

- Zero disruption to active 24/5 live lossless protection or ungated 24/5 paper lanes while `sota-harness` establishes a clean zero-legacy `L0`–`L10` foundation immediately.
- Official TradingView Cloud MCP remains a personal viewing aid only. Any automated ingestion, shared dashboard, data feed, or automated trading decision must use a different source whose terms allow it.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [noesis#622 freeze notice](https://github.com/seathatflowsinourveins/noesis/pull/622#issuecomment-7928056195) | Repository evidence | — | Posted 2026-12-21T22:01:42Z. Holds merges to listed `noesis` paths until a further comment there says the paper switch is done. Its 21:00 UTC time is the earliest for re-landing `noesis#621`. |
| [sota-harness PR #2 comment](https://github.com/seathatflowsinourveins/sota-harness/pull/2#issuecomment-7935424878) | Repository evidence | — | Posted 2026-12-22T03:14:21Z. States that the end of the freeze is announced as a comment on `noesis#622`, not by the clock. |
| [perspective-dev/perspective](https://github.com/perspective-dev/perspective/releases/tag/v5.13.1) | Apache-2.0 | — | Active, not archived. Upstream latest `v5.13.1` (`2026-12-16T13:55:39Z`), not installed here. Checked 2026-12-23: Docker Hub has no `perspective-dev/perspective` or `finos/perspective` image, and the repository's only Compose file (`docs/compose.yml`) serves its documentation and a MinIO test store, not Perspective itself. The `perspective` command of [`@perspective-dev/cli`](https://www.npmjs.com/package/@perspective-dev/cli) `5.13.1` stops with `ReferenceError: require is not defined in ES module scope` on Node.js `26.15.1`. By its source, its `host` command would listen on every interface and serve the working directory. The Python wheel contains the [notebook widget and the JupyterLab file viewer](https://github.com/perspective-dev/perspective/blob/v5.13.1/docs/md/how_to/python/jupyterlab.md). |
| [TradingView MCP docs](https://www.tradingview.com/mcp/docs/) | Proprietary service | — | Vendor documentation for the official endpoint, which returns HTTP 401 without sign-in. Its terms limit it to personal use and rule out sharing the data, collecting it for a database or data feed, and automated trading or trading decisions. |
| [ranaroussi/yfinance](https://github.com/ranaroussi/yfinance) | Apache-2.0 | — | Rejected in `[layers.L10_L11].rejected`. Not a license finding. |
| [mementum/backtrader](https://github.com/mementum/backtrader) | GPL-3.0-or-later | — | Rejected in `[layers.L10_L11].rejected`. Last push 2024-08-19. License from its `setup.py`. |
| [polakowo/vectorbt](https://github.com/polakowo/vectorbt) | Apache-2.0 with Commons Clause | — | Rejected in `[layers.L10_L11].rejected`. The Commons Clause restricts selling, so it is not OSI-approved; terms taken from its `LICENSE.md`. |
| [TA-Lib/ta-lib-python](https://github.com/TA-Lib/ta-lib-python) | BSD-2-Clause | — | Rejected in `[layers.L10_L11].rejected`. Not a license finding. |
| [ccxt/ccxt](https://github.com/ccxt/ccxt) | MIT | — | Rejected in `[layers.L10_L11].rejected`. Not a license finding. |
