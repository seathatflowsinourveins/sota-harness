---
status: accepted
date: 2026-12-21
layer: L9
---

# ADR-0009: Observability and Strict Documentation

## Context and Problem Statement

Custom HTML status dashboards and relaxed documentation builds drift rapidly and create visual maintenance debt.

## Considered Options

- **OpenTelemetry (`1.46.1`) + `mlflow` (`3.18.1`) + `grafana` (loopback `127.0.0.1`) + `zensical --strict` (`0.1.6`)** — Chosen for standards-based telemetry and zero-drift documentation.
- **Custom HTML/JS status portals (`streamlit`, `dash`, hand-rolled viewers)** — Rejected due to maintenance debt and XSS/exposure surface.
- **Legacy `mkdocs` / `mkdocs-material`** — Superseded by `zensical`.

## Decision Outcome

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`) + `mlflow` (`>=3.18.1`, exercised offline against temporary `sqlite:///` in `pytest`; no repo config hardcodes an MLflow server URI yet, and no separate OTLP exporter dependency is added) + `grafana/grafana` strictly bound to `127.0.0.1`.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS.
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, and custom HTML/JS dashboards.

## Consequences

- Zero custom frontend maintenance; broken ADR links or nav entries fail CI immediately.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python/releases/tag/v1.46.1) | Apache-2.0 | `1.46.1` | Released 2026-12-04. API and SDK are locked in `uv.lock`. |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/releases/tag/v3.18.1) | Apache-2.0 | `3.18.1` | Released 2026-12-09. Locked in `uv.lock`; `pytest` checks temporary `sqlite:///` offline. Owner-reported WSL host endpoint forwarded at `127.0.0.1:15000` returned `/health` `OK` and answered `mlflow.search_experiments()` on 2026-12-22 (not tracked in repo config or reproduced in CI). |
| [grafana/grafana](https://github.com/grafana/grafana) | AGPL-3.0-only | — | Identifier taken from its `LICENSING.md`. No Grafana config is committed here yet. |
| [zensical/zensical](https://github.com/zensical/zensical/releases/tag/v0.1.6) | MIT | `0.1.6` | Released 2026-12-08. Locked in `uv.lock` and run with `--strict` in both CI jobs. |
| [mkdocs/mkdocs](https://github.com/mkdocs/mkdocs) | BSD-2-Clause | — | Rejected. Latest release 2024-08-30. |
| [squidfunk/mkdocs-material](https://github.com/squidfunk/mkdocs-material) | MIT | — | Superseded. Its [README](https://github.com/squidfunk/mkdocs-material/blob/master/README.md) announces end of life on 2027-05-05, with critical fixes and security updates until then, and names Zensical as the successor. |
| [streamlit/streamlit](https://github.com/streamlit/streamlit) | Apache-2.0 | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
| [plotly/dash](https://github.com/plotly/dash) | MIT | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
