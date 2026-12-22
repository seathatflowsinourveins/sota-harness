---
status: accepted
date: 2026-12-22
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

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`, in `default-groups` via `agents`, zero production exporters/configs committed yet) + `mlflow` (`>=3.18.1`, `evals` group) + `grafana/grafana` (deferred, unpinned, strictly `127.0.0.1` once configured). This repository uses only SQLite or HTTP tracking stores with MLflow `3.18.1`, which refuses its file store by default. CI verifies the SQLite store offline through a client-scoped `MlflowClient(tracking_uri="sqlite:///...")`, without setting a global tracking URI. `opentelemetry-sdk` `1.46.1` is smoke-tested in an isolated `python -I -B` child process via a scoped `TracerProvider` and `InMemorySpanExporter` in `tests/test_sdk_contracts.py`, without setting a global tracer provider.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS and published to GitHub Pages via `.github/workflows/pages.yml` (`main` pushes only).
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, and custom HTML/JS dashboards.

## Consequences

- Zero custom frontend maintenance; a broken ADR link, or a nav entry that is not the exact path of a Markdown file in `docs/`, fails CI immediately.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python/releases/tag/v1.46.1) | Apache-2.0 | `1.46.1` | Released 2026-12-04. API and SDK are locked in `uv.lock`. |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/releases/tag/v3.18.1) | Apache-2.0 | `3.18.1` | Released 2026-12-09. Locked in `uv.lock`. |
| [grafana/grafana](https://github.com/grafana/grafana/releases/tag/v13.4.0) | AGPL-3.0-only | — | Deferred; upstream latest `v13.4.0` (`2026-12-08T15:30:18Z`). Identifier taken from its `LICENSING.md`. No Grafana config is committed here yet. |
| [zensical/zensical](https://github.com/zensical/zensical/releases/tag/v0.1.6) | MIT | `0.1.6` | Released 2026-12-08. Locked in `uv.lock` and run with `--strict` in both CI jobs. |
| [mkdocs/mkdocs](https://github.com/mkdocs/mkdocs) | BSD-2-Clause | — | Rejected. Latest release 2024-08-30. |
| [squidfunk/mkdocs-material](https://github.com/squidfunk/mkdocs-material) | MIT | — | Superseded. Its [README](https://github.com/squidfunk/mkdocs-material/blob/master/README.md) announces end of life on 2027-05-05, with critical fixes and security updates until then, and names Zensical as the successor. |
| [streamlit/streamlit](https://github.com/streamlit/streamlit) | Apache-2.0 | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
| [plotly/dash](https://github.com/plotly/dash) | MIT | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
