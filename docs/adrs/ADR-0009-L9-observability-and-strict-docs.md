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

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`) + `mlflow` (`>=3.18.1`) + `grafana/grafana` strictly bound to `127.0.0.1`.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS.
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, and custom HTML/JS dashboards.

## Consequences

- Zero custom frontend maintenance; broken ADR links or nav entries fail CI immediately.
