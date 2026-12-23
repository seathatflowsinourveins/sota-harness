---
status: accepted
date: 2026-12-23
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

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`, in `default-groups` via `agents`) + `mlflow` (`>=3.18.1`, `evals` group) + the container stack below. This repository uses only SQLite or HTTP tracking stores with MLflow `3.18.1`, which refuses its file store by default. CI verifies the SQLite store offline through a client-scoped `MlflowClient(tracking_uri="sqlite:///...")`, without setting a global tracking URI. `opentelemetry-sdk` `1.46.1` is smoke-tested in an isolated `python -I -B` child process via a scoped `TracerProvider` and `InMemorySpanExporter` in `tests/test_sdk_contracts.py`, without setting a global tracer provider.
- **Container stack:** `configs/observability/compose.yaml` starts the OpenTelemetry Collector (core build `0.167.0`), an MLflow server (`3.18.1`), and Grafana (`13.4.1`). All images are pinned by digest. Docker then ignores the tag, so CI compares the running versions with the manifest.
  - **Loopback only:** Docker publishes `4317` and `4318` (OTLP), `5001` (MLflow), and `3000` (Grafana) on `127.0.0.1`. Inside the project network, MLflow and the collector listen on their container's hostname, and Grafana on every address of its container, which is its default. Docker can't publish a port of a service that listens only on its container's own loopback, so the `127.0.0.1` rule applies to the published address. The contract tests compare both files with the reviewed structure, check each image tag against `UPSTREAM_MANIFEST.toml`, and feed these ports into the OPA policy. This needs Docker Engine `28.3.3` or newer: with some [older](https://docs.docker.com/engine/network/port-publishing/) [releases](https://github.com/moby/moby/security/advisories/GHSA-x4rx-4gw3-53p4), hosts on the same network can reach ports published on `127.0.0.1`.
  - **Data flow:** The collector receives OTLP traces and sends them to MLflow, which [stores them natively](https://mlflow.org/docs/latest/genai/tracing/opentelemetry/ingest/). It has no metrics or log pipeline yet.
  - **Grafana has no data source yet:** None of the three services stores metrics in a form that Grafana can query. A metrics store needs its own decision here.
  - **No logins, no secrets:** MLflow and Grafana have no accounts, so any local process can use them. MLflow refuses [unknown `Host` headers](https://mlflow.org/docs/latest/self-hosting/security/network/), which stops a website from reaching it directly through DNS rebinding. The collector has no such check, so such a website can still add traces through `4318`. Grafana creates no admin account and lets visitors only view.
  - **Tested in CI:** The Linux job starts the stack, checks the published addresses, and follows one trace from the collector into MLflow. The Mac has no container runtime, so nothing starts it there.
  - **Cooldown exemption:** Grafana `13.4.1` (published `2026-12-22T14:37:00Z`) fixes 7 CVEs, listed in `UPSTREAM_MANIFEST.toml` `[layers.L9]`. It is an explicit security-patch exemption that reaches its 7d cooldown on `2026-12-29T14:37:00Z`.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS and published to GitHub Pages via `.github/workflows/pages.yml` (`main` pushes only).
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, and custom HTML/JS dashboards.

## Consequences

- Zero custom frontend maintenance; broken ADR links or nav entries fail CI immediately.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python/releases/tag/v1.46.1) | Apache-2.0 | `1.46.1` | Released 2026-12-04. API and SDK are locked in `uv.lock`. |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/releases/tag/v3.18.1) | Apache-2.0 | `3.18.1` | Released 2026-12-09. Locked in `uv.lock`. |
| [open-telemetry/opentelemetry-collector-releases](https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.167.0) | Apache-2.0 | `0.167.0` | Released 2026-12-11. The core build is enough: the configuration uses only the OTLP receiver and the OTLP/HTTP exporter. |
| [grafana/grafana](https://github.com/grafana/grafana/releases/tag/v13.4.1) | AGPL-3.0-only | `13.4.1` | Released 2026-12-22T14:37:00Z. The release notes list the 7 CVEs. Identifier taken from its `LICENSING.md`. |
| [grafana/alloy](https://github.com/grafana/alloy) | Apache-2.0 | — | Rejected as the collector: its default engine needs a second configuration language, and its engine for standard Collector YAML is still a [public preview](https://grafana.com/docs/alloy/latest/set-up/otel_engine/). |
| [jaegertracing/jaeger](https://github.com/jaegertracing/jaeger) | Apache-2.0 | — | Rejected as the trace store: MLflow already stores the traces next to the evaluations. |
| [grafana/docker-otel-lgtm](https://github.com/grafana/docker-otel-lgtm) | Apache-2.0 | — | Rejected: its README says it is meant for development, demo, and testing environments. |
| [langfuse/langfuse](https://github.com/langfuse/langfuse), [Arize-ai/phoenix](https://github.com/Arize-ai/phoenix) | MIT with commercial `ee/` folders; Elastic-2.0 | — | Rejected on license, taken from their `LICENSE` files. |
| [zensical/zensical](https://github.com/zensical/zensical/releases/tag/v0.1.6) | MIT | `0.1.6` | Released 2026-12-08. Locked in `uv.lock` and run with `--strict` in both CI jobs. |
| [mkdocs/mkdocs](https://github.com/mkdocs/mkdocs) | BSD-2-Clause | — | Rejected. Latest release 2024-08-30. |
| [squidfunk/mkdocs-material](https://github.com/squidfunk/mkdocs-material) | MIT | — | Superseded. Its [README](https://github.com/squidfunk/mkdocs-material/blob/master/README.md) announces end of life on 2027-05-05, with critical fixes and security updates until then, and names Zensical as the successor. |
| [streamlit/streamlit](https://github.com/streamlit/streamlit) | Apache-2.0 | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
| [plotly/dash](https://github.com/plotly/dash) | MIT | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
