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

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`, in `default-groups` via `agents`, zero production exporters/configs committed yet) + `mlflow` (`>=3.18.1`, `evals` group) + `grafana/grafana` (deferred, unpinned, strictly `127.0.0.1` once configured). This repository uses only SQLite or HTTP tracking stores with MLflow `3.18.1`, which refuses its file store by default. CI verifies the SQLite store offline through a client-scoped `MlflowClient(tracking_uri="sqlite:///...")`, without setting a global tracking URI. `opentelemetry-sdk` `1.46.1` is smoke-tested in an isolated `python -I -B` child process via a scoped `TracerProvider` and `InMemorySpanExporter` in `tests/test_sdk_contracts.py`, without setting a global tracer provider.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS, where `lychee` (`0.24.2`, `Apache-2.0 OR MIT`) then checks the relative links of the built site offline, under its published path `sota-harness/` (`zensical --strict` passes with a nav entry that leads to no page), and published to GitHub Pages via `.github/workflows/pages.yml` (`main` pushes only).
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, and custom HTML/JS dashboards.

## Consequences

- Zero custom frontend maintenance; `just docs` and CI fail on dead relative links and nav entries that `lychee` finds in the built pages. Among other things, it doesn't check links with a full URL, including those of this site, links in code samples, the `src` of a `<script>`, links marked `nofollow`, most relative links with an `@`, a CSS `@import` without `url()`, URLs in a `style` attribute, or `404.html`. It doesn't notice a slash after a file name, or, on macOS, wrong letter case. It looks up `file://` addresses on the machine that runs it. It also refuses some links that work, such as one to a page without its `.html` ending, which GitHub Pages does serve, one that starts with `//`, a root-relative link to another site on the same host, and a full URL with an impossible host or port, such as the word `PORT` instead of a number. It runs in a temporary folder, so it reads no settings from the repository.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python/releases/tag/v1.46.1) | Apache-2.0 | `1.46.1` | Released 2026-12-04. API and SDK are locked in `uv.lock`. |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/releases/tag/v3.18.1) | Apache-2.0 | `3.18.1` | Released 2026-12-09. Locked in `uv.lock`. |
| [grafana/grafana](https://github.com/grafana/grafana/releases/tag/v13.4.0) | AGPL-3.0-only | — | Deferred; upstream latest `v13.4.0` (`2026-12-08T15:30:18Z`). Identifier taken from its `LICENSING.md`. No Grafana config is committed here yet. |
| [zensical/zensical](https://github.com/zensical/zensical/releases/tag/v0.1.6) | MIT | `0.1.6` | Released 2026-12-08. Locked in `uv.lock` and run with `--strict` in both CI jobs. |
| [lycheeverse/lychee](https://github.com/lycheeverse/lychee/releases/tag/lychee-v0.24.2) | Apache-2.0 OR MIT | `0.24.2` | License from its `Cargo.toml`. Released 2026-05-01, the latest stable release. Both `mise.lock` digests match the GitHub release assets. On 2026-12-22 it reported dead nav entries (missing, hidden, excluded, `404.md`), a dead page link, and a dead heading link that this repository's docs were given on purpose. |
| [wjdp/htmltest](https://github.com/wjdp/htmltest) | MIT | — | Rejected as a link checker: latest release 2022-11-04. |
| [raviqqe/muffet](https://github.com/raviqqe/muffet) | MIT | — | Rejected as a link checker: it crawls a running web server instead of reading the built files. |
| [JustinBeckwith/linkinator](https://github.com/JustinBeckwith/linkinator) | MIT | — | Rejected as a link checker: it starts a local web server to check local files, while `lychee` reads them directly. |
| [mkdocs/mkdocs](https://github.com/mkdocs/mkdocs) | BSD-2-Clause | — | Rejected. Latest release 2024-08-30. |
| [squidfunk/mkdocs-material](https://github.com/squidfunk/mkdocs-material) | MIT | — | Superseded. Its [README](https://github.com/squidfunk/mkdocs-material/blob/master/README.md) announces end of life on 2027-05-05, with critical fixes and security updates until then, and names Zensical as the successor. |
| [streamlit/streamlit](https://github.com/streamlit/streamlit) | Apache-2.0 | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
| [plotly/dash](https://github.com/plotly/dash) | MIT | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
