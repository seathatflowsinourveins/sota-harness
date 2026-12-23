---
status: accepted
date: 2026-12-23
layer: L9
---

# ADR-0009: Observability and Strict Documentation

## Context and Problem Statement

Custom HTML status dashboards and relaxed documentation builds drift rapidly and create visual maintenance debt.

## Considered Options

- **OpenTelemetry (`1.46.1`) + `mlflow` + `grafana` (loopback `127.0.0.1`) + `zensical --strict` (`0.1.6`)** — Chosen for standards-based telemetry and zero-drift documentation.
- **Custom HTML/JS status portals (`streamlit`, `dash`, hand-rolled viewers)** — Rejected due to maintenance debt and XSS/exposure surface.
- **Legacy `mkdocs` / `mkdocs-material`** — Superseded by `zensical`.

## Decision Outcome

- **Telemetry & Experiment Tracking:** OpenTelemetry Python SDK (`opentelemetry-api`, `opentelemetry-sdk`, in `default-groups` via `agents`) + `mlflow-skinny` (`3.18.1`) with `alembic` (`1.20.1`) and `sqlalchemy` (`2.1.10`) in the `evals` group + the container stack below. The full `mlflow` package would add an unused `matplotlib`/`pillow` dependency tree, so only the container server uses it, as `ghcr.io/mlflow/mlflow:v3.18.1`. This repository uses only SQLite or HTTP tracking stores with MLflow, which refuses its file store by default. CI verifies the SQLite store offline through a client-scoped `MlflowClient(tracking_uri="sqlite:///...")`, without setting a global tracking URI. `opentelemetry-sdk` `1.46.1` is smoke-tested in an isolated `python -I -B` child process via a scoped `TracerProvider` and `InMemorySpanExporter` in `tests/test_sdk_contracts.py`, without setting a global tracer provider.
- **Container stack:** `configs/observability/compose.yaml` starts the OpenTelemetry Collector (core build), an MLflow server, and Grafana with Docker Compose. The table below has the versions. All images are pinned by digest. Docker then ignores the tag, so CI compares the running versions with the manifest.
  - **Loopback only:** Docker publishes `4317` and `4318` (OTLP), `5001` (MLflow), and `3000` (Grafana) on `127.0.0.1`. `AGENTS.md` rule 3 also requires a record of the listeners inside the containers: MLflow on `mlflow:5000`, the collector on `otel-collector:4317` and `otel-collector:4318`, and Grafana on port `3000` of every address of its container, which is its default. Docker can't publish a port of a service that listens only on its container's own loopback. The stack uses Compose's default bridge network, where Docker [blocks direct access](https://docs.docker.com/engine/network/port-publishing/) from other machines. The contract tests compare every value in both files with the reviewed ones, check each image tag against `UPSTREAM_MANIFEST.toml`, and feed the published ports into the OPA policy. This needs Docker Engine `28.3.3` or newer: with some [older](https://docs.docker.com/engine/network/port-publishing/) [releases](https://github.com/moby/moby/security/advisories/GHSA-x4rx-4gw3-53p4), hosts on the same network can reach ports published on `127.0.0.1`.
  - **Data flow:** The collector receives OTLP traces and sends them to MLflow, which [stores them natively](https://mlflow.org/docs/latest/genai/tracing/opentelemetry/ingest/). It has no metrics or log pipeline yet.
  - **Grafana has no data source yet:** None of the three services stores metrics in a form that Grafana can query. A metrics store needs its own decision here.
  - **No logins, no secrets:** MLflow and Grafana have no accounts, so any local process can use them. MLflow refuses [unknown `Host` headers](https://mlflow.org/docs/latest/self-hosting/security/network/) on every path except `/health` and `/version`, which stops a website from reaching the stored data directly through DNS rebinding. The collector has no such check, so such a website can still add traces through `4318`. Grafana creates no admin account and gives visitors the Viewer role, which can't change dashboards or data sources.
  - **Operation:** The containers start again with Docker until someone stops them or `docker compose down` removes them. Like every Compose command, the documented ones follow [environment variables](https://docs.docker.com/compose/how-tos/environment-variables/envvars/) such as `DOCKER_HOST` and `COMPOSE_PROJECT_NAME`, which change the machine or the names of the volumes. Docker also copies [proxy settings](https://docs.docker.com/engine/cli/proxy/) from `~/.docker/config.json` into the containers. The stack is not tested with them: the MLflow health check, for example, asks the proxy for `mlflow:5000` unless `noProxy` contains `mlflow`. The [`local` log driver](https://docs.docker.com/engine/logging/drivers/local/) limits each container's log to about 100 MB. A newer MLflow can migrate its database in place, and the older version may then refuse it. So stop the stack and [back up](https://mlflow.org/docs/latest/self-hosting/migration/) the volume `sota-observability_mlflow` before you change that image.
  - **Tested in CI:** The Linux job starts the stack, checks the published addresses, and follows one trace from the collector into MLflow. The Mac has no container runtime, so nothing starts it there.
  - **Cooldown exemption:** The Grafana release fixes known CVEs, so it runs before its 7d cooldown is over. `UPSTREAM_MANIFEST.toml` `[layers.L9]` has the version, both dates, and the CVEs.
- **Living Documentation:** `zensical` (`>=0.1.6`, `MIT`) reading `zensical.toml`, built with `--clean --strict` in CI on both Linux and macOS and published to GitHub Pages via `.github/workflows/pages.yml` (`main` pushes only).
- **Link check:** The strict build checks the usual links to `.md` files and their sections, but it accepts other wrong addresses. So the Linux CI job also runs [lychee](https://lychee.cli.rs/) on the built site, through its upstream GitHub Action. That step is there for three mistakes in Markdown links: a mistyped `.html` name, a folder without an index page, and a repository file that the site doesn't contain. It is not a complete link check, and a green run doesn't prove that every link works.
  - **Exceptions for these three:** It can accept a wrong address that contains an `@`, a `:`, a `?`, an encoded slash (`%2F`), or an extra slash or backslash, such as `CATALOG.html/`. Raw HTML on the page can hide a link from it or change where it leads, for example `<code>`, `<pre>`, `<base>`, or a tag or comment that is never closed. A page title or nav label that shows such a tag, for example `The <pre> element`, can hide the links after it. Links with some `rel` values, such as `nofollow`, are skipped. A link that climbs nine or more folders could reach another file of the runner, and a link through the names of the empty folders could reach a page of the copy. There may be more cases.
  - **Not its job:** It works offline, so it doesn't open web addresses, including this site's own. It accepts an empty address. For a section link, it accepts the `name` of any element, such as `#description` from a `<meta>` tag, and it doesn't check text fragments. It skips the `src` of a `<script>` and files such as `Guide.HTML`. A reference without a definition, such as `[Catalog][nope]`, stays plain text, and neither step reports it. There may be more cases.
  - **What it refuses although it works:** a page address without `.html`, which GitHub Pages serves, a web address without `https:`, such as `//github.com/`, a short link to another site on the same host, such as `/other/`, and a link that climbs above the web host and back into the site. There may be more cases.
  - **Only in CI:** `just docs` doesn't run the check.
  - **Unverified binary:** The action is pinned by commit, but it downloads lychee `v0.24.2` without comparing a checksum. It runs as the last step, so it can't change a gate of the same job, and the workflow passes it no token. A tampered binary could still take the read-only job token from the runner's memory or disk, and reach a later job or run through the GitHub Actions caches.
- **Rejected:** `mkdocs`, `mkdocs-material`, `streamlit`, `dash`, custom HTML/JS dashboards, `podman`, `podman-compose`, `kubernetes-sigs/kind`, `grafana/alloy`, `jaegertracing/jaeger`, `grafana/docker-otel-lgtm`, `langfuse/langfuse`, `Arize-ai/phoenix`, `wjdp/htmltest`, `raviqqe/muffet`, `raviqqe/muffy`, and `JustinBeckwith/linkinator`.

## Consequences

- Zero custom frontend maintenance. A nav entry without a page fails CI, and so do the broken links that the strict build and the link check above look for.

## Primary-Source Evidence

Checked 2026-12-22 and 2026-12-23 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python/releases/tag/v1.46.1) | Apache-2.0 | `1.46.1` | Released 2026-12-04. API and SDK are locked in `uv.lock`. |
| [mlflow/mlflow](https://github.com/mlflow/mlflow/releases/tag/v3.18.1) | Apache-2.0 | `3.18.1` | Released 2026-12-09. Covers the server image `ghcr.io/mlflow/mlflow:v3.18.1` and the `mlflow-skinny` wheel ([PyPI `3.18.1`](https://pypi.org/project/mlflow-skinny/3.18.1/), released 2026-12-09, Apache-2.0), which is locked in `uv.lock`. |
| [sqlalchemy/alembic](https://github.com/sqlalchemy/alembic/releases/tag/rel_1_20_1) | MIT | `1.20.1` | Released 2026-10-22. Locked in `uv.lock`. |
| [sqlalchemy/sqlalchemy](https://github.com/sqlalchemy/sqlalchemy/releases/tag/rel_2_1_10) | MIT | `2.1.10` | Released 2026-12-04. Locked in `uv.lock`. |
| [open-telemetry/opentelemetry-collector-releases](https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.167.0) | Apache-2.0 | `0.167.0` | Released 2026-12-11. The core build is enough: the configuration uses only the OTLP receiver and the OTLP/HTTP exporter. |
| [grafana/grafana](https://github.com/grafana/grafana/releases/tag/v13.4.1) | AGPL-3.0-only | `13.4.1` | Released 2026-12-22. The release notes list the 7 CVEs. Identifier taken from its `LICENSING.md`. |
| [docker/compose](https://github.com/docker/compose/releases/tag/v5.8.1) | Apache-2.0 | — | `v5.8.1`, released 2026-11-27, is the latest. Host tool, not installed by `mise.toml`: the `ubuntu-26.04` CI runner brings Compose `5.1.3` and Docker Engine `29.4.2`, which are the tested versions. All three images exist for `linux/amd64` and `linux/arm64`. |
| [moby/moby](https://github.com/moby/moby/releases/tag/docker-v29.10.2) | Apache-2.0 | — | `29.10.2`, released 2026-12-10, is the latest Engine. The oldest allowed one is `28.3.3`, see above. |
| [podman](https://github.com/podman-container-tools/podman), [podman-compose](https://github.com/containers/podman-compose) | Apache-2.0; GPL-2.0 | — | Rejected: `podman compose` only calls an external Compose program, and `podman-compose` is a second implementation of the Compose format. |
| [kubernetes-sigs/kind](https://github.com/kubernetes-sigs/kind) | Apache-2.0 | — | Rejected: a whole cluster for three containers on one host. |
| [grafana/alloy](https://github.com/grafana/alloy) | Apache-2.0 | — | Rejected as the collector: its default engine needs a second configuration language, and its engine for standard Collector YAML is still a [public preview](https://grafana.com/docs/alloy/latest/set-up/otel_engine/). |
| [jaegertracing/jaeger](https://github.com/jaegertracing/jaeger) | Apache-2.0 | — | Rejected as the trace store: MLflow already stores the traces, and can store evaluation runs too. No eval here writes to it yet. |
| [grafana/docker-otel-lgtm](https://github.com/grafana/docker-otel-lgtm) | Apache-2.0 | — | Rejected: its README says it is meant for development, demo, and testing environments. |
| [langfuse/langfuse](https://github.com/langfuse/langfuse), [Arize-ai/phoenix](https://github.com/Arize-ai/phoenix) | MIT with commercial `ee/` folders; Elastic-2.0 | — | Rejected on license, taken from their `LICENSE` files. |
| [lycheeverse/lychee-action](https://github.com/lycheeverse/lychee-action/releases/tag/v2.9.0) | Apache-2.0; lychee itself: Apache-2.0 OR MIT, from its `Cargo.toml` | — | `v2.9.0`, released 2026-07-09, is the latest. It runs [lychee `v0.24.2`](https://github.com/lycheeverse/lychee/releases/tag/lychee-v0.24.2), released 2026-05-01, on the Linux runner. |
| [wjdp/htmltest](https://github.com/wjdp/htmltest) | MIT | — | Rejected as the link checker: latest release 2022-11-04. |
| [raviqqe/muffet](https://github.com/raviqqe/muffet) | MIT | — | Rejected as the link checker: it checks a running website, so CI would need a web server for the files. Its successor [muffy](https://github.com/raviqqe/muffy) (MIT) reads local files and verifies its own image, but the latest release `v0.5.15` of 2026-12-22 is still in its 7d cooldown, and it is the third in two days. |
| [JustinBeckwith/linkinator](https://github.com/JustinBeckwith/linkinator) | MIT | — | Rejected as the link checker: it checks local files through a web server that it starts itself. lychee reads them directly. |
| [zensical/zensical](https://github.com/zensical/zensical/releases/tag/v0.1.6) | MIT | `0.1.6` | Released 2026-12-08. Locked in `uv.lock` and run with `--strict` in both CI jobs. |
| [mkdocs/mkdocs](https://github.com/mkdocs/mkdocs) | BSD-2-Clause | — | Rejected. Latest release 2024-08-30. |
| [squidfunk/mkdocs-material](https://github.com/squidfunk/mkdocs-material) | MIT | — | Superseded. Its [README](https://github.com/squidfunk/mkdocs-material/blob/master/README.md) announces end of life on 2027-05-05, with critical fixes and security updates until then, and names Zensical as the successor. |
| [streamlit/streamlit](https://github.com/streamlit/streamlit) | Apache-2.0 | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
| [plotly/dash](https://github.com/plotly/dash) | MIT | — | Rejected under the no-custom-dashboard rule. Not a license finding. |
