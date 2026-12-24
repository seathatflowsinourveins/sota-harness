---
status: accepted
date: 2026-12-24
layer: L3-L4
---

# ADR-0004: Agentic SDKs and Durable Workflows

## Context and Problem Statement

Heavy multi-agent orchestration frameworks add unnecessary abstraction layers, supply-chain risk, or non-OSI licensing constraints compared to typed Python SDKs and Postgres/SQLite-backed durable execution.

## Considered Options

- **`pydantic-ai-slim` (`MIT`) + `dbos-transact-py` (`MIT`)** — Chosen for typed structured calls, lightweight durable steps, and clean OSI licensing.
- **Heavier multi-agent frameworks (`langchain`, `langgraph`, `crewai`, `autogen`, `semantic-kernel`)** — Rejected due to abstraction bloat, churn, or supply-chain history.
- **Non-OSI durable engines (`restatedev/restate`, `BUSL-1.1`)** — Rejected under strict OSI license hygiene; `temporalio/temporal` (`MIT`) remains tracked as a future candidate.

## Decision Outcome

- **Adopted (`agents` group):**
  - `pydantic/pydantic-ai` (`pydantic-ai-slim[openai]>=2.82.0`, `MIT`) for typed structured multi-model agent calls.
  - `dbos-inc/dbos-transact-py` (`dbos>=3.8.0`, `MIT`) for lightweight durable step execution.
- **Declarative configs:**
  - `configs/agents/claim-checker.yaml` (does a cited source support a claim?), `configs/agents/pin-verifier.yaml` (do the primary sources give a release time and an OSI-approved license?), and `configs/agents/review-triager.yaml` (which `REVIEW.md` severity does a finding have, and does it block the merge?) are Pydantic AI [agent specs](https://pydantic.dev/docs/ai/core-concepts/agent-spec/): model, instructions, and output schema without code. `Agent.from_file` loads them. Their base URL is the banked gateway (ADR-0005), and `api_key` accepts only the name of an environment variable. The HTTP client still follows `HTTP_PROXY`, `ALL_PROXY`, and the macOS system proxy, so start them with both `NO_PROXY=127.0.0.1` and `no_proxy=127.0.0.1`, or the key goes to the proxy. The lowercase name overrides the uppercase one. The client also sends the values of `OPENAI_ORG_ID` and `OPENAI_PROJECT_ID` and every header in `OPENAI_CUSTOM_HEADERS` to the gateway, and an `Authorization` header there replaces the key. So unset all three first. The output schema only instructs the model: Pydantic AI does not check the answer against it by default. The triager only sorts findings: its answer is not a review and never counts for the merge gate in `REVIEW.md`.
  - `configs/workflows/dbos-config.yaml` sets the DBOS [application name and system database](https://docs.dbos.dev/python/reference/configuration), a SQLite file in the working directory. `env -i PATH="$PATH" dbos migrate` creates it, and `env -i PATH="$PATH" dbos workflow list` reads it. Without `env -i`, inherited DBOS Cloud settings, such as `DBOS_SYSTEM_DATABASE_URL` with `DBOS__CLOUD=true`, override the file. Run both in `configs/workflows` with the virtual environment active, because the CLI looks for the file only in the current directory. Git ignores the database there. An application does not read the file and must pass the same name and `system_database_url` itself. The path in that URL is relative, so the application must also start in `configs/workflows`, or pass the absolute path. DBOS defines the workflows themselves only in code, so this repository has none outside `tests/`.
- **Tracked Candidates (Not Adopted Yet):** `google/adk-python`, `temporalio/temporal`, `aaif-goose/goose`, `OpenHands/OpenHands`, `openai/symphony`, and `pydantic-ai-pax`.
- **Rejected:** `langchain`, `langgraph`, `crewai`, `autogen`, `semantic-kernel`, and non-OSI `restatedev/restate` (`BUSL-1.1`).

## Consequences

- **Implementation Status (`L0`–`L10`):** Both packages are locked in `uv.lock` under the `agents` group (included in `default-groups`). `pydantic-ai-slim` (`TestModel`) and `dbos` (temporary SQLite workflow and step) are smoke-tested in isolated `python -I -B` child processes on Linux and macOS CI via `tests/test_sdk_contracts.py`. The same tests load all four configs. Zero production `L3`–`L4` agents or workflows run outside `tests/` yet.
- **Consequences:** Zero framework lock-in and zero unmaintained orchestration wrappers.
- Every durable workflow choice remains strictly OSI-licensed and verified under `uv.lock` + `osv-scanner`.

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [pydantic/pydantic-ai](https://github.com/pydantic/pydantic-ai/releases/tag/v2.82.0) | MIT | `2.82.0` | Checked 2026-12-24. Released 2026-12-16. `pydantic-ai-slim` is locked in `uv.lock`. |
| [dbos-inc/dbos-transact-py](https://github.com/dbos-inc/dbos-transact-py/releases/tag/3.8.0) | MIT | `3.8.0` | Released `2026-12-15T17:00:03Z`. Locked in `uv.lock` (`agents` group, smoke-tested via `tests/test_sdk_contracts.py`; outside `tests/` only the `dbos` command uses it, with the config above); `3.9.0` (released `2026-12-18T16:55:16Z`) clears 7d cooldown `2026-12-25T16:55:16Z`. |
| [pydantic-ai-pax](https://pypi.org/project/pydantic-ai-pax/) | MIT | — | Not adopted. The `pai` command can run an agent spec, but `2.82.0` calls it deprecated in favor of Pax. Pax `1.0.0` was published 2026-12-23T00:23:52Z, is still in its 7d cooldown, and is a full coding agent that overlaps with the CLIs in ADR-0003. Checked 2026-12-24. |
| [google/adk-python](https://github.com/google/adk-python) | Apache-2.0 | — | Candidate, not adopted. |
| [temporalio/temporal](https://github.com/temporalio/temporal) | MIT | — | Candidate, not adopted. |
| [aaif-goose/goose](https://github.com/aaif-goose/goose) | Apache-2.0 | — | Candidate, not adopted. |
| [OpenHands/OpenHands](https://github.com/OpenHands/OpenHands) | MIT | — | Candidate, not adopted. |
| [openai/symphony](https://github.com/openai/symphony) | Apache-2.0 | — | Candidate, not adopted. Latest release 2026-09-15. |
| [langchain-ai/langchain](https://github.com/langchain-ai/langchain), [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph), [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI) | MIT | — | Rejected as heavier abstractions. None is archived; this is a design choice, not a license finding. |
| [microsoft/semantic-kernel](https://github.com/microsoft/semantic-kernel) | MIT | — | Rejected. Not archived, but its README names Microsoft Agent Framework as the successor. |
| [microsoft/autogen](https://github.com/microsoft/autogen) | CC-BY-4.0 (docs), MIT (code) | — | Rejected. The repository is archived. |
| [restatedev/restate](https://github.com/restatedev/restate) | BUSL-1.1 | — | Rejected. Not OSI-approved; identifier taken from its `LICENSE` file. |

- This table supports the abstraction, archival and license reasons above. It cites no source for the churn or supply-chain reasons.
