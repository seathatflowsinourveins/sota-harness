---
status: accepted
date: 2026-12-22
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
  - `pydantic/pydantic-ai` (`pydantic-ai-slim>=2.81.0`, `MIT`) for typed structured multi-model agent calls.
  - `dbos-inc/dbos-transact-py` (`dbos>=3.8.0`, `MIT`) for lightweight durable step execution.
- **Tracked Candidates (Not Adopted Yet):** `google/adk-python`, `temporalio/temporal`, `aaif-goose/goose`, `OpenHands/OpenHands`, and `openai/symphony`.
- **Rejected:** `langchain`, `langgraph`, `crewai`, `autogen`, `semantic-kernel`, and non-OSI `restatedev/restate` (`BUSL-1.1`).

## Consequences

- **Implementation Status (`L0`–`L10`):** Both packages are locked in `uv.lock` under the `agents` group (included in `default-groups`). `pydantic-ai-slim` (`TestModel`) and `dbos` (temporary SQLite workflow and step) are smoke-tested in isolated `python -I -B` child processes on Linux and macOS CI via `tests/test_sdk_contracts.py`. Zero production `L3`–`L4` workflows run outside `tests/` yet.
- **Consequences:** Zero framework lock-in and zero unmaintained orchestration wrappers.
- Every durable workflow choice remains strictly OSI-licensed and verified under `uv.lock` + `osv-scanner`.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [pydantic/pydantic-ai](https://github.com/pydantic/pydantic-ai/releases/tag/v2.81.0) | MIT | `2.81.0` | Released 2026-12-11. `pydantic-ai-slim` is locked in `uv.lock`. |
| [dbos-inc/dbos-transact-py](https://github.com/dbos-inc/dbos-transact-py/releases/tag/3.8.0) | MIT | `3.8.0` | Released `2026-12-15T17:00:03Z`. Locked in `uv.lock` (`agents` group, smoke-tested via `tests/test_sdk_contracts.py`; unused outside `tests/` yet); `3.9.0` (released `2026-12-18T16:55:16Z`) clears 7d cooldown `2026-12-25T16:55:16Z`. |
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
