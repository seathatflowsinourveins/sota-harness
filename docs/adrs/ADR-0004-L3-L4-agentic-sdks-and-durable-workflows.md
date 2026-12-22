---
status: accepted
date: 2026-12-21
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
  - `dbos-inc/dbos-transact-py` (`dbos>=3.7.0`, `MIT`) for lightweight durable step execution.
- **Tracked Candidates (Not Adopted Yet):** `google/adk-python`, `temporalio/temporal`, `aaif-goose/goose`, `OpenHands/OpenHands`, and `openai/symphony`.
- **Rejected:** `langchain`, `langgraph`, `crewai`, `autogen`, `semantic-kernel`, and non-OSI `restatedev/restate` (`BUSL-1.1`).

## Consequences

- Zero framework lock-in and zero unmaintained orchestration wrappers.
- Every durable workflow choice remains strictly OSI-licensed and verified under `uv.lock` + `osv-scanner`.
