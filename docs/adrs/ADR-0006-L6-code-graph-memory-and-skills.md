---
status: accepted
date: 2026-12-21
layer: L6
---

# ADR-0006: Code Graph, Memory, and Declarative Skills

## Context and Problem Statement

Agents waste context window tokens re-reading entire repositories when structural code graphs and hybrid semantic search are unavailable. Non-OSI context plugins violate strict licensing hygiene.

## Decision Outcome

- **Adopted:**
  - `DeusData/codebase-memory-mcp` (`MIT`, observed `0.13.0`) for AST/symbol call-graph indexing.
  - `xerj-org/xerj` (`Apache-2.0`, observed `1.0.0-rc.107`) for local code/hybrid search over stdio MCP.
- **Tracked Candidates (Not Adopted Yet):** `gastownhall/beads`, `hindsightai/hindsight`, `lancedb/lancedb`.
- **Excluded (Non-OSI):** `mksglu/context-mode` (`Elastic-2.0`).

## Consequences

- Context stays lean across sessions while keeping all code-graph tooling strictly OSI-licensed and local-only.
