---
status: accepted
date: 2026-12-21
layer: L6
---

# ADR-0006: Code Graph, Memory, and Declarative Skills

## Context and Problem Statement

Agents waste context window tokens re-reading entire repositories when structural code graphs and hybrid semantic search are unavailable. Non-OSI context plugins violate strict licensing hygiene.

## Considered Options

- **`codebase-memory-mcp` (`MIT`) + `xerj` (`Apache-2.0`) over local stdio MCP** — Chosen for structural call-graph indexing and hybrid search under clean OSI licenses.
- **Non-OSI context plugins (`mksglu/context-mode`, `Elastic-2.0`)** — Excluded under strict OSI licensing policy.
- **Raw full-file reads without indexing** — Rejected due to high token waste and slow cross-file navigation.

## Decision Outcome

- **Adopted:**
  - `DeusData/codebase-memory-mcp` (`MIT`, observed `0.13.0`) for AST/symbol call-graph indexing.
  - `xerj-org/xerj` (`Apache-2.0`, observed `1.0.0-rc.107`) for local code/hybrid search over stdio MCP.
- **Tracked Candidates (Not Adopted Yet):** `gastownhall/beads`, `hindsightai/hindsight`, `lancedb/lancedb`.
- **Excluded (Non-OSI):** `mksglu/context-mode` (`Elastic-2.0`).

## Consequences

- Context stays lean across sessions while keeping all code-graph tooling strictly OSI-licensed and local-only.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp/releases/tag/v0.13.0) | MIT | `0.13.0` | Released 2026-12-09. |
| [xerj-org/xerj](https://github.com/xerj-org/xerj/releases/tag/v1.0.0-rc.107) | Apache-2.0 (engine source only) | `1.0.0-rc.107` | Released 2026-12-13 as a release candidate. Its [README](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/README.md) says release binaries since rc.101 include proprietary model crates that are not in the public source. |
| [gastownhall/beads](https://github.com/gastownhall/beads), [hindsightai/hindsight](https://github.com/hindsightai/hindsight) | MIT | — | Candidates, not adopted. |
| [lancedb/lancedb](https://github.com/lancedb/lancedb) | Apache-2.0 | — | Candidate, not adopted. |
| [mksglu/context-mode](https://github.com/mksglu/context-mode) | Elastic-2.0 | — | Excluded. Not OSI-approved; identifier taken from its `LICENSE` file. |

- Versions are the observations in `[layers.L6].observed_versions`, not lockfile pins.
- **Open point:** the decision above calls this tooling strictly OSI-licensed. That holds for the `xerj` engine source, not for its release binaries. No exception has been recorded yet.
