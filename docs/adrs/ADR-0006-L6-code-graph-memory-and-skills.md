---
status: accepted
date: 2026-12-21
layer: L6
---

# ADR-0006: Code Graph, Memory, and Declarative Skills

## Context and Problem Statement

Agents waste context window tokens re-reading entire repositories when structural code graphs and hybrid semantic search are unavailable. Non-OSI context plugins violate strict licensing hygiene.

## Considered Options

- **`codebase-memory-mcp` (`MIT`) + `xerj` (`Apache-2.0` engine source, prebuilt binary under a recorded exception) over local stdio MCP** — Chosen for structural call-graph indexing and hybrid search with OSI-licensed source.
- **Non-OSI context plugins (`mksglu/context-mode`, `Elastic-2.0`)** — Excluded under strict OSI licensing policy.
- **Raw full-file reads without indexing** — Rejected due to high token waste and slow cross-file navigation.

## Decision Outcome

- **Adopted:**
  - `DeusData/codebase-memory-mcp` (`MIT`, observed `0.13.0`) for AST/symbol call-graph indexing.
  - `xerj-org/xerj` (`Apache-2.0` engine source, observed `1.0.0-rc.107`) for local code/hybrid search over stdio MCP.
- **License exception for the `xerj` prebuilt binary:** release binaries since `rc.101` bundle proprietary model crates that are not in the public source. The `1.0.0-rc.107` binary is accepted for this personal workspace only, as recorded in `UPSTREAM_MANIFEST.toml` `[layers.L6].license_exceptions`.
  - The bundled model is off unless a node is started with the `--facts-model-dir` flag or the `XERJ_FACTS_MODEL_DIR` environment variable. This repository sets neither.
  - **Source-build fallback:** the public source builds without those crates: `git clone https://github.com/xerj-org/xerj`, check out `v1.0.0-rc.107`, then run `cargo build --release -p xerj-server` in `engine/`. This is upstream's documented path and has not been tested here.
- **Tracked Candidates (Not Adopted Yet):** `gastownhall/beads`, `hindsightai/hindsight`, `lancedb/lancedb`.
- **Excluded (Non-OSI):** `mksglu/context-mode` (`Elastic-2.0`). Its source is itself under a non-OSI license, so unlike `xerj` it has no OSI-licensed build to fall back to.

## Consequences

- Context stays lean across sessions while keeping all code-graph tooling local-only and OSI-licensed at source. The `xerj` prebuilt binary is the one recorded license exception. Both binaries are installed per machine outside `mise.toml`/`mise.lock` (wired via `.mcp.json` only; no `UPSTREAM_SKILLS_LOCK.json` or runtime index check is committed in `sota-harness`).

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp/releases/tag/v0.13.0) | MIT | `0.13.0` | Released 2026-12-09. |
| [xerj-org/xerj](https://github.com/xerj-org/xerj/releases/tag/v1.0.0-rc.107) | Apache-2.0 (engine source); proprietary model crates in the prebuilt binary | `1.0.0-rc.107` | Released 2026-12-13 as a release candidate. Its [README](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/README.md) says release binaries since rc.101 include proprietary model crates that are not in the public source. Accepted under the license exception above. |
| [gastownhall/beads](https://github.com/gastownhall/beads), [hindsightai/hindsight](https://github.com/hindsightai/hindsight) | MIT | — | Candidates, not adopted. |
| [lancedb/lancedb](https://github.com/lancedb/lancedb) | Apache-2.0 | — | Candidate, not adopted. |
| [mksglu/context-mode](https://github.com/mksglu/context-mode) | Elastic-2.0 | — | Excluded. Not OSI-approved; identifier taken from its `LICENSE` file. |

- Versions are the observations in `[layers.L6].observed_versions`, not lockfile pins.
- Upstream publishes no separate license text for the proprietary crates. The binary archive carries only the Apache-2.0 `LICENSE`, which the [rc.101 release notes](https://github.com/xerj-org/xerj/releases/tag/v1.0.0-rc.101) say does not cover them.
