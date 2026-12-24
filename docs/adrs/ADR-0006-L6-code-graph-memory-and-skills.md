---
status: accepted
date: 2026-12-23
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
- **Dedicated XERJ node:** `sota-harness` uses its own loopback-only node at `http://127.0.0.1:9210`, which `.mcp.json` sets as `XERJ_URL`. Its separate data directory isolates `sota-harness` from the default `:9200` node used by other local workspaces.
    - Stage the config outside `~/Documents/` and install the node with: `mkdir -p ~/.local/share/xerj && install -m 0644 configs/memory/xerj.sota-harness.toml ~/.local/share/xerj/xerj.sota-harness.toml`, then `xerj service install --name sota-harness --insecure --bind 127.0.0.1 --port 9210 --config ~/.local/share/xerj/xerj.sota-harness.toml --data-dir ~/.local/share/xerj/sota-harness-data`. `--port 9210` also claims `9211` (native REST) and `9212` (gRPC). On macOS, `launchd` agents are blocked by TCC (`__open`) when reading files inside `~/Documents/`; staging beside `sota-harness-data` works identically on macOS and Linux and survives worktree deletion. When `configs/memory/xerj.sota-harness.toml` changes, re-run the staging command, then `xerj service uninstall --name sota-harness` and the `xerj service install` command above: `xerj service` has no `restart` subcommand, and `install` does not restart a running node.
    - When migrating an already-running node, run `xerj service uninstall --name sota-harness` first so the old process cannot keep serving `auto` (`--dry-run` warns an existing service is not automatically started), wipe only `sota-harness-data` if switching embedders, then run the install command above. Confirm `GET http://127.0.0.1:9210/v1/embedding/identity` returns `"backend":"proxy"` before rebuilding indexes, because `rc.107` does not log its embedding backend until a `semantic_text` index is created or opened. After indexing, confirm `node.log` reports `embedding backend: external proxy` and `GET http://127.0.0.1:9210/v1/embedding/identity?index=sota-harness-docs` returns `"backend":"proxy"`.
    - `mode = "proxy"` in that file sends every `semantic_text` field, at ingest and at query time, only to local Ollama at `http://127.0.0.1:11434/v1/embeddings` with `embeddinggemma-2:740m`. Without `--config`, the default mode `auto` downloads `all-MiniLM-L6-v2` from HuggingFace for new indexes. Loopback Ollama needs no `XERJ_EMBEDDING_API_KEY`.
    - The embedder is fixed per index at creation. After a switch, indexes built with the old one answer `503`, and `xerj autoindex` refuses to resume their journal. Either wipe only `sota-harness-data` and remove this prefix's stale journal (`xerj autoindex` prints its path under `~/.xerj/autoindex/`, a folder shared with other lanes), or run it with `--fresh` and a new `--prefix`.
    - In a shell, pass `--url http://127.0.0.1:9210 --prefix sota-harness` to `xerj autoindex`, `xerj status`, `xerj search` and `xerj def`. The prefix defaults to `ax`. `xerj autoindex` ignores `XERJ_URL` and would index this repository into the default `:9200` node, and `xerj status` defaults directly to `http://localhost:9200` when `XERJ_URL` is unset (exiting `2` if unreachable). When neither `--url` nor `XERJ_URL` is set, `xerj search` and `xerj def` use `http://localhost:9200` if port `9200` accepts connections; otherwise they use another live recorded local node, or else the port of the newest restartable launch record outside the system temp directory (skipping hub nodes in both cases), and fall back to `9200`.
    - Via MCP, `.mcp.json` sets only `XERJ_URL` for `xerj` (`xerj mcp` has no `--prefix` flag), and `xerj_search` and `xerj_def` default to prefix `ax` when scope is omitted. Pass `prefix: "sota-harness"` on MCP `xerj_search` and `xerj_def` calls (`xerj_status` takes an empty input schema).
    - `xerj search` is lexical-only. For semantic results, send a `semantic` query on a `semantic_text` field to `/_search`.
    - **What the index holds:** `.xerjignore` leaves out `uv.lock` and `mise.lock`, which made up more than half of the semantic chunks. An index that already holds them loses them on the next run, without a prompt (`README.md`). XERJ never indexes dot-named paths below the indexed folder, so use `grep` for `.github/`, `.claude/`, and the dotfiles in the repository root.
    - `--insecure` turns off TLS and API-key authentication. The split separates data, not access: any local process can still reach either node.
- **Own `codebase-memory-mcp` store:** `.mcp.json` sets `CBM_CACHE_DIR` and `CBM_RUNTIME_DIR` together to `${HOME}/.cache/cbm-sota-harness`, so this repository has its own indexes and its own daemon. Without them, the server opens the store that all projects of the OS account share by default, where it can list and query `noesis` and any unrelated repository indexed there. That would break the lane isolation in ADR-0003.
    - **Both variables are needed:** Upstream documents one canonical cache root per account and describes `CBM_RUNTIME_DIR` only as a way to move the daemon's folder. Two stores side by side work in `v0.13.0` when both variables differ, but that is observed behavior, not a documented promise, so test it again before an update. With only `CBM_CACHE_DIR` set, `v0.13.0` retries until a finite deadline while the daemon of another lane runs (an indefinite `UINT64_MAX` deadline fails fast), then fails admission and records the conflict in `logs/daemon-conflicts.ndjson` under its own root, not the active one.
    - **Short path without `~`:** The daemon's Unix socket is in the runtime folder, and too long a path fails. `codebase-memory-mcp` does not expand `~`, but Claude Code expands `${HOME}` in `.mcp.json`. The folder is created on first use.
    - **Setup once per machine:** The commands are in `README.md`. They run with both variables exported, because the settings are stored per store. `ignore_worktrees true` keeps ephemeral worktrees out: automatic indexing skips linked worktrees, and an explicit `index_repository` call on one is refused unless it passes `index_worktree=true`. `ui_enabled false` keeps a second daemon from retrying the graph UI's fixed port.
    - **Separates data, not access:** Any process of the same OS account can still reach the shared store, and a shell call that sets neither variable uses it. Full separation needs separate OS accounts or containers.
    - Native `install` and `uninstall` follow a separate maintenance path, logged to `logs/activation-events.ndjson`. Close all sessions of every lane before an update.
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
| [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp/releases/tag/v0.13.0) | MIT | `0.13.0` | Released 2026-12-09. Its [configuration reference](https://github.com/DeusData/codebase-memory-mcp/blob/v0.13.0/docs/CONFIGURATION.md) documents the single canonical cache root, `CBM_CACHE_DIR`, `CBM_RUNTIME_DIR`, `daemon-conflicts.ndjson`, and `ignore_worktrees`. On 2026-12-22, with another lane's daemon running, `CBM_CACHE_DIR` alone was refused after about 10 seconds for a CLI call and 30 seconds for the MCP server, and both variables together opened an empty store with `0` projects. The [source](https://github.com/DeusData/codebase-memory-mcp/blob/v0.13.0/src/daemon/version_cohort.c) shows which root gets the conflict log and [how admission retries a conflict](https://github.com/DeusData/codebase-memory-mcp/blob/v0.13.0/src/daemon/version_cohort.c#L638-L672). The [README](https://github.com/DeusData/codebase-memory-mcp/blob/v0.13.0/README.md#L164-L166) documents the conflict rule and the `install`/`uninstall` exception. |
| [xerj-org/xerj](https://github.com/xerj-org/xerj/releases/tag/v1.0.0-rc.107) | Apache-2.0 (engine source); proprietary model crates in the prebuilt binary | `1.0.0-rc.107` | Released 2026-12-13 as a release candidate. Its [README](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/README.md) says release binaries since rc.101 include proprietary model crates that are not in the public source. Accepted under the license exception above. The binary's own `--help` output (`xerj`, `xerj service`, `xerj autoindex`, `xerj search`, `xerj def`) documents the named node, its ports, `--insecure`, and the `--url` defaults. The [source](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/engine/crates/xerj-common/src/localnode.rs#L178-L233) shows how `search` and `def` resolve a node when neither `--url` nor `XERJ_URL` is set, while [status_cli.rs](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/engine/crates/xerj-autoindex/src/status_cli.rs#L238-L263) shows `status` defaulting directly to `http://localhost:9200` and returning exit `2` when unreachable. |
| [XERJ external embeddings](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/docs/examples/external-embeddings/README.md) | Apache-2.0 | `1.0.0-rc.107` | Documents `[embedding]` `mode = "proxy"`, `default_endpoint`, `default_model`, and the OpenAI-compatible `/v1/embeddings` contract, with a key-free local example and Ollama as a supported provider. `xerj --help` documents the `auto` default and its model download. On 2026-12-22, throwaway `rc.107` nodes reproduced the `503`, the refused journal, both ways to switch, and key-free `768d` vectors from Ollama. The same day, macOS `launchd` blocked in `__open` when reading `--config` inside `~/Documents/`, whereas staging at `~/.local/share/xerj/xerj.sota-harness.toml` started in `< 1 s` on both macOS and Linux. |
| [gastownhall/beads](https://github.com/gastownhall/beads), [hindsightai/hindsight](https://github.com/hindsightai/hindsight) | MIT | — | Candidates, not adopted. |
| [lancedb/lancedb](https://github.com/lancedb/lancedb) | Apache-2.0 | — | Candidate, not adopted. |
| [mksglu/context-mode](https://github.com/mksglu/context-mode) | Elastic-2.0 | — | Excluded. Not OSI-approved; identifier taken from its `LICENSE` file. |

- Versions are the observations in `[layers.L6].observed_versions`, not lockfile pins.
- Upstream publishes no separate license text for the proprietary crates. The binary archive carries only the Apache-2.0 `LICENSE`, which the [rc.101 release notes](https://github.com/xerj-org/xerj/releases/tag/v1.0.0-rc.101) say does not cover them.
