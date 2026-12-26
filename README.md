# sota-harness

Pure-upstream December 2026 SOTA agentic harness foundation (`L0`–`L10`), with strict zero self-invention, zero legacy references, and explicit `L11` live-trading boundary isolation.

Published docs portal: <https://seathatflowsinourveins.github.io/sota-harness/>

## Quickstart

```bash
mise install
uv sync --locked --all-groups
just check
```

On a host that already has Python `3.13.18` from an earlier build, run `mise install --force python` and `uv venv --clear --python "$(mise which python)"` before `uv sync --locked --all-groups`. `mise` and `uv` compare only the version, not the build.

`just install-hooks` installs the prek Git hook for this repository. `just sync-codex-profiles` copies four profiles to `${CODEX_HOME:-$HOME/.codex}` with mode `0600`. Run it while the directory is idle.
`just doctor` validates gateway and prek configs and compares profiles in `CODEX_HOME` and permission rules in `${CLAUDE_CONFIG_DIR:-$HOME/.claude}`. It needs `agentgateway`, `curl` and `jq`, which `mise.toml` does not install (`just check` needs `jq` too, for its tests). It also needs `CLAUDE.md`, `AGENTS.md` and `GEMINI.md` in the default `~/.claude`, `~/.codex` and `~/.gemini` folders to be links to `~/.agents/CHARTER.md`, and a running Ollama that has `embeddinggemma-2:740m` and only models with a digest pinned in `UPSTREAM_MANIFEST.toml`. It cannot certify security or confirm that commits run prek.

Optional local integrations referenced by `.mcp.json` and `just eval-promptfoo` are installed per machine outside `mise.toml` (`codebase-memory-mcp`, `xerj`, and `promptfoo`). Because `.mcp.json` passes `--no-autostart` to `xerj mcp`, start this repository's own XERJ node at `http://127.0.0.1:9210` before using XERJ search tools:

```bash
mkdir -p ~/.local/share/xerj && install -m 0644 configs/memory/xerj.sota-harness.toml ~/.local/share/xerj/xerj.sota-harness.toml
xerj service install --name sota-harness --bind 127.0.0.1 --port 9210 --config ~/.local/share/xerj/xerj.sota-harness.toml --data-dir ~/.local/share/xerj/sota-harness-data
```

Never add `--insecure` or `-k`. Either one turns off the API key, and then a website that is open in a browser on this machine can write into the index. The site submits a form as a cross-site `text/plain` POST, which the browser sends without asking the node first, and `xerj_search` shows the planted text to agents like a repository file. With the key on, the node answers `401` to a request that reads or writes an index without the key.

The node writes its key to `~/.local/share/xerj/sota-harness-data/admin.key` with mode `0600`. On the same machine, `xerj mcp`, `xerj autoindex`, `xerj status`, `xerj search` and `xerj def` find that key by themselves, so `.mcp.json` holds none. For that, `XERJ_AUTH` (for `xerj mcp`) and `XERJ_API_KEY` (for the others) must not be set, because their value would be sent instead. Other requests must send the key, such as the two identity checks below. Here `curl` (`8.3.0` or newer) reads the file itself, so the key is in no process argument and no shell trace:

```bash
curl -q -sS --noproxy '*' --variable key@"$HOME/.local/share/xerj/sota-harness-data/admin.key" --expand-header 'Authorization: ApiKey {{key:trim}}' http://127.0.0.1:9210/v1/embedding/identity
```

Without the key, this non-writing read address must answer `401` (use `GET /v1/embedding/identity` rather than a mutating write probe such as `POST /{index}/_doc`, and never expand `admin.key` in shell arguments via `$(cat ...)`). If it answers `200`, the node runs without a key, for example because `xerj search` or `xerj def` has started the old node again with its old flags.

`xerj service status --name sota-harness` shows whether the service runs. It says `not installed` after an uninstall, even if `xerj search` or `xerj def` has started the old node again with its old flags. Without `--name`, it shows the default service instead. This command and `xerj service install` print an `https://` address, but the node speaks plain HTTP. On macOS, `xerj service install` can fail with `Bootstrap failed` while the service's old process is still stopping, after `uninstall` or after a change of the flags. No node runs then, so wait a few seconds and run it again.

Text that a website planted while a node ran without a key survives a reinstall and the next `xerj autoindex`. Turning the key on does not remove it.

An agent session that was already open when the key was turned on or replaced must be restarted: its `xerj mcp` gets `401` until it starts again.

The node listens on loopback only and has its own data directory, so XERJ searches through `.mcp.json` stay isolated from other lanes. On an existing node, run `xerj service uninstall --name sota-harness` before reinstalling so the old process cannot remain on `auto`, and, with the key as above, confirm `GET http://127.0.0.1:9210/v1/embedding/identity` returns `"backend":"proxy"` before rebuilding indexes (`rc.107` does not log its embedding backend until a `semantic_text` index is created or opened). After indexing, confirm `node.log` reports `embedding backend: external proxy` (on Linux, read `journalctl --user -u xerj-sota-harness.service` instead) and `GET http://127.0.0.1:9210/v1/embedding/identity?index=sota-harness-docs` returns `"backend":"proxy"`. In a shell, `xerj autoindex`, `xerj status`, `xerj search` and `xerj def` need `--prefix sota-harness` alongside `--url http://127.0.0.1:9210`, because they default to prefix `ax`; set `XERJ_NO_AUTOSTART=1` on read-only CLI checks so a stopped node is never relaunched with stale flags. `xerj autoindex` ignores `XERJ_URL` and defaults to port `9200`, and `xerj status` defaults to `http://localhost:9200` when `XERJ_URL` is unset (exiting `2` if unreachable). When neither `--url` nor `XERJ_URL` is set, `xerj search` and `xerj def` [resolve a local node](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/engine/crates/xerj-common/src/localnode.rs#L178-L233): they use `http://localhost:9200` if port `9200` accepts connections; otherwise they use another live recorded local node, or else the port of the newest restartable launch record outside the system temp directory (skipping hub nodes in both cases), and fall back to `9200`. Via MCP, `xerj mcp` has no `--prefix` flag and `xerj_search`/`xerj_def` default to `ax`, so pass `prefix: "sota-harness"` on calls to those two tools. `xerj search` is lexical-only, while `sota-harness-docs` stores `768d` `semantic_text` vectors served by local Ollama `embeddinggemma-2:740m` through a key-free loopback proxy. Staging `--config` at `~/.local/share/xerj/xerj.sota-harness.toml` avoids macOS `launchd` TCC hangs against `~/Documents/` and survives worktree removal. After changing the tracked TOML, re-run the staging command, then `xerj service uninstall --name sota-harness` and the `xerj service install` command above: `xerj service` has no `restart` subcommand, and `install` with unchanged flags does not restart a running node.

When `xerj autoindex` runs from the repository root with ignore processing enabled (without `--no-ignore`), `.xerjignore` keeps lockfiles (`uv.lock`, `mise.lock`, `*.lock`), structured tabular, database, spreadsheet, and compressed datasets (`*.parquet`, `*.arrow`, `*.csv`, `*.tsv`, `*.jsonl`, `*.ndjson`, `*.duckdb`, `*.sqlite`, `*.sqlite3`, `*.db`, `*.xls`, `*.xlsx`, `*.xlsm`, `*.ods`, `*.gz`, `*.bz2`, `*.xz`, `*.zst`, `data/`, `datasets/`, `exports/`), and rich binary/markup documents and raw captures (`*.pdf`, `*.doc`, `*.docx`, `*.pptx`, `*.epub`, `*.htm`, `*.html`, `*.svg`, `*.body`, `*.raw`) out of the SSOT `:9210` index using case-insensitive character-class patterns. Pointing `xerj autoindex` directly at an ignored subdirectory such as `exports/` bypasses ancestor `.xerjignore` enforcement and only warns. On a node that indexed them before, the next non-dry-run `xerj autoindex` reconciliation sweeps their documents without asking. In `rc.107`, the exit-`4` stop and `--drop-indexed` cover only a reduced `--plan`, although `--help` says otherwise. XERJ never indexes dot-named paths below the indexed folder, so use `grep` for `.github/`, `.claude/`, and the dotfiles in the repository root.

`.mcp.json` also gives `codebase-memory-mcp` its own store, so new indexes of this repository aren't shared with other lanes ([ADR-0006](docs/adrs/ADR-0006-L6-code-graph-memory-and-skills.md)). Set it up once per machine, from the main checkout:

```bash
(
  export CBM_CACHE_DIR="$HOME/.cache/cbm-sota-harness" CBM_RUNTIME_DIR="$HOME/.cache/cbm-sota-harness"
  codebase-memory-mcp config set ignore_worktrees true
  codebase-memory-mcp config set ui_enabled false
  codebase-memory-mcp cli index_repository --repo-path "$PWD"
)
```

An index made before this change stays in the shared store until someone deletes the `sota-harness` project there. Always set both variables or neither. A shell call with neither uses the store that all lanes share, and a call with only `CBM_CACHE_DIR` is refused while another lane's daemon runs.

## Architecture Principles

1. **Zero Self-Invention:** `0` custom frameworks, standalone wrappers, or script files outside `tests/` (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, `#!` shebangs, `100755` executables). Every check runs through native upstream OSI tools (`mise`, `uv`, `prek`, `ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`, `zensical`, `lychee`, `pytest-xdist`). The only three bounded personal-workspace license exceptions, `just` (`CC0-1.0`, ADR-0001), the `xerj` prebuilt binary (ADR-0006), and `openssh-server` (`SSH-OpenSSH`, `SOTA-Harness-VM` guest SSH server only, ADR-0010), are recorded as `license_exceptions` in `UPSTREAM_MANIFEST.toml`.
2. **Frontier Models Only:** `claude-opus-5-6` / `claude-sonnet-5-6` (`Claude Code 2.1.358`), `gpt-6.3-astra` (`Codex 0.179.0`, `model_reasoning_effort="high"` by default, `service_tier=default`, `fast_mode=false`), `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-hydrogen` (`AGY 1.6.1`), `gemini-helium` (`AGY 1.6.1`, focused executor tasks only), and sole local Ollama embeddings `embeddinggemma-2:740m` (`Apache-2.0`, `127.0.0.1:11434`).
3. **Fail-Closed Hygiene:** Strict `127.0.0.1` loopback binds (only two bounded host-bind exceptions apply, never `0.0.0.0` or a LAN address: (1) the Mac Orca desktop runtime pinned via `--bind` to the host's private Tailscale `utun` interface (Tailscale CGNAT `100.64.0.0/10:6768`) solely for paired Mac↔WSL remote orchestration ([ADR-0003](docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md)), and (2) the key-only `openssh-server` of `SOTA-Harness-VM` on `192.168.77.2:22` on the Hyper-V internal switch `SOTA-Internal` ([ADR-0010](docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md)), post-freeze only, after the `noesis#622` freeze-lift comment, independent out-of-band owner confirmation, an `L11` maintenance window, the `15` ACL deny rules, and the `3` Defender Firewall blocks; for containers, see `AGENTS.md` rule 3), `MAC_BROKER_PORTS=0`, `0` secrets in git, `exclude-newer = "7 days"` lockfile cooldown, SHA-pinned GitHub Actions, and opposite-family blind review (`REVIEW.md`).
4. **Bounded ADRs:** Exactly `10` living MADR 4.0 records (`docs/adrs/ADR-0001`..`ADR-0010`) covering `L0`–`L11` — see [docs/adrs/CATALOG.md](docs/adrs/CATALOG.md).
5. **Primary-Source Convergence:** Before any model, library, or tool is recommended or adopted, its dates (`createdAt`/`published_at`), SPDX license, official tag or registry entry, and host and hardware fit must be checked at live primary sources and recorded in a falsification table.
6. **Clean Start:** Open a brand-new agent session using [HANDOFF_BOOTSTRAP.md](HANDOFF_BOOTSTRAP.md).
