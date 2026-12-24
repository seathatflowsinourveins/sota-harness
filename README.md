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

Without the key, this address must answer `401`. If it answers `200`, the node runs without a key.

`xerj service status --name sota-harness` shows whether the service runs. It says `not installed` after an uninstall, even if another command has started the old node again. Without `--name`, it shows the default service instead. This command and `xerj service install` print an `https://` address, but the node speaks plain HTTP. On macOS, `xerj service install` can fail with `Bootstrap failed` while the service's old process is still stopping, after `uninstall` or after a change of the flags. No node runs then, so wait a few seconds and run it again.

Text that a website planted while a node ran without a key survives a reinstall and the next `xerj autoindex`. To get rid of it, replace the node together with its data. This deletes everything stored on this node, and the steps bring back only the index that the command in step 7 builds. They do not cover anything else that indexed into this node: an `xerj autoindex --watch`, a scheduled job, or a command with another prefix, another spelling of the address or its own `--state-dir`. Such a command can have an old journal, which lists files as indexed although their data is gone. Do not run it on the new node with that journal, because it can fail or leave files out.

1. Close all agent sessions that use this node, and stop every `xerj autoindex --watch` and every scheduled job that indexes into it. Starting them again is not part of these steps.
2. Run `xerj service uninstall --name sota-harness`. From now until step 6 is done, run no other `xerj` command: in `rc.107`, `xerj search` and `xerj def` start a stopped node again with its old flags.
3. Repeat `lsof ~/.local/share/xerj/sota-harness-data/node.lock` until it prints nothing at all. An error message is not an empty listing, although `lsof` exits `1` for both: find out why it failed before you go on. Only if it says `No such file or directory` for exactly this path, there is no lock file to wait for, for example because step 4 is already done: go on to step 4. The listing shows every process of your account that has this file open, not only the node. If a process is still listed after a minute, look at its `COMMAND`, and run `ps -p <PID> -o args= -ww` with its `PID` (without `-ww`, macOS cuts the line off at the edge of the terminal). Only if `COMMAND` is `xerj` and the arguments contain `--data-dir` with the full path of exactly `~/.local/share/xerj/sota-harness-data`, it is this node: run `kill <PID>`. Do not `kill` any other process, but find out what it is and close it the normal way. Then repeat the `lsof` command, and do not go on to step 4 while any process holds `node.lock`.
4. Delete only `~/.local/share/xerj/sota-harness-data`.
5. Delete the old journals that have the address and prefix of step 7. They are outside that directory and list files as indexed, so with one of them, `xerj autoindex` can send only the files that changed and still exit `0`. `find -L ~/.xerj/autoindex -name journal.ndjson -exec grep -l '"url":"http://127\.0\.0\.1:9210","prefix":"sota-harness"' {} +` lists them. Their data is gone now, whatever folder they were made for. Delete the folder that each listed file is in, and leave the other folders alone, because other nodes keep their journals there too. Repeat the command until it prints nothing at all. `No such file or directory` for `~/.xerj/autoindex` itself also means that there is no journal. Any other error message, such as `Permission denied`, means that the command could not read everything and that a journal can be missing from the list: fix the cause and repeat the command before you go on.
6. Run the two setup commands above. Then check `GET http://127.0.0.1:9210/v1/embedding/identity` without and with the key, before you index anything. Without the key, `curl -q -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9210/v1/embedding/identity` must print `401`. With the key, the `curl` command above (the one with `--variable key@"$HOME/.local/share/xerj/sota-harness-data/admin.key"`) must return `"backend":"proxy"`. If the first check prints `000`, no node answers: wait a few seconds, and if that does not help, run the `xerj service install` command again, as described above for `Bootstrap failed`. If it prints `200`, a node without a key answers. It can be the old one, still running although its data directory is already deleted. The `lsof` command of step 3 cannot show that one, but `lsof -nP -iTCP:9210 -sTCP:LISTEN` does: start again at step 2, and in step 3 check and stop the process in this listing in the same way, until it prints nothing too. If the second check returns another `backend`, the node uses the wrong embedder. Do not go on to step 7 until both checks pass. If one keeps failing, find the cause and start again at step 2.
7. Go to the permanent main checkout of `sota-harness`, never a temporary worktree, and run `xerj autoindex . --url http://127.0.0.1:9210 --prefix sota-harness` there. `git worktree list` shows the main checkout first. XERJ ties the prefix to the folder it indexes: after a run from a worktree, it refuses this command in the main checkout, even when the worktree is gone.

An agent session that stayed open during the switch must be restarted: its `xerj mcp` gets `401` until it starts again.

The node listens on loopback only and has its own data directory, so XERJ searches through `.mcp.json` stay isolated from other lanes. On an existing node, run `xerj service uninstall --name sota-harness` before reinstalling so the old process cannot remain on `auto`, and, with the key as above, confirm `GET http://127.0.0.1:9210/v1/embedding/identity` returns `"backend":"proxy"` before rebuilding indexes (`rc.107` does not log its embedding backend until a `semantic_text` index is created or opened). After indexing, confirm `node.log` reports `embedding backend: external proxy` (on Linux, read `journalctl --user -u xerj-sota-harness.service` instead) and `GET http://127.0.0.1:9210/v1/embedding/identity?index=sota-harness-docs` returns `"backend":"proxy"`. In a shell, `xerj autoindex`, `xerj status`, `xerj search` and `xerj def` need `--prefix sota-harness` alongside `--url http://127.0.0.1:9210`, because they default to prefix `ax`. `xerj autoindex` ignores `XERJ_URL` and defaults to port `9200`, and `xerj status` defaults to `http://localhost:9200` when `XERJ_URL` is unset (exiting `2` if unreachable). When neither `--url` nor `XERJ_URL` is set, `xerj search` and `xerj def` [resolve a local node](https://github.com/xerj-org/xerj/blob/v1.0.0-rc.107/engine/crates/xerj-common/src/localnode.rs#L178-L233): they use `http://localhost:9200` if port `9200` accepts connections; otherwise they use another live recorded local node, or else the port of the newest restartable launch record outside the system temp directory (skipping hub nodes in both cases), and fall back to `9200`. Via MCP, `xerj mcp` has no `--prefix` flag and `xerj_search`/`xerj_def` default to `ax`, so pass `prefix: "sota-harness"` on calls to those two tools. `xerj search` is lexical-only, while `sota-harness-docs` stores `768d` `semantic_text` vectors served by local Ollama `embeddinggemma-2:740m` through a key-free loopback proxy. Staging `--config` at `~/.local/share/xerj/xerj.sota-harness.toml` avoids macOS `launchd` TCC hangs against `~/Documents/` and survives worktree removal. After changing the tracked TOML, re-run the staging command, then `xerj service uninstall --name sota-harness` and the `xerj service install` command above: `xerj service` has no `restart` subcommand, and `install` with unchanged flags does not restart a running node.

`.xerjignore` keeps `uv.lock` and `mise.lock` out of the index. On a node that indexed them before, the next `xerj autoindex` run deletes their documents without asking. In `rc.107`, the exit-`4` stop and `--drop-indexed` cover only a reduced `--plan`, although `--help` says otherwise. XERJ never indexes dot-named paths below the indexed folder, so use `grep` for `.github/`, `.claude/`, and the dotfiles in the repository root.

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

1. **Zero Self-Invention:** `0` custom frameworks, standalone wrappers, or script files outside `tests/` (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, `#!` shebangs, `100755` executables). Every check runs through native upstream OSI tools (`mise`, `uv`, `prek`, `ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`, `zensical`, `lychee`, `pytest-xdist`). The two bounded personal-workspace license exceptions, `just` (`CC0-1.0`) and the `xerj` prebuilt binary, are recorded as `license_exceptions` in `UPSTREAM_MANIFEST.toml`.
2. **Frontier Models Only:** `claude-opus-5-6` / `claude-sonnet-5-6` (`Claude Code 2.1.358`), `gpt-6.3-astra` (`Codex 0.179.0`, `model_reasoning_effort="high"` by default, `service_tier=default`, `fast_mode=false`), `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-hydrogen` (`AGY 1.6.1`), `gemini-helium` (`AGY 1.6.1`, focused executor tasks only), and sole local Ollama embeddings `embeddinggemma-2:740m` (`Apache-2.0`, `127.0.0.1:11434`).
3. **Fail-Closed Hygiene:** Strict `127.0.0.1` loopback binds (sole exception on the host: the Mac Orca Tailscale CGNAT `100.64.0.0/10:6768` `--bind` in [ADR-0003](docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md); for containers, see `AGENTS.md` rule 3), `MAC_BROKER_PORTS=0`, `0` secrets in git, `exclude-newer = "7 days"` lockfile cooldown, SHA-pinned GitHub Actions, and opposite-family blind review (`REVIEW.md`).
4. **Bounded ADRs:** Exactly `10` living MADR 4.0 records (`docs/adrs/ADR-0001`..`ADR-0010`) covering `L0`–`L11` — see [docs/adrs/CATALOG.md](docs/adrs/CATALOG.md).
5. **Primary-Source Convergence:** Before any model, library, or tool is recommended or adopted, its dates (`createdAt`/`published_at`), SPDX license, official tag or registry entry, and host and hardware fit must be checked at live primary sources and recorded in a falsification table.
6. **Clean Start:** Open a brand-new agent session using [HANDOFF_BOOTSTRAP.md](HANDOFF_BOOTSTRAP.md).
