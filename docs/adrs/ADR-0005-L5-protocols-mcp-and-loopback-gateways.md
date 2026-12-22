---
status: accepted
date: 2026-12-21
layer: L5
---

# ADR-0005: Protocols, MCP, and Loopback API-Key Gateways

## Context and Problem Statement

Mixing consumer OAuth credentials onto shared proxy gateways violates fail-closed account boundaries, and several legacy LLM proxies carry severe CVEs, archival status, or maintenance risk.

## Considered Options

- **Official MCP SDKs + loopback `agentgateway/agentgateway` (`Apache-2.0`) for API-key-only Lane-2 routing** — Chosen for protocol standardization and clean OAuth separation.
- **Legacy/compromised LLM proxies (`litellm`, archived `tensorzero`, stale `Portkey-AI/gateway`)** — Rejected on security, supply-chain, or maintenance grounds.
- **Consumer-OAuth proxying (`CLIProxyAPI`)** — Rejected because consumer OAuth stays strictly inside first-party native CLIs.

## Decision Outcome

- Standardize tool transport on official **Model Context Protocol** SDKs (`modelcontextprotocol/python-sdk` `mcp>=2.3.0`, `modelcontextprotocol/typescript-sdk` v2).
- Wire project-scoped local MCP strictly via `.mcp.json` over `stdio` for `codebase-memory-mcp` and `xerj` (`--no-autostart --disable-feedback`, `XERJ_URL=http://127.0.0.1:9200`), bounded at `<= 3` eager servers with zero broker/CDP endpoints.
- Keep Lane-1 consumer OAuth strictly inside first-party native CLIs (`0%` OAuth on shared gateways).
- Route Lane-2 banked API keys strictly over loopback `127.0.0.1:20128` via **`agentgateway/agentgateway`** `v1.8.1` (`Apache-2.0`), pinned by release SHA-256 digests in `UPSTREAM_MANIFEST.toml` `[layers.L5]`:
  - `darwin-arm64`: `90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945`
  - `linux-amd64`: `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191`
  Explicit `config.enableIpv6: false`, `config.adminAddr: "127.0.0.1:15010"`, `config.statsAddr: "127.0.0.1:15020"`, `config.readinessAddr: "127.0.0.1:15021"`, and `gateways.banked-api-loopback.bindAddress: "127.0.0.1"` eliminate all upstream wildcard listener defaults (`0.0.0.0` / `::`). The admin port is `15010` instead of the upstream default `15000` to avoid a conflict with `mlflow` on the WSL host (reported by the owner, not checked from the Mac).
  Because `agentgateway -f <file>` mutates `<file>` in place on startup to insert an auto-generated `config.session.key`, always launch it from a runtime copy outside git.
- Ship two configs: `configs/gateway/agentgateway.yaml` is the key-free base (health check and local embeddings), and `configs/gateway/agentgateway.banked.yaml` adds the banked-key routing. The banked file routes exactly the six Frontier Triad chat models as `<provider>/<model>`, with no wildcards, and answers `404` to any other name. Provider keys come only from `$OPENAI_API_KEY`, `$ANTHROPIC_API_KEY`, and `$GEMINI_API_KEY`.
  - **Client authentication:** `llm.policies.apiKey` runs in `strict` mode. Every LLM request must send `Authorization: Bearer <key>` matching `$OMNIROUTE_MASTER_API_KEY`, or it gets `401`. The gateway does not start when that variable is unset, and a `require` rule refuses every caller when it is blank. `/healthz` and the `/v1/embeddings` route to local Ollama need no key and never use a provider key.
  - **Path allowlist:** `llm.policies.authorization` allows only `POST` to `/v1/chat/completions`, `/v1/messages`, and `/v1/responses`, and `GET /v1/models`; other LLM requests get `403`. Without it, `v1.8.1` forwards unrecognized paths, such as file or batch endpoints, with the provider key.
  - **Read-only runtime copy:** Start it from a copy outside git made with `install -m 400`. The admin port has no login, and its API can rewrite a writable config file, which the gateway then reloads. In a test on 2026-12-22 this turned `strict` off within seconds; a read-only copy blocked it.
  - **Limit:** This does not stop a process running as the same user, which can change the copy's permissions or read the client key. The gateway checks only a request's top-level model, not models used by a provider's server-side tools.
  - **Least privilege:** `just eval-banked` resolves only `OMNIROUTE_MASTER_API_KEY` and unsets the provider key variables. `DOTENV_PATH=/dev/null` keeps promptfoo from loading them back from a local `.env` (tested with promptfoo `0.128.0`).
  - **Verified binary:** `just gateway-validate` compares the installed binary with the digest above for its platform before running it, then validates temporary copies of both files with placeholder keys. `agentgateway` is installed per machine outside `mise.toml`/`mise.lock` and is not executed in `ci.yml`.
  - **SSH tunnel template:** `configs/gateway/local.sota.banked-gateway-tunnel.plist.template` passes `-F none` (skipping user and system SSH configs so no inherited `LocalForward` can leak), `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes`, `GatewayPorts=no`, `ExitOnForwardFailure=yes`, explicit placeholders (`REPLACE_WITH_PORT`, `REPLACE_WITH_IDENTITY_FILE`, `REPLACE_WITH_KNOWN_HOSTS`, `REPLACE_WITH_USER@REPLACE_WITH_HOST`), and forwards **only** `127.0.0.1:20128:127.0.0.1:20128`. Do **not** forward `adminAddr` `127.0.0.1:15010` persistently because the admin API has no login (and ensure nothing already binds local `:20128`).
  - **Legacy env var name (post-freeze rename):** `OMNIROUTE_MASTER_API_KEY` is retained temporarily for backward compatibility with the live `fnox` `banked_api` profile and `just eval-banked`. Rename to a gateway-neutral secret key in a coordinated post-freeze PR once `noesis#622` lifts and `noesis` exits `omniroute`.
- Run the banked gateway on the Linux host as the systemd user unit `configs/systemd/sota-agentgateway.service`:
  - **Staged copies:** Each start copies the binary (`0500`) and the banked config (`0400`) to `%t/sota-agentgateway/`, a `0700` directory. `ExecStopPost` deletes both.
  - **Checked before start:** `just gateway-validate-runtime` refuses links, other modes, a config that differs from the tracked file, and a binary whose digest is not the one above. Only then does it run the staged binary with `--validate-only`, using `env -i` and placeholder keys. It returns the binary's exit code, so a failure stops that start attempt. systemd retries every 5 seconds until the cause is fixed or the unit is stopped.
  - **Pinned tools:** The unit calls `just`, `yq`, and `fnox` by their full `mise` install paths, not through shims. Contract tests and CI compare those versions with `UPSTREAM_MANIFEST.toml` `[layers.L0]`.
  - **Environment:** `/usr/bin/env -i` starts `just` with only `PATH` and `HOME`, so an inherited `JUST_DRY_RUN` or other `JUST_*` variable cannot skip the checks. It starts `fnox` with only `PATH`, `HOME`, `NO_PROXY`, and `no_proxy`, because `fnox exec` passes the variables it inherits to the gateway. This keeps consumer OAuth tokens such as `CLAUDE_CODE_OAUTH_TOKEN`, proxy settings, and `ADMIN_ADDR` away from `agentgateway`. `UnsetEnvironment=` also drops `JUST_DRY_RUN`, proxy settings, `ADMIN_ADDR`, `STATS_ADDR`, and `READINESS_ADDR`.
  - **Keys:** `fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY` resolves only those four keys. The unit file holds none.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

## Consequences

- `ast-grep` rejects wildcard `0.0.0.0` literals across three YAML scalar kinds (`plain_scalar`, `double_quote_scalar`, `single_quote_scalar`; configured scan excludes `.github/**` and `rules/**`), OPA (`policy/sota_harness.rego`) enforces loopback-only hosts (`127.0.0.1` or `::1`), and both files in `configs/gateway/` explicitly bind IPv4 `127.0.0.1` with `enableIpv6: false`. Contract tests and CI compare both files with their full expected structure, so a literal key, a wildcard model, a weaker client-auth or path rule, an extra listener, or a committed `config.session` fails.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | MIT | `2.3.0` | Released 2026-10-02. `mcp` is locked in `uv.lock`. |
| [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | MIT, moving to Apache-2.0 | — | Transition described in its `LICENSE` file. No package in this repository uses it yet. |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | Apache-2.0 | `1.8.1` | Released 2026-12-01. Both digests above match the GitHub release assets. The banked file was run on the Mac on 2026-12-22 with placeholder keys and a local dummy upstream: `401` without the client key, `200` for all six models with it, `404` for other names, `403` for other paths. |
| [agentgateway API key authentication](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authentication/apikey-authn/) | Vendor docs | — | Documents `llm.policies.apiKey` and its modes. Only `strict` requires a key; the default, `optional`, lets requests without one through. |
| [BerriAI/litellm](https://github.com/BerriAI/litellm) | MIT outside `litellm/enterprise/`, per its `LICENSE` file | — | Rejected. PyPI releases 1.82.7, 1.82.8 and 1.107.0 carried malicious code ([MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144)). Critical proxy takeover published 2026-12-18 ([GHSA-pr9m-xfj5-j534](https://github.com/BerriAI/litellm/security/advisories/GHSA-pr9m-xfj5-j534)). |
| [tensorzero/tensorzero](https://github.com/tensorzero/tensorzero) | Apache-2.0 | — | Rejected. The repository is archived. |
| [Portkey-AI/gateway](https://github.com/Portkey-AI/gateway) | MIT | — | Rejected as stale. Latest release 2026-01-12. |
| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | — | Rejected on policy: it proxies consumer OAuth. Not a license finding. |
