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
- Route Lane-2 banked API keys strictly over loopback `127.0.0.1:20128` via **`agentgateway/agentgateway`** `v1.8.1` (`configs/gateway/agentgateway.yaml`, `Apache-2.0`), pinned by release SHA-256 digests in `UPSTREAM_MANIFEST.toml` `[layers.L5]`:
  - `darwin-arm64`: `90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945`
  - `linux-amd64`: `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191`
  Explicit `config.enableIpv6: false`, `config.adminAddr: "127.0.0.1:15010"`, `config.statsAddr: "127.0.0.1:15020"`, `config.readinessAddr: "127.0.0.1:15021"`, and `gateways.banked-api-loopback.bindAddress: "127.0.0.1"` eliminate all upstream wildcard listener defaults (`0.0.0.0` / `::`). The admin port is `15010` instead of the upstream default `15000` to avoid a conflict with `mlflow` on the WSL host (reported by the owner, not checked from the Mac).
  Because `agentgateway -f <file>` mutates `<file>` in place on startup to insert an auto-generated `config.session.key`, always launch it from a runtime copy or with a pre-seeded session key injected via `fnox` outside git.
- Ship the banked-key routing as `configs/gateway/agentgateway.banked.yaml`. It sends `openai/*`, `anthropic/*`, and `gemini/*` models to their providers with keys read only from `$OPENAI_API_KEY`, `$ANTHROPIC_API_KEY`, and `$GEMINI_API_KEY`. `just gateway-validate` checks both files with placeholder keys and does not write to them.
  - The gateway has no client authentication, and the wildcards accept any model name from each provider. While it runs, any local process can spend the banked keys, so start it only when needed.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

## Consequences

- `ast-grep` rejects wildcard `0.0.0.0` literals across three YAML scalar kinds (`plain_scalar`, `double_quote_scalar`, `single_quote_scalar`; configured scan excludes `.github/**` and `rules/**`), OPA (`policy/sota_harness.rego`) enforces loopback-only hosts (`127.0.0.1` or `::1`), and both files in `configs/gateway/` explicitly bind IPv4 `127.0.0.1` with `enableIpv6: false`. Contract tests and CI compare both files with their full expected structure, so a literal key, an extra listener, or a committed `config.session` fails.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | MIT | `2.3.0` | Released 2026-10-02. `mcp` is locked in `uv.lock`. |
| [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | MIT, moving to Apache-2.0 | — | Transition described in its `LICENSE` file. No package in this repository uses it yet. |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | Apache-2.0 | `1.8.1` | Released 2026-12-01. Both digests above match the GitHub release assets. The banked routing was run on the Mac on 2026-12-22 with placeholder keys and a local dummy upstream. |
| [BerriAI/litellm](https://github.com/BerriAI/litellm) | MIT outside `litellm/enterprise/`, per its `LICENSE` file | — | Rejected. PyPI releases 1.82.7, 1.82.8 and 1.107.0 carried malicious code ([MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144)). Critical proxy takeover published 2026-12-18 ([GHSA-pr9m-xfj5-j534](https://github.com/BerriAI/litellm/security/advisories/GHSA-pr9m-xfj5-j534)). |
| [tensorzero/tensorzero](https://github.com/tensorzero/tensorzero) | Apache-2.0 | — | Rejected. The repository is archived. |
| [Portkey-AI/gateway](https://github.com/Portkey-AI/gateway) | MIT | — | Rejected as stale. Latest release 2026-01-12. |
| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | — | Rejected on policy: it proxies consumer OAuth. Not a license finding. |
