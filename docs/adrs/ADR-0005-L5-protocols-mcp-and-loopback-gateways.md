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
  Explicit `config.enableIpv6: false`, `config.adminAddr: "127.0.0.1:15000"`, `config.statsAddr: "127.0.0.1:15020"`, `config.readinessAddr: "127.0.0.1:15021"`, and `gateways.banked-api-loopback.bindAddress: "127.0.0.1"` eliminate all upstream wildcard listener defaults (`0.0.0.0` / `::`).
  Because `agentgateway -f <file>` mutates `<file>` in place on startup to insert an auto-generated `config.session.key`, always launch it from a runtime copy or with a pre-seeded session key injected via `fnox` outside git.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

## Consequences

- `ast-grep` rejects wildcard `0.0.0.0` literals across three YAML scalar kinds (`plain_scalar`, `double_quote_scalar`, `single_quote_scalar`; configured scan excludes `.github/**` and `rules/**`), OPA (`policy/sota_harness.rego`) enforces loopback-only hosts (`127.0.0.1` or `::1`), and `configs/gateway/agentgateway.yaml` explicitly binds IPv4 `127.0.0.1` with `enableIpv6: false`.
