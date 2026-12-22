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
- Keep Lane-1 consumer OAuth strictly inside first-party native CLIs (`0%` OAuth on shared gateways).
- Route Lane-2 banked API keys strictly over loopback `127.0.0.1:20128` via **`agentgateway/agentgateway`** (`configs/gateway/agentgateway.yaml`, `Apache-2.0`). Explicit `config.enableIpv6: false`, `config.adminAddr: "127.0.0.1:15000"`, `config.statsAddr: "127.0.0.1:15020"`, and `config.readinessAddr: "127.0.0.1:15021"` close upstream wildcard defaults; because `agentgateway v1.8.1` `binds[]` exposes `port` without a `host` field, OS/container firewall rules must enforce loopback-only listener access in production.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

## Consequences

- Every gateway bind is verified loopback-only (`127.0.0.1`) by OPA (`policy/sota_harness.rego`) and `ast-grep`.
