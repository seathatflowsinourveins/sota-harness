---
status: accepted
date: 2026-12-21
layer: L0
---

# ADR-0001: Toolchain, Secrets, and Zero Self-Invention

## Context and Problem Statement

Prior foundation repositories accumulated thousands of lines of custom Python validator scripts, duplicate manifest generators, and legacy text-assertion tests that caused high maintenance friction and false-positive drift.

## Considered Options

- **Pure declarative OSI upstream toolchain (`mise` + `uv` + `fnox` + `prek` + `just` + `yq`)** — Chosen for zero custom maintenance and byte-reproducible dual-OS locks.
- **Custom Python validator/manifest scripts** — Rejected due to drift, bloat, and false-positive contract debt.
- **Unpinned shell/Homebrew installs with plaintext `.env` files** — Rejected due to supply-chain and secret-exposure risk.

## Decision Outcome

Adopt a strictly declarative `L0` foundation powered solely by verified OSI upstream tools:

- **`mise` (`2026.12.8` cooled CI pin / `mise.toml` pinned CLIs)** for cross-platform tool installation, with per-platform checksums (`linux-x64`, `macos-arm64`) in `mise.lock` verified by `mise lock --check`.
- **`uv` (`0.13.14`)** with `exclude-newer = "7 days"` and dual-OS `uv.lock` (`darwin/arm64`, `linux/x86_64`).
- **`fnox` (`1.52.0`) + `age`** for encrypted out-of-band secret injection (`configs/fnox/fnox.template.toml`); zero plaintext `.env*` secrets in Git.
- **`prek` (`0.6.1`)** reading `.pre-commit-config.yaml` and **`just` (`1.59.0`)** reading `justfile`.
- **Hard Rule:** `0` non-test `.py` files under `scripts/` or `src/`, enforced by OPA (`policy/sota_harness.rego`) and `tests/test_harness_contracts.py`.

## Consequences

- Fresh macOS Apple Silicon and Linux hosts reproduce the exact toolchain in two commands (`mise install && uv sync --locked --group dev`).
- GitHub Pro on personal account `seathatflowsinourveins` (public repos) provides unlimited free CI minutes and full rulesets at `$0.00/mo`.
