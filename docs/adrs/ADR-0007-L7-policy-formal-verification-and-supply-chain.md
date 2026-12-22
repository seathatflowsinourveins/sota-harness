---
status: accepted
date: 2026-12-21
layer: L7
---

# ADR-0007: Policy, Formal Verification, and Supply Chain

## Context and Problem Statement

Enforcing pure-upstream hygiene requires fast, deterministic, zero-custom-Python enforcement across code, policies, workflows, lockfiles, and secrets.

## Considered Options

- **Native upstream CLI gates (`ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`) + SHA-pinned GitHub Actions** — Chosen for deterministic enforcement with zero custom Python validators.
- **Custom Python lint/policy orchestrators** — Rejected under zero self-invention.
- **Adopting `github/gh-aw` immediately** — Held due to open high-severity security advisory.

## Decision Outcome

Enforce every gate natively via SHA-pinned CI (`.github/workflows/ci.yml`) and `justfile`:

- **Lint & Types:** `ruff` (`0.17.7`), `ty` (`1.4.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) runs live in CI via pure `yq`/`jq`/`opa eval` (zero inline Python). OPA `1.23.3` (published `2026-12-16T19:21:58Z`) is an explicit Lockfiles-7d security-patch exemption closing `7` published GHSAs in `<=1.23.2` (listed in `UPSTREAM_MANIFEST.toml` `[layers.L7]`), reaching 7d cooldown `2026-12-23T19:22:00Z`. `informalsystems/quint` (`0.35.0`) is pinned in `mise.toml` for `L11` domain state-machine specs and is intentionally not executed in `L0`–`L10` CI.
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.7.1`), `trivy` (`0.77.0`), `syft` (`1.57.2` CycloneDX SBOM uploaded via `actions/upload-artifact` with `14`-day retention).
- **Security Hold:** `github/gh-aw` held pending resolution of published high-severity advisories.
- **Rejected Overlaps:** `black`, `isort`, `flake8`, `mypy`, `pyright`, and `pre-commit` (replaced by `prek`).

## Consequences

- Zero custom validator scripts; every PR produces verifiable SBOM, policy, AST, secret, and workflow-security proof.
