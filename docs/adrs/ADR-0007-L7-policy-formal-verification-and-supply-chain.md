---
status: accepted
date: 2026-12-21
layer: L7
---

# ADR-0007: Policy, Formal Verification, and Supply Chain

## Context and Problem Statement

Enforcing pure-upstream hygiene requires fast, deterministic, zero-custom-Python enforcement across code, policies, workflows, lockfiles, and secrets.

## Decision Outcome

Enforce every gate natively via SHA-pinned CI (`.github/workflows/ci.yml`) and `justfile`:

- **Lint & Types:** `ruff` (`0.17.7`), `ty` (`1.4.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) and `informalsystems/quint` (`0.35.0`).
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.7.1`), `trivy` (`0.77.0`), `syft` (`1.57.2` CycloneDX SBOM).
- **Security Hold:** `github/gh-aw` held pending resolution of published high-severity advisories.
- **Rejected Overlaps:** `black`, `isort`, `flake8`, `mypy`, `pyright`, and `pre-commit` (replaced by `prek`).

## Consequences

- Zero custom validator scripts; every PR produces verifiable SBOM, policy, AST, secret, and workflow-security proof.
