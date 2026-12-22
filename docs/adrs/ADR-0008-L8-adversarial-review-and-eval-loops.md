---
status: accepted
date: 2026-12-21
layer: L8
---

# ADR-0008: Adversarial Review and Evaluation Loops

## Context and Problem Statement

Self-approval and serial CI test suites hide defects and create severe feedback bottlenecks (previously `>23m` on macOS Apple Silicon).

## Considered Options

- **Opposite-family blind review (`REVIEW.md`) + `inspect-ai` + `promptfoo` + parallel `pytest-xdist` (`-n auto --dist worksteal`)** — Chosen to catch real defects before merge and cut CI feedback from `>23m` to sub-minute runs.
- **Serial `pytest` and same-family/self-review** — Rejected due to blind spots and slow macOS CI feedback.
- **Custom LLM-as-judge Python harnesses** — Rejected in favor of upstream `inspect-ai` and declarative `promptfoo`.

## Decision Outcome

- **Blind Cross-Family Review (`REVIEW.md`):** Strict `author_family != reviewer_family`, `same_family_waiver_permitted = false`, `P0=0 AND P1=0` on exact final head SHA, hard 2-round fix circuit breaker.
- **Evaluation Harness:** `UKGovernmentBEIS/inspect_ai` (`inspect-ai>=0.3.297`, `evals` group) and declarative `promptfoo` (`configs/evals/promptfooconfig.yaml`).
- **Parallel Verification:** `pytest` (`9.2.0`) + **`pytest-xdist` (`3.9.0`, `MIT`)** running `-n auto --dist worksteal -q` on both `ubuntu-latest` and `macos-15`, paired with `Hypothesis` (`6.173.3`).

## Consequences

- Independent defect discovery before every merge and dramatically faster macOS + Linux feedback loops.
