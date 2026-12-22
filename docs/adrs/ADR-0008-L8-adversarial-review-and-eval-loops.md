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

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [UKGovernmentBEIS/inspect_ai](https://github.com/UKGovernmentBEIS/inspect_ai/releases/tag/0.3.297) | MIT | `0.3.297` | Released 2026-12-09. Locked in `uv.lock`. |
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | MIT | — | Active, not archived. The committed config uses the `echo` provider, so it calls no model. |
| [pytest-dev/pytest](https://github.com/pytest-dev/pytest/releases/tag/9.2.0) | MIT | `9.2.0` | Released 2026-10-27. Locked in `uv.lock`. |
| [pytest-dev/pytest-xdist](https://github.com/pytest-dev/pytest-xdist/releases/tag/v3.9.0) | MIT | `3.9.0` | Released 2026-12-11. Locked in `uv.lock`. |
| [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis/releases/tag/v6.173.3) | MPL-2.0 | `6.173.3` | Released 2026-12-14. Locked in `uv.lock`; identifier taken from PyPI. |
| [protect-main ruleset](https://github.com/seathatflowsinourveins/sota-harness/rules/30185270) | Repository setting | `30185270` | Read through the authenticated GitHub API: active on `main` with no bypass actors. Requires a PR, squash merge, both CI jobs and resolved threads. It requires `0` approvals, so the opposite-family review is enforced by `REVIEW.md`, not by GitHub. |
| [CI run 50967145176](https://github.com/seathatflowsinourveins/sota-harness/actions/runs/50967145176) | Repository evidence | `e952e18df1c5` | Linux job 52s, macOS job 38s, whole run 1m 1s. |
| [stanfordnlp/dspy](https://github.com/stanfordnlp/dspy), [gepa-ai/gepa](https://github.com/gepa-ai/gepa), [trycua/cua](https://github.com/trycua/cua) | MIT | — | Candidates, not adopted. |
| [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | Apache-2.0 | — | Candidate, not adopted. |
