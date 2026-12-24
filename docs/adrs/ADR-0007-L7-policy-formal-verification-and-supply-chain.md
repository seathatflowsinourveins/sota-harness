---
status: accepted
date: 2026-12-24
layer: L7
---

# ADR-0007: Policy, Formal Verification, and Supply Chain

## Context and Problem Statement

Enforcing pure-upstream hygiene requires fast, deterministic enforcement, without custom Python outside `tests/`, across code, policies, workflows, lockfiles, and secrets.

## Considered Options

- **Native upstream CLI gates (`ruff`, `ty`, `ast-grep`, `opa`, `quint`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`) + SHA-pinned GitHub Actions** — Chosen for deterministic enforcement with zero custom Python validators outside `tests/`.
- **Custom Python lint/policy orchestrators** — Rejected under zero self-invention.
- **Quint's default `rust` backend, or `quint verify` with its default checker, Apalache** — Rejected because each downloads another program at run time without checking its digest, so `mise.lock` would not cover it.
- **Quint's `--witnesses`, or an invariant that says a required state is never reached** — Rejected as the check that random runs reach a state. `--witnesses` is deprecated and only counts, so a count of `0` still exits with `0`. The negated invariant would have to pass when its command fails, and a typo fails too.
- **Adopting `github/gh-aw` immediately** — Held due to open high-severity security advisory.

## Decision Outcome

Enforce every gate natively via SHA-pinned CI (`.github/workflows/ci.yml`) and `justfile`:

- **Lint & Types:** `ruff` (`0.17.7`), `ty` (`1.4.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) runs live in CI via pure `yq`/`jq`/`opa eval` (zero inline Python). OPA `1.23.3` (published `2026-12-16T19:21:58Z`) closes `7` published GHSAs in `<=1.23.2` (listed under Primary-Source Evidence), so it was adopted early under a Lockfiles-7d security-patch exemption. It completed the 7d cooldown on `2026-12-23T19:22:00Z`, and the exemption is removed from `UPSTREAM_MANIFEST.toml`.
- **Formal Specification:** `specs/harness_invariants.qnt` states the governance rules of `L0`–`L10` as a state machine. `quint-co/quint` (`0.35.0`) type-checks it, runs its unit tests, checks `allInvariants` on `1000` random runs, and checks that such runs reach every required state, in `just policy` and in both CI jobs. Specs for the `L11` domain belong in `noesis`, not here.
    - **Review gate** (`REVIEW.md`): a merge needs green CI and a cold-start, read-only review with `P0=0` and `P1=0` of a clean checkout of exactly the final head, against a freshly fetched `refs/remotes/origin/main`, with its verdict line, and by an approved model of a family that wrote nothing in the pull request. A clean checkout is a fact about the review. The spec doesn't infer it from the author's worktree, which can differ from the reviewer's checkout and change before the merge.
    - **Circuit breaker** (`REVIEW.md`): there are at most `2` fix rounds. If the head then still fails, nothing more is pushed or merged.
    - **Worktree** ([ADR-0003](ADR-0003-L2-interactive-harnesses-and-orca-fleet.md)): it is removed only after merge or close, when it is clean and all its commits are saved.
    - **Cutover** ([ADR-0010](ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md)): at most one `MASTER` runs. Until one comment meets every condition of the freeze-lift comment, nothing changes. A hidden, edited, or withdrawn comment doesn't count. The old `MASTER` stops only after the owner has decided who finishes the open items. The new `MASTER` and the `L11` cutover also wait until the old `MASTER` can no longer restart and, as a separate confirmation, no other bot still acts for it. In two points the spec is stricter than the wording of ADR-0010, which names only the freeze-lift comment for `L11` and describes no second cutover: `L11` waits for the old `MASTER` too, and after a rollback another cutover needs that decision and that confirmation again.
    - **Required states:** each `observation` in the spec is a state without which an invariant would prove little, such as a merge or a running new `MASTER`. `quint run` only warns when no run reaches one, so each has its own `quint run --observation` command, which then fails. With several in one command, reaching one is enough. The contract tests compare these commands with the spec. They also remove each condition of a review and of the freeze-lift comment, the owner's decision, the confirmation about the other bots, and the start of the new `MASTER`, one at a time, from a copy and expect the gate to fail.
    - **Backend:** every command that simulates has `--backend=typescript`, which is part of the binary pinned in `mise.lock`.
    - **Limits:** the random runs are a sample and no proof. The spec checks the rules, not whether a real merge, worktree, or host follows them. It takes facts such as a clean checkout or a stopped bot as given, and it says what must never happen, not that a required step is ever taken. It leaves out several rules, among them: a pull request that replaces a closed one and inherits its findings and fix rounds, commits that reach `main` after a review, the cap of `13` bots, the MySQL Retirement Gate, and the post-freeze checklist. The header of the spec lists more.
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.7.1`), `trivy` (`0.77.0`), `syft` (`1.58.0` CycloneDX SBOM uploaded via `actions/upload-artifact` with `14`-day retention).
- **Full dependency scan:** `trivy-action` runs with `TRIVY_INCLUDE_DEV_DEPS`, because every dependency is in a dependency group, which Trivy otherwise skips.
- **Stricter scans:** `gitleaks` runs with `--ignore-gitleaks-allow`, so an inline comment can't hide a secret. `ast-grep scan` skips hidden folders and every file that a `.gitignore`, `.ignore`, or personal ignore pattern matches, so a local run can miss a file that CI scans in its fresh checkout. `ast-grep test` runs the tests of the import rule, which are all in one file in `tests/ast-grep/`. It fails if an ignore pattern hides that file, or if the rules can't be loaded, for example because a global ignore pattern matches the rule file. The import rule refuses a banned name anywhere in an `import` statement, except as an alias, and any name with a non-ASCII letter, in files that `ast-grep` takes for Python, such as `.py` and `.pyi`, but not `.pyw`. It doesn't see `importlib.import_module`, `exec`, or an import in another file type.
- **Left to the review:** The checks catch mistakes, not a PR written to get around them. Tests cover only parts of the gate definitions in `ci.yml`, the `justfile`, `.pre-commit-config.yaml`, scanner rules, ignore files, and tool settings, and none looks for ignore comments or for the `--ignore-gitleaks-allow` flag. `uv lock --check` accepts a changed download URL or package source, and `mise lock --check` a changed URL or another version than the pin; the contract tests catch the version. `mise.toml` names no Python patch release, so for that they compare `mise.lock` with the workflows. Such a change shows in the diff, and the review in `REVIEW.md` has to judge it.
- **Security Hold:** `github/gh-aw` held pending resolution of published high-severity advisories.
- **Rejected Overlaps:** `black`, `isort`, `flake8`, `mypy`, `pyright`, and `pre-commit` (replaced by `prek`).

## Consequences

- Zero custom validator scripts outside `tests/`. Custom checks are in `tests/`, in inline commands of `.github/workflows/ci.yml`, such as the OPA and observability steps, and in `justfile` recipes such as `doctor` and `gateway-validate`. Every PR produces verifiable SBOM, policy, AST, secret, and workflow-security proof.

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3) | Apache-2.0 | `1.23.3` | Published 2026-12-16T19:21:58Z; completed the 7d cooldown 2026-12-23T19:22:00Z. `linux-x64` `sha256:eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c`; `macos-arm64` `sha256:25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1`. |
| [quint-co/quint](https://github.com/quint-co/quint/releases/tag/v0.35.0) | Apache-2.0 | `0.35.0` | Checked 2026-12-24. Released 2026-11-27T13:39:04Z. `mise.lock` digests match GitHub's for both platforms. `informalsystems/quint` redirects here. No published advisories. By their source, the default backend downloads [`quint_evaluator` `v0.8.0`](https://github.com/quint-co/quint/blob/v0.35.0/quint/src/rust/binaryManager.ts) and `quint verify` downloads [Apalache](https://github.com/quint-co/quint/blob/v0.35.0/quint/src/apalache.ts), and neither checks a digest. `quint run` [fails](https://github.com/quint-co/quint/blob/v0.35.0/quint/src/cliCommands.ts) if it reaches none of its `--observation` states. |
| [ast-grep/ast-grep](https://github.com/ast-grep/ast-grep/releases/tag/0.51.4) | MIT | `0.51.4` | Released 2026-12-12. `mise.lock` digests match GitHub's for both platforms. |
| [astral-sh/ruff](https://github.com/astral-sh/ruff/releases/tag/0.17.7) | MIT | `0.17.7` | Released 2026-12-10. `mise.lock` digests match GitHub's for both platforms. |
| [astral-sh/ty](https://github.com/astral-sh/ty/releases/tag/1.4.0) | MIT | `1.4.0` | Released 2026-12-10. `mise.lock` digests match GitHub's for both platforms. |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | MIT | `8.30.1` | Released 2026-03-21. Upstream is feature complete and will ship security patches only. `mise.lock` digests match GitHub's for both platforms. |
| [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) | MIT | `1.33.1` | Released 2026-11-22. `mise.lock` digests match GitHub's for both platforms. |
| [rhysd/actionlint](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) | MIT | `1.7.12` | Released 2026-03-30. `mise.lock` digests match GitHub's for both platforms. |
| [google/osv-scanner](https://github.com/google/osv-scanner/releases/tag/v2.7.1) | Apache-2.0 | `2.7.1` | Released 2026-11-09. `mise.lock` digests match GitHub's for both platforms. |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) | Apache-2.0 | `0.77.0` | Released 2026-12-01T10:54:41Z. Pinned in `mise.toml`/`mise.lock` and CI `trivy-action` (CI runs `trivy-action`; `just security` omits local `trivy` to keep offline checks fast). |
| [anchore/syft](https://github.com/anchore/syft/releases/tag/v1.58.0) | Apache-2.0 | `1.58.0` | Checked 2026-12-23. Released 2026-12-16T19:39:57Z. `mise.lock` digests match GitHub's for both platforms. |
| [github/gh-aw](https://github.com/github/gh-aw) | MIT | — | Held. [GHSA-x3gj-fvw8-g4j9](https://github.com/github/gh-aw/security/advisories/GHSA-x3gj-fvw8-g4j9) (high, published 2026-12-07) lists no patched version. |
| [cedar-policy/cedar](https://github.com/cedar-policy/cedar), [sigstore/cosign](https://github.com/sigstore/cosign), [anchore/grype](https://github.com/anchore/grype) | Apache-2.0 | — | Candidates, not adopted. |
| [psf/black](https://github.com/psf/black), [PyCQA/isort](https://github.com/PyCQA/isort), [pre-commit/pre-commit](https://github.com/pre-commit/pre-commit) | MIT | — | Rejected as overlapping with `ruff` and `prek`. Not a license finding. |
| [PyCQA/flake8](https://github.com/PyCQA/flake8), [microsoft/pyright](https://github.com/microsoft/pyright) | MIT | — | Rejected as overlapping with `ruff` and `ty`. Identifier taken from their license files. |
| [python/mypy](https://github.com/python/mypy) | MIT, with PSF-licensed portions | — | Rejected as overlapping with `ty`. Terms taken from its `LICENSE` file. |

- OPA `1.23.3` fixes these advisories: [GHSA-5g9p-48c5-fv9h](https://github.com/open-policy-agent/opa/security/advisories/GHSA-5g9p-48c5-fv9h) (medium), [GHSA-7f3v-xhx9-r8wj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-7f3v-xhx9-r8wj) (high), [GHSA-3vxw-p2w9-mgrj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-3vxw-p2w9-mgrj) (medium), [GHSA-j899-53v3-qr3r](https://github.com/open-policy-agent/opa/security/advisories/GHSA-j899-53v3-qr3r) (medium), [GHSA-23v7-jj5x-3vqm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-23v7-jj5x-3vqm) (high), [GHSA-9fg8-2894-vcxm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-9fg8-2894-vcxm) (high), [GHSA-vr2q-gvqr-8546](https://github.com/open-policy-agent/opa/security/advisories/GHSA-vr2q-gvqr-8546) (high).
- `osv-scanner` can lag upstream. On 2026-12-22 it reported no issue for `urllib3` `2.8.0`, although the project had published four advisories fixed in `2.8.1` on 2026-12-15, among them [GHSA-rhw4-jf8v-p749](https://github.com/urllib3/urllib3/security/advisories/GHSA-rhw4-jf8v-p749) (high). `uv.lock` has `2.8.1`.
- Zero OSV vulnerability exceptions are active in `.github/osv-scanner.toml`: the prior [GHSA-rr9w-vmjp-9cg9](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9) exception for transitive `pillow` `13.0.0` was removed by switching the local Python client from `mlflow` to `mlflow-skinny` with `alembic` and `sqlalchemy` (ADR-0009).
