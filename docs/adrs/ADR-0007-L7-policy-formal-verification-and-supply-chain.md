---
status: accepted
date: 2026-12-22
layer: L7
---

# ADR-0007: Policy, Formal Verification, and Supply Chain

## Context and Problem Statement

Enforcing pure-upstream hygiene requires fast, deterministic, enforcement without custom Python outside `tests/`, across code, policies, workflows, lockfiles, and secrets.

## Considered Options

- **Native upstream CLI gates (`ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`) + SHA-pinned GitHub Actions** — Chosen for deterministic enforcement with zero custom Python validators outside `tests/`.
- **Custom Python lint/policy orchestrators** — Rejected under zero self-invention.
- **Adopting `github/gh-aw` immediately** — Held due to open high-severity security advisory.

## Decision Outcome

Enforce every gate natively via SHA-pinned CI (`.github/workflows/ci.yml`) and `justfile`:

- **Lint & Types:** `ruff` (`0.17.7`), `ty` (`1.4.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) runs live in CI via pure `yq`/`jq`/`opa eval` (zero inline Python). OPA `1.23.3` (published `2026-12-16T19:21:58Z`) is an explicit Lockfiles-7d security-patch exemption closing `7` published GHSAs in `<=1.23.2` (listed in `UPSTREAM_MANIFEST.toml` `[layers.L7]`), reaching 7d cooldown `2026-12-23T19:22:00Z`. `quint-co/quint` (`0.35.0`) is pinned in `mise.toml` for `L11` domain state-machine specs and is intentionally not executed in `L0`–`L10` CI.
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.7.1`), `trivy` (`0.77.0`), `syft` (`1.57.2` CycloneDX SBOM uploaded via `actions/upload-artifact` with `14`-day retention).
- **Full dependency scan:** `trivy-action` runs with `TRIVY_INCLUDE_DEV_DEPS`, because every dependency is in a dependency group, which Trivy otherwise skips.
- **Known ways to silence a finding are refused:** `gitleaks` runs with `--ignore-gitleaks-allow`. Contract tests refuse every tracked file that matches no expected pattern, such as an ignore file or a second config file of a tool. They also refuse the known comments that silence `ast-grep`, `zizmor`, or `trivy`, or the `ruff` and `ty` comments for more than one line, and tracked files that `.gitignore` hides from scanners. They compare `.gitleaks.toml`, the scope of each `ast-grep` rule, and the exceptions in `.github/osv-scanner.toml` with the expected values, so a real false positive needs a reviewed change to the setting and its test. `shellcheck disable` comments and `noqa` or `ty: ignore` on a single line are left to the review, and so are comments that only affect formatting or import order.
- **Changing a gate is visible, not impossible:** A contract test names the required gate commands and compares fingerprints of the `justfile` and of `ci.yml`, the latter without step names and without the commits, `version`, and `checksum` inputs of actions. Any other change to them needs a new fingerprint in `tests/test_harness_contracts.py` in the same PR. Contract tests also compare the settings of `ruff`, `ty`, `pytest`, `uv`, and `mise`, and the source repository of each `mise` tool. `ast-grep test` runs the rule tests in `tests/ast-grep/`. The CI policy step fails unless the pytest report of the Linux job lists every test function in `tests/test_*.py`, with no skipped, failed, or repeated case. It knows only top-level `def test_` functions.
- **What these checks are not:** They catch mistakes and changes that nobody noticed. They don't stop a PR that is written to get around them, for example with a deleted test, an unjustified fingerprint, an escaped value, or a condition that skips both jobs. Such a PR still shows the change in its diff, so the review in `REVIEW.md` stays the real gate.
- **Daily scan:** CI also runs on `main` every day, because an advisory can appear after a merge. After 60 days without activity in a public repository, GitHub disables a workflow that has a schedule, including its PR checks, until someone enables it again. Dependabot covers transitive `uv` packages too, in one grouped PR without the packages that `UPSTREAM_MANIFEST.toml` pins.
- **Security Hold:** `github/gh-aw` held pending resolution of published high-severity advisories.
- **Rejected Overlaps:** `black`, `isort`, `flake8`, `mypy`, `pyright`, and `pre-commit` (replaced by `prek`).

## Consequences

- Zero custom validator scripts outside `tests/`. The custom contract checks are in `tests/test_harness_contracts.py` and in the inline Bash and `jq` of the OPA step in `.github/workflows/ci.yml`. Every PR produces verifiable SBOM, policy, AST, secret, and workflow-security proof.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3) | Apache-2.0 | `1.23.3` | Published 2026-12-16T19:21:58Z. `linux-x64` `sha256:eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c`; `macos-arm64` `sha256:25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1`. |
| [quint-co/quint](https://github.com/quint-co/quint/releases/tag/v0.35.0) | Apache-2.0 | `0.35.0` | Released 2026-11-27. `mise.lock` digests match GitHub's for both platforms. `informalsystems/quint` redirects here. |
| [ast-grep/ast-grep](https://github.com/ast-grep/ast-grep/releases/tag/0.51.4) | MIT | `0.51.4` | Released 2026-12-12. `mise.lock` digests match GitHub's for both platforms. |
| [astral-sh/ruff](https://github.com/astral-sh/ruff/releases/tag/0.17.7) | MIT | `0.17.7` | Released 2026-12-10. `mise.lock` digests match GitHub's for both platforms. |
| [astral-sh/ty](https://github.com/astral-sh/ty/releases/tag/1.4.0) | MIT | `1.4.0` | Released 2026-12-10. `mise.lock` digests match GitHub's for both platforms. |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | MIT | `8.30.1` | Released 2026-03-21. Upstream is feature complete and will ship security patches only. `mise.lock` digests match GitHub's for both platforms. |
| [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) | MIT | `1.33.1` | Released 2026-11-22. `mise.lock` digests match GitHub's for both platforms. |
| [rhysd/actionlint](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) | MIT | `1.7.12` | Released 2026-03-30. `mise.lock` digests match GitHub's for both platforms. |
| [google/osv-scanner](https://github.com/google/osv-scanner/releases/tag/v2.7.1) | Apache-2.0 | `2.7.1` | Released 2026-11-09. `mise.lock` digests match GitHub's for both platforms. |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) | Apache-2.0 | `0.77.0` | Released 2026-12-01T10:54:41Z. Pinned in `mise.toml`/`mise.lock` and CI `trivy-action` (CI runs `trivy-action`; `just security` omits local `trivy` to keep offline checks fast). |
| [anchore/syft](https://github.com/anchore/syft/releases/tag/v1.57.2) | Apache-2.0 | `1.57.2` | Released 2026-11-16. `mise.lock` digests match GitHub's for both platforms. |
| [github/gh-aw](https://github.com/github/gh-aw) | MIT | — | Held. [GHSA-x3gj-fvw8-g4j9](https://github.com/github/gh-aw/security/advisories/GHSA-x3gj-fvw8-g4j9) (high, published 2026-12-07) lists no patched version. |
| [cedar-policy/cedar](https://github.com/cedar-policy/cedar), [sigstore/cosign](https://github.com/sigstore/cosign), [anchore/grype](https://github.com/anchore/grype) | Apache-2.0 | — | Candidates, not adopted. |
| [psf/black](https://github.com/psf/black), [PyCQA/isort](https://github.com/PyCQA/isort), [pre-commit/pre-commit](https://github.com/pre-commit/pre-commit) | MIT | — | Rejected as overlapping with `ruff` and `prek`. Not a license finding. |
| [PyCQA/flake8](https://github.com/PyCQA/flake8), [microsoft/pyright](https://github.com/microsoft/pyright) | MIT | — | Rejected as overlapping with `ruff` and `ty`. Identifier taken from their license files. |
| [python/mypy](https://github.com/python/mypy) | MIT, with PSF-licensed portions | — | Rejected as overlapping with `ty`. Terms taken from its `LICENSE` file. |

- OPA `1.23.3` fixes these advisories: [GHSA-5g9p-48c5-fv9h](https://github.com/open-policy-agent/opa/security/advisories/GHSA-5g9p-48c5-fv9h) (medium), [GHSA-7f3v-xhx9-r8wj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-7f3v-xhx9-r8wj) (high), [GHSA-3vxw-p2w9-mgrj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-3vxw-p2w9-mgrj) (medium), [GHSA-j899-53v3-qr3r](https://github.com/open-policy-agent/opa/security/advisories/GHSA-j899-53v3-qr3r) (medium), [GHSA-23v7-jj5x-3vqm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-23v7-jj5x-3vqm) (high), [GHSA-9fg8-2894-vcxm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-9fg8-2894-vcxm) (high), [GHSA-vr2q-gvqr-8546](https://github.com/open-policy-agent/opa/security/advisories/GHSA-vr2q-gvqr-8546) (high).
- `osv-scanner` can lag upstream. On 2026-12-22 it reported no issue for `urllib3` `2.8.0`, although the project had published four advisories fixed in `2.8.1` on 2026-12-15, among them [GHSA-rhw4-jf8v-p749](https://github.com/urllib3/urllib3/security/advisories/GHSA-rhw4-jf8v-p749) (high). `uv.lock` has `2.8.1`.
- One vulnerability exception is active until 2027-01-15 in `.github/osv-scanner.toml`: [GHSA-rr9w-vmjp-9cg9](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9) in `pillow` `13.0.0`, which has no patched release.
