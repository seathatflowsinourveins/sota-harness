---
status: accepted
date: 2026-12-24
layer: L7
---

# ADR-0007: Policy, Formal Verification, and Supply Chain

## Context and Problem Statement

Enforcing pure-upstream hygiene requires fast, deterministic enforcement, without custom Python outside `tests/`, across code, policies, workflows, lockfiles, and secrets.

## Considered Options

- **Native upstream CLI gates (`ruff`, `ty`, `ast-grep`, `opa`, `gitleaks`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`, `syft`) + SHA-pinned GitHub Actions** — Chosen for deterministic enforcement with zero custom Python validators outside `tests/`.
- **Custom Python lint/policy orchestrators** — Rejected under zero self-invention.
- **Adopting `github/gh-aw` immediately** — Held due to open high-severity security advisory.

## Decision Outcome

Enforce every gate natively via SHA-pinned CI (`.github/workflows/ci.yml`) and `justfile`:

- **Lint & Types:** `ruff` (`0.17.8`), `ty` (`1.5.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) runs live in CI via pure `yq`/`jq`/`opa eval` (zero inline Python). OPA `1.23.3` (published `2026-12-16T19:21:58Z`) closes `7` published GHSAs in `<=1.23.2` (listed under Primary-Source Evidence), so it was adopted early under a Lockfiles-7d security-patch exemption. It completed the 7d cooldown on `2026-12-23T19:22:00Z`, and the exemption is removed from `UPSTREAM_MANIFEST.toml`. `quint-co/quint` (`0.35.0`) is pinned in `mise.toml` for `L11` domain state-machine specs and is intentionally not executed in `L0`–`L10` CI.
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.8.0`), `trivy` (`0.77.0`), `syft` (`1.58.0` CycloneDX SBOM uploaded via `actions/upload-artifact` with `14`-day retention).
- **Full dependency scan:** `trivy-action` runs with `TRIVY_INCLUDE_DEV_DEPS`, because every dependency is in a dependency group, which Trivy otherwise skips.
- **Stricter scans:** `gitleaks` runs with `--ignore-gitleaks-allow`, so an inline comment can't hide a secret. `ast-grep scan` skips hidden folders and every file that a `.gitignore`, `.ignore`, or personal ignore pattern matches, so a local run can miss a file that CI scans in its fresh checkout. `ast-grep test` runs the tests of the import rule, which are all in one file in `tests/ast-grep/`. It fails if an ignore pattern hides that file, or if the rules can't be loaded, for example because a global ignore pattern matches the rule file. The import rule refuses a banned name anywhere in an `import` statement, except as an alias, and any name with a non-ASCII letter, in files that `ast-grep` takes for Python, such as `.py` and `.pyi`, but not `.pyw`. It doesn't see `importlib.import_module`, `exec`, or an import in another file type.
- **Left to the review:** The checks catch mistakes, not a PR written to get around them. Tests cover only parts of the gate definitions in `ci.yml`, the `justfile`, `.pre-commit-config.yaml`, scanner rules, ignore files, and tool settings, and none looks for ignore comments or for the `--ignore-gitleaks-allow` flag. `uv lock --check` accepts a changed download URL or package source, and `mise lock --check` a changed URL or another version than the pin; the contract tests catch the version. `mise.toml` names no Python patch release, so for that they compare `mise.lock` with the workflows. Such a change shows in the diff, and the review in `REVIEW.md` has to judge it.
- **Security Hold:** `github/gh-aw` held pending resolution of published high-severity advisories.
- **Rejected Overlaps:** `black`, `isort`, `flake8`, `mypy`, `pyright`, and `pre-commit` (replaced by `prek`).

## Consequences

- Zero custom validator scripts outside `tests/`. Custom checks are in `tests/`, in inline commands of `.github/workflows/ci.yml`, such as the OPA and observability steps, and in `justfile` recipes such as `doctor` and `gateway-validate`. Every PR produces verifiable SBOM, policy, AST, secret, and workflow-security proof.

## Primary-Source Evidence

First checked 2026-12-22 UTC. The rows from `opa` to `grype` were checked again on 2026-12-24 at 20:40 EST, which is 2026-12-25 01:40 UTC: license, release dates, published advisories, and for each pinned tool that both `mise.lock` digests match GitHub's. No pin changed at that check. A row that was checked again later gives its own date. A newer release named below is not adopted; the 7d cooldown counts from its release. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3) | Apache-2.0 | `1.23.3` | Latest release. Published 2026-12-16T19:21:58Z; completed the 7d cooldown 2026-12-23T19:22:00Z. No published advisory names it as affected. `linux-x64` `sha256:eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c`; `macos-arm64` `sha256:25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1`. |
| [quint-co/quint](https://github.com/quint-co/quint/releases/tag/v0.35.0) | Apache-2.0 | `0.35.0` | Released 2026-11-27. [`0.35.1`](https://github.com/quint-co/quint/releases/tag/v0.35.1) (released 2026-12-23T18:22:50Z) completes the cooldown 2026-12-30T18:22:50Z. `informalsystems/quint` redirects here. |
| [ast-grep/ast-grep](https://github.com/ast-grep/ast-grep/releases/tag/0.51.4) | MIT | `0.51.4` | Latest release, 2026-12-12. TOML is not among its [built-in languages](https://ast-grep.github.io/reference/languages.html). Its three published advisories are fixed in `0.51.1` or earlier. Two of them, [GHSA-xx6h-xcfw-vf5j](https://github.com/ast-grep/ast-grep/security/advisories/GHSA-xx6h-xcfw-vf5j) (critical) and [GHSA-cmvf-x8f7-rvp6](https://github.com/ast-grep/ast-grep/security/advisories/GHSA-cmvf-x8f7-rvp6) (high), are about the native libraries of custom languages. |
| [astral-sh/ruff](https://github.com/astral-sh/ruff/releases/tag/0.17.8) | MIT | `0.17.8` | Latest release, 2026-12-17. |
| [astral-sh/ty](https://github.com/astral-sh/ty/releases/tag/1.5.0) | MIT | `1.5.0` | Latest release, 2026-12-17. [GHSA-vxvm-j4xq-q7m4](https://github.com/astral-sh/ty/security/advisories/GHSA-vxvm-j4xq-q7m4) (high) is fixed in `0.0.84`. |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) | MIT | `8.30.1` | Latest release, 2026-03-21. Upstream is feature complete and will ship security patches only. |
| [zizmorcore/zizmor](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) | MIT | `1.33.1` | Latest release, 2026-11-22. [GHSA-f42p-wjw5-97qh](https://github.com/zizmorcore/zizmor/security/advisories/GHSA-f42p-wjw5-97qh) (medium) names only `1.27.0`. |
| [rhysd/actionlint](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) | MIT | `1.7.12` | Latest release, 2026-03-30. |
| [google/osv-scanner](https://github.com/google/osv-scanner/releases/tag/v2.8.0) | Apache-2.0 | `2.8.0` | Checked 2026-12-26. Released 2026-12-17T03:46:48Z; completed the 7d cooldown 2026-12-24T03:46:48Z. The repository has no published advisory. The [crash at startup on Apple M5 Macs](https://github.com/google/osv-scanner/issues/3397) affects builds with cgo, such as Homebrew's. `mise.lock` has the release binary, which is [built with `CGO_ENABLED=0`](https://github.com/google/osv-scanner/blob/v2.8.0/.goreleaser.yml) and which upstream names as a workaround. It started and scanned `uv.lock` on an Apple M5 Max. [`2.8.1`](https://github.com/google/osv-scanner/releases/tag/v2.8.1) (released 2026-12-22T06:14:03Z) completes the cooldown 2026-12-29T06:14:03Z. |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) | Apache-2.0 | `0.77.0` | Latest release, 2026-12-01T10:54:41Z. Pinned in `mise.toml`/`mise.lock` and CI `trivy-action` (CI runs `trivy-action`; `just security` omits local `trivy` to keep offline checks fast). [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) (critical, a supply-chain compromise) names `trivy` `0.69.4`, `trivy-action` before `0.35.0`, and `setup-trivy` before `0.2.6`. CI pins `trivy-action` `v0.36.0` by SHA, which itself pins `setup-trivy` `v0.2.6` by SHA. |
| [anchore/syft](https://github.com/anchore/syft/releases/tag/v1.58.0) | Apache-2.0 | `1.58.0` | Latest release, 2026-12-16T19:39:57Z. Its published advisories are fixed in `1.52.0` or earlier. |
| [github/gh-aw](https://github.com/github/gh-aw) | MIT | — | Held. [GHSA-x3gj-fvw8-g4j9](https://github.com/github/gh-aw/security/advisories/GHSA-x3gj-fvw8-g4j9) (high, published 2026-12-07, not changed since) affects `gh-aw` from `0.56.1` and `gh-aw-actions` from `0.57` and lists no patched version. The latest stable release, [`1.4.8`](https://github.com/github/gh-aw/releases/tag/v1.4.8) of 2026-12-05, is older than the advisory, and every later release up to `1.5.6` of 2026-12-23 is a pre-release. |
| [cedar-policy/cedar](https://github.com/cedar-policy/cedar) | Apache-2.0 | — | Candidate, not adopted. Latest release [`4.16.0`](https://github.com/cedar-policy/cedar/releases/tag/v4.16.0) (2026-12-16) fixes [GHSA-86ph-h37m-65gc](https://github.com/cedar-policy/cedar/security/advisories/GHSA-86ph-h37m-65gc) (medium). |
| [sigstore/cosign](https://github.com/sigstore/cosign) | Apache-2.0 | — | Candidate, not adopted. Latest release [`3.1.7`](https://github.com/sigstore/cosign/releases/tag/v3.1.7) (2026-12-17). The four advisories of 2026-12-03 (medium) are fixed in `3.1.6`. |
| [anchore/grype](https://github.com/anchore/grype) | Apache-2.0 | — | Candidate, not adopted. Latest release [`0.124.0`](https://github.com/anchore/grype/releases/tag/v0.124.0) (2026-12-17). |
| [psf/black](https://github.com/psf/black), [PyCQA/isort](https://github.com/PyCQA/isort), [pre-commit/pre-commit](https://github.com/pre-commit/pre-commit) | MIT | — | Rejected as overlapping with `ruff` and `prek`. Not a license finding. |
| [PyCQA/flake8](https://github.com/PyCQA/flake8), [microsoft/pyright](https://github.com/microsoft/pyright) | MIT | — | Rejected as overlapping with `ruff` and `ty`. Identifier taken from their license files. |
| [python/mypy](https://github.com/python/mypy) | MIT, with PSF-licensed portions | — | Rejected as overlapping with `ty`. Terms taken from its `LICENSE` file. |

- OPA `1.23.3` fixes these advisories: [GHSA-5g9p-48c5-fv9h](https://github.com/open-policy-agent/opa/security/advisories/GHSA-5g9p-48c5-fv9h) (medium), [GHSA-7f3v-xhx9-r8wj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-7f3v-xhx9-r8wj) (high), [GHSA-3vxw-p2w9-mgrj](https://github.com/open-policy-agent/opa/security/advisories/GHSA-3vxw-p2w9-mgrj) (medium), [GHSA-j899-53v3-qr3r](https://github.com/open-policy-agent/opa/security/advisories/GHSA-j899-53v3-qr3r) (medium), [GHSA-23v7-jj5x-3vqm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-23v7-jj5x-3vqm) (high), [GHSA-9fg8-2894-vcxm](https://github.com/open-policy-agent/opa/security/advisories/GHSA-9fg8-2894-vcxm) (high), [GHSA-vr2q-gvqr-8546](https://github.com/open-policy-agent/opa/security/advisories/GHSA-vr2q-gvqr-8546) (high).
- `osv-scanner` can lag upstream. On 2026-12-22 it reported no issue for `urllib3` `2.8.0`, although the project had published four advisories fixed in `2.8.1` on 2026-12-15, among them [GHSA-rhw4-jf8v-p749](https://github.com/urllib3/urllib3/security/advisories/GHSA-rhw4-jf8v-p749) (high). `uv.lock` has `2.8.1`.
- Zero OSV vulnerability exceptions are active in `.github/osv-scanner.toml`: the prior [GHSA-rr9w-vmjp-9cg9](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9) exception for transitive `pillow` `13.0.0` was removed by switching the local Python client from `mlflow` to `mlflow-skinny` with `alembic` and `sqlalchemy` (ADR-0009).
