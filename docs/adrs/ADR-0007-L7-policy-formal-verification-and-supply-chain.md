---
status: accepted
date: 2026-12-23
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

- **Lint & Types:** `ruff` (`0.17.7`), `ty` (`1.4.0`), `ast-grep` (`0.51.4`).
- **Policy & Formal:** `open-policy-agent/opa` (`1.23.3` security patch, Rego v1) runs live in CI via pure `yq`/`jq`/`opa eval` (zero inline Python). OPA `1.23.3` (published `2026-12-16T19:21:58Z`) closes `7` published GHSAs in `<=1.23.2` (listed under Primary-Source Evidence), so it was adopted early under a Lockfiles-7d security-patch exemption. It completed the 7d cooldown on `2026-12-23T19:22:00Z`, and the exemption is removed from `UPSTREAM_MANIFEST.toml`. `quint-co/quint` (`0.35.0`) is pinned in `mise.toml` for `L11` domain state-machine specs and is intentionally not executed in `L0`–`L10` CI.
- **Supply Chain & Secrets:** `gitleaks` (`8.30.1`), `zizmor` (`1.33.1`, `--offline --strict-collection --persona=pedantic`), `actionlint` (`1.7.12`), `osv-scanner` (`2.7.1`), `trivy` (`0.77.0`), `syft` (`1.58.0` CycloneDX SBOM uploaded via `actions/upload-artifact` with `14`-day retention).
- **Full dependency scan:** `trivy-action` runs with `TRIVY_INCLUDE_DEV_DEPS`, because every dependency is in a dependency group, which Trivy otherwise skips.
- **Stricter scans:** `gitleaks` runs with `--ignore-gitleaks-allow`, so an inline comment can't hide a secret. Its built-in configuration skips some paths, such as SVG files, several lockfiles, and `.gitleaks.toml`, in `gitleaks dir` and `gitleaks git` alike. `just security` and CI therefore also send the text of all tracked files through `gitleaks stdin`, where there is no path to skip. That scan names no file, leaves out files that Git treats as binary, and reads the Git index, not the history. The `prek` hook doesn't run it. `ast-grep scan` skips hidden folders and every file that a `.gitignore`, `.ignore`, or personal ignore pattern matches, so a local run can miss a file that CI scans in its fresh checkout. `ast-grep test` runs the tests of the import rule and the bind rule, one file each in `tests/ast-grep/`, where it reads only `.yml` and `.yaml` files. It fails if the rules can't be loaded, for example because a global ignore pattern matches the rule file, but not if only one test file is missing, hidden, or renamed to another suffix. A contract test therefore pins the path of the rule file and of both test files, their suffix, and the ID of the rule that each test file tests. It also checks that Git would ignore none of them, where a negated pattern counts as not ignored, and that no `.ignore` file is tracked. An untracked `.ignore` file can still hide a test in a local run. The bind rule reads plain and quoted YAML scalars, not block scalars or other file types. The import rule refuses a banned name anywhere in an `import` statement, except as an alias, and any name with a non-ASCII letter, in files that `ast-grep` takes for Python, such as `.py` and `.pyi`, but not `.pyw`. It doesn't see `importlib.import_module`, `exec`, or an import in another file type.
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
| [quint-co/quint](https://github.com/quint-co/quint/releases/tag/v0.35.0) | Apache-2.0 | `0.35.0` | Released 2026-11-27. `mise.lock` digests match GitHub's for both platforms. `informalsystems/quint` redirects here. |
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
