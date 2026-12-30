---
status: accepted
version: "2.0.0"
date: 2026-12-30
evidence_checked_utc: "2026-12-30T10:04:07Z"
layer: L0
---

# ADR-0001: Toolchain, Secrets, and Zero Self-Invention

## Context and Problem Statement

Prior foundation repositories accumulated thousands of lines of custom Python validator scripts, duplicate manifest generators, and legacy text-assertion tests that caused high maintenance friction and false-positive drift.

## Considered Options

- **Pure declarative upstream toolchain (`mise` + `uv` + `fnox` + `age` + `prek` + `just` + `yq`)** — Chosen for zero custom maintenance and dual-OS locks that fix the SHA-256 of every tool in `mise.toml` and of every Python package.
- **Custom Python validator/manifest scripts** — Rejected due to drift, bloat, and false-positive contract debt. This is our own experience, not an upstream finding.
- **Unpinned shell/Homebrew installs with plaintext `.env` files** — Rejected due to supply-chain and secret-exposure risk. Homebrew is "a rolling release package manager", so it [does not support installing arbitrary older versions](https://docs.brew.sh/Brew-Bundle-and-Brewfile), and `brew bundle` will not get a lock file.
- **`poetry` or `pipenv` instead of `uv`** — Rejected, see the falsification table below.

## Decision Outcome

Adopt a strictly declarative `L0` foundation powered solely by verified, actively maintained upstream tools:

- **`mise` (`2026.12.10` CI pin / `mise.toml` pinned CLIs)** for cross-platform tool installation, with per-platform checksums (`linux-x64`, `macos-arm64`) recorded in `mise.lock`.
  - `mise lock --check` is an [offline check](https://github.com/jdx/mise/blob/v2026.12.10/docs/dev-tools/mise-lock.md) that `mise.lock` has an entry with a checksum for every tool request in `mise.toml` on both platforms. It downloads nothing and does not verify any artifact digest. It matches an entry by its `specifiers`, so it accepts a locked `version` that differs from the pin (ADR-0007). Its documentation says that it also refuses a missing URL and a malformed checksum, but in a test `mise` `2026.12.10` accepted `uv` without its URL and with a truncated digest. The contract tests check that every `mise.lock` entry has a well-formed `sha256:` checksum (64 hex digits) and compare selected workflow tool checksums against `mise.lock`, without verifying digests against upstream artifacts.
  - Artifact digests are verified against `mise.lock` when a tool is downloaded and installed (`mise install --locked`, or `locked = true` as here). `mise` does not check tools that are [already on disk](https://github.com/jdx/mise/blob/v2026.12.10/docs/dev-tools/mise-lock.md), and `mise-action` [caches installed tools by default](https://github.com/jdx/mise/blob/v2026.12.10/docs/continuous-integration.md). So a CI job that restores this cache trusts it as is.
  - `minimum_release_age = "7d"` applies when `mise` resolves a non-exact request such as `python = "3.13"`. It [does not filter](https://github.com/jdx/mise/blob/v2026.12.10/settings.toml) exact pins or versions that are already in `mise.lock`.
- **Python build age:** `minimum_release_age` limits which Python version `mise` picks, but not which build of it. If `mise.lock` has no build of that version yet, the [Python backend](https://github.com/jdx/mise/blob/v2026.12.10/src/plugins/core/python.rs) takes the newest `python-build-standalone` build, whatever its age (with `python.compile` unset, as here). A build that is already locked stays. So check the release date of a new build before committing `mise.lock`.
  - The locked build `20261215` (published `2026-12-15T21:46:23Z`) was selected that way.
  - It delivers Python `3.13.18`, the [expedited upstream security release](https://www.python.org/downloads/release/python-31318/) of 2026-10-25.
- **`uv` (`0.14.0`)** with `exclude-newer = "7 days"` and dual-OS `uv.lock` (`darwin/arm64`, `linux/x86_64`). `python-preference = "system"` makes a new `.venv` prefer a Python that `uv` [does not manage itself](https://github.com/astral-sh/uv/blob/0.14.0/docs/concepts/python-versions.md), such as the one `mise` puts on `PATH`.
  - On macOS, `uv` `0.14.0` [trusts the system certificate store](https://github.com/astral-sh/uv/releases/tag/0.14.0) by default instead of its bundled Mozilla roots. On Linux it still uses the bundled roots. Nothing here overrides that. If a Mac reports a certificate error, `UV_TLS_CA_STORE=bundled` restores the old behavior.
  - `uv` `0.14.0` stops with an error if `exclude-newer` in `pyproject.toml` is invalid. Before, it only warned and ignored the `uv` settings in that file, so a typo could drop the 7-day cutoff.
- **`fnox` (`1.54.0`) + `age` (`1.4.0`)** for encrypted out-of-band secret injection (`configs/fnox/fnox.template.toml`); zero plaintext `.env*` secrets in Git. `age` `1.4.0` makes `age-keygen` create post-quantum `age1pq1...` keys by default, and `fnox` `1.54.0` [supports them](https://github.com/jdx/fnox/blob/v1.54.0/docs/providers/age.md) (`age` crate `0.13`). A round trip of `fnox set` and `fnox get` with such a key passed in a temporary directory on `2026-12-26` UTC.
- **`prek` (`0.6.2`)** reading `.pre-commit-config.yaml` and **`just` (`1.60.0`, `CC0-1.0`)** reading `justfile`.
- **`yq` (`4.55.1`)** converting YAML and TOML to JSON for the OPA and `jq` checks in CI.
- **Quality and maintenance gate for every layer (owner directive of 2026-12-30):** What decides is quality, active maintenance, and fit, not the license.
  - **What it refuses:** Archived repositories, stale or unmaintained ones, and low-quality or low-adoption wrappers. `[quality_maintenance_firewall]` in `UPSTREAM_MANIFEST.toml` names some of them with the evidence. The list isn't complete, so a repository that is missing from it still has to pass the gate. The gate's offline contract tests check only these finite surfaces: (1) the schema of `[quality_maintenance_firewall]` and the completeness of its reviewed entries; (2) the adopted layer entries in `UPSTREAM_MANIFEST.toml` (`winners`, `visualization_winners`, `store_winner`, `pins`, `observed_versions`, `*_versions`, and `*_version`), for exact firewalled `owner/repo` slugs, their unambiguous Python distribution names, and their unambiguous tool names (`htmltest`, `lobs5`, `slsa-github-generator`, and `slsa-verifier`); (3) the packages in `uv.lock`, for those Python distribution names and for `source.git` and `source.url` references on `github.com` to firewalled `owner/repo` slugs (`uv lock --check` keeps `uv.lock` aligned with the declared runtime and group dependencies); and (4) the `uses:` references in `.github/workflows/`, for firewalled `owner/repo` slugs. Bare `minio` and `s5` are not blocked by name: PyPI `minio` comes from the separate unarchived `minio/minio-py`, and `peernagy/LOBS5` has no releases while its vendored `setup.py` name `S5` collides with the separate unarchived `lindermanlab/S5` and the unrelated PyPI `s5` (SciNet Super Simple Secrets Server). OPA separately refuses the `[banned_packages]` names as dependencies in `pyproject.toml` (ADR-0004). For this gate, everything outside these surfaces is enforced by the opposite-family review in `REVIEW.md` rather than by custom parsers in `tests/`: unlisted archived or stale upstreams, `mise` backend URI aliases (`pypi:git+...`, `conda:...`, and so on), build and metadata tables in `pyproject.toml` (`build-system.requires`, `tool.uv.extra-build-dependencies`, and `tool.uv.dependency-metadata`), and ambiguous package names.
  - **What it watches:** Its `maintenance_watch` table names `actionlint` and `gitleaks`, whose latest releases are from March 2026. Both stay adopted (ADR-0007).
  - **License as provenance:** This is a personal experimental environment, so no repository is rejected for its license alone (`license_policy`). SPDX identifiers and license terms are recorded for transparency only, in the ADRs and as `license_notes` in the manifest. This is about choosing a repository. The terms of a service still limit how it is used, as for subscription logins in ADR-0002 and TradingView in ADR-0010.
- **Provenance note on `just`:** `just` `1.60.0` is `CC0-1.0`, a public-domain dedication. It sets no attribution or share-alike conditions, and it [grants no patent rights](https://github.com/casey/just/blob/1.60.0/LICENSE) (section 4a). `[layers.L0].license_notes` records this. It is a note, not a waiver.
- **Hard Rule:** `0` tracked non-test scripts outside `tests/` (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, tracked `#!` shebang files, and `100755` executables), and `0` tracked symlinks anywhere, including `tests/`.
- **Local `prek` hooks (`.pre-commit-config.yaml`) are fast defense-in-depth, not the full lock.** They catch the `12` banned script extensions (case-insensitive, including symlinks via `types: []`), working-tree executables, tracked symlinks everywhere (including `tests/`), and non-executable files classified as `text` by `prek` that start with `#!`. They miss binary files that start with `#!`, and `prek run --all-files` also misses an executable bit set only in the index (`git add --chmod=+x`) or a `#!` present only in the staged blob, because the executable filter and the `#!` check read the working tree.
- **The authoritative fail-closed lock reads the git index** (`git ls-files -s -z` and raw blobs), so it also catches all three of those cases. It runs in `.github/workflows/ci.yml` (whose file list OPA `policy/sota_harness.rego` evaluates) and in `tests/test_harness_contracts.py`.
- **Checked 2026-12-26 UTC (no pin changes; zero gate weakening):**
  - Keep all 7 `L0` pins (`mise 2026.12.10`, `uv 0.14.0`, `fnox 1.54.0`, `age 1.4.0`, `prek 0.6.1`, `just 1.59.0`, `yq 4.55.1`) and grant no new cooldown exemption. Wait for exact `published_at + 7 days` cooldowns (`just 1.60.0` `2026-12-27T03:39:28Z`, `prek 0.6.2` `2026-12-28T05:40:05Z`, `mise 2026.12.17` `2026-12-31T22:37:48Z`, `fnox 1.55.0` `2027-01-01T17:19:41Z`, `mise 2026.12.19` `2027-01-02T10:46:17Z`).
  - Retain the explicit per-run `sha256sum` verification for the standalone `opa` binary in `.github/workflows/ci.yml` (`lines 63-69`); `mise-action` retains its default cache for `mise`-managed `L0` tools, and `mise lock --check` verifies lock entries rather than installed artifacts (see the cache limitation above and [`mise.lock` semantics](https://github.com/jdx/mise/blob/v2026.12.10/docs/dev-tools/mise-lock.md#L737-L745)).
  - Retain directory-wide `ruff` (`tests/`, including `.pyi` stubs that [`prek` classifies separately from `.py`](https://github.com/j178/prek/blob/v0.6.2/crates/prek-identify/src/tags.rs#L874-L877)), post-build `gitleaks`, and git-index enforcement in `.github/workflows/ci.yml`. Working-tree `prek` hooks cannot replace index checks (for example, UTF-8 `#!` blobs checked out with `working-tree-encoding=UTF-16LE`, or [`forbid-new-submodules`](https://github.com/j178/prek/blob/v0.6.2/crates/prek/src/hooks/forbid_new_submodules.rs#L14-L41) defaulting to `git diff --cached`, empty on a clean CI checkout).
  - Do not add a separate `policy/cooldown.rego` until it enforces exact tool/repository/tag/asset/version release identity, complete coverage on partial lock inputs, strict exemption validation (owning layer, exact version, valid advisory ID, verified applicability, consistent publication/expiry timestamps), and explicit positive CI evaluation (`--fail 'data.sota.cooldown.allow = true'`, because an undefined `--fail-defined` query exits `0`).
- **Updated 2026-12-27 UTC:** Bumped `just` `1.59.0` -> `1.60.0` after its `2026-12-27T03:39:28Z` 7-day cooldown completed (`0` advisories; verified live with `just --version` and full `just check`).
- **Updated 2026-12-28 UTC:** Bumped `prek` `0.6.1` -> `0.6.2` after its `2026-12-28T05:40:05Z` 7-day cooldown completed (`0` GitHub advisories; verified live with `mise lock --check`, `prek --version`, `prek validate-config`, and full `just check`).

## Consequences

- Fresh macOS Apple Silicon and Linux `x86_64` hosts that have the pinned `mise` on them, activated, install the locked toolchain in two commands (`mise install && uv sync --locked --all-groups`). `mise.toml` does not pin `mise` itself. In a shell without a terminal, `mise trust` has to come first. A host that already has an older build of the same Python version needs the one-time rebuild in `README.md`, because `mise` and `uv` compare only the version.
- Standard GitHub-hosted runners are [free in public repositories](https://docs.github.com/en/billing/concepts/product-billing/github-actions), and [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) are available there on every plan. This repository therefore needs no paid plan for either.

## Primary-Source Evidence

Checked 2026-12-25T01:37:47Z. Every row of this section was read again at that time or later that day. The `fnox` rows below were re-checked on 2026-12-26 UTC, the `just` rows below were re-checked on 2026-12-27 UTC, and the `prek` rows below were re-checked on 2026-12-28 UTC. The archive status, dates, and star counts in `[quality_maintenance_firewall]` were read through the GitHub GraphQL API at 2026-12-30T09:05:15Z. Licenses are the SPDX identifiers GitHub reports unless noted. Publish times are `published_at` from the GitHub API. "Cooled" is that time plus the 7 days of the Lockfiles-7d policy.

**Adopted tools.** Every pin is cooled.

| Upstream | License | Version | Published (UTC) | Cooled (UTC) | Proof / status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [jdx/mise](https://github.com/jdx/mise/releases/tag/v2026.12.10) | MIT | `2026.12.10` | 2026-12-16T12:24:19Z | 2026-12-23T12:24:19Z | Pinned in both CI jobs and the Pages build. Has open advisories, see below. |
| [astral-sh/uv](https://github.com/astral-sh/uv/releases/tag/0.14.0) | MIT OR Apache-2.0 | `0.14.0` | 2026-12-17T22:59:47Z | 2026-12-24T22:59:47Z | Latest release. License from its [`Cargo.toml`](https://github.com/astral-sh/uv/blob/0.14.0/Cargo.toml). The `setup-uv` checksums match `mise.lock`. |
| [jdx/fnox](https://github.com/jdx/fnox/releases/tag/v1.54.0) | MIT | `1.54.0` | 2026-12-19T00:22:42Z | 2026-12-26T00:22:42Z | No published advisory (`0` GitHub advisories, `0` OSV entries); adds `sandbox_readable`, optional worktree daemon-cache sharing, and `fnox set` metadata flags. |
| [FiloSottile/age](https://github.com/FiloSottile/age/releases/tag/v1.4.0) | BSD-3-Clause | `1.4.0` | 2026-12-01T14:22:08Z | 2026-12-08T14:22:08Z | Latest release. `age-keygen` defaults to post-quantum keys. |
| [j178/prek](https://github.com/j178/prek/releases/tag/v0.6.2) | MIT | `0.6.2` | 2026-12-21T05:40:05Z | 2026-12-28T05:40:05Z | No published advisory (0 GitHub advisories). |
| [casey/just](https://github.com/casey/just/releases/tag/1.60.0) | CC0-1.0 | `1.60.0` | 2026-12-20T03:39:28Z | 2026-12-27T03:39:28Z | Its [`CC0-1.0`](https://spdx.org/licenses/CC0-1.0.html) dedication is a provenance note, see above. `0` GitHub advisories; replaces `dotenvy` with a recursive-descent parser and adds `set dry-run`. |
| [mikefarah/yq](https://github.com/mikefarah/yq/releases/tag/v4.55.1) | MIT | `4.55.1` | 2026-12-13T04:23:40Z | 2026-12-20T04:23:40Z | Latest release. Newer than the fixes for its [three advisories](https://github.com/mikefarah/yq/security/advisories) of November 2026. |
| [astral-sh/python-build-standalone](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215) | MPL-2.0 | `3.13.18` | 2026-12-15T21:46:23Z | 2026-12-22T21:46:23Z | Latest build, `20261215`. CPython has open advisories, see below. MPL-2.0 covers the build project. The bundled CPython and libraries [keep their own licenses](https://github.com/astral-sh/python-build-standalone/blob/20261215/docs/running.rst). |

- Licenses use the identifiers of the [SPDX License List](https://spdx.org/licenses/). They are recorded for provenance only, and none of them decides a row.

**Locked artifacts.** `mise.lock` has these digests, and each one equals the asset digest that the GitHub API reports. Provenance is what `mise lock --check` reports for the entry. For `fnox`, the entry also names the signer that `mise` [expects](https://github.com/jdx/mise/blob/v2026.12.10/docs/dev-tools/mise-lock-reference.md), but that is not recorded provenance. Without `locked_verify_provenance`, `mise` may check only the checksum.

| Tool | `linux-x64` | `macos-arm64` | Provenance |
| :--- | :--- | :--- | :--- |
| `uv` | `sha256:5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9` | `sha256:9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1` | `github-attestations` |
| `fnox` | `sha256:ce30a18f373b16e6a5eff53641fe223863589b13a5b572c6e12872cc8d33f9ce` | `sha256:6c15346867e441bf0e8cac2083e897b08c075f46ce9fb8162bad308e53b1521d` | checksum only |
| `age` | `sha256:63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd` | `sha256:4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876` | `github-attestations` |
| `prek` | `sha256:fb79ab5581e7aec52bb13c5e00903c71f8e2e7502af9d4b0a5428229cd735e00` | `sha256:81e19d8896b08786084373f37a85181df9972c7f0cc8ed4efd1f7034e3f64bc5` | `github-attestations` |
| `just` | `sha256:c8f0c3c43a4ad4061857a491dce23427f2828f24cff2ebb6dd8d8024ba79a131` | `sha256:e106705404a9d8a6309378437503bc32d5e81c60afb194996ea8079f0936debd` | checksum only |
| `yq` | `sha256:6e92be74575f4a03255b0aff9f7fcba37071a26c955387d4f62ca21ed4e190e9` | `sha256:62907c8dd0e5b1679716271c7f9b1e21f09678f0a2d3b02cbad27d86b3189c13` | `cosign` |
| `python` | `sha256:ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7` | `sha256:d48c41b0e03bb060c3a87e18b00e4b1947671fb0286fa6c9066e1637f40c82c8` | `github-attestations` |

**Advisories that cover a pin.** The published advisories of the other pinned tools end before the pinned versions.

| Advisory | Severity | Fixed in | Effect here |
| :--- | :--- | :--- | :--- |
| [GHSA-88vw-p7pp-r9v8](https://github.com/jdx/mise/security/advisories/GHSA-88vw-p7pp-r9v8) (`mise`) | High | `2026.12.17` | Published 2026-12-24T22:48:51Z. An untrusted project can run an unpublished commit of an `npm:`, `pypi:`, or `pipx:` tool that the user installed from Git. `mise.toml` and the workflows have no such tool. A host with one in its own `mise` config is exposed until the update, unless it sets the advisory's workaround `paranoid = ["config"]`. |
| [GHSA-6mpx-394w-6p3x](https://github.com/jdx/mise/security/advisories/GHSA-6mpx-394w-6p3x) (`mise`) | Medium | `2026.12.17` | Published 2026-12-24T22:47:51Z. `mise` still trusts a revoked Node.js release key. `mise.toml` and the workflows install no Node.js with `mise`. Workstations using `mise` for Node.js must defer Node.js installs until `mise 2026.12.17` (`GHSA-6mpx-394w-6p3x`, published `2026-12-24T22:47:51Z`, fixed in `v2026.12.17` published `2026-12-24T22:37:48Z`, cooled `2026-12-31T22:37:48Z`). |
| CVEs in [Python `3.13.18`](https://www.python.org/downloads/release/python-31318/) | Mixed | No `3.13` release | The [PSF advisories](https://github.com/psf/advisory-database/tree/main/advisories/python) in OSV cover the commit of `v3.13.18` with CVE-2026-103995, CVE-2026-116566, CVE-2026-107784, CVE-2026-115559, CVE-2026-115791, CVE-2026-124249, and CVE-2026-16052. The fixes are [on the `3.13` branch](https://github.com/python/cpython/compare/v3.13.18...3.13), but no `3.13` release has them yet. Only newer minor versions do (`3.14.11` and `3.15.3`). |
| More CVEs in Python `3.13.18` | Mixed | No `3.13` release | The CVE records of [CVE-2026-147483](https://www.cve.org/CVERecord?id=CVE-2026-147483), [CVE-2026-19552](https://www.cve.org/CVERecord?id=CVE-2026-19552), [CVE-2025-15367](https://www.cve.org/CVERecord?id=CVE-2025-15367), and [CVE-2025-12781](https://www.cve.org/CVERecord?id=CVE-2025-12781) cover every version before `3.14.12` or `3.15.0a6`. The range of [CVE-2026-5713](https://www.cve.org/CVERecord?id=CVE-2026-5713) includes `3.13` too, but its text names only features of later versions. |

**Newer releases.** None is adopted. A release waits until it is cooled. The older `mise` `2026.12.11` is already cooled, but the advisories above cover it too.

| Release | License | Published (UTC) | Cooled (UTC) | Decision |
| :--- | :--- | :--- | :--- | :--- |
| [mise 2026.12.17](https://github.com/jdx/mise/releases/tag/v2026.12.17) | MIT | 2026-12-24T22:37:48Z | 2026-12-31T22:37:48Z | Wait. It is the next `mise` pin, because it fixes the advisories above. An earlier bump needs a `mise_security_patch_exemption` in `[layers.L0]` of `UPSTREAM_MANIFEST.toml`. |
| [fnox 1.55.0](https://github.com/jdx/fnox/releases/tag/v1.55.0) | MIT | 2026-12-25T17:19:41Z | 2027-01-01T17:19:41Z | Wait. No published advisory; blocks macOS login Keychain under `fnox proxy run --sandbox` by default and fixes provider/daemon bugs. |
| [mise 2026.12.18](https://github.com/jdx/mise/releases/tag/v2026.12.18) | MIT | 2026-12-25T10:46:39Z | 2027-01-01T10:46:39Z | Wait. Checked 2026-12-26 UTC (`published_at + 604800s`). |
| [mise 2026.12.19](https://github.com/jdx/mise/releases/tag/v2026.12.19) | MIT | 2026-12-26T10:46:17Z | 2027-01-02T10:46:17Z | Wait. Checked 2026-12-26 UTC (`published_at + 604800s`). |

**2026 Toolchain Primary-Source Falsification Table.** These are the `rejected` entries of `[layers.L0]`. No row is a license finding.

| Rejected | License | Latest release | Decision |
| :--- | :--- | :--- | :--- |
| `poetry` ([python-poetry/poetry](https://github.com/python-poetry/poetry/releases/tag/2.5.3)) | MIT | `2.5.3`, 2026-12-08T16:25:18Z | Rejected: `uv` already covers it, as "[a single tool to replace](https://github.com/astral-sh/uv/blob/0.14.0/README.md)" `pip`, `pipx`, `poetry`, `pyenv`, and more. Poetry calls its own Python management "[an experimental feature](https://github.com/python-poetry/poetry/blob/2.5.3/docs/cli.md)". |
| `pipenv` ([pypa/pipenv](https://github.com/pypa/pipenv/releases/tag/v2026.15.0)) | MIT | `2026.15.0`, 2026-12-24T12:01:59Z | Rejected: `Pipfile.lock` is generated for "[the current platform](https://github.com/pypa/pipenv/blob/v2026.15.0/docs/locking.md)", but this repository needs one lock for two systems. `uv.lock` is [cross-platform](https://github.com/astral-sh/uv/blob/0.14.0/docs/concepts/projects/layout.md). |
| `dotenv-plaintext` (for example [python-dotenv](https://github.com/theskumar/python-dotenv/releases/tag/v1.2.4)) | BSD-3-Clause | `1.2.4`, 2026-10-01T05:35:46Z | Rejected: a plaintext secret file is easy to commit by mistake. The project's own [README](https://github.com/theskumar/python-dotenv/blob/v1.2.4/README.md) says to add `.env` to `.gitignore`, and the [Twelve-Factor App](https://12factor.net/config) names the same risk for config files. With `default_provider = "age"`, as in `configs/fnox/fnox.template.toml`, `fnox set` stores ciphertext. |
