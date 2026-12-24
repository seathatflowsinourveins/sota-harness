---
status: accepted
date: 2026-12-24
layer: L0
---

# ADR-0001: Toolchain, Secrets, and Zero Self-Invention

## Context and Problem Statement

Prior foundation repositories accumulated thousands of lines of custom Python validator scripts, duplicate manifest generators, and legacy text-assertion tests that caused high maintenance friction and false-positive drift.

## Considered Options

- **Pure declarative upstream toolchain (`mise` + `uv` + `fnox` + `prek` + `just` + `yq`), OSI-licensed except `just` (`CC0-1.0`, recorded exception)** — Chosen for zero custom maintenance and byte-reproducible dual-OS locks.
- **Custom Python validator/manifest scripts** — Rejected due to drift, bloat, and false-positive contract debt.
- **Unpinned shell/Homebrew installs with plaintext `.env` files** — Rejected due to supply-chain and secret-exposure risk.

## Decision Outcome

Adopt a strictly declarative `L0` foundation powered solely by verified upstream tools. Every tool is OSI-licensed except `just`, which has the recorded license exception below:

- **`mise` (`2026.12.10` cooled CI pin / `mise.toml` pinned CLIs)** for cross-platform tool installation, with per-platform checksums (`linux-x64`, `macos-arm64`) recorded in `mise.lock`.
  - `mise lock --check` is an offline check that `mise.lock` has an entry for every tool request in `mise.toml` on both platforms. It downloads nothing, does not verify any artifact digest, and accepts a locked version that differs from the pin (ADR-0007).
  - Artifact digests are verified against `mise.lock` when a tool is downloaded and installed (`mise install --locked`).
  - `minimum_release_age = "7d"` applies when `mise` resolves a non-exact request such as `python = "3.13"`. It does not filter exact pins. With `python.compile` unset, as here, it also does not consider the age of a `python-build-standalone` build.
- **Python build age:** For the floating request `python = "3.13"`, `mise`'s Python backend picks the latest upstream build regardless of `minimum_release_age` (with `python.compile` unset, as here). `mise lock` can therefore select a build that is younger than 7 days, so check its release date before committing a new `mise.lock`.
  - The locked `python-build-standalone` build `20261215` (published `2026-12-15T21:46:23Z`) was selected that way. Its exemption ended when the 7 days were over on `2026-12-22T21:46:23Z`.
  - It delivers Python `3.13.18`, the [expedited upstream security release](https://www.python.org/downloads/release/python-31318/) of 2026-10-25.
- **`uv` (`0.14.0`)** with `exclude-newer = "7 days"` and dual-OS `uv.lock` (`darwin/arm64`, `linux/x86_64`). `python-preference = "system"` makes a new `.venv` prefer a Python on `PATH`, such as the one `mise` activates, over an older build that `uv` manages itself.
  - On macOS, `uv` `0.14.0` trusts the system certificate store by default instead of its bundled Mozilla roots. On Linux it still uses the bundled roots. Nothing here overrides that. If a Mac reports a certificate error, `UV_TLS_CA_STORE=bundled` restores the old behavior.
  - `uv` `0.14.0` stops with an error if `exclude-newer` in `pyproject.toml` is invalid. Before, it only warned and ignored the `uv` settings in that file, so a typo could drop the 7-day cutoff.
- **`fnox` (`1.53.0`) + `age` (`1.4.0`)** for encrypted out-of-band secret injection (`configs/fnox/fnox.template.toml`); zero plaintext `.env*` secrets in Git. Note `age` `1.4.0` defaults `age-keygen` to post-quantum `age1pq1...` keys; round-trip encryption/decryption with `fnox` `1.53.0` (`age` crate `0.13`) was empirically verified in a temporary directory on `2026-12-22`.
- **`prek` (`0.6.1`)** reading `.pre-commit-config.yaml` and **`just` (`1.59.0`, `CC0-1.0`)** reading `justfile`.
- **License exception for `just`:** `just` `1.59.0` is `CC0-1.0`, a public-domain dedication that is not OSI-approved. It is accepted for this personal workspace because it sets no attribution or share-alike conditions. The exception is recorded in `UPSTREAM_MANIFEST.toml` `[layers.L0].license_exceptions` and covers `just` only.
- **Hard Rule:** `0` tracked non-test scripts outside `tests/` (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, tracked `#!` shebang files, and `100755` executables), and `0` tracked symlinks anywhere, including `tests/`.
- **Local `prek` hooks (`.pre-commit-config.yaml`) are fast defense-in-depth, not the full lock.** They catch the `12` banned script extensions (case-insensitive, including symlinks via `types: []`), working-tree executables, tracked symlinks everywhere (including `tests/`), and non-executable files classified as `text` by `prek` that start with `#!`. They miss binary files that start with `#!`, and `prek run --all-files` also misses an executable bit set only in the index (`git add --chmod=+x`) or a `#!` present only in the staged blob, because it reads the working tree.
- **The authoritative fail-closed lock reads the git index** (`git ls-files -s -z` and raw blobs), so it also catches all three of those cases. It runs in `.github/workflows/ci.yml` (whose file list OPA `policy/sota_harness.rego` evaluates) and in `tests/test_harness_contracts.py`.

## Consequences

- Fresh macOS Apple Silicon and Linux hosts reproduce the exact toolchain in two commands (`mise install && uv sync --locked --all-groups`). A host that already has an older build of the same Python version needs the one-time rebuild in `README.md`, because `mise` and `uv` compare only the version.
- GitHub Pro on personal account `seathatflowsinourveins` (public repos) provides unlimited free CI minutes and full rulesets at `$0.00/mo`.

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [jdx/mise](https://github.com/jdx/mise/releases/tag/v2026.12.10) | MIT | `2026.12.10` | Checked 2026-12-23. Released 2026-12-16T12:24:19Z; cleared the 7d cooldown 2026-12-23T12:24:19Z. Pinned in both CI jobs and the Pages build. |
| [astral-sh/uv](https://github.com/astral-sh/uv/releases/tag/0.14.0) | MIT OR Apache-2.0 | `0.14.0` | Checked 2026-12-24. Released 2026-12-17T22:59:47Z; cleared the 7d cooldown 2026-12-24T22:59:47Z. License from its `Cargo.toml`. `mise.lock` digests and `setup-uv` checksums match GitHub for both platforms. |
| [jdx/fnox](https://github.com/jdx/fnox/releases/tag/v1.53.0) | MIT | `1.53.0` | Released 2026-12-15T07:31:45Z. `mise.lock` digests match GitHub for both platforms; PQ `age` round-trip verified. |
| [FiloSottile/age](https://github.com/FiloSottile/age/releases/tag/v1.4.0) | BSD-3-Clause | `1.4.0` | Released 2026-12-01T14:22:08Z. Pinned in `mise.toml` + `mise.lock`; `age-keygen` defaults to post-quantum `age1pq1...` keys. |
| [j178/prek](https://github.com/j178/prek/releases/tag/v0.6.1) | MIT | `0.6.1` | Released 2026-12-07. `mise.lock` digests match GitHub's for both platforms. |
| [casey/just](https://github.com/casey/just/releases/tag/1.59.0) | CC0-1.0 | `1.59.0` | Released 2026-10-15. `mise.lock` digests match GitHub's for both platforms. CC0-1.0 is a public-domain dedication that is not OSI-approved; accepted under the license exception above. |
| [mikefarah/yq](https://github.com/mikefarah/yq/releases/tag/v4.55.1) | MIT | `4.55.1` | Released 2026-12-13. `mise.lock` digests match GitHub's for both platforms. |
| [python-build-standalone 20261215](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215) | MPL-2.0 | `3.13.18` | Published 2026-12-15T21:46:23Z. `linux-x64` `sha256:ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7`; `macos-arm64` `sha256:d48c41b0e03bb060c3a87e18b00e4b1947671fb0286fa6c9066e1637f40c82c8`. |
| [python-build-standalone 20261211](https://github.com/astral-sh/python-build-standalone/releases/tag/20261211) | MPL-2.0 | `3.13.18` | Published 2026-12-11T16:06:23Z. Already cooled, not selected by `mise lock`. |
| [python-poetry/poetry](https://github.com/python-poetry/poetry), [pypa/pipenv](https://github.com/pypa/pipenv) | MIT | — | Rejected in favor of `uv`. Both are active; this is not a license or security finding. |

- OSI approval is taken from the [SPDX License List](https://spdx.org/licenses/).
- `just` is the only `L0` tool under a license exception.
