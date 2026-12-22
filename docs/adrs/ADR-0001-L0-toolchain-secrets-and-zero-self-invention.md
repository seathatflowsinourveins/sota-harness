---
status: accepted
date: 2026-12-21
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

- **`mise` (`2026.12.8` cooled CI pin / `mise.toml` pinned CLIs)** for cross-platform tool installation, with per-platform checksums (`linux-x64`, `macos-arm64`) recorded in `mise.lock`.
  - `mise lock --check` is an offline check that `mise.lock` is complete and consistent with `mise.toml`. It downloads nothing and does not verify any artifact digest.
  - Artifact digests are verified against `mise.lock` when a tool is downloaded and installed (`mise install --locked`).
  - `minimum_release_age = "7d"` applies when `mise` resolves a non-exact request such as `python = "3.13"`. It does not filter exact pins. With `python.compile` unset, as here, it also does not consider the age of a `python-build-standalone` build.
- **Python cooldown exemption:** For the floating request `python = "3.13"`, `mise`'s Python backend resolves the latest upstream build tag regardless of `minimum_release_age` (with `python.compile` unset, as here). `mise lock` therefore selected `python-build-standalone` build `20261215` (published `2026-12-15T21:46:23Z`) over the already-cooled build `20261211`.
  - Both builds deliver Python `3.13.18`, the [expedited upstream security release](https://www.python.org/downloads/release/python-31318/) of 2026-10-25. Build `20261215` adds packaging fixes, not a new Python 3.13 CVE patch.
  - It is an explicit Lockfiles-7d exemption. The 7d cooldown clears `2026-12-22T21:46:23Z`, recorded conservatively as `2026-12-22T21:47:00Z`.
- **`uv` (`0.13.14`)** with `exclude-newer = "7 days"` and dual-OS `uv.lock` (`darwin/arm64`, `linux/x86_64`).
- **`fnox` (`1.52.0`) + `age`** for encrypted out-of-band secret injection (`configs/fnox/fnox.template.toml`); zero plaintext `.env*` secrets in Git.
- **`prek` (`0.6.1`)** reading `.pre-commit-config.yaml` and **`just` (`1.59.0`, `CC0-1.0`)** reading `justfile`.
- **License exception for `just`:** `just` `1.59.0` is `CC0-1.0`, a public-domain dedication that is not OSI-approved. It is accepted for this personal workspace because it sets no attribution or share-alike conditions. The exception is recorded in `UPSTREAM_MANIFEST.toml` `[layers.L0].license_exceptions` and covers `just` only.
- **Hard Rule:** `0` non-test `.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.rb`, or `.pl` files outside `tests/` across every lane, enforced by OPA (`policy/sota_harness.rego` `non_test_py_files` + `non_test_script_files`), `prek` (`.pre-commit-config.yaml` `zero-self-invention-files`), and `tests/test_harness_contracts.py`. Every action installs, declaratively configures, integrates, or references verified upstream SOTA tools.

## Consequences

- Fresh macOS Apple Silicon and Linux hosts reproduce the exact toolchain in two commands (`mise install && uv sync --locked --all-groups`); host `jq` is a separate prerequisite used by `just doctor` and `just eval-inspect`.
- GitHub Pro on personal account `seathatflowsinourveins` (public repos) provides unlimited free CI minutes and full rulesets at `$0.00/mo`.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [jdx/mise](https://github.com/jdx/mise/releases/tag/v2026.12.8) | MIT | `2026.12.8` | Released 2026-12-14. Pinned in both CI jobs. |
| [astral-sh/uv](https://github.com/astral-sh/uv/releases/tag/0.13.14) | MIT OR Apache-2.0 | `0.13.14` | Released 2026-12-10. License from its `Cargo.toml`. `mise.lock` digests match GitHub's for both platforms. |
| [jdx/fnox](https://github.com/jdx/fnox/releases/tag/v1.52.0) | MIT | `1.52.0` | Released 2026-12-07. `mise.lock` digests match GitHub's for both platforms. |
| [FiloSottile/age](https://github.com/FiloSottile/age) | BSD-3-Clause | — | Active, not archived. |
| [j178/prek](https://github.com/j178/prek/releases/tag/v0.6.1) | MIT | `0.6.1` | Released 2026-12-07. `mise.lock` digests match GitHub's for both platforms. |
| [casey/just](https://github.com/casey/just/releases/tag/1.59.0) | CC0-1.0 | `1.59.0` | Released 2026-10-15. `mise.lock` digests match GitHub's for both platforms. CC0-1.0 is a public-domain dedication that is not OSI-approved; accepted under the license exception above. |
| [mikefarah/yq](https://github.com/mikefarah/yq/releases/tag/v4.55.1) | MIT | `4.55.1` | Released 2026-12-13. `mise.lock` digests match GitHub's for both platforms. |
| [python-build-standalone 20261215](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215) | MPL-2.0 | `3.13.18` | Published 2026-12-15T21:46:23Z. `linux-x64` `sha256:ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7`; `macos-arm64` `sha256:d48c41b0e03bb060c3a87e18b00e4b1947671fb0286fa6c9066e1637f40c82c8`. |
| [python-build-standalone 20261211](https://github.com/astral-sh/python-build-standalone/releases/tag/20261211) | MPL-2.0 | `3.13.18` | Published 2026-12-11T16:06:23Z. Already cooled, not selected by `mise lock`. |
| [python-poetry/poetry](https://github.com/python-poetry/poetry), [pypa/pipenv](https://github.com/pypa/pipenv) | MIT | — | Rejected in favor of `uv`. Both are active; this is not a license or security finding. |

- OSI approval is taken from the [SPDX License List](https://spdx.org/licenses/).
- `just` is the only `L0` tool under a license exception.
