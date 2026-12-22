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
- **Evaluation Harness:** `UKGovernmentBEIS/inspect_ai` (`inspect-ai>=0.3.297`, `evals` group, tested offline in CI via `mockllm/model`) and declarative `promptfoo` (unpinned per-machine CLI; cooled `0.128.0` upstream; manual recipes only, not in `just check` or CI): `configs/evals/promptfooconfig.yaml` runs offline (`echo` provider), and `configs/evals/promptfooconfig.banked.yaml` (`just eval-banked <provider>/<model>`) calls a real model through the banked-key gateway in ADR-0005. The model has no default. The recipe resolves only the client key of the named provider, so the call counts against that provider's budget only if the provider reports its usage and the gateway can process the reply (ADR-0005); a used-up budget answers `429 budget_exceeded`. For every live eval, with `promptfoo` or Inspect, the gateway unit is not started before every client key used on that host has an issued budget. ADR-0005 has this condition and what a budget doesn't count.
- **Banked Inspect Eval:** `tests/eval_inspect_banked.py` asks for one fixed line and scores it with the built-in `pattern` scorer, which reports `accuracy` and `stderr`. Only an exact, case-sensitive match of the whole output passes.
  - **Offline in CI:** the contract tests run it with `mockllm/model`, with no provider key and no network access. They check one exact match and three wrong answers.
  - **Live:** the gateway unit is not started before every client key used on that host has an issued budget (ADR-0005). Only then start it and run the command below from the repository root. The call counts against the budget only if the provider reports its usage and the gateway can process the reply. It uses a Gemini model. For another provider, change `gateway-gemini`, the two `GATEWAY_GEMINI_` names, and the model together. Inspect's `openai-api` provider derives `GATEWAY_GEMINI_API_KEY` and `GATEWAY_GEMINI_BASE_URL` from the `gateway-gemini` service name. `--log-dir` keeps logs out of the repository. The command needs three separate protections:
    - **Inherited variables:** `env -i` runs before `fnox` and passes only the variables listed. Otherwise an inherited `INSPECT_EVAL_MODEL_BASE_URL` would override `GATEWAY_GEMINI_BASE_URL` and send the key to another address, and proxy settings and provider keys would also get through. The explicit `--model-base-url` takes precedence over both variables. `fnox` then starts `uv` directly, with no shell or `env` after it, so an inherited `SHELLOPTS=xtrace` cannot trace the key and the key is never a process argument (CWE-214). `--no-defaults` keeps `fnox` from adding secrets of the default profile. `fnox` reads its global configuration under `HOME`, and any `fnox.toml` at or above the repository root overrides it. If `fnox` or `uv` is a mise shim, mise adds the variables from its own `[env]` settings, so keep proxy, `INSPECT_*`, and provider key variables out of those.
    - **Retries and timeouts:** The provider can bill a request that the gateway answers with `502`, and the budget doesn't count it (ADR-0005). By default Inspect `0.3.297` repeats such a request without an end. The command therefore sends at most two requests per sample:
      - `--max-retries 1` limits Inspect's own retries, and `-M max_retries=0` turns off those of the OpenAI client, which would otherwise send up to three requests for each of Inspect's. In a test against a server that always answers `502`, the command sent two requests, six without `-M max_retries=0`, and twelve in the first 45 seconds without either.
      - `--attempt-timeout 300` ends a request without an answer after five minutes. `--timeout 300` alone wouldn't: it only decides whether another attempt may start. With both at the same value, a request that timed out isn't sent again, because the budget doesn't count an abandoned request either.
      - `just eval-banked` needs no such option: `promptfoo` `0.128.0` sent a request that got `502` only once.
    - **Local `.env` files:** Inspect reads the nearest `.env` at or above the working directory, which `env -i` does not prevent. The command therefore runs in a new temporary directory whose empty, read-only (`0400`) `.env` ends that search. The subshell removes the directory on exit, including after Ctrl-C, and does not change the calling shell. `PYTHON_DOTENV_DISABLED=1` is only defense in depth: it turns off `load_dotenv()`, but Inspect first calls `dotenv_values()`, which ignores it, and would still apply a relative `INSPECT_LOG_DIR` from any `.env` it found.

    ```bash
    (
      set -eu
      d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"
      trap 'rm -rf "$d"' EXIT HUP INT TERM
      install -m 0400 /dev/null "$d/.env"
      env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" \
        GATEWAY_GEMINI_BASE_URL=http://127.0.0.1:20128/v1 \
        NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 \
        fnox --no-defaults --profile banked_api exec --only GATEWAY_GEMINI_API_KEY -- \
        uv run --no-sync --project "$PWD" --directory "$d" inspect eval "$PWD/tests/eval_inspect_banked.py" \
        --model openai-api/gateway-gemini/gemini/gemini-4-hydrogen --model-base-url http://127.0.0.1:20128/v1 \
        --max-retries 1 -M max_retries=0 --attempt-timeout 300 --timeout 300 \
        --log-dir "${TMPDIR:-/tmp}/inspect-logs"
    )
    ```
- **Parallel Verification:** `pytest` (`9.2.0`) + **`pytest-xdist` (`3.9.0`, `MIT`)** running `-n auto --dist worksteal -q` on both `ubuntu-latest` and `macos-15`, paired with `Hypothesis` (`6.174.1`, locked in `uv.lock`; currently unused by contract tests).
- **Native Review Lifecycle:**
  1. **Before the PR:** Run `just check`, then `/code-review`. It follows the root `REVIEW.md` from the default branch on `origin`, so a PR is not reviewed under its own `REVIEW.md` changes. `claude ultrareview --no-post` (`just review-ultra`) is optional; it runs in Anthropic's cloud, needs a claude.ai sign-in, and may use paid credits. Run parallel work in isolated worktrees with `claude --bg --worktree` and use `claude rm` only after ADR-0003 permits removal.
  2. **Merge gate:** The reviewer comes from another model family than the author and reviews the exact final head SHA. OpenAI reviews use `codex review --base main` (`just review-codex`) or `codex exec -p deep`, and `codex exec -p adversarial` for high-stakes changes. Anthropic reviews use `claude ultrareview <PR> --no-post` or the `adversarial-verifier` agent. Without a PR number, `claude ultrareview` reviews the local branch including uncommitted changes, and `codex review` always reads the local checkout, so run local reviews from a clean checkout of the final SHA. Hosted CI must also be green: `protect-main` (`30185270`) requires the Linux and macOS jobs, and Socket Security reports alongside them.
  3. **Event automations:** Orca automations start on `github.pr_opened`, `github.pr_ready`, `github.ci_failed`, `github.pr_merged`, and `github.security_alert`. PRs opened by the connected account also need a `from=me` filter. Automations help with triage and never replace the merge gate; a review by the author's own model family does not count.
  4. **Rule compounding:** `/eval-builder` replays past PRs whose bugs were later fixed or reverted, and shows which ones `/code-review` catches. Use its recall and noise results to refine `REVIEW.md` before merging a new rule. The vendor advises at least 20 bug-introducing PRs and as many healthy ones, which this repository does not have yet. It needs Claude Code `2.1.347` or later, a paid Claude subscription with `ANTHROPIC_API_KEY` unset (Lane-1 OAuth), telemetry left on, and a full git clone.

## Consequences

- Independent defect discovery before every merge and dramatically faster macOS + Linux feedback loops.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [UKGovernmentBEIS/inspect_ai](https://github.com/UKGovernmentBEIS/inspect_ai/releases/tag/0.3.297) | MIT | `0.3.297` | Released 2026-12-09. Locked in `uv.lock`. |
| [openai/openai-python](https://github.com/openai/openai-python/releases/tag/v3.69.1) | Apache-2.0 | `3.69.1` | Released 2026-12-14. Locked in `uv.lock`. Inspect's `openai-api` provider imports it, so no alternative client fits. The `py3-none-any` wheel runs on both locked platforms. |
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo/releases/tag/0.128.0) | MIT | `0.128.0` | Released 2026-12-13T07:33:50Z; unpinned per-machine CLI. `promptfooconfig.yaml` uses the `echo` provider, so it calls no model. |
| [pytest-dev/pytest](https://github.com/pytest-dev/pytest/releases/tag/9.2.0) | MIT | `9.2.0` | Released 2026-10-27. Locked in `uv.lock`. |
| [pytest-dev/pytest-xdist](https://github.com/pytest-dev/pytest-xdist/releases/tag/v3.9.0) | MIT | `3.9.0` | Released 2026-12-11. Locked in `uv.lock`. |
| [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis/releases/tag/v6.174.1) | MPL-2.0 | `6.174.1` | Released 2026-12-15 (all PyPI wheels and sdist `<= 2026-12-15T08:09:28.56Z`). Locked in `uv.lock`; identifier taken from PyPI. |
| [protect-main ruleset](https://github.com/seathatflowsinourveins/sota-harness/rules/30185270) | Repository setting | `30185270` | Read through the authenticated GitHub API: active on `main` with no bypass actors. Requires a PR, squash merge, both CI jobs and resolved threads. It requires `0` approvals, so the opposite-family review is enforced by `REVIEW.md`, not by GitHub. |
| [CI run 50967145176](https://github.com/seathatflowsinourveins/sota-harness/actions/runs/50967145176) | Repository evidence | `e952e18df1c5` | Linux job 52s, macOS job 38s, whole run 1m 1s. |
| [REVIEW.md customization](https://code.claude.com/docs/en/code-review-customize) | Vendor docs | — | Shows review rules as "Always check" and "Do not report" lists. Local `/code-review` follows the root file. |
| [stablyai/orca](https://github.com/stablyai/orca) | MIT | — | `orca automations trigger-options` lists all five events. Four automations for this repository were enabled on the Mac on 2026-12-22. |
| [PR #6 checks](https://github.com/seathatflowsinourveins/sota-harness/pull/6) | Repository evidence | — | Both required CI jobs and both Socket Security checks passed. The ruleset requires only the two CI jobs. |
| [/eval-builder](https://code.claude.com/docs/en/eval-builder) | Vendor docs | — | Public beta. Lists the subscription, API-key, telemetry, and full-clone requirements above. The changelog adds it in `2.1.347`. |
| [Ultrareview](https://code.claude.com/docs/en/ultrareview) | Vendor docs | — | Requires a claude.ai account. `--no-post` is the default in Claude Code `2.1.355`. |
| [claude.dev on code review](https://claude.dev/blog/solving-code-review-at-anthropic/) | Vendor article | — | Describes `REVIEW.md`, fresh-context review, and measuring reviewer noise. |
| [Our PRs doubled every 45 days](https://claude.dev/blog/our-prs-doubled-every-45-days/) | Vendor article | — | Published 2026-12-08; tunable PR approval and outcome-based safe-change verification. |
| [anthropics/claude-code-action](https://github.com/anthropics/claude-code-action) | MIT | — | Not used here. Reviews run from the CLIs above, not from CI. |
| [stanfordnlp/dspy](https://github.com/stanfordnlp/dspy), [gepa-ai/gepa](https://github.com/gepa-ai/gepa), [trycua/cua](https://github.com/trycua/cua) | MIT | — | Candidates, not adopted. |
| [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | Apache-2.0 | — | Candidate, not adopted. |
