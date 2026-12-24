---
status: accepted
date: 2026-12-23
layer: L8
---

# ADR-0008: Adversarial Review and Evaluation Loops

## Context and Problem Statement

Self-approval hides defects, and a serial CI test suite delays feedback.

## Considered Options

- **Opposite-family blind review (`REVIEW.md`) + `inspect-ai` + `promptfoo` + parallel `pytest-xdist` (`-n auto --dist worksteal`)** — Chosen to catch real defects before merge and keep a CI run to about two minutes (measured run below).
- **Serial `pytest` and same-family/self-review** — Rejected due to shared blind spots and because a serial run uses only one CPU core.
- **Custom LLM-as-judge Python harnesses** — Rejected in favor of upstream `inspect-ai` and declarative `promptfoo`.

## Decision Outcome

- **Blind Cross-Family Review (`REVIEW.md`):** Strict `author_family != reviewer_family`, `same_family_waiver_permitted = false`, `cold_start_required = true` (fresh cold-start session), `P0=0 AND P1=0` on exact final head SHA, hard 2-round fix circuit breaker that a replacement PR inherits. The verdict comment names the reviewer's and every author's model and the full head SHA.
- **Evaluation Harness:** `UKGovernmentBEIS/inspect_ai` (`inspect-ai>=0.3.298`, `evals` group, tested offline in CI via `mockllm/model`) and declarative `promptfoo` (unpinned per-machine CLI; cooled `0.128.0` upstream; manual recipes only, not in `just check` or CI): `configs/evals/promptfooconfig.yaml` runs offline (`echo` provider), and `configs/evals/promptfooconfig.banked.yaml` (`just eval-banked`) calls a real model through the banked-key gateway in ADR-0005.
- **Banked Inspect Eval:** `tests/eval_inspect_banked.py` asks for one fixed line and scores it with the built-in `pattern` scorer, which reports `accuracy` and `stderr`. Only an exact, case-sensitive match of the answer's whole text passes. Tool calls and reasoning don't count as text. If the reasoning is a `<think>` block in the text, Inspect also removes the whitespace around the rest.
  - **Offline in CI:** the contract tests run it with `mockllm/model`, with no provider key and no network access. They check one exact match, five wrong answers, and one answer with only a tool call.
  - **Live:** start the banked gateway (ADR-0005), then run the command below from the repository root. Inspect's `openai-api` provider derives `OMNIROUTE_MASTER_API_KEY` and `OMNIROUTE_MASTER_BASE_URL` from the `omniroute-master` service name. `--log-dir` keeps logs out of the repository. The command needs a limit on retries and two separate protections:
    - **Retries and timeouts:** By default Inspect repeats a request without an end if the error can be temporary, such as `429` or `500`. The options below allow at most one retry and end each request without an answer after five minutes. The task makes only one model call per sample. By default, Inspect would call the model again after every answer that contains a tool call.
    - **Inherited variables:** `env -i` runs before `fnox` and passes only the variables listed. Otherwise an inherited `INSPECT_EVAL_MODEL_BASE_URL` would override `OMNIROUTE_MASTER_BASE_URL` and send the key to another address, and proxy settings and provider keys would also get through. The explicit `--model-base-url` takes precedence over both variables. `fnox` then starts `uv` directly, with no shell or `env` after it, so an inherited `SHELLOPTS=xtrace` cannot trace the key and the key is never a process argument (CWE-214). `fnox` reads its global configuration under `HOME`, and any `fnox.toml` at or above the repository root overrides it. If `fnox` or `uv` is a mise shim, mise adds the variables from its own `[env]` settings, so keep proxy, `INSPECT_*`, and provider key variables out of those.
    - **Local `.env` files:** Inspect reads the nearest `.env` at or above the working directory, which `env -i` does not prevent. The command therefore runs in a new temporary directory whose empty, read-only (`0400`) `.env` ends that search. The subshell removes the directory on exit, including after Ctrl-C, and does not change the calling shell. `PYTHON_DOTENV_DISABLED=1` is only defense in depth: it turns off `load_dotenv()`, but Inspect first calls `dotenv_values()`, which ignores it, and would still apply a relative `INSPECT_LOG_DIR` from any `.env` it found.

    ```bash
    (
      set -eu
      d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"
      trap 'rm -rf "$d"' EXIT HUP INT TERM
      install -m 0400 /dev/null "$d/.env"
      env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" \
        OMNIROUTE_MASTER_BASE_URL=http://127.0.0.1:20128/v1 \
        NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 \
        fnox exec --no-defaults --profile banked_api --only OMNIROUTE_MASTER_API_KEY -- \
        uv run --no-sync --project "$PWD" --directory "$d" inspect eval "$PWD/tests/eval_inspect_banked.py" \
        --model openai-api/omniroute-master/gemini/gemini-4-hydrogen --model-base-url http://127.0.0.1:20128/v1 \
        --max-retries 1 -M max_retries=0 --attempt-timeout 300 --timeout 300 \
        --log-dir "${TMPDIR:-/tmp}/inspect-logs"
    )
    ```

- **Parallel Verification:** `pytest` (`9.2.0`) + **`pytest-xdist` (`3.9.0`, `MIT`)** running `-n auto --dist worksteal -q` on both `ubuntu-latest` and `macos-15`, paired with `Hypothesis` (`6.177.0`, locked in `uv.lock`). Two property tests in `tests/test_harness_contracts.py` evaluate the live `policy/sota_harness.rego` with `opa eval` on generated input:
  - **Banned packages:** requirement lines with mixed case, `-`/`_`/`.` separators, extras, version specifiers, markers, and URLs. OPA must deny exactly those whose PyPA `packaging` canonical name is in `UPSTREAM_MANIFEST.toml` `[banned_packages].names`.
  - **Binds:** IPv4 and IPv6 `host:port` addresses. OPA must deny exactly the hosts other than `127.0.0.1` and `::1`, and the ports in `[layers.L10_L11].forbidden_ports`.
  - **Settings:** `max_examples=25`, `derandomize=True` (a fixed seed), and `database=None` (no example database for parallel workers to share). They use no network.
- **Native Review Lifecycle:**
    1. **Before the PR:** Run `just check`, then `/code-review`. It follows the root `REVIEW.md` from the default branch on `origin`, so a PR is not reviewed under its own `REVIEW.md` changes. `claude ultrareview --no-post` (`just review-ultra`) is optional; it runs in Anthropic's cloud, needs a claude.ai sign-in, and may use paid credits. Run parallel work in isolated worktrees with `claude --bg --worktree` and use `claude rm` only after ADR-0003 permits removal.
    2. **Merge gate:** The reviewer comes from another model family than the author and reviews the exact final head SHA. Every OpenAI review first runs `git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main` and then one of these: `codex review --base refs/remotes/origin/main` (`just review-codex` runs both), `codex exec -p deep review --base refs/remotes/origin/main`, or, for high-stakes changes, `codex exec -p adversarial review --base refs/remotes/origin/main`. A run without `review --base` has no fixed base and does not count. Codex does not fetch. It replaces a stale local `main` with its upstream only if one is set, and only as last fetched, so without a fetch the review can run against a stale base. The fetch names both sides because `git fetch origin main` also succeeds in a clone whose configured mapping leaves `refs/remotes/origin/main` unchanged. The base has its full name because Git reads a short `origin/main` as a local tag or branch of that name first. Anthropic reviews use `claude ultrareview <PR> --no-post` or the `adversarial-verifier` agent. Without a PR number, `claude ultrareview` reviews the local branch including uncommitted changes, and Codex always reads the local checkout, so run local reviews from a clean checkout of the final SHA. `--no-post` stops `claude ultrareview` from posting, and the agent has no shell, so the session that ran the review posts the verdict comment. Hosted CI must also be green: `protect-main` (`30185270`) requires the Linux and macOS jobs, and Socket Security reports alongside them.
    3. **Event automations:** Orca automations start on `github.pr_opened`, `github.pr_ready`, `github.ci_failed`, `github.pr_merged`, and `github.security_alert`. PRs opened by the connected account also need a `from=me` filter. Automations help with triage and never replace the merge gate; a review by the author's own model family does not count.
    4. **Rule compounding:** `/eval-builder` replays past PRs whose bugs were later fixed or reverted, and shows which ones `/code-review` catches. Use its recall and noise results to refine `REVIEW.md` before merging a new rule. The vendor advises at least 20 bug-introducing PRs and as many healthy ones, which this repository does not have yet. It needs Claude Code `2.1.347` or later, a paid Claude subscription with `ANTHROPIC_API_KEY` unset (Lane-1 OAuth), telemetry left on, and a full git clone.

## Consequences

- `REVIEW.md` requires independent defect discovery before every merge. GitHub does not enforce it, and a missing verdict comment shows only afterwards: PR #19 was merged without one.
- macOS + Linux feedback arrives in about two minutes (measured run below).

## Primary-Source Evidence

First checked 2026-12-22 UTC. A row that was added or checked again later gives its own date. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [UKGovernmentBEIS/inspect_ai](https://github.com/UKGovernmentBEIS/inspect_ai/releases/tag/0.3.298) | MIT | `0.3.298` | Checked 2026-12-23. Released 2026-12-16 (PyPI wheel and sdist `<= 2026-12-16T15:46:22.636471Z`). Locked in `uv.lock`. |
| [openai/openai-python](https://github.com/openai/openai-python/releases/tag/v3.71.0) | Apache-2.0 | `3.71.0` | Checked 2026-12-23. Released 2026-12-16 (PyPI wheel and sdist `<= 2026-12-16T06:52:51.729412Z`). Locked in `uv.lock`. Inspect's `openai-api` provider imports it, so no alternative client fits. The `py3-none-any` wheel runs on both locked platforms. |
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo/releases/tag/0.128.0) | MIT | `0.128.0` | Released 2026-12-13T07:33:50Z; unpinned per-machine CLI. `promptfooconfig.yaml` uses the `echo` provider, so it calls no model. |
| [pytest-dev/pytest](https://github.com/pytest-dev/pytest/releases/tag/9.2.0) | MIT | `9.2.0` | Released 2026-10-27. Locked in `uv.lock`. |
| [pytest-dev/pytest-xdist](https://github.com/pytest-dev/pytest-xdist/releases/tag/v3.9.0) | MIT | `3.9.0` | Released 2026-12-11. Locked in `uv.lock`. |
| [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis/releases/tag/v6.177.0) | MPL-2.0 | `6.177.0` | Checked 2026-12-23. Released 2026-12-16 (all PyPI wheels and sdist `<= 2026-12-16T07:01:42.423340Z`). Locked in `uv.lock`; identifier taken from PyPI. |
| [protect-main ruleset](https://github.com/seathatflowsinourveins/sota-harness/rules/30185270) | Repository setting | `30185270` | Read through the authenticated GitHub API: active on `main` with no bypass actors. Requires a PR, squash merge, both CI jobs and resolved threads. It requires `0` approvals, so the opposite-family review is enforced by `REVIEW.md`, not by GitHub. |
| [CI run 51272901572](https://github.com/seathatflowsinourveins/sota-harness/actions/runs/51272901572) | Repository evidence | `040155257668` | Run of PR #54 on 2026-12-23. Linux job 104s, of which the container stack takes 33s; macOS job 70s; whole run 2m 4s. |
| [REVIEW.md customization](https://code.claude.com/docs/en/code-review-customize) | Vendor docs | — | Shows review rules as "Always check" and "Do not report" lists. Local `/code-review` follows the root file. |
| [stablyai/orca](https://github.com/stablyai/orca) | MIT | — | `orca automations trigger-options` lists all five events. Four automations for this repository were enabled on the Mac on 2026-12-22. |
| [PR #6 checks](https://github.com/seathatflowsinourveins/sota-harness/pull/6) | Repository evidence | — | Both required CI jobs and both Socket Security checks passed. The ruleset requires only the two CI jobs. |
| [/eval-builder](https://code.claude.com/docs/en/eval-builder) | Vendor docs | — | Public beta. Lists the subscription, API-key, telemetry, and full-clone requirements above. The changelog adds it in `2.1.347`. |
| [Codex review base](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/git-utils/src/branch.rs) | Apache-2.0 | `0.179.0` | Checked 2026-12-23. `merge_base_with_head` resolves the given base with `git rev-parse --verify`, so the full name `refs/remotes/origin/main` is accepted. It compares `main` with its upstream only as last fetched, and runs no `git fetch`. |
| [Codex exec review](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/exec/src/cli.rs) | Apache-2.0 | `0.179.0` | Checked 2026-12-23. `exec` has a `review` subcommand with its own `--base <BRANCH>`. `-p` belongs to `exec`, so it comes before `review`. |
| [git fetch](https://git-scm.com/docs/git-fetch#_configured_remote_tracking_branches) | Vendor docs | — | Checked 2026-12-23. With a branch on the command line, `remote.<repository>.fetch` decides which remote-tracking branch is updated, if any. |
| [Git revisions](https://git-scm.com/docs/gitrevisions) | Vendor docs | — | Checked 2026-12-23. An ambiguous name is looked up in `refs/tags/`, then in `refs/heads/`, and only then in `refs/remotes/`. |
| [Ultrareview](https://code.claude.com/docs/en/ultrareview) | Vendor docs | — | Checked 2026-12-23. Requires a claude.ai account. Checked 2026-12-24: `claude ultrareview --help` in Claude Code `2.1.358` gives `--no-post` as the default. |
| [claude.dev on code review](https://claude.dev/blog/solving-code-review-at-anthropic/) | Vendor article | — | Describes `REVIEW.md`, fresh-context review, and measuring reviewer noise. |
| [Our PRs doubled every 45 days](https://claude.dev/blog/our-prs-doubled-every-45-days/) | Vendor article | — | Published 2026-12-08; tunable PR approval and outcome-based safe-change verification. |
| [How the Claude Code team thinks about verification](https://claude.dev/blog/how-the-claude-code-team-thinks-about-verification/) | Vendor article | — | Published 2026-11-16; recommends really running the project, a `verify` skill, and checks that the change they judge can't modify. With the [best-practices article](https://claude.dev/blog/rethinking-claude-code-best-practices/) of 2026-12-16 it is the basis for `.claude/skills/verify/SKILL.md`. A skill is an instruction that Claude can skip, so CI stays the gate. |
| [A practical guide to shipping with Claude Code](https://claude.dev/blog/the-work-after-you-open-a-pr/) | Vendor article | — | Published 2026-11-24; recommends a review before the push, and required checks in CI and branch rules. It says that local `/code-review` doesn't read `REVIEW.md`. The newer vendor docs linked above say it does since Claude Code `2.1.333`, so the lifecycle above stands. Its `/ship` command isn't used here. |
| [Using a "chaos loop" to harden the Claude Docs launch](https://claude.dev/blog/chaos-loop-claude-docs-launch/) | Vendor article | — | Published 2026-11-17 (Vivek Nair); continuous staging chaos loop and making services legible to Claude. Supports deterministic, observable verification loops without adopting Claude Docs tooling as a dependency. |
| [anthropics/claude-code-action](https://github.com/anthropics/claude-code-action) | MIT | — | Not used here. Reviews run from the CLIs above, not from CI. |
| [stanfordnlp/dspy](https://github.com/stanfordnlp/dspy), [gepa-ai/gepa](https://github.com/gepa-ai/gepa), [trycua/cua](https://github.com/trycua/cua) | MIT | — | Candidates, not adopted. |
| [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | Apache-2.0 | — | Candidate, not adopted. |
