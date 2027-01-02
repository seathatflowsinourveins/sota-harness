---
name: verify
description: Check a change in this repository by really running it. Use before every commit and before saying that work is done, fixed, or passing.
---

# Verify a change

Run the project, break it once on purpose, and show the output. Reading the diff is not a check.

## 1. Set up a fresh clone

```bash
mise install
uv sync --locked --all-groups
```

`just check` also needs `jq`, which `mise.toml` doesn't install.

## 2. Run the gates

The first three don't depend on each other. Run `just eval-banked`, `just eval-inspect`, and `just eval-review` only after `just check` has passed, because all three use the gateway's real client key. For example, `just check` refuses a `promptfooconfig.banked.yaml` that would send the key to another address. Each gate must exit `0`, and `just eval-inspect` must also report an `accuracy` of `1.0`.

| Command | When | What it proves | What it needs |
| :--- | :--- | :--- | :--- |
| `just check` | Every change | Lint, types, OPA policy, lockfiles, secrets, docs, and contract tests pass | A fresh clone with its full history and `jq` |
| `just doctor` | Host or config changes | This machine matches the repository: gateway and `prek` configs, the four Codex profiles, Claude's permission rules, the links to the charter, and the models of the local Ollama. It doesn't prove security and doesn't look at hooks, model and effort overrides, or listening ports | A machine set up as in `README.md`, with a running Ollama |
| `just eval-promptfoo` | Eval or promptfoo changes | The offline eval passes. It calls no model | `promptfoo` |
| `just eval-banked` | Changes to `configs/evals/promptfooconfig.banked.yaml` | A real model passes the promptfoo assertions through the running banked gateway. A failed assertion or request exits nonzero | The banked gateway live on `127.0.0.1:20128` (ADR-0005), `fnox` with the gateway's client key in its `banked_api` profile, and `promptfoo` |
| `just eval-inspect` | Changes to `tests/eval_inspect_banked.py` | A real model answers every sample exactly through the running banked gateway. Only a reported `accuracy` of `1.0` is a pass (ADR-0008): the recipe exits `0` even after wrong answers or failed requests | The same gateway and `fnox` profile, and the synced `uv` environment |
| `just eval-review` | Changes to `tests/eval_inspect_review.py` | Nothing by itself: a real model reviews 13 past commits, and you read the reviews (ADR-0008). The recipe exits `0` even after failed requests | The same as `just eval-inspect`, the full Git history, and the owner's approval: one run sends at most 13 paid requests, 5 for `planted_defects` and 8 for `clean_changes` |

The last three don't test an edited gateway config, because the running gateway uses its own staged copy. Check such a change as in step 3.

A cloud session usually lacks those programs and the live gateway, so `just doctor` and the four evals can't pass there. Report them as not run, never as passed.

To read the reviews, run this for both logs, which are in `~/.local/state/sota-harness/inspect-logs`: `env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" PYTHON_DOTENV_DISABLED=1 uv run --no-sync --project "$PWD" --directory / inspect log dump "<absolute path of the log>"`. Like the recipe, it keeps out your variables and every `.env` of the checkout. For each sample, `target` is the known defect and `completion` is the review. Each of the 13 samples must have the `stop_reason` `stop` in its `output`. `max_tokens` is a cut-off review, `content_filter` or `model_length` can be a request that the provider refused, and a failed sample has none. The `status` of the run is no proof: it can be `success` without 13 whole reviews.

## 3. Run the part that changed

- **Gateway config:** Run `just gateway-validate`. It checks both configs and starts a copy of the banked one with placeholder keys on free loopback ports. It checks login and the request limit at `/v1/models`, then stops the gateway.
- **`justfile` recipe:** run the recipe itself.
- **ADR or other docs:** open every link you added and find the claim on that page.

## 4. Break it on purpose

Work in a throwaway worktree. Run `git add` on new files first so the patch includes them. Replace `<path>` throughout with the absolute path of an empty temporary directory outside the repository. Run each command from the original worktree. Stop on any setup error.

```bash
git worktree add --detach "<path>/verify-break" HEAD
git diff --binary HEAD --output="<path>/verify-break.patch"
git -C "<path>/verify-break" apply --index --allow-empty "<path>/verify-break.patch"
MISE_TRUSTED_CONFIG_PATHS="<path>/verify-break${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}" uv --directory "<path>/verify-break" sync --locked --all-groups
```

Make one mistake in the copy and check it with the **Must fail** column below. If none fits the change, choose a mistake and a check that do.

| Mistake in the copy | Must fail | Expected diagnostic |
| :--- | :--- | :--- |
| `yq -i '.llm.policies.localRateLimit[0].maxTokens = 6000' "<path>/verify-break/configs/gateway/agentgateway.banked.yaml"` | `MISE_TRUSTED_CONFIG_PATHS="<path>/verify-break${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}" uv --directory "<path>/verify-break" run --no-sync pytest -q -k banked_gateway_and_eval` | `Unexpected structure in configs/gateway/agentgateway.banked.yaml` |
| `yq -i '.gateways.banked-api-loopback.bindAddress = "0.0.0.0"' "<path>/verify-break/configs/gateway/agentgateway.yaml"` | `MISE_TRUSTED_CONFIG_PATHS="<path>/verify-break${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}" just --justfile "<path>/verify-break/justfile" --working-directory "<path>/verify-break" lint` | `ast-grep` wildcard `0.0.0.0` match |
| Create an empty `tool.sh` in the copy, then run `git -C "<path>/verify-break" add tool.sh` | `MISE_TRUSTED_CONFIG_PATHS="<path>/verify-break${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}" uv --directory "<path>/verify-break" run --no-sync pytest -q -k zero_non_test_scripts` | `tool.sh` reported by `zero_non_test_scripts` |

Read the exit code and the diagnostic. The check must exit nonzero for the mistake you made. A missing tool or a bad command doesn't count. If the check passes, fix it before going on.

Remove the copy and patch even if a command failed.

```bash
git worktree remove --force "<path>/verify-break"
rm -- "<path>/verify-break.patch"
```

## 5. Report

- Quote each command with its real exit code and counts. List what you did not run, and why.
- Show the failure from step 4.
- Never weaken a check to get a pass. If the change touches `tests/`, `policy/`, `rules/`, `.github/`, or `REVIEW.md`, say which check changed and why.
- This doesn't replace the review by another model family in `REVIEW.md`.
