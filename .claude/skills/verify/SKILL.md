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

They don't depend on each other. Each must exit `0`.

| Command | What it proves | What it needs |
| :--- | :--- | :--- |
| `just check` | Lint, types, OPA policy, lockfiles, secrets, docs, and contract tests pass | A fresh clone and `jq` |
| `just doctor` | The gateway and `prek` configs are valid, Codex profiles match, Claude's settings pass a rule subset (not model or effort overrides), default-folder charter links resolve, and Ollama serves the pinned embedding digest; it does not prove security or check listening ports | A machine set up as in `README.md`, with `agentgateway` and a running Ollama |
| `just eval-promptfoo` | The offline eval passes. It calls no model | `promptfoo` |

A cloud session usually lacks those programs, so `just doctor` and `just eval-promptfoo` can't pass there. Report them as not run, never as passed.

## 3. Run the part that changed

- **Gateway config:** `just gateway-validate` only parses it. To see it work, start a read-only copy with placeholder keys on other ports. Never use real keys, never start the tracked file, and never test against `20128`: the real gateway or a tunnel to it may listen there.

  ```bash
  d="$(mktemp -d)" && \
    yq '.gateways.banked-api-loopback.port = 28128 | .config.statsAddr = "127.0.0.1:28020" | .config.readinessAddr = "127.0.0.1:28021"' \
      configs/gateway/agentgateway.banked.yaml >"$d/gateway.yaml" && \
    [ -s "$d/gateway.yaml" ] && \
    chmod 0400 "$d/gateway.yaml" && \
    yq -e '.config.adminAddr == "off" and .config.statsAddr == "127.0.0.1:28020" and .config.readinessAddr == "127.0.0.1:28021" and .gateways.banked-api-loopback.bindAddress == "127.0.0.1" and .gateways.banked-api-loopback.port == 28128 and (.llm.policies.localRateLimit | length) == 2' "$d/gateway.yaml" >/dev/null && \
    env -i OMNIROUTE_MASTER_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder \
      GEMINI_API_KEY=placeholder "$(command -v agentgateway)" --validate-only -f "$d/gateway.yaml" && \
    env -i OMNIROUTE_MASTER_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder \
      GEMINI_API_KEY=placeholder "$(command -v agentgateway)" -f "$d/gateway.yaml"
  ```

  From a second shell, `/v1/models` tests login and the request limit without calling a provider. Expect `401`, then `200` 60 times and `429` once. Stop the gateway and run `rm -rf "$d"` afterwards.

  ```bash
  curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28128/v1/models
  curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}\n' --oauth2-bearer placeholder 'http://127.0.0.1:28128/v1/models?n=[1-61]' | sort | uniq -c
  ```

- **`justfile` recipe:** run the recipe itself.
- **ADR or other docs:** open every link you added and find the claim on that page.

## 4. Break it on purpose

A check that can't fail proves nothing. Work in a throwaway copy, so your own files stay as they are. `git add` new files first, or the copy won't have them.

```bash
t="$(mktemp -d)" && git clone -q . "$t/repo" && git diff --binary HEAD | git -C "$t/repo" apply --index --allow-empty \
  && mise -C "$t/repo" trust && uv --directory "$t/repo" sync --locked --all-groups --no-progress
```

Always pass `"$t/repo"` explicitly instead of relying on `cd` persisting across shell commands. Put in the mistake that your change should prevent, run the check, and expect a failure that names the mistake. An exit code alone isn't enough: a missing tool also exits `1`. Run `rm -rf "$t"` when finished. Examples:

| Mistake in the copy | Must fail |
| :--- | :--- |
| `yq -i '.llm.policies.localRateLimit[0].maxTokens = 6000' "$t/repo/configs/gateway/agentgateway.banked.yaml"` | `uv --directory "$t/repo" run --no-sync pytest -q -k banked_gateway_and_eval` |
| `yq -i '.gateways.banked-api-loopback.bindAddress = "0.0.0.0"' "$t/repo/configs/gateway/agentgateway.yaml"` | `just --justfile "$t/repo/justfile" --working-directory "$t/repo" lint` |
| `touch "$t/repo/tool.sh" && git -C "$t/repo" add tool.sh` | `uv --directory "$t/repo" run --no-sync pytest -q -k zero_non_test_scripts` |

If it still passes, the check is broken. Fix the check before you go on.

## 5. Report

- Quote each command with its real exit code and counts. List what you did not run, and why.
- Show the failure from step 4.
- Never weaken a check to get a pass. If the change touches `tests/`, `policy/`, `rules/`, `.github/`, or `REVIEW.md`, say which check changed and why.
- This doesn't replace the review by another model family in `REVIEW.md`.
