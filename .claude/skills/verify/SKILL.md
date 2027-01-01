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

The first three don't depend on each other. Run `just eval-banked` and `just eval-inspect` only after `just check` has passed, because both use the gateway's real client key. For example, `just check` refuses a `promptfooconfig.banked.yaml` that would send the key to another address. Each gate must exit `0`, and `just eval-inspect` must also report an `accuracy` of `1.0`.

| Command | When | What it proves | What it needs |
| :--- | :--- | :--- | :--- |
| `just check` | Every change | Lint, types, OPA policy, lockfiles, secrets, docs, and contract tests pass | A fresh clone and `jq` |
| `just doctor` | Host or config changes | Validates gateway and `prek` configs, compares Codex profiles byte-for-byte, checks a Claude settings rule subset (excluding model and effort overrides), verifies default-folder charter symlinks, and checks Ollama serves `embeddinggemma-2:740m` with every listed model digest in `local_embedding_digests`; does not prove security or check hook execution or listening ports | A machine set up as in `README.md`, with `agentgateway` and a running Ollama |
| `just eval-promptfoo` | Eval or promptfoo changes | The offline eval passes. It calls no model | `promptfoo` |
| `just eval-banked` | Changes to `configs/evals/promptfooconfig.banked.yaml` | A real model passes the promptfoo assertions through the running banked gateway. A failed assertion or request exits nonzero | The banked gateway live on `127.0.0.1:20128` (ADR-0005), `fnox` with the gateway's client key in its `banked_api` profile, and `promptfoo` |
| `just eval-inspect` | Changes to `tests/eval_inspect_banked.py` | A real model answers every sample exactly through the running banked gateway. Only a reported `accuracy` of `1.0` is a pass (ADR-0008): the recipe exits `0` even after wrong answers or failed requests | The same gateway and `fnox` profile, and the synced `uv` environment |

The last two don't test an edited gateway config, because the running gateway uses its own staged copy. Check such a change as in step 3.

A cloud session usually lacks those programs and the live gateway, so `just doctor` and the three evals can't pass there. Report them as not run, never as passed.

## 3. Run the part that changed

- **Gateway config:** First run `just gateway-validate`. It compares the SHA-256 of the installed `agentgateway` with `UPSTREAM_MANIFEST.toml`, and then lets it check both configs. To see it work, run the entire render, assertion, validation, startup, probe, shutdown, and cleanup flow in one self-contained subshell with placeholder keys on alternate loopback ports. Never use real keys, never start the tracked file, and never test against `20128`: the real gateway or a tunnel to it may listen there.

  ```bash
  (
    set -euo pipefail
    just gateway-validate
    command -v lsof >/dev/null || { echo "lsof is required" >&2; exit 1; }
    if lsof -nP -iTCP:28128,28020,28021 -sTCP:LISTEN >/dev/null 2>&1; then
      echo "test port already in use" >&2
      exit 1
    fi
    d="$(mktemp -d)"
    gw_pid=""
    cleanup() {
      if [ -n "$gw_pid" ]; then
        kill "$gw_pid" 2>/dev/null || true
        wait "$gw_pid" 2>/dev/null || true
      fi
      rm -rf "${d:?}"
    }
    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    gw_bin="$(mise where github:agentgateway/agentgateway)/agentgateway"
    yq '.gateways.banked-api-loopback.port = 28128 | .config.statsAddr = "127.0.0.1:28020" | .config.readinessAddr = "127.0.0.1:28021"' \
      configs/gateway/agentgateway.banked.yaml >"$d/gateway.yaml"
    test -s "$d/gateway.yaml"
    chmod 0400 "$d/gateway.yaml"
    yq -e '(.gateways | length) == 1 and .config.enableIpv6 == false and .config.adminAddr == "off" and .config.statsAddr == "127.0.0.1:28020" and .config.readinessAddr == "127.0.0.1:28021" and .gateways.banked-api-loopback.bindAddress == "127.0.0.1" and .gateways.banked-api-loopback.port == 28128 and (.llm.policies.localRateLimit | length) == 2' \
      "$d/gateway.yaml" >/dev/null
    env -i SOTA_GATEWAY_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder \
      GEMINI_API_KEY=placeholder "$gw_bin" --validate-only -f "$d/gateway.yaml"
    env -i SOTA_GATEWAY_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder \
      GEMINI_API_KEY=placeholder "$gw_bin" -f "$d/gateway.yaml" >/dev/null 2>&1 &
    gw_pid=$!
    ready=0
    for _ in $(seq 1 50); do
      if ! kill -0 "$gw_pid" 2>/dev/null; then
        echo "agentgateway exited before becoming ready" >&2
        exit 1
      fi
      if curl -q -sf --noproxy '*' --max-time 2 http://127.0.0.1:28128/healthz >/dev/null 2>&1 \
        && kill -0 "$gw_pid" 2>/dev/null \
        && lsof -nP -a -p "$gw_pid" -iTCP:28128 -sTCP:LISTEN >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 0.1
    done
    test "$ready" -eq 1
    code1="$(curl -q -sS --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28128/v1/models)"
    kill -0 "$gw_pid" 2>/dev/null
    printf '%s\n' "$code1"
    curl -q -sS --noproxy '*' --fail-early --max-time 5 -o /dev/null -w '%{http_code}\n' --oauth2-bearer placeholder 'http://127.0.0.1:28128/v1/models?n=[1-61]' | sort | uniq -c
    kill -0 "$gw_pid" 2>/dev/null
  )
  ```

  `/v1/models` tests login and the request limit without calling a provider. Expect `401`, then `60` `200` and `1` `429`. The `trap` stops the gateway and deletes `"$d"` on exit.

- **`justfile` recipe:** run the recipe itself.
- **ADR or other docs:** open every link you added and find the claim on that page.

## 4. Break it on purpose

A check that can't fail proves nothing. Work in a throwaway clone so your own files stay untouched. `git add` new files first, or the clone won't have them.

Shell variables and `cd` do not persist across separate Bash tool calls. Always run setup, mutation, check, and cleanup inside one subshell invocation, register `EXIT` cleanup separately from signal traps that exit nonzero, and guard every path with `${t:?}/repo` so an unset `t` fails immediately instead of expanding to `/repo`.

```bash
(
  set -euo pipefail
  t="$(mktemp -d)"
  trap 'rm -rf "${t:?}"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  git clone -q . "${t:?}/repo"
  git diff --binary HEAD | git -C "${t:?}/repo" apply --index --allow-empty
  # Also trusts the copy, in this subshell only. `mise trust` would leave an entry behind on every run.
  export MISE_TRUSTED_CONFIG_PATHS="${t:?}/repo${MISE_TRUSTED_CONFIG_PATHS:+:$MISE_TRUSTED_CONFIG_PATHS}"
  uv --directory "${t:?}/repo" sync --locked --all-groups --no-progress
  # Mistake:
  yq -i '.llm.policies.localRateLimit[0].maxTokens = 6000' "${t:?}/repo/configs/gateway/agentgateway.banked.yaml"
  # Check (must fail with its diagnostic and nonzero status):
  rc=0
  uv --directory "${t:?}/repo" run --no-sync pytest -q -k banked_gateway_and_eval || rc=$?
  echo "Check exited $rc"
  test "$rc" -ne 0
)
```

To test a different mistake, replace the `# Mistake:` command with the left column below and the command before `|| rc=$?` with the **Must fail** column below. If none of the three fits your change, write your own pair in the same shape.

| Mistake in the copy | Must fail | Expected diagnostic |
| :--- | :--- | :--- |
| `yq -i '.llm.policies.localRateLimit[0].maxTokens = 6000' "${t:?}/repo/configs/gateway/agentgateway.banked.yaml"` | `uv --directory "${t:?}/repo" run --no-sync pytest -q -k banked_gateway_and_eval` | `Unexpected structure in configs/gateway/agentgateway.banked.yaml` (full-dict check; does not name the field) |
| `yq -i '.gateways.banked-api-loopback.bindAddress = "0.0.0.0"' "${t:?}/repo/configs/gateway/agentgateway.yaml"` | `just --justfile "${t:?}/repo/justfile" --working-directory "${t:?}/repo" lint` | `ast-grep` wildcard `0.0.0.0` match |
| `touch "${t:?}/repo/tool.sh" && git -C "${t:?}/repo" add tool.sh` | `uv --directory "${t:?}/repo" run --no-sync pytest -q -k zero_non_test_scripts` | `tool.sh` reported by `zero_non_test_scripts` |

Read both the printed exit status and the diagnostic: a missing tool or invocation error can also exit nonzero (for example, `uv` exits `2`), so verify the failure matches the mistake. If it still passes, the check is broken; fix the check before going on.

## 5. Report

- Quote each command with its real exit code and counts. List what you did not run, and why.
- Show the failure from step 4.
- Never weaken a check to get a pass. If the change touches `tests/`, `policy/`, `rules/`, `.github/`, or `REVIEW.md`, say which check changed and why.
- This doesn't replace the review by another model family in `REVIEW.md`.
