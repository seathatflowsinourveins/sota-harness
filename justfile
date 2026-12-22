set shell := ["bash", "-euo", "pipefail", "-c"]

# Default: run every pure-upstream quality, policy, security, docs, and test gate.
check: lint policy security docs test

lint:
    uv run --no-sync ruff format --check tests
    uv run --no-sync ruff check tests
    uv run --no-sync ty check tests
    ast-grep scan --config sgconfig.yml
    actionlint

policy:
    opa test --fail-on-empty policy -v

security:
    MISE_LOCKFILE=1 mise lock --check --platform linux-x64,macos-arm64
    ZIZMOR_OFFLINE=true zizmor --offline --strict-collection --persona=pedantic .
    osv-scanner scan source --config .github/osv-scanner.toml --lockfile uv.lock
    gitleaks dir --redact --config .gitleaks.toml --no-banner --no-color .

docs:
    uv run --no-sync zensical build --clean --strict
    rm -rf site

test:
    uv run --no-sync pytest -n auto --dist worksteal -q

sync:
    uv sync --locked --all-groups --no-progress

sync-all:
    uv sync --locked --all-groups --no-progress

sbom:
    syft dir:. --exclude './.venv/**' -o cyclonedx-json=sota-harness-sbom.cdx.json

eval-promptfoo:
    env PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.yaml --no-write --no-cache --no-share

install-hooks:
    prek install

sync-codex-profiles:
    #!/usr/bin/env bash
    set -euo pipefail
    dir="${CODEX_HOME:-$HOME/.codex}"
    while [[ "$dir" == */ && "$dir" != / ]]; do dir="${dir%/}"; done
    files=(configs/codex/{fast,standard,deep,adversarial}.config.toml)
    if [[ -L "$dir" || -L "$dir/config.toml" ]]; then
      echo "Refusing a linked Codex directory or config.toml" >&2
      exit 1
    fi
    for file in "${files[@]}"; do
      dest="$dir/${file##*/}"
      if [[ -L "$dest" || ( -e "$dest" && ! -f "$dest" ) || "$dest" -ef "$dir/config.toml" ]]; then
        echo "Unsafe profile destination for ${file##*/}" >&2
        exit 1
      fi
    done
    mkdir -p -- "$dir"
    install -m 0600 -- "${files[@]}" "$dir/"

doctor: gateway-validate prek-validate
    #!/usr/bin/env bash
    set -euo pipefail
    source_name=${CODEX_HOME:+CODEX_HOME}
    for file in configs/codex/{fast,standard,deep,adversarial}.config.toml; do
      dest="${CODEX_HOME:-$HOME/.codex}/${file##*/}"
      if [[ -L "$dest" ]]; then reason="a link"
      elif [[ ! -f "$dest" ]]; then reason="missing or not a regular file"
      elif cmp -s "$file" "$dest"; then continue
      else reason="different or unreadable"
      fi
      echo "${source_name:-default} $dest is $reason" >&2
      echo "Orca sessions have their own Codex folder. Run from an ordinary shell or set CODEX_HOME." >&2
      exit 1
    done
    source_name=${CLAUDE_CONFIG_DIR:+CLAUDE_CONFIG_DIR}
    settings="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
    if [[ -L "$settings" ]]; then reason="a link"
    elif [[ ! -f "$settings" ]]; then reason="missing or not a regular file"
    elif ! command -v jq >/dev/null; then reason="jq is missing"
    elif ! reason=$(jq -ser --slurpfile template configs/claude/settings.template.json '
      if length != 1 then "multiple or missing settings objects"
      elif .[0] | has("sandbox") then "sandbox key present"
      elif ($template[0].permissions.deny - .[0].permissions.deny) != [] then "missing required deny"
      elif .[0].permissions | any((.deny[], (.allow // [])[], (.ask // [])[]); startswith("Write("))
      then "Write rule present" else "" end
    ' "$settings" 2>/dev/null); then reason="bad or unreadable settings"
    fi
    if [[ -n "$reason" ]]; then echo "${source_name:-default} $settings — $reason" >&2; exit 1; fi
    echo "Validated gateway and prek configs. Codex profile and Claude rule comparison passed. This does not prove security." \
      "Skipped hook execution, claude doctor, codex doctor, model and effort overrides, agent teams, Ollama, strict parsing and file races."

prek-validate:
    prek validate-config .pre-commit-config.yaml

# Refuses to run an agentgateway binary whose SHA-256 is not the one pinned in UPSTREAM_MANIFEST.toml.
# Validates temporary copies with placeholder keys, so the tracked configs are never written to.
gateway-validate:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) platform=darwin_arm64 ;;
      Linux-x86_64) platform=linux_amd64 ;;
      *) echo "No agentgateway SHA-256 is pinned for $(uname -sm)" >&2; exit 1 ;;
    esac
    bin="$(command -v agentgateway)" || { echo "agentgateway is not installed" >&2; exit 1; }
    want="$(yq -r ".layers.L5.agentgateway_sha256.$platform" UPSTREAM_MANIFEST.toml)"
    if command -v sha256sum >/dev/null; then got="$(sha256sum <"$bin")"; else got="$(shasum -a 256 <"$bin")"; fi
    got="${got%% *}"
    if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "$got" != "$want" ]]; then
      echo "agentgateway SHA-256 mismatch for $platform: expected $want, got $got ($bin)" >&2
      exit 1
    fi
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp configs/gateway/agentgateway.yaml configs/gateway/agentgateway.banked.yaml "$tmp/"
    "$bin" --validate-only -f "$tmp/agentgateway.yaml"
    OMNIROUTE_MASTER_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$tmp/agentgateway.banked.yaml"

# Calls a real model through the running banked gateway. Resolves non-shim executables before
# env -i and runs fnox directly so no credential ever enters process argv. DOTENV_PATH blocks .env.
eval-banked:
    #!/usr/bin/env bash
    set -euo pipefail
    mise_bin="$(command -v mise || true)"
    resolve_real() {
      local name="$1" p
      p="$(command -v "$name")" || { echo "$name is not installed" >&2; exit 1; }
      if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then p="$(mise which "$name")"; fi
      if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then echo "refusing mise shim for $name: $p" >&2; exit 1; fi
      printf '%s\n' "$p"
    }
    fnox_bin="$(resolve_real fnox)"
    promptfoo_bin="$(resolve_real promptfoo)"
    node_bin="$(resolve_real node)"
    env_args=(
      "PATH=$(dirname "$node_bin"):/usr/local/bin:/usr/bin:/bin"
      "HOME=$HOME"
      "TMPDIR=${TMPDIR:-/tmp}"
      "DOTENV_PATH=/dev/null"
      "NO_PROXY=127.0.0.1"
      "no_proxy=127.0.0.1"
      "PROMPTFOO_DISABLE_TELEMETRY=true"
    )
    if [[ -n "${FNOX_CONFIG_DIR:-}" ]]; then
      env_args+=("FNOX_CONFIG_DIR=$FNOX_CONFIG_DIR")
    fi
    exec env -i "${env_args[@]}" \
      "$fnox_bin" --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- \
      "$promptfoo_bin" eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share

# Calls a single Frontier Triad route through the running banked gateway via locked .venv/bin/inspect.
# Verifies executable identity against mise (-ef) before env -i, exports OPENAI_API_KEY via shell
# builtin (never argv), stops find_dotenv(usecwd=True) with an empty 0400 .env, and checks jq -se.
eval-inspect:
    #!/usr/bin/env bash
    set -euo pipefail
    repo="$PWD"
    inspect_bin="$repo/.venv/bin/inspect"
    [[ -x "$inspect_bin" ]] || { echo "missing locked $inspect_bin; run just sync" >&2; exit 1; }
    mise_bin="$(command -v mise || true)"
    resolve_real() {
      local name="$1" p
      p="$(command -v "$name")" || { echo "$name is not installed" >&2; exit 1; }
      if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then p="$(mise which "$name")"; fi
      if [[ -n "$mise_bin" && "$p" -ef "$mise_bin" ]]; then echo "refusing mise shim for $name: $p" >&2; exit 1; fi
      printf '%s\n' "$p"
    }
    fnox_bin="$(resolve_real fnox)"
    jq_bin="$(resolve_real jq)"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "$tmp/logs"
    install -m 400 /dev/null "$tmp/.env"
    env_args=(
      "PATH=/usr/local/bin:/usr/bin:/bin"
      "HOME=$HOME"
      "TMPDIR=${TMPDIR:-/tmp}"
      "NO_PROXY=127.0.0.1"
      "no_proxy=127.0.0.1"
      "INSPECT_LOG_DIR=$tmp/logs"
    )
    if [[ -n "${FNOX_CONFIG_DIR:-}" ]]; then
      env_args+=("FNOX_CONFIG_DIR=$FNOX_CONFIG_DIR")
    fi
    env -i "${env_args[@]}" \
      "$fnox_bin" --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- \
      bash -euo pipefail -c '
        export OPENAI_API_KEY="$OMNIROUTE_MASTER_API_KEY"
        unset OMNIROUTE_MASTER_API_KEY
        export OPENAI_BASE_URL=http://127.0.0.1:20128/v1
        cd "$1"
        exec "$3" eval "$2/tests/eval_inspect_banked.py" --model openai/gemini/gemini-4-hydrogen --log-format json --display plain
      ' _ "$tmp" "$repo" "$inspect_bin"
    shopt -s nullglob
    logs=("$tmp/logs"/*.json)
    [[ "${#logs[@]}" -eq 1 ]] || { echo "expected exactly 1 inspect json log, got ${#logs[@]}" >&2; exit 1; }
    "$jq_bin" -se 'length == 1 and .[0].status == "success" and (.[0].results.scores[0].metrics.accuracy.value == 1.0)' "${logs[0]}" >/dev/null

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
