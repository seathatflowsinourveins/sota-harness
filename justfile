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

# Validates a pre-staged mode 400 runtime config using the exact SHA-256-pinned gateway binary under env -i.
[positional-arguments]
gateway-validate-runtime bin config:
    #!/usr/bin/env bash
    set -euo pipefail
    bin="$1"
    config="$2"
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) platform=darwin_arm64 ;;
      Linux-x86_64) platform=linux_amd64 ;;
      *) echo "No agentgateway SHA-256 is pinned for $(uname -sm)" >&2; exit 1 ;;
    esac
    [[ -x "$bin" ]] || { echo "agentgateway binary not executable: $bin" >&2; exit 1; }
    [[ -f "$config" ]] || { echo "gateway config not found: $config" >&2; exit 1; }
    if stat -c '%a' "$config" >/dev/null 2>&1; then mode="$(stat -c '%a' "$config")"; else mode="$(stat -f '%Lp' "$config")"; fi
    [[ "$mode" == "400" ]] || { echo "gateway runtime config must be mode 400, got $mode: $config" >&2; exit 1; }
    want="$(yq -r ".layers.L5.agentgateway_sha256.$platform" UPSTREAM_MANIFEST.toml)"
    if command -v sha256sum >/dev/null; then got="$(sha256sum <"$bin")"; else got="$(shasum -a 256 <"$bin")"; fi
    got="${got%% *}"
    if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "$got" != "$want" ]]; then
      echo "agentgateway SHA-256 mismatch for $platform: expected $want, got $got ($bin)" >&2
      exit 1
    fi
    env -i PATH="$PATH" \
      OMNIROUTE_MASTER_API_KEY=placeholder OPENAI_API_KEY=placeholder \
      ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$config"

# Calls a real model through the running banked gateway. `env -i` starts promptfoo with only the variables
# listed here, so no provider key or proxy setting reaches it. DOTENV_PATH stops it from loading a local .env.
eval-banked:
    fnox exec --profile banked_api --only OMNIROUTE_MASTER_API_KEY -- bash -euo pipefail -c 'exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" OMNIROUTE_MASTER_API_KEY="$OMNIROUTE_MASTER_API_KEY" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share'

# Calls a single Frontier Triad route through the running banked gateway via Inspect AI.
# Clears the environment before fnox runs, exports OPENAI_API_KEY via shell builtin (never argv),
# and places an empty 0400 .env in a fresh temp cwd so Inspect's find_dotenv(usecwd=True) stops there.
eval-inspect:
    #!/usr/bin/env bash
    set -euo pipefail
    repo="$PWD"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    install -m 400 /dev/null "$tmp/.env"
    env_args=(
      "PATH=$PATH"
      "HOME=$HOME"
      "TMPDIR=${TMPDIR:-/tmp}"
      "NO_PROXY=127.0.0.1"
      "no_proxy=127.0.0.1"
      "INSPECT_LOG_DIR=${TMPDIR:-/tmp}/inspect-logs"
    )
    if [[ -n "${FNOX_CONFIG_DIR:-}" ]]; then
      env_args+=("FNOX_CONFIG_DIR=$FNOX_CONFIG_DIR")
    fi
    env -i "${env_args[@]}" \
      fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- \
      bash -euo pipefail -c '
        export OPENAI_API_KEY="$OMNIROUTE_MASTER_API_KEY"
        unset OMNIROUTE_MASTER_API_KEY
        export OPENAI_BASE_URL=http://127.0.0.1:20128/v1
        cd "$1"
        exec uv --project "$2" run --no-sync inspect eval "$2/tests/eval_inspect_banked.py" --model openai/gemini/gemini-4-hydrogen --display plain
      ' _ "$tmp" "$repo"

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
