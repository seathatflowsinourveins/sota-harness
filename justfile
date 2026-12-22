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
    charter="$HOME/.agents/CHARTER.md"
    for link in "$HOME"/{.claude/CLAUDE,.codex/AGENTS,.gemini/GEMINI}.md; do
      if [[ ! -L "$link" || ! -f "$link" || ! "$link" -ef "$charter" ]]; then
        echo "$link is not a link to an existing file $charter" >&2
        exit 1
      fi
    done
    pins=$(yq -o=json .frontier_models UPSTREAM_MANIFEST.toml)
    # The address is fixed here so that no edit of the manifest can send this request anywhere else.
    if ! curl -q -fsS --noproxy '*' --max-time 5 http://127.0.0.1:11434/api/tags | jq -se --argjson pins "$pins" '
      length == 1 and (.[0].models | type == "array"
        and any(.[]; .name == $pins.local_embedding_only)
        and all(.[]; .digest | IN($pins.local_embedding_digests[])))
      ' >/dev/null
    then
      echo "Ollama on 127.0.0.1:11434 did not answer, lacks the pinned embedding model, or has a model with another digest" >&2
      exit 1
    fi
    echo "Validated gateway and prek configs. Codex profile, Claude rule, default-folder charter link and Ollama model comparison passed." \
      "This does not prove security. Skipped hook execution, claude doctor, codex doctor, model and effort overrides, agent teams," \
      "listening ports, strict parsing and file races."

prek-validate:
    prek validate-config .pre-commit-config.yaml

# True only if every client key of the banked gateway has a name, allowedModels of exactly one provider,
# and one Tokens budget per 24h that blocks. A key without one of these would have no hard stop.
gateway_limits := '''
  (.llm.policies.apiKey.keys | length) as $all
  | [.llm.policies.apiKey.keys[]
      | select(.metadata.name | tag == "!!str") | select(.metadata.name | length > 0)
      | select(.allowedModels | tag == "!!seq")
      | select([.allowedModels[] | sub("/.*", "")] | unique | length == 1)
      | select([.allowedModels[] | select(test("^[a-z]+/[^*]*[*]?$") | not)] | length == 0)
      | select(.budgets | tag == "!!seq") | select(.budgets | length == 1)
      | select(.budgets[0].limit.unit == "Tokens")
      | select(.budgets[0].limit.amount | tag == "!!int") | select(.budgets[0].limit.amount > 0)
      | select(.budgets[0].window.rolling == "24h")
      | select(.budgets[0].onBudgetExceeded == "Block")
    ] | length | select(. > 0) | . == $all
'''

# Refuses to run an agentgateway binary whose SHA-256 is not the one pinned in UPSTREAM_MANIFEST.toml.
# Validates temporary copies with placeholder keys, so the tracked configs are never written to.
# Refuses a banked config with a client key that `gateway_limits` does not accept.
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
    if ! yq -e '{{gateway_limits}}' configs/gateway/agentgateway.banked.yaml >/dev/null; then
      echo "A client key has no hard stop: each needs a name, allowedModels of one provider, and one Tokens budget per 24h with Block" >&2
      exit 1
    fi
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp configs/gateway/agentgateway.yaml configs/gateway/agentgateway.banked.yaml "$tmp/"
    "$bin" --validate-only -f "$tmp/agentgateway.yaml"
    STATE_DIRECTORY="$tmp" \
      GATEWAY_OPENAI_API_KEY=placeholder-1 GATEWAY_ANTHROPIC_API_KEY=placeholder-2 GATEWAY_GEMINI_API_KEY=placeholder-3 \
      OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$tmp/agentgateway.banked.yaml"

# Checks the staged runtime copies used by configs/systemd/sota-agentgateway.service. The binary runs only
# after its type, mode, and SHA-256 pass, and then sees placeholder keys instead of the caller's environment.
[positional-arguments]
gateway-validate-runtime bin config yq_bin="yq":
    #!/usr/bin/env bash
    set -euo pipefail
    bin="$1"
    config="$2"
    yq_bin="${3:-yq}"
    fail() { echo "gateway-validate-runtime: $*" >&2; exit 1; }
    mode_of() {
      case "$(uname -s)" in
        Linux) stat -c '%a' -- "$1" ;;
        Darwin) mode="$(stat -f '%Mp%Lp' -- "$1")"; printf '%s\n' "${mode#0}" ;;
        *) echo "No stat format is known for $(uname -s)" >&2; return 1 ;;
      esac
    }
    # `env` below would look up a bare name in PATH and run a file that was never checked.
    [[ "$bin" == /* ]] || fail "binary path must be absolute: $bin"
    [[ ! -L "$bin" && -f "$bin" ]] || fail "binary is a link, missing, or not a regular file: $bin"
    mode="$(mode_of "$bin")"
    [[ "$mode" == "500" ]] || fail "binary mode must be 500, got $mode: $bin"
    [[ ! -L "$config" && -f "$config" ]] || fail "config is a link, missing, or not a regular file: $config"
    mode="$(mode_of "$config")"
    [[ "$mode" == "400" ]] || fail "config mode must be 400, got $mode: $config"
    cmp -s -- "$config" configs/gateway/agentgateway.banked.yaml || fail "config differs from the tracked banked config: $config"
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) platform=darwin_arm64 ;;
      Linux-x86_64) platform=linux_amd64 ;;
      *) fail "no agentgateway SHA-256 is pinned for $(uname -sm)" ;;
    esac
    yq_path="$(command -v "$yq_bin")" || fail "yq is not installed: $yq_bin"
    want="$("$yq_path" -r ".layers.L5.agentgateway_sha256.$platform" UPSTREAM_MANIFEST.toml)"
    if command -v sha256sum >/dev/null; then got="$(sha256sum <"$bin")"; else got="$(shasum -a 256 <"$bin")"; fi
    got="${got%% *}"
    [[ "$want" =~ ^[0-9a-f]{64}$ && "$got" == "$want" ]] || fail "agentgateway SHA-256 mismatch for $platform: expected $want, got $got ($bin)"
    "$yq_path" -e '{{gateway_limits}}' "$config" >/dev/null \
      || fail "a client key has no hard stop: each needs a name, allowedModels of one provider, and one Tokens budget per 24h with Block"
    # --validate-only never opens the database, so this path is not created.
    exec env -i PATH=/usr/local/bin:/usr/bin:/bin STATE_DIRECTORY=/nonexistent \
      GATEWAY_OPENAI_API_KEY=placeholder-1 GATEWAY_ANTHROPIC_API_KEY=placeholder-2 GATEWAY_GEMINI_API_KEY=placeholder-3 \
      OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$config"

# Calls one real model, named on the command line, through the running banked gateway, for example
# `just eval-banked gemini/gemini-4-hydrogen`. Only that provider's client key is resolved. `env -i` starts
# promptfoo with only the variables listed here, so no provider key or proxy setting reaches it.
# DOTENV_PATH stops it from loading a local .env.
[positional-arguments]
[arg("model", pattern="(openai|anthropic|gemini)/[a-z0-9.-]+")]
eval-banked model:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$1" in
      openai/*) key=GATEWAY_OPENAI_API_KEY ;;
      anthropic/*) key=GATEWAY_ANTHROPIC_API_KEY ;;
      gemini/*) key=GATEWAY_GEMINI_API_KEY ;;
      *) echo "eval-banked: unknown provider in $1" >&2; exit 1 ;;
    esac
    exec fnox exec --profile banked_api --only "$key" -- bash -euo pipefail -c 'exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" BANKED_EVAL_MODEL="$1" BANKED_EVAL_CLIENT_KEY="${!2}" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share' eval-banked "$1" "$key"

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
