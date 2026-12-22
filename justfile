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
      if [[ ! -L "$link" || ! "$link" -ef "$charter" ]]; then
        echo "$link is not a link to an existing $charter" >&2
        exit 1
      fi
    done
    model=$(yq -r .frontier_models.local_embedding_only UPSTREAM_MANIFEST.toml)
    endpoint=$(yq -r .frontier_models.local_embedding_endpoint UPSTREAM_MANIFEST.toml)
    if ! curl -q -fsS --noproxy '*' --max-time 5 "$endpoint/api/tags" | jq -e --arg model "$model" '
      .models | any(.name == $model) and (map(.digest) | unique | length) == 1
    ' >/dev/null; then
      echo "Ollama at $endpoint did not answer, lacks $model, or has another model" >&2
      exit 1
    fi
    # mac_broker_ports = 0 is a rule for the Mac only. Listeners on the WSL host belong to noesis (ADR-0010).
    # Do not use netstat here: on macOS 27 it exits 0 and prints nothing when started by just.
    ports_result="Listening ports were not checked because this is not a Mac."
    if [[ "$(uname -s)" == Darwin ]]; then
      ports=$(yq -r '.layers.L10_L11.forbidden_ports | join("|")' UPSTREAM_MANIFEST.toml)
      if [[ ! "$ports" =~ ^[0-9]+(\|[0-9]+)+$ ]] || ! listeners=$(lsof -nP -iTCP -sTCP:LISTEN); then
        echo "Cannot read the forbidden ports or list TCP listeners" >&2
        exit 1
      elif grep -E ":($ports) \(LISTEN\)" <<<"$listeners" >&2; then
        echo "A forbidden broker port has a listener on this Mac" >&2
        exit 1
      elif grep -E ":${endpoint##*:} \(LISTEN\)" <<<"$listeners" | grep -vE " (127\.0\.0\.1|\[::1\]):" >&2; then
        echo "Ollama's port has a listener outside loopback on this Mac" >&2
        exit 1
      fi
      ports_result="This user has no listener on a forbidden broker port and none outside loopback on Ollama's port."
    fi
    echo "Validated gateway and prek configs. Codex profile, Claude rule, default-folder charter link and Ollama model comparison passed. $ports_result" \
      "This does not prove security. Skipped hook execution, claude doctor, codex doctor, model and effort overrides, agent teams," \
      "other users' listeners, strict parsing and file races."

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

# Calls a real model through the running banked gateway. `env -i` starts promptfoo with only the variables
# listed here, so no provider key or proxy setting reaches it. DOTENV_PATH stops it from loading a local .env.
eval-banked:
    fnox exec --profile banked_api --only OMNIROUTE_MASTER_API_KEY -- bash -euo pipefail -c 'exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" OMNIROUTE_MASTER_API_KEY="$OMNIROUTE_MASTER_API_KEY" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share'

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
