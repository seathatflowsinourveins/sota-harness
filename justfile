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

# Shell function that prints the SHA-256 of a file. Linux has sha256sum, macOS has shasum.
sha256 := 'sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi <"$1" | cut -d" " -f1; }'

# Refuses to run an agentgateway binary whose SHA-256 is not the one pinned in UPSTREAM_MANIFEST.toml.
# Validates temporary copies with placeholder keys, so the tracked configs are never written to.
# Refuses a banked config whose SHA-256 is not the pinned one, so every change to it needs a reviewed pin.
gateway-validate:
    #!/usr/bin/env bash
    set -euo pipefail
    {{sha256}}
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) platform=darwin_arm64 ;;
      Linux-x86_64) platform=linux_amd64 ;;
      *) echo "No agentgateway SHA-256 is pinned for $(uname -sm)" >&2; exit 1 ;;
    esac
    bin="$(command -v agentgateway)" || { echo "agentgateway is not installed" >&2; exit 1; }
    want="$(yq -r ".layers.L5.agentgateway_sha256.$platform" UPSTREAM_MANIFEST.toml)"
    got="$(sha256 "$bin")"
    if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "$got" != "$want" ]]; then
      echo "agentgateway SHA-256 mismatch for $platform: expected $want, got $got ($bin)" >&2
      exit 1
    fi
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp configs/gateway/agentgateway.yaml configs/gateway/agentgateway.banked.yaml "$tmp/"
    want="$(yq -r .layers.L5.gateway_banked_config_sha256 UPSTREAM_MANIFEST.toml)"
    got="$(sha256 "$tmp/agentgateway.banked.yaml")"
    if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "$got" != "$want" ]]; then
      echo "agentgateway.banked.yaml SHA-256 mismatch: expected $want, got $got" >&2
      exit 1
    fi
    "$bin" --validate-only -f "$tmp/agentgateway.yaml"
    STATE_DIRECTORY="$tmp" \
      GATEWAY_OPENAI_API_KEY=placeholder-1 GATEWAY_ANTHROPIC_API_KEY=placeholder-2 GATEWAY_GEMINI_API_KEY=placeholder-3 \
      OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$tmp/agentgateway.banked.yaml"

# Checks the staged runtime copies used by configs/systemd/sota-agentgateway.service. The binary runs only after
# every check passed, and then sees placeholder keys instead of the caller's environment. This recipe sees neither
# the real keys nor the count file: `gateway-budgets check` does.
[positional-arguments]
gateway-validate-runtime bin config yq_bin="yq":
    #!/usr/bin/env bash
    set -euo pipefail
    {{sha256}}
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
    got="$(sha256 "$bin")"
    [[ "$want" =~ ^[0-9a-f]{64}$ && "$got" == "$want" ]] || fail "agentgateway SHA-256 mismatch for $platform: expected $want, got $got ($bin)"
    want="$("$yq_path" -r .layers.L5.gateway_banked_config_sha256 UPSTREAM_MANIFEST.toml)"
    got="$(sha256 "$config")"
    [[ "$want" =~ ^[0-9a-f]{64}$ && "$got" == "$want" ]] || fail "config SHA-256 mismatch: expected $want, got $got ($config)"
    # --validate-only never opens the database, so this path is not created.
    exec env -i PATH=/usr/local/bin:/usr/bin:/bin STATE_DIRECTORY=/nonexistent \
      GATEWAY_OPENAI_API_KEY=placeholder-1 GATEWAY_ANTHROPIC_API_KEY=placeholder-2 GATEWAY_GEMINI_API_KEY=placeholder-3 \
      OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$config"

# Checks the real keys and the count file. It needs all six key variables, so `fnox exec` starts it (ADR-0005).
# `issue` creates the file once per host and records in it which budgets were issued: one row per client key that
# isn't empty, with the gateway's own budget id, which holds the key's SHA-256. `check` is the unit's last step
# before the gateway starts. It refuses equal keys and every file that lacks the row of one of these client keys,
# such as the file of a host with other keys. It can't tell an older copy of the right file from the current one,
# and the gateway creates a new file at zero if this one disappears after the check.
# Messages name variables, never values, and no program that the recipe starts gets a key.
[positional-arguments]
[arg("action", pattern='check|issue')]
gateway-budgets action database:
    #!/usr/bin/env bash
    # An inherited SHELLOPTS=xtrace would print the keys.
    set +x
    set -euo pipefail
    export LC_ALL=C
    {{sha256}}
    action="$1"
    database="$2"
    fail() { echo "gateway-budgets: $*" >&2; exit 1; }
    clients=(GATEWAY_OPENAI_API_KEY GATEWAY_ANTHROPIC_API_KEY GATEWAY_GEMINI_API_KEY)
    budgets=(openai-daily-tokens anthropic-daily-tokens gemini-daily-tokens)
    names=("${clients[@]}" OPENAI_API_KEY ANTHROPIC_API_KEY GEMINI_API_KEY)
    # The values stay in this shell from here on.
    export -n "${names[@]}"
    for name in "${names[@]}"; do
      [[ -n "${!name+set}" ]] || fail "$name is not set"
      # The gateway puts each key into a quoted YAML string, where "\x61" becomes "a". Without such characters,
      # keys that differ here also differ there.
      [[ "${!name}" =~ ^[-A-Za-z0-9._~+/=]*$ ]] || fail "$name may contain only letters, digits, and - . _ ~ + / ="
    done
    ids=()
    for i in "${!clients[@]}"; do
      client="${clients[i]}"
      [[ -n "${!client}" ]] || continue
      for name in "${names[@]}"; do
        [[ "$name" == "$client" || "${!name}" != "${!client}" ]] || fail "$client and $name have the same value"
      done
      hash="$(printf '%s' "${!client}" | sha256 /dev/stdin)"
      [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || fail "could not hash $client"
      ids+=("api-key:64:$hash:${#budgets[i]}:${budgets[i]}")
    done
    (( ${#ids[@]} > 0 )) || fail "every client key is empty"
    # The gateway puts this path into a quoted YAML string and a URL, where characters such as % ? \ and " would
    # change it. It would then open another file than the one checked here.
    [[ "$database" =~ ^/[-A-Za-z0-9/._+@:=,\ ]*$ ]] || fail "count file path must be absolute and may contain only letters, digits, spaces, and / . _ + @ : = , -: $database"
    command -v sqlite3 >/dev/null || fail "sqlite3 is not installed"
    # The SQL goes in on stdin. With -init, sqlite3 doesn't run the caller's ~/.sqliterc.
    run_sql() { printf '%s\n' "$2" | sqlite3 -init /dev/null -batch -bail "$1"; }
    # mode=rw never creates a file. -readonly can't open a count file whose -wal an earlier check has folded in.
    query() { run_sql "file:$database?mode=rw" "PRAGMA query_only = 1; $1"; }
    # The first table is agentgateway 1.8.1's own (src/http/budget/sqlite_schema.sql). At each start it deletes the
    # rows whose window is over, so only the second table, which it never touches, can say whose file this is.
    schema="CREATE TABLE budget_usage (
        budget_id TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        window_end INTEGER NOT NULL,
        unit TEXT NOT NULL,
        used_amount INTEGER NOT NULL DEFAULT 0 CHECK (used_amount >= 0),
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE issued_budget (budget_id TEXT PRIMARY KEY);"
    # "SHGB", see https://www.sqlite.org/pragma.html#pragma_application_id
    application_id=1397245762
    if [[ "$action" == issue ]]; then
      # A left-over -wal can hold the newest usage of a lost count file.
      for file in "$database" "$database"-{journal,shm,wal}; do
        [[ ! -e "$file" && ! -L "$file" ]] || fail "refusing to touch an existing file: $file"
      done
      new="$(mktemp "$database.XXXXXX")"
      trap 'rm -f -- "$new"' EXIT
      printf -v rows "('%s')," "${ids[@]}"
      run_sql "$new" "BEGIN; PRAGMA application_id = $application_id; $schema INSERT INTO issued_budget VALUES ${rows%,}; COMMIT;"
      # Unlike mv, ln never replaces a file, and the count file appears only when it is complete.
      ln -- "$new" "$database"
    fi
    [[ ! -L "$database" && -f "$database" ]] || fail "count file is a link, missing, or not a regular file: $database"
    found="$(query "PRAGMA application_id; SELECT sql || ';' FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid;")" \
      || fail "count file can't be read as an SQLite database: $database"
    [[ "$found" == "$application_id"$'\n'"$schema" ]] || fail "count file was not created by gateway-budgets issue: $database"
    for id in "${ids[@]}"; do
      found="$(query "SELECT count(*) FROM issued_budget WHERE budget_id = '$id';")"
      [[ "$found" == 1 ]] || fail "count file has no issued budget ${id##*:} for this host's client key: $database"
    done

# Calls one real model, named on the command line, through the running banked gateway, for example
# `just eval-banked gemini/gemini-4-hydrogen`. `env -i` passes only the variables listed here, so no provider
# key or proxy setting gets through. fnox then adds only that provider's client key and starts promptfoo.
# The recipe puts no shell and no `env` assignment behind fnox, so the key's value stands in no process
# argument and no trace prints it.
# The pattern accepts only the models that the gateway routes. BANKED_EVAL_KEY_NAME is the name of the key's
# variable. DOTENV_PATH stops promptfoo from loading a local .env.
[positional-arguments]
[arg("model", pattern='anthropic/claude-opus-5-6|anthropic/claude-sonnet-5-6|gemini/gemini-4-carbon|gemini/gemini-4-hydrogen|gemini/gemini-4-neon|openai/gpt-6\.3-astra')]
eval-banked model:
    #!/usr/bin/env bash
    set -euo pipefail
    case "$1" in
      openai/*) key=GATEWAY_OPENAI_API_KEY ;;
      anthropic/*) key=GATEWAY_ANTHROPIC_API_KEY ;;
      gemini/*) key=GATEWAY_GEMINI_API_KEY ;;
    esac
    exec env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" BANKED_EVAL_MODEL="$1" BANKED_EVAL_KEY_NAME="$key" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true fnox --no-defaults --profile banked_api exec --only "$key" -- promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
