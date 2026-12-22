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
    uv sync --locked --group dev --no-progress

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

# Installs the git hooks declared in .pre-commit-config.yaml.
install-hooks:
    #!/usr/bin/env bash
    set -euo pipefail
    prek install

# Copies the tracked Codex profiles into CODEX_HOME. Never edits config.toml, never deletes a file, and
# never writes through a symlink. All destinations are checked before the first one is replaced.
sync-codex-profiles:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob dotglob
    fail() { printf 'sync-codex-profiles: %s\n' "$1" >&2; exit 1; }
    codex_dir="${CODEX_HOME:-$HOME/.codex}"
    # A trailing slash would make the symlink test look at the link target.
    while [[ "$codex_dir" == ?*/ ]]; do codex_dir="${codex_dir%/}"; done
    [ ! -L "$codex_dir" ] || fail "the Codex directory is a symlink"
    mkdir -m 700 -p "$codex_dir"
    for name in adversarial deep fast standard; do
      dest="$codex_dir/$name.config.toml"
      [ ! -L "$dest" ] || fail "$name.config.toml is a symlink"
      [ ! -e "$dest" ] || [ -f "$dest" ] || fail "$name.config.toml is not a regular file"
    done
    tmp=""
    trap '[ -z "$tmp" ] || rm -f "$tmp"' EXIT
    for name in adversarial deep fast standard; do
      tmp="$(mktemp "$codex_dir/.$name.tmp.XXXXXX")"
      chmod 600 "$tmp"
      cp "configs/codex/$name.config.toml" "$tmp"
      mv -f "$tmp" "$codex_dir/$name.config.toml"
      tmp=""
    done
    echo "sync-codex-profiles: installed adversarial, deep, fast, and standard"
    for file in "$codex_dir"/*.config.toml; do
      case "${file##*/}" in
        adversarial.config.toml | deep.config.toml | fast.config.toml | standard.config.toml) ;;
        *) printf 'sync-codex-profiles: notice: unlisted profile left in place: %q (doctor-profiles rejects it)\n' "${file##*/}" >&2 ;;
      esac
    done

# The checked files and variables can hold secrets, so no parser output or value is ever printed: a failure
# shows one of the fixed messages below, at most with a variable name or a profile file name.
# Read-only check of the user-level Claude and Codex settings against this repository.
doctor-profiles:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob dotglob
    fail() { printf 'doctor-profiles: %s\n' "$1" >&2; exit 1; }
    for tool in jq yq cmp uv; do
      command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed"
    done
    uv run --no-sync python -c 'import tomllib' >/dev/null 2>&1 \
      || fail "the project Python does not run (run: just sync)"
    # lstat never follows a symlink, so one call rejects symlinks, non-files, and group or other access.
    require_private_file() {
      [ ! -L "$1" ] || fail "$2 is a symlink"
      [ -f "$1" ] || fail "$2 is missing or not a regular file${3:-}"
      uv run --no-sync python -c 'import os, stat, sys; m = os.lstat(sys.argv[1]).st_mode; raise SystemExit(0 if stat.S_ISREG(m) and m & 0o077 == 0 else 1)' \
        "$1" >/dev/null 2>&1 || fail "$2 must not be accessible by group or others (needs mode 600)"
    }

    # A session started from this shell inherits these variables.
    for var in ANTHROPIC_MODEL ANTHROPIC_SMALL_FAST_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL; do
      case "${!var-claude-opus-5-6}" in
        claude-opus-5-6 | claude-sonnet-5-6) ;;
        *) fail "inherited $var is outside the model allowlist" ;;
      esac
    done
    [ "${CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS-0}" = "0" ] \
      || fail "inherited CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS must be unset or 0"
    [ "${CLAUDE_CODE_EFFORT_LEVEL-high}" = "high" ] \
      || fail "inherited CLAUDE_CODE_EFFORT_LEVEL must be unset or high"

    claude_settings="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
    require_private_file "$claude_settings" "Claude settings.json"
    # Same duplicate-key detector as .github/workflows/ci.yml; plain jq silently keeps the last duplicate.
    no_dup_keys_jq='
      reduce inputs as $ev (
        { seen: {}, closed: {} };
        . as $st
        | if ($ev | length) == 2 then
            ($ev[0]) as $p
            | if any(range(1; ($p | length) + 1); ($p[0:.] | tojson) as $k | ($st.closed[$k] or $st.seen[$k]))
              then error("duplicate mapping key")
              else .seen[($p | tojson)] = true end
          elif ($ev | length) == 1 then
            .closed[($ev[0][:-1] | tojson)] = true
          else . end
      ) | true
    '
    jq -ne --stream "$no_dup_keys_jq" <"$claude_settings" >/dev/null 2>&1 \
      || fail "Claude settings are not valid JSON or contain a duplicate key"
    # jq also accepts NaN and numbers such as 01, so the Python standard-library parser must agree.
    strict_json_py='
    import json, sys

    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    def reject(constant):
        raise ValueError

    json.loads(sys.stdin.buffer.read().decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
    '
    uv run --no-sync python -c "$strict_json_py" <"$claude_settings" >/dev/null 2>&1 \
      || fail "Claude settings are not strict JSON"
    claude_check() {
      jq -ne --slurpfile live "$claude_settings" --slurpfile tmpl configs/claude/settings.template.json "
        def frontier: . == \"claude-opus-5-6\" or . == \"claude-sonnet-5-6\";
        def frontier_or_alias: frontier or . == \"opus\" or . == \"sonnet\";
        (\$live | length == 1) and (\$live[0] | type == \"object\" and ($2))
      " >/dev/null 2>&1 || fail "Claude settings failed validation: $1"
    }
    claude_check "root must be a single object" 'true'
    claude_check "secret deny rules are incomplete or malformed" '
      .permissions.deny as $deny
      | ($deny | type == "array" and length > 0 and all(.[]; type == "string" and length > 0))
        and (($tmpl[0].permissions.deny - $deny) | length == 0)'
    claude_check "Write() deny rules are forbidden" 'all(.permissions.deny[]; startswith("Write(") | not)'
    claude_check "the sandbox key is forbidden" 'has("sandbox") | not'
    claude_check "model routing is outside the allowlist or fast mode is on" '
      (.fastMode == false)
      and all(.model, .advisorModel; frontier)
      and all(.availableModels, .fallbackModel; type == "array" and length > 0 and all(.[]; frontier_or_alias))
      and (.env | type == "object")
      and (.env as $env
        | all("CLAUDE_CODE_SUBAGENT_MODEL", "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL";
            $env[.] | frontier)
          and all("ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL";
            . as $key | ($env | has($key) | not) or ($env[$key] | frontier)))'
    claude_check "experimental agent teams must stay disabled" '
      .env | (has("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS") | not) or .CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS == "0"'
    # Claude Code ignores a top-level effortLevel in user settings for these models (ADR-0003).
    claude_check "effective effort must be high in modelSettings" '
      (.env | (has("CLAUDE_CODE_EFFORT_LEVEL") | not) or .CLAUDE_CODE_EFFORT_LEVEL == "high")
      and (.modelSettings as $ms
        | ($ms | type == "object")
          and all("claude-opus-5-6", "claude-sonnet-5-6", .model, .advisorModel; $ms[.].effortLevel == "high")
          and all("opus", "sonnet"; . as $key | ($ms | has($key) | not) or $ms[$key].effortLevel == "high"))'

    codex_dir="${CODEX_HOME:-$HOME/.codex}"
    # A trailing slash would make the symlink test look at the link target.
    while [[ "$codex_dir" == ?*/ ]]; do codex_dir="${codex_dir%/}"; done
    [ ! -L "$codex_dir" ] || fail "the Codex directory is a symlink"
    require_private_file "$codex_dir/config.toml" "Codex config.toml"
    # tomllib rejects duplicate keys and invalid syntax that yq accepts.
    uv run --no-sync python -c "import sys, tomllib; tomllib.load(sys.stdin.buffer)" <"$codex_dir/config.toml" >/dev/null 2>&1 \
      || fail "Codex config.toml is not strict TOML"
    yq -p toml -o json '.' "$codex_dir/config.toml" 2>/dev/null | jq -e '
      .model == "gpt-6.3-astra"
      and .agents.default_subagent_model == "gpt-6.3-astra"
      and .model_reasoning_effort == "high"
      and .service_tier == "default"
      and .features.fast_mode == false
      and (has("profiles") | not)
    ' >/dev/null 2>&1 || fail "Codex config.toml failed validation"
    for name in adversarial deep fast standard; do
      profile="$codex_dir/$name.config.toml"
      require_private_file "$profile" "Codex profile $name.config.toml" " (run: just sync-codex-profiles)"
      cmp -s "configs/codex/$name.config.toml" "$profile" \
        || fail "Codex profile $name.config.toml differs from configs/codex (run: just sync-codex-profiles)"
    done
    for file in "$codex_dir"/*.config.toml; do
      case "${file##*/}" in
        adversarial.config.toml | deep.config.toml | fast.config.toml | standard.config.toml) ;;
        *) fail "unlisted Codex profile: $(printf '%q' "${file##*/}")" ;;
      esac
    done
    echo "doctor-profiles: Claude and Codex host profiles match the repository"

# Read-only host parity check: user profiles, gateway binary, git hook, and local models.
doctor:
    #!/usr/bin/env bash
    set -euo pipefail
    just doctor-profiles
    just gateway-validate
    # prek registers its hook in git config where git supports that, and as a shim file elsewhere.
    native_hook_active() {
      local enabled rc=0
      git config --get-all prek.managedhook 2>/dev/null | grep -qx pre-commit || return 1
      git config --get hook.prek-managed-pre-commit.event 2>/dev/null | grep -qx pre-commit || return 1
      git config --get hook.prek-managed-pre-commit.command 2>/dev/null | grep -q prek || return 1
      # --type=bool also reads "no", "off", and "0" as false. Exit status 1 means unset, which is enabled.
      enabled="$(git config --type=bool --get hook.prek-managed-pre-commit.enabled 2>/dev/null)" || rc=$?
      [ "$rc" -eq 1 ] || [ "$enabled" = "true" ]
    }
    shim_hook_active() {
      local hook_path
      hook_path="$(git rev-parse --git-path hooks/pre-commit)" || return 1
      [ -f "$hook_path" ] && [ ! -L "$hook_path" ] && [ -x "$hook_path" ] && grep -q prek "$hook_path"
    }
    if ! native_hook_active && ! shim_hook_active; then
      echo "doctor: prek pre-commit hook is not installed or not active (run: just install-hooks)" >&2
      exit 1
    fi
    # ADR-0002 allows local embeddings only. The ollama CLI is not used: it follows OLLAMA_HOST and can start
    # the macOS app. -q ignores .curlrc. Curl exit status 7 means that nothing listens on the port.
    rc=0
    tags="$(curl -q -fsS --noproxy "*" --max-time 3 http://127.0.0.1:11434/api/tags 2>/dev/null)" || rc=$?
    case "$rc" in
      0)
        jq -es 'length == 1 and (.[0] | (.models | type == "array") and (.models | length > 0)
          and all(.models[]; (.name | type == "string") and (.name | test("^embeddinggemma-2:740m(-mxfp8|-q8_0)?$"))))' \
          <<<"$tags" >/dev/null 2>&1 \
          || { echo "doctor: Ollama must serve only the embeddinggemma-2:740m embedding model (ADR-0002)" >&2; exit 1; }
        ;;
      7) echo "doctor: notice: Ollama is not running on 127.0.0.1:11434; local model check skipped" ;;
      *) echo "doctor: the Ollama model check failed (curl exit status $rc)" >&2; exit 1 ;;
    esac
    echo "doctor: all host parity checks passed"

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
