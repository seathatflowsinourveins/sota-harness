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

# Copies the tracked Codex profiles into CODEX_HOME. Never edits config.toml and never deletes a file.
sync-codex-profiles:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    codex_dir="${CODEX_HOME:-$HOME/.codex}"
    mkdir -m 700 -p "$codex_dir"
    for name in adversarial deep fast standard; do
      install -m 600 "configs/codex/$name.config.toml" "$codex_dir/$name.config.toml"
    done
    echo "sync-codex-profiles: installed adversarial, deep, fast, and standard"
    for file in "$codex_dir"/*.config.toml; do
      case "${file##*/}" in
        adversarial.config.toml | deep.config.toml | fast.config.toml | standard.config.toml) ;;
        *) printf 'sync-codex-profiles: notice: unlisted profile left in place: %q (doctor-profiles rejects it)\n' "${file##*/}" >&2 ;;
      esac
    done

# The checked files can hold secrets, so jq and yq output is never printed: a failure shows one of the
# fixed messages below, at most with a profile file name.
# Read-only check of the user-level Claude and Codex settings against this repository.
doctor-profiles:
    #!/usr/bin/env bash
    set -euo pipefail
    shopt -s nullglob
    fail() { printf 'doctor-profiles: %s\n' "$1" >&2; exit 1; }
    for tool in jq yq cmp; do
      command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed"
    done

    claude_settings="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json"
    [ -f "$claude_settings" ] || fail "Claude settings.json is missing or not a regular file"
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
      and all(.env | .CLAUDE_CODE_SUBAGENT_MODEL, .CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL, .ANTHROPIC_DEFAULT_HAIKU_MODEL; frontier)'
    claude_check "experimental agent teams must stay disabled" '
      .env | (has("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS") | not) or .CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS == "0"'
    claude_check "effective effort must be high" '
      (.modelSettings["claude-opus-5-6"] // {}) as $opus
      | (.effortLevel == "high" or $opus.effortLevel == "high")
        and (($opus | has("effortLevel") | not) or $opus.effortLevel == "high")'

    codex_dir="${CODEX_HOME:-$HOME/.codex}"
    [ -f "$codex_dir/config.toml" ] || fail "Codex config.toml is missing or not a regular file"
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
      [ -f "$profile" ] || fail "Codex profile $name.config.toml is missing (run: just sync-codex-profiles)"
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
    hook_path="$(git rev-parse --git-path hooks/pre-commit)"
    if ! (git config --get-all prek.managedhook 2>/dev/null | grep -qx pre-commit) && \
       ! { [ -f "$hook_path" ] && grep -q prek "$hook_path"; }; then
      echo "doctor: prek pre-commit hook not installed (run: just install-hooks)" >&2
      exit 1
    fi
    # ADR-0002 allows local embeddings only.
    if command -v ollama >/dev/null 2>&1 && ollama_out="$(ollama list 2>/dev/null)"; then
      awk 'NR > 1 && NF > 0 && index($1, "embeddinggemma-2:740m") != 1 {
        print "doctor: Ollama model not allowed by ADR-0002: " $1; bad = 1
      } END { exit bad }' <<<"$ollama_out" >&2
    else
      echo "doctor: notice: Ollama is not installed or not reachable; local model check skipped"
    fi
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
