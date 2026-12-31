set shell := ["bash", "-euo", "pipefail", "-c"]

# Default: run the local lint, policy, security, docs, and contract tests, which include the OPA policy on the live
# repository. CI repeats that evaluation with yq, jq, and syft, starts the observability stack, looks for dead links in
# the built docs, and also runs Trivy, the full-history gitleaks scan, prek config validation, and the SBOM.
check: lint policy security docs test

lint:
    uv run --no-sync ruff format --check tests
    uv run --no-sync ruff check tests
    uv run --no-sync ty check tests
    ast-grep scan --config sgconfig.yml
    ast-grep test --config sgconfig.yml --skip-snapshot-tests
    actionlint

# Tests the policies, then checks the dependencies in pyproject.toml and every package in uv.lock against the banned
# packages. The macOS CI job runs the same lines.
policy:
    #!/usr/bin/env bash
    set -euo pipefail
    opa test --fail-on-empty policy -v
    PYPROJECT_DEPS="$(yq -o=json pyproject.toml | jq -ec '[(.project.dependencies // [])[], ((.project["optional-dependencies"] // {}) | to_entries[].value[]), (.["build-system"].requires // [])[], ((.["dependency-groups"] // {}) | to_entries[].value[] | select(type == "string"))] | map(gsub("^\\s+|\\s+$"; "") | gsub("[\\s\\[(<>=!~;@].*$"; "")) | unique')"
    # Syft exits 0 without artifacts on a malformed lockfile, so jq refuses that.
    LOCK_DEPS="$(SYFT_CHECK_FOR_APP_UPDATE=false syft file:uv.lock -o json -q | jq -ec 'if (type == "object") and (.artifacts | type == "array" and length > 0) then [.artifacts[] | if (type == "object") and (.type | type == "string" and length > 0 and . == gsub("^\\s+|\\s+$"; "")) and (.name | type == "string" and length > 0 and . == gsub("^\\s+|\\s+$"; "")) then select(.type == "python") | .name else error("invalid artifact record in uv.lock SBOM") end] | if length > 0 then unique else error("syft extracted zero python artifacts from uv.lock") end else error("syft produced empty or invalid uv.lock SBOM") end')"
    DEPS="$(jq -nc --argjson pyproject "$PYPROJECT_DEPS" --argjson lock "$LOCK_DEPS" '($pyproject + $lock) | unique')"
    # Only `dependencies` holds live values here. The other 5 fields are a valid baseline, because
    # test_opa_live_policy_allows_repo and the Linux CI job evaluate them on the repository.
    VERDICT="$(jq -nc --argjson dependencies "$DEPS" '{non_test_script_files: [], dependencies: $dependencies, bind_hosts: ["127.0.0.1"], bound_ports: [20128], adr_count: 10, active_models: ["claude-opus-5-6"]}' | opa eval --format raw --strict-builtin-errors -d policy/sota_harness.rego -I 'data.sota.harness')"
    if ! jq -en --argjson verdict "$VERDICT" '$verdict.allow == true and $verdict.deny == []' >/dev/null; then
      jq -n --argjson verdict "$VERDICT" '$verdict.deny' >&2
      exit 1
    fi

# The first line refuses a package from a file, a Git repository, or a direct address, because the 7-day limit doesn't
# apply to those. `--refresh` then compares every file in uv.lock with PyPI and with the limit as of now. Without it,
# `uv` accepts a release that is too new, another hash, or another download host (ADR-0001).
security:
    yq -p=toml -o=json uv.lock | jq -e 'all(.package[].source; . == {registry: "https://pypi.org/simple"} or . == {virtual: "."})'
    uv lock --check --refresh --no-build
    MISE_LOCKFILE=1 mise lock --check --platform linux-x64,macos-arm64
    ZIZMOR_OFFLINE=true zizmor --offline --strict-collection --persona=pedantic .
    osv-scanner scan source --config .github/osv-scanner.toml --lockfile uv.lock
    gitleaks dir --redact --ignore-gitleaks-allow --config .gitleaks.toml --no-banner --no-color .

# Read-only upstream repository advisory check for 6 pinned upstreams: those where OSV lags GitHub advisories
# (ADR-0004, ADR-0005, ADR-0007, ADR-0008) and those outside `uv.lock` (ADR-0001, ADR-0005). It compares no versions.
# Intentionally excluded from `just check` so CI stays deterministic without extra token scopes.
advisory-check:
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/pydantic/httpx2/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"pydantic/httpx2", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"pydantic/httpx2", total: ($all | length), latest: $all[0:5]}'
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/pydantic/pydantic-ai/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"pydantic/pydantic-ai", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"pydantic/pydantic-ai", total: ($all | length), latest: $all[0:5]}'
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/agentgateway/agentgateway/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"agentgateway/agentgateway", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"agentgateway/agentgateway", total: ($all | length), latest: $all[0:5]}'
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/UKGovernmentBEIS/inspect_ai/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"UKGovernmentBEIS/inspect_ai", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"UKGovernmentBEIS/inspect_ai", total: ($all | length), latest: $all[0:5]}'
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/urllib3/urllib3/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"urllib3/urllib3", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"urllib3/urllib3", total: ($all | length), latest: $all[0:5]}'
    raw="$(gh api --hostname github.com --paginate --slurp 'repos/jdx/mise/security-advisories?per_page=100')" && printf '%s' "$raw" | jq '((add // []) | map({repo:"jdx/mise", ghsa_id, severity, state, published_at, summary}) | sort_by(.published_at) | reverse) as $all | {repo:"jdx/mise", total: ($all | length), latest: $all[0:5]}'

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
    SYFT_CHECK_FOR_APP_UPDATE=false syft dir:. --exclude './.venv/**' -o cyclonedx-json=sota-harness-sbom.cdx.json

eval-promptfoo:
    env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.yaml --no-write --no-cache --no-share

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
    exec env -i PATH=/usr/local/bin:/usr/bin:/bin \
      OMNIROUTE_MASTER_API_KEY=placeholder OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder \
      "$bin" --validate-only -f "$config"

# Refuses a missing or blank gateway key, because `agentgateway --validate-only` accepts a blank one. Reads the keys
# with the same fnox command as configs/systemd/sota-agentgateway.service and prints only the name of a bad key.
# It does not show that a provider accepts a key. `just doctor` leaves it out, because it needs the real keys.
[positional-arguments]
gateway-validate-keys fnox_bin="fnox" yq_bin="yq":
    #!/usr/bin/env bash
    set -euo pipefail
    exec env -i PATH="$PATH" HOME="$HOME" "$1" --no-defaults --profile banked_api exec \
      --only OMNIROUTE_MASTER_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY -- "$2" -n '
        (strenv(OMNIROUTE_MASTER_API_KEY) | test("[[:graph:]]")) or error("OMNIROUTE_MASTER_API_KEY is missing or blank"),
        (strenv(OPENAI_API_KEY) | test("[[:graph:]]")) or error("OPENAI_API_KEY is missing or blank"),
        (strenv(ANTHROPIC_API_KEY) | test("[[:graph:]]")) or error("ANTHROPIC_API_KEY is missing or blank"),
        (strenv(GEMINI_API_KEY) | test("[[:graph:]]")) or error("GEMINI_API_KEY is missing or blank")
      ' >/dev/null

# Calls a real model through the running banked gateway. `env -i` passes only the variables listed here, so no
# provider key or proxy setting gets through. fnox then adds only the gateway's client key and starts promptfoo.
# This recipe puts no shell and no `env` after fnox. The promptfoo launcher may start through a shell itself, but
# the key is only in the environment, so it is never a process argument.
# BANKED_EVAL_KEY_NAME is the name of the key's variable. DOTENV_PATH stops promptfoo from loading a local .env.
eval-banked:
    env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" BANKED_EVAL_KEY_NAME=OMNIROUTE_MASTER_API_KEY DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share

# Asks a real model the eight questions in tests/eval_inspect_banked.py through the running banked gateway (ADR-0008).
# `env -i` and fnox isolate the key as in eval-banked, and no shell or `env` follows fnox. Inspect reads the nearest
# .env at or above its working directory, so it runs in a temporary folder that has an empty one. Inspect exits with 0
# even after wrong answers or failed requests, so read the result: only a reported accuracy of 1.0 is a pass.
eval-inspect:
    d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; trap 'rm -rf "$d"' EXIT HUP INT TERM; install -m 0400 /dev/null "$d/.env"; env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" OMNIROUTE_MASTER_BASE_URL=http://127.0.0.1:20128/v1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY -- uv run --no-sync --project "$PWD" --directory "$d" inspect eval "$PWD/tests/eval_inspect_banked.py" --model openai-api/omniroute-master/gemini/gemini-4-hydrogen --model-base-url http://127.0.0.1:20128/v1 --max-tokens 8192 --max-retries 1 -M max_retries=0 --attempt-timeout 300 --timeout 300 --log-dir "${TMPDIR:-/tmp}/inspect-logs"

# OpenAI review for changes authored by another model family. The fetch comes first because `codex review` does not
# fetch, and both the local `main` and the last fetched main of `origin` can be behind. It names both sides because
# `git fetch origin main` updates the base only if the clone's configured mapping covers it. The base has its full
# name because Git reads a short `origin/main` as a local tag or branch of that name first. Without the memory flag,
# a reviewer whose memories are turned on in its Codex configuration does not start cold.
review-codex:
    git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main
    codex review --no-read-memories --base refs/remotes/origin/main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
