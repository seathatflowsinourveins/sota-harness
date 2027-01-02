set shell := ["bash", "-euo", "pipefail", "-c"]

# pytest also reads options from the first variable and from `addopts` in its settings, and plugins from the second one.
# One forgotten `--collect-only` there would pass every gate, so this sets both variables and empties `addopts`.
export PYTEST_ADDOPTS := "-ra -o addopts= --junitxml=.pytest_cache/report.xml"
export PYTEST_PLUGINS := ""

# Default: run the local lint, policy, security, docs, and contract tests, which include the OPA policy on the live
# repository. CI also starts the observability stack, looks for dead links in the built docs, and runs Trivy, the
# full-history gitleaks scan, prek config validation, and the SBOM.
check: lint policy security docs test

lint:
    uv run --no-sync ruff format --check tests
    uv run --no-sync ruff check tests
    uv run --no-sync ty check tests
    ast-grep scan --config sgconfig.yml
    ast-grep test --config sgconfig.yml --skip-snapshot-tests
    actionlint

# Tests the policies, then evaluates them: first on the packages in uv.lock, including those that only another package
# needs, then on the repository. The last command also fails if a recipe or a CI job no longer runs these gates. It runs
# without pytest, so nothing in pytest can leave these checks out.
policy:
    opa test --fail-on-empty policy -v
    SYFT_CHECK_FOR_APP_UPDATE=false syft file:uv.lock -o cyclonedx-json -q | opa eval --fail --strict-builtin-errors --stdin-input -d policy 'data.sota.sbom.allow = true'
    uv run --no-sync python -E tests/test_gates.py

# The 7-day limit does not apply to files, Git repositories or direct addresses (ADR-0001).
lock-sources:
    yq -p=toml -o=json uv.lock | opa eval --fail --strict-builtin-errors --stdin-input -d policy/sota_lock.rego 'data.sota.lock.allow = true' --format=discard

# Without `--refresh`, uv accepts a release that is too new, another hash or another download host.
security: lock-sources
    uv lock --check --refresh --no-build
    MISE_LOCKFILE=1 mise lock --check --platform linux-x64,macos-arm64
    ZIZMOR_OFFLINE=true zizmor --offline --strict-collection --persona=pedantic .
    osv-scanner scan source --config .github/osv-scanner.toml --lockfile uv.lock
    gitleaks dir --redact --ignore-gitleaks-allow --config .gitleaks.toml --no-banner --no-color .

# Read-only upstream repository advisory check for 6 pinned upstreams: those where OSV lags GitHub advisories
# (ADR-0004, ADR-0005, ADR-0007, ADR-0008) and those outside `uv.lock` (ADR-0001, ADR-0005). It compares no versions.
# Intentionally excluded from `just check` so CI stays deterministic without extra token scopes.
advisory-check:
    gh api --hostname github.com 'repos/pydantic/httpx2/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'
    gh api --hostname github.com 'repos/pydantic/pydantic-ai/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'
    gh api --hostname github.com 'repos/agentgateway/agentgateway/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'
    gh api --hostname github.com 'repos/UKGovernmentBEIS/inspect_ai/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'
    gh api --hostname github.com 'repos/urllib3/urllib3/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'
    gh api --hostname github.com 'repos/jdx/mise/security-advisories?sort=published&direction=desc&per_page=5' --jq '.[] | [.published_at, .severity, .html_url, .summary] | @tsv'

docs:
    uv run --no-sync zensical build --clean --strict
    rm -rf site

# The last command fails if a test didn't run, by pytest's own report.
test:
    uv run --no-sync pytest -n auto --dist worksteal -q
    uv run --no-sync python -E tests/test_report.py .pytest_cache/report.xml

# Starts the observability stack with Docker and checks it. Only the Linux job runs this, which then stops the stack.
observability:
    uv run --no-sync pytest -q tests/observability_stack.py
    uv run --no-sync python -E tests/test_report.py .pytest_cache/report.xml tests/observability_stack.py

sync:
    uv sync --locked --all-groups --no-progress

sbom:
    SYFT_CHECK_FOR_APP_UPDATE=false syft dir:. --exclude './.venv/**' -o cyclonedx-json=sota-harness-sbom.cdx.json

eval-promptfoo:
    env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.yaml --no-write --no-cache --no-share

install-hooks:
    prek install

# Copies nothing if the folder or config.toml is a link, or if something other than a file has the name of a profile.
# `install` replaces a file instead of writing into it, so a hard link to config.toml does no harm. Run this while the
# Codex folder is idle. `test -L` follows a link that ends in `/.`, so `cd -L` takes that off.
# Two rare cases get past the checks. On a macOS disk that ignores case (the default), `find` doesn't see a link, a
# folder, or a pipe named `Fast.config.toml`. `install` replaces the link, and not the file behind it. It fails at the
# other two, maybe after other copies. And if CODEX_HOME has `..` after a link and ends in `/.`, `cd -L` looks at another
# folder, so a Codex folder that is a link isn't refused.
sync-codex-profiles:
    test ! -L "$(dirname -- "${CODEX_HOME:-$HOME/.codex}")/$(basename -- "${CODEX_HOME:-$HOME/.codex}")"
    test ! -L "${CODEX_HOME:-$HOME/.codex}/config.toml"
    mkdir -p -- "${CODEX_HOME:-$HOME/.codex}"
    CDPATH= cd -L -- "${CODEX_HOME:-$HOME/.codex}" && test ! -L "$PWD"
    find "${CODEX_HOME:-$HOME/.codex}/" -maxdepth 1 ! -type f \( -name fast.config.toml -o -name standard.config.toml \
      -o -name deep.config.toml -o -name adversarial.config.toml \) -print -exec false {} +
    install -m 0600 -- configs/codex/{fast,standard,deep,adversarial}.config.toml "${CODEX_HOME:-$HOME/.codex}/"

doctor: gateway-validate prek-validate
    uv run --no-sync pytest -q tests/host_setup.py
    uv run --no-sync python -E tests/test_report.py .pytest_cache/report.xml tests/host_setup.py

prek-validate:
    prek validate-config .pre-commit-config.yaml

# agentgateway itself checks both gateway configs in this file, which `just test` runs too.
gateway-validate:
    uv run --no-sync pytest -q tests/test_gateway_configs.py
    uv run --no-sync python -E tests/test_report.py .pytest_cache/report.xml tests/test_gateway_configs.py

# Refuses a missing or blank gateway key, because `agentgateway --validate-only` accepts a blank one. Reads the keys
# with the same fnox command as configs/systemd/sota-agentgateway.service and prints only the name of a bad key.
# It does not show that a provider accepts a key. `just doctor` leaves it out, because it needs the real keys.
[positional-arguments]
gateway-validate-keys fnox_bin="fnox" yq_bin="yq":
    @env -i PATH="$PATH" HOME="$HOME" "$1" --no-defaults --profile banked_api exec \
      --only SOTA_GATEWAY_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY -- "$2" -n ' \
      (strenv(SOTA_GATEWAY_API_KEY) | test("[[:graph:]]")) or error("SOTA_GATEWAY_API_KEY is missing or blank"), \
      (strenv(OPENAI_API_KEY) | test("[[:graph:]]")) or error("OPENAI_API_KEY is missing or blank"), \
      (strenv(ANTHROPIC_API_KEY) | test("[[:graph:]]")) or error("ANTHROPIC_API_KEY is missing or blank"), \
      (strenv(GEMINI_API_KEY) | test("[[:graph:]]")) or error("GEMINI_API_KEY is missing or blank")' >/dev/null

# Calls a real model through the running banked gateway. `env -i` passes only the variables listed here, so no
# provider key or proxy setting gets through. fnox then adds only the gateway's client key and starts promptfoo.
# This recipe puts no shell and no `env` after fnox. The promptfoo launcher may start through a shell itself, but
# the key is only in the environment, so it is never a process argument.
# BANKED_EVAL_KEY_NAME is the name of the key's variable. DOTENV_PATH stops promptfoo from loading a local .env.
eval-banked:
    env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" BANKED_EVAL_KEY_NAME=SOTA_GATEWAY_API_KEY DOTENV_PATH=/dev/null NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share

# Asks a real model the eight questions in tests/eval_inspect_banked.py through the running banked gateway (ADR-0008).
# `env -i` and fnox isolate the key as in eval-banked, and no shell or `env` follows fnox. Inspect reads the nearest
# .env at or above its working directory, so it runs in a temporary folder that has an empty one. Inspect exits with 0
# even after wrong answers or failed requests, so read the result: only a reported accuracy of 1.0 is a pass.
eval-inspect:
    d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; trap 'rm -rf "$d"' EXIT HUP INT TERM; install -m 0400 /dev/null "$d/.env"; env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" SOTA_GATEWAY_BASE_URL=http://127.0.0.1:20128/v1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- uv run --no-sync --project "$PWD" --directory "$d" inspect eval "$PWD/tests/eval_inspect_banked.py" --model openai-api/sota-gateway/gemini/gemini-4-hydrogen --model-base-url http://127.0.0.1:20128/v1 --max-tokens 8192 --max-retries 1 -M max_retries=0 --attempt-timeout 300 --timeout 300 --log-dir "${TMPDIR:-/tmp}/inspect-logs"

# Shows a real model past commits of this repository and asks for a review (tests/eval_inspect_review.py). Both names
# are routes of the banked gateway, and the grader must come from another family than the reviewer, for example:
# just eval-review planted_defects openai/gpt-6.3-astra gemini/gemini-4-neon
# The effort is the reviewer's. The grader always has `high`, so runs with another effort stay comparable. `epochs` is
# Inspect's word for repeats. Inspect averages them for each sample first, so they don't make the interval narrower.
# The key is isolated as in eval-inspect. The grader takes its address from SOTA_GATEWAY_BASE_URL and needs its own token
# limit, because it inherits none. The logs stay in the folder below, which Inspect creates. Inspect exits with 0 even
# after an error, so read the result: it has no pass mark, and a run with the status `error` has unscored samples.
# Inspect has no limit for the cost of a run. What limits it is the number of calls: one review and at most two grades per
# sample and epoch, 8,192 tokens of output for each (the gateway's own limit), and no retries. `--cost-limit` is for one
# sample in one epoch. Inspect checks it after the review and doesn't count the grades. The dearest review that fits into
# 8,192 tokens costs less than 0.42 dollars, so only a wrong token limit can reach it. That sample then gets no grade.
# The gateway also answers 429 after 200,000 tokens per hour and model. Those samples fail without a cost,
# and `just eval-review-continue` runs them later.
[positional-arguments]
eval-review task reviewer grader effort="high" epochs="1":
    d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; trap 'rm -rf "$d"' EXIT HUP INT TERM; install -m 0400 /dev/null "$d/.env"; env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" SOTA_GATEWAY_BASE_URL=http://127.0.0.1:20128/v1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- uv run --no-sync --project "$PWD" --directory "$d" inspect eval "$PWD/tests/eval_inspect_review.py@$1" --model-spec "{model: openai-api/sota-gateway/$2, base_url: 'http://127.0.0.1:20128/v1', reasoning_effort: $4, model_args: {max_retries: 0}}" --model-role "grader={model: openai-api/sota-gateway/$3, reasoning_effort: high, max_tokens: 8192, attempt_timeout: 300, max_retries: 0, model_args: {max_retries: 0}}" --epochs "$5" --max-tokens 8192 --max-retries 0 --attempt-timeout 300 --timeout 300 --cost-limit 0.42 --log-dir "$HOME/.local/state/sota-harness/inspect-logs"

# Continues a run of eval-review whose samples failed, for example at the gateway's hourly token limit. It takes the
# absolute path of the log and keeps the settings in it. Inspect keeps the finished samples, calls a model only for the
# others, and writes a new log. It runs code that the log names, so use it only with a log of your own.
[positional-arguments]
eval-review-continue log:
    d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; trap 'rm -rf "$d"' EXIT HUP INT TERM; install -m 0400 /dev/null "$d/.env"; env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" SOTA_GATEWAY_BASE_URL=http://127.0.0.1:20128/v1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- uv run --no-sync --project "$PWD" --directory "$d" inspect eval-retry "$1" --log-dir "$HOME/.local/state/sota-harness/inspect-logs"

# Scores the reviews in a log again after a change of the scorers, without paying for the reviews again. It takes the
# absolute path of the log, `known_defect` or `no_false_alarm`, a grader as in eval-review, and the absolute path of a new
# log. The old log stays as it is. `no_false_alarm` never calls the grader. Inspect writes nothing if a review in the log
# was cut off. It runs code that the log names, so use it only with a log of your own.
[positional-arguments]
eval-review-score log scorer grader output:
    d="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; trap 'rm -rf "$d"' EXIT HUP INT TERM; install -m 0400 /dev/null "$d/.env"; env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" SOTA_GATEWAY_BASE_URL=http://127.0.0.1:20128/v1 NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- uv run --no-sync --project "$PWD" --directory "$d" inspect score "$1" --scorer "$PWD/tests/eval_inspect_review.py@$2" --model-role "grader={model: openai-api/sota-gateway/$3, reasoning_effort: high, max_tokens: 8192, attempt_timeout: 300, max_retries: 0, model_args: {max_retries: 0}}" --action overwrite --output-file "$4"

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
