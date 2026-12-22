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

# --validate-only does not write to the config file. The key values are placeholders.
gateway-validate:
    agentgateway --validate-only -f configs/gateway/agentgateway.yaml
    OPENAI_API_KEY=placeholder ANTHROPIC_API_KEY=placeholder GEMINI_API_KEY=placeholder agentgateway --validate-only -f configs/gateway/agentgateway.banked.yaml

# Calls a real model with banked keys. Needs the banked gateway running from a runtime copy.
eval-banked:
    fnox exec --profile banked_api -- env PROMPTFOO_DISABLE_TELEMETRY=true promptfoo eval --config configs/evals/promptfooconfig.banked.yaml --no-write --no-cache --no-share

# OpenAI review for changes authored by another model family.
review-codex:
    codex review --base main

# Anthropic cloud review for changes authored by another model family. May use paid credits.
review-ultra:
    claude ultrareview --no-post
