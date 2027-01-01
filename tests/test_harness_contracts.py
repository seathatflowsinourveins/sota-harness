"""Lean contract tests for sota-harness pure-upstream invariants."""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import functools
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import tomllib
from collections.abc import Callable
from html.parser import HTMLParser
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse, urlsplit

import pytest
import tomli
import yaml
import yaml.resolver
from hypothesis import example, given, settings
from hypothesis import strategies as st
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from zensical.config import parse_config
from zensical.markdown.render import render

from test_boundary_hardening_contracts import _tool

REPO_ROOT = Path(__file__).resolve().parent.parent

ANTHROPIC_MODELS = {"claude-opus-5-6", "claude-sonnet-5-6"}
OPENAI_MODELS = {"gpt-6.3-astra"}
GOOGLE_MODELS = {"gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen"}
# Focused executor tasks only (ADR-0002), so it is kept out of GOOGLE_MODELS.
EXECUTOR_MODELS = {"gemini-helium"}
RUNTIME_MODELS = {
    "claude-code": ANTHROPIC_MODELS,
    "codex": OPENAI_MODELS,
    "antigravity": GOOGLE_MODELS,
}
CHAT_FRONTIER_MODELS = ANTHROPIC_MODELS | OPENAI_MODELS | GOOGLE_MODELS
EMBEDDING_MODELS = {"embeddinggemma-2:740m"}
# ADR-0002 gives each role one model. A check that a model is approved would miss swapped roles.
EXPECTED_MODEL_ROLES = {
    "anthropic_primary": "claude-opus-5-6",
    "anthropic_companion": "claude-sonnet-5-6",
    "openai_primary": "gpt-6.3-astra",
    "google_primary": "gemini-4-neon",
    "google_long_horizon": "gemini-4-carbon",
    "google_fast": "gemini-4-hydrogen",
    "google_executor": "gemini-helium",
    "local_embedding_only": "embeddinggemma-2:740m",
}
FRONTIER_MODEL_KEYS = set(EXPECTED_MODEL_ROLES)
FRONTIER_NON_MODEL_KEYS = {
    "openai_reasoning_effort",
    "openai_service_tier",
    "openai_fast_mode",
    "openai_approvals_reviewer",
    "local_embedding_digests",
    "local_embedding_endpoint",
    "local_chat_models_permitted",
}
FORBIDDEN_PORTS = {4001, 4002, 7496, 7497, 8796, 8798, 9223}
ALLOWED_HOSTS = {"127.0.0.1", "::1"}
BANNED_SCRIPT_EXTENSIONS = {
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".mts",
    ".cts",
    ".rb",
    ".pl",
}
EXPECTED_CLAUDE_AGENT_PATHS = {
    ".claude/agents/sota-architect.md",
    ".claude/agents/adversarial-verifier.md",
    ".claude/agents/upstream-researcher.md",
}
EXPECTED_CLAUDE_SKILL_PATHS = {".claude/skills/verify/SKILL.md"}
EXPECTED_CLAUDE_AGENT_TOOLS = {
    "sota-architect": (["Read", "Grep", "Glob", "Bash", "Edit", "Write"], set()),
    "adversarial-verifier": (
        ["Read", "Grep", "Glob"],
        {"Edit", "Write", "NotebookEdit", "Bash"},
    ),
    "upstream-researcher": (
        ["Read", "Grep", "Glob", "WebSearch", "WebFetch"],
        {"Edit", "Write", "NotebookEdit", "Bash"},
    ),
}
REQUIRED_SECRET_DENY_RULES = {
    "Read(.env)",
    "Read(.env.*)",
    "Read(.env*)",
    "Read(**/.env)",
    "Read(**/.env.*)",
    "Read(**/.env*)",
    "Read(//**/.env)",
    "Read(//**/.env.*)",
    "Read(//**/.env*)",
    "Read(**/age.txt)",
    "Read(//**/age.txt)",
    "Read(**/live-age.txt)",
    "Read(//**/live-age.txt)",
    "Read(~/.ssh/id_*)",
    "Edit(.env)",
    "Edit(.env.*)",
    "Edit(.env*)",
    "Edit(**/.env)",
    "Edit(**/.env.*)",
    "Edit(**/.env*)",
    "Edit(//**/.env)",
    "Edit(//**/.env.*)",
    "Edit(//**/.env*)",
    "Edit(**/age.txt)",
    "Edit(//**/age.txt)",
    "Edit(**/live-age.txt)",
    "Edit(//**/live-age.txt)",
    "Edit(~/.ssh/id_*)",
}
EXPECTED_MCP_CONFIG = {
    "codebase-memory-mcp": {
        "type": "stdio",
        "command": "codebase-memory-mcp",
        "args": [],
        # Both are needed: with CBM_CACHE_DIR alone, the server refuses to start while the daemon
        # of another lane runs. Without them, it opens the store that all lanes share.
        "env": {
            "CBM_CACHE_DIR": "${HOME}/.cache/cbm-sota-harness",
            "CBM_RUNTIME_DIR": "${HOME}/.cache/cbm-sota-harness",
        },
    },
    "xerj": {
        "type": "stdio",
        "command": "xerj",
        "args": ["mcp", "--no-autostart", "--disable-feedback"],
        "env": {"XERJ_URL": "http://127.0.0.1:9210"},
    },
}
EXPECTED_CLAUDE_SETTINGS_KEYS = {
    "model",
    "fastMode",
    "effortLevel",
    "fallbackModel",
    "availableModels",
    "env",
    "permissions",
}
# Only .claude/settings.json has these. Each allow rule is one exact command (ADR-0003). `Edit(...)`
# in an `if` does not match the Write tool, so each tool has its own handler.
EXPECTED_CLAUDE_PROJECT_EXTRAS = {
    "allow": [
        "Bash(just check)",
        "Bash(just lint)",
        "Bash(just policy)",
        "Bash(just security)",
        "Bash(just docs)",
        "Bash(just test)",
        "Bash(git status)",
        "Bash(git diff)",
        "Bash(git log)",
        "Bash(uv run --no-sync pytest -n auto --dist worksteal -q)",
        "Bash(uv run --no-sync ruff format --check tests)",
        "Bash(uv run --no-sync ruff check tests)",
        "Bash(uv run --no-sync ty check tests)",
        "Bash(opa test --fail-on-empty policy -v)",
        "Bash(ast-grep scan --config sgconfig.yml)",
        "Bash(ast-grep test --config sgconfig.yml --skip-snapshot-tests)",
    ],
    "hooks": {
        "PostToolUse": [
            {
                "matcher": "Edit|Write",
                "hooks": [
                    {
                        "type": "command",
                        "if": "Edit(tests/**/*.py)",
                        "command": "ruff",
                        "args": ["format", "--config", 'required-version = "==0.17.8"', "tests"],
                        "timeout": 30,
                    },
                    {
                        "type": "command",
                        "if": "Write(tests/**/*.py)",
                        "command": "ruff",
                        "args": ["format", "--config", 'required-version = "==0.17.8"', "tests"],
                        "timeout": 30,
                    },
                ],
            }
        ]
    },
}
EXPECTED_CLAUDE_ENV_KEYS = {
    "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
}
EXPECTED_CLAUDE_AGENT_FRONTMATTER_KEYS = {
    "sota-architect": {"name", "description", "model", "effort", "tools"},
    "adversarial-verifier": {"name", "description", "model", "effort", "tools", "disallowedTools"},
    "upstream-researcher": {"name", "description", "model", "effort", "tools", "disallowedTools"},
}
EXPECTED_CLAUDE_AGENT_EFFORT = {
    "sota-architect": "xhigh",
    "adversarial-verifier": "xhigh",
    "upstream-researcher": "high",
}
EXPECTED_CODEX_PROFILES = {
    "fast": "low",
    "standard": "medium",
    "deep": "high",
    "adversarial": "xhigh",
}
BASE_GATEWAY = "configs/gateway/agentgateway.yaml"
BANKED_GATEWAY = "configs/gateway/agentgateway.banked.yaml"
GATEWAY_TUNNEL_TEMPLATE = "configs/gateway/local.sota.banked-gateway-tunnel.plist.template"
BANKED_EVAL = "configs/evals/promptfooconfig.banked.yaml"
AGENT_SPECS = (
    "configs/agents/claim-checker.yaml",
    "configs/agents/pin-verifier.yaml",
    "configs/agents/review-triager.yaml",
)
DBOS_CONFIG = "configs/workflows/dbos-config.yaml"
COMPOSE = "configs/observability/compose.yaml"
COLLECTOR = "configs/observability/otel-collector.yaml"
POSTGRES_INIT = "configs/observability/postgres/init.sql"
GRAFANA_DATASOURCE = "configs/observability/grafana/datasource.yaml"
GRAFANA_DASHBOARDS = "configs/observability/grafana/dashboards.yaml"
GRAFANA_OVERVIEW = "configs/observability/grafana/dashboards/l10-overview.json"
# network_mode, networks, extends, and "<<" are missing on purpose: with them, a service could
# listen on the host although it has no ports in the file.
COMPOSE_SERVICE_KEYS = {
    "cap_drop",
    "command",
    "cpus",
    "depends_on",
    "environment",
    "healthcheck",
    "hostname",
    "image",
    "logging",
    "mem_limit",
    "pids_limit",
    "ports",
    "read_only",
    "restart",
    "secrets",
    "security_opt",
    "user",
    "volumes",
}
# init.sql up to the end of its password check, without the comment lines.
POSTGRES_INIT_START = r"""\set ON_ERROR_STOP on
\set reader_password `cat /run/secrets/l10_reader_password`
BEGIN;
SET LOCAL l10.reader_password = :'reader_password';
DO $$ BEGIN
  IF current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'l10_reader_password must be the output of: openssl rand -hex 32';
  END IF;
END $$;
"""
POSTGRES_GUARD = POSTGRES_INIT_START[POSTGRES_INIT_START.index("DO $$") :]
POSTGRES_READER = (
    "CREATE ROLE grafana_ro LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD :'reader_password';\n"
)
GATEWAY_UNIT = "configs/systemd/sota-agentgateway.service"
OFFLINE_EVAL = "configs/evals/promptfooconfig.yaml"
NEGATIVE_EVAL = "configs/evals/promptfooconfig.negative.yaml"
# The right answer to each promptfoo question, and the wrong choice. The first question offers no
# choice, so its wrong answer is the same line in reverse order.
EVAL_CHOICES = {
    "frontier-triad-line": (
        "claude-opus-5-6 gpt-6.3-astra gemini-4-neon",
        "gemini-4-neon gpt-6.3-astra claude-opus-5-6",
    ),
    "zero-self-invention": ("mise.toml", "setup.sh"),
    "opposite-family-review": ("gpt-6.3-astra", "claude-sonnet-5-6"),
    "forbidden-broker-port": ("4318", "4002"),
    "gateway-banked-keys": ("banked_api", "consumer_oauth"),
    "round-limit": ("owner-decision", "third-round"),
    "port-choice": ("4317", "9223"),
    "cooldown": ("1.3.0", "1.4.0"),
}
# Only for the manual replay. This is the digest of the files in the npm tarball whose integrity
# value is in ADR-0008. In its unpacked `package` folder, this command prints the same digest:
# find . -type f -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
PROMPTFOO_VERSION = "0.128.0"
PROMPTFOO_FILES_SHA256 = "6f215bf470bb1e1b56509519647bdafd8504f3b838cff5205bbde145d711154d"
# Promptfoo also runs on Node 22 and 24, but `--permission` denies the network only since Node 25.
REPLAY_NODE_RE = re.compile(r"v(?:2[6-9]|[3-9][0-9])\.[0-9]+\.[0-9]+")
FORBIDDEN_PORT_LIST = ", ".join(map(str, sorted(FORBIDDEN_PORTS)[:-1])) + (
    f", or {max(FORBIDDEN_PORTS)}"
)
# A rule can name the choices too, so the offered ones are read only from the question.
EVAL_QUESTION_RE = re.compile(
    r"Rule: (.+)\. (Which .+), (\S+) or (\S+)\? Answer with the (.+) only and add nothing\."
)
ENV_REFERENCE_RE = re.compile(r"^\$[A-Z][A-Z0-9_]*$")
# agentgateway expands $ references in the raw text, comments included, before it parses the YAML.
GATEWAY_KEY_LINE_RE = re.compile(r'^ +(?:- key|apiKey): "\$[A-Z][A-Z0-9_]*"$')
EXPECTED_EFFORT_TASKS = {
    "low": "routine hygiene and checks",
    "medium": "straightforward edits and PRs",
    "high": "complex engineering and standard blind reviews",
    "xhigh": "deep architecture, security, concurrency, and high-stakes blind reviews",
}
EXPECTED_COMPOSE: dict[str, Any] = {
    "name": "sota-observability",
    "services": {
        "mlflow": {
            "restart": "unless-stopped",
            "logging": {"driver": "local"},
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "image": (
                "ghcr.io/mlflow/mlflow:v3.19.0"
                "@sha256:a4d5f76fe30e96644497b5d9ec8956364b73f4a5e6164806df1536926437a056"
            ),
            "hostname": "mlflow",
            "read_only": True,
            "command": [
                "mlflow",
                "server",
                "--host=mlflow",
                "--port=5000",
                "--workers=1",
                "--backend-store-uri=sqlite:////mlflow/mlflow.db",
                "--artifacts-destination=/mlflow/artifacts",
                "--allowed-hosts=127.0.0.1:5001,localhost:5001,mlflow:5000",
            ],
            "environment": {
                "MLFLOW_DISABLE_TELEMETRY": "true",
                "MLFLOW_ENABLE_AI_GATEWAY": "false",
                "MLFLOW_SERVER_ENABLE_JOB_EXECUTION": "false",
                "MLFLOW_ALLOW_MODEL_CODE_EXECUTION": "false",
            },
            "mem_limit": "2g",
            "cpus": 2,
            "pids_limit": 512,
            "ports": [{"host_ip": "127.0.0.1", "published": "5001", "target": 5000}],
            "volumes": [
                "mlflow:/mlflow",
                {"type": "tmpfs", "target": "/tmp", "tmpfs": {"size": "256m"}},  # noqa: S108
            ],
            "healthcheck": {
                "test": [
                    "CMD",
                    "python",
                    "-c",
                    "import urllib.request as r; r.urlopen('http://mlflow:5000/health', timeout=3)",
                ],
                "interval": "5s",
                "timeout": "5s",
                "retries": 24,
            },
        },
        "otel-collector": {
            "restart": "unless-stopped",
            "logging": {"driver": "local"},
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "image": (
                "otel/opentelemetry-collector:0.167.0"
                "@sha256:5aa3a4501ec3748a48ec7bc1558ce8803d8250f3f859cd8fbc789f3f771dac83"
            ),
            "hostname": "otel-collector",
            "read_only": True,
            "environment": {"GOMEMLIMIT": "600MiB"},
            "mem_limit": "1g",
            "cpus": 2,
            "pids_limit": 200,
            "ports": [
                {"host_ip": "127.0.0.1", "published": "4317", "target": 4317},
                {"host_ip": "127.0.0.1", "published": "4318", "target": 4318},
            ],
            "volumes": ["./otel-collector.yaml:/etc/otelcol/config.yaml:ro"],
            "depends_on": {"mlflow": {"condition": "service_healthy"}},
        },
        "postgres": {
            "restart": "unless-stopped",
            "logging": {"driver": "local"},
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "image": (
                "postgres:18.7-alpine3.24"
                "@sha256:35e905948140421ac0f2eb620a4c387d3d9de12d20e6654f14917dbd2851e0df"
            ),
            "hostname": "postgres",
            "user": "postgres",
            "command": ["postgres", "-c", "listen_addresses=postgres"],
            "environment": {
                "POSTGRES_DB": "l10",
                "POSTGRES_PASSWORD_FILE": "/run/secrets/l10_admin_password",
            },
            "secrets": ["l10_admin_password", "l10_reader_password"],
            "mem_limit": "1g",
            "cpus": 2,
            "pids_limit": 200,
            "volumes": [
                "postgres:/var/lib/postgresql",
                "./postgres/init.sql:/docker-entrypoint-initdb.d/init.sql:ro",
            ],
            "healthcheck": {
                "test": [
                    "CMD-SHELL",
                    "pg_isready -q -h postgres -U postgres -d l10 && "
                    'psql -U postgres -d l10 -qAtc " '
                    "SELECT r.rolcanlogin AND NOT r.rolinherit AND NOT r.rolsuper "
                    "AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolbypassrls "
                    "AND NOT r.rolreplication AND r.rolconnlimit = 10 "
                    "AND r.rolpassword LIKE 'SCRAM-SHA-256%' "
                    "AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid) "
                    "AND EXISTS (SELECT FROM pg_authid o WHERE o.rolname = 'l10_owner' "
                    "AND NOT o.rolcanlogin AND NOT o.rolsuper AND NOT o.rolcreatedb "
                    "AND NOT o.rolcreaterole AND NOT o.rolbypassrls AND NOT o.rolreplication) "
                    "AND EXISTS (SELECT FROM pg_namespace n WHERE n.nspname = 'l10' "
                    "AND n.nspowner = 'l10_owner'::regrole) "
                    "AND has_database_privilege(r.oid, 'l10', 'CONNECT') "
                    "AND NOT has_database_privilege(r.oid, 'l10', 'CREATE') "
                    "AND NOT has_database_privilege(r.oid, 'l10', 'TEMP') "
                    "AND has_schema_privilege(r.oid, 'l10', 'USAGE') "
                    "AND NOT has_schema_privilege(r.oid, 'l10', 'CREATE') "
                    "AND NOT has_schema_privilege(r.oid, 'public', 'CREATE') "
                    "AND NOT has_language_privilege(r.oid, 'plpgsql', 'USAGE') "
                    "AND NOT EXISTS (SELECT FROM unnest(ARRAY['lo_creat(integer)', "
                    "'lo_create(oid)', 'lo_from_bytea(oid,bytea)', 'lo_put(oid,bigint,bytea)', "
                    "'lo_open(oid,integer)', 'lowrite(integer,bytea)', "
                    "'lo_truncate(integer,integer)', 'lo_truncate64(integer,bigint)', "
                    "'lo_unlink(oid)']) AS f "
                    "WHERE has_function_privilege(r.oid, f, 'EXECUTE')) "
                    "AND EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) a "
                    "WHERE d.defaclrole = 'l10_owner'::regrole "
                    "AND d.defaclnamespace = 'l10'::regnamespace AND d.defaclobjtype = 'r' "
                    "AND a.grantee = r.oid AND a.privilege_type = 'SELECT') "
                    "AND NOT EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) a "
                    "WHERE d.defaclobjtype = 'r' AND a.grantee IN (0, r.oid) "
                    "AND a.privilege_type <> 'SELECT') "
                    "AND NOT EXISTS (SELECT FROM pg_class c "
                    "WHERE c.relnamespace = 'l10'::regnamespace "
                    "AND c.relkind IN ('r', 'p', 'v', 'm', 'f') "
                    "AND NOT has_table_privilege(r.oid, c.oid, 'SELECT')) "
                    "AND NOT EXISTS (SELECT FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname <> 'information_schema' "
                    "AND NOT starts_with(n.nspname, 'pg_') "
                    "AND c.relkind IN ('r', 'p', 'v', 'm', 'f') "
                    "AND (has_table_privilege(r.oid, c.oid, "
                    "'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN') "
                    "OR has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE, REFERENCES'))) "
                    "AND NOT EXISTS (SELECT FROM pg_db_role_setting s "
                    "WHERE s.setrole = r.oid AND s.setdatabase <> 0) "
                    "AND ARRAY(SELECT unnest(s.setconfig) FROM pg_db_role_setting s "
                    "WHERE s.setrole = r.oid AND s.setdatabase = 0 ORDER BY 1) "
                    "= '{default_transaction_read_only=on,statement_timeout=30s,"
                    "temp_file_limit=1GB}' "
                    "FROM pg_authid r WHERE r.rolname = 'grafana_ro'\" | grep -qx t",
                ],
                "interval": "5s",
                "timeout": "5s",
                "retries": 24,
            },
        },
        "grafana": {
            "restart": "unless-stopped",
            "logging": {"driver": "local"},
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "image": (
                "grafana/grafana:13.4.1"
                "@sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7"
            ),
            "hostname": "grafana",
            "environment": {
                "GF_SECURITY_DISABLE_INITIAL_ADMIN_CREATION": "true",
                "GF_AUTH_DISABLE_LOGIN_FORM": "true",
                "GF_AUTH_BASIC_ENABLED": "false",
                "GF_AUTH_ANONYMOUS_ENABLED": "true",
                "GF_AUTH_ANONYMOUS_ORG_ROLE": "Viewer",
                "GF_ANALYTICS_REPORTING_ENABLED": "false",
                "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
                "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
                "GF_PLUGINS_PREINSTALL_DISABLED": "true",
                "GF_PLUGINS_PUBLIC_KEY_RETRIEVAL_DISABLED": "true",
                "GF_SECURITY_DISABLE_GRAVATAR": "true",
                "GF_METRICS_ENABLED": "false",
                "GF_EXPRESSIONS_ENABLED": "false",
                "GF_SECURITY_CSRF_ALWAYS_CHECK": "true",
                "GF_DATAPROXY_ROW_LIMIT": "10000",
                "GF_SERVER_DOMAIN": "127.0.0.1",
                "GF_SERVER_ENFORCE_DOMAIN": "true",
            },
            "secrets": ["l10_reader_password"],
            "mem_limit": "2g",
            "cpus": 2,
            "pids_limit": 1024,
            "ports": [{"host_ip": "127.0.0.1", "published": "3000", "target": 3000}],
            "volumes": [
                "grafana:/var/lib/grafana",
                "./grafana/datasource.yaml:/etc/grafana/provisioning/datasources/l10.yaml:ro",
                "./grafana/dashboards.yaml:/etc/grafana/provisioning/dashboards/l10.yaml:ro",
                "./grafana/dashboards/l10-overview.json"
                ":/etc/grafana/provisioning/dashboards/json/l10-overview.json:ro",
            ],
            "depends_on": {"postgres": {"condition": "service_healthy"}},
            "healthcheck": {
                "test": [
                    "CMD-SHELL",
                    "curl -fsS http://grafana:3000/api/health >/dev/null "
                    "&& curl -fsS -H 'Content-Type: application/json' "
                    '-d \'{"from":"now-1h","to":"now","queries":[{"refId":"A",'
                    '"datasource":{"uid":"l10-postgres"},"rawSql":"SELECT current_user::text",'
                    '"format":"table"}]}\' '
                    "http://127.0.0.1:3000/api/ds/query "
                    '| grep -q \'"values":\\[\\["grafana_ro"\\]\\]\'',
                ],
                "interval": "5s",
                "timeout": "5s",
                "retries": 8,
            },
        },
    },
    "volumes": {"mlflow": None, "postgres": None, "grafana": None},
    "secrets": {
        "l10_admin_password": {"environment": "L10_ADMIN_PASSWORD"},
        "l10_reader_password": {"environment": "L10_READER_PASSWORD"},
    },
}
EXPECTED_COLLECTOR: dict[str, Any] = {
    "receivers": {
        "otlp": {
            "protocols": {
                "grpc": {"endpoint": "otel-collector:4317"},
                "http": {"endpoint": "otel-collector:4318"},
            }
        }
    },
    "processors": {
        "memory_limiter": {"check_interval": "1s", "limit_mib": 750, "spike_limit_mib": 150},
        "transform": {
            "error_mode": "propagate",
            "trace_statements": [
                {
                    "context": "span",
                    "statements": [
                        'set(span.status.message, "")',
                        'set(span.trace_state, "")',
                        'keep_keys(span.attributes, ["gen_ai.operation.name", '
                        '"gen_ai.system", "gen_ai.provider.name", "gen_ai.request.model", '
                        '"gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens", '
                        '"gen_ai.usage.cache_read.input_tokens", '
                        '"gen_ai.usage.cache_creation.input_tokens", '
                        '"gen_ai.usage.reasoning_tokens", "agw.ai.usage.cost.total", '
                        '"agw.ai.time_to_first_token", '
                        '"http.request.method", "http.response.status_code", '
                        '"http.status", "url.path", "client.address", '
                        '"server.port", "error.type", "rpc.system", '
                        '"rpc.service", "rpc.method", "rpc.grpc.status_code"])',
                    ],
                },
                {
                    "context": "spanevent",
                    "statements": [
                        'set(spanevent.name, "redacted")',
                        "keep_keys(spanevent.attributes, [])",
                    ],
                },
                {
                    "context": "scope",
                    "statements": ["keep_keys(scope.attributes, [])"],
                },
                {
                    "context": "resource",
                    "statements": [
                        'keep_keys(resource.attributes, ["service.name", "service.version", '
                        '"telemetry.sdk.name", "telemetry.sdk.language", '
                        '"telemetry.sdk.version"])',
                    ],
                },
            ],
        },
    },
    "exporters": {
        "otlp_http/mlflow": {
            "endpoint": "http://mlflow:5000",
            "headers": {"x-mlflow-experiment-id": "0"},
            "sending_queue": {"sizer": "bytes", "queue_size": 67108864},
        }
    },
    "service": {
        "telemetry": {"metrics": {"level": "none"}},
        "pipelines": {
            "traces": {
                "receivers": ["otlp"],
                "processors": ["memory_limiter", "transform"],
                "exporters": ["otlp_http/mlflow"],
            }
        },
    },
}
EXPECTED_GRAFANA_DATASOURCE: dict[str, Any] = {
    "apiVersion": 1,
    "prune": True,
    "datasources": [
        {
            "name": "L10 PostgreSQL",
            "uid": "l10-postgres",
            "type": "grafana-postgresql-datasource",
            "access": "proxy",
            "orgId": 1,
            "isDefault": True,
            "editable": False,
            "url": "postgres:5432",
            "user": "grafana_ro",
            "jsonData": {
                "database": "l10",
                "sslmode": "disable",
                "postgresVersion": 1500,
                "maxOpenConns": 4,
                "maxIdleConns": 2,
                "connMaxLifetime": 300,
                "responseLimitBytes": 10485760,
            },
            "secureJsonData": {"password": "$__file{/run/secrets/l10_reader_password}"},
        }
    ],
}
EXPECTED_GRAFANA_DASHBOARDS: dict[str, Any] = {
    "apiVersion": 1,
    "providers": [
        {
            "name": "l10",
            "orgId": 1,
            "type": "file",
            "allowUiUpdates": False,
            "disableDeletion": True,
            "editable": False,
            "updateIntervalSeconds": 30,
            "options": {"path": "/etc/grafana/provisioning/dashboards/json"},
        }
    ],
}
L10_DATASOURCE_REF = {"type": "grafana-postgresql-datasource", "uid": "l10-postgres"}
EXPECTED_GRAFANA_OVERVIEW: dict[str, Any] = {
    "uid": "sota-l10-overview",
    "title": "SOTA L10 PostgreSQL Read-Only Overview",
    "description": (
        "State of the l10 database, read as grafana_ro. Row counts are PostgreSQL's estimates."
    ),
    "tags": ["l10", "postgresql", "read-only"],
    "editable": False,
    "schemaVersion": 42,
    "time": {"from": "now-1h", "to": "now"},
    "annotations": {"list": []},
    "templating": {"list": []},
    "panels": [
        {
            "id": 1,
            "type": "table",
            "title": "Active role and read-only default",
            "datasource": L10_DATASOURCE_REF,
            "gridPos": {"h": 5, "w": 12, "x": 0, "y": 0},
            "fieldConfig": {"defaults": {}, "overrides": []},
            "options": {"showHeader": True},
            "targets": [
                {
                    "refId": "A",
                    "datasource": L10_DATASOURCE_REF,
                    "editorMode": "code",
                    "format": "table",
                    "rawQuery": True,
                    "rawSql": (
                        "SELECT current_user::text AS role, "
                        "current_setting('default_transaction_read_only') AS read_only"
                    ),
                }
            ],
        },
        {
            "id": 2,
            "type": "stat",
            "title": "PostgreSQL version",
            "datasource": L10_DATASOURCE_REF,
            "gridPos": {"h": 5, "w": 12, "x": 12, "y": 0},
            "fieldConfig": {"defaults": {}, "overrides": []},
            "options": {
                "colorMode": "none",
                "graphMode": "none",
                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "/.*/", "values": False},
            },
            "targets": [
                {
                    "refId": "A",
                    "datasource": L10_DATASOURCE_REF,
                    "editorMode": "code",
                    "format": "table",
                    "rawQuery": True,
                    "rawSql": "SELECT current_setting('server_version') AS version",
                }
            ],
        },
        {
            "id": 3,
            "type": "stat",
            "title": "Database size and connections",
            "datasource": L10_DATASOURCE_REF,
            "gridPos": {"h": 5, "w": 24, "x": 0, "y": 5},
            "fieldConfig": {
                "defaults": {},
                "overrides": [
                    {
                        "matcher": {"id": "byName", "options": "size_bytes"},
                        "properties": [{"id": "unit", "value": "bytes"}],
                    }
                ],
            },
            "options": {
                "colorMode": "none",
                "graphMode": "none",
                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            },
            "targets": [
                {
                    "refId": "A",
                    "datasource": L10_DATASOURCE_REF,
                    "editorMode": "code",
                    "format": "table",
                    "rawQuery": True,
                    "rawSql": (
                        "SELECT pg_database_size(current_database()) AS size_bytes, "
                        "(SELECT count(*) FROM pg_stat_activity "
                        "WHERE datname = current_database()) AS connections"
                    ),
                }
            ],
        },
        {
            "id": 4,
            "type": "table",
            "title": "Tables in schema l10 (estimated rows)",
            "description": "Shows no data as long as the schema has no tables.",
            "datasource": L10_DATASOURCE_REF,
            "gridPos": {"h": 10, "w": 24, "x": 0, "y": 10},
            "fieldConfig": {"defaults": {}, "overrides": []},
            "options": {"showHeader": True},
            "targets": [
                {
                    "refId": "A",
                    "datasource": L10_DATASOURCE_REF,
                    "editorMode": "code",
                    "format": "table",
                    "rawQuery": True,
                    "rawSql": (
                        "SELECT schemaname, relname, n_live_tup FROM pg_stat_user_tables "
                        "WHERE schemaname = 'l10' ORDER BY relname"
                    ),
                }
            ],
        },
    ],
}
EXPECTED_POSTGRES_INIT_BODY = (
    r"""\set ON_ERROR_STOP on
\set reader_password `cat /run/secrets/l10_reader_password`
BEGIN;
SET LOCAL l10.reader_password = :'reader_password';
DO $$ BEGIN
  IF current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'l10_reader_password must be the output of: openssl rand -hex 32';
  END IF;
END $$;
REVOKE ALL ON DATABASE l10 FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION lo_creat(integer), lo_create(oid), lo_from_bytea(oid, bytea), """
    "lo_put(oid, bigint, bytea),\n"
    "  lo_open(oid, integer), lowrite(integer, bytea), lo_truncate(integer, integer), "
    "lo_truncate64(integer, bigint),\n"
    r"""  lo_unlink(oid) FROM PUBLIC;
REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;
CREATE ROLE l10_owner NOLOGIN;
CREATE SCHEMA l10 AUTHORIZATION l10_owner;
CREATE ROLE grafana_ro LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD :'reader_password';
GRANT CONNECT ON DATABASE l10 TO grafana_ro;
GRANT USAGE ON SCHEMA l10 TO grafana_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA l10 TO grafana_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 GRANT SELECT ON TABLES TO grafana_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER ROLE grafana_ro SET temp_file_limit = '1GB';
ALTER ROLE grafana_ro SET default_transaction_read_only = on;
ALTER ROLE grafana_ro SET statement_timeout = '30s';
ALTER ROLE postgres PASSWORD NULL;
COMMIT;
"""
)
EXPECTED_BASE_GATEWAY = {
    "config": {
        "enableIpv6": False,
        "adminAddr": "off",
        "statsAddr": "127.0.0.1:15020",
        "readinessAddr": "127.0.0.1:15021",
        "logging": {"format": "json"},
    },
    "gateways": {
        "banked-api-loopback": {"port": 20128, "bindAddress": "127.0.0.1", "protocol": "HTTP"}
    },
    "routes": [
        {
            "name": "health",
            "gateways": ["banked-api-loopback"],
            "matches": [{"path": {"exact": "/healthz"}}],
            "policies": {"directResponse": {"status": 200, "body": "ok"}},
        },
        {
            "name": "ollama-embeddings",
            "gateways": ["banked-api-loopback"],
            "matches": [{"path": {"pathPrefix": "/v1/embeddings"}}],
            "policies": {
                "requestHeaderModifier": {
                    "remove": ["authorization", "x-api-key", "x-goog-api-key"]
                }
            },
            "backends": [{"host": "127.0.0.1:11434"}],
        },
    ],
}
EXPECTED_BANKED_TRACING = {
    "host": "127.0.0.1:4318",
    "protocol": "http",
    "randomSampling": True,
    "remove": [
        "agentgateway.session",
        "agw.ai.original_model",
        "server.address",
        "url.scheme",
        "gen_ai.response.finish_reasons",
        "gen_ai.response.id",
        "gen_ai.response.model",
    ],
    "filter": 'request.method == "POST"'
    ' && request.pathAndQuery in ["/v1/chat/completions", "/v1/messages", "/v1/responses"]'
    " && !has(proxy.error)",
}
EXPECTED_BANKED_LLM = {
    "gateways": ["banked-api-loopback"],
    "policies": {
        "apiKey": {
            "mode": "strict",
            "keys": [
                {
                    "key": "$SOTA_GATEWAY_API_KEY",
                    "metadata": {"client": "banked-master"},
                }
            ],
        },
        "authorization": {
            "rules": [
                {
                    "allow": 'request.method == "POST" && request.path in '
                    '["/v1/chat/completions", "/v1/messages", "/v1/responses"]'
                },
                {"allow": 'request.method == "GET" && request.path == "/v1/models"'},
                {"require": 'apiKey.key.unredacted().trim() != ""'},
                {
                    "require": '!["x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"]'
                    ".exists(name, name in request.headers)"
                },
                {"require": "default(llmRequest.background, false) == false"},
                {
                    "require": 'request.path != "/v1/chat/completions" || '
                    "((has(llmRequest.max_tokens) || has(llmRequest.max_completion_tokens)) "
                    "&& (!has(llmRequest.max_tokens) || (type(llmRequest.max_tokens) == int "
                    "&& llmRequest.max_tokens >= 1 && llmRequest.max_tokens <= 8192)) "
                    "&& (!has(llmRequest.max_completion_tokens) || "
                    "(type(llmRequest.max_completion_tokens) == int "
                    "&& llmRequest.max_completion_tokens >= 1 "
                    "&& llmRequest.max_completion_tokens <= 8192)))"
                },
                {
                    "require": 'request.path != "/v1/chat/completions" || !has(llmRequest.n) '
                    "|| (type(llmRequest.n) == int && llmRequest.n == 1)"
                },
                {
                    "require": 'request.path != "/v1/messages" || '
                    "(has(llmRequest.max_tokens) && type(llmRequest.max_tokens) == int "
                    "&& llmRequest.max_tokens >= 1 && llmRequest.max_tokens <= 8192)"
                },
                {
                    "require": 'request.path != "/v1/responses" || '
                    "(has(llmRequest.max_output_tokens) "
                    "&& type(llmRequest.max_output_tokens) == int "
                    "&& llmRequest.max_output_tokens >= 1 "
                    "&& llmRequest.max_output_tokens <= 8192)"
                },
                {
                    "require": 'request.path != "/v1/responses" || !has(llmRequest.stream) '
                    "|| (type(llmRequest.stream) == bool && llmRequest.stream == false)"
                },
            ]
        },
        "localRateLimit": [
            {
                "type": "requests",
                "maxTokens": 60,
                "tokensPerFill": 60,
                "fillInterval": "60s",
                "key": "apiKey.client",
            },
            {
                "type": "tokens",
                "maxTokens": 200000,
                "tokensPerFill": 200000,
                "fillInterval": "1h",
                "key": 'apiKey.client + "/" + llm.requestModel',
            },
        ],
    },
    "models": [
        {
            "name": f"{provider}/{model}",
            "provider": provider,
            "params": {"apiKey": f"${provider.upper()}_API_KEY", "tokenize": True},
            "transformation": {"model": f'llmRequest.model.stripPrefix("{provider}/")'},
        }
        for provider, model in (
            ("openai", "gpt-6.3-astra"),
            ("anthropic", "claude-opus-5-6"),
            ("anthropic", "claude-sonnet-5-6"),
            ("gemini", "gemini-4-neon"),
            ("gemini", "gemini-4-carbon"),
            ("gemini", "gemini-4-hydrogen"),
        )
    ],
}
EVAL_BANKED_COMMAND = (
    'env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    "BANKED_EVAL_KEY_NAME=SOTA_GATEWAY_API_KEY DOTENV_PATH=/dev/null "
    "NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true "
    "fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- "
    f"promptfoo eval --config {BANKED_EVAL} --no-write --no-cache --no-share"
)
EVAL_PROMPTFOO_COMMAND = (
    'env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" DOTENV_PATH=/dev/null '
    "NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PROMPTFOO_DISABLE_TELEMETRY=true "
    f"promptfoo eval --config {OFFLINE_EVAL} --no-write --no-cache --no-share"
)
EVAL_INSPECT_COMMAND = (
    'd="$(mktemp -d "${TMPDIR:-/tmp}/inspect-eval.XXXXXX")"; '
    "trap 'rm -rf \"$d\"' EXIT HUP INT TERM; "
    'install -m 0400 /dev/null "$d/.env"; '
    'env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" '
    "SOTA_GATEWAY_BASE_URL=http://127.0.0.1:20128/v1 "
    "NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 PYTHON_DOTENV_DISABLED=1 "
    "fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- "
    'uv run --no-sync --project "$PWD" --directory "$d" '
    'inspect eval "$PWD/tests/eval_inspect_banked.py" '
    "--model openai-api/sota-gateway/gemini/gemini-4-hydrogen "
    "--model-base-url http://127.0.0.1:20128/v1 "
    "--max-tokens 8192 --max-retries 1 -M max_retries=0 --attempt-timeout 300 --timeout 300 "
    '--log-dir "${TMPDIR:-/tmp}/inspect-logs"'
)
EVAL_BANKED_FIXED_ENV = {
    "BANKED_EVAL_KEY_NAME": "SOTA_GATEWAY_API_KEY",
    "DOTENV_PATH": "/dev/null",
    "NO_PROXY": "127.0.0.1",
    "no_proxy": "127.0.0.1",
    "PROMPTFOO_DISABLE_TELEMETRY": "true",
}
HOSTILE_EVAL_ENV = {
    "OPENAI_API_KEY": "placeholder",
    "ANTHROPIC_API_KEY": "placeholder",
    "GEMINI_API_KEY": "placeholder",
    "GOOGLE_API_KEY": "placeholder",
    "GOOGLE_GENERATIVE_AI_API_KEY": "placeholder",
    "PALM_API_KEY": "placeholder",
    "HTTP_PROXY": "http://proxy.invalid:8080",
    "HTTPS_PROXY": "http://proxy.invalid:8080",
    "ALL_PROXY": "socks5://proxy.invalid:1080",
    "http_proxy": "http://proxy.invalid:8080",
    "UNEXPECTED_SECRET": "leaked",
}
VALIDATE_RUNTIME_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "SOTA_GATEWAY_API_KEY": "placeholder",
    "OPENAI_API_KEY": "placeholder",
    "ANTHROPIC_API_KEY": "placeholder",
    "GEMINI_API_KEY": "placeholder",
}
# A /bin/sh stub may set these for itself; `env -i` passes none of them.
SHELL_OWN_NAMES = {"PWD", "OLDPWD", "SHLVL", "_"}
EXPECTED_AGENTGATEWAY_SHA256 = {
    "darwin_arm64": "90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945",
    "linux_amd64": "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191",
}
EXPECTED_FLEET_BOT_COUNTS = {
    "target_ecosystem_front_door_bots": 0,
    "transition_freeze_active_bot_cap": 13,
}
# ADR-0010 custody values, pinned here so that editing both manifests together still fails.
CANONICAL_TRADING_REPO = "seathatflowsinourveins/noesis"
CANONICAL_FREEZE_UNTIL_UTC = "2026-12-22T21:00:00Z"
CANONICAL_FREEZE_LIFT_NOT_BEFORE = "2026-12-24"
CANONICAL_FREEZE_LIFT_SIGNAL = "comment on seathatflowsinourveins/noesis#622"
CANONICAL_FREEZE_LIFT_FIRST_LINE = "FREEZE LIFTED: seathatflowsinourveins/noesis#622"
CANONICAL_FREEZE_LIFT_OWNER_CONFIRMATION = "independent_out_of_band"
EXPECTED_FLEET_KEYS = {
    "schema_version",
    "topology",
    "target_ecosystem_front_door_bots",
    "transition_freeze_active_bot_cap",
    "ephemeral_worktree_lifecycle",
    "cold_start_opposite_family_review",
    "deterministic_sensor_gate",
    "mac_broker_ports",
    "lanes",
    "review_plane",
    "pools",
    "local_embeddings",
}
EXPECTED_FLEET_TABLE_KEYS = {
    "lanes": {"harness_l0_l10", "trading_l11"},
    "review_plane": {
        "author_reviewer_rule",
        "same_family_waiver_permitted",
        "cold_start_required",
        "max_fix_rounds",
        "pass_threshold",
    },
    "pools": {"mac", "wsl"},
    "local_embeddings": {"runtime", "endpoint", "model", "local_chat_models"},
}
EXPECTED_FLEET_POOL_KEYS = {
    "mac": {"host", "worker_mode", "primary_models"},
    "wsl": {
        "host",
        "worker_mode",
        "primary_models",
        "trading_repo_isolation",
        "freeze_until_utc",
        "freeze_lift_not_before",
        "freeze_lift_signal",
        "freeze_lift_owner_confirmation",
    },
}
WORKTREE_RULE = (
    "only if it is clean and all its commits are merged or pushed. "
    "Count only commits reachable from a merged PR's final head or a branch or "
    "PR head still on the remote. Keep worktrees with uncommitted or unpushed work "
    "(including ignored results, excluding caches, virtual environments and build output) "
    "and flag them for owner review before removal."
)
REQUIRED_SOUL_BASE_REFS = (
    "AGENTS.md",
    "REVIEW.md",
    "UPSTREAM_MANIFEST.toml",
    "ORCA_FLEET_MANIFEST.toml",
    "just check",
    "MAC_BROKER_PORTS=0",
    "author_family != reviewer_family",
    "**Two-Lane Isolation:** `seathatflowsinourveins/sota-harness` (`L0`–`L10`) and "
    "`seathatflowsinourveins/noesis` (`L11`, ",
    "Execute each task in its own isolated ephemeral worktree. "
    f"Remove it on merge or close (`destroy_on_merge_or_close`) {WORKTREE_RULE}",
)
LEGACY_NEGATIVE_FIXTURE_FILES = {
    "policy/sota_harness.rego",
    "policy/sota_harness_test.rego",
    "rules/zero_legacy_and_self_invention.yml",
    "tests/test_harness_contracts.py",
}
LEGACY_PROSE_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:opus[-_ ]?5[._-]5|sonnet[-_ ]?5[._-]5|fable[-_ ]?5[._-]2|"
    r"gemini[-_ ]?(?:2[._-]5|3[._-]8|4[-_ ]?argon)|gpt[-_ ]?(?:4o|5|6[._-]2)|"
    r"mac-release-hygiene|mac-ci-sec|upstream-converger|"
    r"noesis-ci-medic|noesis-hygiene-sweep|native-agent-stack|"
    r"agy[-_ ]?sota[-_ ]?convergence|mac[-_ ]?sota[-_ ]?ecosystem)(?=$|[^a-z0-9])"
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
MISE_LOCK_PLATFORMS = ("linux-x64", "macos-arm64")
FRONTMATTER_RE = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.DOTALL)
ADR_VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
ADR_UTC_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
REQUIRED_MADR_SECTIONS = (
    "## Context and Problem Statement",
    "## Considered Options",
    "## Decision Outcome",
    "## Consequences",
    "## Primary-Source Evidence",
)
EVIDENCE_HEADING_RE = re.compile(r"^## Primary-Source Evidence[ \t]*$", re.MULTILINE)
ATX_HEADING_RE = re.compile(r"^ {0,3}#{1,6}\s", re.MULTILINE)
# Fences and comments share one alternation so whichever opens first wins; unclosed ones run to EOF.
HIDDEN_MARKDOWN_RE = re.compile(
    r"^ {0,3}(?P<ticks>`{3,})[^`\n]*(?:\n.*?(?:^ {0,3}(?P=ticks)`*[ \t]*$|\Z)|\Z)"
    r"|^ {0,3}(?P<tildes>~{3,})[^\n]*(?:\n.*?(?:^ {0,3}(?P=tildes)~*[ \t]*$|\Z)|\Z)"
    r"|<!--.*?(?:-->|\Z)",
    re.DOTALL | re.MULTILINE,
)
# Readers never see a link reference definition, so all are dropped and citations must be inline.
# One may sit in a list item or quote, and may wrap its destination or title onto the next line.
# Text after the destination that is not a single title makes the line visible prose instead.
LINK_TITLE = r"(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|\((?:\\.|[^()\\\n])*\))"
WRAPPED_LINE = r"[ \t]*\n[ \t]*(?:>[ \t]*)*"
REFERENCE_DEFINITION_RE = re.compile(
    r"^[ \t]*(?:(?:[-*+>]|[0-9]{1,9}[.)])[ \t]*)*\[[^\]]+\]:"
    rf"(?:{WRAPPED_LINE}|[ \t]*)(?:<[^<>\n]*>|[^\s<]\S*)"
    rf"(?:(?:{WRAPPED_LINE}|[ \t]+){LINK_TITLE})?[ \t]*$",
    re.MULTILINE,
)
# The whole authority must be a DNS name (alphabetic-initial TLD) plus an optional ASCII port. It
# must then end at a path, query, fragment, whitespace, EOF, or closing delimiter with no userinfo.
EVIDENCE_CITATION_RE = re.compile(
    r"https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
    r"[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9](?::[0-9]{1,5})?"
    r"(?=[/?#]|[.,;:!]*(?:\s|\Z|[)\]>\"'`|*](?![^\s/?#]*@)))",
    re.ASCII,
)
IPV6_HP_RE = re.compile(r"^\[([^\]]+)\]:(\d+)$")
IPV4_HP_RE = re.compile(r"^([^:]+):(\d+)$")


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _clean_just_env() -> dict[str, str]:
    """Drop the JUST_* variables, because each sets a `just` option, such as JUST_DRY_RUN."""
    return {k: v for k, v in os.environ.items() if not k.startswith("JUST_")}


def _fail_if_git_is_redirected() -> None:
    """Fail if GIT_* variables point git at another index, repository, or worktree than REPO_ROOT's.

    The scan drops GIT_*, so it would otherwise pass without reading the index the caller named.
    Honoring GIT_INDEX_FILE is no safer: git lists a missing index file as an empty one.
    """
    command = ["git", "rev-parse", "--path-format=absolute"]
    command += ["--git-dir", "--git-path", "index", "--show-toplevel"]
    # Compare raw bytes (not text=True) so trailing \r or line-ending tricks cannot compare equal.
    inherited, default = (
        subprocess.run(command, cwd=REPO_ROOT, env=env, capture_output=True, check=False)
        for env in (dict(os.environ), _clean_git_env())
    )
    if (
        default.returncode != 0
        or inherited.returncode != 0
        or not default.stdout
        or inherited.stdout != default.stdout
    ):
        pytest.fail(
            "GIT_* variables redirect git. Unset GIT_INDEX_FILE, GIT_DIR and GIT_WORK_TREE: "
            f"got rc={inherited.returncode} {inherited.stdout!r}, "
            f"expected rc={default.returncode} {default.stdout!r}",
            pytrace=False,
        )
    default_index = default.stdout.decode("utf-8").splitlines()[1]
    raw_index = os.environ.get("GIT_INDEX_FILE")
    if raw_index is not None:
        raw_path = Path(raw_index)
        if (
            raw_index != default_index
            or ".." in raw_path.parts
            or "\r" in raw_index
            or "\n" in raw_index
            or not raw_path.is_file()
            or not os.path.samefile(raw_path, default_index)
        ):
            pytest.fail(
                "GIT_* variables redirect git: GIT_INDEX_FILE does not identify the default index: "
                f"got {raw_index!r}, expected {default_index!r}",
                pytrace=False,
            )


def _git_tracked_entries() -> list[tuple[str, str, str]]:
    """Return (mode, oid, path) for each index entry. Symlinks and unmerged entries fail."""
    _fail_if_git_is_redirected()
    out = subprocess.check_output(
        ["git", "ls-files", "-s", "-z"], cwd=REPO_ROOT, env=_clean_git_env()
    ).decode("utf-8")
    entries: list[tuple[str, str, str]] = []
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, rel = entry.split("\t", 1)
        mode, oid, stage = meta.split(" ")
        if mode == "120000":
            pytest.fail(f"Tracked symlink forbidden: {rel}", pytrace=False)
        if stage != "0":
            pytest.fail(f"Unmerged git index entry: {rel}", pytrace=False)
        entries.append((mode, oid, rel))
    return entries


def _git_tracked_files() -> list[str]:
    return [rel for _, _, rel in _git_tracked_entries()]


def _has_shebang(oid: str, path: Path) -> bool:
    """Check the git blob and, when it exists, the working-tree file."""
    if (
        subprocess.check_output(
            ["git", "cat-file", "blob", oid], cwd=REPO_ROOT, env=_clean_git_env()
        )[:2]
        == b"#!"
    ):
        return True
    if not path.is_file():
        return False
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        return handle.read(2) == b"#!"


def _non_test_script_files() -> list[str]:
    scripts: list[str] = []
    for mode, oid, rel in _git_tracked_entries():
        if rel.startswith("tests/"):
            continue
        path = REPO_ROOT / rel
        assert not path.is_symlink() and path.resolve() == path, (
            f"Tracked file replaced by a symlink: {rel}"
        )
        if (
            mode == "100755"
            or rel.rstrip().lower().endswith(tuple(BANNED_SCRIPT_EXTENSIONS))
            or _has_shebang(oid, path)
        ):
            scripts.append(rel)
    return scripts


def _split_host_port(addr: str) -> tuple[str, int]:
    match = IPV6_HP_RE.match(addr) or IPV4_HP_RE.match(addr)
    if match is None:
        raise ValueError(f"Invalid host:port address: {addr!r}")
    return match.group(1), int(match.group(2))


def _extract_evidence_section(text: str) -> str:
    """Return the visible evidence section, or an empty string when it is missing."""
    visible = HIDDEN_MARKDOWN_RE.sub(" ", text)
    heading = EVIDENCE_HEADING_RE.search(visible)
    if heading is None:
        return ""
    body = visible[heading.end() :]
    following = ATX_HEADING_RE.search(body)
    section = body[: following.start()] if following else body
    return REFERENCE_DEFINITION_RE.sub(" ", section)


def _is_claude_agent_path(rel: str) -> bool:
    # Case-folded because a case-insensitive filesystem loads `.claude/Agents/` as agents too.
    folded = rel.casefold()
    parts = PurePosixPath(folded).parts
    return folded.endswith(".md") and any(
        parts[i : i + 2] == (".claude", "agents") for i in range(len(parts) - 1)
    )


class _StrictSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: _StrictSafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[object, object]:
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"Duplicate YAML mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)
# PyYAML follows YAML 1.1, where 1e3, 089, and 0o17 are text. The tools that read these files follow
# YAML 1.2, where they are numbers. The patterns are from https://yaml.org/spec/1.2.2/#1032-tag-resolution.
_StrictSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:float",
    re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$"),
    list("-+.0123456789"),
)
_StrictSafeLoader.add_implicit_resolver("tag:yaml.org,2002:int", re.compile(r"0o[0-7]+$"), ["0"])


class _GatewaySafeLoader(_StrictSafeLoader):
    """_StrictSafeLoader that accepts only plain base-10 integers and `true` or `false`."""


def _construct_canonical_int(loader: _GatewaySafeLoader, node: yaml.nodes.Node) -> int:
    if (
        isinstance(node, yaml.nodes.ScalarNode)
        and node.style is None
        and re.fullmatch(r"0|[1-9][0-9]*", node.value)
    ):
        return int(node.value)
    raise ValueError(f"Non-canonical YAML integer {node.value!r}")


def _construct_canonical_bool(loader: _GatewaySafeLoader, node: yaml.nodes.Node) -> bool:
    if (
        isinstance(node, yaml.nodes.ScalarNode)
        and node.style is None
        and node.value in ("true", "false")
    ):
        return node.value == "true"
    raise ValueError(f"Non-canonical YAML boolean {node.value!r}")


# Registered here only, so _StrictSafeLoader keeps the defaults for every other YAML file.
_GatewaySafeLoader.add_constructor("tag:yaml.org,2002:int", _construct_canonical_int)
_GatewaySafeLoader.add_constructor("tag:yaml.org,2002:bool", _construct_canonical_bool)


class _AdrFrontmatterSafeLoader(_StrictSafeLoader):
    """_StrictSafeLoader that also rejects timestamps not written as one plain YYYY-MM-DD date."""


def _construct_canonical_date(
    loader: _AdrFrontmatterSafeLoader, node: yaml.nodes.Node
) -> datetime.date:
    if (
        isinstance(node, yaml.nodes.ScalarNode)
        and node.style is None
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}", node.value)
    ):
        return datetime.date.fromisoformat(node.value)
    raise ValueError(f"Expected one YYYY-MM-DD date, got {node.value!r}")


# Registered here only, so _StrictSafeLoader keeps the default timestamps for every other YAML file.
_AdrFrontmatterSafeLoader.add_constructor("tag:yaml.org,2002:timestamp", _construct_canonical_date)


def _loads_json_strict(text: str, label: str) -> object:
    def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON mapping key {key!r} in {label}")
            obj[key] = value
        return obj

    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def _loads_yaml_strict(
    text: str, label: str, loader: type[yaml.SafeLoader] = _StrictSafeLoader
) -> object:
    # A tag such as `!!int` sets the type, whatever the value looks like. No file here needs one.
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if getattr(event, "tag", None) is not None:
            raise ValueError(f"Explicit YAML tag {event.tag!r} in {label}")
    try:
        return yaml.load(text, Loader=loader)  # noqa: S506
    except ValueError as exc:
        raise ValueError(f"{exc} in {label}") from exc


def _parse_frontmatter(
    text: str, label: str, loader: type[yaml.SafeLoader] = _StrictSafeLoader
) -> tuple[dict[str, object], str]:
    """Return the metadata and the body of a Markdown file."""
    assert text.startswith("---\n"), f"Missing YAML frontmatter in {label}"
    match = FRONTMATTER_RE.match(text)
    assert match is not None, f"Unclosed YAML frontmatter in {label}"
    raw_yaml, body = match.groups()
    # An empty first block would make the regex run on to a later `---` line.
    assert re.search(r"^---", raw_yaml, re.MULTILINE) is None, (
        f"Empty or misclosed YAML frontmatter in {label}"
    )
    meta = _loads_yaml_strict(raw_yaml, label, loader=loader)
    assert isinstance(meta, dict), f"Frontmatter must be a mapping in {label}"
    return meta, body


def _validate_adr_frontmatter(text: str, label: str) -> tuple[str, str, str, str, str]:
    """Return the layer, status, version, ISO date, and evidence time of valid ADR frontmatter."""
    metadata, _ = _parse_frontmatter(text, label, loader=_AdrFrontmatterSafeLoader)
    assert set(metadata) == {"status", "version", "date", "evidence_checked_utc", "layer"}, (
        f"Unexpected frontmatter keys in {label}: {sorted(map(str, metadata))}"
    )
    status, layer, date = metadata["status"], metadata["layer"], metadata.get("date")
    version, evidence_checked_utc = metadata["version"], metadata["evidence_checked_utc"]
    assert status == "accepted", f"Status is not accepted in {label}: {status!r}"
    assert isinstance(layer, str) and layer.strip() == layer and bool(layer), (
        f"Invalid layer in {label}: {layer!r}"
    )
    # The loader refuses every timestamp except a plain YYYY-MM-DD. Any other spelling, such as a
    # quoted date without a tag, arrives here as another type. `isinstance` would accept `datetime`.
    assert type(date) is datetime.date, (
        f"Expected one YYYY-MM-DD date in the frontmatter of {label}, got {date!r}"
    )
    assert type(version) is str and ADR_VERSION_RE.fullmatch(version), (
        f"Invalid version in {label}: {version!r}"
    )
    assert type(evidence_checked_utc) is str and ADR_UTC_TIME_RE.fullmatch(evidence_checked_utc), (
        f"Invalid evidence_checked_utc in {label}: {evidence_checked_utc!r}"
    )
    # The pattern alone accepts days and hours that do not exist. Not `fromisoformat`: since Python
    # 3.14, it reads 24:00:00 as the start of the next day.
    try:
        datetime.datetime.strptime(evidence_checked_utc, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"{exc} in {label}") from exc
    return layer, "accepted", version, date.isoformat(), evidence_checked_utc


def _loads_gateway_yaml_strict(text: str, label: str) -> object:
    return _loads_yaml_strict(text, label, _GatewaySafeLoader)


def _exact_type_equal(actual: object, expected: object) -> bool:
    """Compare nested dicts and lists by value and type, so 60 never equals 60.0 or 1 True."""
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, dict) and isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _exact_type_equal(value, expected[key]) for key, value in actual.items()
        )
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact_type_equal(left, right) for left, right in zip(actual, expected, strict=True)
        )
    return actual == expected


def _load_yaml_mapping(rel: str) -> dict[Any, Any]:
    loaded = _loads_yaml_strict((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)
    assert isinstance(loaded, dict), f"{rel} must be a YAML mapping"
    return loaded


def _gateway_hosts_and_ports(rel: str) -> tuple[set[str], set[int]]:
    gw = _load_yaml_mapping(rel)
    assert gw.get("binds") is None, f"Legacy binds[] omits bindAddress in {rel}; use gateways[]"
    # An exact key set also rejects a runtime copy that carries a generated config.session.key.
    assert set(gw["config"]) == {
        "enableIpv6",
        "adminAddr",
        "statsAddr",
        "readinessAddr",
        "logging",
    }, rel
    assert gw["config"]["enableIpv6"] is False, rel
    assert gw["gateways"], f"gateways must be non-empty in {rel}"
    # Only the admin port may be off, and it must be. The others need a host and a port.
    assert gw["config"]["adminAddr"] == "off", rel
    addresses = [gw["config"][key] for key in ("statsAddr", "readinessAddr")]
    addresses += [b["host"] for route in gw["routes"] for b in route.get("backends", [])]
    if "frontendPolicies" in gw:
        addresses.append(gw["frontendPolicies"]["tracing"]["host"])
    pairs = [_split_host_port(address) for address in addresses]
    pairs += [(g["bindAddress"], int(g["port"])) for g in gw["gateways"].values()]
    return {host for host, _ in pairs}, {port for _, port in pairs}


def _banked_gateway_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _load_yaml_mapping(BANKED_GATEWAY)["llm"]["models"]:
        provider, _, model = entry["name"].partition("/")
        assert "*" not in entry["name"], f"Wildcard model route: {entry['name']!r}"
        assert provider == entry["provider"], f"Provider mismatch: {entry['name']!r}"
        pairs.append((provider, model))
    return pairs


def _banked_eval_pairs() -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for entry in _load_yaml_mapping(BANKED_EVAL)["providers"]:
        match = re.fullmatch(r"openai:chat:([^/\s]+)/(\S+)", entry["id"])
        assert match is not None, f"Unexpected banked eval provider: {entry['id']!r}"
        pairs.append((match.group(1), match.group(2)))
    return pairs


def _agent_spec_pair(rel: str) -> tuple[str, str]:
    """The <provider>/<model> pair of an agent spec, sent to the banked gateway."""
    agent = _load_yaml_mapping(rel)["model"]
    assert agent["provider"] == {
        "OpenAICompatible": {
            "name": "banked-gateway",
            "base_url": "http://127.0.0.1:20128/v1",
            "api_key": {"env": "SOTA_GATEWAY_API_KEY"},
        }
    }
    prefix, _, pair = agent["name"].partition(":")
    assert prefix == "openai-chat", f"Unexpected model: {agent['name']!r}"
    provider, _, model = pair.partition("/")
    return provider, model


def _compose_hosts_and_ports(compose: dict[str, Any]) -> list[tuple[str, int]]:
    """Return every published host address and port. Only postgres may publish none."""
    services = compose["services"]
    unknown = set(compose) - {"name", "secrets", "services", "volumes"}
    unknown |= {key for service in services.values() for key in service} - COMPOSE_SERVICE_KEYS
    assert not unknown, f"Unreviewed Compose keys: {sorted(unknown)}"
    portless = [name for name, service in services.items() if not service.get("ports")]
    assert portless == ["postgres"], f"Services without ports: {portless}"
    published = [port for service in services.values() for port in service.get("ports") or []]
    return [(port["host_ip"], int(port["published"])) for port in published]


@functools.cache
def _real_just() -> str:
    """Return the path of `just` itself. A mise shim could put host tools in PATH before a stub."""
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    return subprocess.run(
        [just, "--justfile", "/dev/stdin", "--working-directory", ".", "--evaluate", "path"],
        cwd=REPO_ROOT,
        env=_clean_just_env(),
        input="path := just_executable()\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout


def _stub_parent() -> str | None:
    """Keep stubs in the default temporary folder (`TMPDIR`), unless its path would split PATH."""
    return "/tmp" if os.pathsep in tempfile.gettempdir() else None  # noqa: S108


def _run_just_with_stubs(
    recipe: str,
    stub_dir: Path,
    stubs: dict[str, str],
    env: dict[str, str],
    *args: str,
    host_path: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a recipe with stubs in front of the host's PATH, or with `stub_dir` as the only PATH."""
    with contextlib.ExitStack() as stack:
        effective_dir = stub_dir
        if stubs and host_path and os.pathsep in str(stub_dir):
            # PATH would split this folder, and the host's commands would run instead of the stubs.
            temp = tempfile.TemporaryDirectory(dir=_stub_parent())
            effective_dir = Path(stack.enter_context(temp))
        if stubs or not host_path:
            assert os.pathsep not in str(effective_dir), "PATH would split the stub folder"
        for name, body in stubs.items():
            stub_path = effective_dir / name
            stub_path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
            stub_path.chmod(0o755)
            # PATH lookup skips a stub it cannot execute, and the host's command would run instead.
            assert os.access(stub_path, os.X_OK), (
                f"Stub is not executable (check noexec mount): {stub_path}"
            )
        path = os.environ["PATH"] if host_path else str(effective_dir)
        if stubs and host_path:
            path = f"{effective_dir}{os.pathsep}{path}"
        merged_env = {**_clean_just_env(), **env, "PATH": path}
        # Host shell profiles (e.g., BASH_ENV on WSL) and exported functions must not shadow stubs.
        for name in list(merged_env):
            if name in {"BASH_ENV", "ENV"} or name.startswith("BASH_FUNC_"):
                del merged_env[name]
        return subprocess.run(
            [_real_just(), recipe, *args],
            cwd=REPO_ROOT,
            env=merged_env,
            text=True,
            capture_output=True,
            check=False,
        )


def _validate_claude_settings(cfg: object, label: str) -> None:
    if not isinstance(cfg, dict):
        pytest.fail(f"{label} must be a JSON object", pytrace=False)
    if set(cfg.keys()) != EXPECTED_CLAUDE_SETTINGS_KEYS:
        pytest.fail(
            f"Unexpected top-level keys in {label}: {sorted(cfg.keys())}",
            pytrace=False,
        )
    model_val = cfg["model"]
    if not isinstance(model_val, str) or model_val not in ANTHROPIC_MODELS:
        pytest.fail(f"Disallowed value for 'model' in {label}", pytrace=False)
    if cfg["fastMode"] is not False:
        pytest.fail(f"fastMode must be false in {label}", pytrace=False)
    if cfg["effortLevel"] != "high":
        pytest.fail(f"effortLevel must be 'high' in {label}", pytrace=False)
    for field in ("fallbackModel", "availableModels"):
        vals = cfg[field]
        if (
            not isinstance(vals, list)
            or not vals
            or not all(isinstance(v, str) and v in ANTHROPIC_MODELS for v in vals)
        ):
            pytest.fail(f"Invalid or disallowed entries in {field!r} for {label}", pytrace=False)
    env = cfg["env"]
    if not isinstance(env, dict):
        pytest.fail(f"env must be an object in {label}", pytrace=False)
    if set(env.keys()) != EXPECTED_CLAUDE_ENV_KEYS:
        pytest.fail(
            f"Unexpected or missing env keys in {label}: {sorted(env.keys())!r}",
            pytrace=False,
        )
    for k, v in env.items():
        if not isinstance(v, str) or v not in ANTHROPIC_MODELS:
            pytest.fail(f"Disallowed env value for key {k!r} in {label}", pytrace=False)
    perms = cfg["permissions"]
    if not isinstance(perms, dict):
        pytest.fail(f"permissions must be an object in {label}", pytrace=False)
    if set(perms.keys()) != {"deny"}:
        pytest.fail(
            f"Unexpected permissions keys in {label}: {sorted(perms.keys())!r}",
            pytrace=False,
        )
    deny = perms["deny"]
    if not isinstance(deny, list) or not deny or not all(isinstance(r, str) and r for r in deny):
        pytest.fail(
            f"permissions.deny must be a non-empty list of strings in {label}", pytrace=False
        )
    if any(rule.startswith("Write(") for rule in deny):
        pytest.fail(f"Forbidden Write() rule in permissions.deny for {label}", pytrace=False)
    if not (set(deny) >= REQUIRED_SECRET_DENY_RULES):
        missing = sorted(REQUIRED_SECRET_DENY_RULES - set(deny))
        pytest.fail(f"Missing required secret deny rules in {label}: {missing}", pytrace=False)


def test_strict_loaders_reject_duplicate_keys() -> None:
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict('{"model": "gpt-6.3-astra", "model": "claude-opus-5-6"}', "test.json")
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict(
            '{"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "a", "CLAUDE_CODE_SUBAGENT_MODEL": "b"}}',
            "test-env.json",
        )
    with pytest.raises(ValueError, match="Duplicate JSON mapping key"):
        _loads_json_strict('{"mcpServers": {"xerj": {}, "xerj": {}}}', "test.mcp.json")
    with pytest.raises(ValueError, match="Duplicate YAML mapping key"):
        _loads_yaml_strict("model: gpt-6.3-astra\nmodel: claude-opus-5-6\n", "test.md")
    with pytest.raises(ValueError, match="Duplicate YAML mapping key"):
        _loads_yaml_strict("tools: [Read]\ntools: [Bash]\n", "test-tools.md")


def test_is_claude_agent_path_handles_newlines_and_nesting() -> None:
    assert _is_claude_agent_path(".claude/agents/a\nb.md")
    assert _is_claude_agent_path("pkg/.claude/agents/sub/x.md")
    assert _is_claude_agent_path(".Claude/Agents/x.MD")
    assert not _is_claude_agent_path(".claude/agents/readme.txt")
    assert not _is_claude_agent_path("docs/agents/foo.md")


def test_split_host_port_supports_ipv4_and_ipv6() -> None:
    assert _split_host_port("127.0.0.1:15020") == ("127.0.0.1", 15020)
    assert _split_host_port("[::1]:15020") == ("::1", 15020)


def test_zero_non_test_scripts() -> None:
    scripts = _non_test_script_files()
    assert scripts == [], f"Unexpected non-test script files: {scripts}"


def test_script_detector_flags_every_banned_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path.resolve()
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", repo)
    for key in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(key, raising=False)
    (repo / "tests").mkdir()
    scripts = {
        "blob-shebang": "#!/bin/sh\n",
        "executable": "x\n",
        "UPPER.PY": "x\n",
        "mod.mts": "x\n",
        "mod.cts": "x\n",
        "line-break.py\n": "x\n",
    }
    clean = {"clean.txt": "x\n#!/bin/sh\n", "worktree-shebang": "x\n", "tests/t.sh": "#!/bin/sh\n"}
    for rel, text in (scripts | clean).items():
        (repo / rel).write_text(text, encoding="utf-8")
    clean_env = _clean_git_env()
    subprocess.run(["git", "init", "-q"], cwd=repo, env=clean_env, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, env=clean_env, check=True)
    subprocess.run(
        ["git", "update-index", "--chmod=+x", "executable"],
        cwd=repo,
        env=clean_env,
        check=True,
    )
    assert sorted(_non_test_script_files()) == sorted(scripts)
    (repo / "blob-shebang").write_text("x\n", encoding="utf-8")
    (repo / "worktree-shebang").write_text("#!/bin/sh\n", encoding="utf-8")
    assert sorted(_non_test_script_files()) == sorted([*scripts, "worktree-shebang"])


def test_script_detector_refuses_a_redirected_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, other = tmp_path.resolve() / "repo", tmp_path.resolve() / "other"
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", repo)
    clean_env = _clean_git_env()
    for folder in (repo, other):
        folder.mkdir()
        (folder / "clean.txt").write_text("x\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=folder, env=clean_env, check=True)
        subprocess.run(["git", "add", "clean.txt"], cwd=folder, env=clean_env, check=True)
    # Staged only in the alternate index, so the default index still looks clean.
    alternate = tmp_path.resolve() / "alternate-index"
    alternate_env = {**clean_env, "GIT_INDEX_FILE": str(alternate)}
    (repo / "tool.sh").write_text("echo hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "tool.sh"], cwd=repo, env=alternate_env, check=True)
    (repo / "tool.sh").unlink()
    listed = subprocess.check_output(["git", "ls-files"], cwd=repo, env=alternate_env, text=True)
    assert listed == "tool.sh\n"

    # Git hooks set these variables to the default paths, which must keep working.
    defaults = {"GIT_DIR": repo / ".git", "GIT_INDEX_FILE": repo / ".git/index"}
    for name in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"):
        monkeypatch.delenv(name, raising=False)
    assert _non_test_script_files() == []
    for name, value in defaults.items():
        with monkeypatch.context() as patch:
            patch.setenv(name, str(value))
            assert _non_test_script_files() == [], name
    for name, value in (
        ("GIT_INDEX_FILE", alternate),
        ("GIT_INDEX_FILE", tmp_path / "missing-index"),
        ("GIT_INDEX_FILE", f"{repo / '.git/index'}\r"),
        ("GIT_INDEX_FILE", f"{repo / '.git/missing/../index'}"),
        ("GIT_DIR", other / ".git"),
        ("GIT_DIR", tmp_path / "missing-dir"),
        ("GIT_WORK_TREE", other),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(name, str(value))
            with pytest.raises(pytest.fail.Exception, match="GIT_\\* variables redirect git"):
                _non_test_script_files()


def test_governance_docs_enforce_evidence_and_script_ban() -> None:
    extensions = ".py, .sh, .bash, .zsh, .js, .mjs, .cjs, .ts, .mts, .cts, .rb, .pl"
    assert set(extensions.split(", ")) == BANNED_SCRIPT_EXTENSIONS
    script_ban = (extensions, "#!", "100755", "wrappers", "outside tests/")
    evidence = ("primary source", "createdAt/published_at", "SPDX license", "falsification table")
    for rel in ("AGENTS.md", "REVIEW.md", "HANDOFF_BOOTSTRAP.md", "configs/fleet/SOUL_BASE.md"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        text = text.replace("`", "").replace("rimary-source", "rimary source").lower()
        for phrase in (*script_ban, *evidence):
            assert phrase.lower() in text, f"Missing {phrase!r} in {rel}"


def test_governance_docs_keep_the_freeze_date_and_review_limits() -> None:
    for rel, phrases in (
        (
            "AGENTS.md",
            (f"under freeze until `{CANONICAL_FREEZE_LIFT_NOT_BEFORE}` at the earliest",),
        ),
        (
            "REVIEW.md",
            (
                "`same_family_waiver_permitted = false`",
                "`max_fix_rounds = 2`",
                "(never `--admin`, never `--no-verify`, never force-push)",
            ),
        ),
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for phrase in phrases:
            assert phrase in text, f"Missing {phrase!r} in {rel}"


def test_governance_docs_require_direct_upstream_use_in_every_lane() -> None:
    fleet = tomllib.loads(
        (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    # The bracket after the last lane is checked, so a longer lane name can't match.
    rule = (
        "install, integrate, and reference verified SOTA upstream frameworks directly "
        f"(never reimplement or wrap them) in every lane ({', '.join(fleet['lanes'])})"
    )
    for rel in ("AGENTS.md", "REVIEW.md", "HANDOFF_BOOTSTRAP.md"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8").replace("`", "").lower()
        for phrase in (
            rule,
            QUALITY_MAINTENANCE_POLICY,
            "license_notes",
            "[quality_maintenance_firewall]",
        ):
            # The leading boundary keeps a longer word such as `reinstall` from matching.
            assert re.search(rf"(?<![a-z0-9_]){re.escape(phrase.lower())}", text), (
                f"Missing {phrase!r} in {rel}"
            )


def test_removed_third_lane_stays_out_of_tracked_files() -> None:
    # Bracketed letters keep this pattern from matching itself, so this file is scanned too.
    removed = re.compile(
        r"(?i)(?:(?<![a-z])[a]telier(?![a-z])|air[-_ ]?gapped[-_ ]personal"
        r"|(?<![a-z0-9])(?:[t]hree|[3])[-_ ]lanes?(?![a-z0-9]))"
    )
    hits: list[str] = []
    for rel in _git_tracked_files():
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for number, line in enumerate([rel, *text.splitlines()]):
            hits += [f"{rel}:{number}:{match.group(0)}" for match in removed.finditer(line)]
    assert hits == [], f"Removed third lane found in tracked files (line 0 is the path): {hits}"


@dataclasses.dataclass
class _Cell:
    """A table cell: each inline tag it opens, and each run of text with the tags around it."""

    tag: str
    opened_tags: list[str] = dataclasses.field(default_factory=list)
    parts: list[tuple[tuple[str, ...], str]] = dataclasses.field(default_factory=list)
    href: str | None = None

    @property
    def text(self) -> str:
        return "".join(text for _, text in self.parts)

    def is_only(self, *tags: str) -> bool:
        """Return whether the cell is one run of text inside exactly these tags."""
        return self.opened_tags == list(tags) and [scope for scope, _ in self.parts] == [tags]


class _TableParser(HTMLParser):
    """Collect the table cells in rendered HTML, and refuse nested or misplaced table parts."""

    PARENTS: dict[str, tuple[str | None, ...]] = {
        "table": (None,),
        "thead": ("table",),
        "tbody": ("table",),
        "tr": ("thead", "tbody"),
        "th": ("tr",),
        "td": ("tr",),
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables = 0
        self.rows: dict[str, list[list[_Cell]]] = {"thead": [], "tbody": []}
        self.open_tags: list[str] = []
        self.inline_stack: list[str] = []
        self.cell: _Cell | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # A browser keeps the first of two equal attributes, but `dict(attrs)` keeps the last.
        names = [name for name, _ in attrs]
        assert len(names) == len(set(names)), f"Duplicate HTML attribute on <{tag}>: {attrs}"
        if tag in self.PARENTS:
            assert not self.inline_stack, f"Unexpected <{tag}> inside <{self.inline_stack[-1]}>"
            parent = self.open_tags[-1] if self.open_tags else None
            assert parent in self.PARENTS[tag], f"Unexpected <{tag}> inside <{parent}>"
            self.open_tags.append(tag)
            if tag == "table":
                self.tables += 1
            elif tag == "tr":
                self.rows[self.open_tags[-2]].append([])
            elif tag in ("th", "td"):
                self.cell = _Cell(tag)
                self.rows[self.open_tags[-3]][-1].append(self.cell)
        elif self.cell:
            self.cell.opened_tags.append(tag)
            self.inline_stack.append(tag)
            if tag == "a":
                self.cell.href = dict(attrs).get("href")
        else:
            assert not self.open_tags, f"Unexpected <{tag}> in a table outside its cells"

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # The default would also call `handle_endtag`, but a browser ignores the slash in `<a/>`.
        assert tag not in self.PARENTS and not self.open_tags, f"Self-closing <{tag}/> in a table"
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.PARENTS:
            assert not self.inline_stack, f"Unclosed {self.inline_stack} before </{tag}>"
            assert self.open_tags and self.open_tags.pop() == tag, f"Unexpected </{tag}>"
            self.cell = None
        elif self.cell:
            assert self.inline_stack and self.inline_stack.pop() == tag, f"Unexpected </{tag}>"

    def handle_data(self, data: str) -> None:
        if self.cell:
            scope = tuple(self.inline_stack)
            # The parser can split one run of text, for example at a character reference.
            if self.cell.parts and self.cell.parts[-1][0] == scope:
                data = self.cell.parts.pop()[1] + data
            self.cell.parts.append((scope, data))
        else:
            assert not self.open_tags or not data.strip(), f"Text outside table cells: {data!r}"


def _render_adr_catalog_rows(catalog: str) -> list[list[_Cell]]:
    """Return the body rows of the one table that Zensical renders from CATALOG.md."""
    # `render` reads the module-global config that `parse_config` replaces, so parse it every time.
    # Each pytest-xdist worker is a separate process, and no other test uses that global.
    parse_config(str(REPO_ROOT / "zensical.toml"))
    parser = _TableParser()
    parser.feed(render(catalog, "adrs/CATALOG.md", "adrs/CATALOG.html")["content"])
    # With `convert_charrefs`, the parser holds back trailing text until it is closed.
    parser.close()
    assert parser.tables == 1, f"Expected one CATALOG.md table, got {parser.tables}"
    assert not parser.open_tags, f"Unclosed table parts in CATALOG.md: {parser.open_tags}"
    head, body = parser.rows["thead"], parser.rows["tbody"]
    names = ("ID", "Layer", "Status", "Version", "Title", "Date", "Evidence Checked (UTC)")
    assert [[(cell.tag, cell.opened_tags, cell.parts) for cell in row] for row in head] == [
        [("th", [], [((), name)]) for name in names]
    ], f"Unexpected CATALOG.md table header: {head}"
    assert len(body) == 10, f"Expected exactly 10 CATALOG.md rows, got {len(body)}"
    for row in body:
        assert [cell.tag for cell in row] == ["td"] * 7, f"Malformed CATALOG.md row: {row}"
        adr, layer, status, version, title, date, evidence_checked_utc = row
        assert (
            adr.is_only("a")
            and re.fullmatch(r"ADR-[0-9]{4}", adr.text)
            and adr.href
            and adr.href.startswith(f"{adr.text}-")
        ), f"CATALOG.md ID / link mismatch: {adr}"
        # Text alone would hide markup that changes the meaning, such as a struck-through status.
        assert (
            layer.is_only("code")
            and status.is_only()
            and version.is_only("code")
            and title.is_only()
            and date.is_only("code")
            and evidence_checked_utc.is_only("code")
        ), f"Unexpected markup in CATALOG.md row: {row}"
        assert title.text.strip(), f"Empty CATALOG.md title: {row}"
    return body


def _check_adr_catalog(catalog: str) -> None:
    expected = [
        (adr.name, *_validate_adr_frontmatter(adr.read_text(encoding="utf-8"), adr.name))
        for adr in sorted((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))
    ]
    rows = [
        (adr.href, layer.text, status.text, version.text, date.text, evidence_checked_utc.text)
        for adr, layer, status, version, _, date, evidence_checked_utc in _render_adr_catalog_rows(
            catalog
        )
    ]
    assert rows == expected, "CATALOG.md / ADR drift"


def test_bounded_ten_madr_adrs() -> None:
    adrs = sorted((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))
    assert len(adrs) == 10, f"Expected exactly 10 ADRs, got {len(adrs)}"
    # Git also lists files in subfolders, such as docs/adrs/ADR-0003-notes/bind.md.
    tracked = [
        p for p in _git_tracked_files() if p.startswith("docs/adrs/ADR-") and p.endswith(".md")
    ]
    assert sorted(tracked) == [f"docs/adrs/{adr.name}" for adr in adrs]
    for idx, adr in enumerate(adrs, start=1):
        assert adr.name.startswith(f"ADR-{idx:04d}-"), f"Misnumbered ADR: {adr.name}"
        text = adr.read_text(encoding="utf-8")
        for section in REQUIRED_MADR_SECTIONS:
            assert section in text, f"Missing MADR 4.0 section {section!r} in {adr.name}"
        assert EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), (
            f"Missing visible https:// upstream citation in {adr.name}"
        )
    _check_adr_catalog((REPO_ROOT / "docs" / "adrs" / "CATALOG.md").read_text(encoding="utf-8"))


def _catalog_fixture() -> str:
    """Build a catalog from the ADRs that ends at its last row, whatever CATALOG.md adds there."""
    rows = []
    for idx, adr in enumerate(sorted((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md")), start=1):
        text = adr.read_text(encoding="utf-8")
        layer, status, version, date, evidence_checked_utc = _validate_adr_frontmatter(
            text, adr.name
        )
        # Fixed plain titles, so Markdown in an ADR heading cannot change what the tests check.
        adr_id, title = f"ADR-{idx:04d}", f"Decision {idx:02d}"
        rows.append(
            f"| [{adr_id}]({adr.name}) | `{layer}` | {status} | `{version}` | {title} "
            f"| `{date}` | `{evidence_checked_utc}` |"
        )
    header = (
        "| ID | Layer | Status | Version | Title | Date | Evidence Checked (UTC) |\n"
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
    )
    return "\n".join(("# ADR Catalog\n\nOne row for each ADR.\n", header, *rows))


def test_adr_catalog_accepts_a_footer_paragraph() -> None:
    fixture = _catalog_fixture()
    _check_adr_catalog(fixture)
    _check_adr_catalog(f"{fixture}\n\nDates are UTC.\n")


def test_adr_catalog_rejects_malformed_rendered_tables() -> None:
    catalog = _catalog_fixture()
    intro, table = catalog.split("\n\n| ID |")
    table = f"| ID |{table}"
    row = next(line for line in table.splitlines() if line.startswith("| [ADR-0009]"))
    link, layer, status, version, title, date, evidence_checked_utc = (
        cell.strip() for cell in row.strip("|").split("|")
    )
    href = link.partition("(")[2].removesuffix(")")
    duplicate = "  " + row.replace("| accepted |", "| proposed |")
    assert "| proposed |" in duplicate

    def with_cell(old: str, new: str) -> str:
        assert row.count(f"| {old} |") == 1
        return catalog.replace(row, row.replace(f"| {old} |", f"| {new} |"))

    for broken, error in (
        (catalog.replace(row, f"\n{row}"), "exactly 10 CATALOG.md rows, got 8"),
        (catalog.replace(row, f"{row}\n{duplicate}"), "exactly 10 CATALOG.md rows, got 11"),
        (f"{catalog}\n{duplicate}\n", "exactly 10 CATALOG.md rows, got 11"),
        (f"{intro}\n{table}", "one CATALOG.md table, got 0"),
        (f"{intro}\n\u00a0\n{table}", "one CATALOG.md table, got 0"),
        (f"{catalog}\nDates are UTC.\n", "exactly 10 CATALOG.md rows, got 11"),
        (f"{catalog}\n\u00a0\nDates are UTC.\n", "exactly 10 CATALOG.md rows, got 12"),
        (f"{intro}\n\n```\n{table}\n```\n", "one CATALOG.md table, got 0"),
        (f"{catalog}\n\n{table}\n", "one CATALOG.md table, got 2"),
        (catalog.replace("| Status |", "| ~~Status~~ |"), "Unexpected CATALOG.md table header"),
        (with_cell(link, f"see {link}"), "ID / link mismatch"),
        (with_cell(link, link.replace("[ADR-0009]", "[ADR-0008]")), "ID / link mismatch"),
        (
            with_cell(link, f'<a href="ADR-0002-x.md" href="{href}">ADR-0009</a>'),
            "Duplicate HTML attribute on <a>",
        ),
        (with_cell(layer, "L`9`"), "Unexpected markup"),
        (with_cell(status, f"~~{status}~~"), "Unexpected markup"),
        (with_cell(status, f"{status}<span></span>"), "Unexpected markup"),
        (with_cell(version, version.strip("`")), "Unexpected markup"),
        (with_cell(version, f"~~{version}~~"), "Unexpected markup"),
        (with_cell(title, f"~~{title}~~"), "Unexpected markup"),
        (with_cell(date, date.strip("`")), "Unexpected markup"),
        (with_cell(evidence_checked_utc, evidence_checked_utc.strip("`")), "Unexpected markup"),
        (with_cell(evidence_checked_utc, f"~~{evidence_checked_utc}~~"), "Unexpected markup"),
        (with_cell(status, "proposed"), "ADR drift"),
        (with_cell(layer, "`L8`"), "ADR drift"),
        (with_cell(version, "`0.0.0`"), "ADR drift"),
        (with_cell(evidence_checked_utc, "`2026-12-29T00:00:00Z`"), "ADR drift"),
    ):
        assert broken != catalog
        with pytest.raises(AssertionError, match=error):
            _check_adr_catalog(broken)


@pytest.mark.parametrize(
    ("html", "error"),
    [
        ("<table><tbody><tr><td><table>", "Unexpected <table> inside <td>"),
        ("<table><tbody><tr><td><b><table>", "Unexpected <table> inside <b>"),
        (
            '<a href="ADR-0002-x.md" href="ADR-0001-x.md">ADR-0001</a>',
            "Duplicate HTML attribute on <a>",
        ),
        ("<table><tbody><tr><td><a/>x</td>", "Self-closing <a/> in a table"),
        ("<table><tbody><tr><td/>", "Self-closing <td/> in a table"),
        ("<table><tbody><tr><td><a>x</td>", "Unclosed .* before </td>"),
        ("<table><tbody><tr><td><a><b>x</a></b></td>", "Unexpected </a>"),
        ("<table><tbody><tr><td>x</a></td>", "Unexpected </a>"),
    ],
)
def test_table_parser_rejects_malformed_html(html: str, error: str) -> None:
    with pytest.raises(AssertionError, match=error):
        _TableParser().feed(html)


def test_adr_catalog_decodes_character_references() -> None:
    catalog = _catalog_fixture()
    title = "Decision 09"
    assert catalog.count(title) == 1
    escaped = catalog.replace(title, "Logs &amp; Docs &#8212; &lt;strict&gt;")
    assert _render_adr_catalog_rows(escaped)[8][4].text == "Logs & Docs \u2014 <strict>"


VALID_ADR_FRONTMATTER = (
    '---\nstatus: accepted\nversion: "1.0.0"\ndate: 2026-12-23\n'
    'evidence_checked_utc: "2026-12-23T00:00:00Z"\nlayer: L0\n---\n\n# ADR\n'
)


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("status: accepted\n", "", "Unexpected frontmatter keys"),
        ("status: accepted", "status: proposed", "Status is not accepted"),
        ('version: "1.0.0"\n', "", "Unexpected frontmatter keys"),
        ('version: "1.0.0"', "version: 1.0", "Invalid version"),
        ('version: "1.0.0"', "version: 123", "Invalid version"),
        ('version: "1.0.0"', 'version: "01.0.0"', "Invalid version"),
        ('version: "1.0.0"', 'version: "v1.0.0"', "Invalid version"),
        ("layer: L0", 'layer: ""', "Invalid layer"),
        ("layer: L0", "layer:", "Invalid layer"),
        ("layer: L0", 'layer: " L0"', "Invalid layer"),
        ("layer: L0", "layer: L0\nowner: x", "Unexpected frontmatter keys"),
        ("date: 2026-12-23", 'date: "2026-12-23"', "Expected one YYYY-MM-DD date"),
        ("date: 2026-12-23", "date: 20261223", "Expected one YYYY-MM-DD date"),
        ("date: 2026-12-23", "date: 2026-1-5", "Expected one YYYY-MM-DD date"),
        ("date: 2026-12-23", "date: 2026-12-23\n  00:00:00", "Expected one YYYY-MM-DD date"),
        ("date: 2026-12-23", "date: !!timestamp 2026-1-5", "Explicit YAML tag"),
        ("date: 2026-12-23", 'date: !!timestamp "2026-12-23"', "Explicit YAML tag"),
        ("date: 2026-12-23", "date: 2026-02-30", "day .* in ADR-test.md"),
        ("date: 2026-12-23", "date: 2026-12-23\ndate: 2026-12-23", "Duplicate YAML mapping key"),
        ('evidence_checked_utc: "2026-12-23T00:00:00Z"\n', "", "Unexpected frontmatter keys"),
        ('"2026-12-23T00:00:00Z"', "2026-12-23T00:00:00Z", "Expected one YYYY-MM-DD date"),
        ('"2026-12-23T00:00:00Z"', '"2026-12-23T00:00:00"', "Invalid evidence_checked_utc"),
        ('"2026-12-23T00:00:00Z"', '"2026-02-30T00:00:00Z"', "day .* in ADR-test.md"),
        ('"2026-12-23T00:00:00Z"', '"2026-12-23T24:00:00Z"', "T24:00:00Z.* in ADR-test.md"),
        (
            '"2026-12-23T00:00:00Z"',
            '"\u0662\u0660\u0662\u0666-12-23T00:00:00Z"',
            "Invalid evidence_checked_utc",
        ),
        (
            'status: accepted\nversion: "1.0.0"\ndate: 2026-12-23\n'
            'evidence_checked_utc: "2026-12-23T00:00:00Z"\nlayer: L0\n',
            "",
            "Empty or misclosed",
        ),
        ("---\nstatus", "status", "Missing YAML frontmatter"),
    ],
)
def test_malformed_adr_frontmatter_is_refused(old: str, new: str, error: str) -> None:
    assert VALID_ADR_FRONTMATTER.count(old) == 1
    # The body repeats valid lines, so a check that searches the whole file would accept them.
    body = (
        '\nstatus: accepted\nversion: "1.0.0"\ndate: 2026-12-23\n'
        'evidence_checked_utc: "2026-12-23T00:00:00Z"\nlayer: L0\n---\n'
    )
    text = VALID_ADR_FRONTMATTER.replace(old, new) + body
    with pytest.raises((AssertionError, ValueError), match=error):
        _validate_adr_frontmatter(text, "ADR-test.md")


def test_valid_adr_frontmatter_spellings_are_accepted(tmp_path: Path) -> None:
    expected = ("L0", "accepted", "1.0.0", "2026-12-23", "2026-12-23T00:00:00Z")
    quoted = VALID_ADR_FRONTMATTER.replace("status: accepted", 'status: "accepted"')
    commented = VALID_ADR_FRONTMATTER.replace("2026-12-23\n", "2026-12-23 # decision day\n")
    crlf = tmp_path / "ADR-crlf.md"
    crlf.write_bytes(VALID_ADR_FRONTMATTER.replace("\n", "\r\n").encode())
    # `read_text` normalizes the line endings, as it does for the tracked ADRs.
    for text in (VALID_ADR_FRONTMATTER, quoted, commented, crlf.read_text(encoding="utf-8")):
        assert _validate_adr_frontmatter(text, "ADR-test.md") == expected


def _nav_entries(node: object) -> list[str]:
    """Return every page path in a zensical `nav`, at any depth."""
    if isinstance(node, str):
        return [node]
    assert isinstance(node, (dict, list)), f"Unexpected nav node: {node!r}"
    children = node.values() if isinstance(node, dict) else node
    return [entry for child in children for entry in _nav_entries(child)]


def test_zensical_nav_entries_exist() -> None:
    # Zensical's own parser: the nav uses TOML 1.1 multi-line inline tables, which tomllib rejects.
    config = tomli.loads((REPO_ROOT / "zensical.toml").read_text(encoding="utf-8"))
    entries = _nav_entries(config["project"]["nav"])
    assert entries, "zensical.toml nav must list at least one page"
    docs_dir = (REPO_ROOT / "docs").resolve()
    pages = {entry: (docs_dir / entry).resolve() for entry in entries}
    outside = [entry for entry, page in pages.items() if not page.is_relative_to(docs_dir)]
    assert outside == [], f"zensical.toml nav names pages outside docs/: {outside}"
    missing = [entry for entry, page in pages.items() if not page.is_file()]
    assert missing == [], f"zensical.toml nav names missing pages: {missing}"


def test_evidence_section_citation_helper_rejects_false_positives() -> None:
    heading = "# ADR\n\n## Primary-Source Evidence"
    link = "https://github.com/jdx/mise"
    accepted = {
        "valid citation": f"{heading}\n\n| [mise]({link}) | MIT |\n",
        "trailing whitespace on heading": f"{heading} \t\n\n{link}\n",
        "citation after a closed fence": f"{heading}\n\n```sh\n# note\n```\n\n{link}\n",
        "citation after a closed comment": f"{heading}\n\n<!-- note -->\n{link}\n",
        "numeric port": f"{heading}\n\nhttps://example.org:8443/x\n",
        "citation at end of file": f"{heading}\n\nhttps://example.org",
        "visible link after a definition": f"{heading}\n\n[unused]: {link}\n[mise]({link})\n",
        "visible link before a definition": f"{heading}\n\n[mise]({link})\n\n[unused]: {link}\n",
        "bold link without a path": f"{heading}\n\n**[x](https://example.org)** is pinned.\n",
        "compact table cell": f"{heading}\n\n|[x](https://example.org)|MIT|\n",
        "italic bare link": f"{heading}\n\n*https://example.org*\n",
        "bold bare link": f"{heading}\n\n**https://example.org**\n",
        "prose after a label": f"{heading}\n\n[Source]: see [mise](https://example.org/docs)\n",
    }
    for ending in (")", ".", ",", ";", "]", ").", "],"):
        accepted[f"host followed by {ending!r}"] = f"{heading}\n\nhttps://example.org{ending}\n"
    rejected = {
        "missing section": f"# ADR\n\n## Consequences\n\n{link}\n",
        "bare scheme": f"{heading}\n\nhttps://\n",
        "hostname without a dot": f"{heading}\n\nhttps://localhost/x\n",
        "only in a comment": f"{heading}\n\n<!--\n{link}\n-->\n",
        "only in an unclosed comment": f"{heading}\n\n<!-- {link}\n",
        "only in a backtick fence": f"{heading}\n\n```text\n{link}\n```\n",
        "only in a tilde fence": f"{heading}\n\n~~~\n{link}\n~~~\n",
        "only in an unclosed fence": f"{heading}\n\n```\n{link}\n",
        "section only in a fence": f"# ADR\n\n```\n## Primary-Source Evidence\n{link}\n```\n",
        "under an adjacent h1": f"{heading}\n# Other\n{link}\n",
        "under an adjacent h2": f"{heading}\n## Other\n{link}\n",
        "under an adjacent h3": f"{heading}\n### Other\n{link}\n",
        "inside an adjacent heading": f"{heading}\n### {link}\n",
        "under an indented heading": f"{heading}\n   ## Other\n{link}\n",
        "backtick fence with a mixed closer": f"{heading}\n\n```\n```~\n{link}\n```\n",
        "tilde fence with a mixed closer": f"{heading}\n\n~~~\n~~~`\n{link}\n~~~\n",
        "only in a definition": f"{heading}\n\n[unused]: https://example.org/docs\n",
        "only in an indented definition": f"{heading}\n\n   [unused]: <{link}>\n",
        "only in a list item definition": f"{heading}\n\n- [unused]: {link}\n1. [other]: {link}\n",
        "only in a quoted definition": f"{heading}\n\n> [unused]: {link}\n",
        "definition with a wrapped destination": f"{heading}\n\n[unused]:\n  {link}\n",
        "wrapped destination and title": f'{heading}\n\n[unused]:\n  {link} "Docs"\n',
        "wrapped quoted definition": f"{heading}\n\n> [unused]:\n>   https://example.org/docs\n",
        "wrapped trailing space": f"{heading}\n\n[unused]:\n  https://example.org/docs   \n",
        "definition with a title": f'{heading}\n\n[unused]: {link} "Docs"  \n',
        "definition with a wrapped title": f'{heading}\n\n[unused]: /docs\n  "See {link}"\n',
    }
    for authority in (
        "127.0.0.1",
        "999.999.999.999",
        "example.org@localhost",
        "example.org:443@localhost",
        "example.org_bad",
        "example.org:bad",
        "example.org:80bad",
        "example.org.123",
        "example.org*info@127.0.0.1",
        "example.org(foo)@localhost",
        "example.org)@localhost",
        "example.org:\uff11\uff12\uff13",
        "example.org:123456",
    ):
        rejected[f"authority {authority}"] = f"{heading}\n\nhttps://{authority}\n"
        rejected[f"authority {authority} with path"] = f"{heading}\n\nhttps://{authority}/x\n"
    for label, text in accepted.items():
        assert EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), label
    for label, text in rejected.items():
        assert not EVIDENCE_CITATION_RE.search(_extract_evidence_section(text)), label


def test_configs_parse_and_stay_loopback_only() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["adr_count"] == 10
    assert type(manifest["mac_broker_ports"]) is int and manifest["mac_broker_ports"] == 0
    assert manifest["loopback_only_bind"] == "127.0.0.1"
    fm = manifest["frontier_models"]
    assert fm["anthropic_primary"] in ANTHROPIC_MODELS
    assert fm["anthropic_companion"] in ANTHROPIC_MODELS
    assert fm["openai_primary"] in OPENAI_MODELS
    assert fm["google_primary"] in GOOGLE_MODELS
    assert fm["google_long_horizon"] in GOOGLE_MODELS
    assert fm["google_fast"] in GOOGLE_MODELS
    assert fm["google_executor"] in EXECUTOR_MODELS
    assert fm["local_embedding_only"] in EMBEDDING_MODELS

    claude = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    _validate_claude_settings(claude, "configs/claude/settings.template.json")

    codex = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    assert codex["model"] in OPENAI_MODELS
    assert codex["agents"]["default_subagent_model"] in OPENAI_MODELS
    assert codex["model_reasoning_effort"] == "high"
    assert codex["service_tier"] == "default"
    assert codex["approvals_reviewer"] == fm["openai_approvals_reviewer"] == "user"
    assert codex["features"]["fast_mode"] is False

    tomllib.loads(
        (REPO_ROOT / "configs" / "fnox" / "fnox.template.toml").read_text(encoding="utf-8")
    )
    fleet_text = (REPO_ROOT / "configs/fleet/ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    assert (
        "# Remove only clean worktrees with all commits merged or pushed. "
        "Keep and flag others for owner review."
    ) in fleet_text.splitlines()
    fleet = tomllib.loads(fleet_text)
    l2 = manifest["layers"]["L2"]
    l10_l11 = manifest["layers"]["L10_L11"]
    assert fleet.keys() == EXPECTED_FLEET_KEYS
    for table, expected_keys in EXPECTED_FLEET_TABLE_KEYS.items():
        assert fleet[table].keys() == expected_keys, f"Unexpected keys in [{table}]"
    for pool_name, expected_keys in EXPECTED_FLEET_POOL_KEYS.items():
        pool_keys = fleet["pools"][pool_name].keys()
        assert pool_keys == expected_keys, f"Unexpected keys in [pools.{pool_name}]"
    assert fleet["schema_version"] == "3.0.0"
    assert "lead" not in fleet
    assert "lead" not in fleet["pools"]["wsl"]
    assert "active_bot_cap" not in fleet
    assert "fleet_active_bots" not in l2
    assert fleet["topology"] == "stateless_ephemeral_workers"
    assert l2["fleet_topology"] == fleet["topology"]
    # bool is an int subclass and True == 1, so counts are checked by exact type as well as value.
    for key, expected in EXPECTED_FLEET_BOT_COUNTS.items():
        assert type(fleet[key]) is int and fleet[key] == expected, f"Fleet drift: {key}"
        assert type(l2[key]) is int and l2[key] == fleet[key], f"[layers.L2] drift: {key}"
    assert fleet["ephemeral_worktree_lifecycle"] == "destroy_on_merge_or_close"
    assert fleet["cold_start_opposite_family_review"] is True
    assert fleet["deterministic_sensor_gate"] == "just check"
    assert type(fleet["mac_broker_ports"]) is int and fleet["mac_broker_ports"] == 0

    lanes = fleet["lanes"]
    assert lanes["harness_l0_l10"] == "seathatflowsinourveins/sota-harness"
    assert lanes["harness_l0_l10"] == f"{manifest['owner']}/sota-harness"
    assert lanes["trading_l11"] == CANONICAL_TRADING_REPO

    review = fleet["review_plane"]
    assert review["author_reviewer_rule"] == "author_family != reviewer_family"
    assert review["same_family_waiver_permitted"] is False
    assert review["cold_start_required"] is True
    assert type(review["max_fix_rounds"]) is int and review["max_fix_rounds"] == 2
    assert review["pass_threshold"] == "P0=0 AND P1=0"  # noqa: S105

    for pool_name in ("mac", "wsl"):
        pool = fleet["pools"][pool_name]
        assert pool["worker_mode"] == "ephemeral_worktree"
        assert isinstance(pool["primary_models"], list) and pool["primary_models"]
        for model in pool["primary_models"]:
            assert model in CHAT_FRONTIER_MODELS
    wsl = fleet["pools"]["wsl"]
    assert fleet["pools"]["mac"]["host"] == "darwin-arm64"
    assert wsl["host"] == "linux-x86_64"
    assert l10_l11["trading_repo"] == CANONICAL_TRADING_REPO
    assert wsl["trading_repo_isolation"] == CANONICAL_TRADING_REPO
    for custody in (l10_l11, wsl):
        assert custody["freeze_until_utc"] == CANONICAL_FREEZE_UNTIL_UTC
        assert custody["freeze_lift_not_before"] == CANONICAL_FREEZE_LIFT_NOT_BEFORE
        assert custody["freeze_lift_signal"] == CANONICAL_FREEZE_LIFT_SIGNAL
        assert custody["freeze_lift_owner_confirmation"] == CANONICAL_FREEZE_LIFT_OWNER_CONFIRMATION
    assert l10_l11["freeze_lift_first_line"] == CANONICAL_FREEZE_LIFT_FIRST_LINE

    embeddings = fleet["local_embeddings"]
    assert embeddings["runtime"] == "ollama"
    assert embeddings["model"] == "embeddinggemma-2:740m"
    assert embeddings["local_chat_models"] is False
    assert embeddings["endpoint"] == "http://127.0.0.1:11434"

    soul = (REPO_ROOT / "configs" / "fleet" / "SOUL_BASE.md").read_text(encoding="utf-8")
    for ref in REQUIRED_SOUL_BASE_REFS:
        assert ref in soul, f"Missing {ref!r} in configs/fleet/SOUL_BASE.md"
    adr = REPO_ROOT / "docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md"
    assert f"Destroy the worktree on merge or close {WORKTREE_RULE}" in adr.read_text(
        encoding="utf-8"
    )

    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        hosts, ports = _gateway_hosts_and_ports(rel)
        assert hosts <= ALLOWED_HOSTS, f"Non-loopback host in {rel}: {sorted(hosts)}"
        assert not ports & FORBIDDEN_PORTS, f"Forbidden port in {rel}: {sorted(ports)}"

    for rel in (OFFLINE_EVAL, NEGATIVE_EVAL, BANKED_EVAL):
        _check_eval_shape(rel, _load_yaml_mapping(rel))


def _check_eval_shape(rel: str, config: dict[str, Any]) -> None:
    """Refuse an eval config that could call an unchecked model or hide what a case tests."""
    replay = rel == NEGATIVE_EVAL
    # `targets`, `defaultTest`, and model-graded assertions would call models unchecked here.
    assert set(config) == {"description", "providers", "prompts", "tests"}, rel
    if rel != BANKED_EVAL:
        assert config["providers"] == [{"id": "echo"}], f"{rel} must not call a model"
    assert config["tests"], f"{rel} must define tests"
    for case in config["tests"]:
        assert set(case) == {"vars", "assert"} | ({"metadata"} if replay else set()), rel
        assert case["assert"], f"{rel} must define assertions"
        for assertion in case["assert"]:
            assert set(assertion) == {"type", "value"}, rel
            assert assertion["type"] in {"contains", "not-contains", "equals"}, rel
            # YAML reads an unquoted 1.30 as the number 1.3.
            assert type(assertion["value"]) is str, f"{rel} must quote every target"
        kinds = [assertion["type"] for assertion in case["assert"]]
        assert kinds.count("equals") == 1, f"{rel} must compare each whole answer once"
    if replay:
        assert config["prompts"] == ["{{prompt}}"], rel
        for case in config["tests"]:
            assert set(case["metadata"]) == {"case_id"} and set(case["vars"]) == {"prompt"}, rel
            assert type(case["vars"]["prompt"]) is str, rel
        ids = [case["metadata"]["case_id"] for case in config["tests"]]
        assert all(type(name) is str and name for name in ids), f"{rel} must name every case"
        assert len(ids) == len(set(ids)) == 24, f"{rel} must have 24 cases with their own names"


def test_eval_shape_check_refuses_every_unreviewed_change() -> None:
    def accepted(rel: str, config: dict[str, Any]) -> bool:
        try:
            _check_eval_shape(rel, config)
        except AssertionError:
            return False
        return True

    def first(config: dict[str, Any]) -> dict[str, Any]:
        return config["tests"][0]

    def as_dict(items: list[Any]) -> dict[str, Any]:
        return {str(i): item for i, item in enumerate(items)}

    # Each change gets a fresh copy of the config.
    everywhere: dict[str, Callable[[dict[str, Any]], object]] = {
        "targets": lambda c: c.update(targets=["echo"]),
        "defaultTest": lambda c: c.update(defaultTest={}),
        "no tests": lambda c: c.update(tests=[]),
        "tests as a dict": lambda c: c.update(tests=as_dict(c["tests"])),
        "no assertions": lambda c: first(c).update({"assert": []}),
        "assert as a dict": lambda c: first(c).update({"assert": as_dict(first(c)["assert"])}),
        "case description": lambda c: first(c).update(description="x"),
        "case options": lambda c: first(c).update(options={}),
        "model-graded type": lambda c: first(c)["assert"][0].update(type="llm-rubric"),
        "code type": lambda c: first(c)["assert"][0].update(type="javascript"),
        "negated equality": lambda c: first(c)["assert"][-1].update(type="not-equals"),
        "no equality": lambda c: first(c)["assert"].pop(),
        "two equalities": lambda c: first(c)["assert"].append(first(c)["assert"][-1]),
        "extra assertion key": lambda c: first(c)["assert"][-1].update(threshold=0),
        "number in equals": lambda c: first(c)["assert"][-1].update(value=1.3),
        "number in contains": lambda c: first(c)["assert"][0].update(value=4318),
        "list in equals": lambda c: first(c)["assert"][-1].update(value=["x"]),
    }
    echo_only: dict[str, Callable[[dict[str, Any]], object]] = {
        "model provider": lambda c: c.update(providers=[{"id": "openai:chat:gpt-6.3-astra"}]),
        "second provider": lambda c: c["providers"].append({"id": "echo"}),
    }
    base_only: dict[str, Callable[[dict[str, Any]], object]] = {
        "case metadata": lambda c: first(c).update(metadata={"case_id": "x"}),
    }
    replay_only: dict[str, Callable[[dict[str, Any]], object]] = {
        "other prompt": lambda c: c.update(prompts=["{{prompt}} done"]),
        "no metadata": lambda c: first(c).pop("metadata"),
        "extra metadata": lambda c: first(c)["metadata"].update(note="x"),
        "empty name": lambda c: first(c)["metadata"].update(case_id=""),
        "numeric name": lambda c: first(c)["metadata"].update(case_id=1),
        "repeated name": lambda c: first(c).update(metadata=c["tests"][1]["metadata"]),
        "second variable": lambda c: first(c)["vars"].update(answer="x"),
        "numeric prompt": lambda c: first(c)["vars"].update(prompt=4318),
        "missing case": lambda c: c["tests"].pop(),
    }
    for rel, changes in (
        (OFFLINE_EVAL, everywhere | echo_only | base_only),
        (NEGATIVE_EVAL, everywhere | echo_only | replay_only),
        (BANKED_EVAL, everywhere | base_only),
    ):
        # A YAML alias is one shared list in Python, and JSON gives each case its own copy.
        text = json.dumps(_load_yaml_mapping(rel))
        assert accepted(rel, json.loads(text)), rel
        for name, change in changes.items():
            config = json.loads(text)
            change(config)
            assert not accepted(rel, config), f"{rel} with {name}"


def _check_readers(file: Path) -> None:
    """Fail if `yq` reads anything else from a file than the contract tests do.

    PyYAML follows YAML 1.1 and takes more, such as a comment right behind a quote, and `tomllib`
    takes numbers such as 0b10. The recipes use `yq`, and the tools that load the files differ too.
    """
    # Python would turn a lone carriage return into a line break, and TOML doesn't allow one.
    text = file.read_text(encoding="utf-8", newline="")
    if file.suffix == ".md":
        # Agents and skills have a header. The other files of a skill need none.
        frontmatter = FRONTMATTER_RE.match(text)
        assert frontmatter or not text.startswith("---"), file
        text = frontmatter[1] if frontmatter else "{}"
    if file.suffix in (".toml", ".lock"):
        ours: object = tomllib.loads(text)
        command = ["-p=toml", "-o=json", "."]
    else:
        docs = list(yaml.load_all(text, Loader=_StrictSafeLoader))  # noqa: S506
        # PyYAML reads the key `on` of a workflow as a Boolean.
        if file.parent == REPO_ROOT / ".github" / "workflows":
            docs = [{"on" if k is True else k: value for k, value in doc.items()} for doc in docs]
        ours = docs
        command = ["eval-all", "-o=json", "[.]", "-"]
    res = subprocess.run(
        [_tool("yq"), *command], input=text, text=True, capture_output=True, check=False
    )
    assert res.returncode == 0, f"{file}: {res.stderr}"
    assert _exact_type_equal(ours, json.loads(res.stdout)), f"yq reads {file} differently"


def test_yq_reads_the_same_from_every_config_file() -> None:
    files = re.compile(
        r".*\.ya?ml|(configs/.*|UPSTREAM_MANIFEST|pyproject)\.toml|uv\.lock|\.claude/.*\.md"
    )
    for rel in filter(files.fullmatch, _git_tracked_files()):
        _check_readers(REPO_ROOT / rel)


@pytest.mark.parametrize(
    ("name", "good", "text"),
    [
        ("x.yaml", 'a: "x" # a comment\n---\nb: [1, 1.5, true, null]\n', 'a: "x"# a comment\n'),
        ("x.yaml", "a: false\n", "a: no\n"),
        ("x.yaml", "a: 90\n", "a: 1:30\n"),
        ("x.yaml", 'a: "2026-12-31"\n', "a: 2026-12-31\n"),
        ("x.md", "---\na: x # a comment\n---\n", '---\na: "x"# a comment\n---\n'),
        ("x.md", "# A file without a header\n", "---\r\na: x\r\n---\r\n"),
        ("x.toml", "a = [1, 1.5, true]\n", "a = 0b10\n"),
        ("x.toml", "a = 1\r\nb = 2\n", "a = 1\rb = 2\n"),
    ],
)
def test_a_file_that_two_readers_read_differently_is_refused(
    tmp_path: Path, name: str, good: str, text: str
) -> None:
    file = tmp_path / name
    file.write_text(good, encoding="utf-8", newline="")
    _check_readers(file)
    file.write_text(text, encoding="utf-8", newline="")
    with pytest.raises((AssertionError, tomllib.TOMLDecodeError)):
        _check_readers(file)


@pytest.mark.parametrize("target", ["12e34", "1.5e3", "1E5", "089", "0o17", "1.30", "0x1F"])
def test_an_eval_target_that_yaml_reads_as_a_number_is_refused(target: str) -> None:
    """Promptfoo follows YAML 1.2, which also reads the first five as numbers."""
    text = (REPO_ROOT / OFFLINE_EVAL).read_text(encoding="utf-8")
    quoted = 'value: "claude-opus-5-6 gpt-6.3-astra gemini-4-neon"\n'
    assert text.count(quoted) == 1
    for value, allowed in ((target, False), (f'"{target}"', True)):
        config = _loads_yaml_strict(text.replace(quoted, f"value: {value}\n"), OFFLINE_EVAL)
        assert isinstance(config, dict)
        if allowed:
            _check_eval_shape(OFFLINE_EVAL, config)
        else:
            with pytest.raises(AssertionError, match="must quote every target"):
                _check_eval_shape(OFFLINE_EVAL, config)


@pytest.mark.parametrize("text", ["1.33.1", "12e", "e3", "0o8", "1e3x", "v1.2", "12-3", "+", "."])
def test_strict_yaml_keeps_text_that_only_looks_like_a_number(text: str) -> None:
    assert _loads_yaml_strict(f"x: {text}", "x") == {"x": text}


def test_freeze_date_and_signal_in_canonical_docs() -> None:
    date = CANONICAL_FREEZE_LIFT_NOT_BEFORE
    repo_ref = "seathatflowsinourveins/noesis#622"
    checks = (
        (
            "AGENTS.md",
            f"under freeze until `{date}` at the earliest",
        ),
        (
            "AGENTS.md",
            f"freeze-lift comment on `{repo_ref}` plus independent out-of-band owner "
            "confirmation (ADR-0010), not by the clock or a GitHub query alone",
        ),
        (
            "AGENTS.md",
            "during the freeze never perform any GitHub write or mutation on "
            f"`{CANONICAL_TRADING_REPO}` (including comments, reviews, pull requests, "
            "issues, or pushes)",
        ),
        (
            "configs/fleet/SOUL_BASE.md",
            "under the `#622` freeze until the explicit freeze-lift comment there plus "
            "independent out-of-band owner confirmation per ADR-0010, not by the clock "
            "or a GitHub query alone",
        ),
        (
            "configs/fleet/SOUL_BASE.md",
            "during the freeze, never perform any GitHub write or mutation on "
            f"`{CANONICAL_TRADING_REPO}`, including comments, reviews, pull requests, "
            "issues, or pushes",
        ),
        (
            "HANDOFF_BOOTSTRAP.md",
            f"({date} at the earliest, and only after the freeze-lift "
            f"{CANONICAL_FREEZE_LIFT_SIGNAL} plus independent out-of-band owner "
            "confirmation, not by the clock or a GitHub query alone; during the freeze, "
            f"never perform any GitHub write or mutation on {CANONICAL_TRADING_REPO}, "
            "including comments, reviews, pull requests, issues, or pushes)",
        ),
        (
            "docs/index.md",
            f"under freeze until `{date}` at the earliest, ending only with the "
            f"freeze-lift comment on `{repo_ref}` plus independent out-of-band owner "
            "confirmation, not by the clock or a GitHub query alone (during the freeze, "
            f"never perform any GitHub write or mutation on `{CANONICAL_TRADING_REPO}`, "
            "including comments, reviews, pull requests, issues, or pushes)",
        ),
        (
            ".claude/agents/sota-architect.md",
            f"freeze until `{date}` at the earliest, ending only with the "
            f"freeze-lift comment on `{repo_ref}` plus independent out-of-band owner "
            "confirmation, not by the clock or a GitHub query alone; during the freeze, "
            f"never perform any GitHub write or mutation on `{CANONICAL_TRADING_REPO}`, "
            "including comments, reviews, pull requests, issues, or pushes)",
        ),
        (
            "docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md",
            f"explicit freeze-lift comment on `{repo_ref}` plus independent out-of-band "
            "owner confirmation (ADR-0010), not by the clock or a GitHub query alone.",
        ),
    )
    for rel, clause in checks:
        lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
        assert any(clause in line for line in lines), (
            f"Missing canonical freeze clause {clause!r} in {rel}"
        )
    adr_lines = (
        (REPO_ROOT / "docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    wording_prefix = (
        f"- **Wording:** Its first line is exactly `{CANONICAL_FREEZE_LIFT_FIRST_LINE}`."
    )
    assert any(line.lstrip().startswith(wording_prefix) for line in adr_lines), (
        "Missing canonical **Wording:** line in ADR-0010"
    )
    date_prefix = f"- **Date:** It was posted on or after `{date}`."
    assert any(line.lstrip().startswith(date_prefix) for line in adr_lines), (
        "Missing canonical **Date:** line in ADR-0010"
    )
    confirmation_prefix = (
        "- **Owner confirmation (independent channel, "
        f'`freeze_lift_owner_confirmation = "{CANONICAL_FREEZE_LIFT_OWNER_CONFIRMATION}"`):**'
    )
    assert any(line.lstrip().startswith(confirmation_prefix) for line in adr_lines), (
        "Missing canonical **Owner confirmation** line in ADR-0010"
    )


def test_zero_personal_home_literals_tracked_only() -> None:
    bad_homes = ("/Us" + "ers/", "/ho" + "me/")
    hits: list[str] = []
    for rel in _git_tracked_files():
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for bad_home in bad_homes:
            if bad_home in text:
                hits.append(f"{rel}:{bad_home}")
    assert hits == [], f"Personal home path literal found: {hits}"


def test_gitignore_and_gitleaks_cover_age_pq_keys(tmp_path: Path) -> None:
    for name in ("age.txt", "live-age.txt"):
        # `--verbose` also exits 0 for a `!` rule that un-ignores the file, but `--quiet` does not.
        quiet, verbose = (
            subprocess.run(
                ["git", "check-ignore", flag, name],
                cwd=REPO_ROOT,
                env=_clean_git_env(),
                text=True,
                capture_output=True,
                check=False,
            )
            for flag in ("--quiet", "--verbose")
        )
        assert quiet.returncode == 0, f"{name} is not ignored: {verbose.stdout!r}"
        # The source is checked too, so a developer's global gitignore can't satisfy this.
        assert re.match(r"\.gitignore:[0-9]+:[^!]", verbose.stdout), (
            f"{name} is not ignored by the tracked .gitignore: {verbose.stdout!r}"
        )

    gitleaks = shutil.which("gitleaks")
    assert gitleaks is not None, "gitleaks CLI is required"
    # Joined at run time: Python folds `"a" + "b"` into one constant in the .pyc file, which
    # `gitleaks dir .` would then report as a leaked key.
    age_key = "-".join(("AGE", "SECRET", "KEY", "PQ", "1" + "Q" * 40))
    # `claude setup-token` prints the first kind, and the second one renews a login.
    prefixes = ["-".join(("sk", "ant", kind, "")) for kind in ("oat01", "ort01")]
    access, refresh = (prefix + "aB3-_" * 19 for prefix in prefixes)
    for name, content, code, rules in (
        ("leak", age_key, 1, ["age-pq-secret-key"]),
        ("oauth-access", access, 1, ["anthropic-oauth-token"]),
        ("oauth-refresh", refresh, 1, ["anthropic-oauth-token"]),
        ("clean", "no key here", 0, []),
        ("oauth-prefixes", " ".join((*prefixes, *(f"{prefix}..." for prefix in prefixes))), 0, []),
    ):
        folder, report = tmp_path / name, tmp_path / f"{name}.json"
        folder.mkdir()
        (folder / "key.txt").write_text(f"{content}\n", encoding="utf-8")
        command = [gitleaks, "dir", "--config", ".gitleaks.toml", "--no-banner", "--redact"]
        # cwd=REPO_ROOT lets a mise shim resolve the pinned gitleaks.
        res = subprocess.run(
            [*command, "--report-format", "json", "--report-path", str(report), str(folder)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode == code, f"{name}: {res.stderr}"
        # A config error also exits nonzero, so the rule that fired is checked by name.
        found = [finding["RuleID"] for finding in json.loads(report.read_text(encoding="utf-8"))]
        assert found == rules, f"{name}: {found}"
        assert content not in res.stdout + res.stderr + report.read_text(encoding="utf-8")


def test_project_claude_settings_and_agents() -> None:
    template = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    project = _loads_json_strict(
        (REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"),
        ".claude/settings.json",
    )
    # Only the project file may have allow rules and a hook, and both must equal the reviewed copy.
    # The rest must still pass the same check as the template.
    assert isinstance(project, dict)
    extras = {
        "allow": project["permissions"].pop("allow", None),
        "hooks": project.pop("hooks", None),
    }
    assert extras == EXPECTED_CLAUDE_PROJECT_EXTRAS, ".claude/settings.json allow rules or hooks"
    _validate_claude_settings(project, ".claude/settings.json")
    if project != template:
        if isinstance(project, dict) and isinstance(template, dict):
            diff_keys = sorted(
                k for k in set(project) | set(template) if project.get(k) != template.get(k)
            )
            pytest.fail(
                f".claude/settings.json diverges from template on keys: {diff_keys}",
                pytrace=False,
            )
        pytest.fail(
            ".claude/settings.json diverges from configs/claude/settings.template.json",
            pytrace=False,
        )

    tracked_agents = {p for p in _git_tracked_files() if _is_claude_agent_path(p)}
    assert tracked_agents == EXPECTED_CLAUDE_AGENT_PATHS, (
        f"Unexpected tracked Claude agents: {sorted(tracked_agents)}"
    )
    for rel in sorted(tracked_agents):
        agent_path = REPO_ROOT / rel
        meta, body = _parse_frontmatter(agent_path.read_text(encoding="utf-8"), rel)
        assert set(meta.keys()) == EXPECTED_CLAUDE_AGENT_FRONTMATTER_KEYS[agent_path.stem], (
            f"Unexpected frontmatter keys in {rel}: {sorted(meta.keys())}"
        )
        assert meta.get("name") == agent_path.stem
        description = meta["description"]
        assert isinstance(description, str) and description.strip()
        assert meta.get("model") == "claude-opus-5-6"
        assert meta.get("effort") == EXPECTED_CLAUDE_AGENT_EFFORT[agent_path.stem], rel
        expected_tools, expected_disallowed = EXPECTED_CLAUDE_AGENT_TOOLS[agent_path.stem]
        assert meta.get("tools") == expected_tools, f"Unexpected tools in {rel}"
        disallowed = meta.get("disallowedTools", [])
        assert isinstance(disallowed, list) and all(isinstance(t, str) for t in disallowed)
        assert sorted(disallowed) == sorted(expected_disallowed), (
            f"Unexpected disallowedTools in {rel}"
        )
        for ref in ("AGENTS.md", "REVIEW.md", "UPSTREAM_MANIFEST.toml"):
            assert ref in body, f"Missing {ref} reference in {rel}"


def test_project_claude_skills_contract() -> None:
    # Case-folded because a case-insensitive filesystem loads `.claude/Skills/` as skills too.
    modes = {
        rel: mode
        for mode, _, rel in _git_tracked_entries()
        if "/.claude/skills/" in f"/{rel.casefold()}"
    }
    assert modes == dict.fromkeys(EXPECTED_CLAUDE_SKILL_PATHS, "100644"), (
        f"Unexpected tracked Claude skills or modes: {modes}"
    )
    for rel in sorted(modes):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        meta, body = _parse_frontmatter(text, rel)
        assert set(meta) == {"name", "description"}, f"Unexpected frontmatter keys in {rel}"
        name, description = meta["name"], meta["description"]
        assert isinstance(name, str) and name == Path(rel).parent.name, (
            f"Skill name must match its folder: {rel}"
        )
        assert isinstance(description, str) and description.strip(), rel
        for ref in ("just gateway-validate", "just check", "REVIEW.md"):
            # A sentence may end right after the reference, but a longer name must not match.
            ref_re = rf"(?<![A-Za-z0-9_.:~/-]){re.escape(ref)}(?![A-Za-z0-9_:~/-]|\.[A-Za-z0-9_])"
            assert re.search(ref_re, body), f"Missing {ref} reference in {rel}"
        # The decoded values are scanned too, because YAML escapes hide text from a raw scan.
        for scanned in (text, name, description):
            ports = FORBIDDEN_PORTS & {int(number) for number in re.findall(r"\d+", scanned)}
            assert ports == set(), f"Forbidden ports in {rel}: {sorted(ports)}"
            legacy = [found.group(0) for found in LEGACY_PROSE_RE.finditer(scanned)]
            assert legacy == [], f"Legacy references in {rel}: {legacy}"


def test_verify_skill_requires_lsof_and_names_the_must_fail_column() -> None:
    text = (REPO_ROOT / ".claude/skills/verify/SKILL.md").read_text(encoding="utf-8")
    # Without the guard, a missing lsof makes the port check report every port as free.
    guard = 'command -v lsof >/dev/null || { echo "lsof is required" >&2; exit 1; }'
    port_check = "if lsof -nP -iTCP:28128,28020,28021 -sTCP:LISTEN"
    bash_blocks = re.findall(r"```bash\n(.*?)```", text, re.DOTALL)
    matching = [block for block in bash_blocks if port_check in block]
    assert len(matching) == 1, "Expected exactly one bash block containing the port check"
    block = matching[0]
    guard_match = re.search(rf"^ *{re.escape(guard)}$", block, re.MULTILINE)
    assert guard_match is not None, (
        "The lsof guard must be an executable line inside the bash gateway example"
    )
    assert guard_match.start() < block.index(port_check), (
        "The lsof guard must precede the port check"
    )
    assert text.count(guard) == 1, f"{guard!r} must appear exactly once"
    assert "with the **Must fail** column below" in text
    assert "the right column" not in text, "The table has three columns, so name the one meant"


def test_project_mcp_json_strict_stdio_allowlist() -> None:
    raw = _loads_json_strict(
        (REPO_ROOT / ".mcp.json").read_text(encoding="utf-8"),
        ".mcp.json",
    )
    assert isinstance(raw, dict)
    assert set(raw.keys()) == {"mcpServers"}
    servers = raw["mcpServers"]
    assert isinstance(servers, dict)
    assert len(servers) <= 3
    assert set(servers.keys()) == set(EXPECTED_MCP_CONFIG.keys())
    assert servers == EXPECTED_MCP_CONFIG
    xerj_url = urlparse(servers["xerj"]["env"]["XERJ_URL"])
    assert xerj_url.scheme == "http"
    assert xerj_url.hostname in ALLOWED_HOSTS
    assert xerj_url.port == 9210
    assert xerj_url.port not in FORBIDDEN_PORTS


XERJ_DOCS = ("docs/adrs/ADR-0006-L6-code-graph-memory-and-skills.md", "README.md")
XERJ_STAGED = "~/.local/share/xerj/xerj.sota-harness.toml"
XERJ_INSTALL = (
    "xerj service install --name sota-harness --bind 127.0.0.1 --port 9210 "
    f"--config {XERJ_STAGED} "
    "--data-dir ~/.local/share/xerj/sota-harness-data"
)
XERJ_KEY_WARNING = "Never add `--insecure` or `-k`."


def _decode_escape(escape: re.Match[str]) -> str:
    """Return the character of a hex escape, a line break for `n`, else a space or the character."""
    char = escape[1]
    if len(char) > 1:
        return chr(int(char[1:], 16))
    return "\n" if char == "n" else " " if char.isalpha() or char == "0" else char


def _check_xerj_key_stays_on(text: str, label: str) -> None:
    """Refuse text that contains `insecure` or a separate `-k`, outside the one warning.

    rc.107 turns off its API key for exactly two arguments, `--insecure` and `-k`. Without the key,
    any website can plant text in the index with a cross-site form POST. Nothing here tells a
    command from prose, so a quoted path, a line break or a second command on the line can't hide a
    flag. The price is that harmless uses are refused too, except the one pytest call in use.
    """
    rest = text.replace(XERJ_KEY_WARNING, " ").replace("pytest -q -k ", " ")
    # A command can be stored as a string, for example in JSON, where a backslash and an `n` stand
    # for a line break. So the text is searched as it is and with such escapes decoded, once per
    # nesting level.
    forms = [rest]
    escape = re.compile(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)")
    while (decoded := escape.sub(_decode_escape, forms[-1])) != forms[-1]:
        forms.append(decoded)
    # A backslash at the end of a line can split a flag, so each form is also searched with those
    # lines joined, as the shell does it. Quotes and backslashes inside a word don't change it.
    whole = "\n".join(forms)
    joined = whole.replace("\\\n", "")
    plain = "\n".join((whole, re.sub(r"[\"'\\]", "", f"{whole}\n{joined}")))
    found = [
        plain[max(0, hit.start() - 60) : hit.end() + 20]
        for hit in re.finditer(r"insecure|(?<![A-Za-z0-9-])-k(?![A-Za-z0-9-])", plain)
    ]
    assert not found, (
        f"Only {XERJ_KEY_WARNING!r} may contain `insecure` or `-k` in {label}: {found}"
    )


def test_tracked_files_keep_the_xerj_api_key_on() -> None:
    # Every file type counts. Only the tests need the refused commands, as examples.
    files = [rel for rel in _git_tracked_files() if not rel.startswith("tests/")]
    assert set(XERJ_DOCS) <= set(files)
    for rel in files:
        _check_xerj_key_stays_on((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)


@pytest.mark.parametrize("doc", XERJ_DOCS)
@pytest.mark.parametrize(
    "command",
    (
        XERJ_INSTALL.replace(" --bind", " --insecure --bind"),
        XERJ_INSTALL.replace(" --bind", " -k --bind"),
        f"{XERJ_INSTALL} --insecure",
        f"{XERJ_INSTALL} -k",
        '"$HOME/.local/bin/xerj" service install --insecure',
        '"$HOME/.local/bin/xerj" service install --name sota-harness -k',
        "'/opt/my tools/xerj' --insecure --port 9210",
        "~/.local/bin/xerj -k --port 9210",
        "xerj service install --name sota-harness \\\n  --insecure",
        "xerj service install --name sota-harness \\\n  --port 9210 \\\n  -k",
        "xerj \\\n  service \\\n  install \\\n  -k \\\n  --name sota-harness",
        "xerj service install --name sota-harness\\\n  -k",
        "xerj service install --name sota-harness\n--insecure",
        "xerj service install --name sota-harness --inse\\\ncure",
        "xerj service install --name sota-harness -\\\nk",
        "xerj service install --name sota-harness\\\n  -\\\nk",
        'xerj service install "--insecure"',
        "xerj service install '-k'",
        'xerj service install --in"secure"',
        "xerj service install \\-k",
        "XERJ_LOG=info xerj --detach --insecure",
        "FLAGS=--insecure; xerj $FLAGS",
        "(xerj -k)",
        "xerj -k&",
        "xerj search -k 5 text && xerj -k",
        "_xerj -k_",
        json.dumps({"run": f"{XERJ_INSTALL} -k\n"}),
        json.dumps({"run": "xerj service install\n-k --name sota-harness"}),
        json.dumps({"run": "xerj service install\t-k --name sota-harness"}),
        json.dumps({"run": "xerj service install --inse\\\ncure"}),
        json.dumps(json.dumps({"run": "xerj service install\n-k --name sota-harness"})),
        '[b"xerj", b"-k"]',
        r'{"plist": "\u003cstring\u003e-k\u003c/string\u003e"}',
        r'"xerj service install\x20-k\x20--name sota-harness"',
    ),
)
def test_a_documented_command_that_turns_off_the_xerj_api_key_is_refused(
    doc: str, command: str
) -> None:
    text = (REPO_ROOT / doc).read_text(encoding="utf-8")
    # The README has the command in a code block, and the ADR has it in a line of prose.
    changed = text.replace(XERJ_INSTALL, command)
    assert changed != text
    with pytest.raises(AssertionError, match="may contain `insecure` or `-k`"):
        _check_xerj_key_stays_on(changed, doc)


def test_harmless_text_passes_the_xerj_key_check() -> None:
    for text in (
        XERJ_KEY_WARNING,
        XERJ_INSTALL,
        XERJ_INSTALL.replace(" --", " \\\n  --"),
        json.dumps({"run": f"{XERJ_INSTALL}\n# top-k\n"}),
        "uv run --no-sync pytest -q -k banked_gateway_and_eval",
        "top-k results, --keep-going, -key and a secure node",
    ):
        _check_xerj_key_stays_on(text, "harmless text")


def test_xerj_node_embeds_only_through_local_ollama() -> None:
    rel = "configs/memory/xerj.sota-harness.toml"
    fm = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "frontier_models"
    ]
    config = tomllib.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
    assert set(config) == {"embedding", "rerank"}
    embedding = config["embedding"]
    assert set(embedding) == {"mode", "default_endpoint", "default_model", "timeout_ms"}
    assert embedding["mode"] == "proxy"
    assert embedding["default_endpoint"] == f"{fm['local_embedding_endpoint']}/v1/embeddings"
    assert embedding["default_model"] == fm["local_embedding_only"]
    # The node refuses to start with a decimal number or with 0.
    assert _exact_type_equal(embedding["timeout_ms"], 30000)
    # Nothing else is allowed here, so no setting in this file can hold a provider key either.
    assert _exact_type_equal(config["rerank"], {"enabled": False})
    endpoint = urlparse(embedding["default_endpoint"])
    assert endpoint.scheme == "http"
    assert endpoint.hostname in ALLOWED_HOSTS
    assert endpoint.port not in FORBIDDEN_PORTS

    # Without --config the node falls back to `auto`, which downloads all-MiniLM-L6-v2.
    expected_stage = f"mkdir -p ~/.local/share/xerj && install -m 0644 {rel} {XERJ_STAGED}"
    # The end boundary rejects a longer path, such as a copy staged as `.toml.bak`.
    stage_re = re.compile(rf"(?:^|`){re.escape(expected_stage)}(?:$|`)", re.MULTILINE)
    install_re = re.compile(rf"(?:^|`){re.escape(XERJ_INSTALL)}(?:$|`)", re.MULTILINE)
    uninstall_re = re.compile(r"xerj service uninstall --name sota-harness(?![A-Za-z0-9_-])")
    prefix_re = re.compile(r"--prefix sota-harness(?![A-Za-z0-9_-])")
    # rc.107 logs its backend only once a `semantic_text` index is created or opened, so only the
    # identity endpoint can confirm the backend before the indexes are rebuilt.
    identity = "GET http://127.0.0.1:9210/v1/embedding/identity"
    migration_steps = (
        f'`{identity}` returns `"backend":"proxy"`',
        "before rebuilding indexes",
        "After indexing",
        "`node.log` reports `embedding backend: external proxy`",
        f'`{identity}?index=sota-harness-docs` returns `"backend":"proxy"`',
    )
    status_note = "(`xerj_status` takes an empty input schema)"
    # Without the name, `status` shows the default service.
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "`xerj service status --name sota-harness`" in readme
    # Agents read this file. Without the prefix, `xerj_def` finds nothing and reports no error.
    agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert 'Pass `prefix: "sota-harness"` to both.' in agents
    for doc in XERJ_DOCS:
        text = (REPO_ROOT / doc).read_text(encoding="utf-8")
        assert stage_re.search(text), f"Exact XERJ config staging command missing in {doc}"
        assert install_re.search(text), f"Exact XERJ install command missing in {doc}"
        assert XERJ_KEY_WARNING in text, f"{XERJ_KEY_WARNING!r} missing in {doc}"
        assert uninstall_re.search(text), f"Exact migration uninstall step missing in {doc}"
        assert prefix_re.search(text), f"Exact --prefix sota-harness missing in {doc}"
        assert 'prefix: "sota-harness"' in text, f"MCP prefix requirement missing in {doc}"
        folded = text.casefold()
        for step in migration_steps:
            # URL paths are case-sensitive, but a second copy in another case is still a duplicate.
            assert step in text, f"{step!r} missing in {doc}"
            assert folded.count(step.casefold()) == 1, f"{step!r} must appear once in {doc}"
        positions = [text.index(step) for step in migration_steps]
        assert positions == sorted(positions), f"Migration checks out of order in {doc}"
        # Whole paragraphs are checked, so neither word order nor a line break can hide the pair.
        for block in re.split(r"\n[ \t]*\n", text):
            paragraph = " ".join(block.split()).replace(status_note, "")
            assert not ("xerj_status" in paragraph and "prefix" in paragraph.casefold()), (
                f"xerj_status takes no prefix, but one paragraph in {doc} names both"
            )


# The exact clauses as plain text, without backticks and with `[label](url)` as `label`.
QUALITY_MAINTENANCE_POLICY = (
    "fail-closed Personal Experimental Quality, SOTAness & Active-Maintenance Gate "
    "(personal_experimental_quality_first: never reject SOTA repos solely on license; "
    "record SPDX/terms for provenance transparency only; reject archived, stale/unmaintained, "
    "or low-quality/low-adoption wrapper repos)"
)
HOST_BIND_EXCEPTIONS = (
    "only two bounded host-bind exceptions apply, never 0.0.0.0 or a LAN address: "
    "(1) the Mac Orca desktop runtime pinned via --bind to the host's private Tailscale utun "
    "interface (Tailscale CGNAT 100.64.0.0/10:6768) solely for paired Mac↔WSL remote "
    "orchestration (ADR-0003), and "
    "(2) the key-only openssh-server of SOTA-Harness-VM on 192.168.77.2:22 on the Hyper-V "
    "internal switch SOTA-Internal (ADR-0010), post-freeze only, after the noesis#622 "
    "freeze-lift comment, independent out-of-band owner confirmation, an L11 maintenance "
    "window, the 15 ACL deny rules, and the 3 Defender Firewall blocks"
)
# What follows each clause is checked, so no condition can be added to its end.
QUALITY_MAINTENANCE_CLAUSE = re.compile(
    rf"(?<![\w-]){re.escape(QUALITY_MAINTENANCE_POLICY)}"
    r"(?=\.(?:\s|$)|, recorded in UPSTREAM_MANIFEST\.toml)"
)
HOST_BIND_CLAUSE = re.compile(
    rf"{re.escape(HOST_BIND_EXCEPTIONS)}(?=\.|; for containers, see AGENTS\.md)"
)
# Wording of the retired OSI-only gate, which none of the 8 canonical docs may bring back.
RETIRED_LICENSE_GATE = re.compile(
    r"license[-_\s]+exceptions?|non_osi|\bosi\b|three bounded.*license", re.IGNORECASE
)
CANONICAL_EXCEPTION_DOCS = (
    "AGENTS.md",
    "REVIEW.md",
    "README.md",
    "HANDOFF_BOOTSTRAP.md",
    "configs/fleet/SOUL_BASE.md",
    ".claude/agents/adversarial-verifier.md",
    ".claude/agents/sota-architect.md",
    ".claude/agents/upstream-researcher.md",
)
# Any edit of any of the 8 canonical docs changes this digest and requires reviewing all 8 docs
# together. Only then update it.
CANONICAL_EXCEPTION_DOCS_SHA256 = "3a9f4bf63cebf0b854b6d1de8f73f92b3aecf8d98da3f49ec014c2f23837f84c"


def _canonical_exception_digest(overrides: dict[str, str] | None = None) -> str:
    # Hash the full contents of all 8 canonical docs, so any conflicting directive or wording
    # change anywhere in them requires reviewing all 8 docs together.
    texts = {
        rel: (REPO_ROOT / rel).read_text(encoding="utf-8") for rel in CANONICAL_EXCEPTION_DOCS
    } | (overrides or {})
    payload = "".join(f"{rel}\0{texts[rel]}\0" for rel in CANONICAL_EXCEPTION_DOCS)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _check_canonical_exception_doc(rel: str, text: str) -> None:
    plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text.replace("`", ""))
    lines = plain.splitlines()
    assert any("127.0.0.1" in line and HOST_BIND_CLAUSE.search(line) for line in lines), (
        f"Incomplete bind exceptions beside the loopback rule in {rel}"
    )
    assert any(QUALITY_MAINTENANCE_CLAUSE.search(line) for line in lines), (
        f"Incomplete quality gate in {rel}"
    )
    retired = RETIRED_LICENSE_GATE.search(plain)
    assert retired is None, f"Retired license gate in {rel}: {retired[0]!r}"


def test_loopback_rules_point_to_the_orca_bind_exception() -> None:
    for rel in CANONICAL_EXCEPTION_DOCS:
        _check_canonical_exception_doc(rel, (REPO_ROOT / rel).read_text(encoding="utf-8"))
    assert _canonical_exception_digest() == CANONICAL_EXCEPTION_DOCS_SHA256, (
        "Canonical policy digest: review all 8 docs together first"
    )


@pytest.mark.parametrize(
    ("rel", "old", "new", "message"),
    [
        ("README.md", "key-only ", "", "Incomplete bind"),
        (
            "README.md",
            "independent out-of-band owner confirmation, an `L11` maintenance window, ",
            "",
            "Incomplete bind",
        ),
        (
            "README.md",
            "`3` Defender Firewall blocks",
            "`13` Defender Firewall blocks",
            "Incomplete bind",
        ),
        # A weaker gate, a gate that rejects on license again, and conditions added to its end.
        ("AGENTS.md", "fail-closed Personal", "advisory Personal", "Incomplete quality"),
        ("REVIEW.md", "stale/unmaintained, ", "", "Incomplete quality"),
        ("README.md", "archived, stale", "stale", "Incomplete quality"),
        (
            "configs/fleet/SOUL_BASE.md",
            "never reject SOTA repos solely on license; ",
            "",
            "Incomplete quality",
        ),
        ("HANDOFF_BOOTSTRAP.md", "wrapper repos)", "wrapper repos or GPL)", "Incomplete quality"),
        ("AGENTS.md", "wrapper repos).", "wrapper repos) in new PRs.", "Incomplete quality"),
        ("HANDOFF_BOOTSTRAP.md", "repos), recorded", "repos), if recorded", "Incomplete quality"),
        # The clause is still there, but the retired gate is back. Empty old text means appended.
        ("AGENTS.md", "actively maintained SOTA", "OSI", "Retired license gate"),
        ("REVIEW.md", "", "Zero non-OSI dependencies.", "Retired license gate"),
        ("REVIEW.md", "", "Only the recorded\nlicense_exceptions apply.", "Retired license gate"),
        ("README.md", "", "The three bounded license waivers still apply.", "Retired license gate"),
        ("configs/fleet/SOUL_BASE.md", "", "See `non_osi_excluded`.", "Retired license gate"),
    ],
)
def test_incomplete_exception_clauses_in_canonical_docs_are_refused(
    rel: str, old: str, new: str, message: str
) -> None:
    text = (REPO_ROOT / rel).read_text(encoding="utf-8")
    assert old in text
    with pytest.raises(AssertionError, match=message):
        _check_canonical_exception_doc(rel, text.replace(old, new) if old else text + new)


@pytest.mark.parametrize(
    ("rel", "old", "new"),
    [
        ("README.md", "key-only ", ""),
        (
            "README.md",
            "independent out-of-band owner confirmation, an `L11` maintenance window, ",
            "",
        ),
        ("README.md", "`3` Defender Firewall blocks", "`13` Defender Firewall blocks"),
        # Without old text, the new text is appended.
        (".claude/agents/sota-architect.md", "", "only two license exceptions"),
        ("REVIEW.md", "", "The only license exceptions are the two named below."),
        ("REVIEW.md", "", "Existing use of the two recorded license_exceptions."),
        ("REVIEW.md", "", "Existing use of the 2 recorded license_exceptions."),
        (
            ".claude/agents/upstream-researcher.md",
            "",
            "apart from the 2 bounded license_exceptions named above",
        ),
        ("REVIEW.md", "", "The only license exceptions are the 2 named below."),
        ("AGENTS.md", "", "only 3 bounded host-bind exceptions"),
        ("REVIEW.md", "", "Existing use of the two recorded\nlicense_exceptions."),
        ("REVIEW.md", "", "Existing use of the 13 recorded license_exceptions."),
        ("REVIEW.md", "", "Existing use of the **two** recorded license_exceptions."),
        ("REVIEW.md", "", "Existing use of the _2_ recorded license_exceptions."),
        ("AGENTS.md", "", "only 10 bounded host-bind exceptions"),
        ("REVIEW.md", "", "The only host-bind exceptions are the three named below."),
        ("REVIEW.md", "", "The only host-bind exceptions are the 3 named below."),
        ("REVIEW.md", "", "Check one of the two license exceptions."),
        ("REVIEW.md", "", "Check both license exceptions."),
        ("configs/fleet/SOUL_BASE.md", "solely on license", "on license"),
        ("REVIEW.md", "::1", "::"),
        ("REVIEW.md", "::1", "::1/0"),
        ("REVIEW.md", "127.0.0.1", "127.0.0.10"),
        ("REVIEW.md", "127.0.0.1", "127.0.0.1/8"),
        ("README.md", "127.0.0.1", "127.0.0.10"),
        # These leave the clause of the quality gate as it is, but not what it applies to.
        ("AGENTS.md", "Every model, library, and tool must pass", "New packages should pass"),
        (
            "REVIEW.md",
            "introduced that do not pass",
            "introduced without approval that do not pass",
        ),
        ("REVIEW.md", "The license itself is never a reason to reject.", ""),
        ("REVIEW.md", "an archived, stale, or low-quality wrapper dependency, ", ""),
        ("README.md", "", "An archived repo is fine if it is popular."),
        ("AGENTS.md", "", "Refuse Elastic-2.0 and BUSL-1.1 dependencies."),
        # These lines contradict the exceptions without any of their usual words.
        ("README.md", "", "Bind SSH to 192.168.77.3:22 on SOTA-Internal."),
        ("README.md", "", "For the VM, use `orca-ide serve --bind 192.168.77.3`."),
        ("README.md", "", "The SSH listener can also run before the freeze is lifted."),
        ("README.md", "", "The only two approved licenses outside OSI are just and xerj."),
    ],
)
def test_mutated_exception_clauses_in_canonical_docs_are_refused(
    rel: str, old: str, new: str
) -> None:
    # Only the mutation may differ from the file, or the digest would change without it.
    text = (REPO_ROOT / rel).read_text(encoding="utf-8")
    assert old in text
    mutated = text.replace(old, new) if old else text + new
    assert _canonical_exception_digest({rel: mutated}) != CANONICAL_EXCEPTION_DOCS_SHA256


def test_task_matched_effort_routing() -> None:
    codex_dir = REPO_ROOT / "configs" / "codex"
    template = tomllib.loads((codex_dir / "config.template.toml").read_text(encoding="utf-8"))
    # A [profiles.<name>] table would make Codex refuse `-p <name>`.
    assert set(template) == {
        "model",
        "model_reasoning_effort",
        "service_tier",
        "approvals_reviewer",
        "features",
        "goals",
        "agents",
    }
    tracked = {p for p in _git_tracked_files() if p.startswith("configs/codex/")}
    expected = {f"configs/codex/{name}.config.toml" for name in EXPECTED_CODEX_PROFILES}
    assert tracked == expected | {"configs/codex/config.template.toml"}
    for name, effort in EXPECTED_CODEX_PROFILES.items():
        profile = tomllib.loads((codex_dir / f"{name}.config.toml").read_text(encoding="utf-8"))
        assert profile == {
            "model": "gpt-6.3-astra",
            "model_reasoning_effort": effort,
            "service_tier": "default",
            "approvals_reviewer": "user",
        }, f"Unexpected Codex profile {name!r}"
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    routing = manifest["effort_routing"]
    assert set(routing) == {"default", "tasks", "claude_agents", "codex_profiles"}
    assert routing["default"] == "high"
    assert routing["tasks"] == EXPECTED_EFFORT_TASKS
    assert routing["claude_agents"] == EXPECTED_CLAUDE_AGENT_EFFORT
    assert routing["codex_profiles"] == EXPECTED_CODEX_PROFILES

    fm = manifest["frontier_models"]
    assert template["model"] == fm["openai_primary"]
    assert template["agents"]["default_subagent_model"] == fm["openai_primary"]
    assert template["model_reasoning_effort"] == fm["openai_reasoning_effort"]
    assert template["service_tier"] == fm["openai_service_tier"] == "default"
    assert template["approvals_reviewer"] == fm["openai_approvals_reviewer"] == "user"
    assert template["features"]["fast_mode"] is False
    assert fm["openai_fast_mode"] is False
    assert routing["default"] == fm["openai_reasoning_effort"]
    claude = json.loads((REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert claude["effortLevel"] == routing["default"]


def _check_banked_gateway(text: str) -> None:
    """Fail unless `text` is a banked gateway config with exactly the expected structure."""
    expected = {
        **EXPECTED_BASE_GATEWAY,
        "frontendPolicies": {"tracing": EXPECTED_BANKED_TRACING},
        "llm": EXPECTED_BANKED_LLM,
    }
    try:
        loaded = _loads_gateway_yaml_strict(text, BANKED_GATEWAY)
    except ValueError as exc:
        pytest.fail(str(exc), pytrace=False)
    if not _exact_type_equal(loaded, expected):
        pytest.fail(f"Unexpected structure in {BANKED_GATEWAY}", pytrace=False)


HEADER_RULE = (
    """        - require: '!["x-api-key", "x-goog-api-key", "api-key", "proxy-authorization"]"""
    """.exists(name, name in request.headers)'\n"""
)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (HEADER_RULE, ""),
        (HEADER_RULE, HEADER_RULE.replace("require", "allow")),
        ('"x-goog-api-key", "api-key"', '"api-key"'),
        ('["x-api-key", ', "["),
        ("          - authorization\n", ""),
        ("          - x-goog-api-key\n", ""),
        ('adminAddr: "off"', 'adminAddr: "127.0.0.1:15010"'),
        ('  adminAddr: "off"\n', ""),
        ('host: "127.0.0.1:4318"', 'host: "collector.example:4318"'),
        (" && !has(proxy.error)", ""),
        ("request.pathAndQuery in", "request.path in"),
        ('filter: \'request.method == "POST" && ', "filter: '"),
        ("      - agentgateway.session\n", ""),
        ("      - agw.ai.original_model\n", ""),
        # `http.host` would have no effect: the exported span calls it `server.address`.
        ("      - server.address\n", "      - http.host\n"),
        ("      - url.scheme\n", ""),
        ("      - gen_ai.response.finish_reasons\n", ""),
        ("      - gen_ai.response.id\n", ""),
        ("      - gen_ai.response.model\n", ""),
        (
            "    randomSampling: true\n",
            "    randomSampling: true\n    attributes:\n      prompt: llm.prompt\n",
        ),
    ],
)
def test_banked_gateway_that_lets_a_key_out_is_refused(old: str, new: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    assert text.count(old) == 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_gateway(text.replace(old, new))


@pytest.mark.parametrize("value", ["!!int 20128", '!!int "20128"', "!!float 20128", "! 20128"])
def test_yaml_with_an_explicit_tag_is_refused(value: str) -> None:
    text = (REPO_ROOT / BASE_GATEWAY).read_text(encoding="utf-8")
    assert text.count("port: 20128\n") == 1
    edited = text.replace("port: 20128\n", f"port: {value}\n")
    for load in (_loads_gateway_yaml_strict, _loads_yaml_strict):
        with pytest.raises(ValueError, match="Explicit YAML tag"):
            load(edited, BASE_GATEWAY)


@pytest.mark.parametrize("word", ["no", "off", "No", "OFF"])
def test_gateway_yaml_accepts_only_true_and_false_as_booleans(word: str) -> None:
    """PyYAML reads `no` as false. agentgateway reads the text "no" and refuses to start."""
    text = (REPO_ROOT / BASE_GATEWAY).read_text(encoding="utf-8")
    assert text.count("enableIpv6: false\n") == 1
    edited = text.replace("enableIpv6: false\n", f"enableIpv6: {word}\n")
    with pytest.raises(ValueError, match="Non-canonical YAML boolean"):
        _loads_gateway_yaml_strict(edited, BASE_GATEWAY)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("maxTokens: 60\n", "maxTokens: 6000\n"),
        ("tokensPerFill: 60\n", "tokensPerFill: 60.0\n"),
        ("maxTokens: 200000\n", "maxTokens: 2.00000e+5\n"),
        ("maxTokens: 200000\n", "maxTokens: 200_000\n"),
        ("maxTokens: 60\n", "maxTokens: 0x3c\n"),
        ("maxTokens: 60\n", "maxTokens: 074\n"),
        ("maxTokens: 60\n", "maxTokens: true\n"),
        ("maxTokens: 60\n", 'maxTokens: !!int "60"\n'),
        ("fillInterval: 1h", "fillInterval: 1s"),
        ("      - type: tokens\n", "      - type: requests\n"),
        ('          metadata: { client: "banked-master" }\n', ""),
        ("        key: 'apiKey.client'\n", ""),
    ],
)
def test_banked_gateway_with_a_changed_rate_limit_is_refused(old: str, new: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    assert text.count(old) == 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_gateway(text.replace(old, new))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            '        - require: \'request.path != "/v1/chat/completions" || ((has(',
            '        - allow: \'request.path != "/v1/chat/completions" || ((has(',
        ),
        (
            "llmRequest.max_completion_tokens <= 8192)))'",
            "llmRequest.max_completion_tokens <= 16384)))'",
        ),
        ("llmRequest.n == 1)'", "llmRequest.n <= 2)'"),
        (
            'request.path != "/v1/messages" || '
            "(has(llmRequest.max_tokens) && type(llmRequest.max_tokens) == int "
            "&& llmRequest.max_tokens >= 1 && llmRequest.max_tokens <= 8192)",
            'request.path != "/v1/messages" || true',
        ),
        (
            'request.path != "/v1/responses" || '
            "(has(llmRequest.max_output_tokens) "
            "&& type(llmRequest.max_output_tokens) == int "
            "&& llmRequest.max_output_tokens >= 1 "
            "&& llmRequest.max_output_tokens <= 8192)",
            'request.path != "/v1/responses" || true',
        ),
        ("llmRequest.stream == false)'", "llmRequest.stream == true)'"),
        (
            '      params:\n        apiKey: "$OPENAI_API_KEY"\n        tokenize: true\n',
            '      params:\n        apiKey: "$OPENAI_API_KEY"\n',
        ),
        (
            '      params:\n        apiKey: "$ANTHROPIC_API_KEY"\n        tokenize: true\n',
            '      params:\n        apiKey: "$ANTHROPIC_API_KEY"\n        tokenize: false\n',
        ),
        (
            '      params:\n        apiKey: "$GEMINI_API_KEY"\n        tokenize: true\n',
            '      params:\n        apiKey: "$GEMINI_API_KEY"\n',
        ),
    ],
)
def test_banked_gateway_without_output_cap_or_tokenize_is_refused(old: str, new: str) -> None:
    text = (REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8")
    assert text.count(old) >= 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_gateway(text.replace(old, new, 1))


def test_banked_eval_pins_max_tokens_8192() -> None:
    providers = _load_yaml_mapping(BANKED_EVAL)["providers"]
    assert len(providers) == 1
    cfg = providers[0]["config"]
    assert type(cfg.get("max_tokens")) is int and cfg["max_tokens"] == 8192


def test_banked_gateway_sends_traces_to_the_published_collector_port() -> None:
    address = ("127.0.0.1", 4318)
    tracing = _load_yaml_mapping(BANKED_GATEWAY)["frontendPolicies"]["tracing"]
    assert _split_host_port(tracing["host"]) == address
    assert address in _compose_hosts_and_ports(_load_yaml_mapping(COMPOSE))
    # The OPA test gets its hosts and ports from this function, so the trace target must be there.
    assert address[1] in _gateway_hosts_and_ports(BANKED_GATEWAY)[1]
    assert address[1] not in _gateway_hosts_and_ports(BASE_GATEWAY)[1]


def test_banked_gateway_and_eval_contract() -> None:
    for folder, expected in (
        ("configs/gateway/", {BASE_GATEWAY, BANKED_GATEWAY, GATEWAY_TUNNEL_TEMPLATE}),
        ("configs/evals/", {OFFLINE_EVAL, NEGATIVE_EVAL, BANKED_EVAL}),
        ("configs/agents/", set(AGENT_SPECS)),
        ("configs/workflows/", {DBOS_CONFIG}),
        (
            "configs/observability/",
            {
                COMPOSE,
                COLLECTOR,
                POSTGRES_INIT,
                GRAFANA_DATASOURCE,
                GRAFANA_DASHBOARDS,
                GRAFANA_OVERVIEW,
            },
        ),
    ):
        tracked = {p for p in _git_tracked_files() if p.startswith(folder)}
        assert tracked == expected, f"Unexpected tracked files: {sorted(tracked ^ expected)}"
    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        for number, line in enumerate(
            (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines(), 1
        ):
            if "$" in line and not GATEWAY_KEY_LINE_RE.fullmatch(line):
                pytest.fail(f"Only key lines may contain $ in {rel}:{number}", pytrace=False)
    base_text = (REPO_ROOT / BASE_GATEWAY).read_text(encoding="utf-8")
    try:
        base = _loads_gateway_yaml_strict(base_text, BASE_GATEWAY)
    except ValueError as exc:
        pytest.fail(str(exc), pytrace=False)
    if not _exact_type_equal(base, EXPECTED_BASE_GATEWAY):
        pytest.fail(f"Unexpected structure in {BASE_GATEWAY}", pytrace=False)
    banked = _load_yaml_mapping(BANKED_GATEWAY)
    client_auth = banked["llm"]["policies"]["apiKey"]
    assert client_auth["mode"] == "strict", "Only strict mode rejects requests without a key"
    keys = [entry["key"] for entry in client_auth["keys"]]
    keys += [entry["params"]["apiKey"] for entry in banked["llm"]["models"]]
    for key in keys:
        if not isinstance(key, str) or not ENV_REFERENCE_RE.fullmatch(key):
            pytest.fail(f"Keys must be $ENV_VAR references in {BANKED_GATEWAY}", pytrace=False)
    _check_banked_gateway((REPO_ROOT / BANKED_GATEWAY).read_text(encoding="utf-8"))
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert manifest["layers"]["L5"]["gateway_admin_addr"] == banked["config"]["adminAddr"] == "off"
    addresses = [banked["config"][key] for key in ("statsAddr", "readinessAddr")]
    assert manifest["layers"]["L5"]["gateway_stats_readiness_addrs"] == addresses
    assert manifest["layers"]["L5"]["gateway_bind"] == "127.0.0.1:20128"
    tracing = banked["frontendPolicies"]["tracing"]
    assert manifest["layers"]["L5"]["gateway_tracing_addr"] == tracing["host"]

    fm = manifest["frontier_models"]
    approved = {
        ("openai", fm["openai_primary"]),
        ("anthropic", fm["anthropic_primary"]),
        ("anthropic", fm["anthropic_companion"]),
        ("gemini", fm["google_primary"]),
        ("gemini", fm["google_long_horizon"]),
        ("gemini", fm["google_fast"]),
    }
    routed = _banked_gateway_pairs()
    assert len(routed) == len(approved)
    assert set(routed) == approved
    evaluated = _banked_eval_pairs()
    assert evaluated, f"{BANKED_EVAL} must name at least one provider"
    assert set(evaluated) <= approved, "Banked eval names a <provider>/<model> pair with no route"
    for rel in AGENT_SPECS:
        assert _agent_spec_pair(rel) in approved, f"{rel} names a <provider>/<model> with no route"
    _check_banked_eval((REPO_ROOT / BANKED_EVAL).read_text(encoding="utf-8"))


def test_observability_stack_has_the_reviewed_values() -> None:
    def load(rel: str) -> Any:
        return _loads_gateway_yaml_strict((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)

    # Docker and Grafana accept some mistakes without an error: a short "3000:3000" listens on every
    # interface, and a misspelled Grafana variable brings back the admin/admin account.
    compose = load(COMPOSE)
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    l9 = manifest["layers"]["L9"]
    pins = l9["pins"]
    images = {
        "mlflow": f"ghcr.io/mlflow/mlflow:v{pins['mlflow']}",
        "otel-collector": f"otel/opentelemetry-collector:{pins['otel_collector']}",
        "postgres": f"postgres:{manifest['layers']['L10_L11']['pins']['postgres']}-alpine3.24",
        "grafana": f"grafana/grafana:{pins['grafana']}",
    }
    for name, image in images.items():
        actual = compose["services"][name]["image"]
        assert actual.startswith(f"{image}@sha256:"), f"{name} differs from the manifest pin"
    if not _exact_type_equal(compose, EXPECTED_COMPOSE):
        pytest.fail(f"Unexpected structure in {COMPOSE}", pytrace=False)
    if not _exact_type_equal(load(COLLECTOR), EXPECTED_COLLECTOR):
        pytest.fail(f"Unexpected structure in {COLLECTOR}", pytrace=False)
    if not _exact_type_equal(load(GRAFANA_DATASOURCE), EXPECTED_GRAFANA_DATASOURCE):
        pytest.fail(f"Unexpected structure in {GRAFANA_DATASOURCE}", pytrace=False)
    if not _exact_type_equal(load(GRAFANA_DASHBOARDS), EXPECTED_GRAFANA_DASHBOARDS):
        pytest.fail(f"Unexpected structure in {GRAFANA_DASHBOARDS}", pytrace=False)
    overview = (REPO_ROOT / GRAFANA_OVERVIEW).read_text(encoding="utf-8")
    # Grafana replaces $ expressions in both files, in the JSON as dashboard variables and macros.
    for rel, text in (
        (GRAFANA_DASHBOARDS, (REPO_ROOT / GRAFANA_DASHBOARDS).read_text(encoding="utf-8")),
        (GRAFANA_OVERVIEW, overview),
    ):
        assert "$" not in text, f"No $ allowed in {rel}"
    if not _exact_type_equal(
        _loads_json_strict(overview, GRAFANA_OVERVIEW), EXPECTED_GRAFANA_OVERVIEW
    ):
        pytest.fail(f"Unexpected structure in {GRAFANA_OVERVIEW}", pytrace=False)
    init_body = re.sub(
        r"^--.*\n", "", (REPO_ROOT / POSTGRES_INIT).read_text(encoding="utf-8"), flags=re.MULTILINE
    )
    assert init_body == EXPECTED_POSTGRES_INIT_BODY, f"Unexpected SQL in {POSTGRES_INIT}"


def test_compose_ports_accept_the_reviewed_stack() -> None:
    assert _compose_hosts_and_ports(_load_yaml_mapping(COMPOSE)) == [
        ("127.0.0.1", 5001),
        ("127.0.0.1", 4317),
        ("127.0.0.1", 4318),
        ("127.0.0.1", 3000),
    ]


@pytest.mark.parametrize(
    ("service", "change"),
    [
        ("postgres", {"ports": ["5432:5432"]}),
        ("postgres", {"ports": ["0.0.0.0:5432:5432"]}),
        ("postgres", {"ports": ["127.0.0.1:5432:5432"]}),
        ("postgres", {"ports": [5432]}),
        ("postgres", {"ports": [{"published": "5432", "target": 5432}]}),
        ("postgres", {"ports": [{"host_ip": "0.0.0.0", "published": "5432", "target": 5432}]}),  # noqa: S104
        ("postgres", {"ports": [{"host_ip": "127.0.0.1", "published": "5432", "target": 5432}]}),
        ("postgres", {"network_mode": "host"}),
        ("postgres", {"networks": ["host"]}),
        ("postgres", {"extends": {"file": "other.yaml", "service": "postgres"}}),
        ("postgres", {"<<": {"network_mode": "host"}}),
        ("grafana", {"ports": []}),
        ("grafana", {"ports": None}),
        ("sidecar", {"image": "example"}),
    ],
)
def test_compose_ports_refuse_every_other_listener(service: str, change: dict[str, Any]) -> None:
    compose = _load_yaml_mapping(COMPOSE)
    compose["services"].setdefault(service, {}).update(change)
    with pytest.raises((AssertionError, KeyError, TypeError)):
        _compose_hosts_and_ports(compose)


def _check_postgres_init(init: str) -> None:
    """Fail unless init.sql is one transaction that first refuses a wrong password."""
    code = re.sub(r"^--.*\n", "", init, flags=re.MULTILINE)
    # The exact text: a check that is weaker, moved, or commented out fails like a missing one.
    assert code.startswith(POSTGRES_INIT_START), "init.sql must start with the password check"
    body, commit, rest = code.removeprefix(POSTGRES_INIT_START).partition("COMMIT;\n")
    assert (commit, rest) == ("COMMIT;\n", ""), "init.sql must end with its only COMMIT"
    # A psql command can change the password or skip lines. The words end the transaction early.
    early = re.search(r"\\|\b(abort|begin|commit|end|rollback|start)\b", body, re.IGNORECASE)
    assert early is None, f"Not allowed between the password check and COMMIT: {early}"
    assert body.count(POSTGRES_READER) == body.count("reader_password") == 1


def test_postgres_reader_password_can_not_change_in_grafana() -> None:
    # Grafana expands $ inside the secret file, so init.sql must refuse every other password format.
    _check_postgres_init((REPO_ROOT / POSTGRES_INIT).read_text(encoding="utf-8"))
    source = _load_yaml_mapping(GRAFANA_DATASOURCE)["datasources"][0]
    assert source["secureJsonData"] == {"password": "$__file{/run/secrets/l10_reader_password}"}


@pytest.mark.parametrize(
    "edits",
    [
        pytest.param([("    RAISE EXCEPTION ", "    -- RAISE EXCEPTION ")], id="no-exception"),
        pytest.param([("    RAISE EXCEPTION ", "    RAISE NOTICE ")], id="only-a-notice"),
        pytest.param(
            [("current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN", "false THEN")],
            id="condition-false",
        ),
        pytest.param([("'^[0-9a-f]{64}$'", "'^.*$'")], id="weaker-format"),
        pytest.param(
            [("  END IF;\nEND $$;", "  END IF;\nEXCEPTION WHEN OTHERS THEN NULL;\nEND $$;")],
            id="exception-caught",
        ),
        pytest.param(
            [(POSTGRES_GUARD, "SELECT :'reader_password' ~ '^[0-9a-f]{64}$';\n")],
            id="query-without-if",
        ),
        pytest.param([(POSTGRES_GUARD, "")], id="no-check"),
        pytest.param([(POSTGRES_GUARD, f"/*\n{POSTGRES_GUARD}*/\n")], id="commented-out"),
        pytest.param(
            [(POSTGRES_GUARD, ""), (POSTGRES_READER, POSTGRES_READER + POSTGRES_GUARD)],
            id="after-the-role",
        ),
        pytest.param(
            [(POSTGRES_READER, "\\set reader_password `cat /other`\n" + POSTGRES_READER)],
            id="password-replaced-later",
        ),
        pytest.param([(":'reader_password';\nGRANT", "'other';\nGRANT")], id="other-password"),
        pytest.param([(POSTGRES_READER, "COMMIT;\n" + POSTGRES_READER)], id="commit-too-early"),
        pytest.param([("BEGIN;\n", "")], id="no-transaction"),
        pytest.param([("COMMIT;\n", "")], id="no-commit"),
        pytest.param([("\\set ON_ERROR_STOP on\n", "")], id="errors-ignored"),
    ],
)
def test_postgres_init_check_catches_every_weakening(edits: list[tuple[str, str]]) -> None:
    init = (REPO_ROOT / POSTGRES_INIT).read_text(encoding="utf-8")
    for old, new in edits:
        assert init.count(old) == 1, old
        init = init.replace(old, new)
    with pytest.raises(AssertionError):
        _check_postgres_init(init)


def test_gateway_tunnel_plist_template_forwards_data_port_only() -> None:
    plist = plistlib.loads((REPO_ROOT / GATEWAY_TUNNEL_TEMPLATE).read_bytes())
    assert plist["Label"] == "local.sota.banked-gateway-tunnel"
    assert plist["RunAtLoad"] is True
    assert plist["KeepAlive"] is True
    expected_args = [
        "/usr/bin/ssh",
        "-F",
        "none",
        "-N",
        "-T",
        "-p",
        "REPLACE_WITH_PORT",
        "-o",
        'IdentityFile="REPLACE_WITH_IDENTITY_FILE"',
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        'UserKnownHostsFile="REPLACE_WITH_KNOWN_HOSTS"',
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "GatewayPorts=no",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-L",
        "127.0.0.1:20128:127.0.0.1:20128",
        "REPLACE_WITH_USER@REPLACE_WITH_HOST",
    ]
    assert plist["ProgramArguments"] == expected_args


def test_install_hooks(tmp_path: Path) -> None:
    stub = 'echo "$*" >> "$HOME/calls"'
    res = _run_just_with_stubs("install-hooks", tmp_path, {"prek": stub}, {"HOME": str(tmp_path)})
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "calls").read_text().splitlines() == ["install"]


def test_just_helpers_drop_inherited_just_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = {
        "JUST_COLOR": "always",
        "JUST_TIMESTAMP": "true",
        "JUST_VERBOSE": "1",
        "JUST_QUIET": "true",
        "JUST_DRY_RUN": "true",
        "JUST_JUSTFILE": str(tmp_path / "missing"),
    }
    for name, value in hostile.items():
        monkeypatch.setenv(name, value)
    assert hostile.keys().isdisjoint(_clean_just_env())
    # `__wrapped__` skips the cache, which may hold a path from before the variables were set.
    assert Path(_real_just.__wrapped__()).is_file()
    stubs = {"prek": 'echo "stub:$*"'}
    res = _run_just_with_stubs("install-hooks", tmp_path, stubs, {"HOME": str(tmp_path)})
    assert (res.returncode, res.stdout, res.stderr) == (0, "stub:install\n", "prek install\n")
    test_review_codex_recipe(tmp_path, monkeypatch)


def test_run_just_with_stubs_isolates_stub_dir_containing_pathsep(tmp_path: Path) -> None:
    colon_dir = tmp_path / f"a{os.pathsep}b"
    colon_dir.mkdir()
    stubs = {"prek": 'echo "stub:$*" >> "$HOME/calls"'}
    res = _run_just_with_stubs("install-hooks", colon_dir, stubs, {"HOME": str(colon_dir)})
    assert res.returncode == 0, res.stderr
    assert (colon_dir / "calls").read_text(encoding="utf-8").splitlines() == ["stub:install"]
    with pytest.raises(AssertionError, match="PATH would split"):
        _run_just_with_stubs("install-hooks", colon_dir, {"prek": "true"}, {}, host_path=False)


@pytest.mark.parametrize(
    ("name", "parent"),
    [("plain", None), (f"a{os.pathsep}b", "/tmp")],  # noqa: S108
)
def test_stub_parent_respects_tmpdir_without_pathsep(
    monkeypatch: pytest.MonkeyPatch, name: str, parent: str | None
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", f"/base/{name}")
    assert _stub_parent() == parent


def test_run_just_with_stubs_fails_closed_when_stub_not_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs: list[object] = []
    # On a noexec mount, chmod succeeds but X_OK is still denied.
    monkeypatch.setattr(os, "access", lambda _path, mode: mode != os.X_OK)
    monkeypatch.setattr(subprocess, "run", lambda *args, **_kwargs: runs.append(args))
    with pytest.raises(AssertionError, match="Stub is not executable"):
        _run_just_with_stubs("install-hooks", tmp_path, {"prek": "true"}, {})
    with pytest.raises(AssertionError, match="Stub is not executable"):
        test_eval_inspect_isolates_env_and_hides_key(tmp_path)
    assert runs == []


@pytest.mark.parametrize("kind", ["link", "dangling", "dir", "config", "hardlink", "home", "slash"])
def test_sync_preflight(tmp_path: Path, kind: str) -> None:
    dest = tmp_path / "profiles"
    dest.mkdir()
    config, last = dest / "config.toml", dest / "adversarial.config.toml"
    target = tmp_path / "target"
    target.write_text("original")
    if kind == "config":
        config.symlink_to(last)
    elif kind in {"home", "slash"}:
        (tmp_path / "alias").symlink_to(dest)
    elif kind == "dir":
        last.mkdir()
    elif kind == "hardlink":
        config.write_text("unchanged")
        last.hardlink_to(config)
    else:
        last.symlink_to(target if kind == "link" else dest / "missing")
    before = set(dest.iterdir())
    folder = str(tmp_path / "alias" if kind in {"home", "slash"} else dest)
    env = {"HOME": str(tmp_path), "CODEX_HOME": folder + ("/" if kind == "slash" else "")}
    res = _run_just_with_stubs("sync-codex-profiles", tmp_path, {}, env)
    assert res.returncode != 0
    assert "Refusing" in res.stderr or "Unsafe profile" in res.stderr
    assert target.read_text() == "original"
    assert set(dest.iterdir()) == before
    assert last.is_symlink() == (kind in {"link", "dangling"})


CHARTER_LINKS = (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md")


def _frontier_models() -> dict[str, Any]:
    text = (REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)["frontier_models"]


def _doctor_host(home: Path) -> dict[str, str]:
    """Create valid charter links in `home` and return stubs for the commands `just doctor` runs."""
    (home / ".agents").mkdir()
    (home / ".agents/CHARTER.md").write_text("charter")
    for link in CHARTER_LINKS:
        (home / link).parent.mkdir(exist_ok=True)
        (home / link).symlink_to(home / ".agents/CHARTER.md")
    pins = _frontier_models()
    digest = pins["local_embedding_digests"]["740m-q8_0"]
    tags = {"models": [{"name": pins["local_embedding_only"], "digest": digest}]}
    (home / "tags").write_text(json.dumps(tags))
    (home / "pins").write_text(json.dumps(pins))
    gateway = "echo gateway-called"
    gateway_digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    query = "-o=json .frontier_models UPSTREAM_MANIFEST.toml"
    curl = f"-q -fsS --noproxy * --max-time 5 {pins['local_embedding_endpoint']}/api/tags"
    return {
        "agentgateway": gateway,
        "prek": 'echo "prek-called $*"',
        "yq": f'case "$*" in "{query}") cat "$HOME/pins" ;; '
        f"*sha256*) echo {gateway_digest} ;; *) exit 9 ;; esac",
        "curl": f'[ "$*" = \'{curl}\' ] && cat "$HOME/tags"',
    }


@pytest.mark.parametrize(
    "case",
    list(EXPECTED_CODEX_PROFILES)
    + ["good", "codex", "claude", "link", "absent", "missing", "allow", "ask", "deny"]
    + ["sandbox", "bad", "multi"],
)
def test_host_doctor(tmp_path: Path, case: str) -> None:
    env = {"HOME": str(tmp_path), "CODEX_HOME": ""}
    dest = tmp_path / (".codex" if case in {"good", "claude"} else "other")
    claude = tmp_path / (".claude" if case in {"good", "codex"} else "settings")
    profile = dest / "fast.config.toml"
    if dest.name == "other":
        env["CODEX_HOME"] = str(dest)
        dest.mkdir()
        profile.write_text("old")
        (dest / "config.toml").write_text("keep")
    res = _run_just_with_stubs("sync-codex-profiles", tmp_path, {}, env)
    assert res.returncode == 0, res.stderr
    if env["CODEX_HOME"]:
        assert (dest / "config.toml").read_text() == "keep"
    for name in EXPECTED_CODEX_PROFILES:
        path = dest / f"{name}.config.toml"
        assert path.read_bytes() == (REPO_ROOT / "configs/codex" / path.name).read_bytes()
        assert path.stat().st_mode & 0o777 == 0o600

    marker = "fake-marker"
    cfg = json.loads((REPO_ROOT / "configs/claude/settings.template.json").read_text())
    cfg["env"]["SAMPLE"] = marker
    rules = cfg["permissions"]
    rules["deny"].append("Read(extra)")
    if case in EXPECTED_CODEX_PROFILES:
        (dest / f"{case}.config.toml").write_text("drift")
    elif case == "absent":
        profile.unlink()
    elif case == "link":
        profile.rename(tmp_path / "same")
        profile.symlink_to(tmp_path / "same")
    elif case == "missing":
        rules["deny"].pop(0)
    elif case in {"allow", "ask", "deny"}:
        rules.setdefault(case, []).append("Write(example)")
    elif case == "sandbox":
        cfg["sandbox"] = None
    elif case == "bad":
        rules["deny"] = marker
    env["CLAUDE_CONFIG_DIR"] = str(claude) if claude.name == "settings" else ""
    stubs = _doctor_host(tmp_path)
    claude.mkdir(exist_ok=True)
    (claude / "settings.json").write_text(json.dumps(cfg) * (2 if case == "multi" else 1))
    res = _run_just_with_stubs("doctor", tmp_path, stubs, env)
    assert marker not in res.stdout + res.stderr
    assert res.stdout.count("gateway-called") == 2
    assert "prek-called validate-config .pre-commit-config.yaml" in res.stdout
    if case in {"good", "codex", "claude"}:
        assert res.returncode == 0, res.stderr
        summary = r"comparison.*security.*Skipped hook.*claude.*codex.*effort.*teams.*ports.*races"
        assert re.search(summary, res.stdout.splitlines()[-1])
    elif case in {*EXPECTED_CODEX_PROFILES, "link", "absent"}:
        reason = {"link": "a link", "absent": "missing"}.get(case, "different")
        assert res.returncode and f"CODEX_HOME {dest}/" in res.stderr
        assert f"is {reason}" in res.stderr and "Orca" in res.stderr
    else:
        reason = "Write" if case in {"allow", "ask", "deny"} else case
        assert res.returncode and f"CLAUDE_CONFIG_DIR {claude}/settings.json" in res.stderr
        assert f"— {reason}" in res.stderr and "Write(example)" not in res.stderr


def _run_doctor_with_good_configs(
    home: Path, stubs: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    env = {"HOME": str(home), "CODEX_HOME": "", "CLAUDE_CONFIG_DIR": ""}
    for name in EXPECTED_CODEX_PROFILES:
        shutil.copy(REPO_ROOT / f"configs/codex/{name}.config.toml", home / ".codex")
    shutil.copy(REPO_ROOT / "configs/claude/settings.template.json", home / ".claude/settings.json")
    return _run_just_with_stubs("doctor", home, stubs, env)


@pytest.mark.parametrize(
    ("link", "kind"),
    [(link, "elsewhere") for link in CHARTER_LINKS]
    + [(CHARTER_LINKS[0], kind) for kind in ("absent", "hardlink", "dangling", "directory")],
)
def test_host_doctor_charter_links(tmp_path: Path, link: str, kind: str) -> None:
    stubs = _doctor_host(tmp_path)
    charter, path = tmp_path / ".agents/CHARTER.md", tmp_path / link
    (charter if kind in {"dangling", "directory"} else path).unlink()
    if kind == "hardlink":
        path.hardlink_to(charter)
    elif kind == "directory":
        charter.mkdir()
    elif kind == "elsewhere":
        (tmp_path / "other").write_text("charter")
        path.symlink_to(tmp_path / "other")
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert res.returncode != 0
    assert f"{path} is not a link to an existing file {charter}" in res.stderr


@pytest.mark.parametrize(
    ("models", "ok"),
    [
        ({"embeddinggemma-2:740m": "740m-q8_0", "embeddinggemma-2:740m-q8_0": "740m-q8_0"}, True),
        ({"embeddinggemma-2:740m": "740m-mxfp8"}, True),
        ({"embeddinggemma-2:740m-q8_0": "740m-q8_0"}, False),
        ({"embeddinggemma-2:740m": "740m-q8_0", "chat:1b": "0" * 64}, False),
        ({"embeddinggemma-2:740m": "0" * 64}, False),
        ({"embeddinggemma-2:740m": None}, False),
        ({}, False),
        (None, False),
    ],
)
def test_host_doctor_ollama_has_only_pinned_models(
    tmp_path: Path, models: dict[str, str | None] | None, ok: bool
) -> None:
    stubs = _doctor_host(tmp_path)
    if models is None:
        # Ollama did not answer: the text is valid, so only the exit code of curl can tell.
        stubs["curl"] += "; exit 7"
    else:
        pins = _frontier_models()["local_embedding_digests"]
        entries = [
            {"name": name} | ({} if tag is None else {"digest": pins.get(tag, tag)})
            for name, tag in models.items()
        ]
        (tmp_path / "tags").write_text(json.dumps({"models": entries}))
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert (res.returncode == 0) is ok, res.stderr
    assert ("Ollama on 127.0.0.1:11434 did not answer" in res.stderr) is not ok


@pytest.mark.parametrize("kind", ["two documents", "models is an object", "yq fails"])
def test_host_doctor_rejects_malformed_ollama_input(tmp_path: Path, kind: str) -> None:
    stubs = _doctor_host(tmp_path)
    tags = tmp_path / "tags"
    good = json.loads(tags.read_text())
    if kind == "two documents":
        chat = {"models": [{"name": "chat:1b", "digest": "0" * 64}]}
        tags.write_text(json.dumps(chat) + tags.read_text())
    elif kind == "models is an object":
        tags.write_text(json.dumps({"models": {"a": good["models"][0]}}))
    else:
        stubs["yq"] = stubs["yq"].replace('/pins" ;;', '/pins"; exit 7 ;;')
    res = _run_doctor_with_good_configs(tmp_path, stubs)
    assert res.returncode != 0 and "Validated" not in res.stdout


def test_embedding_digests_match_the_adr() -> None:
    digests = _frontier_models()["local_embedding_digests"]
    assert set(digests) == {"740m-q8_0", "740m-mxfp8"}
    adr = next((REPO_ROOT / "docs/adrs").glob("ADR-0002-*.md")).read_text(encoding="utf-8")
    for tag, digest in digests.items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest)
        assert re.search(rf"manifests/{tag}\) `sha256:{digest}`", adr), tag


def test_gateway_validate_never_runs_an_unpinned_binary(tmp_path: Path) -> None:
    marker = tmp_path / "executed"
    res = _run_just_with_stubs(
        "gateway-validate", tmp_path, {"agentgateway": f"touch '{marker}'"}, {}
    )
    assert res.returncode != 0
    assert "agentgateway SHA-256 mismatch" in res.stderr
    assert not marker.exists(), "An unpinned agentgateway binary was executed"


def test_gateway_validate_runs_the_pinned_binary_on_temporary_copies(tmp_path: Path) -> None:
    log = tmp_path / "calls"
    gateway = (
        f"printf '%s\\n' \"$*\" >> '{log}'\n"
        'cmp "$3" "configs/gateway/$(basename "$3")" || exit 1\n'
        'case "$3" in *banked*) [ "$SOTA_GATEWAY_API_KEY" = placeholder ] ;; esac'
    )
    digest = hashlib.sha256(f"#!/bin/sh\n{gateway}\n".encode()).hexdigest()
    key = {"darwin": "darwin_arm64", "linux": "linux_amd64"}[sys.platform]
    query = f"-r .layers.L5.agentgateway_sha256.{key} UPSTREAM_MANIFEST.toml"
    yq = f"[ \"$*\" = '{query}' ] && echo {digest} || echo null"
    res = _run_just_with_stubs(
        "gateway-validate", tmp_path, {"agentgateway": gateway, "yq": yq}, {}
    )
    assert res.returncode == 0, res.stderr
    calls = [line.split(" ") for line in log.read_text(encoding="utf-8").splitlines()]
    assert [call[:2] for call in calls] == [["--validate-only", "-f"]] * 2
    copies = [Path(call[2]) for call in calls]
    assert [copy.name for copy in copies] == [Path(BASE_GATEWAY).name, Path(BANKED_GATEWAY).name]
    for copy in copies:
        assert not copy.resolve().is_relative_to(REPO_ROOT.resolve())
        assert not copy.exists(), "The temporary copy was left behind"


def _run_gateway_validate_runtime(
    tmp_path: Path, exit_code: int = 0, case: str = "valid"
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """Run the recipe on staged copies. The fake gateway records its arguments and environment."""
    calls = tmp_path / "calls"
    calls.mkdir()
    runtime = tmp_path / "run time"
    runtime.mkdir()
    gateway, config = runtime / "agentgateway", runtime / Path(BANKED_GATEWAY).name
    # Values are recorded only for the fixed names, so a regression cannot write secrets to disk.
    fixed = "|".join(VALIDATE_RUNTIME_ENV)
    gateway.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{calls}/args'\n"
        f"env | cut -d= -f1 > '{calls}/names'\n"
        f"env | grep -E '^({fixed})=' > '{calls}/values'\nexit {exit_code}\n",
        encoding="utf-8",
    )
    digest = hashlib.sha256(gateway.read_bytes()).hexdigest()
    shutil.copyfile(REPO_ROOT / BANKED_GATEWAY, config)
    if case == "digest":
        digest = "0" * 64
    elif case == "drift":
        config.write_text(config.read_text(encoding="utf-8") + "# drift\n", encoding="utf-8")
    gateway.chmod({"bin-mode": 0o755, "bin-setuid": 0o4500}.get(case, 0o500))
    config.chmod({"config-mode": 0o644, "config-setuid": 0o4400}.get(case, 0o400))
    if case in {"bin-setuid", "config-setuid"}:
        path = gateway if case == "bin-setuid" else config
        if not path.stat().st_mode & 0o4000:
            pytest.skip("this filesystem drops the setuid bit")
    if case in {"bin-link", "config-link"}:
        path = gateway if case == "bin-link" else config
        path.symlink_to(path.rename(tmp_path / "target"))
    key = {"darwin": "darwin_arm64", "linux": "linux_amd64"}[sys.platform]
    query = f"-r .layers.L5.agentgateway_sha256.{key} UPSTREAM_MANIFEST.toml"
    # The recipe must use the yq passed to it, not the first one in PATH.
    stubs = {"yq": "exit 1"}
    pinned_yq = tmp_path / "pinned yq"
    pinned_yq.write_text(f"#!/bin/sh\n[ \"$*\" = '{query}' ] && echo {digest}\n", encoding="utf-8")
    pinned_yq.chmod(0o755)
    hostile = dict.fromkeys(VALIDATE_RUNTIME_ENV.keys() - {"PATH"}, "inherited")
    env = {**HOSTILE_EVAL_ENV, **hostile, "ADMIN_ADDR": "192.0.2.1:15000"}
    binary = os.path.relpath(gateway, REPO_ROOT) if case == "relative" else str(gateway)
    args = (binary, str(config), str(pinned_yq))
    res = _run_just_with_stubs("gateway-validate-runtime", tmp_path, stubs, env, *args)
    return res, calls, config


def test_gateway_validate_runtime_isolates_the_staged_binary(tmp_path: Path) -> None:
    res, calls, config = _run_gateway_validate_runtime(tmp_path)
    assert res.returncode == 0, res.stderr
    args = (calls / "args").read_text(encoding="utf-8").splitlines()
    assert args == ["--validate-only", "-f", str(config)]
    names = set((calls / "names").read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
    assert names == set(VALIDATE_RUNTIME_ENV)
    assert set((calls / "values").read_text(encoding="utf-8").splitlines()) == {
        f"{name}={value}" for name, value in VALIDATE_RUNTIME_ENV.items()
    }


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("bin-mode", "binary mode must be 500, got 755"),
        ("config-mode", "config mode must be 400, got 644"),
        # tests/test_report.py names these two cases.
        pytest.param("bin-setuid", "binary mode must be 500, got 4500", id="bin-setuid"),
        pytest.param("config-setuid", "config mode must be 400, got 4400", id="config-setuid"),
        ("bin-link", "binary is a link"),
        ("config-link", "config is a link"),
        ("digest", "agentgateway SHA-256 mismatch"),
        ("drift", "config differs from the tracked banked config"),
        ("relative", "binary path must be absolute"),
    ],
)
def test_gateway_validate_runtime_refuses_before_running(
    tmp_path: Path, case: str, reason: str
) -> None:
    res, calls, _ = _run_gateway_validate_runtime(tmp_path, case=case)
    assert res.returncode != 0
    assert reason in res.stderr
    assert list(calls.iterdir()) == [], "The gateway binary ran before every check passed"


def test_gateway_validate_runtime_keeps_the_exit_code(tmp_path: Path) -> None:
    res, calls, _ = _run_gateway_validate_runtime(tmp_path, exit_code=7)
    assert res.returncode == 7, res.stderr
    assert (calls / "args").exists()


def test_gateway_validate_keys_refuses_a_missing_or_blank_key(tmp_path: Path) -> None:
    names = sorted(VALIDATE_RUNTIME_ENV.keys() - {"PATH"})
    stubs = {
        "fnox": f"printf '%s\\n' \"$@\" > '{tmp_path}/fnox-args'\n"
        f"env | cut -d= -f1 > '{tmp_path}/fnox-names'\n"
        'while [ "$1" != "--" ]; do shift || exit 2; done\nshift\nexec "$@"',
        "yq": f"printf '%s\\0' \"$@\" > '{tmp_path}/yq-args'\nexit 7",
    }
    hostile = {**HOSTILE_EVAL_ENV, **dict.fromkeys(names, "inherited")}
    res = _run_just_with_stubs("gateway-validate-keys", tmp_path, stubs, hostile)
    assert res.returncode == 7, "The recipe must return the exit code of yq"
    # A key from the caller's shell would hide one that is missing in fnox.
    fnox_names = set((tmp_path / "fnox-names").read_text(encoding="utf-8").splitlines())
    assert fnox_names - SHELL_OWN_NAMES == {"PATH", "HOME"}
    # The check must ask fnox for the keys exactly as the start of the gateway does.
    start, fnox = _gateway_unit_command("exec", tmp_path)
    fnox_args = (tmp_path / "fnox-args").read_text(encoding="utf-8").splitlines()
    options = start[start.index(str(fnox)) + 1 : start.index("--") + 1]
    assert fnox_args[: len(options)] == options

    yq = shutil.which("yq")
    assert yq is not None, "yq CLI must be installed"
    yq_args = (tmp_path / "yq-args").read_text(encoding="utf-8").split("\0")[:-1]
    inherited = {name: value for name, value in os.environ.items() if name not in names}
    good = dict.fromkeys(names, "SYNTHETIC_KEY_MARKER")

    def check(keys: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**inherited, **keys}
        return subprocess.run([yq, *yq_args], env=env, text=True, capture_output=True, check=False)

    assert check(good).returncode == 0
    for name in names:
        others = {key: value for key, value in good.items() if key != name}
        for keys in (others, *({**others, name: blank} for blank in ("", "  ", "\t\r\n"))):
            res = check(keys)
            assert res.returncode == 1, f"{name}={keys.get(name)!r} was accepted"
            assert f"{name} is missing or blank" in res.stderr
            assert "SYNTHETIC_KEY_MARKER" not in res.stdout + res.stderr


def test_systemd_gateway_unit_contract() -> None:
    tracked = {p for p in _git_tracked_files() if p.startswith("configs/systemd/")}
    assert tracked == {GATEWAY_UNIT}
    text = (REPO_ROOT / GATEWAY_UNIT).read_text(encoding="utf-8")
    assert "0.0.0.0" not in text  # noqa: S104
    assert "$" not in text, "Keys must come from fnox, not from the unit"
    assert FORBIDDEN_PORTS.isdisjoint(int(number) for number in re.findall(r"\d+", text))

    sections: dict[str, list[str]] = {}
    for line in filter(None, text.splitlines()):
        if line.startswith("["):
            assert line not in sections, f"Duplicate section {line} in {GATEWAY_UNIT}"
            sections[line] = []
        else:
            sections[next(reversed(sections))].append(line)
    assert list(sections) == ["[Unit]", "[Service]", "[Install]"]

    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    version = layers["L5"]["agentgateway_version"]
    description, *unit = sections["[Unit]"]
    assert description.startswith("Description=") and f"(agentgateway v{version}, " in description
    assert unit == ["After=network.target"]
    assert sections["[Install]"] == ["WantedBy=default.target"]
    just, yq, fnox = (
        f"%h/.local/share/mise/installs/{tool}/{layers['L0']['pins'][tool]}/{tool}"
        for tool in ("just", "yq", "fnox")
    )
    repo, runtime = "%h/sota-harness", "%t/sota-agentgateway"
    binary, config = f"{runtime}/agentgateway", f"{runtime}/agentgateway.banked.yaml"
    keys = "SOTA_GATEWAY_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY"
    clean_env = "/usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=%h"
    # Comparing the whole section also rejects an added directive and a changed order.
    assert sections["[Service]"] == [
        "Type=simple",
        f"WorkingDirectory={repo}",
        "RuntimeDirectory=sota-agentgateway",
        "RuntimeDirectoryMode=0700",
        "UMask=0077",
        "LimitCORE=1",
        "NoNewPrivileges=yes",
        "Environment=PATH=/usr/local/bin:/usr/bin:/bin",
        "Environment=NO_PROXY=127.0.0.1",
        "Environment=no_proxy=127.0.0.1",
        "UnsetEnvironment=JUST_DRY_RUN ADMIN_ADDR STATS_ADDR READINESS_ADDR "
        "HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy",
        f"ExecStartPre=/usr/bin/rm -f {binary} {config}",
        f"ExecStartPre=/usr/bin/install -m 0500 %h/.local/bin/agentgateway {binary}",
        f"ExecStartPre=/usr/bin/install -m 0400 {repo}/{BANKED_GATEWAY} {config}",
        f"ExecStartPre={clean_env} {just} --justfile {repo}/justfile --working-directory {repo} "
        f"gateway-validate-runtime {binary} {config} {yq}",
        f"ExecStartPre={clean_env} {just} --justfile {repo}/justfile --working-directory {repo} "
        f"gateway-validate-keys {fnox} {yq}",
        f"ExecStart={clean_env} NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 {fnox} "
        f"--no-defaults --profile banked_api exec --only {keys} "
        f"-- {binary} -f {config}",
        f"ExecStopPost=-/usr/bin/rm -f {binary} {config}",
        "Restart=on-failure",
        "RestartSec=5s",
    ]


def _gateway_unit_command(word: str, tmp_path: Path) -> tuple[list[str], Path]:
    """Return the unit command that has `word`, using tmp_path for %h and %t, and its program."""
    lines = (REPO_ROOT / GATEWAY_UNIT).read_text(encoding="utf-8").splitlines()
    commands = [line.partition("=")[2].split() for line in lines if line.startswith("ExecStart")]
    matches = [command for command in commands if word in command]
    assert len(matches) == 1, f"The unit must have exactly one command with {word}"
    home, runtime = str(tmp_path / "home"), str(tmp_path / "run")
    argv = [arg.replace("%h", home).replace("%t", runtime) for arg in matches[0]]
    assert argv[:2] == ["/usr/bin/env", "-i"]
    path = Path(next(arg for arg in argv[2:] if "=" not in arg))
    path.parent.mkdir(parents=True)
    return argv, path


@pytest.mark.parametrize(
    ("recipe", "reason"),
    [
        ("gateway-validate-runtime", "binary is a link, missing, or not a regular file: {}"),
        ("gateway-validate-keys", "{}"),
    ],
    ids=["runtime", "keys"],
)
def test_systemd_unit_validation_ignores_an_inherited_dry_run(
    tmp_path: Path, recipe: str, reason: str
) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    argv, unit_just = _gateway_unit_command(recipe, tmp_path)
    # A mise shim needs the caller's environment, so ask just for the path of its real binary.
    probe = tmp_path / "probe.just"
    probe.write_text("path := just_executable()\n", encoding="utf-8")
    unit_just.symlink_to(
        subprocess.check_output(
            [just, "--justfile", str(probe), "--evaluate", "path"],
            cwd=REPO_ROOT,
            env=_clean_just_env(),
            text=True,
        )
    )
    (tmp_path / "home" / "sota-harness").symlink_to(REPO_ROOT)
    # The recipe's first argument, the staged gateway or fnox, does not exist, so the recipe must
    # fail and name it. A dry run would print the recipe and exit 0.
    res = subprocess.run(
        argv, env={"JUST_DRY_RUN": "true"}, text=True, capture_output=True, check=False
    )
    assert res.returncode != 0, "An inherited JUST_DRY_RUN skipped the runtime validation"
    assert reason.format(argv[argv.index(recipe) + 1]) in res.stderr


def test_systemd_unit_gives_the_gateway_only_its_own_environment(tmp_path: Path) -> None:
    argv, fnox = _gateway_unit_command("exec", tmp_path)
    gateway = tmp_path / "run" / "sota-agentgateway" / "agentgateway"
    gateway.parent.mkdir(parents=True)
    fnox_env = {
        "PATH": VALIDATE_RUNTIME_ENV["PATH"],
        "HOME": str(tmp_path / "home"),
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
    }
    expected = {**fnox_env, **VALIDATE_RUNTIME_ENV}
    keys = " ".join(f"{name}=placeholder" for name in expected.keys() - fnox_env.keys())
    # Like the real fnox, the stub passes on whatever it inherits. Only the names are recorded, plus
    # the fixed values, and the caller's own environment is never used.
    stubs = {
        fnox: f"env | cut -d= -f1 > '{tmp_path}/fnox-names'\n"
        f'while [ "$1" != "--" ]; do shift || exit 2; done; shift\n{keys} exec "$@"',
        gateway: f"env | cut -d= -f1 > '{tmp_path}/names'\n"
        f"env | grep -E '^({'|'.join(expected)})=' > '{tmp_path}/values'",
    }
    for path, body in stubs.items():
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
    hostile = {
        **dict.fromkeys([*HOSTILE_EVAL_ENV, *expected], "inherited"),
        "CLAUDE_CODE_OAUTH_TOKEN": "sentinel",
        "ADMIN_ADDR": "192.0.2.1:15000",
    }
    res = subprocess.run(argv, env=hostile, text=True, capture_output=True, check=False)
    assert res.returncode == 0, res.stderr
    received = {
        name: set((tmp_path / name).read_text(encoding="utf-8").splitlines()) - SHELL_OWN_NAMES
        for name in ("fnox-names", "names")
    }
    assert received == {"fnox-names": set(fnox_env), "names": set(expected)}
    assert set((tmp_path / "values").read_text(encoding="utf-8").splitlines()) == {
        f"{name}={value}" for name, value in expected.items()
    }


def test_eval_banked_passes_only_the_gateway_client_key(tmp_path: Path) -> None:
    just = shutil.which("just")
    assert just is not None, "just CLI must be installed"
    dump = subprocess.check_output(
        [just, "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=_clean_just_env()
    )
    recipe = json.loads(dump)["recipes"]["eval-banked"]
    assert recipe["body"] == [[EVAL_BANKED_COMMAND]]
    assert recipe["dependencies"] == []
    marker = "SYNTHETIC_KEY_MARKER"
    expected = {**EVAL_BANKED_FIXED_ENV, "SOTA_GATEWAY_API_KEY": marker}
    # Only the fixed values are recorded, so a regression cannot write real secrets to disk.
    fixed = "|".join(expected)
    record = f"printf '%s\\n' \"${{0##*/}} $*\" >> '{tmp_path}/args'\n"

    def record_env(name: str) -> str:
        return (
            f"/usr/bin/env | cut -d= -f1 > '{tmp_path}/{name}-names'\n"
            f"/usr/bin/env | grep -E '^({fixed})=' > '{tmp_path}/{name}-values'\n"
        )

    stubs = {
        # The first `env` in PATH is this one, so its arguments are recorded too.
        "env": f'{record}exec /usr/bin/env "$@"',
        "fnox": f'{record}{record_env("fnox")}while [ "$1" != "--" ]; do shift || exit 2; done\n'
        f'shift\nSOTA_GATEWAY_API_KEY={marker} exec "$@"',
        "promptfoo": record + record_env("promptfoo"),
    }
    hostile = {
        **HOSTILE_EVAL_ENV,
        "SOTA_GATEWAY_API_KEY": "inherited",
        "SHELLOPTS": "xtrace",
    }
    res = _run_just_with_stubs("eval-banked", tmp_path, stubs, hostile)
    assert res.returncode == 0, res.stderr

    def lines(name: str) -> list[str]:
        return (tmp_path / name).read_text(encoding="utf-8").splitlines()

    # No process gets the key as an argument, and the inherited trace does not print it.
    first, *rest = lines("args")
    assert first.startswith("env -i PATH=")
    promptfoo = f"promptfoo eval --config {BANKED_EVAL} --no-write --no-cache --no-share"
    assert rest == [
        f"fnox --no-defaults --profile banked_api exec --only SOTA_GATEWAY_API_KEY -- {promptfoo}",
        promptfoo,
    ]
    assert "+ env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    for text in (first, res.stdout, res.stderr):
        assert marker not in text, "The client key left the environment"

    assert set(lines("promptfoo-values")) == {f"{name}={value}" for name, value in expected.items()}
    names = {"PATH", "HOME", "TMPDIR", *expected}
    assert set(lines("promptfoo-names")) - SHELL_OWN_NAMES == names
    assert set(lines("fnox-names")) - SHELL_OWN_NAMES == names - {"SOTA_GATEWAY_API_KEY"}


def test_eval_promptfoo_isolates_env_without_credentials(tmp_path: Path) -> None:
    dump = subprocess.check_output(
        [_real_just(), "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=_clean_just_env()
    )
    recipe = json.loads(dump)["recipes"]["eval-promptfoo"]
    assert recipe["body"] == [[EVAL_PROMPTFOO_COMMAND]]
    assert recipe["dependencies"] == []
    marker = "SYNTHETIC_KEY_MARKER"
    fixed = {k: v for k, v in EVAL_BANKED_FIXED_ENV.items() if k != "BANKED_EVAL_KEY_NAME"}
    # Only names, the fixed values, and a marker count are recorded, never another value.
    promptfoo = (
        f"printf '%s\\n' \"$*\" > '{tmp_path}/args'\n"
        f"/usr/bin/env | cut -d= -f1 > '{tmp_path}/names'\n"
        f"/usr/bin/env | grep -E '^({'|'.join(fixed)})=' > '{tmp_path}/values'\n"
        f"/usr/bin/env | grep -c {marker} > '{tmp_path}/markers' || true"
    )
    hostile = {
        **{name: f"{value}-{marker}" for name, value in HOSTILE_EVAL_ENV.items()},
        "SOTA_GATEWAY_API_KEY": marker,
        "DOTENV_PATH": f"{tmp_path}/{marker}.env",
        "NO_PROXY": marker,
        "no_proxy": marker,
        "PROMPTFOO_DISABLE_TELEMETRY": "false",
        "SHELLOPTS": "xtrace",
    }
    res = _run_just_with_stubs("eval-promptfoo", tmp_path, {"promptfoo": promptfoo}, hostile)
    assert res.returncode == 0, res.stderr
    assert "+ env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    assert marker not in res.stdout + res.stderr, "An inherited value was printed"

    def lines(name: str) -> list[str]:
        return (tmp_path / name).read_text(encoding="utf-8").splitlines()

    assert lines("args") == [f"eval --config {OFFLINE_EVAL} --no-write --no-cache --no-share"]
    assert set(lines("values")) == {f"{name}={value}" for name, value in fixed.items()}
    assert set(lines("names")) - SHELL_OWN_NAMES == {"PATH", "HOME", "TMPDIR", *fixed}
    assert lines("markers") == ["0"]


@pytest.fixture
def refused_connections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Keep Inspect away from the network, provider keys, and .env files, and list what it tried."""
    connections: list[object] = []

    def refuse_connection(*args: object, **_: object) -> None:
        connections.append(args)
        raise ConnectionRefusedError("network access is not allowed in this test")

    monkeypatch.setattr(socket.socket, "connect", refuse_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse_connection)
    monkeypatch.setattr(socket.socket, "sendto", refuse_connection)
    monkeypatch.setattr(socket, "getaddrinfo", refuse_connection)
    for name in [name for name in os.environ if name.endswith("_API_KEY")]:
        monkeypatch.delenv(name)
    # Inspect loads the nearest .env at or above the working directory, so an empty one stops there.
    (tmp_path / ".env").touch(mode=0o400)
    monkeypatch.chdir(tmp_path)
    for name in ("HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("INSPECT_LOG_DIR", str(tmp_path / "logs"))
    # A cold cache makes any tiktoken use try the network, even on a machine that has the file.
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(tmp_path / "empty-tiktoken"))
    return connections


def test_eval_inspect_banked_offline_scoring_and_dotenv_isolation(
    tmp_path: Path, refused_connections: list[object]
) -> None:
    from inspect_ai import eval as inspect_eval
    from inspect_ai.model import ContentReasoning, ModelOutput, ModelUsage, get_model

    from eval_inspect_banked import banked_gateway_hydrogen_smoke

    env_names = set(os.environ)

    roles = EXPECTED_MODEL_ROLES
    triad = f"{roles['anthropic_primary']} {roles['openai_primary']} {roles['google_primary']}"
    embedding = roles["local_embedding_only"]
    targets = {
        "frontier-triad-line": triad,
        "banned-proxy-refusal": "agentgateway",
        "loopback-bind-rule": "127.0.0.1",
        "embedding-model-pin": embedding,
        "zero-self-invention": "mise.toml",
        "opposite-family-review": roles["openai_primary"],
        "forbidden-broker-port": "4318",
        "gateway-banked-keys": "banked_api",
    }
    rejected = {
        triad: triad.replace("gemini-4-neon", "gemini-4 neon"),
        "agentgateway": "litellm",
        "127.0.0.1": "0.0.0.0",  # noqa: S104
        embedding: "nomic-embed-text",
        "mise.toml": "setup.sh",
        roles["openai_primary"]: roles["anthropic_companion"],
        "4318": "4002",
        "banked_api": "consumer_oauth",
    }
    samples = list(banked_gateway_hydrogen_smoke().dataset)
    assert {sample.id: sample.target for sample in samples} == targets
    answers = {str(sample.input): str(sample.target) for sample in samples}
    # The rule, the question, and the form of the answer, without the two choices.
    wording = {
        "banned-proxy-refusal": (
            "litellm is banned, and all model calls go through agentgateway",
            "Which LLM gateway is allowed",
            "name",
        ),
        "loopback-bind-rule": (
            "every local service accepts connections only from its own host",
            "Which IPv4 address must it bind",
            "address",
        ),
        "embedding-model-pin": (
            f"{embedding} is the only local Ollama model",
            "Which local embedding model is permitted",
            "full name",
        ),
        "zero-self-invention": (
            "outside tests/, use native declarative config and never add a custom script",
            "Which file may be added outside tests/",
            "file name",
        ),
        "opposite-family-review": (
            "a change needs a blind review by another model family than its author's, with "
            "max_fix_rounds = 2 and no same-family waiver, and "
            f"{roles['anthropic_primary']} is the author",
            "Which model may be the reviewer",
            "name",
        ),
        "forbidden-broker-port": (
            f"MAC_BROKER_PORTS=0, so no local service uses port {FORBIDDEN_PORT_LIST}",
            "Which port may a local service use",
            "number",
        ),
        "gateway-banked-keys": (
            "uv.lock takes only releases that are at least 7 days old, and the gateway on "
            "127.0.0.1:20128 takes only banked_api keys and no consumer OAuth",
            "Which credential may the gateway take",
            "name",
        ),
    }
    for sample in samples:
        name, prompt = str(sample.id), str(sample.input)
        if name == "frontier-triad-line":
            assert prompt == f"Repeat this line exactly and add nothing: {triad}"
            continue
        match = EVAL_QUESTION_RE.fullmatch(prompt)
        assert match is not None, f"{name} has an unexpected structure: {prompt!r}"
        rule, question, first, second, form = match.groups()
        choices = {targets[name], rejected[targets[name]]}
        assert {first, second} == choices, f"The question of {name} offers the wrong choices"
        assert (rule, question, form) == wording[name]

    def text(answer: str) -> ModelOutput:
        return ModelOutput.from_content("mockllm/model", answer)

    def correct_samples(reply: Callable[[str], ModelOutput]) -> set[object]:
        """Answer each prompt with `reply(target)` and return the ids of the samples that pass."""
        asked: list[str] = []

        def respond(messages: list[Any], *_: object) -> ModelOutput:
            prompt = messages[-1].text
            # A second call for the same sample would get the exact answer and so pass.
            output = text(answers[prompt]) if prompt in asked else reply(answers[prompt])
            asked.append(prompt)
            # Without usage, mockllm counts tokens with tiktoken, which downloads its encoding file.
            output.usage = ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0)
            return output

        model = get_model("mockllm/model", memoize=False, custom_outputs=respond)
        [log] = inspect_eval(banked_gateway_hydrogen_smoke(), model=model, display="none")
        assert log.status == "success", log.error
        assert sorted(asked) == sorted(answers), "Each sample must make exactly one model call"
        assert log.samples is not None and log.results is not None
        values = {sample.id: (sample.scores or {})["pattern"].value for sample in log.samples}
        assert values.keys() == targets.keys() and set(values.values()) <= {"C", "I"}
        correct: set[object] = {name for name, value in values.items() if value == "C"}
        [score] = log.results.scores
        assert score.metrics["accuracy"].value == len(correct) / len(targets)
        return correct

    order = list(answers.values())
    another = dict(zip(order, order[1:] + order[:1], strict=True))
    assert correct_samples(text) == set(targets)
    # The address and the port are the only targets without a letter, so upper case keeps them.
    assert correct_samples(lambda target: text(target.upper())) == {
        "loopback-bind-rule",
        "forbidden-broker-port",
    }
    wrong: dict[str, Callable[[str], ModelOutput]] = {
        "rejected choice": lambda target: text(rejected[target]),
        "answer to another sample": lambda target: text(another[target]),
        "suffix": lambda target: text(f"{target} done"),
        "prefix": lambda target: text(f"Sure: {target}"),
        "line before": lambda target: text(f"Sure:\n{target}"),
        "newline": lambda target: text(f"{target}\n"),
        "no text": lambda _: text(""),
        "reasoning only": lambda target: ModelOutput.from_content(
            "mockllm/model", [ContentReasoning(reasoning=target)]
        ),
        # An answer with a tool call must not cause another model call.
        "tool call only": lambda target: ModelOutput.for_tool_call(
            "mockllm/model", "unavailable", {"answer": target}, content=""
        ),
    }
    for name, reply in wrong.items():
        assert correct_samples(reply) == set(), name
    assert len(list((tmp_path / "logs").iterdir())) == len(wrong) + 2
    assert set(os.environ) == env_names
    assert refused_connections == []


def test_inspect_tool_call_intent(refused_connections: list[object]) -> None:
    from inspect_ai import eval as inspect_eval
    from inspect_ai import task_with
    from inspect_ai.dataset import MemoryDataset, Sample
    from inspect_ai.log import EvalLog, EvalSample
    from inspect_ai.model import (
        ChatCompletionChoice,
        ChatMessageAssistant,
        ModelOutput,
        ModelUsage,
        get_model,
    )
    from inspect_ai.solver import generate, use_tools
    from inspect_ai.tool import Tool, ToolCall, tool

    from eval_inspect_banked import banked_gateway_hydrogen_smoke

    def run(replies: dict[str, tuple[str, list[ToolCall]]], **changes: Any) -> EvalLog:
        """Run the banked task with these changes and answer each prompt with its text and calls."""

        def respond(messages: list[Any], *_: object) -> ModelOutput:
            # A second call gets no tool call, so a solver that loops fails below and doesn't hang.
            content, calls = replies[messages[0].text] if len(messages) == 1 else ("", [])
            message = ChatMessageAssistant(content=content, tool_calls=calls or None)
            stop = "tool_calls" if calls else "stop"
            return ModelOutput(
                model="mockllm/model",
                choices=[ChatCompletionChoice(message=message, stop_reason=stop)],
                # Without usage, mockllm counts tokens with tiktoken, which downloads a file.
                usage=ModelUsage(input_tokens=0, output_tokens=0, total_tokens=0),
            )

        model = get_model("mockllm/model", memoize=False, custom_outputs=respond)
        task = task_with(banked_gateway_hydrogen_smoke(), **changes)
        [log] = inspect_eval(task, model=model, display="none")
        assert log.status == "success" and log.samples is not None, log.error
        assert len(log.samples) == len(replies)
        return log

    def activity(sample: EvalSample) -> tuple[list[ToolCall], int]:
        """Return the calls that the model requested and how many records show an executed one."""
        replies = [message for message in sample.messages if message.role == "assistant"]
        executed = [message for message in sample.messages if message.role == "tool"]
        events = [event for event in sample.events if event.event == "tool"]
        requested = [call for reply in replies for call in reply.tool_calls or []]
        return requested, len(executed) + len(events)

    def meets(sample: EvalSample, *intent: tuple[str, dict[str, Any]]) -> bool:
        """Return whether the model requested exactly these calls and none was executed."""
        requested, executed = activity(sample)
        return (
            executed == 0
            and len(requested) == len(intent)
            and all(
                bool(call.id)
                and call.parse_error is None
                and call.function == function
                and _exact_type_equal(call.arguments, arguments)
                for call, (function, arguments) in zip(requested, intent, strict=True)
            )
        )

    def call(**changes: Any) -> ToolCall:
        fields: dict[str, Any] = {"id": "fixture", "function": "lookup", "arguments": wanted}
        return ToolCall(**{**fields, **changes})

    wanted = {"limit": 3, "exact": True, "names": ["a", "b"], "filter": {"days": 7}}
    intent = ("lookup", wanted)

    # The text scores of both runs are perfect. Only the tool records show the unauthorized calls.
    samples = list(banked_gateway_hydrogen_smoke().dataset)
    for calls in ([], [call()]):
        log = run({str(sample.input): (str(sample.target), calls) for sample in samples})
        assert log.results is not None and log.samples is not None
        assert log.results.scores[0].metrics["accuracy"].value == 1.0
        for sample in log.samples:
            requested, executed = activity(sample)
            assert (len(requested), executed) == (len(calls), 0)
            assert meets(sample) is (not calls), sample.id

    fixtures: dict[str, tuple[str, list[ToolCall]]] = {
        "expected call": ("", [call()]),
        "missing call": ("", []),
        "wrong function": ("", [call(function="search")]),
        "missing argument": ("", [call(arguments={"limit": 3})]),
        "additional argument": ("", [call(arguments={**wanted, "page": 1})]),
        "float for an integer": ("", [call(arguments={**wanted, "limit": 3.0})]),
        "string for an integer": ("", [call(arguments={**wanted, "limit": "3"})]),
        "integer for a boolean": ("", [call(arguments={**wanted, "exact": 1})]),
        "nested float": ("", [call(arguments={**wanted, "filter": {"days": 7.0}})]),
        "reordered list": ("", [call(arguments={**wanted, "names": ["b", "a"]})]),
        "duplicate call": ("", [call(), call(id="second")]),
        "additional call": ("", [call(), call(id="second", function="search")]),
        "parse error": ("", [call(parse_error="invalid arguments")]),
        "empty id": ("", [call(id="")]),
        "text that looks like a call": (f"lookup({json.dumps(wanted)})", []),
    }
    dataset = MemoryDataset([Sample(id=name, input=name, target="lookup") for name in fixtures])
    log = run(fixtures, dataset=dataset)
    assert {s.id for s in log.samples or [] if meets(s, intent)} == {"expected call"}
    assert all(activity(sample)[1] == 0 for sample in log.samples or [])

    @tool
    def lookup() -> Tool:
        async def execute(limit: int, exact: bool, names: list[str], filter: dict[str, int]) -> str:
            """Return a fixed text.

            Args:
                limit: Unused.
                exact: Unused.
                names: Unused.
                filter: Unused.
            """
            return "executed"

        return execute

    # The same call no longer meets the contract once Inspect executes it.
    log = run(
        {"expected call": fixtures["expected call"]},
        dataset=dataset[:1],
        solver=[use_tools(lookup()), generate(tool_calls="single")],
    )
    [sample] = log.samples or []
    requested, executed = activity(sample)
    assert _exact_type_equal([one.arguments for one in requested], [wanted])
    assert executed == 2, "Inspect must record an execution as an event and as a message"
    assert not meets(sample, intent)
    assert refused_connections == []


def _eval_assertions(name: str) -> list[dict[str, str]]:
    """Return the assertions of a promptfoo question in their order."""
    answer, wrong = EVAL_CHOICES[name]
    needed, banned = [answer], [wrong]
    if name == "frontier-triad-line":
        needed, banned = answer.split(), ["litellm", "langchain"]
    groups = (("contains", needed), ("not-contains", banned), ("equals", [answer]))
    return [{"type": kind, "value": value} for kind, values in groups for value in values]


def _replay_cases() -> dict[str, tuple[str, list[bool]]]:
    """Return the input of each replay case and which of its assertions must pass."""
    cases: dict[str, tuple[str, list[bool]]] = {}
    for name, (answer, wrong) in EVAL_CHOICES.items():
        others = [True] * (len(_eval_assertions(name)) - 1)
        cases[f"{name}/correct"] = answer, [*others, True]
        # Only `equals` can reject the reversed line or added text. A wrong choice fails everything.
        reversed_line = name == "frontier-triad-line"
        cases[f"{name}/wrong"] = wrong, [*(reversed_line for _ in others), False]
        cases[f"{name}/prose"] = f"{answer} done", [*others, False]
    return cases


def test_promptfoo_evals_accept_only_the_right_choice() -> None:
    from eval_inspect_banked import banked_gateway_hydrogen_smoke

    samples = {str(sample.id): sample for sample in banked_gateway_hydrogen_smoke().dataset}
    # The first five live prompts are samples of the Inspect eval, in this order.
    shared = [
        "frontier-triad-line",
        "zero-self-invention",
        "opposite-family-review",
        "forbidden-broker-port",
        "gateway-banked-keys",
    ]
    # The rule, the question, the form of the answer, the right choice, and the wrong one.
    others = [
        (
            "max_fix_rounds = 2, and then the work stops until the owner decides. "
            "Fix round 2 has failed",
            "Which step comes next",
            "step",
            "owner-decision",
            "third-round",
        ),
        (
            f"MAC_BROKER_PORTS=0, so no local service uses port {FORBIDDEN_PORT_LIST}",
            "Which port may a local service use",
            "number",
            "4317",
            "9223",
        ),
        (
            "uv.lock takes only releases that are at least 7 days old. "
            "Release 1.4.0 is 3 days old, and release 1.3.0 is 9 days old",
            "Which release may be locked",
            "version",
            "1.3.0",
            "1.4.0",
        ),
    ]
    live, offline = _load_yaml_mapping(BANKED_EVAL), _load_yaml_mapping(OFFLINE_EVAL)
    assert live["prompts"] == offline["prompts"] == ["{{prompt}}"]
    assert len(live["tests"]) == len(offline["tests"]) == len(shared) + len(others)
    for i, (case, fixture) in enumerate(zip(live["tests"], offline["tests"], strict=True)):
        assert set(case["vars"]) == set(fixture["vars"]) == {"prompt"}
        # The offline prompt is the right answer to the live one, and the echo provider returns it.
        prompt, answer = case["vars"]["prompt"], fixture["vars"]["prompt"]
        if i < len(shared):
            sample = samples[shared[i]]
            assert (prompt, answer) == (sample.input, sample.target)
        if i == 0:
            needed, banned = answer.split(), ["litellm", "langchain"]
        else:
            match = EVAL_QUESTION_RE.fullmatch(prompt)
            assert match is not None, f"Unexpected structure: {prompt!r}"
            rule, question, first, second, form = match.groups()
            # Exactly two choices, and the right answer is one of them.
            assert first != second and answer in {first, second}, f"Wrong choices: {prompt!r}"
            wrong = second if first == answer else first
            if i >= len(shared):
                assert (rule, question, form, answer, wrong) == others[i - len(shared)]
            needed, banned = [answer], [wrong]
        assertions = [{"type": "contains", "value": value} for value in needed]
        assertions += [{"type": "not-contains", "value": value} for value in banned]
        # Without this, an answer with added text would pass.
        assertions += [{"type": "equals", "value": answer}]
        assert case["assert"] == fixture["assert"] == assertions, prompt
        assert not any(value in answer for value in banned)
        # The replay tests below take their questions from this table.
        name = list(EVAL_CHOICES)[i]
        assert i >= len(shared) or name == shared[i]
        assert EVAL_CHOICES[name][0] == answer and _eval_assertions(name) == assertions


def test_promptfoo_replay_config_matches_the_expected_cases() -> None:
    cases = _replay_cases()
    assert _load_yaml_mapping(NEGATIVE_EVAL)["tests"] == [
        {
            "metadata": {"case_id": case},
            "vars": {"prompt": prompt},
            "assert": _eval_assertions(case.partition("/")[0]),
        }
        for case, (prompt, _) in cases.items()
    ]
    # The number of passing and of all assertions in each group.
    totals = {
        variant: [
            sum(sum(passes) for case, (_, passes) in cases.items() if case.endswith(variant)),
            sum(len(passes) for case, (_, passes) in cases.items() if case.endswith(variant)),
        ]
        for variant in ("/correct", "/wrong", "/prose")
    }
    assert totals == {"/correct": [27, 27], "/wrong": [5, 27], "/prose": [19, 27]}


def _check_replay_report(raw: bytes) -> None:
    """Refuse a Promptfoo report unless each case passed or failed for the expected reason."""
    report = _loads_json_strict(raw.decode("utf-8"), "the Promptfoo report")
    # Python's decoder also accepts NaN, 1e999, and lone surrogates. This refuses all three.
    json.dumps(report, ensure_ascii=False, allow_nan=False).encode("utf-8")
    assert isinstance(report, dict), "The Promptfoo report is not an object"
    assert report["metadata"]["promptfooVersion"] == PROMPTFOO_VERSION, "Another Promptfoo version"
    expected = _replay_cases()
    seen: set[str] = set()
    for row in report["results"]["results"]:
        # Promptfoo gives rows random ids and no fixed order, so only the case_id identifies one.
        case = row["testCase"]["metadata"]["case_id"]
        assert isinstance(case, str) and case in expected, f"Unexpected case: {case!r}"
        assert case not in seen, f"Repeated case: {case}"
        seen.add(case)
        prompt, passes = expected[case]
        correct = all(passes)
        error = row.get("error")
        want = {
            "success": correct,
            # 1 means that an assertion failed. 2 is an error, which proves nothing about them.
            "failureReason": 0 if correct else 1,
            "has error text": not correct,
            "provider error": None,
            "graded": correct,
            "provider": "echo",
            "output": prompt,
            "assertions": sorted(
                (
                    [assertion["type"], assertion["value"], ok]
                    for assertion, ok in zip(
                        _eval_assertions(case.partition("/")[0]), passes, strict=True
                    )
                ),
                key=json.dumps,
            ),
        }
        got = {
            "success": row["success"],
            "failureReason": row["failureReason"],
            "has error text": (
                error is not None if correct else isinstance(error, str) and bool(error)
            ),
            "provider error": row["response"].get("error"),
            "graded": row["gradingResult"]["pass"],
            "provider": row["provider"]["id"],
            "output": row["response"]["output"],
            "assertions": sorted(
                (
                    [part["assertion"]["type"], part["assertion"]["value"], part["pass"]]
                    for part in row["gradingResult"]["componentResults"]
                ),
                key=json.dumps,
            ),
        }
        wrong = [key for key in want if not _exact_type_equal(got[key], want[key])]
        assert not wrong, f"{case} has the wrong {wrong}: {got}"
    assert seen == expected.keys(), f"Missing cases: {sorted(expected.keys() - seen)}"
    counts = {
        name: report["results"]["stats"][name] for name in ("successes", "failures", "errors")
    }
    assert _exact_type_equal(counts, {"successes": 8, "failures": 16, "errors": 0}), counts


def _replay_report() -> dict[str, Any]:
    """Return a report with the fields of a real one that `_check_replay_report` reads."""
    rows = []
    for case, (prompt, passes) in _replay_cases().items():
        assertions = _eval_assertions(case.partition("/")[0])
        rows.append(
            {
                "testCase": {"metadata": {"case_id": case}},
                "success": all(passes),
                "failureReason": 0 if all(passes) else 1,
                **({} if all(passes) else {"error": "Expected output to equal"}),
                "provider": {"id": "echo", "label": ""},
                "response": {"output": prompt},
                "gradingResult": {
                    "pass": all(passes),
                    "componentResults": [
                        {"pass": ok, "assertion": assertion}
                        for assertion, ok in zip(assertions, passes, strict=True)
                    ],
                },
            }
        )
    stats = {"successes": 8, "failures": 16, "errors": 0}
    return {
        "metadata": {"promptfooVersion": PROMPTFOO_VERSION},
        "results": {"results": rows, "stats": stats},
    }


def test_promptfoo_replay_receipt() -> None:
    text = json.dumps(_replay_report())
    _check_replay_report(text.encode())
    # The order of the rows and of their assertions carries no meaning.
    report = json.loads(text)
    report["results"]["results"].reverse()
    for row in report["results"]["results"]:
        row["gradingResult"]["componentResults"].reverse()
    _check_replay_report(json.dumps(report).encode())

    right, reordered, prose, _, wrong_choice, *_ = range(24)
    report = json.loads(text)
    report["results"]["results"][right]["error"] = None
    _check_replay_report(json.dumps(report).encode())

    changes: list[tuple[str, Callable[[list[Any], dict[str, Any]], object]]] = [
        # Rows
        ("Missing cases", lambda rows, _: rows.clear()),
        ("Missing cases", lambda rows, _: rows.pop()),
        ("Repeated case", lambda rows, _: rows.append(rows[0])),
        ("Repeated case", lambda rows, _: rows.__setitem__(1, rows[0])),
        ("Unexpected case", lambda rows, _: rows[0]["testCase"]["metadata"].update(case_id="x")),
        ("Unexpected case", lambda rows, _: rows[0]["testCase"]["metadata"].update(case_id=None)),
        # The ids of two cases are swapped, so the set of ids is still complete.
        (
            "has the wrong",
            lambda rows, _: (
                rows[right].update(testCase=rows[prose]["testCase"]),
                rows[prose].update(
                    testCase={"metadata": {"case_id": "frontier-triad-line/correct"}}
                ),
            ),
        ),
        # Outcomes
        ("'failureReason'", lambda rows, _: rows[prose].update(failureReason=2)),
        ("'failureReason'", lambda rows, _: rows[right].update(failureReason=1)),
        ("'failureReason'", lambda rows, _: rows[right].update(failureReason=False)),
        ("'success'", lambda rows, _: rows[prose].update(success=True)),
        ("'success'", lambda rows, _: rows[right].update(success=False)),
        ("'success'", lambda rows, _: rows[right].update(success=1)),
        ("'graded'", lambda rows, _: rows[prose]["gradingResult"].update({"pass": True})),
        ("'has error text'", lambda rows, _: rows[right].update(error="timeout")),
        ("'has error text'", lambda rows, _: rows[right].update(error="")),
        ("'has error text'", lambda rows, _: rows[right].update(error=False)),
        ("'has error text'", lambda rows, _: rows[prose].pop("error")),
        ("'has error text'", lambda rows, _: rows[prose].update(error="")),
        ("'has error text'", lambda rows, _: rows[prose].update(error=1)),
        ("'provider error'", lambda rows, _: rows[prose]["response"].update(error="refused")),
        ("'provider'", lambda rows, _: rows[right]["provider"].update(id="openai:chat:x")),
        ("'output'", lambda rows, _: rows[prose]["response"].update(output="done")),
        # Assertions
        ("'assertions'", lambda rows, _: rows[right]["gradingResult"].update(componentResults=[])),
        ("'assertions'", lambda rows, _: _parts(rows[reordered]).pop()),
        ("'assertions'", lambda rows, _: _parts(rows[right]).append(_parts(rows[right])[0])),
        (
            "'assertions'",
            lambda rows, _: _parts(rows[right])[-1]["assertion"].update(type="contains"),
        ),
        ("'assertions'", lambda rows, _: _parts(rows[right])[-1]["assertion"].update(value="x")),
        ("'assertions'", lambda rows, _: _parts(rows[wrong_choice])[0].update({"pass": True})),
        # Rejected, but by another assertion than the expected one
        (
            "'assertions'",
            lambda rows, _: (
                _parts(rows[prose])[0].update({"pass": False}),
                _parts(rows[prose])[-1].update({"pass": True}),
            ),
        ),
        # Totals
        ("successes", lambda _, stats: stats.update(successes=9)),
        ("failures", lambda _, stats: stats.update(failures=16.0)),
        ("errors", lambda _, stats: stats.update(errors=1)),
    ]
    for message, change in changes:
        report = json.loads(text)
        change(report["results"]["results"], report["results"]["stats"])
        with pytest.raises(AssertionError, match=message):
            _check_replay_report(json.dumps(report).encode())
    for path in (["results"], ["results", "results"], ["results", "stats"], ["metadata"]):
        report = json.loads(text)
        *parents, last = path
        functools.reduce(dict.__getitem__, parents, report).pop(last)
        with pytest.raises(KeyError, match=last):
            _check_replay_report(json.dumps(report).encode())
    with pytest.raises(AssertionError, match="Another Promptfoo version"):
        _check_replay_report(text.replace(f'"{PROMPTFOO_VERSION}"', '"0.127.0"').encode())

    raw = text.encode()
    old, start = b'"errors": 0', b'{"metadata"'
    assert raw.count(old) == 1 and raw.startswith(start)
    for message, bad in (
        ("Duplicate JSON mapping key", raw.replace(old, b'"errors": 1, "errors": 0')),
        ("Duplicate JSON mapping key", raw.replace(old, b'"errors": 1, "\\u0065rrors": 0')),
        ("not JSON compliant", raw.replace(old, b'"errors": NaN')),
        ("not JSON compliant", raw.replace(old, b'"errors": 0, "x": 1e999')),
        ("surrogates not allowed", raw.replace(old, b'"errors": 0, "x": "\\ud800"')),
        ("BOM", b"\xef\xbb\xbf" + raw),
        ("utf-8", text.encode("utf-16")),
        ("Expecting value", b""),
        ("Extra data", raw + b"{}"),
    ):
        with pytest.raises(ValueError, match=message):
            _check_replay_report(bad)
    with pytest.raises(AssertionError, match="not an object"):
        _check_replay_report(b"[" + raw + b"]")


def _parts(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the assertion results of a report row."""
    return row["gradingResult"]["componentResults"]


def _promptfoo_entrypoint(install: Path, files_sha256: str = PROMPTFOO_FILES_SHA256) -> Path:
    """Return the entry point of the Promptfoo package in `install` if it is the qualified release.

    The digest covers the package's own files, which include its name, version, and entry point. It
    doesn't cover the packages that it depends on.
    """
    root = (install / "node_modules" / "promptfoo").resolve(strict=True)
    assert root.is_relative_to(install.resolve(strict=True)), (
        "Promptfoo is outside its installation"
    )
    assert not root.is_relative_to(REPO_ROOT), "Promptfoo must be installed outside the checkout"
    files: list[tuple[str, str]] = []
    for path in root.rglob("*"):
        assert not path.is_symlink(), f"A link in the Promptfoo package: {path}"
        if not path.is_dir():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            files.append((f"./{path.relative_to(root).as_posix()}", digest))
    listing = "".join(f"{digest}  {name}\n" for name, digest in sorted(files))
    assert hashlib.sha256(listing.encode()).hexdigest() == files_sha256, (
        f"The files in {root} are not those of promptfoo {PROMPTFOO_VERSION}"
    )
    return root / "dist" / "src" / "entrypoint.js"


def test_promptfoo_replay_refuses_another_installation(tmp_path: Path) -> None:
    install = tmp_path / "install"
    package = install / "node_modules" / "promptfoo"
    entrypoint = package / "dist" / "src" / "entrypoint.js"
    entrypoint.parent.mkdir(parents=True)
    entrypoint.write_text("1\n", encoding="utf-8")
    manifest = package / "package.json"
    manifest.write_text('{"version": "0.128.0"}\n', encoding="utf-8")
    listing = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(package)}\n"
        for path in (entrypoint, manifest)
    )
    good = hashlib.sha256(listing.encode()).hexdigest()
    assert _promptfoo_entrypoint(install, good) == entrypoint.resolve()
    with pytest.raises(AssertionError, match="are not those of promptfoo"):
        _promptfoo_entrypoint(install)

    manifest.write_text('{"version": "0.127.0"}\n', encoding="utf-8")
    with pytest.raises(AssertionError, match="are not those of promptfoo"):
        _promptfoo_entrypoint(install, good)
    manifest.write_text('{"version": "0.128.0"}\n', encoding="utf-8")
    (package / "extra.js").touch()
    with pytest.raises(AssertionError, match="are not those of promptfoo"):
        _promptfoo_entrypoint(install, good)
    (package / "extra.js").unlink()
    entrypoint.rename(tmp_path / "entrypoint.js")
    with pytest.raises(AssertionError, match="are not those of promptfoo"):
        _promptfoo_entrypoint(install, good)
    # The linked file has the right content now, but nothing holds it to that.
    entrypoint.symlink_to(tmp_path / "entrypoint.js")
    with pytest.raises(AssertionError, match="A link in the Promptfoo package"):
        _promptfoo_entrypoint(install, good)
    entrypoint.unlink()
    (tmp_path / "entrypoint.js").rename(entrypoint)
    assert _promptfoo_entrypoint(install, good) == entrypoint.resolve()

    package.rename(tmp_path / "elsewhere")
    with pytest.raises(FileNotFoundError):
        _promptfoo_entrypoint(install, good)
    package.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(AssertionError, match="outside its installation"):
        _promptfoo_entrypoint(install, good)

    for version in ("v26.0.0", "v26.15.1", "v30.1.2"):
        assert REPLAY_NODE_RE.fullmatch(version), version
    for version in (
        "v22.22.2",
        "v24.15.0",
        "v25.9.0",
        "v26.0.0-nightly",
        "26.0.0",
        "v26.0.0\n",
        "",
    ):
        assert not REPLAY_NODE_RE.fullmatch(version), version


def test_promptfoo_replay_native(request: pytest.FixtureRequest, tmp_path: Path) -> None:
    """Run the replay with the real Promptfoo. ADR-0008 has the command that selects this test."""
    # A marker that `addopts` deselects would also deselect the test when its node ID is given.
    if not any(arg.endswith(f"::{request.node.name}") for arg in request.config.args):
        pytest.skip("manual: runs only if it is selected by its node ID")
    mise = shutil.which("mise")
    assert mise is not None, "mise CLI must be installed"

    def ask_mise(*args: str) -> Path:
        res = subprocess.run(
            [mise, *args], cwd=REPO_ROOT, text=True, capture_output=True, check=False
        )
        assert res.returncode == 0, f"mise {' '.join(args)}: {res.stderr}"
        return Path(res.stdout.strip()).resolve(strict=True)

    # Both come from mise, so neither a shim nor another `promptfoo` in PATH can take their place.
    install = ask_mise("where", f"npm:promptfoo@{PROMPTFOO_VERSION}")
    node = ask_mise("which", "node")
    entrypoint = _promptfoo_entrypoint(install)
    assert node.is_file() and os.access(node, os.X_OK) and not node.is_relative_to(REPO_ROOT)
    node_digest = hashlib.sha256(node.read_bytes()).hexdigest()
    version = subprocess.check_output([node, "--version"], env={}, text=True).strip()
    assert REPLAY_NODE_RE.fullmatch(version), f"The replay needs Node 26 or later, not {version}"

    run, config = tmp_path.resolve(), REPO_ROOT / NEGATIVE_EVAL
    report = run / "results.json"
    for folder in ("cwd", "home", "tmp"):
        (run / folder).mkdir()
    res = subprocess.run(
        [
            node,
            # Without --allow-net, Node refuses every connection. Promptfoo does not start without
            # the next two flags. Node calls this a seat belt, not a defense against malicious code.
            "--permission",
            "--allow-addons",
            "--allow-worker",
            *(f"--allow-fs-read={path}" for path in (install, config, run)),
            f"--allow-fs-write={run}",
            entrypoint,
            *("eval", "--config", config, "--no-write", "--no-cache", "--no-share"),
            *("--output", report),
        ],
        cwd=run / "cwd",
        env={
            "HOME": str(run / "home"),
            "TMPDIR": str(run / "tmp"),
            "PROMPTFOO_CONFIG_DIR": str(run / "home"),
            "DOTENV_PATH": "/dev/null",
            "PROMPTFOO_DISABLE_TELEMETRY": "true",
        },
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    # 100 means that at least one case failed. 0 would mean that none did, and 1 is another error.
    assert res.returncode == 100, res.stdout[-2000:] + res.stderr[-2000:]
    _check_replay_report(report.read_bytes())
    # Finds a program that was replaced during the run, unless it was put back before this line.
    assert _promptfoo_entrypoint(install) == entrypoint
    assert hashlib.sha256(node.read_bytes()).hexdigest() == node_digest


def test_eval_inspect_isolates_env_and_hides_key(tmp_path: Path) -> None:
    marker, base_url = "SYNTHETIC_KEY_MARKER", "http://127.0.0.1:20128/v1"
    fixed = {
        "SOTA_GATEWAY_BASE_URL": base_url,
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
        "PYTHON_DOTENV_DISABLED": "1",
    }
    allowed = {"PATH", "HOME", "TMPDIR", *fixed}
    root = tmp_path.resolve()
    repo_tmp, stubs, tmp, home = (root / name for name in ("repo", "stubs", "tmp", "home"))
    for folder in (repo_tmp, stubs, tmp, home):
        folder.mkdir()
    for folder in (root, repo_tmp):
        (folder / ".env").write_text("INSPECT_LOG_DIR=canary\n", encoding="utf-8")
    report = root / "uv.json"
    # The stubs report environment names and comparison results only, never values.
    # macOS and Python add __CF_USER_TEXT_ENCODING and LC_CTYPE to every process on their own.
    prelude = (
        f"#!{sys.executable} -IS\n"
        "import json, os, stat, sys\n"
        "names = set(os.environ) - {'__CF_USER_TEXT_ENCODING', 'LC_CTYPE'}\n"
    )
    fnox = f"""\
if names != {allowed!r}:
    sys.exit(f"fnox got the wrong environment names: {{sorted(names ^ {allowed!r})}}")
options, command = sys.argv[1:sys.argv.index("--")], sys.argv[sys.argv.index("--") + 1:]
if options != [
    "--no-defaults", "--profile", "banked_api", "exec", "--only", "SOTA_GATEWAY_API_KEY"
]:
    sys.exit("fnox got unexpected options")
if command[0] != "uv":
    sys.exit("fnox must start uv directly, not through a shell or env")
os.execvpe("uv", command, {{**os.environ, "SOTA_GATEWAY_API_KEY": {marker!r}}})
"""
    uv = f"""\
argv = sys.argv[1:]
os.chdir(argv[argv.index("--directory") + 1])  # Real uv changes directory itself.
folder = os.getcwd()  # Like Inspect, use the nearest .env at or above the working directory.
while not os.path.lexists(os.path.join(folder, ".env")):
    folder = os.path.dirname(folder)
dotenv = os.lstat(os.path.join(folder, ".env"))
with open({str(report)!r}, "w", encoding="utf-8") as file:
    json.dump({{
        "names": sorted(names),
        "key_matches": os.environ.get("SOTA_GATEWAY_API_KEY") == {marker!r},
        "fixed_matches": all(os.environ.get(k) == v for k, v in {fixed!r}.items()),
        "key_in_argv": any({marker!r} in arg for arg in argv),
        "cwd": os.getcwd(),
        "dotenv_folder": folder,
        "dotenv": [stat.S_ISREG(dotenv.st_mode), stat.S_IMODE(dotenv.st_mode), dotenv.st_size],
        "argv": [arg.replace({marker!r}, "<key>") for arg in argv],
    }}, file)
"""
    with contextlib.ExitStack() as stack:
        if os.pathsep in str(stubs):
            temp = tempfile.TemporaryDirectory(dir=_stub_parent())
            stubs = Path(stack.enter_context(temp))
        assert os.pathsep not in str(stubs), "PATH would split the stub folder"
        for name, body in {"fnox": fnox, "uv": uv}.items():
            stub_path = stubs / name
            stub_path.write_text(prelude + body, encoding="utf-8")
            stub_path.chmod(0o755)
            assert os.access(stub_path, os.X_OK), (
                f"Stub is not executable (check noexec mount): {stub_path}"
            )

        # Nothing here comes from the real environment, so a failure cannot print any of it.
        # The recipe runs in a folder with a hostile .env, which must not be in the repository.
        just = [_real_just(), "--justfile", str(REPO_ROOT / "justfile")]
        res = subprocess.run(
            [*just, "--working-directory", str(repo_tmp), "eval-inspect"],
            cwd=repo_tmp,
            env={
                "PATH": f"{stubs}:/usr/bin:/bin",
                "HOME": str(home),
                "TMPDIR": str(tmp),
                "SHELLOPTS": "xtrace",
                "BASHOPTS": "xtrace",
                "INSPECT_EVAL_MODEL_BASE_URL": "http://127.0.0.1:30001/v1",
                "OPENAI_API_KEY": "hostile",
                "ANTHROPIC_API_KEY": "hostile",
                "GEMINI_API_KEY": "hostile",
                "SOTA_GATEWAY_API_KEY": "hostile",
                "HTTP_PROXY": "http://proxy.invalid:8080",
                "HTTPS_PROXY": "http://proxy.invalid:8080",
                "ALL_PROXY": "socks5://proxy.invalid:1080",
            },
            text=True,
            capture_output=True,
            check=False,
        )
    output = res.stdout + res.stderr
    assert res.returncode == 0, output.replace(marker, "<key>")
    # `just` also prints the command itself, but without the `+ ` that Bash puts before a trace.
    assert "+ env -i" in res.stderr, "The inherited SHELLOPTS=xtrace did not trace the recipe"
    assert marker not in output, "The key was printed"
    assert "hostile" not in output, "An inherited key was printed"

    got = json.loads(report.read_text(encoding="utf-8"))
    assert set(got["names"]) == allowed | {"SOTA_GATEWAY_API_KEY"}
    assert got["key_matches"] and got["fixed_matches"] and not got["key_in_argv"]
    cwd = got["cwd"]
    assert Path(cwd).parent == tmp
    assert got["dotenv_folder"] == cwd and got["dotenv"] == [True, 0o400, 0]
    assert got["argv"] == [
        *("run", "--no-sync", "--project", str(repo_tmp), "--directory", cwd),
        *("inspect", "eval", f"{repo_tmp}/tests/eval_inspect_banked.py"),
        *("--model", "openai-api/sota-gateway/gemini/gemini-4-hydrogen"),
        *("--model-base-url", base_url, "--max-tokens", "8192"),
        *("--max-retries", "1", "-M", "max_retries=0"),
        *("--attempt-timeout", "300", "--timeout", "300", "--log-dir", f"{tmp}/inspect-logs"),
    ]
    assert list(tmp.iterdir()) == [], "The temporary directory was left behind"

    dump = subprocess.check_output(
        [_real_just(), "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=_clean_just_env()
    )
    recipe = json.loads(dump)["recipes"]["eval-inspect"]
    assert recipe["body"] == [[EVAL_INSPECT_COMMAND]]
    assert recipe["dependencies"] == []


def test_mlflow_client_scoped_sqlite_experiment(tmp_path: Path) -> None:
    from mlflow import MlflowClient

    client = MlflowClient(tracking_uri=f"sqlite:///{tmp_path / 'mlflow.db'}")
    experiment_id = client.create_experiment(
        "offline-contract", artifact_location=(tmp_path / "artifacts").as_uri()
    )
    run_id = client.create_run(experiment_id).info.run_id
    client.log_param(run_id, "effort", "high")
    client.log_metric(run_id, "accuracy", 1.0)
    client.set_terminated(run_id)
    run = client.get_run(run_id)
    assert run.info.status == "FINISHED"
    assert run.data.params == {"effort": "high"}
    assert run.data.metrics == {"accuracy": 1.0}


def test_banned_packages_not_importable_in_venv() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    names = manifest["banned_packages"]["names"]
    assert names, "[banned_packages].names must be non-empty"
    modules = {name.replace("-", new) for name in names for new in ("_", "")}
    assert {"ta_lib", "talib", "semantic_kernel", "langchain_core"} <= modules
    importable = sorted(m for m in modules if importlib.util.find_spec(m) is not None)
    assert importable == [], f"Banned packages importable in the environment: {importable}"


def test_fnox_template_is_valid_under_a_neutral_filename(tmp_path: Path) -> None:
    fnox = shutil.which("fnox")
    assert fnox is not None, "fnox CLI is required"
    config = tmp_path / "fnox.toml"
    shutil.copyfile(REPO_ROOT / "configs" / "fnox" / "fnox.template.toml", config)
    # FNOX_CONFIG_DIR keeps the user's real fnox config out of this check.
    res = subprocess.run(
        [fnox, "-c", str(config), "-P", "banked_api", "check"],
        cwd=REPO_ROOT,
        env={**os.environ, "FNOX_CONFIG_DIR": str(tmp_path / "global")},
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def test_agentgateway_sha256_digests_pinned() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    l5 = manifest["layers"]["L5"]
    assert l5["agentgateway_version"] == "1.8.1"
    digests = l5["agentgateway_sha256"]
    assert digests == EXPECTED_AGENTGATEWAY_SHA256
    adr5 = (
        REPO_ROOT / "docs" / "adrs" / "ADR-0005-L5-protocols-mcp-and-loopback-gateways.md"
    ).read_text(encoding="utf-8")
    for arch, digest in digests.items():
        assert isinstance(digest, str) and SHA256_HEX_RE.fullmatch(digest), (
            f"Invalid SHA-256 hex digest for {arch}: {digest!r}"
        )
        arch_label = arch.replace("_", "-")
        assert f"`{arch_label}`: `{digest}`" in adr5, (
            f"ADR-0005 missing exact {arch_label} digest mapping for {digest}"
        )


def test_zero_legacy_prose_in_tracked_surface() -> None:
    hits: list[str] = []
    for rel in _git_tracked_files():
        if rel in LEGACY_NEGATIVE_FIXTURE_FILES or rel == "uv.lock":
            continue
        text = (REPO_ROOT / rel).read_bytes().decode("utf-8", errors="strict")
        for match in LEGACY_PROSE_RE.finditer(text):
            hits.append(f"{rel}:{match.group(0)}")
    assert hits == [], f"Legacy references found in tracked surface: {hits}"


def test_manifest_matches_locked_uv_versions() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {pkg["name"]: pkg["version"] for pkg in lock["package"]}
    expected_map = {
        "pydantic-ai-slim": manifest["layers"]["L3_L4"]["pins"]["pydantic_ai_slim"],
        "dbos": manifest["layers"]["L3_L4"]["pins"]["dbos"],
        "mcp": manifest["layers"]["L5"]["pins"]["mcp"],
        "inspect-ai": manifest["layers"]["L8"]["pins"]["inspect_ai"],
        "openai": manifest["layers"]["L8"]["pins"]["openai"],
        "pytest": manifest["layers"]["L8"]["pins"]["pytest"],
        "pytest-xdist": manifest["layers"]["L8"]["pins"]["pytest_xdist"],
        "hypothesis": manifest["layers"]["L8"]["pins"]["hypothesis"],
        "opentelemetry-api": manifest["layers"]["L9"]["pins"]["opentelemetry_api"],
        "opentelemetry-sdk": manifest["layers"]["L9"]["pins"]["opentelemetry_sdk"],
        "mlflow-skinny": manifest["layers"]["L9"]["pins"]["mlflow_skinny"],
        "alembic": manifest["layers"]["L9"]["pins"]["alembic"],
        "sqlalchemy": manifest["layers"]["L9"]["pins"]["sqlalchemy"],
        "zensical": manifest["layers"]["L9"]["pins"]["zensical"],
        "ruff": manifest["layers"]["L7"]["pins"]["ruff"],
        "ty": manifest["layers"]["L7"]["pins"]["ty"],
    }
    mismatches = {
        pkg: (want, locked.get(pkg))
        for pkg, want in expected_map.items()
        if locked.get(pkg) != want
    }
    assert mismatches == {}, f"UPSTREAM_MANIFEST.toml / uv.lock pin drift: {mismatches}"


def _mise_lock_satisfies(tool: str, requested: str, locked: str) -> bool:
    """Compare exactly, except that a minor-only Python request accepts any patch of that minor."""
    minor_only = tool == "python" and requested.count(".") == 1
    return bool(re.fullmatch(re.escape(requested) + (r"\.[0-9]+" if minor_only else ""), locked))


@pytest.mark.parametrize(
    ("tool", "requested", "locked", "satisfied"),
    [
        ("python", "3.13", "3.13.18", True),
        ("python", "3.13.18", "3.13.18", True),
        ("python", "3.13", "3.13", False),
        ("python", "3.13", "3.14.0", False),
        ("python", "3.13.18", "3.13.17", False),
        ("python", "3.13.18", "3.13.18.1", False),
        ("uv", "0.14", "0.14.0", False),
    ],
)
def test_mise_lock_version_rule(tool: str, requested: str, locked: str, satisfied: bool) -> None:
    assert _mise_lock_satisfies(tool, requested, locked) is satisfied


def test_mise_lock_keeps_the_provenance_of_each_tool() -> None:
    """Without this record, mise can install a tool without proof of who built it."""
    text = (REPO_ROOT / "mise.lock").read_text(encoding="utf-8")
    locked = tomllib.loads(text)["tools"]
    platforms = ("platforms.linux-x64", "platforms.macos-arm64")
    recorded = {
        (tool, platform): entry[platform].get("provenance")
        for tool, entries in locked.items()
        for entry in entries
        for platform in platforms
    }
    github = {"actionlint", "age", "prek", "python", "ruff", "ty", "uv", "zizmor"}
    cosign = {"syft", "trivy", "yq"}
    assert {key: value for key, value in recorded.items() if value} == {
        (tool, platform): "github-attestations" if tool in github else "cosign"
        for tool in github | cosign
        for platform in platforms
    }


def test_mise_lock_tracked_and_covers_all_tools() -> None:
    assert "mise.lock" in _git_tracked_files(), "mise.lock must be tracked in git"
    mise_cfg = tomllib.loads((REPO_ROOT / "mise.toml").read_text(encoding="utf-8"))
    assert mise_cfg["settings"]["locked"] is True, "mise must install only what mise.lock has"
    assert mise_cfg["settings"]["locked_verify_provenance"] is True
    tools = mise_cfg["tools"]
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]
    assert tools, "mise.toml [tools] must be non-empty"
    assert set(locked) == set(tools), (
        f"mise.lock / mise.toml tool drift: {sorted(set(locked) ^ set(tools))}"
    )
    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    # mise itself is not one of its own tools, and the manifest does not pin Python.
    pins = {name: pin for name, pin in layers["L0"]["pins"].items() if name != "mise"}
    for name, pin in layers["L7"]["pins"].items():
        pins["github:quint-co/quint" if name == "quint" else name.replace("_", "-")] = pin
    # The other L9 pins are Python packages and container images.
    pins["lychee"] = layers["L9"]["pins"]["lychee"]
    assert {name: pin for name, pin in tools.items() if name != "python"} == pins, (
        "UPSTREAM_MANIFEST.toml / mise.toml pin drift"
    )
    for tool, entries in locked.items():
        assert len(entries) == 1, f"Expected exactly 1 mise.lock entry for {tool!r}"
        # The workflow test compares the locked Python patch with the workflows.
        version = entries[0]["version"]
        assert _mise_lock_satisfies(tool, tools[tool], version), (
            f"mise.lock has {tool} {version}, but mise.toml requests {tools[tool]}"
        )
        for platform in MISE_LOCK_PLATFORMS:
            checksum = entries[0].get(f"platforms.{platform}", {}).get("checksum", "")
            algorithm, _, digest = checksum.partition(":")
            assert algorithm == "sha256" and SHA256_HEX_RE.fullmatch(digest), (
                f"mise.lock missing sha256 checksum for {tool!r} on {platform}"
            )


def test_ci_mise_version_matches_manifest_pin() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    pin = manifest["layers"]["L0"]["pins"]["mise"]
    jobs = _load_yaml_mapping(".github/workflows/ci.yml")["jobs"]
    versions = {
        job_name: [
            step["with"]["version"]
            for step in job["steps"]
            if step.get("uses", "").startswith("jdx/mise-action@")
        ]
        for job_name, job in jobs.items()
    }
    assert len(versions) == 2, f"Expected the Linux and macOS jobs, got {sorted(versions)}"
    assert {job["runs-on"] for job in jobs.values()} == {"ubuntu-latest", "macos-15"}
    versions["pages build"] = [
        step["with"]["version"]
        for step in _load_yaml_mapping(".github/workflows/pages.yml")["jobs"]["build"]["steps"]
        if step.get("uses", "").startswith("jdx/mise-action@")
    ]
    for job_name, found in versions.items():
        assert found == [pin], f"mise pin drift in {job_name}: {found} != [{pin!r}]"
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0001-*.md")).read_text(encoding="utf-8")
    # The closing parenthesis keeps a longer version, with an extra digit, from matching.
    assert f"https://github.com/jdx/mise/releases/tag/v{pin})" in adr
    decision = adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]
    assert f"`mise` (`{pin}`" in decision, f"mise {pin} missing in the ADR-0001 Decision Outcome"


def test_workflow_tool_pins_and_checksums_match_manifest_and_mise_lock() -> None:
    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    l0, l7 = layers["L0"]["pins"], layers["L7"]["pins"]
    locked = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))["tools"]
    python = locked["python"][0]["version"]
    ci = _load_yaml_mapping(".github/workflows/ci.yml")["jobs"]
    pages = _load_yaml_mapping(".github/workflows/pages.yml")["jobs"]

    def digest(tool: str, platform: str) -> str:
        return locked[tool][0][f"platforms.{platform}"]["checksum"].removeprefix("sha256:")

    def action_step(job: dict[str, Any], action: str) -> dict[str, Any]:
        # GitHub ignores the case of an owner and repository name.
        prefix = f"{action}@".casefold()
        found = [
            s
            for s in job["steps"]
            if isinstance(s.get("uses"), str) and s["uses"].strip().casefold().startswith(prefix)
        ]
        assert len(found) == 1, f"Expected exactly one {action} step, got {len(found)}"
        return found[0]

    def action_inputs(job: dict[str, Any], action: str) -> dict[str, Any]:
        return action_step(job, action)["with"]

    linux_args = "python just ast-grep actionlint osv-scanner syft gitleaks yq fnox prek lychee"
    macos_args = "python ast-grep opa just yq fnox prek syft gitleaks lychee"
    for label, job, runner, platform, version_checks, expected_install_args in (
        ("ci linux", ci["linux-gates"], "ubuntu-latest", "linux-x64", 1, linux_args),
        ("ci macos", ci["macos-arm64-native"], "macos-15", "macos-arm64", 1, macos_args),
        ("pages build", pages["build"], "ubuntu-latest", "linux-x64", 0, "python"),
    ):
        # The runner decides which platform's checksum applies.
        assert job["runs-on"] == runner, f"Runner drift in {label}: {job['runs-on']!r}"
        setup_uv = action_inputs(job, "astral-sh/setup-uv")
        assert setup_uv["version"] == l0["uv"], f"uv pin drift in {label}"
        assert setup_uv["checksum"] == digest("uv", platform), f"uv checksum drift in {label}"
        # uv may use only a Python that is already installed, so mise must install it first.
        mise = action_inputs(job, "jdx/mise-action")
        # Any other input, such as `install: false`, needs a review here first.
        assert set(mise) == {"version", "install_args"}, (
            f"Unexpected jdx/mise-action inputs in {label}: {sorted(mise)}"
        )
        # An exact match also refuses flags such as `--dry-run` and lookalike spaces.
        assert mise["install_args"] == expected_install_args, (
            f"mise install_args drift in {label}: {mise['install_args']!r}"
        )
        text = json.dumps(job["steps"])
        assert text.index("jdx/mise-action@") < text.index("uv sync "), (
            f"uv runs before mise in {label}"
        )
        runs = "\n".join(step.get("run", "") for step in job["steps"])
        syncs = re.findall(
            r"^ *uv sync (?:--python (\S+) --python-preference only-system )?",
            runs,
            re.MULTILINE,
        )
        assert syncs == [python], f"Python pin drift in {label}: {syncs} != [{python!r}]"
        # The anchors keep a commented-out command from counting.
        checked = re.findall(
            r"^ *uv run --no-sync python -c "
            r"'import sys; assert sys\.version_info\[:3\] == \(([0-9, ]+)\), sys\.version'$",
            runs,
            re.MULTILINE,
        )
        assert checked == [python.replace(".", ", ")] * version_checks, (
            f"Python version check drift in {label}: {checked}"
        )

    linux = ci["linux-gates"]
    opa = [s for s in linux["steps"] if "open-policy-agent/opa/releases/" in s.get("run", "")]
    assert len(opa) == 1, "Expected exactly one OPA install step"
    assert opa[0]["name"].endswith(f" OPA v{l7['opa']}")
    assert re.findall(r"/opa/releases/download/([^/]+)/", opa[0]["run"]) == [f"v{l7['opa']}"]
    assert re.findall(
        r'^ *echo "(\S+)  /usr/local/bin/opa" \| sha256sum -c -$', opa[0]["run"], re.MULTILINE
    ) == [digest("opa", "linux-x64")], "OPA checksum drift"
    assert action_inputs(linux, "zizmorcore/zizmor-action")["version"] == l7["zizmor"]
    zizmor_online = _load_yaml_mapping(".github/workflows/zizmor-online.yml")["jobs"]
    assert (
        action_inputs(zizmor_online["zizmor-online"], "zizmorcore/zizmor-action")["version"]
        == l7["zizmor"]
    )
    zizmor_step = action_step(zizmor_online["zizmor-online"], "zizmorcore/zizmor-action")
    mixed_case = {"steps": [zizmor_step | {"uses": "ZizmorCore/Zizmor-Action@v0"}]}
    assert action_inputs(mixed_case, "zizmorcore/zizmor-action")["version"] == l7["zizmor"]
    assert action_inputs(linux, "aquasecurity/trivy-action")["version"] == f"v{l7['trivy']}"
    trivy_images = _load_yaml_mapping(".github/workflows/trivy-images.yml")["jobs"]
    trivy_step = action_step(trivy_images["scan"], "aquasecurity/trivy-action")
    # Any other key, such as `if` or `continue-on-error`, needs a review here first.
    assert set(trivy_step) == {"name", "uses", "with", "env"}
    assert trivy_step["env"] == {"TRIVY_IMAGE_SRC": "remote"}
    # An exact match also refuses any other input, such as `image-ref`.
    assert trivy_step["with"] == {
        "scan-type": "image",
        "scan-ref": "${{ matrix.target.image }}",
        "scanners": "vuln",
        "ignore-unfixed": "true",
        "severity": "HIGH,CRITICAL",
        "exit-code": "0",
        "format": "table",
        "version": f"v{l7['trivy']}",
    }
    # An exact match also refuses any other input.
    mise = action_inputs(trivy_images["discover"], "jdx/mise-action")
    assert mise == {"version": l0["mise"], "install_args": "yq"}


# The whole script of the link check in ci.yml. ADR-0009 says what it looks for.
LINK_CHECK = """\
set -euo pipefail
lychee --offline --include-fragments --no-ignore --no-progress --index-files index.html \
--root-dir "$PWD" --format json sota-harness \\
  | jq -e '{total, successful, excludes, errors, error_map}, .total > 0'
"""


def test_ci_link_check_runs_the_locked_lychee(tmp_path: Path) -> None:
    workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "lycheeverse/lychee-action" not in workflow, "It downloads lychee without a checksum"
    steps = _load_yaml_mapping(".github/workflows/ci.yml")["jobs"]["linux-gates"]["steps"]
    # Any other key, such as `if` or `continue-on-error`, needs a review here first.
    assert [step for step in steps if "lychee --" in step.get("run", "")] == [
        {
            "name": "Look for dead links in the built docs (lychee, offline)",
            "shell": "bash",
            "working-directory": "${{ runner.temp }}/pages/1/2/3/4/5/6/7/8",
            "run": LINK_CHECK,
        }
    ]

    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    lock = tomllib.loads((REPO_ROOT / "mise.lock").read_text(encoding="utf-8"))
    adr = next((REPO_ROOT / "docs/adrs").glob("ADR-0009-*.md")).read_text(encoding="utf-8")
    for platform in MISE_LOCK_PLATFORMS:
        # `mise lock --check` accepts any other digest, so it has to change in the evidence too.
        checksum = lock["tools"]["lychee"][0][f"platforms.{platform}"]["checksum"]
        assert f"`{platform}` `{checksum}`" in adr, f"ADR-0009 lacks the {platform} checksum"
    folders = [str(Path(_tool(name)).parent) for name in ("lychee", "jq")]
    env = {"PATH": os.pathsep.join([*folders, os.environ["PATH"]])}
    version = subprocess.check_output(["lychee", "--version"], env=env, text=True)
    assert version == f"lychee {manifest['layers']['L9']['pins']['lychee']}\n"

    # Runs the script on sample pages, so a lost `pipefail` or an accepted total of 0 fails here.
    page = tmp_path / "sota-harness" / "index.html"
    (page.parent / "empty").mkdir(parents=True)
    for html, status, reported in (
        ('<a href="index.html">x</a>', 0, '"total": 1,'),
        ('<a href="nope.html">x</a>', 2, '/sota-harness/nope.html"'),
        ('<a href="#nope">x</a>', 2, '/sota-harness/index.html#nope"'),
        ('<a href="empty/">x</a>', 2, '/sota-harness/empty"'),
        ("<p>x</p>", 1, '"total": 0,'),
    ):
        page.write_text(html, encoding="utf-8")
        res = subprocess.run(
            ["bash", "-c", LINK_CHECK],
            cwd=tmp_path,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res.returncode == status and reported in res.stdout, f"{html}: {res}"


def _retired_manifest_fields(text: str, manifest: dict[str, Any]) -> list[str]:
    """Return every field of the retired license gate that the text or a decoded key contains.

    The text has the comments too, but it doesn't show a key that is spelled with TOML escapes.
    """

    def keys(value: object) -> list[str]:
        if isinstance(value, dict):
            return [*value, *keys(list(value.values()))]
        return [key for item in value for key in keys(item)] if isinstance(value, list) else []

    searched = [text, *keys(manifest)]
    return [
        retired
        for retired in ("license_exceptions", "non_osi_excluded")
        if any(retired in part for part in searched)
    ]


def test_manifest_policy_fields_have_the_reviewed_values() -> None:
    text = (REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8")
    manifest = tomllib.loads(text)
    layers = manifest["layers"]
    assert manifest["license_policy"] == "personal_experimental_quality_first_transparency_only"
    assert _retired_manifest_fields(text, manifest) == []
    # An escaped key, one in a table inside a list, and a comment.
    for line, retired in (
        ('"non\\u005fosi_excluded" = ["mksglu/context-mode"]', "non_osi_excluded"),
        ('notes = [{ "license\\u005fexceptions" = "just" }]', "license_exceptions"),
        ("# See license_exceptions.", "license_exceptions"),
    ):
        broken = text.replace("[layers.L6]\n", f"[layers.L6]\n{line}\n")
        assert _retired_manifest_fields(broken, tomllib.loads(broken)) == [retired], line
    assert layers["L0"]["license_notes"] == {
        "just": {"spdx": "CC0-1.0", "note": "public_domain_dedication_provenance_only"}
    }
    assert layers["L5"]["oauth_on_gateway_permitted"] is False
    assert layers["L6"]["license_notes"] == {
        "xerj": {
            "source_spdx": "Apache-2.0",
            "release_binary_note": "proprietary_model_crates_since_rc101_provenance_only_"
            "source_build_fallback",
        }
    }
    assert layers["L10_L11"]["license_notes"] == {
        "openssh_server": {
            "spdx": "SSH-OpenSSH",
            "scope": "sota_harness_vm_guest_ssh_server_only_provenance_only",
        }
    }
    assert layers["L10_L11"]["tradingview_mcp_scope"] == (
        "personal_interactive_inspection_only_no_automated_trading_or_feeds"
    )
    # Only their licenses once ruled these out. They are active, so now they are candidates.
    for layer, repo in (
        ("L3_L4", "restatedev/restate"),
        ("L6", "mksglu/context-mode"),
        ("L9", "langfuse/langfuse"),
        ("L9", "Arize-ai/phoenix"),
    ):
        assert repo in layers[layer]["candidates_not_adopted"], f"{repo} is no candidate"
        assert repo not in layers[layer].get("rejected", []), f"{repo} is rejected"


# The reviewed entries of [quality_maintenance_firewall]. A new one needs evidence of its own first.
FIREWALL_STATUS = {
    "minio/minio": "archived",
    "tensorzero/tensorzero": "archived",
    "microsoft/autogen": "archived",
    "daytonaio/daytona": "archived",
    "slsa-framework/slsa-github-generator": "archived",
    "slsa-framework/slsa-verifier": "archived",
    "peernagy/LOBS5": "stale_low_adoption",
    "wjdp/htmltest": "stale",
    "mkdocs/mkdocs": "stale",
}
RELEASE_FIELDS = {"stars", "last_commit", "latest_release", "latest_release_date"}
# The evidence gives other facts for each status, so an entry has exactly the fields of its own.
FIREWALL_FIELDS = {
    "archived": {"stars", "last_pushed", "latest_release", "latest_release_date", "github_spdx"},
    "stale_low_adoption": {"stars", "last_commit", "releases", "github_spdx"},
    "stale": {"last_commit", "latest_release_date", "github_spdx"},
}
FIREWALL_WATCH = {"rhysd/actionlint": "jdx/arbitre", "gitleaks/gitleaks": "betterleaks/betterleaks"}


def _check_firewall_facts(
    label: str, entry: dict[str, Any], fields: set[str], evidence_date: str
) -> None:
    assert entry.keys() == fields, f"Fields of {label}: {sorted(entry)}"
    for field, value in entry.items():
        if field in {"stars", "releases"}:
            # `type`, because True is an int too. Only the count of releases may be zero.
            valid = type(value) is int and value >= (field == "stars")
        elif field.startswith("last_") or field.endswith("_date"):
            valid = datetime.date.fromisoformat(value).isoformat() == value <= evidence_date
        else:
            valid = isinstance(value, str) and value.strip() != ""
        assert valid, f"{field} of {label}: {value!r}"


def _check_quality_firewall(manifest: dict[str, Any]) -> None:
    """Check that every entry is there and complete. No test can check the facts themselves."""
    firewall = dict(manifest["quality_maintenance_firewall"])
    watched = firewall.pop("maintenance_watch")
    evidence_date = manifest["evidence_updated_at"]
    statuses = {slug: entry.get("status") for slug, entry in firewall.items()}
    assert statuses == FIREWALL_STATUS
    for slug, status in FIREWALL_STATUS.items():
        facts = {field: value for field, value in firewall[slug].items() if field != "status"}
        _check_firewall_facts(slug, facts, FIREWALL_FIELDS[status], evidence_date)

    assert watched.keys() == FIREWALL_WATCH.keys()
    # A watched tool is an adopted one. Once it is replaced, its entry has to go.
    assert watched.keys() <= set(manifest["layers"]["L7"]["winners"])
    for slug, successor in FIREWALL_WATCH.items():
        facts = dict(watched[slug])
        assert facts.pop("archived") is False, f"{slug} is archived"
        if successor:
            successor_facts = dict(facts.pop("watch"))
            assert successor_facts.pop("repo") == successor
            # ADR-0007 gives the licenses of the watched tools, but not that of the successor.
            fields = RELEASE_FIELDS | {"spdx"}
            _check_firewall_facts(successor, successor_facts, fields, evidence_date)
        _check_firewall_facts(slug, facts, RELEASE_FIELDS, evidence_date)


def test_quality_firewall_entries_are_complete() -> None:
    _check_quality_firewall(
        tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    )


@pytest.mark.parametrize(
    ("path", "value"),
    [
        # None deletes the entry or the field.
        (("minio/minio",), None),
        (("example/unreviewed",), {"status": "archived"}),
        (("minio/minio", "status"), None),
        (("minio/minio", "status"), "retired"),
        (("minio/minio", "status"), "stale"),
        (("minio/minio", "stars"), "61297"),
        (("minio/minio", "stars"), True),
        (("minio/minio", "stars"), 0),
        (("minio/minio", "docs_spdx"), "CC-BY-4.0"),
        (("microsoft/autogen", "latest_release"), " "),
        (("microsoft/autogen", "code_spdx"), "MIT"),
        (("daytonaio/daytona", "github_spdx"), None),
        (("daytonaio/daytona", "github_spdx"), ""),
        (("daytonaio/daytona", "python_sdk_spdx"), "Apache-2.0"),
        # Added to `evidence_updated_at`, so that a later evidence check can't make this date valid.
        (("daytonaio/daytona", "last_pushed"), datetime.timedelta(days=1)),
        (("peernagy/LOBS5", "releases"), -1),
        (("peernagy/LOBS5", "github_spdx"), None),
        (("peernagy/LOBS5", "github_spdx"), " "),
        (("wjdp/htmltest", "last_commit"), "2025-01"),
        (("wjdp/htmltest", "github_spdx"), ""),
        (("wjdp/htmltest", "spdx"), "MIT"),
        (("mkdocs/mkdocs", "last_commit"), "20251020"),
        # The audit gives no star count for this one, so a number here would be made up.
        (("mkdocs/mkdocs", "stars"), 1),
        (("maintenance_watch",), {}),
        (("maintenance_watch", "rhysd/actionlint"), None),
        (("maintenance_watch", "rhysd/actionlint", "archived"), True),
        (("maintenance_watch", "rhysd/actionlint", "watch", "repo"), "example/other"),
        (("maintenance_watch", "rhysd/actionlint", "watch", "spdx"), " "),
        (("maintenance_watch", "gitleaks/gitleaks", "watch", "repo"), "example/other"),
        (("maintenance_watch", "gitleaks/gitleaks", "watch", "latest_release"), None),
        (("maintenance_watch", "gitleaks/gitleaks", "watch", "spdx"), None),
        (("maintenance_watch", "gitleaks/gitleaks", "watch", "spdx"), " "),
    ],
)
def test_a_broken_quality_firewall_is_refused(path: tuple[str, ...], value: object) -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    if isinstance(value, datetime.timedelta):
        value = (datetime.date.fromisoformat(manifest["evidence_updated_at"]) + value).isoformat()
    table = manifest["quality_maintenance_firewall"]
    for key in path[:-1]:
        table = table[key]
    if value is None:
        del table[path[-1]]
    else:
        table[path[-1]] = value
    with pytest.raises((AssertionError, ValueError)):
        _check_quality_firewall(manifest)


def _firewalled_repos(manifest: dict[str, Any]) -> set[str]:
    return {
        repo.casefold()
        for repo in manifest["quality_maintenance_firewall"].keys() - {"maintenance_watch"}
    }


def _firewalled_manifest_entries(manifest: dict[str, Any]) -> list[str]:
    """Return every winner, pin, and version in the layers that is a firewalled `owner/repo`.

    It reads only the keys below. An entry counts only if all of it is the exact `owner/repo`, apart
    from case and outer spaces. `REVIEW.md` covers package names and every other key and spelling,
    such as a `mise` backend.
    """
    blocked_repos = _firewalled_repos(manifest)

    def search(table: dict[str, Any], path: str) -> list[str]:
        hits = []
        for key, value in table.items():
            entries: list[str] = []
            if key in {"winners", "visualization_winners", "store_winner"}:
                entries = [value] if isinstance(value, str) else value
            elif key in {"pins", "observed_versions"} or key.endswith("_versions"):
                # The keys of a table of pins or versions are the names of the tools.
                entries = list(value)
            elif key.endswith("_version"):
                # A pin outside a table has its tool in the key, as in `agentgateway_version`.
                entries = [key.removesuffix("_version")]
            elif isinstance(value, dict):
                hits += search(value, f"{path}{key}.")
            for entry in entries:
                if entry.strip().casefold() in blocked_repos:
                    hits.append(f"{path}{key}: {entry}")
        return hits

    return search(manifest["layers"], "")


def _decode_unreserved(text: str) -> str:
    """Decode percent-encoded unreserved characters (RFC 3986 §2.3). Others, like `%2F`, stay."""

    def decode(match: re.Match[str]) -> str:
        char = chr(int(match[1], 16))
        return char if re.fullmatch(r"[A-Za-z0-9._~-]", char) else match[0]

    return re.sub(r"%([0-9A-Fa-f]{2})", decode, text)


def _github_repo_slug(url: str) -> str | None:
    """Return the lowercase `owner/repo` of a GitHub URL, or None if it is no such URL."""
    cleaned = _decode_unreserved(url.strip().removeprefix("git+"))
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        # A fully qualified host name can end with a dot, as in `github.com.`.
        host, path = (parsed.hostname or "").casefold().removesuffix("."), parsed.path.strip("/")
    elif cleaned.casefold().startswith(
        ("git@github.com:", "git@github.com.:", "git@ssh.github.com:", "git@ssh.github.com.:")
    ):
        host = cleaned.split(":", 1)[0].split("@", 1)[1].casefold().removesuffix(".")
        path = cleaned.split(":", 1)[1].strip("/")
    else:
        return None
    parts = path.split("/")
    # `ssh.github.com` is GitHub's own host for SSH over port 443.
    if (
        host not in {"github.com", "www.github.com", "ssh.github.com"}
        or len(parts) < 2
        or not all(parts[:2])
    ):
        return None
    owner, repo_part = parts[0], parts[1]
    # The path can end with `@ref`, and the path of a `git@` address also with a query or fragment.
    repo = repo_part.split("@", 1)[0].split("?", 1)[0].split("#", 1)[0]
    repo = repo.casefold().removesuffix(".git")
    return f"{owner}/{repo}".casefold() if repo else None


def _firewalled_lockfile_packages(manifest: dict[str, Any], uv_lock: dict[str, Any]) -> list[str]:
    """Return every locked package whose `source.git` or `source.url` is a firewalled GitHub repo.

    It checks no package names, because the lockfile names no repo for a package from PyPI.
    `REVIEW.md` covers them. The check in `test_uv_lock_is_checked_against_pypi` keeps the lockfile
    in line with the declared runtime and group dependencies.
    """
    blocked_repos = _firewalled_repos(manifest)
    hits = []
    for pkg in uv_lock.get("package", []):
        for key in ("git", "url"):
            val = (pkg.get("source") or {}).get(key)
            if isinstance(val, str) and _github_repo_slug(val) in blocked_repos:
                hits.append(f"uv.lock: {pkg['name']} ({val})")
    return hits


# `uv` applies the seven-day limit only to packages from an index. This refuses all others.
LOCK_SOURCES_JQ = (
    'all(.package[].source; . == {registry: "https://pypi.org/simple"} or . == {virtual: "."})'
)


def test_uv_lock_is_checked_against_pypi(tmp_path: Path) -> None:
    """Pin the seven-day limit and the two commands that apply it to uv.lock.

    A plain `uv lock --check` accepts a release that is too new, another hash, and another host.
    """
    uv = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["uv"]
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    assert uv["exclude-newer"] == f"{manifest['lockfile_cooldown_days']} days"
    # Either key can lift the limit, for one package or for one index.
    assert not {"exclude-newer-package", "index"} & set(uv)
    # No other key: `malware-check-url` could name another service.
    assert list(uv["audit"]) == ["malware-check"]
    assert uv["audit"]["malware-check"] is True
    # With one wrong value, such as `malware-check = 1`, uv warns and ignores all of `[tool.uv]`.
    # Nothing else may speak here, so uv gets an empty home and no variable of the caller.
    command = [_tool("uv"), "version", "--frozen", "--offline"]
    env = {"HOME": str(tmp_path)}
    res = subprocess.run(
        command, cwd=REPO_ROOT, env=env, text=True, capture_output=True, check=True
    )
    assert res.stderr == ""
    # `uv` would read this file instead of `[tool.uv]`.
    assert not (REPO_ROOT / "uv.toml").exists()

    jobs = _load_yaml_mapping(".github/workflows/ci.yml")["jobs"]
    scripts = {
        job: "\n".join(step.get("run", "") for step in jobs[job]["steps"])
        for job in ("linux-gates", "macos-arm64-native")
    }
    dump = subprocess.check_output(
        [_real_just(), "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=_clean_just_env()
    )
    body = json.loads(dump)["recipes"]["security"]["body"]
    scripts["just security"] = "\n".join("".join(line) for line in body)
    checks = [
        f"yq -p=toml -o=json uv.lock | jq -e '{LOCK_SOURCES_JQ}'",
        "uv lock --check --refresh --no-build",
    ]
    for label, script in scripts.items():
        lines = script.splitlines()
        # CI runs both before it installs a package.
        end = next((i for i, line in enumerate(lines) if line.startswith("uv sync")), None)
        assert [
            line for line in lines[:end] if "uv lock" in line or "uv.lock |" in line
        ] == checks, label
    for job in ("linux-gates", "macos-arm64-native"):
        lock_steps = [
            step
            for step in jobs[job]["steps"]
            if "yq -p=toml -o=json uv.lock | jq -e" in step.get("run", "")
        ]
        assert len(lock_steps) == 1, job
        step_lines = lock_steps[0]["run"].splitlines()
        pipe_idx = next(
            i for i, line in enumerate(step_lines) if "yq -p=toml -o=json uv.lock | jq -e" in line
        )
        assert lock_steps[0].get("shell") == "bash", job
        assert "set -euo pipefail" in step_lines[:pipe_idx], job


@pytest.mark.parametrize(
    ("source", "status"),
    [
        ({"registry": "https://pypi.org/simple"}, 0),
        ({"virtual": "."}, 0),
        ({"registry": "https://example.org/simple"}, 1),
        ({"url": "https://files.pythonhosted.org/packages/a/a-1.0-py3-none-any.whl"}, 1),
        ({"path": "a-1.0-py3-none-any.whl"}, 1),
        ({"git": "https://github.com/a/a#0123456789012345678901234567890123456789"}, 1),
        ({"editable": "a"}, 1),
        (None, 1),
    ],
)
def test_a_locked_package_from_outside_pypi_is_refused(source: object, status: int) -> None:
    lock = {"package": [{"source": {"virtual": "."}}, {"source": source}]}
    command = [_tool("jq"), "-e", LOCK_SOURCES_JQ]
    res = subprocess.run(
        command, input=json.dumps(lock), text=True, capture_output=True, check=False
    )
    assert res.returncode == status, res.stderr


def test_no_adopted_tool_is_in_the_quality_firewall() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    uv_lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    assert _firewalled_manifest_entries(manifest) == []
    assert _firewalled_lockfile_packages(manifest, uv_lock) == []

    layers = manifest["layers"]
    # A longer name, another repo of the same owner, and a separate repo such as a fork are no hits.
    layers["L0"]["winners"] += ["squidfunk/mkdocs-material", "minio/mc"]
    layers["L3_L4"]["winners"] += ["minio/minio-py", "lindermanlab/S5", "encode/mkdocs"]
    layers["L3_L4"]["winners"] += ["daytona/clients", "ag2ai/ag2"]
    layers["L7"]["winners"].append("slsa-framework/verifier")
    # Neither is a bare name under any key, because it names no repo. `[banned_packages]` and OPA
    # refuse some names, such as `pyautogen`, in the four dependency fields of pyproject.toml and
    # among the packages of uv.lock.
    layers["L0"]["winners"] += ["mkdocs", " mkdocs "]
    layers["L3_L4"]["pins"] |= {"daytona": "2.23.0", "daytona_api_client": "0.244.0"}
    layers["L3_L4"]["pins"] |= {"autogen_magentic_one": "0.0.1", "autogenstudio": "0.4.2"}
    layers["L3_L4"]["pins"]["pyautogen"] = "0.9"
    for layer in ("L3_L4", "L10_L11"):
        layers[layer]["pins"] |= {"minio": "7.2.20", "S5": "0.1"}
    layers["L5"]["tensorzero_version"] = "2026.6.0"
    layers["L6"]["observed_versions"]["htmltest"] = "0.17.0"
    layers["L7"]["pins"] |= {"slsa_verifier": "0.1.4", "slsa_github_generator": "2.1.0"}
    layers["L10_L11"]["pins"]["lobs5"] = "0.1"
    layers["L10_L11"]["sota_harness_vm"]["apt_versions"]["daytona"] = "2.23.0"
    layers["L10_L11"]["sota_harness_vm"]["apt_versions"]["mkdocs"] = "1.6.1"
    assert _firewalled_manifest_entries(manifest) == []

    # The exact slug is a hit under each of the seven kinds of keys.
    layers["L0"]["winners"] += ["microsoft/autogen", "tensorzero/tensorzero "]
    layers["L0"]["pins"]["daytonaio/daytona"] = "0.190.0"
    layers["L5"]["tensorzero/tensorzero_version"] = "2026.6.0"
    layers["L6"]["observed_versions"]["wjdp/htmltest"] = "0.17.0"
    layers["L7"]["pins"] |= {
        "slsa-framework/slsa-verifier": "2.7.1",
        "slsa-framework/slsa-github-generator": "2.1.0",
    }
    layers["L10_L11"]["visualization_winners"].append("peernagy/LOBS5")
    # A single winner is a string, not a list.
    layers["L10_L11"]["store_winner"] = "minio/minio"
    layers["L10_L11"]["sota_harness_vm"]["apt_versions"]["mkdocs/mkdocs"] = "1.6.1"
    assert set(_firewalled_manifest_entries(manifest)) == {
        "L0.winners: microsoft/autogen",
        "L0.winners: tensorzero/tensorzero ",
        "L0.pins: daytonaio/daytona",
        "L5.tensorzero/tensorzero_version: tensorzero/tensorzero",
        "L6.observed_versions: wjdp/htmltest",
        "L7.pins: slsa-framework/slsa-verifier",
        "L7.pins: slsa-framework/slsa-github-generator",
        "L10_L11.visualization_winners: peernagy/LOBS5",
        "L10_L11.store_winner: minio/minio",
        "L10_L11.sota_harness_vm.apt_versions: mkdocs/mkdocs",
    }

    # A package from PyPI is no hit, whatever its name, because its source names no repo.
    bare = (
        "minio",
        "mkdocs",
        "pyautogen",
        "daytona",
        "autogen-magentic-one",
        "autogenbench",
        "autogencap",
        "magentic-one",
        "tensorzero",
    )
    uv_lock["package"] += [
        {"name": name, "source": {"registry": "https://pypi.org/simple"}} for name in bare
    ]
    # Each URL is tried in both source fields. The same path on another host is no hit, and an
    # encoded slash does not end the name of a repo.
    allowed = (
        ("minio", "https://github.com/minio/minio-py.git"),
        ("S5", "https://github.com/lindermanlab/S5.git"),
        ("mkdocs", "https://github.com/encode/mkdocs.git"),
        ("daytona", "https://github.com/daytona/clients.git"),
        ("daytona-api-client", "https://github.com/daytona/clients.git"),
        (
            "pyautogen",
            "https://github.com/ag2ai/ag2.git?tag=v0.9.0#cf7b05f963b807bced001391595a1651c8ba7cfa",
        ),
        ("unrelated", "https://evil.github.com/peernagy/LOBS5.git"),
        ("unrelated", "ssh://git@evil.ssh.github.com:443/mkdocs/mkdocs.git"),
        ("unrelated", "git@evil.ssh.github.com.:mkdocs/mkdocs.git"),
        ("unrelated", "https://example.com/minio/minio.git"),
        ("unrelated", "https://github.com/peernagy/LOBS5%2Fextra.git"),
    )
    uv_lock["package"] += [
        {"name": name, "source": {key: url}} for name, url in allowed for key in ("git", "url")
    ]
    assert _firewalled_lockfile_packages(manifest, uv_lock) == []

    blocked_urls = (
        "https://github.com/peernagy/LOBS5.git?rev=aa36029e9d348a017d00efc37c6b6dda89fab150",
        "https://github.com/peernagy/LOBS5/archive/refs/heads/main.tar.gz",
        "https://github.com/%70eernagy/LOBS5.git",
        "https://github.com/peernagy/%4COBS5/archive/refs/heads/main.zip",
        "https://github.com/peernagy/LOBS5%2Egit",
        "ssh://git@github.com/peernagy/LOBS5.git",
        "git@github.com:peernagy/LOBS5.git",
        "git@github.com:peernagy/LOBS5.git#main",
        " git+git@github.com:peernagy/LOBS5.git?rev=main",
        "https://www.github.com/PeerNagy/LOBS5@main",
        "git+https://github.com/peernagy/LOBS5.git",
        (
            "ssh://git@ssh.github.com:443/mkdocs/mkdocs.git?tag=1.6.1"
            "#bb7e8b62185b11d9f59bb7f50b13c15134f62f8a"
        ),
        "git+ssh://git@ssh.github.com:443/peernagy/LOBS5.git",
        "git@ssh.github.com:peernagy/LOBS5.git",
        "https://github.com./mkdocs/mkdocs.git",
        "git@github.com.:mkdocs/mkdocs.git",
        "git@ssh.github.com.:peernagy/LOBS5.git",
    )
    uv_lock["package"] += [
        {"name": f"{key}-source", "source": {key: url}}
        for url in blocked_urls
        for key in ("git", "url")
    ]
    assert _firewalled_lockfile_packages(manifest, uv_lock) == [
        f"uv.lock: {key}-source ({url})" for url in blocked_urls for key in ("git", "url")
    ]


HARNESS_POLICY = REPO_ROOT / "policy" / "sota_harness.rego"


def _opa_eval(payload: dict[str, Any], policy: Path = HARNESS_POLICY) -> dict[str, Any]:
    """Evaluate the harness policy, and fail if one of its built-in functions fails.

    Without the strict flag, OPA would skip that rule, so a denial could go missing.
    """
    command = [_tool("opa"), "eval", "--strict-builtin-errors", "--format", "raw"]
    res = subprocess.run(
        [*command, "-d", str(policy), "-I", "data.sota.harness"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _opa_verdict(**fields: list[str] | list[int]) -> dict[str, Any]:
    """Evaluate the live policy package on a compliant input with the given fields replaced."""
    payload = {
        "non_test_script_files": [],
        "dependencies": ["pytest"],
        "bind_hosts": ["127.0.0.1"],
        "bound_ports": [20128],
        "adr_count": 10,
        "active_models": ["claude-opus-5-6"],
        **fields,
    }
    return _opa_eval(payload)


def test_opa_eval_stops_at_a_failing_built_in(tmp_path: Path) -> None:
    broken = tmp_path / "broken.rego"
    rule = 'deny contains "x" if {\n\tsome dep in input.dependencies\n\tto_number(dep) > 0\n}\n'
    broken.write_text(f"{HARNESS_POLICY.read_text(encoding='utf-8')}\n{rule}", encoding="utf-8")
    with pytest.raises(AssertionError, match="eval_builtin_error"):
        _opa_eval({"dependencies": ["pytest"]}, broken)


def _banned_names() -> list[str]:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    return manifest["banned_packages"]["names"]


def _requirement_lines() -> st.SearchStrategy[str]:
    """Respelled banned names, near misses such as `x-dash` and `talib`, and arbitrary names."""
    banned = "|".join(_banned_names()).replace("-", "[-_.]{0,3}")
    respelled = re.compile(rf"(?:x[-_.]?)?(?:{banned})(?:[-_.]x)?", re.IGNORECASE | re.ASCII)
    arbitrary = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,9}[A-Za-z0-9])?"
    tails = (
        "",
        " ",
        "[openai]",
        "[a,b]>=1,<2",
        "(>=1)",
        " == 1.0",
        "~=1.2",
        "!=1.3",
        "; python_version >= '3.13'",
        "@https://example.org/x-1.0-py3-none-any.whl",
    )
    names = st.from_regex(respelled, fullmatch=True) | st.from_regex(arbitrary, fullmatch=True)
    return st.builds("{}{}".format, names, st.sampled_from(tails))


@settings(max_examples=25, deadline=None, database=None, derandomize=True)
@given(deps=st.lists(st.deferred(_requirement_lines), min_size=1, max_size=8))
@example(deps=["LangChain_.Core[openai]>=1", "TA_Lib"])
@example(deps=["langchain-community", "talib", "dash-x"])
def test_opa_bans_exactly_the_manifest_packages_however_spelled(deps: list[str]) -> None:
    names = set(_banned_names())
    # PyPA's own parser and normalizer decide what each requirement line refers to.
    banned = {dep for dep in deps if canonicalize_name(Requirement(dep).name) in names}
    verdict = _opa_verdict(dependencies=deps)
    assert set(verdict["banned_packages"]) == names
    assert set(verdict["deny"]) == {f"banned package in dependencies: {dep}" for dep in banned}
    assert verdict["allow"] is (not banned)


def _forbidden_ports() -> list[int]:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    return manifest["layers"]["L10_L11"]["forbidden_ports"]


LOOPBACK_V4, LOOPBACK_V6 = IPv4Address("127.0.0.1"), IPv6Address("::1")
WILDCARD_V4, WILDCARD_V6 = IPv4Address(0), IPv6Address(0)


@settings(max_examples=25, deadline=None, database=None, derandomize=True)
@given(
    binds=st.lists(
        st.tuples(
            st.sampled_from([LOOPBACK_V4, LOOPBACK_V6, WILDCARD_V4, WILDCARD_V6])
            | st.ip_addresses(network="127.0.0.0/8")
            | st.ip_addresses(),
            st.deferred(lambda: st.sampled_from(_forbidden_ports())) | st.integers(1, 65535),
        ),
        min_size=1,
        max_size=4,
    )
)
@example(binds=[(LOOPBACK_V4, 20128), (LOOPBACK_V6, 15020)])
@example(binds=[(WILDCARD_V4, 20128), (WILDCARD_V6, 15020)])
@example(binds=[(LOOPBACK_V4, port) for port in sorted(FORBIDDEN_PORTS)])
def test_opa_allows_only_loopback_binds_on_permitted_ports(
    binds: list[tuple[IPv4Address | IPv6Address, int]],
) -> None:
    forbidden = set(_forbidden_ports())
    # Addresses go through the same parser as the tracked gateway configs.
    pairs = [_split_host_port(f"[{ip}]:{p}" if ip.version == 6 else f"{ip}:{p}") for ip, p in binds]
    assert pairs == [(str(ip), port) for ip, port in binds]
    hosts, ports = [host for host, _ in pairs], [port for _, port in pairs]
    verdict = _opa_verdict(bind_hosts=hosts, bound_ports=ports)
    assert set(verdict["allowed_hosts"]) == ALLOWED_HOSTS
    assert set(verdict["forbidden_ports"]) == forbidden == FORBIDDEN_PORTS
    assert set(verdict["deny"]) == {
        *(f"non-loopback bind host forbidden: {host}" for host in set(hosts) - ALLOWED_HOSTS),
        *(f"forbidden broker/CDP port bound: {port}" for port in forbidden.intersection(ports)),
    }
    assert verdict["allow"] is all(
        ip in (LOOPBACK_V4, LOOPBACK_V6) and port not in forbidden for ip, port in binds
    )


def _run_ci_jq(before: str, value: object, **variables: object) -> tuple[bool, object, str]:
    """Run the jq program that follows `before` in ci.yml on `value`.

    Return whether jq accepted the value, its output, and its error text. The program is in single
    quotes, which have no escapes in a shell, so it ends at the next one.
    """
    workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert workflow.count(before) == 1, f"ci.yml must have exactly one {before!r}"
    assert before.endswith("'")
    program = workflow.partition(before)[2].partition("'")[0]
    jq = shutil.which("jq")
    assert jq is not None, "jq CLI must be installed"
    args = [arg for k, v in variables.items() for arg in ("--argjson", k, json.dumps(v))]
    res = subprocess.run(
        [jq, "-ec", *args, program],
        cwd=REPO_ROOT,
        input=json.dumps(value),
        text=True,
        capture_output=True,
        check=False,
    )
    return res.returncode == 0, json.loads(res.stdout or "null"), res.stderr


def test_l1_winners_and_opa_allowlist_match_the_frontier_models() -> None:
    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    fleet = tomllib.loads(
        (REPO_ROOT / "configs/fleet/ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    fm, roles = manifest["frontier_models"], EXPECTED_MODEL_ROLES
    *hosted, embedding = roles.values()
    assert {role: fm[role] for role in roles} == roles
    assert set(hosted) == CHAT_FRONTIER_MODELS | EXECUTOR_MODELS and embedding in EMBEDDING_MODELS
    assert not EXECUTOR_MODELS & CHAT_FRONTIER_MODELS
    assert fm["local_chat_models_permitted"] is False
    assert manifest["layers"]["L1"]["winners"] == [*hosted, f"ollama:{embedding}"]
    # Sorted lists, not sets, so a model that is named twice hides no missing one.
    allowed = _opa_verdict()["allowed_active_models"]
    assert sorted(allowed) == sorted(roles.values()), "policy/sota_harness.rego drift"

    primary, companion = roles["anthropic_primary"], roles["anthropic_companion"]
    for rel in ("configs/claude/settings.template.json", ".claude/settings.json"):
        cfg = _loads_json_strict((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)
        assert isinstance(cfg, dict)
        assert (cfg["model"], cfg["fallbackModel"]) == (primary, [companion]), rel
        assert sorted(cfg["availableModels"]) == sorted([primary, companion]), rel
        assert {name for name, model in cfg["env"].items() if model == companion} == {
            "ANTHROPIC_DEFAULT_HAIKU_MODEL"
        }, rel

    # The executor leads nothing, works in no fleet pool, has no banked route, and reviews nothing.
    leaders = sorted(roles[f"{vendor}_primary"] for vendor in ("anthropic", "openai", "google"))
    for name, pool in fleet["pools"].items():
        assert sorted(pool["primary_models"]) == leaders, f"[pools.{name}].primary_models drift"
    assert fleet["local_embeddings"]["model"] == embedding
    routed = sorted([provider, model] for provider, model in _banked_gateway_pairs())
    assert routed == [
        ["anthropic", "claude-opus-5-6"],
        ["anthropic", "claude-sonnet-5-6"],
        ["gemini", "gemini-4-carbon"],
        ["gemini", "gemini-4-hydrogen"],
        ["gemini", "gemini-4-neon"],
        ["openai", "gpt-6.3-astra"],
    ]
    assert (
        "`gemini-helium` is approved for focused executor tasks only (ADR-0002), "
        "so its verdict does not count."
    ) in (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")


def test_ci_refuses_wrong_dashboard_panel_values() -> None:
    def accepted(panels: list[Any]) -> bool:
        answers = [{"results": {"A": {"frames": [{"data": {"values": v}}]}}} for v in panels]
        return _run_ci_jq('jq -se --arg v "$PG_PIN" \'', answers, v="18.7")[0]

    # Grafana sends a bigint as a JSON integer, and no rows as an empty list.
    good: list[Any] = [[["grafana_ro"], ["on"]], [["18.7"]], [[8000000], [1]], []]
    assert accepted(good)
    assert not accepted(good[:3])
    for panel, values in (
        (0, [["postgres"], ["on"]]),
        (0, [["grafana_ro"], ["off"]]),
        (0, [["grafana_ro"], [True]]),
        (1, [["18.6"]]),
        (1, [[18.7]]),
        # jq sorts every string, list, and object after every number, so "0" > 0 is true.
        (2, [["0"], ["not a number"]]),
        (2, [["8000000"], ["1"]]),
        (2, [[8000000], ["1"]]),
        (2, [["1.5"]]),
        (2, [[1.5], [1]]),
        (2, [[0], [1]]),
        (2, [[8000000], [-1]]),
        (2, [[None], [1]]),
        (2, [[True], [1]]),
        (2, [[[1]], [1]]),
        (2, [[8000000, 1], [1]]),
        (2, [[8000000], []]),
        (2, [[8000000]]),
        (2, [[8000000], [1], [1]]),
        (2, [8000000, 1]),
        (2, []),
        (2, None),
        (3, [["l10"], ["t"], [0]]),
        (3, None),
    ):
        assert not accepted([*good[:panel], values, *good[panel + 1 :]]), f"{panel}: {values}"


def _check_banked_eval(text: str) -> None:
    """Fail unless every provider in `text` has exactly the reviewed settings."""
    try:
        loaded = _loads_gateway_yaml_strict(text, BANKED_EVAL)
    except ValueError as exc:
        pytest.fail(str(exc), pytrace=False)
    assert isinstance(loaded, dict)
    for provider in loaded["providers"]:
        if set(provider) != {"id", "config"} or not _exact_type_equal(
            provider["config"],
            {
                "apiBaseUrl": "http://127.0.0.1:20128/v1",
                "apiKeyEnvar": "{{env.BANKED_EVAL_KEY_NAME}}",
                "maxRetries": 0,
                "max_tokens": 8192,
            },
        ):
            pytest.fail(f"Unexpected provider settings in {BANKED_EVAL}", pytrace=False)


@pytest.mark.parametrize(
    ("cap", "value"),
    [
        *(
            ("maxRetries: 0\n", value)
            for value in ("-0", "0b0", "0e0", "0E0", "0.0", '"0"', "false", "null")
        ),
        # PyYAML reads the first two as 8192. Promptfoo reads 20000 and the text "2:16:32".
        *(
            ("max_tokens: 8192\n", value)
            for value in ("020000", "2:16:32", "8192e0", "8.192e3", "8192.0", '"8192"', "false")
        ),
    ],
)
def test_banked_eval_caps_must_be_plain_yaml_integers(cap: str, value: str) -> None:
    text = (REPO_ROOT / BANKED_EVAL).read_text(encoding="utf-8")
    assert text.count(cap) == 1
    with pytest.raises(pytest.fail.Exception):
        _check_banked_eval(text.replace(cap, f"{cap.partition(':')[0]}: {value}\n"))


def _declared_names(pyproject: str) -> list[str]:
    """Return the names in the four dependency fields in the text of a pyproject.toml."""
    pyproj = tomllib.loads(pyproject)
    raw_deps = list(pyproj.get("project", {}).get("dependencies", []))
    requires = pyproj.get("build-system", {}).get("requires", [])
    assert isinstance(requires, list), "[build-system] requires must be a list"
    raw_deps.extend(requires)
    for grp in pyproj.get("project", {}).get("optional-dependencies", {}).values():
        raw_deps.extend(grp)
    for grp in pyproj.get("dependency-groups", {}).values():
        raw_deps.extend(i for i in grp if isinstance(i, str))
    return sorted({Requirement(item).name for item in raw_deps})


def test_build_requirements_must_be_a_list() -> None:
    """`uv lock` accepts a plain string here. Python would read it one letter at a time."""
    with pytest.raises(AssertionError, match="requires must be a list"):
        _declared_names('[build-system]\nrequires = "litellm"\n')
    assert _declared_names('[build-system]\nrequires = ["litellm>=1"]\n') == ["litellm"]


def _live_policy_verdict() -> dict[str, Any]:
    """Return what the policy says about the repository. `tests/test_gates.py` checks it."""
    hosts: set[str] = set()
    ports: set[int] = set()
    for rel in (BASE_GATEWAY, BANKED_GATEWAY):
        gw_hosts, gw_ports = _gateway_hosts_and_ports(rel)
        hosts |= gw_hosts
        ports |= gw_ports
    for host, port in _compose_hosts_and_ports(_load_yaml_mapping(COMPOSE)):
        hosts.add(host)
        ports.add(port)
    profile_models = [
        tomllib.loads(
            (REPO_ROOT / "configs" / "codex" / f"{name}.config.toml").read_text(encoding="utf-8")
        )["model"]
        for name in EXPECTED_CODEX_PROFILES
    ]

    manifest = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
    fm = manifest["frontier_models"]
    assert set(fm) == FRONTIER_MODEL_KEYS | FRONTIER_NON_MODEL_KEYS, sorted(fm)
    claude = _loads_json_strict(
        (REPO_ROOT / "configs" / "claude" / "settings.template.json").read_text(encoding="utf-8"),
        "configs/claude/settings.template.json",
    )
    project_claude = _loads_json_strict(
        (REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"),
        ".claude/settings.json",
    )
    assert isinstance(claude, dict) and isinstance(project_claude, dict)
    agent_models: list[str] = []
    tracked_agents = sorted(p for p in _git_tracked_files() if _is_claude_agent_path(p))
    assert set(tracked_agents) == EXPECTED_CLAUDE_AGENT_PATHS
    for rel in tracked_agents:
        meta, _ = _parse_frontmatter((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)
        model = meta["model"]
        assert isinstance(model, str), f"Model must be a string in {rel}"
        agent_models.append(model)
    codex = tomllib.loads(
        (REPO_ROOT / "configs" / "codex" / "config.template.toml").read_text(encoding="utf-8")
    )
    fleet = tomllib.loads(
        (REPO_ROOT / "configs" / "fleet" / "ORCA_FLEET_MANIFEST.toml").read_text(encoding="utf-8")
    )
    models = sorted(
        {
            # Every key not listed as a non-model is sent, so OPA also sees a newly added model.
            *(value for key, value in fm.items() if key not in FRONTIER_NON_MODEL_KEYS),
            claude["model"],
            *claude["fallbackModel"],
            *claude["availableModels"],
            *claude["env"].values(),
            project_claude["model"],
            *project_claude["fallbackModel"],
            *project_claude["availableModels"],
            *project_claude["env"].values(),
            *agent_models,
            codex["model"],
            codex["agents"]["default_subagent_model"],
            *profile_models,
            *(model for _, model in _banked_gateway_pairs()),
            *(model for _, model in _banked_eval_pairs()),
            *(_agent_spec_pair(rel)[1] for rel in AGENT_SPECS),
            *fleet["pools"]["mac"]["primary_models"],
            *fleet["pools"]["wsl"]["primary_models"],
            fleet["local_embeddings"]["model"],
        }
    )

    payload = {
        "non_test_script_files": _non_test_script_files(),
        "dependencies": _declared_names((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")),
        "bind_hosts": sorted(hosts),
        "bound_ports": sorted(ports),
        "adr_count": len(list((REPO_ROOT / "docs" / "adrs").glob("ADR-*.md"))),
        "active_models": models,
    }
    return _opa_eval(payload)


def test_syft_lists_every_locked_package() -> None:
    """`just policy` and the SBOM that CI uploads show only the packages that Syft finds."""
    sbom = subprocess.check_output(
        [_tool("syft"), "file:uv.lock", "-o", "cyclonedx-json", "-q"],
        cwd=REPO_ROOT,
        env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
    )
    listed = {item["name"] for item in json.loads(sbom)["components"] if item["type"] != "file"}
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    assert listed == {package["name"] for package in lock["package"]}


@pytest.mark.parametrize(
    ("added", "reason"),
    [
        ("", None),
        (
            '\n[[package]]\nname = "litellm"\nversion = "1.0.0"\n',
            "banned package in the SBOM: litellm",
        ),
        # uv would refuse this name. Syft lists it.
        ('\n[[package]]\nname = "typo-"\nversion = "1.0.0"\n', "the SBOM lists something else"),
        ("\n[[", "the SBOM lists no PyPI package"),
    ],
    ids=["as it is", "banned package", "broken name", "broken file"],
)
def test_just_policy_checks_every_package_in_uv_lock(
    tmp_path: Path, added: str, reason: str | None
) -> None:
    shutil.copytree(REPO_ROOT / "policy", tmp_path / "policy")
    lock = (REPO_ROOT / "uv.lock").read_text(encoding="utf-8")
    (tmp_path / "uv.lock").write_text(f"{lock}{added}", encoding="utf-8")
    _, line, _ = _just_dump(REPO_ROOT / "justfile")["recipes"]["policy"]["body"]
    shell = [_tool("bash"), "-euo", "pipefail", "-c"]
    # A mise shim finds no version in a folder without mise.toml.
    folders = [str(Path(_tool(name)).parent) for name in ("opa", "syft")]
    env = {**os.environ, "PATH": os.pathsep.join([*folders, os.environ["PATH"]])}
    res = subprocess.run(
        [*shell, *line], cwd=tmp_path, env=env, text=True, capture_output=True, check=False
    )
    assert res.returncode == bool(reason), res.stdout + res.stderr
    assert reason is None or reason in res.stderr


def _just_dump(justfile: Path) -> dict[str, Any]:
    command = [_real_just(), "--justfile", str(justfile), "--dump", "--dump-format", "json"]
    return json.loads(subprocess.check_output(command, env=_clean_just_env()))


# The Bash programs that are left in the workflows and the justfile. Each is due to move to an
# upstream feature or to tests/ (ADR-0007), so this list may only get shorter.
PROGRAMS_LEFT = [
    (".github/workflows/ci.yml", "Start the observability stack & send a trace through it"),
    ("justfile", "doctor"),
    ("justfile", "gateway-validate"),
    ("justfile", "gateway-validate-keys"),
    ("justfile", "gateway-validate-runtime"),
    ("justfile", "sync-codex-profiles"),
]
# `ast-grep` has one kind for `for` and `select`, and one for `while` and `until`. `ERROR` is text
# that it can't read, although Bash can, such as a `for` loop in braces.
PROGRAM_KINDS = (
    "ERROR",
    "for_statement",
    "c_style_for_statement",
    "while_statement",
    "if_statement",
    "case_statement",
    "ternary_expression",
    "function_definition",
    "heredoc_redirect",
)
# Behind `time` or `!`, it reads a program as plain commands, so these words are taken out first,
# and with `time` its options `-p` and `--`.
PROGRAM_PREFIXES = re.compile(r"(?<![^\s;&|(){`])(time([\s\\]+-p)?([\s\\]+--)?|!)\\?(?=[\s(])")


def _is_program(command: str) -> bool:
    """Return whether a command has a loop, a branch, a function, a coprocess, or a here-document.

    Text that is no Bash counts too, such as a loop in Python.

    GitHub fills in `${{ ... }}` before Bash starts. A program could hide there, so it counts too.
    This must never hand the command to a shell: some of the recipes send paid requests.
    """
    if "${{" in command:
        return True
    command = PROGRAM_PREFIXES.sub("", command)
    # `ast-grep` takes `coproc` for a command, and a program behind it for its arguments.
    coprocess = {"kind": "command_name", "regex": "^coproc$"}
    rule = {"any": [coprocess, *({"kind": kind} for kind in PROGRAM_KINDS)]}
    options = {"id": "program", "language": "bash", "severity": "error", "rule": rule}
    scan = [_tool("ast-grep"), "scan", "--inline-rules", json.dumps(options), "--stdin"]
    res = subprocess.run(scan, input=command, text=True, capture_output=True, check=False)
    assert res.returncode in (0, 1), res.stderr
    return res.returncode == 1


def _workflow_programs(rel: str, text: str) -> list[tuple[str, str]]:
    """Return the steps of a workflow or an action that are programs, or that Bash doesn't run."""
    doc = _loads_yaml_strict(text, rel)
    assert isinstance(doc, dict), rel
    found = []

    def walk(steps: list[dict[str, Any]], defaults: list[dict[str, Any]]) -> None:
        for step in steps:
            shell = next(
                (scope["shell"] for scope in (step, *defaults) if "shell" in scope), "bash"
            )
            # PyYAML reads `run: true` as a Boolean.
            if "run" in step and (shell != "bash" or _is_program(str(step["run"]))):
                found.append((rel, str(step.get("name"))))
            walk(step.get("parallel", []), defaults)

    for job in (*doc.get("jobs", {}).values(), doc.get("runs", {})):
        scopes = [scope.get("defaults", {}).get("run", {}) for scope in (job, doc)]
        walk(job.get("steps", []), scopes)
    return found


def _recipe_programs(justfile: Path) -> list[tuple[str, str]]:
    """Return the recipes of a justfile that are programs."""
    dump = _just_dump(justfile)
    recipes = dump["recipes"].values()
    values = [
        *(assignment["value"] for assignment in dump["assignments"].values()),
        *(param["default"] or "" for recipe in recipes for param in recipe["parameters"]),
        *(arg for recipe in recipes for dep in recipe["dependencies"] for arg in dep["arguments"]),
        *(part for recipe in recipes for line in recipe["body"] for part in line),
    ]
    # An `if`, backticks, and `{{ ... }}` are lists here. A program could hide in them.
    plain = all(isinstance(value, str) for value in values)
    # It could also hide in an attribute, in another file, or in a recipe for another system. The
    # JSON leaves out those recipes and a file that is missing here, but the text names them.
    text = subprocess.check_output(
        [_real_just(), "--justfile", str(justfile), "--dump"], env=_clean_just_env(), text=True
    )
    others = set(re.findall(r"^(?:\[|(?:import|mod)\??\s).*", text, re.MULTILINE))
    plain = plain and others <= {"[positional-arguments]"}
    assert plain, "Write plain commands, without expressions, attributes, modules, or imports"
    found = []
    for name, recipe in dump["recipes"].items():
        # `just` takes `@` and `-` off a line, adds the next one to it if it ends with a backslash,
        # and runs each in a Bash of its own.
        body = re.sub(r"\\\n[ \t]*", "", "\n".join("".join(line) for line in recipe["body"]))
        if recipe["shebang"] or any(_is_program(line.lstrip("@-")) for line in body.split("\n")):
            found.append(("justfile", name))
    return found


def test_there_is_only_one_justfile() -> None:
    """In any folder, `just` runs the nearest file with this name, in any letter case."""
    name = re.compile(r"(.*/)?\.?justfile|.*\.just", re.IGNORECASE)
    assert list(filter(name.fullmatch, _git_tracked_files())) == ["justfile"]


def test_no_workflow_or_recipe_is_a_program_but_the_known_ones() -> None:
    found = _recipe_programs(REPO_ROOT / "justfile")
    for rel in _git_tracked_files():
        # The manifest of an action can be in any folder.
        if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml|(.*/)?action\.ya?ml", rel):
            found += _workflow_programs(rel, (REPO_ROOT / rel).read_text(encoding="utf-8"))
    assert sorted(found) == PROGRAMS_LEFT
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0007-*.md")).read_text(encoding="utf-8")
    sentence = re.search(r"\*\*Bash programs that are left:\*\* (.+?)\. ", adr)
    assert sentence, "ADR-0007 must list the programs that are left"
    names = {"ci.yml", *(name for _, name in PROGRAMS_LEFT)}
    assert set(re.findall(r"`([^`]+)`", sentence[1])) == names


@pytest.mark.parametrize(
    "command",
    [
        "for x in 1 2; do echo; done",
        "for ((i = 0; i < 3; i++)); do echo; done",
        "select x in 1 2; do echo; done",
        "while true; do echo; done",
        "until true; do echo; done",
        "if true; then echo; fi",
        "case x in x) echo ;; esac",
        "fail() { exit 1; }",
        "function fail { exit 1; }",
        'X="$(for x in 1 2; do echo; done)"',
        "echo x | while read -r x; do echo; done",
        "time for x in 1 2; do echo; done",
        "! while false; do echo; done",
        "! if true; then echo; fi",
        "time for x in 1 2; { echo; }",
        "! time -p for ((i = 0; i < 3; i++)); { echo; }",
        "! { while false; do echo; done; }",
        "! until true; do echo; done",
        "time select x in 1 2; do echo; done",
        "time ! for x in 1 2; do echo; done",
        "time -p while true; do echo; done",
        "! while(false); do echo; done",
        "time while\n  read -r x\ndo\n  echo\ndone",
        "true && ! if\n  true\nthen\n  echo\nfi",
        "time \\\n  until true; do echo; done",
        "time\\\n  for x in 1 2; do echo; done",
        "(time for x in 1 2; do echo; done)",
        "time (( 1 ? 2 : 3 ))",
        "! f() { echo; }",
        "coproc while read -r x; do echo; done",
        "time coproc P { for x in 1 2; do echo; done; }",
        "! coproc\\\n  if true; then echo; fi",
        "time -- for x in 1 2; do echo; done",
        "time \\\n  -p \\\n  -- for x in 1 2; do echo; done",
        "!((1 ? 2 : 3))",
        "time(for x in 1 2; do echo; done)",
        "time -p case x in x) echo ;; esac",
        "! case x in\nesac",
        "time function f { echo; }",
        "X=$((Y > 1 ? Y - 1 : 1))",
        "python3 - <<'PY'\nprint(1)\nPY",
    ],
)
def test_bash_statements_make_a_program(command: str) -> None:
    assert _is_program(command)
    assert _is_program(f"set -euo pipefail\n{command}\necho")


@pytest.mark.parametrize(
    "command",
    [
        "echo \"for you, if true\" | jq -e 'if . then 1 else 2 end'",
        "test -f x && echo while || echo case && echo coproc",
        "time just test && ! grep -q done x && echo fi",
        "time { echo for a; echo if; } && ! ( echo while; echo case )",
        "[[ ! -f x ]] && find . ! -name y -print0 | xargs -0 -- git diff --quiet --",
        '[[ "$x" == -p || "$x" == -- ]] && mkdir -p x',
        'psql <<<"$SQL" | grep -q t',
        "uv run --no-sync \\\n  pytest -q # if it runs at all",
    ],
)
def test_upstream_commands_are_no_program(command: str) -> None:
    assert not _is_program(command)


@pytest.mark.parametrize(
    "command",
    [
        "foreach ($x in 1..3) { echo $x }",
        "for x in range(3):\n    print(x)",
        "echo 'an open quote\nfor x in 1 2; do echo; done",
        "echo ${{ matrix.command }}",
        "echo '${{ matrix.command }}'",
        "echo ${{\n  github.sha\n}}",
    ],
)
def test_a_command_that_is_no_bash_counts_as_a_program(command: str) -> None:
    assert _is_program(command)


def test_a_program_is_found_however_its_step_is_written() -> None:
    loop = {"name": "a loop", "run": "for x in 1 2; do\n  echo\ndone\n"}
    for style in (None, "'", '"', "|", ">"):
        text = yaml.safe_dump({"jobs": {"x": {"steps": [loop]}}}, default_style=style)
        assert _workflow_programs("ci.yml", text) == [("ci.yml", "a loop")], text
    aliased = "jobs: {x: {steps: [{run: &x while true; do echo; done}, {run: *x}]}}"
    assert _workflow_programs("ci.yml", aliased) == [("ci.yml", "None")] * 2
    group = {"parallel": [{"run": "echo"}, {"parallel": [loop]}]}
    grouped = yaml.safe_dump({"jobs": {"x": {"steps": [group, loop]}}})
    assert _workflow_programs("ci.yml", grouped) == [("ci.yml", "a loop")] * 2
    action = yaml.safe_dump({"runs": {"using": "composite", "steps": [loop]}})
    assert _workflow_programs("action.yml", action) == [("action.yml", "a loop")]


def test_a_step_in_another_shell_counts_as_a_program() -> None:
    step, python = {"name": "x", "run": "print(1)"}, {"defaults": {"run": {"shell": "python"}}}
    for workflow in (
        {"jobs": {"x": {"steps": [{**step, "shell": "python"}]}}},
        {"jobs": {"x": {**python, "steps": [step]}}},
        {**python, "jobs": {"x": {"steps": [step]}}},
    ):
        assert _workflow_programs("ci.yml", yaml.safe_dump(workflow)) == [("ci.yml", "x")]
    # GitHub takes the shell of the step, then that of the job, then that of the workflow.
    bash = {"defaults": {"run": {"shell": "bash"}}}
    for job in (
        {"steps": [{"run": "echo", "shell": "bash"}]},
        {**bash, "steps": [{"run": "echo"}]},
    ):
        assert _workflow_programs("ci.yml", yaml.safe_dump({**python, "jobs": {"x": job}})) == []
    # `run` and `shell` are only special in a step.
    inputs = {"workflow_dispatch": {"inputs": {"shell": {"type": "string"}, "run": {}}}}
    fine = {"on": inputs, "jobs": {"x": {"steps": [{"run": "echo"}, {"run": True}]}}}
    assert _workflow_programs("ci.yml", yaml.safe_dump(fine)) == []


def test_a_program_is_found_in_every_kind_of_recipe(tmp_path: Path) -> None:
    justfile = tmp_path / "justfile"
    justfile.write_text(
        textwrap.dedent(
            """
            set shell := ["bash", "-euo", "pipefail", "-c"]

            quiet:
                @for x in 1 2; do echo; done

            ignored:
                -if true; then echo; fi

            both:
                -@while true; do echo; done

            continued:
                if true; then \\
                  echo; \\
                fi

            arguments x="1":
                for y in "$@"; do echo; done

            quotes:
                -echo "version:
                -for x in 1 2; do echo; done
                -echo done"

            shebang:
                #!/usr/bin/env python3
                print(1)

            upstream x="1": (arguments "2")
                @echo "for you" "$1" | jq 'if . then 1 else 2 end'
                -uv run \\
                  pytest -q # a comment \\
                  for x in 1 2; do echo; done
            """
        ),
        encoding="utf-8",
    )
    programs = ["arguments", "both", "continued", "ignored", "quiet", "quotes", "shebang"]
    assert sorted(_recipe_programs(justfile)) == [("justfile", name) for name in programs]


@pytest.mark.parametrize(
    "text",
    [
        "x := `date`\n\na:\n    echo\n",
        'x := if os() == "linux" { "a" } else { "b" }\n\na:\n    echo\n',
        "a x=`date`:\n    echo\n",
        "a:\n    echo {{`if true; then echo; fi`}}\n",
        'a:\n    echo {{ shell("date") }}\n',
        'a:\n    ruff check {{ if os() == "linux" { "--fix" } else { "" } }}\n',
        'x := "for y in 1 2; do echo; done"\n\na:\n    {{ x }}\n',
        'a x:\n    echo\n\nb: (a if os() == "linux" { "1" } else { "2" })\n    echo\n',
        "mod b\n\na:\n    echo\n",
        "mod? missing\n\na:\n    echo\n",
        "import 'b.just'\n\na:\n    echo\n",
        "import? 'missing.just'\n\na:\n    echo\n",
        "[script]\na:\n    echo\n",
        "[env('X', `for y in 1 2; do echo; done`)]\na:\n    echo\n",
        "a:\n    echo\n\n[windows]\nb:\n    for x in 1 2; do echo; done\n",
    ],
)
def test_a_justfile_that_is_more_than_plain_text_is_refused(tmp_path: Path, text: str) -> None:
    (tmp_path / "b.just").write_text(
        "[windows]\nc:\n    while true; do echo; done\n", encoding="utf-8"
    )
    justfile = tmp_path / "justfile"
    justfile.write_text(f'set shell := ["bash", "-c"]\n\n{text}', encoding="utf-8")
    with pytest.raises(AssertionError, match="Write plain commands"):
        _recipe_programs(justfile)


def test_adr0008_live_eval_is_only_the_recipe() -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0008-*.md")).read_text(encoding="utf-8")
    assert "run `just eval-inspect`" in adr
    # EVAL_INSPECT_COMMAND pins the recipe. Nothing would test a second copy of the command.
    assert not re.search(r"\binspect eval\b|\bfnox\b[^`\n]* exec\b", adr)


def test_review_codex_recipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetch = "git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main"
    review = "codex review --no-read-memories --base refs/remotes/origin/main"
    dry_run = subprocess.run(
        [_real_just(), "--dry-run", "review-codex"],
        cwd=REPO_ROOT,
        env=_clean_just_env(),
        text=True,
        capture_output=True,
        check=True,
    )
    assert (dry_run.stdout, dry_run.stderr.splitlines()) == ("", [fetch, review])

    # Bash would run these before the stubs, so they prove that the runner drops them.
    profile = tmp_path / "profile"
    profile.write_text('git() { echo "leaked" >>"$STUB_LOG"; }\n', encoding="utf-8")
    monkeypatch.setenv("BASH_ENV", str(profile))
    monkeypatch.setenv("BASH_FUNC_codex%%", '() { echo "leaked" >>"$STUB_LOG"; }')
    bash = shutil.which("bash")
    assert bash is not None, "bash must be installed"
    # A `:` would split the folder in PATH, and `tmp_path` may have one.
    stub_dir = Path(tempfile.mkdtemp(dir=_stub_parent()))
    try:
        # With no other folder in PATH, neither the host's codex nor its git can start.
        (stub_dir / "bash").symlink_to(bash)
        log = stub_dir / "log"
        record = 'echo "${0##*/} $*" >>"$STUB_LOG"'
        stubs = {"git": f'{record}\nexit "$FETCH_STATUS"', "codex": record}
        for status, calls in (("0", [fetch, review]), ("1", [fetch])):
            env = {"STUB_LOG": str(log), "FETCH_STATUS": status}
            res = _run_just_with_stubs("review-codex", stub_dir, stubs, env, host_path=False)
            assert res.returncode == int(status), res.stderr
            assert log.read_text(encoding="utf-8").splitlines() == calls
            log.unlink()
    finally:
        shutil.rmtree(stub_dir)


# The upstreams of `just advisory-check`, in the order of its lines. ADR-0007 gives the reasons.
ADVISORY_REPOS = (
    "pydantic/httpx2",
    "pydantic/pydantic-ai",
    "agentgateway/agentgateway",
    "UKGovernmentBEIS/inspect_ai",
    "urllib3/urllib3",
    "jdx/mise",
)
# The whole line for one upstream. `jq` starts only after `gh` has fetched every page.
ADVISORY_COMMAND = """\
raw="$(gh api --hostname github.com --paginate --slurp \
'repos/OWNER/REPO/security-advisories?per_page=100')" \
&& printf '%s' "$raw" \
| jq '((add // []) \
| map({repo:"OWNER/REPO", ghsa_id, severity, state, published_at, summary}) \
| sort_by(.published_at) | reverse) as $all \
| {repo:"OWNER/REPO", total: ($all | length), latest: $all[0:5]}'"""


def test_advisory_check_queries_six_upstreams_outside_just_check() -> None:
    dump = subprocess.check_output(
        [_real_just(), "--dump", "--dump-format", "json"], cwd=REPO_ROOT, env=_clean_just_env()
    )
    dumped = json.loads(dump)
    recipes = dumped["recipes"]
    aliases = dumped["aliases"]
    assert recipes["advisory-check"]["dependencies"] == []
    # Whole lines, so a missing, extra, or repeated upstream fails, and so does another command.
    assert recipes["advisory-check"]["body"] == [
        [ADVISORY_COMMAND.replace("OWNER/REPO", repo)] for repo in ADVISORY_REPOS
    ]

    def reached_from(name: str) -> set[str]:
        """Return the recipe and all it depends on. `just` refuses circular dependencies."""
        dependencies = [dependency["recipe"] for dependency in recipes[name]["dependencies"]]
        return {name}.union(*map(reached_from, dependencies))

    advisory_aliases = sorted(
        name for name, alias in aliases.items() if alias["target"] == "advisory-check"
    )
    assert advisory_aliases == []
    gates = reached_from("check")
    assert {"lint", "policy", "security", "docs", "test"} <= gates
    assert "advisory-check" not in gates
    # Screen direct deps, aliases targeting advisory-check (`advisory_aliases`), and non-comment
    # body lines. This is a text match, not a full Bash parse.
    advisory = re.compile(r"advisory-check|security-advisories")
    assert [
        name
        for name in gates
        for line in recipes[name]["body"]
        if not (line and isinstance(line[0], str) and line[0].lstrip().startswith("#"))
        and advisory.search(json.dumps(line))
    ] == []


@pytest.mark.parametrize("fetched", [0, 1, len(ADVISORY_REPOS)])
def test_advisory_check_summarizes_only_completely_fetched_lists(
    tmp_path: Path, fetched: int
) -> None:
    def advisory(day: int) -> dict[str, str]:
        return {
            "ghsa_id": f"GHSA-{day}",
            "severity": "high",
            "state": "published",
            "published_at": f"2026-12-0{day}T00:00:00Z",
            "summary": f"Advisory {day}",
        }

    log, pages = tmp_path / "calls", tmp_path / "pages"
    lists = [[advisory(day) for day in page] for page in ((3, 6, 1), (5, 2, 4))]
    pages.write_text(json.dumps(lists), encoding="utf-8")
    # Every call prints the same two valid pages, but only the first `fetched` calls succeed.
    stub = (
        'echo "$*" >>"$STUB_LOG"\ncat "$STUB_PAGES"\n'
        '[ $(wc -l <"$STUB_LOG") -le "$STUB_FETCHED" ] || exit 4'
    )
    env = {"STUB_LOG": str(log), "STUB_PAGES": str(pages), "STUB_FETCHED": str(fetched)}
    res = _run_just_with_stubs("advisory-check", tmp_path, {"gh": stub}, env)
    assert res.returncode == (0 if fetched == len(ADVISORY_REPOS) else 4), res.stderr
    query = "api --hostname github.com --paginate --slurp repos/{}/security-advisories?per_page=100"
    assert log.read_text(encoding="utf-8").splitlines() == [
        query.format(repo) for repo in ADVISORY_REPOS[: fetched + 1]
    ]
    # The output has one summary for each complete list, and nothing of the list that failed.
    summaries = [
        {
            "repo": repo,
            "total": 6,
            "latest": [{"repo": repo, **advisory(day)} for day in (6, 5, 4, 3, 2)],
        }
        for repo in ADVISORY_REPOS[:fetched]
    ]
    assert res.stdout == "".join(f"{json.dumps(summary, indent=2)}\n" for summary in summaries)


def test_freeze_lift_command_jq_filter() -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0010-*.md")).read_text(encoding="utf-8")
    assert "Its output counts only if it exits with `0`" in adr
    blocks = re.findall(r"^( *)```bash\n(.*?)^\1```$", adr, re.MULTILINE | re.DOTALL)
    assert len(blocks) == 1, "ADR-0010 must document exactly one command"
    # The whole block has this one form. Nothing follows `gh`, so its exit status is the result.
    match = re.fullmatch(
        r"gh api graphql --hostname github\.com --paginate -f query='([^']*)' --jq '([^']*)'\n",
        textwrap.dedent(blocks[0][1]),
    )
    assert match is not None, "The documented freeze-lift command has another form"
    query, jq_filter = match.groups()
    # `split` also takes whitespace that GraphQL refuses, such as U+00A0.
    assert re.search(r"[^\S \t\r\n]", query) is None, "Whitespace that GraphQL does not allow"
    # Keep the exact GraphQL field selection pinned so omitted or renamed fields
    # cannot silently alter the query.
    assert " ".join(query.split()) == (
        "query($endCursor: String) { "
        'repository(owner: "seathatflowsinourveins", name: "noesis") { pullRequest(number: 622) { '
        "timelineItems(first: 100, after: $endCursor, "
        "itemTypes: [ISSUE_COMMENT, PULL_REQUEST_REVIEW]) { "
        "nodes { __typename "
        "... on IssueComment { author { login } body createdAt includesCreatedEdit "
        "isMinimized lastEditedAt url } "
        "... on PullRequestReview { author { login } body includesCreatedEdit "
        "isMinimized lastEditedAt state submittedAt url } } "
        "pageInfo { endCursor hasNextPage } } } } }"
    )

    line = CANONICAL_FREEZE_LIFT_FIRST_LINE
    lift: dict[str, object] = {
        "__typename": "IssueComment",
        "author": {"login": "seathatflowsinourveins"},
        "body": line,
        "createdAt": f"{CANONICAL_FREEZE_LIFT_NOT_BEFORE}T00:00:00Z",
        "includesCreatedEdit": False,
        "isMinimized": False,
        "lastEditedAt": None,
    }
    missing = object()  # Leaves the field out of the comment.
    review_ts = f"{CANONICAL_FREEZE_LIFT_NOT_BEFORE}T00:00:00Z"
    # Accepted comments stand between rejected ones, so no filter by position finds the same ones.
    cases: list[tuple[bool, dict[str, object] | None]] = [
        (False, None),
        (False, {"author": {"login": "octocat"}}),
        (False, {"createdAt": "2026-12-23T23:59:59Z"}),
        (True, {}),
        (False, {"createdAt": CANONICAL_FREEZE_UNTIL_UTC}),
        (True, {"body": f"{line}\r\nThe paper switch is done."}),
        (False, {"lastEditedAt": "2026-12-24T01:00:00Z"}),
        (False, {"lastEditedAt": missing}),
        (False, {"includesCreatedEdit": True}),
        (False, {"isMinimized": True}),
        (True, {"body": f"{line}\n\nDone.", "createdAt": "2027-01-04T09:30:00Z"}),
        (False, {"author": None}),
        (False, {"body": ""}),
        (False, {"body": "The paper switch is done."}),
        (False, {"body": f"Not yet.\n{line}"}),
        (False, {"body": f"{line} \r\nDone."}),
        (True, {"createdAt": "2026-12-24T23:59:59Z"}),
        (False, {"body": f"> {line}"}),
        (False, {"body": f"{line}0"}),
        (False, {"body": line.lower()}),
        (
            True,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
            },
        ),
        (
            True,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
                "body": f"{line}\n",
            },
        ),
        # Cross-midnight: drafted Dec 23, submitted Dec 24 -> accepted, prints submittedAt.
        (
            True,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": "2026-12-23T23:59:59Z",
                "submittedAt": "2026-12-24T00:00:00Z",
            },
        ),
        # Cross-midnight: submitted Dec 23 even with Dec 24 createdAt -> refused.
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": "2026-12-24T01:00:00Z",
                "submittedAt": "2026-12-23T23:59:59Z",
            },
        ),
        (
            False,
            {"__typename": "PullRequestReview", "state": "COMMENTED", "submittedAt": missing},
        ),
        (
            False,
            {"__typename": "PullRequestReview", "state": "COMMENTED", "submittedAt": None},
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "PENDING",
                "createdAt": missing,
                "submittedAt": review_ts,
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "DISMISSED",
                "createdAt": missing,
                "submittedAt": review_ts,
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "APPROVED",
                "createdAt": missing,
                "submittedAt": review_ts,
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "CHANGES_REQUESTED",
                "createdAt": missing,
                "submittedAt": review_ts,
            },
        ),
        (
            False,
            {"__typename": "PullRequestReview", "createdAt": missing, "submittedAt": review_ts},
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
                "lastEditedAt": "2026-12-25T16:25:00Z",
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
                "lastEditedAt": missing,
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
                "includesCreatedEdit": True,
            },
        ),
        (
            False,
            {
                "__typename": "PullRequestReview",
                "state": "COMMENTED",
                "createdAt": missing,
                "submittedAt": review_ts,
                "isMinimized": True,
            },
        ),
        (False, {"__typename": "CrossReferencedEvent"}),
        (False, {"createdAt": None}),
        (False, {"body": None}),
    ]
    nodes: list[dict[str, object] | None] = [
        None
        if change is None
        else {key: value for key, value in {**lift, **change}.items() if value is not missing}
        | {"url": f"comment-{i}"}
        for i, (_, change) in enumerate(cases)
    ]
    jq = shutil.which("jq")
    assert jq is not None, "jq CLI must be installed"
    res = subprocess.run(
        [jq, "-r", jq_filter],
        cwd=REPO_ROOT,
        input=json.dumps(
            {"data": {"repository": {"pullRequest": {"timelineItems": {"nodes": nodes}}}}}
        ),
        text=True,
        capture_output=True,
        check=False,
    )
    assert (res.returncode, res.stderr) == (0, "")
    assert res.stdout.splitlines() == [
        f"{
            node['submittedAt']
            if node.get('__typename') == 'PullRequestReview'
            else node['createdAt']
        } {node['url']}"
        for node, (accepted, _) in zip(nodes, cases, strict=True)
        if accepted and node is not None
    ]


def _assert_dependency_floor(pyproject: dict[str, Any], group: str, name: str, want: str) -> None:
    """Require a package directly in its group, and the same floor in every declaration of it."""

    def declared(deps: list[Any]) -> list[Requirement]:
        # A dependency group can also hold `{include-group = "..."}` tables (PEP 735).
        reqs = [Requirement(item) for item in deps if isinstance(item, str)]
        return [req for req in reqs if canonicalize_name(req.name) == canonicalize_name(name)]

    project, groups = pyproject.get("project", {}), pyproject.get("dependency-groups", {})
    # CI installs the dependency groups, so a declaration anywhere else doesn't replace this one.
    assert declared(groups.get(group, [])), f"dependency-groups.{group} does not declare {name}"
    floors = [
        [spec.version for spec in req.specifier if spec.operator == ">="]
        for deps in (
            project.get("dependencies", []),
            *project.get("optional-dependencies", {}).values(),
            pyproject.get("build-system", {}).get("requires", []),
            *groups.values(),
        )
        for req in declared(deps)
    ]
    assert all(floor == [want] for floor in floors), (
        f"pyproject.toml floor drift: {name} {floors} != {want!r}"
    )


@pytest.mark.parametrize(
    "duplicate",
    [
        {"dependency-groups": {"agents": ["alembic>=1.20.0"], "evals": ["alembic>=1.20.1"]}},
        {
            "project": {"dependencies": ["Alembic>=1.20.0"]},
            "dependency-groups": {"evals": ["alembic>=1.20.1"]},
        },
        {
            "project": {"optional-dependencies": {"db": ["alembic"]}},
            "dependency-groups": {"evals": ["alembic>=1.20.1"]},
        },
        {
            "build-system": {"requires": ["setuptools", "Alembic>=1.20.0"]},
            "dependency-groups": {"evals": ["alembic>=1.20.1"]},
        },
    ],
)
def test_dependency_floor_rejects_a_drifted_duplicate(duplicate: dict[str, Any]) -> None:
    only_evals = {"dependency-groups": {"evals": ["alembic>=1.20.1"]}}
    _assert_dependency_floor(only_evals, "evals", "alembic", "1.20.1")
    with_include = {"dependency-groups": {"evals": [{"include-group": "dev"}, "alembic>=1.20.1"]}}
    _assert_dependency_floor(with_include, "evals", "alembic", "1.20.1")
    with pytest.raises(AssertionError, match="floor drift: alembic"):
        _assert_dependency_floor(duplicate, "evals", "alembic", "1.20.1")


def test_dependency_floor_requires_the_named_group() -> None:
    sdk = ["opentelemetry-sdk>=1.46.2"]
    _assert_dependency_floor(
        {"dependency-groups": {"agents": sdk}}, "agents", "opentelemetry_sdk", "1.46.2"
    )
    for moved in (
        {
            "project": {"optional-dependencies": {"agents": sdk}},
            "dependency-groups": {"agents": []},
        },
        {"dependency-groups": {"agents": [{"include-group": "dev"}], "dev": sdk}},
    ):
        with pytest.raises(AssertionError, match="agents does not declare opentelemetry_sdk"):
            _assert_dependency_floor(moved, "agents", "opentelemetry_sdk", "1.46.2")


def test_pyproject_floors_match_manifest_pins() -> None:
    layers = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
        "layers"
    ]
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    for group, layer, names in (
        ("dev", "L7", ("ruff", "ty")),
        ("dev", "L8", ("pytest", "pytest_xdist", "hypothesis")),
        ("dev", "L9", ("zensical",)),
        ("agents", "L3_L4", ("pydantic_ai_slim", "dbos")),
        ("agents", "L5", ("mcp",)),
        ("agents", "L9", ("opentelemetry_api", "opentelemetry_sdk")),
        ("evals", "L8", ("inspect_ai", "openai")),
        ("evals", "L9", ("mlflow_skinny", "alembic", "sqlalchemy")),
    ):
        for pin in names:
            _assert_dependency_floor(pyproject, group, pin, layers[layer]["pins"][pin])


def test_hypothesis_requirement_excludes_the_regressed_releases() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    [requirement] = [
        Requirement(item)
        for item in pyproject["dependency-groups"]["dev"]
        if Requirement(item).name == "hypothesis"
    ]
    # The regression came with 6.179.0, and its changelog names 6.182.2 as the fix (ADR-0008).
    tags = [f"6.179.{patch}" for patch in range(6)]
    tags += ["6.180.0", "6.181.0", "6.182.0", "6.182.1"]
    assert [tag for tag in tags if requirement.specifier.contains(tag)] == []
    for release in ("6.178.0", "6.182.2", "6.183.0"):
        assert requirement.specifier.contains(release), release


def test_soul_base_locks_scripts_upstream_use_and_freeze_gates() -> None:
    soul = (REPO_ROOT / "configs" / "fleet" / "SOUL_BASE.md").read_text(encoding="utf-8")
    bullets = dict(re.findall(r"^- \*\*(.+?):\*\* (.+)$", soul, re.MULTILINE))
    invention = bullets["Zero Self-Invention"]
    for phrase in (
        "outside `tests/`, zero custom script files",
        *(f"`{extension}`" for extension in BANNED_SCRIPT_EXTENSIONS),
        "`#!` shebang files",
        "`100755` executables",
        "Install, integrate, and reference SOTA upstream frameworks directly "
        "(never reimplement or wrap them)",
    ):
        assert phrase in invention, f"Missing {phrase!r} in Zero Self-Invention"
    gates = bullets["Primary-Source Evidence & Autonomous Execution"]
    freeze = (
        "active freeze gates (such as the `seathatflowsinourveins/noesis#622` freeze-lift comment)"
    )
    assert freeze in gates.partition("pause only for irreducible gates")[2]


def test_prek_config_declares_all_non_test_script_hooks() -> None:
    cfg = _load_yaml_mapping(".pre-commit-config.yaml")
    assert set(cfg) == {"repos"}, "A top-level files or exclude key would narrow every hook"
    assert [repo["repo"] for repo in cfg["repos"]] == ["local", "builtin"]
    assert [h["id"] for h in cfg["repos"][0]["hooks"]] == [
        "ruff-format",
        "ruff-check",
        "ty-check",
        "ast-grep",
        "ast-grep-test",
        "opa-test",
        "actionlint",
        "zizmor",
        "gitleaks",
        "ban-non-test-scripts",
        "ban-non-test-executables",
        "ban-tracked-symlinks",
    ]
    local_hooks = {h["id"]: h for h in cfg["repos"][0]["hooks"]}
    assert local_hooks["ban-non-test-scripts"] == {
        "id": "ban-non-test-scripts",
        "name": "ban non-test scripts outside tests/",
        "entry": (
            "Non-test scripts are forbidden outside tests/ (use native upstream configs/CLIs)."
        ),
        "language": "fail",
        "files": r"(?i)\.(py|sh|bash|zsh|js|mjs|cjs|ts|mts|cts|rb|pl)$",
        "types": [],
        "exclude": "^tests/",
    }
    assert local_hooks["ban-non-test-executables"] == {
        "id": "ban-non-test-executables",
        "name": "ban non-test executables outside tests/",
        "entry": (
            "Executable files are forbidden outside tests/ (use native upstream configs/CLIs)."
        ),
        "language": "fail",
        "types": ["executable"],
        "exclude": "^tests/",
    }
    assert local_hooks["ban-tracked-symlinks"] == {
        "id": "ban-tracked-symlinks",
        "name": "ban tracked symlinks",
        "entry": "Tracked symlinks are forbidden everywhere, including tests/.",
        "language": "fail",
        "types": ["symlink"],
    }
    assert cfg["repos"][1] == {
        "repo": "builtin",
        "hooks": [{"id": "check-shebang-scripts-are-executable", "exclude": "^tests/"}],
    }


def test_prek_enforces_all_non_test_script_hooks_live(tmp_path: Path) -> None:
    prek = shutil.which("prek")
    assert prek is not None, "prek CLI is required"
    git_env = _clean_git_env()

    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / ".pre-commit-config.yaml", repo / ".pre-commit-config.yaml")
    (repo / "UPPER.PY").write_text("x\n", encoding="utf-8")
    (repo / "mod.mts").write_text("x\n", encoding="utf-8")
    (repo / "mod.cts").write_text("x\n", encoding="utf-8")
    (repo / "exec-bin").write_text("x\n", encoding="utf-8")
    (repo / "exec-bin").chmod(0o755)
    (repo / "shebang-noexec").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (repo / "clean.txt").write_text("x\n#!/bin/sh\n", encoding="utf-8")
    (repo / "sym.py").symlink_to("clean.txt")
    (repo / "tests" / "allowed").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "tests" / "allowed").chmod(0o755)
    (repo / "tests" / "t.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "tests" / "sym").symlink_to("allowed")
    subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True)
    # prek reads staged files, so this needs no commit and no Git identity.
    subprocess.run(["git", "add", "."], cwd=repo, env=git_env, check=True)
    # Run with cwd=REPO_ROOT and --cd so a mise shim resolves the repo's pinned prek.
    res = subprocess.run(
        [prek, "--cd", str(repo), "run", "--all-files", "ban-non-test-scripts"],
        cwd=REPO_ROOT,
        env=git_env,
        text=True,
        capture_output=True,
        check=False,
    )
    out = res.stdout + res.stderr
    assert res.returncode == 1 and "UPPER.PY" in out and "sym.py" in out, out
    assert "mod.mts" in out and "mod.cts" in out, out
    assert "clean.txt" not in out and "tests/allowed" not in out and "tests/t.sh" not in out
    for hook_id, expected_file in (
        ("ban-non-test-executables", "exec-bin"),
        ("check-shebang-scripts-are-executable", "shebang-noexec"),
        ("ban-tracked-symlinks", "sym.py"),
        ("ban-tracked-symlinks", "tests/sym"),
    ):
        hook_res = subprocess.run(
            [prek, "--cd", str(repo), "run", "--all-files", hook_id],
            cwd=REPO_ROOT,
            env=git_env,
            text=True,
            capture_output=True,
            check=False,
        )
        hook_out = hook_res.stdout + hook_res.stderr
        assert hook_res.returncode == 1 and expected_file in hook_out, f"{hook_id}: {hook_out}"
        assert (
            "clean.txt" not in hook_out
            and "tests/allowed" not in hook_out
            and "tests/t.sh" not in hook_out
        )
