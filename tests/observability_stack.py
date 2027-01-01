"""Linux CI runs this module explicitly. It needs Docker and the stack's fixed ports."""

import json
import os
import secrets
import subprocess
import time
import tomllib
from pathlib import Path
from typing import Any, Literal

import httpx2
import pytest
from tenacity import (
    RetryCallState,
    Retrying,
    retry_if_exception_type,
    retry_if_result,
    stop_after_attempt,
    wait_fixed,
)

from test_observability_checks import (
    Answer,
    check_dashboard,
    check_error_trace,
    check_panel,
    check_panel_values,
    check_publishers,
    check_smoke_trace,
    check_truncated,
    check_visitor,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs/observability"
COMPOSE = CONFIG / "compose.yaml"
LAYERS = tomllib.loads((ROOT / "UPSTREAM_MANIFEST.toml").read_text())["layers"]
PINS = LAYERS["L9"]["pins"]
POSTGRES = LAYERS["L10_L11"]["pins"]["postgres"]
MLFLOW = "http://127.0.0.1:5001"
GRAFANA = "http://127.0.0.1:3000"
QUERY = GRAFANA + "/api/ds/query"
type Status = int | Literal["<400", "!=200", "any"]


def last_answer(state: RetryCallState) -> Any:
    """Return the last answer, or raise the last error, when the attempts are used up."""
    assert state.outcome is not None
    return state.outcome.result()


def parse(text: str) -> Answer:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        pytest.fail(f"{exc}: {text!r}")
    assert isinstance(value, dict), value
    return value


class Stack:
    trace_time: int

    def __init__(self) -> None:
        self.admin = secrets.token_hex(32)
        self.reader = secrets.token_hex(32)
        self.wrong = secrets.token_hex(32)

    def redact(self, text: str) -> str:
        for password in (self.admin, self.reader, self.wrong):
            text = text.replace(password, "[redacted]")
        return text

    def docker(
        self, *args: str, sql: str | None = None, mismatch: bool = False, first_login: bool = False
    ) -> str:
        env = dict(os.environ, COMPOSE_FILE=str(COMPOSE))
        if args[:2] == ("compose", "up"):
            env["L10_ADMIN_PASSWORD"] = self.admin
            env["L10_READER_PASSWORD"] = self.wrong if mismatch else self.reader
        if first_login:
            env["PGPASSWORD"] = self.admin
        result = subprocess.run(
            ["docker", *args],
            cwd=ROOT,
            env=env,
            input=sql,
            text=True,
            capture_output=True,
            check=False,
        )
        out = self.redact(result.stdout)
        err = self.redact(result.stderr)
        code = result.returncode
        if first_login:
            assert code != 0, (args, code, out, err)
            return out + err
        assert code == 0, (args, code, out, err)
        return out.rstrip("\n")

    def request(
        self,
        url: str,
        body: Answer | None = None,
        *,
        headers: dict[str, str] | None = None,
        retries: int = 0,
        status: Status = "<400",
    ) -> str:
        def send() -> httpx2.Response:
            return httpx2.request(
                "GET" if body is None else "POST",
                url,
                json=body,
                headers=headers,
                trust_env=False,
                timeout=30,
            )

        reply = Retrying(
            stop=stop_after_attempt(retries + 1),
            wait=wait_fixed(1),
            retry=retry_if_exception_type(httpx2.RequestError)
            | retry_if_result(lambda answer: answer.status_code >= 400),
            retry_error_callback=last_answer,
        )(send)
        text = self.redact(reply.text)
        code = reply.status_code
        if status == "<400":
            assert code < 400, (url, code, text)
        elif status == "!=200":
            assert code != 200, (url, code, text)
        elif status != "any":
            assert code == status, (url, code, text)
        return text

    def trace(self, span: Answer, scope: Answer, resource: Answer) -> Answer:
        trace_id = secrets.token_hex(16)
        span.update(traceId=trace_id, spanId=secrets.token_hex(8), kind=1)
        scope["spans"] = [span]
        resource["scopeSpans"] = [scope]
        self.request("http://127.0.0.1:4318/v1/traces", {"resourceSpans": [resource]}, retries=10)
        url = f"{MLFLOW}/api/3.0/mlflow/traces/get?trace_id=tr-{trace_id}"
        return parse(self.request(url, retries=15))

    def query(self, targets: list[Answer], *, status: Status = "<400") -> Answer:
        body = {"from": "now-1h", "to": "now", "queries": targets}
        return parse(self.request(QUERY, body, status=status))

    def psql(self, sql: str) -> str:
        return self.docker(
            "compose",
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "postgres",
            "-d",
            "l10",
            "-v",
            "ON_ERROR_STOP=1",
            "-qAt",
            sql=sql + "\n",
        )


@pytest.fixture(scope="module")
def stack() -> Stack:
    running = Stack()
    running.docker("compose", "up", "--detach", "--wait", "--wait-timeout", "180")
    print(running.docker("compose", "ps"))
    services = running.docker("compose", "ps", "--format", "json")
    check_publishers([parse(line) for line in services.splitlines()])
    running.trace_time = int(time.time())
    return running


def attr(key: str, **value: str | float) -> Answer:
    return {"key": key, "value": value}


def test_trace_cost_and_latency(stack: Stack) -> None:
    now = stack.trace_time
    span = {
        "name": "ci-smoke",
        "startTimeUnixNano": f"{now}000000000",
        "endTimeUnixNano": f"{now}500000000",
        "attributes": [
            attr("agw.ai.usage.cost.total", stringValue="0.0025"),
            attr("agw.ai.time_to_first_token", doubleValue=0.125),
        ],
    }
    check_smoke_trace(stack.trace(span, {}, {}))


def test_error_trace_scrubbing(stack: Stack) -> None:
    now = stack.trace_time
    resource = {
        "resource": {
            "attributes": [
                attr("service.name", stringValue="claude-code"),
                attr("secret.resource.leak", stringValue="SENTINEL_SECRET_RES"),
            ]
        }
    }
    scope = {
        "scope": {
            "name": "ci-scope",
            "attributes": [attr("secret.scope.leak", stringValue="SENTINEL_SECRET_SCOPE")],
        }
    }
    span = {
        "name": "ci-error",
        "traceState": "secret=SENTINEL_SECRET_TRACESTATE",
        "startTimeUnixNano": f"{now}000000000",
        "endTimeUnixNano": f"{now}500000000",
        "status": {"code": 2, "message": "SENTINEL_SECRET_STATUS_ERR"},
        "attributes": [
            attr("gen_ai.prompt", stringValue="SENTINEL_SECRET_PROMPT"),
            attr("gen_ai.request.model", stringValue="gemini-4-hydrogen"),
            attr("gen_ai.usage.reasoning_tokens", intValue="128"),
            attr("agw.ai.usage.cost.total", doubleValue=0.0025),
            attr("http.response.status_code", intValue="200"),
            attr("client.address", stringValue="127.0.0.1"),
        ],
        "events": [
            {
                "timeUnixNano": f"{now}250000000",
                "name": "exception",
                "attributes": [attr("exception.message", stringValue="SENTINEL_SECRET_EVENT")],
            }
        ],
    }
    check_error_trace(stack.trace(span, scope, resource))


def test_mlflow_access_and_file_system(stack: Stack) -> None:
    stack.request(
        MLFLOW + "/api/2.0/mlflow/experiments/get?experiment_id=0",
        headers={"Host": "example.org"},
        status=403,
    )
    stack.docker("compose", "exec", "-T", "mlflow", "sh", "-c", "touch /tmp/ci && ! touch /ci")
    stack.docker(
        "compose",
        "exec",
        "-T",
        "mlflow",
        "python",
        "-c",
        "import mlflow.environment_variables as ev; "
        "value = ev.MLFLOW_ALLOW_MODEL_CODE_EXECUTION.get(); "
        "assert value is False, repr(value)",
    )


def test_running_versions(stack: Stack) -> None:
    assert stack.request(MLFLOW + "/version").rstrip("\n") == PINS["mlflow"]
    collector = stack.docker("compose", "exec", "-T", "otel-collector", "/otelcol", "--version")
    assert collector == f"otelcol version {PINS['otel_collector']}"
    health = parse(stack.request(GRAFANA + "/api/health"))
    assert health.get("database") == "ok" and health.get("version") == PINS["grafana"], health


def sql_target(sql: str) -> Answer:
    return {"refId": "A", "datasource": {"uid": "l10-postgres"}, "rawSql": sql, "format": "table"}


VISITOR = sql_target("SELECT current_user::text")


def test_grafana_visitor_and_dashboard(stack: Stack) -> None:
    login = parse(
        stack.request(GRAFANA + "/login", {"user": "admin", "password": "admin"}, status="any")
    )
    assert login.get("messageId") == "auth.client.notConfigured", login
    check_visitor(stack.query([VISITOR], status="any"), connected=True)

    dashboard = GRAFANA + "/api/dashboards/uid/sota-l10-overview"
    answer = parse(stack.request(dashboard, retries=30, status=200))
    check_dashboard(answer, parse((CONFIG / "grafana/dashboards/l10-overview.json").read_text()))
    answers = []
    for panel in answer["dashboard"]["panels"]:
        targets = panel["targets"]
        result = stack.query(targets, status=200)
        check_panel(result, [target["refId"] for target in targets])
        answers.append(result)
    check_panel_values(answers, POSTGRES)


def test_host_and_service_limits(stack: Stack) -> None:
    stack.request(GRAFANA + "/", headers={"Host": "example.org"}, status=301)
    stack.request(GRAFANA + "/metrics", status=404)
    stack.request(GRAFANA + "/api/health", headers={"Origin": "http://example.org"}, status=403)
    expression = {
        "refId": "A",
        "datasource": {"uid": "__expr__"},
        "type": "math",
        "expression": "1+1",
    }
    stack.request(QUERY, {"from": "now-1h", "to": "now", "queries": [expression]}, status=500)
    check_truncated(stack.query([sql_target("SELECT generate_series(1, 10001)")]), 10_000)
    large = sql_target("SELECT repeat(chr(120), 1000000) FROM generate_series(1, 20)")
    check_truncated(stack.query([large]), 11)
    stack.request(MLFLOW + "/gateway/mlflow/v1/models", status=501)


ROLE_CHECK = """
SELECT r.rolcanlogin AND NOT r.rolinherit AND NOT r.rolsuper AND NOT r.rolcreatedb
AND NOT r.rolcreaterole AND NOT r.rolbypassrls AND NOT r.rolreplication
AND r.rolconnlimit = 10 AND r.rolpassword LIKE 'SCRAM-SHA-256%'
AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid)
AND EXISTS (SELECT FROM pg_authid o WHERE o.rolname = 'l10_owner' AND NOT o.rolcanlogin
AND NOT o.rolsuper AND NOT o.rolcreatedb AND NOT o.rolcreaterole
AND NOT o.rolbypassrls AND NOT o.rolreplication)
AND EXISTS (SELECT FROM pg_namespace n WHERE n.nspname = 'l10'
  AND n.nspowner = 'l10_owner'::regrole)
AND has_database_privilege(r.oid, 'l10', 'CONNECT')
AND NOT has_database_privilege(r.oid, 'l10', 'CREATE')
AND NOT has_database_privilege(r.oid, 'l10', 'TEMP')
AND has_schema_privilege(r.oid, 'l10', 'USAGE')
AND NOT has_schema_privilege(r.oid, 'l10', 'CREATE')
AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
AND NOT has_language_privilege(r.oid, 'plpgsql', 'USAGE')
AND NOT EXISTS (SELECT FROM unnest(ARRAY['lo_creat(integer)', 'lo_create(oid)',
'lo_from_bytea(oid,bytea)', 'lo_put(oid,bigint,bytea)', 'lo_open(oid,integer)',
'lowrite(integer,bytea)', 'lo_truncate(integer,integer)', 'lo_truncate64(integer,bigint)',
'lo_unlink(oid)']) AS f WHERE has_function_privilege(r.oid, f, 'EXECUTE'))
AND EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) a
WHERE d.defaclrole = 'l10_owner'::regrole
AND d.defaclnamespace = 'l10'::regnamespace AND d.defaclobjtype = 'r' AND a.grantee = r.oid
AND a.privilege_type = 'SELECT')
AND NOT EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) a
WHERE d.defaclobjtype = 'r' AND a.grantee IN (0, r.oid) AND a.privilege_type <> 'SELECT')
AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace = 'l10'::regnamespace
AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT has_table_privilege(r.oid, c.oid, 'SELECT'))
AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname <> 'information_schema' AND NOT starts_with(n.nspname, 'pg_')
AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
AND (has_table_privilege(r.oid, c.oid,
  'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN')
OR has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE, REFERENCES')))
AND NOT EXISTS (SELECT FROM pg_db_role_setting s WHERE s.setrole = r.oid AND s.setdatabase <> 0)
AND ARRAY(SELECT unnest(s.setconfig) FROM pg_db_role_setting s
  WHERE s.setrole = r.oid AND s.setdatabase = 0 ORDER BY 1)
= '{default_transaction_read_only=on,statement_timeout=30s,temp_file_limit=1GB}'
FROM pg_authid r WHERE r.rolname = 'grafana_ro'
"""

INIT_CHECK = """
SELECT p.rolpassword IS NULL
  AND NOT EXISTS (SELECT FROM pg_database d WHERE d.datallowconn AND d.datname <> 'l10'
    AND has_database_privilege('grafana_ro'::name, d.oid, 'CONNECT, CREATE, TEMP'))
  AND EXISTS (SELECT FROM pg_default_acl d WHERE d.defaclrole = 'l10_owner'::regrole
    AND d.defaclnamespace = 0 AND d.defaclobjtype = 'f')
  AND NOT EXISTS (SELECT FROM pg_default_acl d, aclexplode(d.defaclacl) x
    WHERE d.defaclrole = 'l10_owner'::regrole
    AND d.defaclobjtype = 'f' AND x.grantee IN (0, 'grafana_ro'::regrole))
FROM pg_authid p WHERE p.rolname = 'postgres'
"""


def test_postgres_privileges_and_first_password(stack: Stack) -> None:
    version = stack.docker("compose", "exec", "-T", "postgres", "postgres", "--version")
    assert version == f"postgres (PostgreSQL) {POSTGRES}"
    assert stack.psql(ROLE_CHECK) == "t"
    assert stack.psql(INIT_CHECK) == "t"
    for mutation in (
        "ALTER ROLE postgres PASSWORD 'x'",
        "GRANT CONNECT ON DATABASE template1 TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner GRANT EXECUTE ON FUNCTIONS TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 "
        "GRANT EXECUTE ON FUNCTIONS TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 "
        "GRANT EXECUTE ON FUNCTIONS TO grafana_ro",
    ):
        result = stack.psql(f"BEGIN; {mutation}; {INIT_CHECK}; ROLLBACK;")
        assert result == "f", (mutation, result)

    rejected = stack.docker(
        "compose",
        "exec",
        "-T",
        "-e",
        "PGPASSWORD",
        "postgres",
        "psql",
        "-h",
        "postgres",
        "-U",
        "postgres",
        "-d",
        "l10",
        "-c",
        "SELECT 1",
        first_login=True,
    )
    assert 'password authentication failed for user "postgres"' in rejected, rejected

    for mutation in (
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner GRANT INSERT ON TABLES TO grafana_ro",
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 "
        "GRANT UPDATE ON TABLES TO PUBLIC",
        "SET LOCAL ROLE l10_owner; CREATE TABLE l10._probe (x int); RESET ROLE; "
        "GRANT UPDATE (x) ON l10._probe TO grafana_ro",
        "CREATE SCHEMA pgxtoast; CREATE TABLE pgxtoast._probe (x int); "
        "GRANT INSERT ON pgxtoast._probe TO grafana_ro",
        "ALTER ROLE l10_owner LOGIN",
        "ALTER ROLE grafana_ro IN DATABASE l10 SET default_transaction_read_only = off",
    ):
        result = stack.psql(f"BEGIN; {mutation}; {ROLE_CHECK}; ROLLBACK;")
        assert result == "f", (mutation, result)


def test_grafana_rejects_wrong_password_and_recovers(stack: Stack) -> None:
    recreate = ("compose", "up", "--detach", "--force-recreate", "--no-deps")
    stack.docker(*recreate, "grafana", mismatch=True)
    container = stack.docker("compose", "ps", "-q", "grafana")

    # Compose 5.1.3 can report success when --wait times out.
    def health() -> str:
        return stack.docker("inspect", "--format", "{{.State.Health.Status}}", container)

    state = Retrying(
        stop=stop_after_attempt(45),
        wait=wait_fixed(2),
        retry=retry_if_result(lambda status: status not in ("healthy", "unhealthy")),
        retry_error_callback=last_answer,
    )(health)
    assert state == "unhealthy", (container, state)
    api = parse(stack.request(GRAFANA + "/api/health"))
    assert api.get("database") == "ok", api
    check_visitor(stack.query([VISITOR], status="!=200"), connected=False)
    logs = stack.docker("compose", "logs", "postgres")
    assert 'password authentication failed for user "grafana_ro"' in logs, logs

    stack.docker(*recreate, "--wait", "--wait-timeout", "120", "grafana")
    container = stack.docker("compose", "ps", "-q", "grafana")
    assert health() == "healthy"
    check_visitor(stack.query([VISITOR], status="any"), connected=True)
