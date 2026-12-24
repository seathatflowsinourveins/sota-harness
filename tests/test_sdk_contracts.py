"""Smoke tests for the locked L3-L9 SDKs and their configs (see ADR-0004, ADR-0005, and ADR-0009).

Each SDK test runs a local or in-memory mode (`TestModel`, a replaced HTTP transport, temporary
SQLite, pure Pydantic MCP types, `InMemorySpanExporter`) in an isolated `python -I -B` child process
with an empty environment. The documented DBOS commands run in a shell instead. This isolates
interpreter state and settings; it is not an OS-level network sandbox. The other tests only read
config files and `REVIEW.md`.

`tests/test_harness_contracts.py` compares the observability files with full reviewed copies. The
tests here state what must stay true when a file and its copy change together.
"""

import json
import re
import shutil
import subprocess
import sys
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
import yaml
from jsonschema import Draft202012Validator
from jsonschema.protocols import Validator
from referencing import Registry

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIGS = REPO_ROOT / "configs"
# One valid answer for every agent spec in `configs/agents`.
AGENT_ANSWERS: dict[str, dict[str, object]] = {
    "claim-checker": {"supported": False, "quote": ""},
    "pin-verifier": {
        "released_at": "2026-12-15T17:00:03Z",
        "spdx_license": "MIT",
        "approved": True,
        "reason": "MIT is OSI-approved.",
    },
    "review-triager": {
        "severity": "P1",
        "file_path": "justfile",
        "blocking": True,
        "rationale": "A gate catches less than it does on main.",
    },
}
# One value of each JSON type.
JSON_VALUES: list[object] = [None, True, 1, 1.5, "text", [], {}]


def _run_isolated(code: str, *args: str) -> None:
    command = [sys.executable, "-I", "-B", "-c", textwrap.dedent(code), *args]
    res = subprocess.run(command, env={}, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"exit {res.returncode}\n{res.stdout}\n{res.stderr}"


def _reviewed_config(rel: str, reviewed: str) -> str:
    """Return the path of a config, after comparing the whole file with a reviewed copy.

    The SDKs, their schemas, and YAML loaders accept some wrong values and duplicate keys, and DBOS
    replaces `${NAME}` even in a comment. So this compares text, before an SDK reads the file.
    ASCII rules out look-alike letters and invisible Unicode characters.
    """
    text = (CONFIGS / rel).read_text(encoding="ascii")
    assert text == textwrap.dedent(reviewed).lstrip("\n"), rel
    return str(CONFIGS / rel)


def _require(passed: bool, message: str) -> None:
    """Fail without showing the compared values, because one of them could be a secret."""
    if not passed:
        pytest.fail(message, pytrace=False)


def _load(rel: str) -> Any:
    """Parse a YAML or JSON config, and hide a parser error, because it shows a part of the file."""
    parse = json.loads if rel.endswith(".json") else yaml.safe_load
    problem = ""
    try:
        return parse((CONFIGS / rel).read_text(encoding="utf-8"))
    except (ValueError, yaml.YAMLError) as exc:
        problem = type(exc).__name__
    pytest.fail(f"{rel} can't be parsed: {problem}", pytrace=False)


def _answer_validator(name: str) -> Validator:
    schema = _load(f"agents/{name}.yaml")["output_schema"]
    Draft202012Validator.check_schema(schema)
    # Without a registry of its own, jsonschema would download a remote `$ref`.
    return Draft202012Validator(schema, registry=Registry())


def _find(node: object, key: str) -> Iterator[Any]:
    """Yield every value that is stored under `key`, at any depth."""
    if isinstance(node, dict):
        for name, value in node.items():
            if name == key:
                yield value
            yield from _find(value, key)
    elif isinstance(node, list):
        for value in node:
            yield from _find(value, key)


def test_l3_pydantic_ai_typed_output_round_trip() -> None:
    _run_isolated("""
        from datetime import date
        from pydantic import BaseModel
        from pydantic_ai import Agent
        from pydantic_ai.models.test import TestModel

        class PinReview(BaseModel):
            package: str
            released: date
            blockers: list[str]

        expected = PinReview(package="dbos", released=date(2026, 11, 24), blockers=["cooldown"])
        model = TestModel(custom_output_args=expected.model_dump(mode="json"))
        result = Agent(model, output_type=PinReview).run_sync("Review the pin.")
        assert result.output == expected and type(result.output.released) is date
        [tool] = model.last_model_request_parameters.output_tools
        assert set(tool.parameters_json_schema["required"]) == {"package", "released", "blockers"}
    """)


def _check_agent_spec(path: str, *output_fields: str) -> None:
    """Load a spec without and with its key, then run it on `TestModel`, which calls no model."""
    code = """
        import os, sys
        from pydantic_ai import Agent
        from pydantic_ai.exceptions import UserError
        from pydantic_ai.models.test import TestModel

        os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
        try:
            Agent.from_file(sys.argv[1])
        except UserError as exc:
            assert "OMNIROUTE_MASTER_API_KEY" in str(exc)
        else:
            raise AssertionError("The spec must read the key from the environment")
        os.environ["OMNIROUTE_MASTER_API_KEY"] = "placeholder"
        agent = Agent.from_file(sys.argv[1])
        route = (agent.model.model_name, str(agent.model.base_url))
        assert route == ("gemini/gemini-4-hydrogen", "http://127.0.0.1:20128/v1/")
        with agent.override(model=TestModel()):
            assert set(agent.run_sync("Check.").output) == set(sys.argv[2:])
    """
    _run_isolated(code, path, *output_fields)


def test_l3_agent_spec_uses_the_banked_gateway() -> None:
    reviewed = """
        # Pydantic AI agent spec (ADR-0004). The key is read from the environment: `api_key` accepts
        # no literal value.
        name: claim-checker
        model:
          name: openai-chat:gemini/gemini-4-hydrogen
          provider:
            OpenAICompatible:
              name: banked-gateway
              base_url: http://127.0.0.1:20128/v1
              api_key: { env: OMNIROUTE_MASTER_API_KEY }
        instructions: >-
          You get a claim and the text of its cited source. Say whether the text supports the claim.
          Quote the sentence that decides it, or leave the quote empty if there is none. Use only
          the given text.
        output_schema:
          type: object
          additionalProperties: false
          required: [supported, quote]
          properties:
            supported: { type: boolean }
            quote: { type: string }
        model_settings:
          timeout: 300
          # By default, the client repeats a request up to twice after errors such as 429 or 500.
          max_retries: 0
        retries: 1
    """
    path = _reviewed_config("agents/claim-checker.yaml", reviewed)
    _check_agent_spec(path, "supported", "quote")


def test_l3_pin_verifier_spec_uses_the_banked_gateway() -> None:
    reviewed = """
        # Pydantic AI agent spec (ADR-0004). The key is read from the environment: `api_key` accepts
        # no literal value.
        name: pin-verifier
        model:
          name: openai-chat:gemini/gemini-4-hydrogen
          provider:
            OpenAICompatible:
              name: banked-gateway
              base_url: http://127.0.0.1:20128/v1
              api_key: { env: OMNIROUTE_MASTER_API_KEY }
        instructions: >-
          You get a package, a version, and the text of its primary sources, such as the release
          page and the license file. Copy the release time of that version and the SPDX identifier
          of its license, or leave a field empty if the text does not give it. Approve the pin
          only if the text gives both and the license is OSI-approved. Name the deciding fact as
          the reason. Take facts about the package only from the given text.
        output_schema:
          type: object
          additionalProperties: false
          required: [released_at, spdx_license, approved, reason]
          properties:
            released_at: { type: string }
            spdx_license: { type: string }
            approved: { type: boolean }
            reason: { type: string }
        model_settings:
          timeout: 300
          # By default, the client repeats a request up to twice after errors such as 429 or 500.
          max_retries: 0
        retries: 1
    """
    path = _reviewed_config("agents/pin-verifier.yaml", reviewed)
    _check_agent_spec(path, "released_at", "spdx_license", "approved", "reason")


def test_l3_review_triager_spec_uses_the_banked_gateway() -> None:
    reviewed = """
        # Pydantic AI agent spec (ADR-0004). The key is read from the environment: `api_key` accepts
        # no literal value.
        name: review-triager
        model:
          name: openai-chat:gemini/gemini-4-hydrogen
          provider:
            OpenAICompatible:
              name: banked-gateway
              base_url: http://127.0.0.1:20128/v1
              api_key: { env: OMNIROUTE_MASTER_API_KEY }
        instructions: >-
          You get one code review finding and the severity rules of REVIEW.md. Give the finding
          the highest severity that fits the rules, and choose the higher one when in doubt. A P0
          or P1 finding is blocking and a P2 finding is not. Copy the file path from the finding,
          or leave it empty if there is none. Name the deciding rule as the rationale. Use only
          the given text.
        output_schema:
          type: object
          additionalProperties: false
          required: [severity, file_path, blocking, rationale]
          properties:
            severity: { type: string, enum: ["P0", "P1", "P2"] }
            file_path: { type: string }
            blocking: { type: boolean }
            rationale: { type: string }
        model_settings:
          timeout: 300
          # By default, the client repeats a request up to twice after errors such as 429 or 500.
          max_retries: 0
        retries: 1
    """
    path = _reviewed_config("agents/review-triager.yaml", reviewed)
    _check_agent_spec(path, "severity", "file_path", "blocking", "rationale")


@pytest.mark.parametrize("name", AGENT_ANSWERS)
def test_l3_agent_spec_tries_the_banked_gateway_once(name: str) -> None:
    """After a 500, the SDK must not ask again. The request must carry the schema of the spec."""
    spec = _load(f"agents/{name}.yaml")
    provider = {
        "name": "banked-gateway",
        "base_url": "http://127.0.0.1:20128/v1",
        "api_key": {"env": "OMNIROUTE_MASTER_API_KEY"},
    }
    model = {
        "name": "openai-chat:gemini/gemini-4-hydrogen",
        "provider": {"OpenAICompatible": provider},
    }
    _require(
        spec["model"] == model,
        f"{name}: the model is not the reviewed one with a key from the environment",
    )
    # Compared as JSON text, because Python treats False == 0 and True == 1.
    limits = json.dumps([spec["retries"], spec["model_settings"]], sort_keys=True)
    _require(
        limits == '[1, {"max_retries": 0, "timeout": 300}]',
        f"{name}: retries, max_retries or timeout differ, or there is another model setting",
    )
    code = """
        import json, os, sys
        import httpx2
        from pydantic_ai import Agent
        from pydantic_ai.exceptions import ModelHTTPError

        def refuse_network(event, args):
            if event in ("socket.connect", "socket.getaddrinfo"):
                raise RuntimeError(f"Unexpected network access: {event}")

        async def answer_500(transport, request):
            requests.append(request)
            return httpx2.Response(500)

        os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
        os.environ["OMNIROUTE_MASTER_API_KEY"] = "placeholder"
        requests = []
        # Only the transport is replaced, so the request comes from the model and provider of the
        # spec. If the SDK ever uses another transport, the hook stops it.
        sys.addaudithook(refuse_network)
        httpx2.AsyncHTTPTransport.handle_async_request = answer_500
        try:
            Agent.from_file(sys.argv[1]).run_sync("Check.")
        except ModelHTTPError as exc:
            assert exc.status_code == 500
        else:
            raise AssertionError("The run must fail")
        assert len(requests) == 1, f"{len(requests)} requests"
        assert str(requests[0].url) == "http://127.0.0.1:20128/v1/chat/completions"
        # Pydantic AI itself allows only 5 seconds for the connection.
        assert requests[0].extensions["timeout"]["read"] == 300, requests[0].extensions
        [tool] = json.loads(requests[0].content)["tools"]
        assert tool["function"]["parameters"] == json.loads(sys.argv[2]), tool["function"]
    """
    _run_isolated(code, str(CONFIGS / f"agents/{name}.yaml"), json.dumps(spec["output_schema"]))


@pytest.mark.parametrize("name", AGENT_ANSWERS)
def test_l3_output_schema_accepts_only_complete_answers(name: str) -> None:
    assert set(AGENT_ANSWERS) == {path.stem for path in (CONFIGS / "agents").glob("*.yaml")}
    # Pydantic AI does not check an answer against this schema (ADR-0004), so this uses jsonschema.
    validator, answer = _answer_validator(name), AGENT_ANSWERS[name]

    def broken_rules(candidate: object) -> set[object]:
        return {error.validator for error in validator.iter_errors(candidate)}

    assert set(_load(f"agents/{name}.yaml")["output_schema"]["properties"]) == set(answer)
    assert broken_rules(answer) == set()
    assert broken_rules(answer | {"extra": ""}) == {"additionalProperties"}
    assert not [value for value in JSON_VALUES if validator.is_valid(value)]
    for field, good in answer.items():
        assert broken_rules({k: v for k, v in answer.items() if k != field}) == {"required"}, field
        # Every JSON type except the type of the valid answer must break the `type` rule.
        taken = [v for v in JSON_VALUES if "type" not in broken_rules(answer | {field: v})]
        assert [type(value) for value in taken] == [type(good)], field


def test_l3_triager_accepts_only_the_severities_of_the_review_contract() -> None:
    schema = _load("agents/review-triager.yaml")["output_schema"]
    review = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    severities = re.findall(r"^- \*\*`(P\d)`:\*\*", review, re.MULTILINE)
    assert schema["properties"]["severity"]["enum"] == severities == ["P0", "P1", "P2"]
    validator, answer = _answer_validator("review-triager"), AGENT_ANSWERS["review-triager"]
    tried = ["P0", "P1", "P2", "P3", "p1", "P1 ", "INFO", ""]
    assert [s for s in tried if validator.is_valid(answer | {"severity": s})] == severities


def test_l4_documented_dbos_commands_use_only_the_config(tmp_path: Path) -> None:
    reviewed = """
        name: sota-harness
        language: python
        system_database_url: sqlite:///dbos.sqlite
    """
    work = tmp_path / "work"
    work.mkdir()
    shutil.copyfile(
        _reviewed_config("workflows/dbos-config.yaml", reviewed), work / "dbos-config.yaml"
    )
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0004-*.md")).read_text(encoding="utf-8")
    # With these inherited settings, a plain `dbos migrate` would use the other database.
    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
        "DBOS__CLOUD": "true",
        "DBOS_SYSTEM_DATABASE_URL": f"sqlite:///{tmp_path}/other.sqlite",
    }
    for command in ('env -i PATH="$PATH" dbos migrate', 'env -i PATH="$PATH" dbos workflow list'):
        assert adr.count(f"`{command}`") == 1, f"ADR-0004 must document {command!r}"
        res = subprocess.run(
            ["/bin/bash", "-c", command], cwd=work, env=env, capture_output=True, text=True
        )
        assert res.returncode == 0, f"{command}\n{res.stdout}\n{res.stderr}"
    assert [p.name for p in tmp_path.rglob("*.sqlite")] == ["dbos.sqlite"]


def test_l4_dbos_sqlite_workflow_is_durable(tmp_path: Path) -> None:
    code = """
        import sys
        from uuid import uuid4
        from dbos import DBOS, DBOSClient, SetWorkflowID

        url, app_name, workflow_id = sys.argv[1], f"sdk-smoke-{uuid4().hex}", "double-21"
        step_inputs = []
        DBOS(config={"name": app_name, "system_database_url": url})

        @DBOS.step()
        def double(value: int) -> int:
            step_inputs.append(value)
            return value * 2

        @DBOS.workflow()
        def double_workflow(value: int) -> dict[str, int]:
            return {"doubled": double(value)}

        DBOS.launch()
        for _ in range(2):
            with SetWorkflowID(workflow_id):
                assert double_workflow(21) == {"doubled": 42}
        assert step_inputs == [21], "The second call must return the stored result"
        DBOS.destroy()

        client = DBOSClient(system_database_url=url)
        [run], steps = client.list_workflows(), client.list_workflow_steps(workflow_id)
        client.destroy()
        stored = (run.workflow_id, run.application_name, run.status, run.output)
        assert stored == (workflow_id, app_name, "SUCCESS", {"doubled": 42})
        assert [step["output"] for step in steps] == [42]
    """
    # Unquoted, the "?" would start the URL query and SQLite would open `tmp_path / "dir"` instead.
    db_path = tmp_path / "dir?q" / "dbos.sqlite"
    db_path.parent.mkdir()
    _run_isolated(code, f"sqlite:///{quote(str(db_path), safe='/')}")
    assert db_path.is_file()


def test_l5_mcp_types_json_round_trip() -> None:
    _run_isolated("""
        import json
        from mcp.types import InitializeResult, Tool, version
        from opentelemetry import trace
        from pydantic import ValidationError

        def no_dup_pairs(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError(f"Duplicate JSON mapping key {key!r}")
                obj[key] = value
            return obj

        def loads_strict(text):
            return json.loads(text, object_pairs_hook=no_dup_pairs)

        # Plain json.loads would keep only the last value of a repeated key and hide the first.
        try:
            loads_strict('{"annotations": {"readOnlyHint": false, "readOnlyHint": true}}')
        except ValueError as exc:
            assert str(exc) == "Duplicate JSON mapping key 'readOnlyHint'"
        else:
            raise AssertionError("A nested duplicate JSON key was accepted")

        def round_trip(model, wire):
            try:
                parsed = model.model_validate_json(json.dumps(wire), strict=True)
            except ValidationError as exc:
                [error] = exc.errors()
                return error["type"], error["loc"]
            dumped = loads_strict(parsed.model_dump_json(by_alias=True, exclude_none=True))
            # Compared as JSON text, because Python dicts treat True == 1 and False == 0.
            assert json.dumps(dumped, sort_keys=True) == json.dumps(wire, sort_keys=True)
            return parsed

        hints, caps = {"readOnlyHint": True}, {"tools": {"listChanged": False}}
        tool = {"name": "pin", "inputSchema": {"type": "object"}, "annotations": hints}
        server = {"capabilities": {}, "serverInfo": {"name": "sota-harness", "version": "1.0.0"}}
        init = server | {"protocolVersion": version.LATEST_HANDSHAKE_VERSION, "capabilities": caps}
        assert type(round_trip(Tool, tool).annotations.read_only_hint) is bool
        assert type(round_trip(InitializeResult, init).capabilities.tools.list_changed) is bool
        assert round_trip(Tool, {"name": "pin"}) == ("missing", ("inputSchema",))
        assert round_trip(InitializeResult, server) == ("missing", ("protocolVersion",))
        hints["readOnlyHint"], caps["tools"]["listChanged"] = 1, 0
        assert round_trip(Tool, tool) == ("bool_type", ("annotations", "readOnlyHint"))
        loc = ("capabilities", "tools", "listChanged")
        assert round_trip(InitializeResult, init) == ("bool_type", loc)
        assert trace._TRACER_PROVIDER is None
    """)


def test_l9_opentelemetry_scoped_in_memory_export() -> None:
    _run_isolated("""
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider, export, sampling
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

        assert trace._TRACER_PROVIDER is None
        exporter = InMemorySpanExporter()
        provider = TracerProvider(sampler=sampling.ALWAYS_ON, shutdown_on_exit=False)
        provider.add_span_processor(export.SimpleSpanProcessor(exporter))
        tracer = provider.get_tracer("sota-harness")
        try:
            with tracer.start_as_current_span("review", attributes={"effort": "high"}):
                tracer.start_span("sensor", attributes={"exit_code": 0}).end()
        finally:
            provider.shutdown()
        sensor_span, review_span = exporter.get_finished_spans()
        assert (sensor_span.name, dict(sensor_span.attributes)) == ("sensor", {"exit_code": 0})
        assert (review_span.name, dict(review_span.attributes)) == ("review", {"effort": "high"})
        assert sensor_span.parent == review_span.context
        assert trace._TRACER_PROVIDER is None
    """)


def test_l9_collector_is_published_on_loopback_and_exports_only_to_mlflow() -> None:
    """Inside its container, the collector listens on its own hostname (ADR-0009), not on loopback.

    The loopback address is in the port list of the Compose file.
    """
    collector = {
        "receivers": {
            "otlp": {
                "protocols": {
                    "grpc": {"endpoint": "otel-collector:4317"},
                    "http": {"endpoint": "otel-collector:4318"},
                }
            }
        },
        "exporters": {
            "otlp_http/mlflow": {
                "endpoint": "http://mlflow:5000",
                "headers": {"x-mlflow-experiment-id": "0"},
            }
        },
        "service": {
            "telemetry": {"metrics": {"level": "none"}},
            "pipelines": {"traces": {"receivers": ["otlp"], "exporters": ["otlp_http/mlflow"]}},
        },
    }
    # The whole file, because many other keys can open a port or send data elsewhere.
    _require(
        _load("observability/otel-collector.yaml") == collector,
        "otel-collector.yaml has another listener, exporter or setting than the reviewed ones",
    )
    compose = _load("observability/compose.yaml")
    service, mlflow = compose["services"]["otel-collector"], compose["services"]["mlflow"]
    ports = [
        {"host_ip": "127.0.0.1", "published": "4317", "target": 4317},
        {"host_ip": "127.0.0.1", "published": "4318", "target": 4318},
    ]
    _require(service["ports"] == ports, "The collector is not published on 127.0.0.1 only")
    # The first two can expose the collector without a port, the others can override its file.
    overrides = {"network_mode", "networks", "command", "entrypoint", "environment", "env_file"}
    _require(
        overrides.isdisjoint(service) and "networks" not in compose,
        "The collector has a network, a command or an environment of its own",
    )
    _require(
        service["volumes"] == ["./otel-collector.yaml:/etc/otelcol/config.yaml:ro"]
        and (service["hostname"], mlflow["hostname"]) == ("otel-collector", "mlflow")
        and {"--host=mlflow", "--port=5000"} <= set(mlflow["command"]),
        "The collector does not use the checked file, or a hostname or the MLflow port differs",
    )


def test_l9_dashboard_only_reads_through_the_read_only_datasource() -> None:
    """A keyword search can miss a write. The grants in `init.sql` are the real protection."""
    dashboard = _load("observability/grafana/dashboards/l10-overview.json")
    [source] = _load("observability/grafana/datasource.yaml")["datasources"]
    # The grants apply only to this user in this database.
    _require(
        (source["uid"], source["user"], source["url"], source["jsonData"]["database"])
        == ("l10-postgres", "grafana_ro", "postgres:5432", "l10"),
        "The datasource is not grafana_ro in the database l10",
    )
    _require(dashboard["editable"] is False, "The dashboard must not be editable")
    # Variables and annotations can run SQL outside a panel.
    _require(
        dashboard["templating"]["list"] == dashboard["annotations"]["list"] == [],
        "The dashboard has a variable or an annotation",
    )
    targets = [target for found in _find(dashboard, "targets") for target in found]
    _require(
        bool(targets) and all({"datasource", "rawSql"} <= set(target) for target in targets),
        "A panel query has no datasource or no rawSql",
    )
    reference = {"type": source["type"], "uid": source["uid"]}
    _require(
        all(found == reference for found in _find(dashboard, "datasource")),
        "The dashboard uses another datasource",
    )
    writes = r"\b(ALTER|CREATE|DELETE|DROP|GRANT|INSERT|INTO|REVOKE|TRUNCATE|UPDATE)\b"
    for number, query in enumerate(_find(dashboard, "rawSql"), 1):
        _require(
            query.startswith("SELECT ")
            and ";" not in query
            and re.search(writes, query, re.IGNORECASE) is None,
            f"Query {number} of the dashboard is not one SELECT, or it has a write keyword",
        )


def test_l9_postgres_reader_is_limited_and_gets_its_password_from_a_secret() -> None:
    data = (CONFIGS / "observability/postgres/init.sql").read_bytes()
    _require(data.isascii(), "init.sql has a character that is not ASCII")
    code = ""
    for number, line in enumerate(data.decode("ascii").splitlines(), 1):
        if not line.lstrip().startswith("--"):
            code += line + "\n"
            continue
        # A password can stay behind in a comment. This finds one that is called a password, or
        # that has the format of the generator.
        _require(
            re.search(r"password|[0-9a-f]{32}", line, re.IGNORECASE) is None,
            f"The comment in init.sql:{number} could contain a password",
        )
    # Every statement, because many others could give the reader more rights. A comment that does
    # not have its own line changes a statement.
    reviewed = [
        r"\set ON_ERROR_STOP on \set reader_password `cat /run/secrets/l10_reader_password` BEGIN",
        "SET LOCAL l10.reader_password = :'reader_password'",
        "DO $$ BEGIN IF current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN "
        "RAISE EXCEPTION 'l10_reader_password must be the output of: openssl rand -hex 32'",
        "END IF",
        "END $$",
        "REVOKE ALL ON DATABASE l10 FROM PUBLIC",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        "REVOKE EXECUTE ON FUNCTION lo_creat(integer), lo_create(oid), lo_from_bytea(oid, bytea), "
        "lo_put(oid, bigint, bytea), lo_open(oid, integer), lowrite(integer, bytea), "
        "lo_truncate(integer, integer), lo_truncate64(integer, bigint), lo_unlink(oid) FROM PUBLIC",
        "REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC",
        "CREATE ROLE l10_owner NOLOGIN",
        "CREATE SCHEMA l10 AUTHORIZATION l10_owner",
        "CREATE ROLE grafana_ro LOGIN NOINHERIT CONNECTION LIMIT 10 PASSWORD :'reader_password'",
        "GRANT CONNECT ON DATABASE l10 TO grafana_ro",
        "GRANT USAGE ON SCHEMA l10 TO grafana_ro",
        "GRANT SELECT ON ALL TABLES IN SCHEMA l10 TO grafana_ro",
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner IN SCHEMA l10 "
        "GRANT SELECT ON TABLES TO grafana_ro",
        "ALTER ROLE grafana_ro SET temp_file_limit = '1GB'",
        "ALTER ROLE grafana_ro SET default_transaction_read_only = on",
        "ALTER ROLE grafana_ro SET statement_timeout = '30s'",
        "COMMIT",
        "",
    ]
    statements = [" ".join(statement.split()) for statement in code.split(";")]
    _require(statements == reviewed, "The statements in init.sql are not the reviewed ones")
    compose = _load("observability/compose.yaml")
    postgres = compose["services"]["postgres"]
    _require(
        "l10_reader_password" in postgres["secrets"]
        and compose["secrets"]["l10_reader_password"] == {"environment": "L10_READER_PASSWORD"},
        "The password file must be a Compose secret from the environment",
    )
    # With POSTGRES_HOST_AUTH_METHOD, the server could accept a login without a password.
    environment = {
        "POSTGRES_DB": "l10",
        "POSTGRES_PASSWORD_FILE": "/run/secrets/l10_admin_password",
    }
    _require(postgres["environment"] == environment, "PostgreSQL has another environment")
    [source] = _load("observability/grafana/datasource.yaml")["datasources"]
    _require(
        source["secureJsonData"] == {"password": "$__file{/run/secrets/l10_reader_password}"},
        "Grafana must read the password from the Compose secret",
    )
