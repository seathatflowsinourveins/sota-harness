"""Smoke tests for the locked L3-L9 SDKs (see ADR-0004, ADR-0005, and ADR-0009).

Each test runs a local or in-memory SDK mode (`TestModel`, temporary SQLite, pure Pydantic MCP
types, `InMemorySpanExporter`) in an isolated `python -I -B` child process with an empty
environment. This isolates interpreter state and settings; it is not an OS-level network sandbox.
"""

import subprocess
import sys
import textwrap
from pathlib import Path
from urllib.parse import quote


def _run_isolated(code: str, *args: str) -> None:
    command = [sys.executable, "-I", "-B", "-c", textwrap.dedent(code), *args]
    res = subprocess.run(command, env={}, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"exit {res.returncode}\n{res.stdout}\n{res.stderr}"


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
