"""Offline smoke contracts for the locked runtime SDKs (L3, L4, L5, L9)."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import uuid
from collections.abc import Iterator
from datetime import date
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError


@pytest.fixture(autouse=True)
def refuse_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    attempts: list[object] = []

    def refuse_connection(*args: object, **_: object) -> None:
        attempts.append(args)
        raise ConnectionRefusedError("network access is not allowed in these tests")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, refuse_connection)
    monkeypatch.setattr(socket, "getaddrinfo", refuse_connection)
    yield
    # An SDK may swallow the error in a background thread, so check the attempts too.
    assert attempts == []


class PinReview(BaseModel):
    package: str
    released: date
    blockers: int


def test_l3_pydantic_ai_typed_output_round_trip() -> None:
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel

    expected = PinReview(package="dbos", released=date(2026, 11, 24), blockers=0)
    model = TestModel(custom_output_args=expected.model_dump(mode="json"))
    # run_sync leaves its event loop open and current. Runner supplies one and cleans it up.
    with asyncio.Runner() as runner:
        runner.get_loop()
        result = Agent(model, output_type=PinReview).run_sync("Review the pin.")
    # The model only returns JSON, so an equal `date` proves the SDK validated it into the type.
    assert result.output == expected
    request = model.last_model_request_parameters
    assert request is not None
    schema = request.output_tools[0].parameters_json_schema
    assert set(schema["required"]) == {"package", "released", "blockers"}


def test_l4_dbos_sqlite_workflow_is_durable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dbos import DBOS, DBOSClient, SetWorkflowID

    # DBOS sets up this logger on start and leaves it that way, so restore it after the test.
    logger = logging.getLogger("dbos")
    monkeypatch.setattr(logger, "handlers", [logging.NullHandler()])
    monkeypatch.setattr(logger, "level", logger.level)
    url = f"sqlite:///{tmp_path / 'dbos.sqlite'}"
    app_name = f"sota-sdk-contract-{uuid.uuid4().hex[:8]}"
    workflow_id = f"{app_name}-run"
    step_inputs: list[int] = []
    try:
        DBOS(
            config={
                "name": app_name,
                "system_database_url": url,
                "log_level": "WARNING",
                "notification_listener_polling_interval_sec": 0.01,
            }
        )

        @DBOS.step()
        def double(value: int) -> int:
            step_inputs.append(value)
            return value * 2

        @DBOS.workflow()
        def double_and_label(value: int) -> dict[str, int]:
            return {"doubled": double(value)}

        DBOS.launch()
        # The second call has the same workflow ID, so it must return the recorded output.
        for _ in range(2):
            with SetWorkflowID(workflow_id):
                assert double_and_label(21) == {"doubled": 42}
        assert step_inputs == [21], "The recorded step ran again"
    finally:
        # DBOS keeps one instance and one function registry per process, so drop both.
        DBOS.destroy(destroy_registry=True)

    # DBOS is gone here. This client has only the SQLite file to read from.
    client = DBOSClient(system_database_url=url)
    try:
        recorded = [
            (w.workflow_id, w.application_name, w.status, w.output) for w in client.list_workflows()
        ]
        steps = [step["output"] for step in client.list_workflow_steps(workflow_id)]
    finally:
        client.destroy()
    assert recorded == [(workflow_id, app_name, "SUCCESS", {"doubled": 42})]
    assert steps == [42]


def test_l5_mcp_types_json_round_trip() -> None:
    from mcp.types import (
        Implementation,
        InitializeResult,
        ServerCapabilities,
        Tool,
        ToolAnnotations,
        ToolsCapability,
    )
    from mcp.types.version import LATEST_HANDSHAKE_VERSION

    input_schema = {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    }
    tool = Tool(
        name="search",
        description="Search the index.",
        input_schema=input_schema,
        annotations=ToolAnnotations(read_only_hint=True),
    )
    # The newest protocol revision has no `initialize`, so LATEST_PROTOCOL_VERSION is wrong here.
    result = InitializeResult(
        protocol_version=LATEST_HANDSHAKE_VERSION,
        capabilities=ServerCapabilities(tools=ToolsCapability(list_changed=False)),
        server_info=Implementation(name="sota-harness", version="1.0.0"),
    )
    tool_wire = tool.model_dump_json(by_alias=True, exclude_none=True)
    result_wire = result.model_dump_json(by_alias=True, exclude_none=True)
    assert json.loads(tool_wire) == {
        "name": "search",
        "description": "Search the index.",
        "inputSchema": input_schema,
        "annotations": {"readOnlyHint": True},
    }
    assert json.loads(result_wire) == {
        "protocolVersion": LATEST_HANDSHAKE_VERSION,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "sota-harness", "version": "1.0.0"},
    }
    assert Tool.model_validate_json(tool_wire) == tool
    assert InitializeResult.model_validate_json(result_wire) == result
    with pytest.raises(ValidationError, match="inputSchema"):
        Tool.model_validate_json('{"name": "search"}')
    with pytest.raises(ValidationError, match="protocolVersion"):
        InitializeResult.model_validate_json('{"capabilities": {}, "serverInfo": {}}')


def test_l9_opentelemetry_scoped_in_memory_export(monkeypatch: pytest.MonkeyPatch) -> None:
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON

    # OTEL_* variables in the caller's shell can disable the SDK or its default sampler.
    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)
    global_provider = trace.get_tracer_provider()
    exporter = InMemorySpanExporter()
    provider = TracerProvider(sampler=ALWAYS_ON, shutdown_on_exit=False)
    try:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        tracer = provider.get_tracer("sota-harness.contract")
        with tracer.start_as_current_span("review") as review:
            review.set_attribute("review.round", 1)
            with tracer.start_as_current_span("sensor", attributes={"gate": "just check"}):
                assert exporter.get_finished_spans() == ()
        sensor_span, review_span = exporter.get_finished_spans()
    finally:
        provider.shutdown()
    assert (sensor_span.name, dict(sensor_span.attributes or {})) == (
        "sensor",
        {"gate": "just check"},
    )
    assert (review_span.name, dict(review_span.attributes or {})) == ("review", {"review.round": 1})
    assert sensor_span.parent == review_span.context
    assert trace.get_tracer_provider() is global_provider
