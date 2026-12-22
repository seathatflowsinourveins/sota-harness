"""Offline smoke contracts for the locked runtime SDKs (L3, L4, L5, L9)."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import date
from pathlib import Path
from types import FunctionType

import pytest
from pydantic import BaseModel, ValidationError

NETWORK_EVENTS = {
    "socket.bind",
    "socket.connect",
    "socket.getaddrinfo",
    "socket.gethostbyaddr",
    "socket.gethostbyname",
    "socket.getnameinfo",
    "socket.sendmsg",
    "socket.sendto",
}
# Each running guard keeps its refused calls here. The hook does nothing while this is empty.
active_guards: list[list[str]] = []


def refuse_socket_call(event: str, _: tuple[object, ...]) -> None:
    if event in NETWORK_EVENTS:
        for refused in active_guards[-1:]:
            refused.append(event)
            raise ConnectionRefusedError(f"{event} is not allowed in these tests")


# Python's C socket module raises these events in every thread, whichever name the caller used.
# Replacing functions in `socket` would miss some of them. A hook can be idle but not removed.
sys.addaudithook(refuse_socket_call)


@contextmanager
def no_network() -> Generator[None]:
    refused: list[str] = []
    active_guards.append(refused)
    try:
        yield
    finally:
        active_guards.pop()
    # An SDK may swallow the error in a background thread, so check the refused calls too.
    assert refused == [], f"refused network calls: {refused}"


@pytest.fixture(autouse=True)
def refuse_network() -> Generator[None]:
    with no_network():
        yield


def in_worker_thread[T](call: Callable[[], T]) -> T:
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(call).result()


# The first guard is never released, so a call made while the child exits is refused as well.
CHILD = """
import importlib, sys
sys.path.insert(0, sys.argv[1])
contracts = importlib.import_module(sys.argv[2])
contracts.active_guards.append([])
with contracts.no_network():
    getattr(contracts, sys.argv[3])()
"""


def run_in_child(proof: FunctionType, directory: Path) -> None:
    """Run a proof in a new process, because its SDK reads and changes process-wide state.

    The empty environment keeps out every DBOS*, OTEL_* and PYTHON* variable of the caller.
    """
    tests, module = Path(__file__).parent, Path(__file__).stem
    subprocess.run(
        [sys.executable, "-I", "-B", "-c", CHILD, str(tests), module, proof.__name__],
        check=True,
        cwd=directory,
        env={},
        timeout=120,
    )


# These numeric loopback addresses need no DNS and no other host, even if the guard is broken.
@pytest.mark.parametrize(
    ("name", "event", "args"),
    [
        ("bind", "socket.bind", (("127.0.0.1", 0),)),
        ("connect", "socket.connect", (("127.0.0.1", 9),)),
        ("connect_ex", "socket.connect", (("127.0.0.1", 9),)),
        ("sendto", "socket.sendto", (b"", ("127.0.0.1", 9))),
        ("sendmsg", "socket.sendmsg", ([b""], [], 0, ("127.0.0.1", 9))),
        ("getaddrinfo", "socket.getaddrinfo", ("127.0.0.1", 9)),
        ("gethostbyname", "socket.gethostbyname", ("127.0.0.1",)),
        ("gethostbyname_ex", "socket.gethostbyname", ("127.0.0.1",)),
        ("gethostbyaddr", "socket.gethostbyaddr", ("127.0.0.1",)),
        ("getnameinfo", "socket.getnameinfo", (("127.0.0.1", 9), 0)),
    ],
)
def test_guard_reports_a_swallowed_call(name: str, event: str, args: tuple[object, ...]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        call = getattr(udp if hasattr(udp, name) else socket, name)
        reported = pytest.raises(AssertionError, match=rf"\['{event}'\]")
        # The last context swallows the refusal, as an SDK could do. The guard must still report it.
        with reported, no_network(), pytest.raises(ConnectionRefusedError):
            in_worker_thread(lambda: call(*args))


def test_guard_is_idle_when_no_test_uses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(globals(), "active_guards", [])
    assert socket.gethostbyname("127.0.0.1") == "127.0.0.1"


def swallow_a_lookup() -> None:
    with suppress(OSError):
        socket.gethostbyname("127.0.0.1")


def test_child_reports_a_swallowed_call(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        run_in_child(swallow_a_lookup, tmp_path)
    assert "refused network calls: ['socket.gethostbyname']" in capfd.readouterr().err


class PinReview(BaseModel):
    package: str
    released: date
    blockers: int


def prove_l3_pydantic_ai_typed_output() -> None:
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


def test_l3_pydantic_ai_keeps_the_callers_event_loop() -> None:
    def caller() -> None:
        with asyncio.Runner() as runner:
            loop = runner.get_loop()
            in_worker_thread(prove_l3_pydantic_ai_typed_output)
            assert asyncio.get_event_loop() is loop
            assert not loop.is_closed()

    # The caller has its own thread too, so this test never replaces the event loop of pytest.
    in_worker_thread(caller)


def prove_l4_dbos_sqlite_workflow_is_durable() -> None:
    from dbos import DBOS, DBOSClient, SetWorkflowID

    url = "sqlite:///dbos.sqlite"  # In the temporary directory where the child runs.
    app_name = "sota-sdk-contract"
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
        DBOS.destroy()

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


def prove_l5_mcp_types_json_round_trip() -> None:
    from opentelemetry import trace

    assert trace._TRACER_PROVIDER is None
    # This import asks for a tracer. With OTEL_PYTHON_TRACER_PROVIDER set, that installs a provider.
    from mcp.types import (
        Implementation,
        InitializeResult,
        ServerCapabilities,
        Tool,
        ToolAnnotations,
        ToolsCapability,
    )
    from mcp.types.version import LATEST_HANDSHAKE_VERSION

    assert trace._TRACER_PROVIDER is None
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
    server_info = {"name": "sota-harness", "version": "1.0.0"}
    assert json.loads(tool_wire) == {
        "name": "search",
        "description": "Search the index.",
        "inputSchema": input_schema,
        "annotations": {"readOnlyHint": True},
    }
    assert json.loads(result_wire) == {
        "protocolVersion": LATEST_HANDSHAKE_VERSION,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": server_info,
    }
    assert Tool.model_validate_json(tool_wire) == tool
    assert InitializeResult.model_validate_json(result_wire) == result
    # Each payload lacks one required field and is otherwise valid, so there is exactly one error.
    for model, payload, missing in (
        (Tool, {"name": "search"}, "inputSchema"),
        (InitializeResult, {"capabilities": {}, "serverInfo": server_info}, "protocolVersion"),
    ):
        with pytest.raises(ValidationError) as failure:
            model.model_validate_json(json.dumps(payload))
        errors = [(error["type"], error["loc"]) for error in failure.value.errors()]
        assert errors == [("missing", (missing,))]


def prove_l9_opentelemetry_scoped_in_memory_export() -> None:
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    assert trace._TRACER_PROVIDER is None
    exporter = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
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
    assert trace._TRACER_PROVIDER is None


@pytest.mark.parametrize(
    "proof",
    [
        prove_l4_dbos_sqlite_workflow_is_durable,
        prove_l5_mcp_types_json_round_trip,
        prove_l9_opentelemetry_scoped_in_memory_export,
    ],
)
def test_sdk_ignores_the_callers_environment(
    proof: FunctionType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each of these breaks at least one proof if it reaches the child.
    monkeypatch.setenv("DBOS__CLOUD", "true")
    monkeypatch.setenv("OTEL_PYTHON_TRACER_PROVIDER", "sdk_tracer_provider")
    monkeypatch.setenv("OTEL_SDK_DISABLED", "true")
    monkeypatch.setenv("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "0")
    run_in_child(proof, tmp_path)
