"""Offline smoke contracts for the locked runtime SDKs (L3, L4, L5, L9)."""

from __future__ import annotations

import _socket
import asyncio
import atexit
import json
import socket
import subprocess
import sys
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import date
from functools import partial, wraps
from pathlib import Path
from types import FunctionType, ModuleType

import pytest
from pydantic import BaseModel, ValidationError

# Every socket call that takes an address or a host name, with the audit event CPython raises.
SOCKET_METHODS = {
    "bind": "socket.bind",
    "connect": "socket.connect",
    "connect_ex": "socket.connect",
    "sendmsg": "socket.sendmsg",
    "sendto": "socket.sendto",
}
SOCKET_FUNCTIONS = {
    "getaddrinfo": "socket.getaddrinfo",
    "gethostbyaddr": "socket.gethostbyaddr",
    "gethostbyname": "socket.gethostbyname",
    "gethostbyname_ex": "socket.gethostbyname",
    "getnameinfo": "socket.getnameinfo",
}
NETWORK_EVENTS = {*SOCKET_METHODS.values(), *SOCKET_FUNCTIONS.values()}
# Each running guard keeps its refused calls here. Both layers below do nothing while this is empty.
active_guards: list[list[str]] = []


def refuse_if_guarded(event: str) -> None:
    for refused in active_guards[-1:]:
        refused.append(event)
        raise ConnectionRefusedError(f"{event} is not allowed in these tests")


def refuse_socket_event(event: str, _: tuple[object, ...]) -> None:
    if event in NETWORK_EVENTS:
        refuse_if_guarded(event)


def refuse_before_call(owner: object, name: str, event: str) -> None:
    call = getattr(owner, name)

    @wraps(call)
    def guarded(*args: object, **kwargs: object) -> object:
        refuse_if_guarded(event)
        return call(*args, **kwargs)

    setattr(owner, name, guarded)


# Layer 1: the hook sees calls in every thread, also through names imported before layer 2 exists.
# But the socket methods look up a host name first and raise their event only after that.
sys.addaudithook(refuse_socket_event)
# Layer 2: these replacements refuse a call before that lookup. SDKs use `socket.socket` or a
# subclass of it. Its C base class `_socket.socket` cannot be changed, so it has layer 1 only.
for method, method_event in SOCKET_METHODS.items():
    refuse_before_call(socket.socket, method, method_event)
for function, function_event in SOCKET_FUNCTIONS.items():
    refuse_before_call(socket, function, function_event)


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
# Its check is registered before the SDK imports, so it runs after every exit callback of an SDK.
# Python ignores exceptions there, SystemExit too. Only os._exit can still change the exit code.
CHILD = """
import atexit, importlib, os, sys
refused = []
@atexit.register
def report_calls_at_exit():
    if refused:
        print("refused network calls at exit:", refused, file=sys.stderr, flush=True)
        os._exit(1)
sys.path.insert(0, sys.argv[1])
contracts = importlib.import_module(sys.argv[2])
contracts.active_guards.append(refused)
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
# An AF_INET socket cannot resolve "::1", so only layer 2 can refuse a method call that uses it.
# The names in `_socket` are the C originals, so only layer 1 can refuse those calls.
@pytest.mark.parametrize(
    ("module", "host"),
    [
        pytest.param(socket, "::1", id="replacement"),
        pytest.param(_socket, "127.0.0.1", id="audit-hook"),
    ],
)
@pytest.mark.parametrize(
    ("name", "args_for"),
    [
        ("bind", lambda host: ((host, 0),)),
        ("connect", lambda host: ((host, 9),)),
        ("connect_ex", lambda host: ((host, 9),)),
        ("sendmsg", lambda host: ([b""], [], 0, (host, 9))),
        ("sendto", lambda host: (b"", (host, 9))),
        ("getaddrinfo", lambda host: (host, 9)),
        ("gethostbyaddr", lambda host: (host,)),
        ("gethostbyname", lambda host: (host,)),
        ("gethostbyname_ex", lambda host: (host,)),
        ("getnameinfo", lambda host: ((host, 9), 0)),
    ],
)
def test_guard_reports_a_swallowed_call(
    module: ModuleType, host: str, name: str, args_for: Callable[[str], tuple[object, ...]]
) -> None:
    event = (SOCKET_METHODS | SOCKET_FUNCTIONS)[name]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        if name in SOCKET_METHODS:
            call = partial(getattr(module.socket, name), udp, *args_for(host))
        else:
            call = partial(getattr(module, name), *args_for(host))
        reported = pytest.raises(AssertionError, match=rf"\['{event}'\]")
        # The last context swallows the refusal, as an SDK could do. The guard must still report it.
        with reported, no_network(), pytest.raises(ConnectionRefusedError):
            in_worker_thread(call)


def test_guard_is_idle_when_no_test_uses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(globals(), "active_guards", [])
    assert socket.gethostbyname("127.0.0.1") == "127.0.0.1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        assert udp.getsockname()[0] == "127.0.0.1"


def swallow_a_lookup() -> None:
    with suppress(OSError):
        socket.gethostbyname("127.0.0.1")


def swallow_a_lookup_at_exit() -> None:
    atexit.register(swallow_a_lookup)


@pytest.mark.parametrize(
    ("proof", "report"),
    [
        (swallow_a_lookup, "refused network calls: ['socket.gethostbyname']"),
        (swallow_a_lookup_at_exit, "refused network calls at exit: ['socket.gethostbyname']"),
    ],
)
def test_child_reports_a_swallowed_call(
    proof: FunctionType, report: str, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as failure:
        run_in_child(proof, tmp_path)
    assert failure.value.returncode == 1
    assert report in capfd.readouterr().err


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
    tool_json, result_json = json.loads(tool_wire), json.loads(result_wire)
    assert tool_json == {
        "name": "search",
        "description": "Search the index.",
        "inputSchema": input_schema,
        "annotations": {"readOnlyHint": True},
    }
    assert result_json == {
        "protocolVersion": LATEST_HANDSHAKE_VERSION,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": server_info,
    }
    # In Python 1 == True and 0 == False, so the comparisons above also accept JSON numbers.
    assert type(tool_json["annotations"]["readOnlyHint"]) is bool
    assert type(result_json["capabilities"]["tools"]["listChanged"]) is bool
    assert Tool.model_validate_json(tool_wire, strict=True) == tool
    assert InitializeResult.model_validate_json(result_wire, strict=True) == result
    # Each payload has one fault and is otherwise valid, so there is exactly one error.
    number_hint = tool_json | {"annotations": {"readOnlyHint": 1}}
    number_flag = result_json | {"capabilities": {"tools": {"listChanged": 0}}}
    no_version = {"capabilities": {}, "serverInfo": server_info}
    for model, payload, error_type, location in (
        (Tool, {"name": "search"}, "missing", ("inputSchema",)),
        (Tool, number_hint, "bool_type", ("annotations", "readOnlyHint")),
        (InitializeResult, no_version, "missing", ("protocolVersion",)),
        (InitializeResult, number_flag, "bool_type", ("capabilities", "tools", "listChanged")),
    ):
        with pytest.raises(ValidationError) as failure:
            model.model_validate_json(json.dumps(payload), strict=True)
        errors = [(error["type"], error["loc"]) for error in failure.value.errors()]
        assert errors == [(error_type, location)]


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
