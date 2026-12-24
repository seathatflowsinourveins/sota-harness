"""Smoke tests for the locked L3-L9 SDKs and their configs (see ADR-0004, ADR-0005, and ADR-0009).

Each test runs a local or in-memory SDK mode (`TestModel`, temporary SQLite, pure Pydantic MCP
types, `InMemorySpanExporter`) in an isolated `python -I -B` child process with an empty
environment. The documented DBOS commands run in a shell instead. This isolates interpreter state
and settings; it is not an OS-level network sandbox.
"""

import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIGS = REPO_ROOT / "configs"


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
