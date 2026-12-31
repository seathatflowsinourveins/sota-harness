"""Smoke tests for the locked L3-L9 SDKs and their configs (see ADR-0004, ADR-0005, and ADR-0009).

Each SDK test runs a local or in-memory mode (`TestModel`, a replaced HTTP transport, temporary
SQLite, pure Pydantic MCP types, `InMemorySpanExporter`) in an isolated `python -I -B` child process
with an empty environment. The documented DBOS commands run in a shell instead. This isolates
interpreter state and settings; it is not an OS-level network sandbox. The other tests only read
config files and `REVIEW.md`.

`tests/test_harness_contracts.py` compares the observability files with full reviewed copies. The
tests here with `_hide_values` state what must stay true when a file and its copy change together.
"""

import functools
import json
import re
import shutil
import subprocess
import sys
import textwrap
import traceback
from collections.abc import Callable, Iterator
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
# Valid answers for every agent spec in `configs/agents`, as its instructions describe them.
AGENT_ANSWERS: dict[str, list[dict[str, object]]] = {
    "claim-checker": [
        {"supported": True, "quote": "The license is MIT."},
        {"supported": False, "quote": ""},
    ],
    # The license never decides: the first two are approved with a restrictive and with no license,
    # and the last one is refused with a permissive one.
    "pin-verifier": [
        {
            "released_at": "2026-12-15T17:00:03Z",
            "spdx_license": "BUSL-1.1",
            "approved": True,
            "reason": "The release page of this version gives the time.",
        },
        {
            "released_at": "2026-12-15T17:00:03Z",
            "spdx_license": "",
            "approved": True,
            "reason": "The release page of this version gives the time.",
        },
        {"released_at": "", "spdx_license": "MIT", "approved": False, "reason": "No release time."},
    ],
    "review-triager": [
        {"severity": "P0", "file_path": "justfile", "blocking": True, "rationale": "A secret."},
        {"severity": "P1", "file_path": "justfile", "blocking": True, "rationale": "A bug."},
        {"severity": "P2", "file_path": "", "blocking": False, "rationale": "Neither fits."},
    ],
}
# At least one value of each JSON type.
JSON_VALUES: list[object] = [None, True, False, 1, 1.5, "text", [], {}]
# "integer" comes first, because every integer is a "number" too.
JSON_TYPES = ("null", "boolean", "integer", "number", "string", "array", "object")
# Harmless SQL comments that say "password", each as a whole block of comment lines. Any other one
# is refused, because no rule can tell an ordinary word from a password. Read a block before you
# add it.
PASSWORD_COMMENTS = {"The password comes from the Compose secret."}
IMAGE_DIGEST = re.compile(
    r"(?<!\S)[a-z][-a-z./]*(?::[-a-z0-9.]{1,20})?@sha256:[0-9a-f]{64}(?=[.,;:]?(?:\s|$))",
    re.IGNORECASE,
)
# A whole commit ID as in "Fixed in 3e74..." or "see commit 3e74...", but not as in "Do not commit
# 3e74..." or "It starts with 3e74...".
COMMIT_ID = re.compile(
    r"""
    \b (?: (?:added|changed|fixed|introduced|moved|removed|reverted) \ (?:by|in) (?:\ commit)?
         | (?:by|from|in|reverts|see|since) \ commit )
    \ [0-9a-f]{40} (?= \)?[.,;:]? (?:\s|$) )
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _run_isolated(code: str, *args: str) -> str:
    command = [sys.executable, "-I", "-B", "-c", textwrap.dedent(code), *args]
    res = subprocess.run(command, env={}, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"exit {res.returncode}\n{res.stdout}\n{res.stderr}"
    return res.stdout


def _reviewed_config(rel: str, reviewed: str) -> str:
    """Return the path of a config, after comparing the whole file with a reviewed copy.

    The SDKs, their schemas, and YAML loaders accept some wrong values and duplicate keys, and DBOS
    replaces `${NAME}` even in a comment. So this compares text, before an SDK reads the file.
    ASCII rules out look-alike letters and invisible Unicode characters.
    """
    text = (CONFIGS / rel).read_text(encoding="ascii")
    assert text == textwrap.dedent(reviewed).lstrip("\n"), rel
    return str(CONFIGS / rel)


def _hide_values[**P](test: Callable[P, None]) -> Callable[P, None]:
    """Report only the kind and the line of a failure, because a value in it could be a secret."""

    @functools.wraps(test)
    def run(*args: P.args, **kwargs: P.kwargs) -> None:
        try:
            return test(*args, **kwargs)
        except Exception as exc:
            # The first frame is this function, the second one is the test.
            line = traceback.extract_tb(exc.__traceback__)[1].lineno
            problem = f"{type(exc).__name__} in line {line}"
        # Outside of `except`, so that pytest has no original error to show.
        pytest.fail(f"{problem} of {Path(__file__).name}, values hidden", pytrace=False)

    return run


def _load(rel: str) -> Any:
    text = (CONFIGS / rel).read_text(encoding="utf-8")
    return json.loads(text) if rel.endswith(".json") else yaml.safe_load(text)


def _answer_validator(name: str) -> Validator:
    schema = _load(f"agents/{name}.yaml")["output_schema"]
    Draft202012Validator.check_schema(schema)
    # Without a registry of its own, jsonschema would download a remote `$ref`.
    return Draft202012Validator(schema, registry=Registry())


def _comment_blocks(sql: str) -> list[str]:
    """Return the text of every run of comment lines, even if blank lines are between them."""
    line = r"[^\S\n]*--.*"
    blocks = re.findall(rf"^{line}(?:\s*\n{line})*", sql, re.MULTILINE)
    return [" ".join(re.sub(r"^\s*--", " ", b, flags=re.MULTILINE).split()) for b in blocks]


def _give_a_password_away(sql: str) -> bool:
    """Look for a password in the comment lines of an SQL file.

    A block that says "password" must be one of `PASSWORD_COMMENTS`. No comment may have 32
    hexadecimal digits in a row, half of what the generator writes, except in the digest of an image
    or in a commit ID. After a commit ID is found, even 8 others in a row are too many, because they
    could be the rest of a password that starts with those 40 digits.

    So a password is not found if its block does not say "password" and it is shorter, is split into
    shorter pieces, is not hexadecimal, or looks like an image digest or a commit ID.
    """
    blocks = _comment_blocks(sql)
    if any("password" in block.lower() and block not in PASSWORD_COMMENTS for block in blocks):
        return True
    text, commits = COMMIT_ID.subn("", IMAGE_DIGEST.sub("", "\n".join(blocks)))
    return re.search(f"[0-9a-f]{{{8 if commits else 32}}}", text, re.IGNORECASE) is not None


def _type_limits(rule: Any) -> Any:
    """Keep only what limits the type of a field, because `minimum: 5` would hide a number."""
    if not isinstance(rule, dict):
        return rule
    limits = {key: rule[key] for key in ("type", "enum") if key in rule}
    for key in ("allOf", "anyOf"):
        if key in rule:
            limits[key] = [_type_limits(option) for option in rule[key]]
    return limits


def _enum_values(rule: Any) -> Iterator[Any]:
    """Yield the values of every `enum` that `_type_limits` keeps, but nothing from inside them."""
    if isinstance(rule, dict):
        yield from rule.get("enum", [])
        for option in [*rule.get("allOf", []), *rule.get("anyOf", [])]:
            yield from _enum_values(option)


def _json_type(value: object) -> str:
    return next(n for n in JSON_TYPES if Draft202012Validator({"type": n}).is_valid(value))


def _accepted_types(rule: Any) -> set[str]:
    """Return the JSON types that the rule of a field can accept.

    Only `type`, `enum`, `allOf` and `anyOf` count as limits. A field with none of them can accept
    every type here, even if another keyword, such as `$ref`, or a rule outside the field limits it.
    The gateway test refuses `$defs` anyway, because Pydantic AI replaces the references to them.
    """
    validator = Draft202012Validator(_type_limits(rule))
    values = [*JSON_VALUES, *_enum_values(rule)]
    return {_json_type(value) for value in values if validator.is_valid(value)}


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
          max_tokens: 8192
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
          only if the text gives the release time and shows that it comes from a primary source
          of that version. The license is only a record, so never refuse a pin for its license
          or for a missing one. Name the deciding fact as the reason. Take facts about the
          package only from the given text.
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
          max_tokens: 8192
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
          max_tokens: 8192
        retries: 1
    """
    path = _reviewed_config("agents/review-triager.yaml", reviewed)
    _check_agent_spec(path, "severity", "file_path", "blocking", "rationale")


@pytest.mark.parametrize("name", AGENT_ANSWERS)
@_hide_values
def test_l3_agent_spec_tries_the_banked_gateway_once(name: str) -> None:
    """After a 500, the SDK must not ask again. The request must carry the schema of the spec."""
    spec = _load(f"agents/{name}.yaml")
    # Any other key could change the requests. `capabilities` can add retries or another model.
    assert set(spec) == {
        *("instructions", "model", "model_settings", "name", "output_schema", "retries"),
    }
    provider = {
        "name": "banked-gateway",
        "base_url": "http://127.0.0.1:20128/v1",
        "api_key": {"env": "OMNIROUTE_MASTER_API_KEY"},
    }
    assert spec["model"] == {
        "name": "openai-chat:gemini/gemini-4-hydrogen",
        "provider": {"OpenAICompatible": provider},
    }
    # Compared as JSON text, because Python treats False == 0 and True == 1.
    limits = json.dumps([spec["retries"], spec["model_settings"]], sort_keys=True)
    assert limits == '[1, {"max_retries": 0, "max_tokens": 8192, "timeout": 300}]'
    code = """
        import json, os, sys
        import httpx2
        from pydantic_ai import Agent
        from pydantic_ai.exceptions import ModelHTTPError

        def refuse_network(event, args):
            if event in ("socket.connect", "socket.getaddrinfo"):
                raise RuntimeError(f"Unexpected network access: {event}")

        async def answer_500(transport, request):
            body = json.loads(request.content)
            sent.append([
                str(request.url),
                request.extensions["timeout"]["read"],
                body["tools"],
                body.get("max_completion_tokens"),
                "max_tokens" in body,
            ])
            return httpx2.Response(500)

        os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
        os.environ["OMNIROUTE_MASTER_API_KEY"] = "placeholder"
        sent = []
        # Only the transport is replaced, so the request comes from the model and provider of the
        # spec. If the SDK ever uses another transport, the hook stops it.
        sys.addaudithook(refuse_network)
        httpx2.AsyncHTTPTransport.handle_async_request = answer_500
        try:
            Agent.from_file(sys.argv[1]).run_sync("Check.")
        except ModelHTTPError as exc:
            assert exc.status_code == 500
        else:
            raise AssertionError("The SDK must report the 500")
        print(json.dumps(sent))
    """
    requests = json.loads(_run_isolated(code, str(CONFIGS / f"agents/{name}.yaml")))
    assert len(requests) == 1
    [[url, read_timeout, [tool], max_completion_tokens, has_max_tokens]] = requests
    assert url == "http://127.0.0.1:20128/v1/chat/completions"
    assert read_timeout == 300
    assert tool["function"]["parameters"] == spec["output_schema"]
    assert max_completion_tokens == 8192
    assert has_max_tokens is False


@pytest.mark.parametrize("name", AGENT_ANSWERS)
@_hide_values
def test_l3_output_schema_accepts_only_complete_answers(name: str) -> None:
    assert set(AGENT_ANSWERS) == {path.stem for path in (CONFIGS / "agents").glob("*.yaml")}
    # Pydantic AI does not check an answer against this schema (ADR-0004), so this uses jsonschema.
    validator, answers = _answer_validator(name), AGENT_ANSWERS[name]
    fields = _load(f"agents/{name}.yaml")["output_schema"]["properties"]

    def broken_rules(candidate: object) -> set[object]:
        return {error.validator for error in validator.iter_errors(candidate)}

    assert not [value for value in JSON_VALUES if validator.is_valid(value)]
    for answer in answers:
        assert set(answer) == set(fields)
        assert broken_rules(answer) == set()
        assert "additionalProperties" in broken_rules(answer | {"extra": ""})
        for field, rule in fields.items():
            # The answers must show every type that the rule accepts. Trying wrong values instead
            # would miss some, such as a number that is only accepted from 5 up.
            assert _accepted_types(rule) == {_json_type(other[field]) for other in answers}
            assert "required" in broken_rules({k: v for k, v in answer.items() if k != field})


@pytest.mark.parametrize(
    ("rule", "types"),
    [
        ({"type": ["string", "integer"], "minimum": 5}, {"string", "integer"}),
        ({"allOf": [{"type": ["string", "integer"]}, {"minimum": 5}]}, {"string", "integer"}),
        ({"allOf": [{"type": "string"}, {"maxLength": 500}]}, {"string"}),
        ({"allOf": [{"enum": ["a", 7]}]}, {"string", "integer"}),
        ({"anyOf": [{"type": "string"}, {"type": "null"}]}, {"string", "null"}),
        ({"anyOf": [{"enum": ["a", 1.5]}, False]}, {"string", "number"}),
        ({"enum": [1.0, {"enum": 5}]}, {"integer", "object"}),
        ({"maxLength": 500}, set(JSON_TYPES)),
    ],
)
def test_l3_accepted_types_of_a_field_rule(rule: dict[str, Any], types: set[str]) -> None:
    assert _accepted_types(rule) == types


@_hide_values
def test_l3_triager_accepts_only_the_severities_of_the_review_contract() -> None:
    schema = _load("agents/review-triager.yaml")["output_schema"]
    review = (REPO_ROOT / "REVIEW.md").read_text(encoding="utf-8")
    severities = re.findall(r"^- \*\*`(P\d)`:\*\*", review, re.MULTILINE)
    assert schema["properties"]["severity"]["enum"] == severities == ["P0", "P1", "P2"]
    validator, answers = _answer_validator("review-triager"), AGENT_ANSWERS["review-triager"]
    # The test above accepts P0 and P1 as blocking and P2 as not blocking.
    assert [answer["severity"] for answer in answers] == severities
    for severity in ("P3", "p1", "P1 ", "INFO", ""):
        for answer in answers:
            assert not validator.is_valid(answer | {"severity": severity})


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


@_hide_values
def test_l9_collector_is_published_on_loopback_and_exports_only_to_mlflow() -> None:
    """Inside its container, the collector listens on its own hostname (ADR-0009), not on loopback.

    The loopback address is in the port list of the Compose file.
    """
    # The whole file, because many other keys can open a port or send data elsewhere.
    assert _load("observability/otel-collector.yaml") == {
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
    compose = _load("observability/compose.yaml")
    service, mlflow = compose["services"]["otel-collector"], compose["services"]["mlflow"]
    # Any other key could change the network, the command or the environment of the collector.
    assert set(compose) == {"name", "services", "volumes", "secrets"}
    assert set(service) == {
        *("cap_drop", "cpus", "depends_on", "environment", "hostname", "image", "logging"),
        *("mem_limit", "pids_limit", "ports", "read_only", "restart", "security_opt", "volumes"),
    }
    assert service["environment"] == {"GOMEMLIMIT": "600MiB"}
    assert service["ports"] == [
        {"host_ip": "127.0.0.1", "published": "4317", "target": 4317},
        {"host_ip": "127.0.0.1", "published": "4318", "target": 4318},
    ]
    assert service["volumes"] == ["./otel-collector.yaml:/etc/otelcol/config.yaml:ro"]
    assert (service["hostname"], mlflow["hostname"]) == ("otel-collector", "mlflow")
    assert {"--host=mlflow", "--port=5000"} <= set(mlflow["command"])


@_hide_values
def test_l9_dashboard_only_reads_through_the_read_only_datasource() -> None:
    """A keyword search can miss a write. The grants in `init.sql` are the real protection."""
    dashboard = _load("observability/grafana/dashboards/l10-overview.json")
    [provider] = _load("observability/grafana/dashboards.yaml")["providers"]
    assert dashboard["editable"] is False and provider["allowUiUpdates"] is False
    [source] = _load("observability/grafana/datasource.yaml")["datasources"]
    assert source["uid"] == "l10-postgres" and source["editable"] is False
    # The grants apply only to this user in this database.
    assert (source["url"], source["user"]) == ("postgres:5432", "grafana_ro")
    assert source["jsonData"]["database"] == "l10"
    # Grafana would also load a second datasource or dashboard from these folders.
    provisioning = "/etc/grafana/provisioning"
    overview = "dashboards/l10-overview.json"
    assert _load("observability/compose.yaml")["services"]["grafana"]["volumes"] == [
        "grafana:/var/lib/grafana",
        f"./grafana/datasource.yaml:{provisioning}/datasources/l10.yaml:ro",
        f"./grafana/dashboards.yaml:{provisioning}/dashboards/l10.yaml:ro",
        f"./grafana/{overview}:{provisioning}/dashboards/json/l10-overview.json:ro",
    ]
    # Variables and annotations can run SQL outside a panel.
    assert dashboard["templating"]["list"] == dashboard["annotations"]["list"] == []
    targets = [target for found in _find(dashboard, "targets") for target in found]
    assert targets and all({"datasource", "rawSql"} <= set(target) for target in targets)
    for reference in _find(dashboard, "datasource"):
        assert reference == {"type": source["type"], "uid": source["uid"]}
    writes = r"\b(ALTER|CREATE|DELETE|DROP|GRANT|INSERT|INTO|REVOKE|TRUNCATE|UPDATE)\b"
    for query in _find(dashboard, "rawSql"):
        assert query.startswith("SELECT ") and ";" not in query
        assert re.search(writes, query, re.IGNORECASE) is None


@pytest.mark.parametrize(
    "comment",
    [
        "-- ENV L10_ADMIN_PASSWORD Example-Only!",
        "-- ALTER ROLE postgres PASSWORD $$ Example-Only! $$;",
        "-- The password is changeme",
        "-- Reader password, do not commit: 505c33a1",
        "-- The password comes from the Compose secret.\n\n-- The old one was changeme.",
        f"-- {'3e74' * 8}",
        f"-- {'3e74' * 5}\n-- {'3e74' * 11}",
        f"-- Do not commit {'3e74' * 10}",
        f"-- Do not commit {'3e74' * 10}\n-- {'3e74' * 6}",
        f"-- Fixed in {'3e74' * 10}.\nBEGIN;\n-- -- {'3e74' * 6}",
        f"-- Fixed in {'3e74' * 10}.\n-- 3e743e74",
        f"-- Fixed in {'3e74' * 10}...",
        f"-- The old secret starts with {'3e74' * 10}...",
        f"-- The old secret is in {'3e74' * 10}",
        f"-- The old secret is {'3E74' * 8}",
        f"-- The old secret is sha256:{'3e74' * 16}",
        f"-- The old secret is postgres:18.1@sha256:{'3e74' * 17}",
    ],
)
def test_l9_a_password_in_an_sql_comment_is_found(comment: str) -> None:
    assert _give_a_password_away(f"BEGIN;\n{comment}\nCOMMIT;\n")


@pytest.mark.parametrize(
    "comment",
    [
        "-- The password comes from the Compose secret.",
        "-- The password comes from\n  --   the Compose secret.",
        f"-- Fixed in {'3e74' * 10}.",
        f"-- By default, every role can connect (see commit {'3e74' * 10}).",
        f"-- The image is postgres:18.1@sha256:{'3e74' * 16}.",
        "",
    ],
)
def test_l9_a_harmless_sql_comment_is_accepted(comment: str) -> None:
    assert not _give_a_password_away(f"BEGIN;\n{comment}\nCOMMIT;\n")


@_hide_values
def test_l9_postgres_reader_is_limited_and_gets_its_password_from_a_secret() -> None:
    text = (CONFIGS / "observability/postgres/init.sql").read_text(encoding="ascii")
    assert not _give_a_password_away(text)
    lines = text.split("\n")
    comments = [line for line in lines if line.lstrip().startswith("--")]
    code = "\n".join(line for line in lines if line not in comments)
    # Every statement, because many others could give the reader more rights. A comment that does
    # not have its own line changes a statement.
    assert [" ".join(statement.split()) for statement in code.split(";")] == [
        r"\set ON_ERROR_STOP on \set reader_password `cat /run/secrets/l10_reader_password` BEGIN",
        "SET LOCAL l10.reader_password = :'reader_password'",
        "DO $$ BEGIN IF current_setting('l10.reader_password') !~ '^[0-9a-f]{64}$' THEN "
        "RAISE EXCEPTION 'l10_reader_password must be the output of: openssl rand -hex 32'",
        "END IF",
        "END $$",
        "REVOKE ALL ON DATABASE l10 FROM PUBLIC",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        "REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC",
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
        "ALTER DEFAULT PRIVILEGES FOR ROLE l10_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",
        "ALTER ROLE grafana_ro SET temp_file_limit = '1GB'",
        "ALTER ROLE grafana_ro SET default_transaction_read_only = on",
        "ALTER ROLE grafana_ro SET statement_timeout = '30s'",
        "ALTER ROLE postgres PASSWORD NULL",
        "COMMIT",
        "",
    ]
    compose = _load("observability/compose.yaml")
    assert compose["secrets"] == {
        "l10_admin_password": {"environment": "L10_ADMIN_PASSWORD"},
        "l10_reader_password": {"environment": "L10_READER_PASSWORD"},
    }
    # Only PostgreSQL may see the administrator password (ADR-0009).
    services = compose["services"]
    assert {name: s["secrets"] for name, s in services.items() if "secrets" in s} == {
        "postgres": ["l10_admin_password", "l10_reader_password"],
        "grafana": ["l10_reader_password"],
    }
    # A service could also get a password from the variable that fills the secret.
    assert not re.search("L10_(ADMIN|READER)_PASSWORD", json.dumps(services))
    assert not any("env_file" in service for service in services.values())
    # With POSTGRES_HOST_AUTH_METHOD, the server could accept a login without a password.
    assert services["postgres"]["environment"] == {
        "POSTGRES_DB": "l10",
        "POSTGRES_PASSWORD_FILE": "/run/secrets/l10_admin_password",
    }
    assert services["postgres"]["command"] == ["postgres", "-c", "listen_addresses=postgres"]
    # PostgreSQL would also run a second script from that folder.
    assert services["postgres"]["volumes"] == [
        "postgres:/var/lib/postgresql",
        "./postgres/init.sql:/docker-entrypoint-initdb.d/init.sql:ro",
    ]
    [source] = _load("observability/grafana/datasource.yaml")["datasources"]
    assert source["secureJsonData"] == {"password": "$__file{/run/secrets/l10_reader_password}"}
