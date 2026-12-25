"""Contract tests for ADR-0004 to ADR-0006: the MCP SDK, the XERJ settings, and the evidence tables.

The SDK tests run in isolated `python -I -B` child processes, where an audit hook refuses every IP
socket and every name lookup. The hook sees only the Python code of the process that installs it, so
it is not an OS-level network sandbox.

The other tests compare exact, reviewed values, because no pattern can tell what a sentence or an
argument means. Versions come from `UPSTREAM_MANIFEST.toml`, so an update has to change the ADR and
the manifest together. The comments and docstrings below say what is compared. All other text of the
ADRs is left to the review. None of the tests runs the real `xerj`, because CI does not install it.
ADR-0006 has the measurements with the real binary.
"""

import datetime
import json
import re
import shlex
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from test_harness_contracts import (
    ALLOWED_HOSTS,
    FORBIDDEN_PORTS,
    HIDDEN_MARKDOWN_RE,
    REPO_ROOT,
    XERJ_INSTALL,
    _extract_evidence_section,
    _loads_json_strict,
)
from test_sdk_contracts import _run_isolated

MANIFEST = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))
MCP_JSON = (REPO_ROOT / ".mcp.json").read_text(encoding="utf-8")
XERJ_NODE = (REPO_ROOT / "configs/memory/xerj.sota-harness.toml").read_text(encoding="utf-8")

# asyncio wakes its loop through a pair of Unix sockets, the only sockets allowed here. There is no
# audit event for `listen`, `accept`, `send`, or `recv`, so an IP socket is refused when it is made.
REFUSE_NETWORK = """
import socket, sys

network = []

def refuse_network(event, args):
    local = event == "socket.__new__" and args[1] == socket.AF_UNIX
    if event.startswith("socket.") and not local:
        network.append(event)
        raise RuntimeError(f"Unexpected network access: {event}")

sys.addaudithook(refuse_network)
"""
MCP_SERVER = """
import os
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel

class Pin(BaseModel):
    package: str
    major: int

server = MCPServer("sota-harness", version="1.0.0")

@server.tool()
def parse_pin(package: str, version: str) -> Pin:
    return Pin(package=package, major=int(version.partition(".")[0]))

@server.tool()
def started_with() -> dict[str, list[str] | dict[str, str]]:
    return {"args": sys.argv[1:], "env": dict(os.environ), "network": network}
"""
MCP_CLIENT = """
import anyio
from mcp import Client

async def check(server, mode, revision):
    # A lost reply would otherwise hang the test.
    with anyio.fail_after(120):
        async with Client(server, mode=mode) as client:
            assert client.protocol_version == revision
            assert client.server_info.name == "sota-harness"
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
            assert set(tools) == {"parse_pin", "started_with"}
            assert set(tools["parse_pin"].input_schema["required"]) == {"package", "version"}
            pin = {"package": "mcp", "version": "2.3.0"}
            good = await client.call_tool("parse_pin", pin)
            assert good.is_error is False
            assert good.structured_content == {"package": "mcp", "major": 2}
            # A missing argument, an exception in the tool, and a tool that does not exist.
            for name, arguments in (
                ("parse_pin", {"package": "mcp"}),
                ("parse_pin", pin | {"version": "latest"}),
                ("no_such_tool", {}),
            ):
                bad = await client.call_tool(name, arguments)
                assert bad.is_error is True and bad.structured_content is None
            return (await client.call_tool("started_with", {})).structured_content
"""
# The newest revision of each kind of handshake. ADR-0005 names both.
MCP_REVISIONS = {"legacy": "2025-11-25", "auto": "2026-07-28"}

ADRS = {"L3_L4": "ADR-0004", "L5": "ADR-0005", "L6": "ADR-0006"}
# How the last cell of a row starts, for each list in the manifest.
VERDICTS = {
    "winners": "Adopted.",
    "candidates_not_adopted": "Candidate, not adopted.",
    "rejected": "Rejected.",
    "non_osi_excluded": "Excluded.",
}


def _github(name: str, spdx: str, path: str = "", pin: str = "") -> tuple[str, str, str]:
    return f"[{name}](https://github.com/{name}{path})", spdx, pin


XERJ_SOURCE = "https://github.com/xerj-org/xerj/blob/v{}"
XERJ_CRATES = f"{XERJ_SOURCE}/engine/crates"
# The first two cells of the row of each upstream in the manifest, and the key of its version there.
# `{}` stands for that version.
UPSTREAMS = {
    "L3_L4": {
        "pydantic/pydantic-ai": _github(
            "pydantic/pydantic-ai", "MIT", "/releases/tag/v{}", "pydantic_ai_slim"
        ),
        "dbos-inc/dbos-transact-py": _github(
            "dbos-inc/dbos-transact-py", "MIT", "/releases/tag/{}", "dbos"
        ),
        "google/adk-python": _github("google/adk-python", "Apache-2.0"),
        "temporalio/temporal": _github("temporalio/temporal", "MIT"),
        "aaif-goose/goose": _github("aaif-goose/goose", "Apache-2.0"),
        "OpenHands/OpenHands": _github("OpenHands/OpenHands", "MIT"),
        "openai/symphony": _github("openai/symphony", "Apache-2.0"),
        "pydantic-ai-pax": (
            "[pydantic-ai-pax](https://pypi.org/project/pydantic-ai-pax/)",
            "MIT",
            "",
        ),
        "langchain": _github("langchain-ai/langchain", "MIT"),
        "langgraph": _github("langchain-ai/langgraph", "MIT"),
        "crewai": _github("crewAIInc/crewAI", "MIT"),
        "autogen": _github("microsoft/autogen", "CC-BY-4.0 (docs), MIT (code)"),
        "semantic-kernel": _github("microsoft/semantic-kernel", "MIT"),
        "restatedev/restate": _github("restatedev/restate", "BUSL-1.1"),
    },
    "L5": {
        "modelcontextprotocol/python-sdk": _github(
            "modelcontextprotocol/python-sdk", "MIT", "/releases/tag/v{}", "mcp"
        ),
        "modelcontextprotocol/typescript-sdk": _github(
            "modelcontextprotocol/typescript-sdk", "MIT, moving to Apache-2.0"
        ),
        "agentgateway/agentgateway": _github(
            "agentgateway/agentgateway", "Apache-2.0", "/releases/tag/v{}", "agentgateway"
        ),
        "a2aproject/A2A": _github("a2aproject/A2A", "Apache-2.0", "/releases/tag/v1.0.1"),
        "litellm": _github(
            "BerriAI/litellm", "MIT outside `litellm/enterprise/`, per its `LICENSE` file"
        ),
        "tensorzero": _github("tensorzero/tensorzero", "Apache-2.0"),
        "Portkey-AI/gateway": _github("Portkey-AI/gateway", "MIT"),
        "CLIProxyAPI": _github("router-for-me/CLIProxyAPI", "MIT"),
    },
    "L6": {
        "DeusData/codebase-memory-mcp": _github(
            "DeusData/codebase-memory-mcp", "MIT", "/releases/tag/v{}", "codebase_memory_mcp"
        ),
        "xerj-org/xerj": _github(
            "xerj-org/xerj",
            "Apache-2.0 (engine source); proprietary model crates in the prebuilt binary",
            "/releases/tag/v{}",
            "xerj",
        ),
        "gastownhall/beads": _github("gastownhall/beads", "MIT"),
        "hindsightai/hindsight": _github("hindsightai/hindsight", "MIT"),
        "lancedb/lancedb": _github("lancedb/lancedb", "Apache-2.0"),
        "mksglu/context-mode": _github("mksglu/context-mode", "Elastic-2.0"),
    },
}
# The same for the rows about documents.
DOCUMENTS = {
    "L3_L4": [],
    "L5": [
        (
            "[agentgateway API key authentication](https://agentgateway.dev/docs/standalone/latest/"
            "documentation/configuration/security/authentication/apikey-authn/)",
            "Vendor docs",
            "",
        )
    ],
    "L6": [
        (
            f"[XERJ external embeddings]({XERJ_SOURCE}/docs/examples/external-embeddings/"
            "README.md)",
            "Apache-2.0",
            "xerj",
        ),
        (
            f"[XERJ local key discovery]({XERJ_CRATES}/xerj-common/src/localauth.rs)",
            "Apache-2.0",
            "xerj",
        ),
        (
            f"[XERJ rerank switch]({XERJ_SOURCE}/docs/RERANK.md?plain=1#L92)",
            "Apache-2.0",
            "xerj",
        ),
        (
            f"[XERJ autostart]({XERJ_SOURCE}/docs/LOCAL_NODE.md?plain=1#L29-L50) and "
            f"[feedback]({XERJ_CRATES}/xerj-mcp/src/lib.rs#L250-L261) flags",
            "Apache-2.0",
            "xerj",
        ),
        (
            "[Fetch standard](https://fetch.spec.whatwg.org/#cors-safelisted-request-header)",
            "Web standard",
            "",
        ),
    ],
}
# The bullet of the decision for each of these lists. Its code spans are the upstreams of its list,
# in any order, and those in `OTHER_SPANS`.
BULLETS = {
    "candidates_not_adopted": "- **Tracked Candidates (Not Adopted Yet):**",
    "rejected": "- **Rejected:**",
    "non_osi_excluded": "- **Excluded (Non-OSI):**",
}
OTHER_SPANS = {
    ("L3_L4", "rejected"): ["BUSL-1.1"],
    ("L6", "non_osi_excluded"): ["Elastic-2.0", "0.9.18", "xerj"],
}
# The facts of each decision, in this order: every link and other URL, code span like `owner/name`,
# number with a dot (also in addresses and in the "1.2 million" of ADR-0005), and `rc` number, and
# every upstream of the layer and license in `LICENSES`. The code spans of the three bullets above
# are not repeated here. If a version changes, check the sentence around it again.
GATEWAY_SOURCE = (
    "https://github.com/agentgateway/agentgateway/blob/v{agentgateway}/crates/agentgateway/src"
)
DECISIONS = {
    "L3_L4": [
        "pydantic/pydantic-ai",
        "{pydantic_ai_slim}",
        "MIT",
        "dbos-inc/dbos-transact-py",
        "{dbos}",
        "MIT",
        "https://pydantic.dev/docs/ai/core-concepts/agent-spec/",
        "127.0.0.1",
        "127.0.0.1",
        "https://docs.dbos.dev/python/reference/configuration",
        "configs/workflows",
        "configs/workflows",
    ],
    "L5": [
        "modelcontextprotocol/python-sdk",
        "{mcp}",
        "modelcontextprotocol/typescript-sdk",
        "{mcp}",
        "http://127.0.0.1:9210",
        "127.0.0.1:20128",
        "agentgateway/agentgateway",
        "v{agentgateway}",
        "Apache-2.0",
        "127.0.0.1:15020",
        "127.0.0.1:15021",
        "127.0.0.1",
        "0.0.0.0",  # noqa: S104 - The upstream default that the gateway config turns off.
        "{agentgateway}",
        "v{agentgateway}",
        "1.2",
        "127.0.0.1:4318",
        f"{GATEWAY_SOURCE}/http/session.rs",
        f"{GATEWAY_SOURCE}/telemetry/log.rs#L2093-L2109",
        f"{GATEWAY_SOURCE}/telemetry/semconv.rs",
        f"{GATEWAY_SOURCE}/telemetry/trc.rs#L317-L325",
        f"{GATEWAY_SOURCE}/proxy/httpproxy.rs#L4992-L5011",
        f"{GATEWAY_SOURCE}/proxy/httpproxy.rs#L1509-L1549",
        f"{GATEWAY_SOURCE}/telemetry/log.rs#L552-L577",
        "{agentgateway}",
        "0.128.0",
        "127.0.0.1:20128:127.0.0.1:20128",
    ],
    "L6": [
        "DeusData/codebase-memory-mcp",
        "MIT",
        "{codebase_memory_mcp}",
        "xerj-org/xerj",
        "Apache-2.0",
        "{xerj}",
        "http://127.0.0.1:9210",
        "127.0.0.1",
        "http://127.0.0.1:9210/v1/embedding/identity",
        "{xerj_short}",
        "http://127.0.0.1:9210/v1/embedding/identity?index=sota-harness-docs",
        "http://127.0.0.1:11434/v1/embeddings",
        "{xerj_short}",
        "http://127.0.0.1:9210",
        "http://localhost:9200",
        "http://localhost:9200",
        "text/plain",
        "v{codebase_memory_mcp}",
        "v{codebase_memory_mcp}",
        "logs/daemon-conflicts.ndjson",
        "logs/activation-events.ndjson",
        "rc.101",
        "{xerj}",
        "https://github.com/xerj-org/xerj",
        "v{xerj}",
        "https://github.com/xerj-org/xerj/blob/v{xerj}/README.md?plain=1#L838-L847",
    ],
}
LICENSES = {"BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT"}
FACT_RE = re.compile(
    r"(?P<url>https?://[^\s)`\"]+)|(?<=`)(?P<name>[\w.-]+/[\w.-]+)(?=`)|(?P<word>[\w./:+-]+)"
)
NUMBER_RE = re.compile(r"(?i)\d\.\d|\brc\W?\d")
LINK_RE = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")
ADVISORY_RE = re.compile(r"(?i)\b(?:CVE|GHSA|MAL|PYSEC)-[\w-]+")
ADVISORY_ID_RE = re.compile(r"(?:CVE|MAL|PYSEC)-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}")
UTC = r"`(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)`"
COOLDOWN_RE = re.compile(rf"\(on PyPI {UTC}\)(?: clears the 7-day cooldown)? at {UTC}")
# What `.mcp.json` and the config of the XERJ node have to be, as ADR-0005 and ADR-0006 say.
CBM_STORE = "${HOME}/.cache/cbm-sota-harness"
XERJ_ARGS = ["mcp", "--no-autostart", "--disable-feedback"]
XERJ_URL = "http://127.0.0.1:9210"
OLLAMA_URL = "http://127.0.0.1:11434/v1/embeddings"
EXPECTED_MCP_JSON = {
    "mcpServers": {
        "codebase-memory-mcp": {
            "type": "stdio",
            "command": "codebase-memory-mcp",
            "args": [],
            "env": {"CBM_CACHE_DIR": CBM_STORE, "CBM_RUNTIME_DIR": CBM_STORE},
        },
        "xerj": {
            "type": "stdio",
            "command": "xerj",
            "args": XERJ_ARGS,
            "env": {"XERJ_URL": XERJ_URL},
        },
    }
}
EXPECTED_XERJ_NODE: dict[str, dict[str, Any]] = {
    "embedding": {
        "mode": "proxy",
        "default_endpoint": OLLAMA_URL,
        "default_model": MANIFEST["frontier_models"]["local_embedding_only"],
    },
    "rerank": {"enabled": False},
}


def test_l5_mcp_sdk_round_trip_in_process() -> None:
    code = """
import json
from importlib.metadata import version

pin, revisions = sys.argv[1], json.loads(sys.argv[2])
assert (version("mcp"), version("mcp-types")) == (pin, pin)
for mode, revision in revisions.items():
    anyio.run(check, server, mode, revision)
assert network == []
# Without this, a hook that never fires would look the same as no network access.
for access in (socket.socket, lambda: socket.getaddrinfo("127.0.0.1", 9)):
    try:
        access()
    except RuntimeError:
        continue
    raise AssertionError("The hook must refuse network access")
assert network == ["socket.__new__", "socket.getaddrinfo"]
"""
    for revision in MCP_REVISIONS.values():
        assert f"`{revision}`" in _adr("L5"), f"ADR-0005 must name the revision {revision}"
    pin = MANIFEST["layers"]["L5"]["pins"]["mcp"]
    program = REFUSE_NETWORK + MCP_SERVER + MCP_CLIENT + code
    _run_isolated(program, pin, json.dumps(MCP_REVISIONS))


def test_l5_mcp_sdk_starts_the_tracked_xerj_entry_over_stdio(tmp_path: Path) -> None:
    """Start the `xerj` entry of `.mcp.json` with a stand-in that reports how it was started."""
    entry = json.loads(MCP_JSON)["mcpServers"]["xerj"]
    server = tmp_path / "server.py"
    server.write_text(f"{REFUSE_NETWORK}{MCP_SERVER}\nserver.run('stdio')\n", encoding="utf-8")
    stand_in = tmp_path / "bin" / entry["command"]
    stand_in.parent.mkdir()
    start = shlex.join([sys.executable, "-I", "-B", str(server)])
    stand_in.write_text(f'#!/bin/sh\nexec {start} "$@"\n', encoding="utf-8")
    stand_in.chmod(0o700)
    code = """
import json, os
from mcp import StdioServerParameters

folder, entry, revisions = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])
os.environ.update(PATH=folder, OPENAI_API_KEY="placeholder", XERJ_AUTH="placeholder")
assert entry.pop("type") == "stdio"
started = {}

async def start(mode, revision):
    started[mode] = await check(StdioServerParameters(**entry), mode, revision)

async def main():
    async with anyio.create_task_group() as group:
        for item in revisions.items():
            group.start_soon(start, *item)

anyio.run(main)
assert network == []
print(json.dumps(started))
"""
    program = REFUSE_NETWORK + MCP_CLIENT + code
    output = _run_isolated(
        program, str(stand_in.parent), json.dumps(entry), json.dumps(MCP_REVISIONS)
    )
    started = json.loads(output)
    assert set(started) == set(MCP_REVISIONS)
    for process in started.values():
        assert process["network"] == []
        assert process["args"] == XERJ_ARGS
        assert process["env"]["XERJ_URL"] == XERJ_URL
        # The SDK passes on only a few harmless variables, so no key of the caller gets through.
        assert not {"OPENAI_API_KEY", "XERJ_AUTH"} & set(process["env"])


def _leaves(value: object, path: tuple[str, ...] = ()) -> dict[tuple[str, ...], str]:
    """Return the JSON text of every value that is not in a table, by its path.

    JSON text, because Python treats False == 0. A list and an empty table count as one value.
    """
    if isinstance(value, dict) and value:
        return {k: v for name in value for k, v in _leaves(value[name], (*path, name)).items()}
    return {path: json.dumps(value)}


def _differences(found: object, expected: object) -> set[str]:
    """Return the path of every value that is missing, added, or changed."""
    old, new = _leaves(expected), _leaves(found)
    return {"/".join(path) for path in old | new if old.get(path) != new.get(path)}


def _mcp_differences(text: str) -> set[str]:
    return _differences(_loads_json_strict(text, ".mcp.json"), EXPECTED_MCP_JSON)


def _node_differences(text: str) -> set[str]:
    node = tomllib.loads(text)
    # The timeout is the one setting that has nothing to do with where text goes.
    node.get("embedding", {}).pop("timeout_ms", None)
    return _differences(node, EXPECTED_XERJ_NODE)


def test_l6_tracked_search_configs_stay_local() -> None:
    assert _mcp_differences(MCP_JSON) == set()
    assert _node_differences(XERJ_NODE) == set()
    for url in map(urlsplit, (XERJ_URL, OLLAMA_URL)):
        assert url.scheme == "http" and url.hostname in ALLOWED_HOSTS
        assert url.port and url.port not in FORBIDDEN_PORTS
    # The node of ADR-0006, and not the one on port 9200 that other workspaces share.
    bind, port = re.findall(r"--(?:bind|port) (\S+)", XERJ_INSTALL)
    assert f"http://{bind}:{port}" == XERJ_URL
    # These sentences of the ADRs give the same values.
    model = EXPECTED_XERJ_NODE["embedding"]["default_model"]
    for name, sentence in (
        ("L5", f"`xerj` (`{' '.join(XERJ_ARGS[1:])}`, `XERJ_URL={XERJ_URL}`)"),
        ("L6", f"loopback-only node at `{XERJ_URL}`, which `.mcp.json` sets as `XERJ_URL`"),
        ("L6", '- `mode = "proxy"` in that file sends every `semantic_text` field, at ingest and'),
        ("L6", f"only to local Ollama at `{OLLAMA_URL}` with `{model}`"),
        ("L6", "`[rerank] enabled = false` in that file forbids it"),
        ("L6", f"sets `CBM_CACHE_DIR` and `CBM_RUNTIME_DIR` together to `{CBM_STORE}`"),
    ):
        assert _adr(name).count(sentence) == 1, sentence


@pytest.mark.parametrize(
    ("old", "new", "changes"),
    [
        ('"mcp",\n        "--no-autostart",', '"mcp",', {"xerj/args"}),
        (
            '"--no-autostart",\n        "--disable-feedback"',
            '"--no-autostart"',
            {"xerj/args"},
        ),
        ('"--disable-feedback"', '"--disable-feedback", "--http"', {"xerj/args"}),
        ('"args": []', '"args": ["--host", "192.0.2.1"]', {"codebase-memory-mcp/args"}),
        ('"args": []', '"args": ["--cdp-port=9223"]', {"codebase-memory-mcp/args"}),
        (
            '"CBM_RUNTIME_DIR"',
            '"CBM_RUNTIME"',
            {f"codebase-memory-mcp/env/CBM_RUNTIME{s}" for s in ("", "_DIR")},
        ),
        ('"XERJ_URL"', '"XERJ_AUTH": "placeholder", "XERJ_URL"', {"xerj/env/XERJ_AUTH"}),
        ('"command": "xerj"', '"command": "xerj-mcp"', {"xerj/command"}),
        ('"command": "xerj"', '"url": "https://example.org", "command": "xerj"', {"xerj/url"}),
        (
            '"type": "stdio",\n      "command": "xerj"',
            '"type": "http",\n      "command": "xerj"',
            {"xerj/type"},
        ),
        ("127.0.0.1:9210", "127.0.0.1:9200", {"xerj/env/XERJ_URL"}),
        ("127.0.0.1:9210", "192.0.2.1:9210", {"xerj/env/XERJ_URL"}),
        ("127.0.0.1:9210", "127.0.0.1:9210@example.org", {"xerj/env/XERJ_URL"}),
        ('"xerj": {', '"third": {},\n    "xerj": {', {"third"}),
        ('"mcpServers"', '"inputs": [], "mcpServers"', {"inputs"}),
        (
            '"XERJ_URL": "http://127.0.0.1:9210"',
            '"XERJ_URL/": "http://127.0.0.1:9210"',
            {"xerj/env/XERJ_URL", "xerj/env/XERJ_URL/"},
        ),
    ],
)
def test_l6_a_changed_mcp_entry_is_found(old: str, new: str, changes: set[str]) -> None:
    assert MCP_JSON.count(old) == 1
    paths = {
        path.removeprefix("mcpServers/") for path in _mcp_differences(MCP_JSON.replace(old, new))
    }
    assert paths == changes


@pytest.mark.parametrize(
    ("old", "new", "changes"),
    [
        ("enabled = false", "enabled = true", {"rerank/enabled"}),
        ("enabled = false", 'enabled = "false"', {"rerank/enabled"}),
        ("enabled = false", "enabled = 0", {"rerank/enabled"}),
        ("[rerank]\nenabled = false", "", {"rerank/enabled"}),
        ("enabled = false", 'enabled = false\napi_key = "x"', {"rerank/api_key"}),
        ("enabled = false", "enabled = false\n[rerank.cohere]", {"rerank/cohere"}),
        (
            "enabled = false",
            "enabled = false\n[wal_tap]\nenabled = true",
            {"wal_tap/enabled"},
        ),
        ('mode = "proxy"', 'mode = "auto"', {"embedding/mode"}),
        ("http://127.0.0.1:11434", "https://example.org", {"embedding/default_endpoint"}),
        ("127.0.0.1:11434", "127.0.0.1:20128", {"embedding/default_endpoint"}),
        ("default_model", "model", {"embedding/default_model", "embedding/model"}),
    ],
)
def test_l6_a_changed_xerj_node_is_found(old: str, new: str, changes: set[str]) -> None:
    assert XERJ_NODE.count(old) == 1
    assert _node_differences(XERJ_NODE.replace(old, new)) == changes


def _adr(name: str) -> str:
    [path] = (REPO_ROOT / "docs" / "adrs").glob(f"{ADRS[name]}-*.md")
    return path.read_text(encoding="utf-8")


def _version_items(layer: dict[str, Any]) -> list[tuple[str, str]]:
    gateway = [("agentgateway", v) for k, v in layer.items() if k == "agentgateway_version"]
    return [*layer.get("pins", {}).items(), *layer.get("observed_versions", {}).items(), *gateway]


def _versions(layer: dict[str, Any]) -> dict[str, str]:
    return dict(_version_items(layer))


def _rows(adr: str) -> list[tuple[str, ...]]:
    """Return the first three cells and the verdict of each row of the first evidence table."""
    lines = _extract_evidence_section(adr).splitlines()
    start = lines.index("| Upstream | License | Version | Proof / status |")
    rows = []
    for line in lines[start + 2 :]:
        if not line.strip():
            break
        *cells, status = [cell.strip() for cell in line.strip().strip("|").split("|")]
        verdict = next((v for v in VERDICTS.values() if status.startswith(v)), "")
        rows.append((*cells, verdict))
    return rows


def _expected_rows(name: str, layer: dict[str, Any]) -> list[tuple[str, ...]]:
    versions = _versions(layer)
    rows = [
        (*UPSTREAMS[name].get(upstream, (upstream, "not reviewed", "")), verdict)
        for key, verdict in VERDICTS.items()
        for upstream in layer.get(key, [])
    ]
    rows += [(*document, "") for document in DOCUMENTS[name]]
    return [
        (
            first.replace("{}", versions.get(pin, "")),
            spdx,
            f"`{versions.get(pin)}`" if pin else "—",
            verdict,
        )
        for first, spdx, pin, verdict in rows
    ]


def _decision(adr: str, layer: dict[str, Any]) -> tuple[list[str], dict[str, list[str]]]:
    """Return the facts of the decision, as `DECISIONS` lists them, and the spans of each bullet."""
    text = HIDDEN_MARKDOWN_RE.sub(" ", adr)
    text = text.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]
    names = LICENSES | {upstream for key in VERDICTS for upstream in layer.get(key, [])}
    facts: list[str] = []
    spans: dict[str, list[str]] = {key: [] for key in BULLETS}
    for line in text.splitlines():
        for key, start in BULLETS.items():
            if line.startswith(start):
                spans[key] += re.findall(r"`([^`]+)`", line)
                line = re.sub(r"`[^`]+`", "", line)
        for match in FACT_RE.finditer(line):
            fact = match[0].strip(".:")
            if not match["word"] or fact in names or NUMBER_RE.search(fact):
                facts.append(fact)
    return facts, {key: sorted(found) for key, found in spans.items()}


def _expected_decision(name: str, layer: dict[str, Any]) -> tuple[list[str], dict[str, list[str]]]:
    versions = _versions(layer)
    if "xerj" in versions:
        versions["xerj_short"] = versions["xerj"].partition("-")[2] or versions["xerj"]
    bullets = {
        key: sorted([*layer.get(key, []), *OTHER_SPANS.get((name, key), [])]) for key in BULLETS
    }
    return [fact.format(**versions) for fact in DECISIONS[name]], bullets


def _stale_source_links(adr: str, name: str, layer: dict[str, Any]) -> list[str]:
    """Return each GitHub link to a file or folder of a pinned upstream not at the tag of its row.

    After an update, a link to the source of the old version no longer proves anything. Links to
    release pages are not looked at here, because an ADR may name an old release on purpose.
    """
    stale = []
    for first, _, pin in UPSTREAMS[name].values():
        page, _, tag = first.partition("(")[2].rstrip(")").partition("/releases/tag/")
        if pin:
            repo = page.removeprefix("https://github.com/")
            source = re.compile(
                rf"(?i)//(?:github\.com/{repo}/(?:blob|tree|raw|blame)"
                rf"|raw\.githubusercontent\.com/{repo})/(.*)"
            )
            tag = f"{tag.replace('{}', _versions(layer).get(pin, ''))}/"
            urls = re.findall(r"https?://[^\s)`\"]+", adr)
            stale += [u for u in urls if (m := source.search(u)) and not f"{m[1]}/".startswith(tag)]
    return stale


def _wrong_advisories(adr: str) -> set[str]:
    """Return each ID of an advisory that is malformed, has no link, or has the link of another."""
    links = [[set(ADVISORY_RE.findall(part)) for part in link] for link in LINK_RE.findall(adr)]
    wrong = {i for label, url in links if label != url for i in label | url}
    linked = {i for label, url in links if label == url for i in label}
    return wrong | {
        i for i in ADVISORY_RE.findall(adr) if i not in linked or not ADVISORY_ID_RE.fullmatch(i)
    }


def _wrong_cooldowns(adr: str) -> list[str]:
    """Return each cooldown without the time of the upload or with a wrong end.

    All cooldowns have one form. What only looks like one is returned too: another use of the word
    or of "(on PyPI", and any other "at" with a time.
    """
    days = datetime.timedelta(days=MANIFEST["lockfile_cooldown_days"])
    wrong = []
    for match in COOLDOWN_RE.finditer(adr):
        start, end = map(datetime.datetime.fromisoformat, match.groups())
        if end - start != days:
            wrong.append(match[0])
    other = rf"(?i).{{0,20}}(?:cooldown|\(on pypi|\bat {UTC}).{{0,20}}"
    return wrong + [match[0] for match in re.finditer(other, COOLDOWN_RE.sub("", adr))]


def _changes(adr: str, name: str, layer: dict[str, Any]) -> set[str]:
    """Return which comparisons fail.

    Other text is not compared, such as the rest of the last cell of a row, the other tables, and
    the prose of a decision.
    """
    pins = sorted(pin for _, _, pin in UPSTREAMS[name].values() if pin)
    return {
        what
        for what, same in {
            "versions": sorted(pin for pin, _ in _version_items(layer)) == pins,
            "rows": Counter(_rows(adr)) == Counter(_expected_rows(name, layer)),
            "decision": _decision(adr, layer) == _expected_decision(name, layer),
            "winners": set(layer["winners"]) <= set(_decision(adr, layer)[0]),
            "source links": not _stale_source_links(adr, name, layer),
            "advisories": not _wrong_advisories(adr),
            "cooldowns": not _wrong_cooldowns(adr),
        }.items()
        if not same
    }


@pytest.mark.parametrize("name", ADRS)
def test_l3_l6_evidence_tables_match_the_manifest(name: str) -> None:
    adr, layer = _adr(name), MANIFEST["layers"][name]
    # One by one, so that a failure shows the difference.
    assert sorted(_rows(adr)) == sorted(_expected_rows(name, layer))
    assert _decision(adr, layer) == _expected_decision(name, layer)
    assert _stale_source_links(adr, name, layer) == []
    assert _wrong_advisories(adr) == set()
    assert _wrong_cooldowns(adr) == []
    assert _changes(adr, name, layer) == set()


V = {key: v for name in ADRS for key, v in _versions(MANIFEST["layers"][name]).items()}


# The versions come from the manifest, so that an update doesn't break these cases.
@pytest.mark.parametrize(
    ("name", "old", "new", "changes"),
    [
        ("L3_L4", f"| `{V['pydantic_ai_slim']}` |", "| `0.0.1` |", {"rows"}),
        (
            "L3_L4",
            f"/releases/tag/v{V['pydantic_ai_slim']})",
            f"/releases/tag/v{V['pydantic_ai_slim'].replace('.', '-', 1)})",
            {"rows"},
        ),
        ("L3_L4", f"/releases/tag/{V['dbos']})", f"/releases/tag/v{V['dbos']})", {"rows"}),
        (
            "L3_L4",
            f"| MIT | `{V['pydantic_ai_slim']}` |",
            f"| Apache-2.0 | `{V['pydantic_ai_slim']}` |",
            {"rows"},
        ),
        (
            "L3_L4",
            "| [pydantic-ai-pax](https://pypi.org/project/pydantic-ai-pax/)",
            "| [pydantic-ai-pax](https://pypi.org/project/pydantic-ai-slim/)",
            {"rows"},
        ),
        (
            "L3_L4",
            "temporalio/temporal) | MIT | — | Candidate, not adopted.",
            "temporalio/temporal) | MIT | — | Adopted.",
            {"rows"},
        ),
        (
            "L3_L4",
            "| [temporalio/temporal](https://github.com/temporalio/temporal)",
            "| [temporalio/temporal](https://github.com/temporalio/sdk-python)",
            {"rows"},
        ),
        ("L3_L4", "| BUSL-1.1 | — |", "| MIT | — |", {"rows"}),
        (
            "L3_L4",
            f"(`dbos>={V['dbos']}`, `MIT`)",
            f"(`dbos>={V['dbos']}`, `BUSL-1.1`)",
            {"decision"},
        ),
        ("L3_L4", f"[openai]>={V['pydantic_ai_slim']}`", "[openai]>=0.0.1`", {"decision"}),
        ("L3_L4", "- **Rejected:** `langchain`, ", "- **Rejected:** ", {"decision"}),
        ("L3_L4", "- **Rejected:** ", "- **Rejected:** `dbos`, ", {"decision"}),
        ("L3_L4", "- **Rejected:** ", "- **Rejected:** `temporalio/temporal`, ", {"decision"}),
        ("L5", "- **Tracked Candidates (Not Adopted Yet):** `a2aproject/A2A`.", "", {"decision"}),
        ("L5", ", `modelcontextprotocol/typescript-sdk` v2", "", {"decision", "winners"}),
        ("L5", f"`mcp` `{V['mcp']}` speaks", f"`mcp` `{V['mcp']}rc1` speaks", {"decision"}),
        ("L5", f"`{V['agentgateway']}` passes", f"`{V['mcp']}` passes", {"decision"}),
        (
            "L5",
            f"`v{V['agentgateway']}` (`Apache-2.0`)",
            f"`v{V['agentgateway']}` (`MIT`)",
            {"decision"},
        ),
        (
            "L5",
            f"blob/v{V['agentgateway']}/schema/config.md",
            "blob/v0.0.1/schema/config.md",
            {"source links"},
        ),
        (
            "L5",
            f"blob/v{V['agentgateway']}/schema/config.md",
            "tree/v0.0.1/schema",
            {"source links"},
        ),
        ("L5", "(https://osv.dev/vulnerability/MAL-2026-2144)", "", {"advisories"}),
        ("L5", "[GHSA-pr9m-xfj5-j534]", "[GHSA-pr9m-xfj5-j53]", {"advisories"}),
        ("L5", "/GHSA-pr9m-xfj5-j534)", "/GHSA-pr9m-xfj5-j543)", {"advisories"}),
        ("L5", "trc.rs#L317-L325", "trc.rs#L217-L225", {"decision"}),
        ("L5", "`127.0.0.1:4318`", "`127.0.0.1:4317`", {"decision"}),
        (
            "L6",
            "git clone https://github.com/xerj-org/xerj`",
            "git clone https://github.com/xerj/xerj`",
            {"decision"},
        ),
        ("L6", "--url http://127.0.0.1:9210", "--url http://127.0.0.1:9200", {"decision"}),
        (
            "L6",
            "`gastownhall/beads`, ",
            "[x/y](https://github.com/x/y), `gastownhall/beads`, ",
            {"decision"},
        ),
        (
            "L3_L4",
            "- **Rejected:** ",
            "- `x/y` for calls between agents.\n- **Rejected:** ",
            {"decision"},
        ),
        ("L6", "can send field reports", "or `rc.101` can send field reports", {"decision"}),
        ("L6", f"check out `v{V['xerj']}`", "check out `v0.0.1`", {"decision"}),
        ("L6", "docs/RERANK.md?plain=1#L92)", "docs/COHERE.md)", {"rows"}),
        (
            "L6",
            f"#L92) | Apache-2.0 | `{V['xerj']}` |",
            f"#L92) | Apache-2.0 | `{V['codebase_memory_mcp']}` |",
            {"rows"},
        ),
        ("L6", "| Elastic-2.0 | — |", "| MIT | — |", {"rows"}),
    ],
)
def test_a_changed_adr_is_found(name: str, old: str, new: str, changes: set[str]) -> None:
    adr = _adr(name)
    assert adr.count(old) == 1
    assert _changes(adr.replace(old, new), name, MANIFEST["layers"][name]) == changes


@pytest.mark.parametrize(
    ("claim", "changes"),
    [
        (
            "(on PyPI `2026-12-18T16:52:48Z`) clears the 7-day cooldown at `2026-12-25T16:52:48Z`",
            set(),
        ),
        (
            "(on PyPI `2026-12-18T16:52:48Z`) clears the 7-day cooldown at `2026-12-24T16:52:48Z`",
            {"cooldowns"},
        ),
        ("(on PyPI `2026-12-18T16:52:48Z`) is a newer release", {"cooldowns"}),
        ("(released `2026-12-18T16:52:48Z`) at `2026-12-25T16:52:48Z`", {"cooldowns"}),
        ("clears the 7-day cooldown at `2026-12-25T16:52:48Z`", {"cooldowns"}),
    ],
)
def test_a_wrong_cooldown_is_found(claim: str, changes: set[str]) -> None:
    adr = (
        f"{_adr('L3_L4')}\nThe release `9.9.9` with number {claim}, and nothing else is new here.\n"
    )
    assert _changes(adr, "L3_L4", MANIFEST["layers"]["L3_L4"]) == changes


@pytest.mark.parametrize(
    ("name", "change", "changes"),
    [
        ("L5", {"pins": {"mcp": "0.0.1"}}, {"rows", "decision", "source links"}),
        ("L5", {"pins": {"mcp": V["mcp"], "a2a": "0.0.1"}}, {"versions"}),
        ("L5", {"pins": {"mcp": V["mcp"], "agentgateway": "0.0.1"}}, {"versions"}),
        ("L5", {"candidates_not_adopted": ["a2aproject/A2A", "x/y"]}, {"rows", "decision"}),
        ("L5", {"candidates_not_adopted": []}, {"rows", "decision"}),
        ("L5", {"winners": MANIFEST["layers"]["L5"]["winners"][:-1]}, {"rows"}),
        ("L5", {"winners": [*MANIFEST["layers"]["L5"]["winners"], "x/y"]}, {"rows", "winners"}),
        ("L6", {"non_osi_excluded": [], "rejected": ["mksglu/context-mode"]}, {"rows", "decision"}),
    ],
)
def test_a_changed_manifest_is_found(name: str, change: dict[str, Any], changes: set[str]) -> None:
    assert _changes(_adr(name), name, MANIFEST["layers"][name] | change) == changes


@pytest.mark.parametrize("space", ["", " "])
def test_a_second_row_for_an_upstream_is_found(space: str) -> None:
    adr = _adr("L6")
    [row] = [line for line in adr.splitlines() if line.startswith("| [lancedb/lancedb](")]
    assert _changes(adr.replace(row, f"{row}\n{space}{row}"), "L6", MANIFEST["layers"]["L6"]) == {
        "rows"
    }
