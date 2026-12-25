"""Contract tests for ADR-0004 to ADR-0006: the MCP SDK, the XERJ settings, and the evidence tables.

The SDK tests run in isolated `python -I -B` child processes, where an audit hook refuses every IP
socket and every name lookup. The hook sees only the Python code of the process that installs it, so
it is not an OS-level network sandbox.

`tests/test_harness_contracts.py` compares `.mcp.json` and the XERJ config with full copies. The
tests here state what must stay true when a file and its copy change together. None of them runs the
real `xerj`, because CI does not install it. ADR-0006 has the measurements with the real binary.
"""

import datetime
import json
import re
import shlex
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from test_harness_contracts import (
    ALLOWED_HOSTS,
    FORBIDDEN_PORTS,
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
    return {"args": sys.argv[1:], "env": dict(os.environ)}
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
# The manifest key of each version, and the upstream whose evidence row must show it.
VERSIONED = {
    "L3_L4": {"pydantic_ai_slim": "pydantic/pydantic-ai", "dbos": "dbos-inc/dbos-transact-py"},
    "L5": {"mcp": "modelcontextprotocol/python-sdk", "agentgateway": "agentgateway/agentgateway"},
    "L6": {"codebase_memory_mcp": "DeusData/codebase-memory-mcp", "xerj": "xerj-org/xerj"},
}
# How the last cell of a row must start, for each list in the manifest.
VERDICTS = {
    "winners": "Adopted.",
    "candidates_not_adopted": "Candidate, not adopted.",
    "rejected": "Rejected.",
    "non_osi_excluded": "Excluded.",
}
OSI_LICENSES = {"Apache-2.0", "MIT"}
NON_OSI_LICENSES = {"BUSL-1.1", "Elastic-2.0"}
# The bullet of the decision that must name each upstream of such a list.
DECISIONS = {
    "candidates_not_adopted": "- **Tracked Candidates (Not Adopted Yet):**",
    "rejected": "- **Rejected:**",
    "non_osi_excluded": "- **Excluded (Non-OSI):**",
}
LINK_RE = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")
VERSION_RE = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?:-[a-z]+\.\d+)?(?![\d.])")
ADVISORY_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|MAL-\d{4}-\d+)\b")
UTC = r"`(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)`"
COOLDOWN_RE = re.compile(rf"\(on PyPI {UTC}\)(?: clears the 7-day cooldown)? at {UTC}")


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
        assert process["args"] == ["mcp", "--no-autostart", "--disable-feedback"]
        assert process["env"]["XERJ_URL"] == "http://127.0.0.1:9210"
        # The SDK passes on only a few harmless variables, so no key of the caller gets through.
        assert not {"OPENAI_API_KEY", "XERJ_AUTH"} & set(process["env"])


def _is_loopback(url: str) -> bool:
    parts = urlsplit(url)
    return (
        (parts.scheme, parts.username) == ("http", None)
        and parts.hostname in ALLOWED_HOSTS
        and parts.port is not None
        and parts.port not in FORBIDDEN_PORTS
    )


def _local_search_errors(mcp_json: str, node_toml: str) -> set[str]:
    """Return the rules of ADR-0005 and ADR-0006 that the MCP entries or the XERJ node break."""
    raw: Any = _loads_json_strict(mcp_json, ".mcp.json")
    servers, node, errors = raw["mcpServers"], tomllib.loads(node_toml), set()
    if len(servers) > 3:
        errors.add("more than 3 servers")
    for server in servers.values():
        # `url` or `headers` would make it a remote server.
        if server["type"] != "stdio" or set(server) != {"type", "command", "args", "env"}:
            errors.add("not a stdio server")
        texts = [server["command"], *server["args"], *server["env"].values()]
        urls = [url for text in texts for url in re.findall(r"[a-z]+://\S*", text)]
        if not all(map(_is_loopback, urls)):
            errors.add("not loopback")
    xerj = servers["xerj"]
    if "--no-autostart" not in xerj["args"]:
        errors.add("autostart")
    if "--disable-feedback" not in xerj["args"]:
        errors.add("feedback")
    # Any other argument or variable could change the address, the key, or the transport.
    if set(xerj["args"]) - {"mcp", "--no-autostart", "--disable-feedback"}:
        errors.add("other argument")
    if set(xerj["env"]) != {"XERJ_URL"}:
        errors.add("other variable")
    # The node of ADR-0006, and not the one on port 9200 that other workspaces share.
    bind, port = re.findall(r"--(?:bind|port) (\S+)", XERJ_INSTALL)
    if xerj["env"]["XERJ_URL"] != f"http://{bind}:{port}":
        errors.add("other node")
    # Every other table could send text away, such as [wal_tap], [cluster], and [storage].
    if set(node) != {"embedding", "rerank"}:
        errors.add("other table")
    # `is False`, because the string "false" and 0 are not False. A provider needs another key.
    rerank = node.get("rerank", {})
    if set(rerank) != {"enabled"} or rerank["enabled"] is not False:
        errors.add("rerank")
    # Any other mode can download a model.
    embedding = node["embedding"]
    if embedding.get("mode") != "proxy" or "api_key" in embedding:
        errors.add("embedding mode or key")
    if not _is_loopback(embedding.get("default_endpoint", "")):
        errors.add("not loopback")
    return errors


def test_l6_tracked_search_configs_stay_local() -> None:
    assert _local_search_errors(MCP_JSON, XERJ_NODE) == set()


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ('"mcp",\n        "--no-autostart",', '"mcp",', {"autostart"}),
        (
            '"--no-autostart",\n        "--disable-feedback"',
            '"--no-autostart"',
            {"feedback"},
        ),
        ('"--disable-feedback"', '"--disable-feedback", "--http"', {"other argument"}),
        ('"XERJ_URL"', '"XERJ_AUTH": "placeholder", "XERJ_URL"', {"other variable"}),
        ('"XERJ_URL"', '"XERJ_MCP_TOOLS": "all", "XERJ_URL"', {"other variable"}),
        (
            '"type": "stdio",\n      "command": "xerj"',
            '"type": "http",\n      "command": "xerj"',
            {"not a stdio server"},
        ),
        ('"command": "xerj"', '"url": "x", "command": "xerj"', {"not a stdio server"}),
        ("127.0.0.1:9210", "127.0.0.1:9200", {"other node"}),
        ("127.0.0.1:9210", "127.0.0.1:9223", {"other node", "not loopback"}),
        ("127.0.0.1:9210", "192.0.2.1:9210", {"other node", "not loopback"}),
        ("127.0.0.1:9210", "localhost:9210", {"other node", "not loopback"}),
        ("127.0.0.1:9210", "127.0.0.1:9210@example.org", {"other node", "not loopback"}),
        ("http://127.0.0.1:9210", "https://127.0.0.1:9210", {"other node", "not loopback"}),
    ],
)
def test_l6_a_changed_mcp_entry_is_refused(old: str, new: str, error: set[str]) -> None:
    assert MCP_JSON.count(old) == 1
    assert _local_search_errors(MCP_JSON.replace(old, new), XERJ_NODE) == error


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("enabled = false", "enabled = true", {"rerank"}),
        ("enabled = false", 'enabled = "false"', {"rerank"}),
        ("enabled = false", "enabled = 0", {"rerank"}),
        ("enabled = false", "", {"rerank"}),
        ("[rerank]\nenabled = false", "", {"rerank", "other table"}),
        ("enabled = false", 'enabled = false\napi_key = "placeholder"', {"rerank"}),
        ("enabled = false", "enabled = false\n[rerank.cohere]", {"rerank"}),
        ("enabled = false", "enabled = false\n[wal_tap]\nenabled = true", {"other table"}),
        ('mode = "proxy"', 'mode = "auto"', {"embedding mode or key"}),
        ('mode = "proxy"', 'mode = "proxy"\napi_key = "x"', {"embedding mode or key"}),
        ("http://127.0.0.1:11434", "https://api.example.org", {"not loopback"}),
    ],
)
def test_l6_a_changed_xerj_node_is_refused(old: str, new: str, error: set[str]) -> None:
    assert XERJ_NODE.count(old) == 1
    assert _local_search_errors(MCP_JSON, XERJ_NODE.replace(old, new)) == error


def _adr(layer: str) -> str:
    [path] = (REPO_ROOT / "docs" / "adrs").glob(f"{ADRS[layer]}-*.md")
    return path.read_text(encoding="utf-8")


def _evidence_rows(adr: str) -> list[list[str]]:
    """Return the rows of the first evidence table, which has one row for each upstream."""
    lines = _extract_evidence_section(adr).splitlines()
    start = lines.index("| Upstream | License | Version | Proof / status |")
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


def _versions(name: str, layer: dict[str, Any]) -> dict[str, str]:
    """Return the version of each upstream, or of an unknown key if `VERSIONED` misses one."""
    versions = {**layer.get("pins", {}), **layer.get("observed_versions", {})}
    if "agentgateway_version" in layer:
        versions["agentgateway"] = layer["agentgateway_version"]
    return {VERSIONED[name].get(key, key): version for key, version in versions.items()}


def _license_is_right(cell: str, key: str, exception: dict[str, str] | None, stated: str) -> bool:
    """Check a license cell. `stated` is the license that the decision gives, if there is one."""
    spdx = re.split(r"[ ,;]", cell)[0]
    if stated in OSI_LICENSES | NON_OSI_LICENSES and spdx != stated:
        return False
    if key == "rejected":
        return True
    if key == "non_osi_excluded":
        return spdx in NON_OSI_LICENSES
    if exception:
        return spdx == exception["source_spdx"] and "proprietary" in cell
    return spdx in OSI_LICENSES


def _evidence_errors(adr: str, name: str, layer: dict[str, Any]) -> set[str]:
    """Compare the first evidence table and the decision of an ADR with its layer."""
    # The manifest names some upstreams without their owner, such as `litellm`.
    listed = {up.casefold(): (up, key) for key in VERDICTS for up in layer.get(key, [])}
    versions, exceptions = _versions(name, layer), layer.get("license_exceptions", {})
    errors = {f"unknown version: {up}" for up in versions if up.casefold() not in listed}
    decision = adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0].splitlines()
    seen = []
    for first, license_cell, version, status in _evidence_rows(adr):
        link = LINK_RE.match(first)
        assert link, f"The row must start with a link: {first}"
        text, url = link.groups()
        full = text.casefold()
        found = next((listed[n] for n in (full, full.split("/")[-1]) if n in listed), None)
        if found is None:
            # A row about a document has words as its name, and not `owner/repository`.
            if " " not in text:
                errors.add(f"not in the manifest: {text}")
            if version != "—" and version.strip("`") not in versions.values():
                errors.add(f"version: {text}")
            continue
        upstream, key = found
        seen.append(upstream)
        pin = versions.get(upstream)
        if not status.startswith(VERDICTS[key]):
            errors.add(f"verdict: {upstream}")
        if version != (f"`{pin}`" if pin else "—"):
            errors.add(f"version: {upstream}")
        if pin and not re.fullmatch(rf"https://github\.com/{text}/releases/tag/v?{pin}", url):
            errors.add(f"release link: {upstream}")
        elif "/" in text and not f"{url}/".startswith(f"https://github.com/{text}/"):
            errors.add(f"other repository: {upstream}")
        stated = re.search(rf"`{re.escape(upstream)}` \(`([^`]+)`", "\n".join(decision))
        exception = exceptions.get(text.split("/")[-1])
        if not _license_is_right(license_cell, key, exception, stated[1] if stated else ""):
            errors.add(f"license: {upstream}")
    errors |= {f"{seen.count(up)} rows: {up}" for up, _ in listed.values() if seen.count(up) != 1}
    for key, start in DECISIONS.items():
        named = {
            n for line in decision if line.startswith(start) for n in re.findall("`([^`]+)`", line)
        }
        errors |= {f"not in the decision: {up}" for up in layer.get(key, []) if up not in named}
        # The bullets also name licenses and versions, which are neither listed nor have a slash.
        errors |= {
            f"wrong bullet: {n}"
            for n in named - set(layer.get(key, []))
            if "/" in n or n.casefold() in listed
        }
    urls = [url for _, url in LINK_RE.findall(adr)]
    for upstream, pin in versions.items():
        lines = [line for line in decision if f"`{upstream}`" in line]
        if {found for line in lines for found in VERSION_RE.findall(line)} != {pin}:
            errors.add(f"version in the decision: {upstream}")
        # After an update, a link to the source of the old version no longer proves anything.
        tags = {
            m[1]
            for u in urls
            if (m := re.match(rf"https://github\.com/{upstream}/blob/v?([^/]+)/", u))
        }
        errors |= {f"link to the source of {tag}: {upstream}" for tag in tags - {pin}}
    # Without a link to its own page, a reader can't check an advisory.
    linked = set(ADVISORY_RE.findall(" ".join(urls)))
    errors |= {f"no link: {advisory}" for advisory in set(ADVISORY_RE.findall(adr)) - linked}
    cooldown = datetime.timedelta(days=MANIFEST["lockfile_cooldown_days"])
    dates = [tuple(map(datetime.datetime.fromisoformat, pair)) for pair in COOLDOWN_RE.findall(adr)]
    if len(dates) != adr.count("(on PyPI") or any(end - start != cooldown for start, end in dates):
        errors.add("cooldown")
    return errors


@pytest.mark.parametrize("name", ADRS)
def test_l3_l6_evidence_tables_match_the_manifest(name: str) -> None:
    assert _evidence_errors(_adr(name), name, MANIFEST["layers"][name]) == set()


def _pins(name: str) -> dict[str, str]:
    return _versions(name, MANIFEST["layers"][name])


TEMPORAL = (
    "| [temporalio/temporal](https://github.com/temporalio/temporal) | MIT | — | Candidate, not"
)
SLIM, DBOS = _pins("L3_L4")["pydantic/pydantic-ai"], _pins("L3_L4")["dbos-inc/dbos-transact-py"]
MCP, GATEWAY = (
    _pins("L5")[up] for up in ("modelcontextprotocol/python-sdk", "agentgateway/agentgateway")
)
CBM, XERJ = _pins("L6")["DeusData/codebase-memory-mcp"], _pins("L6")["xerj-org/xerj"]


# The versions come from the manifest and the rows are matched without their dates, so that an
# update of a pin or a new check of the evidence doesn't break these cases.
@pytest.mark.parametrize(
    ("name", "old", "new", "errors"),
    [
        ("L3_L4", f"| `{SLIM}` |", "| `0.0.1` |", {"version: pydantic/pydantic-ai"}),
        (
            "L3_L4",
            f"/releases/tag/{DBOS})",
            "/releases)",
            {"release link: dbos-inc/dbos-transact-py"},
        ),
        (
            "L3_L4",
            "| [dbos-inc/dbos-transact-py](",
            "| [dbos-inc/dbos](",
            {"not in the manifest: dbos-inc/dbos", "0 rows: dbos-inc/dbos-transact-py"},
        ),
        ("L3_L4", "| [pydantic-ai-pax](", "| [Pax agent](", {"0 rows: pydantic-ai-pax"}),
        (
            "L3_L4",
            TEMPORAL,
            TEMPORAL.replace("Candidate, not", "Adopted. Not"),
            {"verdict: temporalio/temporal"},
        ),
        ("L3_L4", TEMPORAL, TEMPORAL.replace("—", "`0.0.1`"), {"version: temporalio/temporal"}),
        (
            "L3_L4",
            TEMPORAL,
            TEMPORAL.replace("temporal)", "sdk-python)"),
            {"other repository: temporalio/temporal"},
        ),
        ("L3_L4", "| BUSL-1.1 | — |", "| MIT | — |", {"license: restatedev/restate"}),
        (
            "L3_L4",
            "- **Rejected:** `langchain`, ",
            "- **Rejected:** ",
            {"not in the decision: langchain"},
        ),
        (
            "L3_L4",
            "- **Rejected:** ",
            "- **Rejected:** `temporalio/temporal`, ",
            {"wrong bullet: temporalio/temporal"},
        ),
        ("L3_L4", "- **Rejected:** ", "- **Rejected:** `x/y`, ", {"wrong bullet: x/y"}),
        (
            "L3_L4",
            f"[openai]>={SLIM}`",
            "[openai]>=0.0.1`",
            {"version in the decision: pydantic/pydantic-ai"},
        ),
        (
            "L3_L4",
            f"`dbos>={DBOS}`",
            "`dbos>=0.0.1`",
            {"version in the decision: dbos-inc/dbos-transact-py"},
        ),
        (
            "L5",
            f"`mcp>={MCP}`",
            "`mcp>=0.0.1`",
            {"version in the decision: modelcontextprotocol/python-sdk"},
        ),
        (
            "L5",
            f"** `v{GATEWAY}` (",
            "** `v0.0.1` (",
            {"version in the decision: agentgateway/agentgateway"},
        ),
        (
            "L5",
            "- **Tracked Candidates (Not Adopted Yet):** `a2aproject/A2A`.",
            "",
            {"not in the decision: a2aproject/A2A"},
        ),
        (
            "L5",
            f"| MIT | `{MCP}` |",
            f"| BUSL-1.1 | `{MCP}` |",
            {"license: modelcontextprotocol/python-sdk"},
        ),
        ("L5", "(https://osv.dev/vulnerability/MAL-2026-2144)", "", {"no link: MAL-2026-2144"}),
        (
            "L5",
            f"blob/v{GATEWAY}/schema/config.md",
            "blob/v0.0.1/schema/config.md",
            {"link to the source of 0.0.1: agentgateway/agentgateway"},
        ),
        (
            "L6",
            f"(`MIT`, observed `{CBM}`)",
            "(`MIT`, observed `0.0.1`)",
            {"version in the decision: DeusData/codebase-memory-mcp"},
        ),
        (
            "L6",
            f"engine source, observed `{XERJ}`)",
            "engine source, observed `0.0.1`)",
            {"version in the decision: xerj-org/xerj"},
        ),
        ("L6", "; proprietary model crates in the prebuilt binary", "", {"license: xerj-org/xerj"}),
        ("L6", "| Elastic-2.0 | — |", "| MIT | — |", {"license: mksglu/context-mode"}),
        ("L6", "| Web standard | — |", "| Web standard | `0.0.1` |", {"version: Fetch standard"}),
    ],
)
def test_a_changed_adr_is_refused(name: str, old: str, new: str, errors: set[str]) -> None:
    adr = _adr(name)
    assert adr.count(old) == 1
    assert _evidence_errors(adr.replace(old, new), name, MANIFEST["layers"][name]) == errors


@pytest.mark.parametrize(
    ("claim", "errors"),
    [
        (
            "(on PyPI `2026-12-18T16:52:48Z`) clears the 7-day cooldown at `2026-12-25T16:52:48Z`.",
            set(),
        ),
        (
            "(on PyPI `2026-12-18T16:52:48Z`) clears the 7-day cooldown at `2026-12-24T16:52:48Z`.",
            {"cooldown"},
        ),
        ("(on PyPI `2026-12-18T16:52:48Z`) is new.", {"cooldown"}),
    ],
)
def test_a_wrong_cooldown_is_refused(claim: str, errors: set[str]) -> None:
    adr = f"{_adr('L3_L4')}\n`9.9.9` {claim}\n"
    assert _evidence_errors(adr, "L3_L4", MANIFEST["layers"]["L3_L4"]) == errors


@pytest.mark.parametrize(
    ("name", "change", "errors"),
    [
        (
            "L5",
            {"pins": {"mcp": "0.0.1"}},
            {
                f"{e}: modelcontextprotocol/python-sdk"
                for e in (
                    "version",
                    "release link",
                    "version in the decision",
                    f"link to the source of {MCP}",
                )
            },
        ),
        (
            "L5",
            {"pins": {"mcp": MCP, "a2a": "0.0.1"}},
            {"unknown version: a2a", "version in the decision: a2a"},
        ),
        (
            "L5",
            {"candidates_not_adopted": ["a2aproject/A2A", "x/y"]},
            {"0 rows: x/y", "not in the decision: x/y"},
        ),
        (
            "L5",
            {"candidates_not_adopted": []},
            {"not in the manifest: a2aproject/A2A", "wrong bullet: a2aproject/A2A"},
        ),
        (
            "L6",
            {"non_osi_excluded": [], "rejected": ["mksglu/context-mode"]},
            {
                f"{e}: mksglu/context-mode"
                for e in ("verdict", "not in the decision", "wrong bullet")
            },
        ),
    ],
)
def test_a_changed_manifest_is_refused(name: str, change: dict[str, Any], errors: set[str]) -> None:
    layer = MANIFEST["layers"][name]
    assert _evidence_errors(_adr(name), name, layer | change) == errors


def test_a_second_row_for_an_upstream_is_refused() -> None:
    adr = _adr("L6")
    [row] = [line for line in adr.splitlines() if line.startswith("| [lancedb/lancedb](")]
    errors = _evidence_errors(adr.replace(row, f"{row}\n{row}"), "L6", MANIFEST["layers"]["L6"])
    assert errors == {"2 rows: lancedb/lancedb"}
