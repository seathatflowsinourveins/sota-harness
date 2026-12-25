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
from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression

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
# The OSI-approved licenses in use here. A new upstream with another one has to be added.
OSI_LICENSES = {"Apache-2.0", "MIT"}
# Every other upstream here has a `v` before the version in its release tags.
TAGS_WITHOUT_V = {"dbos-inc/dbos-transact-py"}
# Versions in a decision that the manifest doesn't have: promptfoo, the first context-mode release
# under its new license, and the first xerj release with proprietary crates.
OTHER_VERSIONS = {"L5": {"0.128.0"}, "L6": {"0.9.18", "rc.101"}}
# The bullet of the decision that must name each upstream of such a list.
DECISIONS = {
    "candidates_not_adopted": "- **Tracked Candidates (Not Adopted Yet):**",
    "rejected": "- **Rejected:**",
    "non_osi_excluded": "- **Excluded (Non-OSI):**",
}
LINK_RE = re.compile(r"\[([^\]]+)\]\((https://[^)\s]+)\)")
VERSION_RE = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?:-[a-z]+\.\d+)?(?!\.?\d)")
# Also `rc.107` for `1.0.0-rc.107`, and a code span with only two numbers.
SHORT_VERSION_RE = re.compile(r"(?<![\w.-])rc\.\d+|(?<=`)v?\d+\.\d+(?=`)")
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
        assert process["network"] == []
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
    for name, server in servers.items():
        if server.get("command") != name:
            errors.add("other command")
        # `url` or `headers` would make it a remote server.
        if server.get("type") != "stdio" or set(server) != {"type", "command", "args", "env"}:
            errors.add("not a stdio server")
        texts = [
            str(server.get("command")),
            *server.get("args", []),
            *server.get("env", {}).values(),
        ]
        urls = [url for text in texts for url in re.findall(r"(?i)[a-z][a-z0-9+.-]*://\S*", text)]
        if not all(map(_is_loopback, urls)) or any(
            re.search(r"\b0\.0\.0\.0\b|::(?!1)", x) for x in texts
        ):
            errors.add("not loopback")
        # A port can also be an argument of its own, such as `--port 9223`.
        if FORBIDDEN_PORTS & {int(n) for text in texts for n in re.findall(r"\d+", text)}:
            errors.add("broker port")
    # With one variable alone or another folder, this repository shares its store with other lanes.
    store = "${HOME}/.cache/cbm-sota-harness"
    if servers["codebase-memory-mcp"]["env"] != {"CBM_CACHE_DIR": store, "CBM_RUNTIME_DIR": store}:
        errors.add("shared store")
    xerj = servers["xerj"]
    if "--no-autostart" not in xerj["args"]:
        errors.add("autostart")
    if "--disable-feedback" not in xerj["args"]:
        errors.add("feedback")
    # Any other argument or variable could change the address, the key, or the transport.
    if xerj["args"][:1] != ["mcp"] or set(xerj["args"][1:]) - {
        "--no-autostart",
        "--disable-feedback",
    }:
        errors.add("other argument")
    if set(xerj["env"]) != {"XERJ_URL"}:
        errors.add("other variable")
    # The node of ADR-0006, and not the one on port 9200 that other workspaces share.
    bind, port = re.findall(r"--(?:bind|port) (\S+)", XERJ_INSTALL)
    if xerj["env"].get("XERJ_URL") != f"http://{bind}:{port}":
        errors.add("other node")
    # Every other table could send text away, such as [wal_tap], [cluster], and [storage].
    if set(node) != {"embedding", "rerank"}:
        errors.add("other table")
    # `is False`, because the string "false" and 0 are not False. A provider needs another key.
    rerank = node.get("rerank", {})
    if set(rerank) != {"enabled"} or rerank["enabled"] is not False:
        errors.add("rerank")
    # Any other mode can download a model, and any other endpoint can get the text of the files.
    local, embedding = MANIFEST["frontier_models"], node["embedding"]
    if embedding.get("mode") != "proxy" or "api_key" in embedding:
        errors.add("embedding mode or key")
    if not _is_loopback(embedding.get("default_endpoint", "")):
        errors.add("not loopback")
    if (embedding.get("default_endpoint"), embedding.get("default_model")) != (
        f"{local['local_embedding_endpoint']}/v1/embeddings",
        local["local_embedding_only"],
    ):
        errors.add("other embedder")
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
        ('"command": "xerj"', '"command": "xerj-mcp"', {"other command"}),
        ('"args": [],', '"args": ["--cdp-port", "9223"],', {"broker port"}),
        ('"args": [],', '"args": ["--host", "0.0.0.0"],', {"not loopback"}),
        ('"args": [],', '"args": ["HTTPS://example.org"],', {"not loopback"}),
        ("127.0.0.1:9210", "127.0.0.1:9200", {"other node"}),
        ("127.0.0.1:9210", "127.0.0.1:9223", {"other node", "not loopback", "broker port"}),
        (
            '"mcp",\n        "--no-autostart",',
            '"--no-autostart",\n        "mcp",',
            {"other argument"},
        ),
        (
            '"CBM_RUNTIME_DIR": "${HOME}/.cache/cbm-sota-harness"',
            '"CBM_RUNTIME_DIR": "/tmp"',
            {"shared store"},
        ),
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
        ("http://127.0.0.1:11434", "https://api.example.org", {"not loopback", "other embedder"}),
        ("127.0.0.1:11434", "127.0.0.1:20128", {"other embedder"}),
        ('default_model = "embeddinggemma-2:740m"', "", {"other embedder"}),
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


def _tag(upstream: str, version: str) -> str:
    return version if upstream in TAGS_WITHOUT_V else f"v{version}"


def _is_spdx(text: str) -> bool:
    try:
        return canonicalize_license_expression(text) == text
    except InvalidLicenseExpression:
        return False


def _stated_licenses(prose: str, names: dict[str, str]) -> dict[str, set[str]]:
    """Return the license that the prose gives for each upstream.

    It is in a parenthesis that starts with the name of the upstream, or that follows the name or
    its version. The first code span there counts, or the second one after a requirement such as
    `mcp>=2`, even if it is misspelled. So does every valid SPDX identifier.
    """
    stated: dict[str, set[str]] = {}
    for match in re.finditer(
        r"(?:`([^`]+)`\**(?: `v?\d[^`]*`)? \(|\(`([^`]+)`, )([^()]*)\)", prose
    ):
        upstream = names.get((match[1] or match[2]).casefold())
        if upstream:
            found = {word for word in re.split(r"[ ,;`]+", match[3]) if _is_spdx(word)}
            first = re.match(r"(?:`[^`]*[<>=][^`]*`, )?`([A-Za-z][\w.+ -]*)`", match[3])
            if first and first[1].split()[0].casefold() not in names:
                found.add(first[1])
            stated.setdefault(upstream, set()).update(found)
    return stated


def _license_is_right(
    cell: str, key: str, exception: dict[str, str] | None, stated: set[str]
) -> bool:
    """Check a license cell, which starts with an SPDX identifier and can name more of them."""
    words = [word for word in re.split(r"[ ,;()]+", cell) if word]
    found = [word for word in words if _is_spdx(word)]
    if found[:1] != words[:1] or stated - set(found[:1]):
        return False
    if exception:
        return found == [exception["source_spdx"]] and "proprietary" in cell
    if key == "non_osi_excluded":
        return not OSI_LICENSES & set(found)
    if key == "rejected":
        # The decision must say so if an upstream has no OSI-approved license at all.
        return bool(stated or OSI_LICENSES & set(found))
    # Any other word that isn't plain prose could be a misspelled or unknown license.
    unknown = [word for word in set(words) - set(found) if not re.fullmatch("[a-z]+", word)]
    return set(found) <= OSI_LICENSES and not unknown


def _evidence_errors(adr: str, name: str, layer: dict[str, Any]) -> set[str]:
    """Compare the first evidence table and the decision of an ADR with its layer."""
    # The manifest names some upstreams without their owner, such as `litellm`.
    listed = {up.casefold(): (up, key) for key in VERDICTS for up in layer.get(key, [])}
    versions, exceptions = _versions(name, layer), layer.get("license_exceptions", {})
    errors = {f"unknown version: {up}" for up in versions if up.casefold() not in listed}
    every = [up for key in VERDICTS for up in layer.get(key, [])]
    errors |= {f"listed twice: {up}" for up in every if every.count(up) > 1}
    decision = adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0].splitlines()
    # The prose can shorten a name to the repository or to the name of the package.
    names = {alias: up for up in every for alias in (up.casefold(), up.casefold().split("/")[-1])}
    names |= {alias.replace("_", "-"): up for alias, up in VERSIONED[name].items()}
    stated = _stated_licenses(adr.partition("\n## Consequences\n")[0], names)
    seen, licenses, documents = [], {}, []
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
            # Its version is the one of the repository that it links to, if that has a version.
            repository = "/".join(urlsplit(url).path.split("/")[1:3])
            pin = versions.get(repository)
            if version != (f"`{pin}`" if pin else "—"):
                errors.add(f"version: {text}")
            documents.append((text, repository, license_cell))
            continue
        upstream, key = found
        seen.append(upstream)
        licenses[upstream] = license_cell.split()[0]
        pin = versions.get(upstream)
        if not status.startswith(VERDICTS[key]):
            errors.add(f"verdict: {upstream}")
        if version != (f"`{pin}`" if pin else "—"):
            errors.add(f"version: {upstream}")
        page = f"https://github.com/{text}"
        if pin and url != f"{page}/releases/tag/{_tag(upstream, pin)}":
            errors.add(f"release link: {upstream}")
        elif "/" in text and not f"{url}/".startswith(f"{page}/"):
            errors.add(f"other repository: {upstream}")
        exception = exceptions.get(text.split("/")[-1])
        if not _license_is_right(license_cell, key, exception, stated.get(upstream, set())):
            errors.add(f"license: {upstream}")
    errors |= {f"{seen.count(up)} rows: {up}" for up, _ in listed.values() if seen.count(up) != 1}
    # A document has the license of its repository.
    errors |= {f"license: {text}" for text, up, cell in documents if licenses.get(up, cell) != cell}
    # Many statements in a decision are about the behavior of one version. After an update, each has
    # to be checked again.
    allowed = {*versions.values(), *OTHER_VERSIONS.get(name, set())}
    allowed |= {version.partition("-")[2] for version in versions.values()}
    text = "\n".join(decision)
    others = {*VERSION_RE.findall(text), *SHORT_VERSION_RE.findall(text)} - allowed
    errors |= {f"other version in the decision: {version}" for version in others}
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
    # Outside these bullets, the decision names only what is adopted.
    rest = "\n".join(line for line in decision if not line.startswith(tuple(DECISIONS.values())))
    for up, key in listed.values():
        if (f"`{up}`" in rest) is not (key == "winners"):
            errors.add(f"{'not ' if key == 'winners' else ''}in the adoption: {up}")
    urls = [url for _, url in LINK_RE.findall(adr)]
    for upstream, pin in versions.items():
        lines = [line for line in decision if f"`{upstream}`" in line]
        if {found for line in lines for found in VERSION_RE.findall(line)} != {pin}:
            errors.add(f"version in the decision: {upstream}")
        # After an update, a link to the source of the old version no longer proves anything.
        source = f"https://github.com/{upstream}/blob/"
        tags = {url.removeprefix(source).split("/")[0] for url in urls if url.startswith(source)}
        errors |= {f"link to {tag}: {upstream}" for tag in tags - {_tag(upstream, pin)}}
    # Without a link to its own page, a reader can't check an advisory.
    linked = set(ADVISORY_RE.findall(" ".join(urls)))
    errors |= {f"no link: {advisory}" for advisory in set(ADVISORY_RE.findall(adr)) - linked}
    cooldown = datetime.timedelta(days=MANIFEST["lockfile_cooldown_days"])
    dates = [tuple(map(datetime.datetime.fromisoformat, pair)) for pair in COOLDOWN_RE.findall(adr)]
    # Neither a cooldown without the time of the upload nor the reverse can be checked.
    rest = COOLDOWN_RE.sub("", adr).casefold()
    if {"cooldown", "(on pypi"} & set(re.findall(r"cooldown|\(on pypi", rest)) or any(
        end - start != cooldown for start, end in dates
    ):
        errors.add("cooldown")
    return errors


@pytest.mark.parametrize("name", ADRS)
def test_l3_l6_evidence_tables_match_the_manifest(name: str) -> None:
    assert _evidence_errors(_adr(name), name, MANIFEST["layers"][name]) == set()


def _pins(name: str) -> dict[str, str]:
    return _versions(name, MANIFEST["layers"][name])


def _stale(upstream: str) -> set[str]:
    return {f"version in the decision: {upstream}", "other version in the decision: 0.0.1"}


TEMPORAL = (
    "| [temporalio/temporal](https://github.com/temporalio/temporal) | MIT | — | Candidate, not"
)
SLIM, DBOS = _pins("L3_L4")["pydantic/pydantic-ai"], _pins("L3_L4")["dbos-inc/dbos-transact-py"]
MCP, GATEWAY = (
    _pins("L5")[up] for up in ("modelcontextprotocol/python-sdk", "agentgateway/agentgateway")
)
CBM, XERJ = _pins("L6")["DeusData/codebase-memory-mcp"], _pins("L6")["xerj-org/xerj"]


# The versions come from the manifest and the rows are matched without their dates, so that an
# update of a pin or a new check of the evidence doesn't break these cases. If an upstream moves to
# another list, the cases that name it have to change too.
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
            _stale("pydantic/pydantic-ai"),
        ),
        (
            "L3_L4",
            f"`dbos>={DBOS}`",
            "`dbos>=0.0.1`",
            _stale("dbos-inc/dbos-transact-py"),
        ),
        (
            "L5",
            f"`mcp>={MCP}`",
            "`mcp>=0.0.1`",
            _stale("modelcontextprotocol/python-sdk"),
        ),
        (
            "L5",
            f"** `v{GATEWAY}` (",
            "** `v0.0.1` (",
            _stale("agentgateway/agentgateway"),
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
            {"link to v0.0.1: agentgateway/agentgateway"},
        ),
        (
            "L6",
            f"(`MIT`, observed `{CBM}`)",
            "(`MIT`, observed `0.0.1`)",
            _stale("DeusData/codebase-memory-mcp"),
        ),
        (
            "L6",
            f"engine source, observed `{XERJ}`)",
            "engine source, observed `0.0.1`)",
            _stale("xerj-org/xerj"),
        ),
        ("L6", "; proprietary model crates in the prebuilt binary", "", {"license: xerj-org/xerj"}),
        ("L6", "| Elastic-2.0 | — |", "| MIT | — |", {"license: mksglu/context-mode"}),
        (
            "L3_L4",
            f"(`dbos>={DBOS}`, `MIT`)",
            f"(`dbos>={DBOS}`, `BUSL-1.1`)",
            {"license: dbos-inc/dbos-transact-py"},
        ),
        (
            "L3_L4",
            f"| MIT | `{SLIM}` |",
            f"| Apache-2.0 | `{SLIM}` |",
            {"license: pydantic/pydantic-ai"},
        ),
        (
            "L3_L4",
            "**`pydantic-ai-slim` (`MIT`)",
            "**`pydantic-ai-slim` (`MITT`)",
            {"license: pydantic/pydantic-ai"},
        ),
        (
            "L3_L4",
            "langchain-ai/langchain) | MIT |",
            "langchain-ai/langchain) | BUSL-1.1 |",
            {"license: langchain"},
        ),
        (
            "L5",
            "| MIT, moving to Apache-2.0 |",
            "| MIT, moving to BUSL-1.1 |",
            {"license: modelcontextprotocol/typescript-sdk"},
        ),
        (
            "L6",
            f"because `{XERJ.partition('-')[2] or XERJ}` does",
            "because `rc.1` does",
            {"other version in the decision: rc.1"},
        ),
        (
            "L5",
            f"admin port of `{GATEWAY}` has",
            "admin port of `1.7` has",
            {"other version in the decision: 1.7"},
        ),
        (
            "L6",
            "(`MIT`, observed",
            "(BUSL-1.1, observed",
            {"license: DeusData/codebase-memory-mcp"},
        ),
        (
            "L5",
            "| MIT, moving to Apache-2.0 | — |",
            "| MIT, moving to BSL-1.1 | — |",
            {"license: modelcontextprotocol/typescript-sdk"},
        ),
        (
            "L6",
            f"check out `v{XERJ}`",
            "check out `v0.0.1`",
            {"other version in the decision: 0.0.1"},
        ),
        (
            "L6",
            "docs/RERANK.md?plain=1#L92) | Apache-2.0 |",
            "docs/RERANK.md?plain=1#L92) | MIT |",
            {"license: XERJ rerank switch"},
        ),
        (
            "L3_L4",
            "(`restatedev/restate`, `BUSL-1.1`)",
            "(`restatedev/restate`, `MIT`)",
            {"license: restatedev/restate"},
        ),
        (
            "L5",
            f"`v{GATEWAY}` (`Apache-2.0`)",
            f"`v{GATEWAY}` (`MIT`)",
            {"license: agentgateway/agentgateway"},
        ),
        (
            "L5",
            ", `modelcontextprotocol/typescript-sdk` v2",
            "",
            {"not in the adoption: modelcontextprotocol/typescript-sdk"},
        ),
        (
            "L5",
            "- **Tracked Candidates (Not",
            "- Use `a2aproject/A2A`.\n- **Tracked Candidates (Not",
            {"in the adoption: a2aproject/A2A"},
        ),
        (
            "L3_L4",
            f"/releases/tag/v{SLIM})",
            f"/releases/tag/v{SLIM.replace('.', '-', 1)})",
            {"release link: pydantic/pydantic-ai"},
        ),
        (
            "L3_L4",
            f"/releases/tag/{DBOS})",
            f"/releases/tag/v{DBOS})",
            {"release link: dbos-inc/dbos-transact-py"},
        ),
        (
            "L6",
            f"/releases/tag/v{XERJ})",
            f"/releases/tag/v{XERJ.replace('.', '-', 1)})",
            {"release link: xerj-org/xerj"},
        ),
        (
            "L6",
            f"docs/RERANK.md?plain=1#L92) | Apache-2.0 | `{XERJ}` |",
            f"docs/RERANK.md?plain=1#L92) | Apache-2.0 | `{CBM}` |",
            {"version: XERJ rerank switch"},
        ),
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
        ("clears the 7-day cooldown at `2026-12-25T16:52:48Z`.", {"cooldown"}),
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
                    f"link to v{MCP}",
                )
            }
            | {f"other version in the decision: {MCP}"},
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
