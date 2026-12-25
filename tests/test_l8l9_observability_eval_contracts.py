"""Contracts for the dashboard SQL, the trace collector, the strict docs, and the L8/L9 evidence.

`test_harness_contracts.py` and `test_sdk_contracts.py` compare the observability files with
reviewed copies. The checks here are rules instead, which must still hold after a file and its
copies change together. Each rule is also run on mistakes that it must refuse.
"""

import copy
import datetime
import json
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import tomli
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
OVERVIEW = REPO_ROOT / "configs/observability/grafana/dashboards/l10-overview.json"
COLLECTOR = REPO_ROOT / "configs/observability/otel-collector.yaml"
COMPOSE = REPO_ROOT / "configs/observability/compose.yaml"
MANIFEST = REPO_ROOT / "UPSTREAM_MANIFEST.toml"
ADRS = {
    "L8": REPO_ROOT / "docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md",
    "L9": REPO_ROOT / "docs/adrs/ADR-0009-L9-observability-and-strict-docs.md",
}

SQL_TOKEN = re.compile(
    r"(?P<text>'[^'\\]*')|(?P<word>[a-z_][a-z0-9_]*)|(?P<number>[0-9]+)|(?P<space>\s+)"
    r"|(?P<comment>--|/\*)|(?P<symbol>::|[(),.=<>*+/-])|(?P<other>.)",
    re.ASCII | re.IGNORECASE | re.DOTALL,
)
# `INTO`, `SHARE`, and `UPDATE` can also be part of a SELECT, which then writes or locks rows.
WRITE_WORD = re.compile(
    "alter|analyze|call|cluster|comment|copy|create|delete|do|drop|execute|grant|insert|into|lock"
    "|merge|refresh|reindex|revoke|set|share|truncate|update|vacuum"
)
# A SELECT can write through a function, such as `lo_create` or `set_config`, and `query_to_xml`
# runs SQL from a string. So only these functions are allowed. Add others only if they just read.
READ_FUNCTIONS = {"count", "current_database", "current_setting", "pg_database_size"}
WORDS_BEFORE_A_BRACKET = {"and", "exists", "from", "in", "not", "or", "select", "where"}
TARGET_KEYS = {"datasource", "editorMode", "format", "rawQuery", "rawSql", "refId"}

COOLDOWN = datetime.timedelta(days=7)
OSI_LICENSES = {"AGPL-3.0-only", "Apache-2.0", "MIT", "MPL-2.0", "PostgreSQL"}
# These two manifest entries are a file of this repository and a kind of tool, so they have no row.
NOT_AN_UPSTREAM = {"REVIEW.md", "custom-html-dashboards"}
GITHUB = "https://github.com"
RELEASE_PAGES = {
    "L8": {
        "inspect_ai": f"{GITHUB}/UKGovernmentBEIS/inspect_ai/releases/tag/{{0}}",
        "openai": f"{GITHUB}/openai/openai-python/releases/tag/v{{0}}",
        "pytest": f"{GITHUB}/pytest-dev/pytest/releases/tag/{{0}}",
        "pytest_xdist": f"{GITHUB}/pytest-dev/pytest-xdist/releases/tag/v{{0}}",
        "hypothesis": f"{GITHUB}/HypothesisWorks/hypothesis/releases/tag/v{{0}}",
    },
    "L9": {
        "opentelemetry_api": f"{GITHUB}/open-telemetry/opentelemetry-python/releases/tag/v{{0}}",
        "opentelemetry_sdk": f"{GITHUB}/open-telemetry/opentelemetry-python/releases/tag/v{{0}}",
        "mlflow": f"{GITHUB}/mlflow/mlflow/releases/tag/v{{0}}",
        "mlflow_skinny": f"{GITHUB}/mlflow/mlflow/releases/tag/v{{0}}",
        "alembic": f"{GITHUB}/sqlalchemy/alembic/releases/tag/rel_{{1}}",
        "sqlalchemy": f"{GITHUB}/sqlalchemy/sqlalchemy/releases/tag/rel_{{1}}",
        "zensical": f"{GITHUB}/zensical/zensical/releases/tag/v{{0}}",
        "otel_collector": f"{GITHUB}/open-telemetry/opentelemetry-collector-releases"
        "/releases/tag/v{0}",
        "grafana": f"{GITHUB}/grafana/grafana/releases/tag/v{{0}}",
        # In the manifest, this one is in [layers.L10_L11], because PostgreSQL stores L10 data.
        "postgres": "https://www.postgresql.org/docs/release/{0}/",
    },
}


def _strings(node: object) -> Iterator[str]:
    """Yield every string at any depth, and also the names of the keys."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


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


def _sql_problems(query: str) -> list[str]:
    """Return why a query is not one plain SELECT that only reads."""
    tokens = [
        (str(match.lastgroup), match.group().lower())
        for match in SQL_TOKEN.finditer(query)
        if match.lastgroup != "space"
    ]
    problems = [f"{kind} {text}" for kind, text in tokens if kind in ("comment", "other")]
    if tokens[:1] != [("word", "select")]:
        problems.append("not a SELECT")
    words = [text for kind, text in tokens if kind == "word"]
    problems += [f"write {word}" for word in words if WRITE_WORD.fullmatch(word)]
    for (kind, name), following in zip(tokens, tokens[1:], strict=False):
        called = kind == "word" and following == ("symbol", "(")
        if called and name not in READ_FUNCTIONS | WORDS_BEFORE_A_BRACKET:
            problems.append(f"function {name}")
    return problems


def _dashboard_problems(text: str) -> list[str]:
    """Return how a dashboard could change data, be edited, or be expanded."""
    dashboard = json.loads(text)
    problems = [] if dashboard.get("editable") is False else ["editable"]
    # After decoding, because JSON can also write a dollar sign as \u0024. Grafana 13.4.1 replaces
    # `[[name]]` too, and built-in variables need no entry under `templating`.
    problems += [f"expansion {s}" for s in _strings(dashboard) if "$" in s or "[[" in s]
    targets = [target for found in _find(dashboard, "targets") for target in found]
    for target in targets:
        # Any other key could hold a second query.
        if set(target) != TARGET_KEYS or target["rawQuery"] is not True:
            problems.append(f"target {sorted(target)}")
    queries = list(_find(dashboard, "rawSql"))
    # A query outside a target could be one of a variable or an annotation.
    if not queries or len(queries) != len(targets):
        problems.append(f"{len(queries)} queries in {len(targets)} targets")
    return problems + [problem for query in queries for problem in _sql_problems(query)]


def _byte_count(size: str) -> int:
    return int(size[:-1]) * {"m": 1024**2, "g": 1024**3}[size[-1]]


def _collector_problems(collector: dict[str, Any], compose: dict[str, Any]) -> list[str]:
    """Return how the collector could be reached, grow without a limit, or send data elsewhere."""
    services = compose["services"]
    service = services["otel-collector"]
    manifest = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    problems = []

    # An extension, a connector, or the collector's own metrics could listen or send too.
    if not set(collector) <= {"receivers", "processors", "exporters", "service"}:
        problems.append(f"sections {sorted(collector)}")
    if collector["service"].get("telemetry") != {"metrics": {"level": "none"}}:
        problems.append("telemetry")
    # The collector replaces ${NAME} and ${https:...} before it reads the values.
    problems += [f"expansion {s}" for s in _strings(collector) if "$" in s]

    # Docker can't publish a container's own loopback, so the receivers listen on the hostname of
    # the container, and the published address is what has to be a loopback one (ADR-0009).
    listening = []
    for name, receiver in collector["receivers"].items():
        if name != "otlp":
            problems.append(f"receiver {name}")
            continue
        for protocol in receiver["protocols"].values():
            host, _, port = protocol["endpoint"].rpartition(":")
            listening.append(port)
            if host != service["hostname"]:
                problems.append(f"listens on {host}")
    # These keys could change the configuration, the network, or the proxy of the collector.
    changed = {"command", "entrypoint", "env_file", "extra_hosts", "network_mode", "networks"}
    problems += [f"service {key}" for key in sorted(changed & set(service))]
    # Upstream recommends this variable. Others, such as HTTPS_PROXY, could send data elsewhere.
    if not set(service.get("environment", {})) <= {"GOMEMLIMIT"}:
        problems.append("service environment")
    for port in service["ports"]:
        if port.get("host_ip") not in ("127.0.0.1", "::1"):
            problems.append(f"published on {port.get('host_ip')}")
        if int(port["published"]) in manifest["layers"]["L10_L11"]["forbidden_ports"]:
            problems.append(f"forbidden port {port['published']}")
    if sorted(listening) != sorted(str(port["target"]) for port in service["ports"]):
        problems.append("receivers and published ports differ")

    for name, exporter in collector["exporters"].items():
        if name.split("/")[0] != "otlp_http":
            problems.append(f"exporter {name}")
            continue
        # Only the exact address of another container of this stack, so nothing leaves the host.
        peers = {
            f"http://{peer['hostname']}:{argument.removeprefix('--port=')}"
            for peer in services.values()
            for argument in peer.get("command", [])
            if argument.startswith("--port=")
        }
        addresses = {key: v for key, v in exporter.items() if key.endswith(("endpoint", "url"))}
        problems += [f"exports to {value}" for value in addresses.values() if value not in peers]
        if "endpoint" not in addresses:
            problems.append("no endpoint")
        # While MLflow is down, spans wait in memory. The default counts requests of any size.
        queue = exporter.get("sending_queue", {})
        size = queue.get("queue_size")
        # Decoded spans need more memory than their serialized size, so the queue gets one eighth.
        most = _byte_count(service["mem_limit"]) // 8
        if queue.get("sizer") != "bytes" or type(size) is not int or not 0 < size <= most:
            problems.append(f"queue {queue}")
        # Without a limit, blocked requests wait in memory outside the queue.
        if queue.get("block_on_overflow", False) is not False:
            problems.append("queue blocks")
        # Without `max_size`, a batch has no limit. No batch at all is the default.
        batch = queue.get("batch", {"max_size": 1})
        if type(batch.get("max_size")) is not int or batch["max_size"] <= 0:
            problems.append(f"batch {batch}")
        # Zero means that the collector never stops repeating a request.
        if str(exporter.get("retry_on_failure", {}).get("max_elapsed_time", "300s"))[0] == "0":
            problems.append("endless retries")

    for name, pipeline in collector["service"]["pipelines"].items():
        processors = [processor.split("/")[0] for processor in pipeline.get("processors", [])]
        # Upstream deprecated `batch` on 2026-11-24 and wants `memory_limiter` to come first.
        if "batch" in processors or "memory_limiter" in processors[1:]:
            problems.append(f"processors {processors} in {name}")
        for kind in ("receivers", "exporters"):
            if set(pipeline[kind]) != set(collector[kind]):
                problems.append(f"unused or unknown {kind} in {name}")
    return problems


def _evidence_rows(adr: str) -> list[list[str]]:
    """Return the cells of the table below the heading `Primary-Source Evidence`."""
    section = adr.split("\n## Primary-Source Evidence\n")[1]
    # Markdown ends a table at the first blank line, and shows the rows after it as plain text.
    header, line, *rows = section[section.index("\n|") + 1 :].split("\n\n")[0].splitlines()
    assert header == "| Upstream | License | Version | Proof / status |"
    assert line == "| :--- | :--- | :--- | :--- |"
    return [[cell.strip() for cell in row.strip().strip("|").split("|")] for row in rows]


def _names(url: str) -> set[str]:
    """Return `owner/repository` and `repository` for a link to GitHub."""
    parts = urlsplit(url).path.casefold().strip("/").split("/")
    on_github = urlsplit(url).hostname == "github.com" and len(parts) > 1
    return {"/".join(parts[:2]), parts[1]} if on_github else set()


def _evidence_problems(layer: str, adr: str, manifest: dict[str, Any]) -> list[str]:
    """Return every difference between an evidence table and the manifest entry of its layer."""
    entry = manifest["layers"][layer]
    pins = dict(entry["pins"])
    if layer == "L9":
        pins["postgres"] = manifest["layers"]["L10_L11"]["pins"]["postgres"]
    exemption = entry.get("grafana_security_patch_exemption", {})
    last_check = datetime.date.fromisoformat(manifest["evidence_updated_at"])
    problems = [f"pin {name}" for name in sorted(set(pins) ^ set(RELEASE_PAGES[layer]))]

    rows = []
    for cells in _evidence_rows(adr):
        if len(cells) != 4 or not all(cells):
            problems.append(f"cells {cells[0]}")
            continue
        links = re.findall(r"\]\((https://[^)\s]+)\)", cells[0])
        if not links:
            problems.append(f"no link {cells[0]}")
        rows.append((links, *cells[1:]))

    for name, version in pins.items():
        page = RELEASE_PAGES[layer].get(name, "").format(version, version.replace(".", "_"))
        found = [row for row in rows if page in row[0]]
        if len(found) != 1:
            problems.append(f"{len(found)} rows for {name} {version}")
            continue
        [(_, spdx, shown, proof)] = found
        if shown != f"`{version}`":
            problems.append(f"version of {name}")
        if spdx not in OSI_LICENSES:
            problems.append(f"license of {name}")
        released = re.search(r"\bReleased ([0-9]{4}-[0-9]{2}-[0-9]{2})\b", proof)
        if released is None:
            problems.append(f"no release date of {name}")
        elif name == "grafana" and version == exemption.get("version"):
            if released[1] != exemption["published_utc"][:10]:
                problems.append("exemption of grafana")
        elif datetime.date.fromisoformat(released[1]) + COOLDOWN > last_check:
            problems.append(f"cooldown of {name}")

    decided = {
        "winners": lambda proof: not re.match("Rejected|Superseded|Candidate", proof),
        "candidates_not_adopted": lambda proof: proof.startswith("Candidate"),
        "rejected": lambda proof: proof.startswith(("Rejected", "Superseded")),
    }
    for kind, agrees in decided.items():
        for name in set(entry.get(kind, [])) - NOT_AN_UPSTREAM:
            proofs = [
                row[3] for row in rows if name.casefold() in set().union(*map(_names, row[0]))
            ]
            if not proofs:
                problems.append(f"no row for {name}")
            problems += [f"{name} is in {kind}" for proof in proofs if not agrees(proof)]
    # ADR-0009 also has the rejected names in one list.
    for listed in re.findall(r"^- \*\*Rejected:\*\* (.+)$", adr, re.MULTILINE):
        if set(re.findall("`([^`]+)`", listed)) != set(entry["rejected"]) - NOT_AN_UPSTREAM:
            problems.append("list of rejected names")
    return problems


def _nav_pages(node: object) -> Iterator[str]:
    """Yield every page in a Zensical nav, but not the titles."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict | list):
        for child in node.values() if isinstance(node, dict) else node:
            yield from _nav_pages(child)


def test_l9_dashboard_sql_only_reads() -> None:
    assert _dashboard_problems(OVERVIEW.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    ("query", "problem"),
    [
        ("INSERT INTO l10.t VALUES (1)", "write insert"),
        ("UPDATE l10.t SET x = 1", "write update"),
        ("DELETE FROM l10.t", "write delete"),
        ("COPY l10.t TO PROGRAM 'id'", "write copy"),
        ("ALTER ROLE grafana_ro RESET ALL", "write alter"),
        ("DROP TABLE l10.t", "write drop"),
        ("GRANT SELECT ON l10.t TO PUBLIC", "write grant"),
        ("CREATE TABLE l10.t (x int)", "write create"),
        ("WITH t AS (DELETE FROM l10.t RETURNING x) SELECT x FROM t", "not a SELECT"),
        ("SELECT x FROM (MERGE l10.t) AS t", "write merge"),
        ("SELECT 1; DROP TABLE l10.t", "other ;"),
        ("SELECT x INTO l10.copy FROM l10.t", "write into"),
        ("SELECT x FROM l10.t FOR UPDATE", "write update"),
        ("SELECT x FROM l10.t FOR KEY SHARE", "write share"),
        ("SELECT set_config('default_transaction_read_only', 'off', false)", "function set_config"),
        ("SELECT pg_catalog.lo_create (0)", "function lo_create"),
        ("SELECT query_to_xml('DROP TABLE l10.t', true, true, '')", "function query_to_xml"),
        ('SELECT "lo_create"(0)', 'other "'),
        ("SELECT E'\\', lo_create(0), '", "other \\"),
        ("SELECT 1 -- hidden", "comment --"),
        ("SELECT 1 /* hidden */", "comment /*"),
        ("", "not a SELECT"),
    ],
)
def test_l9_a_query_that_can_write_is_refused(query: str, problem: str) -> None:
    assert problem in _sql_problems(query)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT 'DROP TABLE l10.t; -- GRANT' AS note",
        "select count (*) from l10.updates where updated_at > '2026-12-24' and (x = 1)",
    ],
)
def test_l9_a_query_that_only_mentions_a_write_is_accepted(query: str) -> None:
    assert _sql_problems(query) == []


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ('"editable": false', '"editable": true', "editable"),
        ('"editable": false', '"editable": 0', "editable"),
        ('"editable": false,', "", "editable"),
        ("schemaname = 'l10'", "schemaname = '${schema}'", "expansion "),
        ("schemaname = 'l10'", "schemaname = '\\u0024schema'", "expansion "),
        ("schemaname = 'l10'", "schemaname = '[[schema]]'", "expansion "),
        ('"rawQuery": true', '"rawQuery": false', "target "),
        ('"rawQuery": true,', '"rawQuery": true, "sql": "SELECT 1",', "target "),
        (
            '"templating": { "list": [] }',
            '"templating": { "list": [{ "query": { "rawSql": "SELECT 1" } }] }',
            "5 queries in 4 targets",
        ),
        ("SELECT schemaname, ", "SELECT lo_unlink(oid), ", "function lo_unlink"),
    ],
)
def test_l9_a_weaker_dashboard_is_refused(old: str, new: str, problem: str) -> None:
    text = OVERVIEW.read_text(encoding="utf-8")
    assert old in text
    problems = _dashboard_problems(text.replace(old, new, 1))
    assert any(found.startswith(problem) for found in problems), problems


def test_l9_collector_is_local_and_bounded() -> None:
    """The bounds are the queue and the memory of the container, as no processor is configured.

    These are settings. Nothing in Docker's default bridge network blocks a connection to outside.
    """
    collector = yaml.safe_load(COLLECTOR.read_text(encoding="utf-8"))
    assert _collector_problems(collector, yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))) == []


GRPC = "receivers.otlp.protocols.grpc.endpoint"
MLFLOW = "exporters.otlp_http/mlflow"
PORTS = "services.otel-collector.ports"


@pytest.mark.parametrize(
    ("path", "value", "problem"),
    [
        (GRPC, "0.0.0.0:4317", "listens on 0.0.0.0"),  # noqa: S104
        (GRPC, ":4317", "listens on "),
        (GRPC, "otel-collector:14317", "receivers and published ports differ"),
        ("receivers.prometheus", {"config": {}}, "receiver prometheus"),
        (f"{PORTS}.0.host_ip", "0.0.0.0", "published on 0.0.0.0"),  # noqa: S104
        (f"{PORTS}.0.host_ip", None, "published on None"),
        (f"{PORTS}.0.published", "4002", "forbidden port 4002"),
        ("extensions", {"zpages": {"endpoint": "otel-collector:55679"}}, "sections "),
        ("service.telemetry.metrics.level", "basic", "telemetry"),
        (f"{MLFLOW}.endpoint", "https://collector.example.com", "exports to https:"),
        (f"{MLFLOW}.endpoint", "http://mlflow:5001", "exports to http://mlflow:5001"),
        (f"{MLFLOW}.traces_endpoint", "http://192.0.2.1:4318", "exports to http://192.0.2.1"),
        (f"{MLFLOW}.proxy_url", "http://proxy.example.com", "exports to http://proxy."),
        (MLFLOW, {"sending_queue": {"sizer": "bytes", "queue_size": 1}}, "no endpoint"),
        ("services.otel-collector.network_mode", "host", "service network_mode"),
        ("services.otel-collector.command", ["--config=https://example.com"], "service command"),
        ("services.otel-collector.environment", {"HTTPS_PROXY": "x"}, "service environment"),
        (f"{MLFLOW}.headers.authorization", "${env:TOKEN}", "expansion "),
        ("exporters.debug", {}, "exporter debug"),
        (f"{MLFLOW}.sending_queue.sizer", "requests", "queue {"),
        (f"{MLFLOW}.sending_queue.queue_size", 1024**3, "queue {"),
        (f"{MLFLOW}.sending_queue.queue_size", 0, "queue {"),
        (f"{MLFLOW}.sending_queue", {}, "queue {"),
        (f"{MLFLOW}.sending_queue.block_on_overflow", True, "queue blocks"),
        (f"{MLFLOW}.sending_queue.batch", {}, "batch {"),
        (f"{MLFLOW}.sending_queue.batch", {"max_size": 0}, "batch {"),
        (f"{MLFLOW}.retry_on_failure", {"max_elapsed_time": 0}, "endless retries"),
        ("services.otel-collector.mem_limit", "256m", "queue {"),
        ("service.pipelines.traces.processors", ["batch"], "processors "),
        ("service.pipelines.traces.processors", ["filter", "memory_limiter"], "processors "),
        ("service.pipelines.traces.exporters", ["otlp_http"], "unused or unknown exporters"),
    ],
)
def test_l9_a_weaker_collector_is_refused(path: str, value: object, problem: str) -> None:
    collector = yaml.safe_load(COLLECTOR.read_text(encoding="utf-8"))
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    *parents, last = path.split(".")
    node: Any = compose if parents[:1] == ["services"] else collector
    for parent in parents:
        node = node[int(parent)] if isinstance(node, list) else node[parent]
    node[last] = value
    problems = _collector_problems(collector, compose)
    assert any(found.startswith(problem) for found in problems), problems


@pytest.mark.parametrize(
    "processors", [["memory_limiter"], ["memory_limiter", "filter"], ["queue_batch"]]
)
def test_l9_processors_that_upstream_recommends_are_accepted(processors: list[str]) -> None:
    collector = yaml.safe_load(COLLECTOR.read_text(encoding="utf-8"))
    collector["processors"] = {name: {} for name in processors}
    collector["service"]["pipelines"]["traces"]["processors"] = processors
    assert _collector_problems(collector, yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))) == []


def test_l9_every_docs_build_is_strict() -> None:
    # The rest of each line counts too, so `|| true` or a missing option fails.
    for name, builds in (
        ("justfile", 1),
        (".github/workflows/ci.yml", 2),
        (".github/workflows/pages.yml", 1),
    ):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        found = re.findall(r"\bzensical build.*", text)
        assert found == ["zensical build --clean --strict"] * builds, name


def test_l9_nav_has_every_page_once() -> None:
    # `test_harness_contracts.py` looks for the other mistake, an entry without a page. The strict
    # build accepts both. The nav uses TOML 1.1, which `tomllib` can't read before Python 3.15.
    project = tomli.loads((REPO_ROOT / "zensical.toml").read_text(encoding="utf-8"))["project"]
    docs = REPO_ROOT / project["docs_dir"]
    pages = sorted(page.relative_to(docs).as_posix() for page in docs.rglob("*.md"))
    assert sorted(_nav_pages(project["nav"])) == pages


@pytest.mark.parametrize(
    ("link", "status", "report"),
    [
        ("other.md#section", 0, "No issues found"),
        ("missing.md", 1, "page does not exist"),
        ("other.md#missing", 1, "anchor does not exist"),
    ],
)
def test_l9_strict_build_refuses_a_broken_link(
    tmp_path: Path, link: str, status: int, report: str
) -> None:
    """Use this repository's `zensical.toml`, because its `validation` could turn the check off."""
    shutil.copy(REPO_ROOT / "zensical.toml", tmp_path)
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "index.md").write_text(f"# Index\n\n[link]({link})\n", encoding="utf-8")
    (docs / "other.md").write_text("# Other\n\n## Section\n", encoding="utf-8")
    res = subprocess.run(
        [sys.executable, "-m", "zensical", "build", "--clean", "--strict"],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
    )
    output = res.stdout + res.stderr
    assert res.returncode == status and report in output, output


@pytest.mark.parametrize("layer", ADRS)
def test_l8_l9_evidence_matches_the_manifest(layer: str) -> None:
    manifest = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    assert _evidence_problems(layer, ADRS[layer].read_text(encoding="utf-8"), manifest) == []


@pytest.mark.parametrize(
    ("layer", "pattern", "new", "problem"),
    [
        ("L8", r"\| `9\.2\.0` \|", "| `9.1.0` |", "version of pytest"),
        ("L8", r"releases/tag/0\.3\.298", "releases/tag/0.3.297", "0 rows for inspect_ai 0.3.298"),
        ("L8", r"\| MPL-2\.0 \|", "| BUSL-1.1 |", "license of hypothesis"),
        ("L8", r"\| MPL-2\.0 \|", "|", "cells [HypothesisWorks/hypothesis]"),
        ("L8", r"Released 2026-12-16 \(PyPI", "Released 2026-12-23 (PyPI", "cooldown of "),
        ("L8", r"\n\| \[microsoft/playwright-mcp\].*", "", "no row for microsoft/playwright-mcp"),
        ("L8", r"Candidate(, not adopted: no eval)", r"Now\1", "microsoft/playwright-mcp is in"),
        ("L9", r"(\n\| \[grafana/grafana\].*)", r"\1\1", "2 rows for grafana 13.4.1"),
        ("L9", r"(\n\| \[zensical/zensical\])", r"\n\1", "0 rows for zensical 0.1.7"),
        ("L9", r"Released 2026-12-22\.", "Released 2026-12-21.", "exemption of grafana"),
        ("L9", r"Released (2026-11-12)", r"\1", "no release date of postgres"),
        ("L9", r"\n\| \[jaegertracing/jaeger\].*", "", "no row for jaegertracing/jaeger"),
        ("L9", r"Rejected: a whole cluster", "A whole cluster", "kubernetes-sigs/kind is in rej"),
        ("L9", r"(- \*\*Rejected:\*\* )`mkdocs`, ", r"\1", "list of rejected names"),
    ],
)
def test_l8_l9_drifted_evidence_is_refused(
    layer: str, pattern: str, new: str, problem: str
) -> None:
    manifest = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    adr, edits = re.subn(pattern, new, ADRS[layer].read_text(encoding="utf-8"), count=1)
    assert edits == 1
    problems = _evidence_problems(layer, adr, manifest)
    assert any(found.startswith(problem) for found in problems), problems


@pytest.mark.parametrize(
    ("layer", "change", "problem"),
    [
        ("L8", {"pins": {"promptfoo": "0.128.0"}}, "pin promptfoo"),
        ("L8", {"pins": {"openai": "3.73.0"}}, "0 rows for openai 3.73.0"),
        ("L8", {"winners": ["example/evals"]}, "no row for example/evals"),
        ("L9", {"winners": ["grafana/alloy"]}, "grafana/alloy is in winners"),
        ("L9", {"rejected": ["prometheus/prometheus"]}, "no row for prometheus/prometheus"),
    ],
)
def test_l8_l9_manifest_change_without_evidence_is_refused(
    layer: str, change: dict[str, Any], problem: str
) -> None:
    manifest = copy.deepcopy(tomllib.loads(MANIFEST.read_text(encoding="utf-8")))
    entry = manifest["layers"][layer]
    for key, value in change.items():
        entry[key] = entry[key] | value if isinstance(value, dict) else entry[key] + value
    problems = _evidence_problems(layer, ADRS[layer].read_text(encoding="utf-8"), manifest)
    assert problem in problems
