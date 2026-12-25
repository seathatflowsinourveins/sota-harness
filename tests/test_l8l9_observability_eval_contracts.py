"""Contracts for the dashboard SQL, the trace collector, the strict docs, and the L8/L9 evidence.

`test_harness_contracts.py` and `test_sdk_contracts.py` compare the observability files with
reviewed copies. The checks here are rules instead, which must still hold after a file and its
copies change together. They refuse what nobody has reviewed. So a new setting of the collector,
SQL function, or way to write a build also needs a change here, even if it is harmless.

A failed check of a config file names a reviewed setting or an SQL word. It shows no other value or
key, because it could be a secret.
"""

import contextlib
import datetime
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import tomli
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github/workflows"
DASHBOARDS = REPO_ROOT / "configs/observability/grafana/dashboards"
COLLECTOR = REPO_ROOT / "configs/observability/otel-collector.yaml"
COMPOSE = REPO_ROOT / "configs/observability/compose.yaml"
MANIFEST = REPO_ROOT / "UPSTREAM_MANIFEST.toml"
ADRS = {
    "L8": REPO_ROOT / "docs/adrs/ADR-0008-L8-adversarial-review-and-eval-loops.md",
    "L9": REPO_ROOT / "docs/adrs/ADR-0009-L9-observability-and-strict-docs.md",
}

# Names in double quotes are "other" too, because they can hide the name of a function.
SQL_TOKEN = re.compile(
    r"(?P<text>'[^'\\]*')|(?P<word>[a-z_][a-z0-9_]*)|(?P<number>[0-9]+)|(?P<space>\s+)"
    r"|(?P<comment>--|/\*)|(?P<symbol>::|!=|\|\||[(),.=<>*+/%-])|(?P<other>.)",
    re.ASCII | re.IGNORECASE | re.DOTALL,
)
# `INTO`, `SHARE`, and `UPDATE` can also be part of a SELECT, which then writes or locks rows.
WRITE_WORD = re.compile(
    "alter|analyze|call|cluster|copy|create|delete|do|drop|execute|grant|insert|into|lock"
    "|merge|refresh|reindex|revoke|set|share|truncate|update|vacuum"
)
# A SELECT can write through a function, such as `lo_create` or `set_config`, and `query_to_xml`
# runs SQL from a string. So only these may stand before a bracket. Add others only if they just
# read.
READ_FUNCTIONS = {"count", "current_database", "current_setting", "pg_database_size"}
# These can stand before a bracket and are no functions.
KEYWORDS = set(
    re.findall(
        r"\w+",
        "all and any as by case cast distinct else exists filter from having in join not on or "
        "over select then using when where",
    )
)
TARGET_KEYS = {"datasource", "editorMode", "format", "rawQuery", "rawSql", "refId"}

# Every setting of the collector. Another one could listen, such as an extension, send, such as
# `proxy_url`, or lift a limit, such as `enabled: false`, `block_on_overflow`, or `batch`.
COLLECTOR_SETTINGS = {
    ("receivers", "otlp", "protocols", "grpc", "endpoint"),
    ("receivers", "otlp", "protocols", "http", "endpoint"),
    ("exporters", "otlp_http/mlflow", "endpoint"),
    ("exporters", "otlp_http/mlflow", "headers", "x-mlflow-experiment-id"),
    ("exporters", "otlp_http/mlflow", "sending_queue", "sizer"),
    ("exporters", "otlp_http/mlflow", "sending_queue", "queue_size"),
    ("service", "telemetry", "metrics", "level"),
    ("service", "pipelines", "traces", "receivers", "0"),
    ("service", "pipelines", "traces", "exporters", "0"),
}
# Another key could change the configuration, the network, or the proxy of the collector.
SERVICE_KEYS = set(
    re.findall(
        r"\w+",
        "cap_drop cpus depends_on hostname image logging mem_limit pids_limit ports read_only "
        "restart security_opt volumes",
    )
)

STRICT_BUILD = "uv run --no-sync zensical build --clean --strict"
# One plain command, without a shell operator that could hide its failure.
PLAIN_COMMAND = re.compile(r"uv run --no-sync [\w .=/-]+")

# The other pins are Python packages, which must be in uv.lock.
IMAGES = {"grafana", "mlflow", "otel_collector", "postgres"}
DAY = "`?([0-9]{4}-[0-9]{2}-[0-9]{2})"
# These two manifest entries are a file of this repository and a kind of tool, so they have no row.
NOT_AN_UPSTREAM = {"REVIEW.md", "custom-html-dashboards"}
# Rejected, but in no list of the manifest: other stores for the L10 data, and other eval runners.
ONLY_IN_THE_ADR = {
    "www.sqlite.org",
    "mariadb/server",
    "motherduckdb/grafana-duckdb-datasource",
    "openai/evals",
    "eleutherai/lm-evaluation-harness",
    "confident-ai/deepeval",
}
STATUS_WORDS = {
    "winners": ("Released", "`v"),
    "candidates_not_adopted": ("Candidate",),
    "rejected": ("Rejected", "Superseded"),
}


def _github(name: str, tag: str) -> tuple[str, str]:
    return f"https://github.com/{name}/releases/tag/", tag


OTEL = ("Apache-2.0", *_github("open-telemetry/opentelemetry-python", "v{0}"))
MLFLOW = ("Apache-2.0", *_github("mlflow/mlflow", "v{0}"))
# For each pin: the license, the release page, and what else its row must say about the version.
# {0} is the version, {1} is the version with underscores, and {2} is the release date in uv.lock.
RELEASES: dict[str, dict[str, tuple[str, ...]]] = {
    "L8": {
        "inspect_ai": ("MIT", *_github("UKGovernmentBEIS/inspect_ai", "{0}")),
        "openai": ("Apache-2.0", *_github("openai/openai-python", "v{0}")),
        "pytest": ("MIT", *_github("pytest-dev/pytest", "{0}")),
        "pytest_xdist": ("MIT", *_github("pytest-dev/pytest-xdist", "v{0}")),
        "hypothesis": ("MPL-2.0", *_github("HypothesisWorks/hypothesis", "v{0}")),
    },
    "L9": {
        "opentelemetry_api": OTEL,
        "opentelemetry_sdk": OTEL,
        # The server and the wheel are two pins in one row, so both must have the same version.
        "mlflow": (*MLFLOW, "`ghcr.io/mlflow/mlflow:v{0}`"),
        "mlflow_skinny": (
            *MLFLOW,
            "([PyPI `{0}`](https://pypi.org/project/mlflow-skinny/{0}/), released {2}, Apache-2.0)",
        ),
        "alembic": ("MIT", *_github("sqlalchemy/alembic", "rel_{1}")),
        "sqlalchemy": ("MIT", *_github("sqlalchemy/sqlalchemy", "rel_{1}")),
        "zensical": ("MIT", *_github("zensical/zensical", "v{0}")),
        "otel_collector": (
            "Apache-2.0",
            *_github("open-telemetry/opentelemetry-collector-releases", "v{0}"),
        ),
        "grafana": ("AGPL-3.0-only", *_github("grafana/grafana", "v{0}")),
        # In the manifest, this one is in [layers.L10_L11], because PostgreSQL stores L10 data.
        "postgres": (
            "PostgreSQL",
            "https://www.postgresql.org/docs/release/",
            "{0}/",
            "/REL_{1}/COPYRIGHT",
        ),
    },
}


def _hide_values[**P](check: Callable[P, list[str]]) -> Callable[P, list[str]]:
    """Turn an error in a check into a problem, because pytest would show the arguments."""

    @functools.wraps(check)
    def run(*args: P.args, **kwargs: P.kwargs) -> list[str]:
        try:
            return check(*args, **kwargs)
        except Exception as exc:
            # The first frame is this function, the second one is the check.
            line = traceback.extract_tb(exc.__traceback__)[1].lineno
            return [f"{type(exc).__name__} in line {line}"]

    return run


def _load(path: Path) -> Any:
    """Read a YAML or JSON file. The error of a parser or decoder would show a part of it."""
    with contextlib.suppress(ValueError, yaml.YAMLError):
        text = path.read_text(encoding="utf-8")
        return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    pytest.fail(f"{path.name} is not valid", pytrace=False)


def _load_toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _find(node: object, key: str) -> Iterator[Any]:
    """Yield every value that is stored under `key`, at any depth."""
    if isinstance(node, dict):
        if key in node:
            yield node[key]
        node = list(node.values())
    if isinstance(node, list):
        for value in node:
            yield from _find(value, key)


def _settings(node: object, *path: str) -> Iterator[tuple[tuple[str, ...], object]]:
    """Yield every value that has no keys or items of its own, after the path to it."""
    if isinstance(node, dict | list) and node:
        for key, value in node.items() if isinstance(node, dict) else enumerate(node):
            yield from _settings(value, *path, str(key))
    else:
        yield path, node


def _shown(path: tuple[str, ...]) -> str:
    """Show only reviewed names. Without its space, `key: value` is a key, and so is `{ value }`."""
    names = {name for setting in COLLECTOR_SETTINGS for name in setting}
    return ".".join(name if name in names else "*" for name in path)


def _expansions(node: object, *marks: str) -> list[str]:
    """Look for a mark in every value and in every key."""
    texts = [text for path, value in _settings(node) for text in (*path, str(value))]
    return ["expansion" for text in texts if any(mark in text for mark in marks)]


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
    for before, (kind, name), after in zip([("", ""), *tokens], tokens, tokens[1:], strict=False):
        # A function in another schema can have the name of a harmless one.
        known = name in READ_FUNCTIONS | KEYWORDS and before != ("symbol", ".")
        if kind == "word" and after == ("symbol", "(") and not known:
            problems.append(f"function {name}")
        # PostgreSQL also calls a function for `(1).lo_unlink`.
        if name == ")" and after == ("symbol", "."):
            problems.append("function after a bracket")
    return problems


@_hide_values
def _dashboard_problems(dashboard: dict[str, Any]) -> list[str]:
    """Return how the SQL of a dashboard could change data, and if it can be edited or expanded."""
    problems = [] if dashboard.get("editable") is False else ["editable"]
    # Grafana also runs the queries of variables and annotations, and has several forms for them.
    for key in ("annotations", "templating"):
        if dashboard.get(key) != {"list": []}:
            problems.append(key)
    # Grafana 13.4.1 replaces `[[name]]` too, and its built-in variables need no entry under
    # `templating`.
    problems += _expansions(dashboard, "$", "[[")
    # The content of a library panel is in Grafana's database and not in this file.
    problems += ["library panel" for _ in _find(dashboard, "libraryPanel")]
    targets = [target for found in _find(dashboard, "targets") for target in found]
    for target in targets:
        if set(target) != TARGET_KEYS or target["rawQuery"] is not True:
            problems.append("keys of a target")
    queries = list(_find(dashboard, "rawSql"))
    if not queries or len(queries) != len(targets):
        problems.append(f"queries: {len(queries)} in {len(targets)} targets")
    return problems + [problem for query in queries for problem in _sql_problems(query)]


def _folder_problems(folder: Path) -> dict[str, list[str]]:
    """Return the problems of every dashboard below a folder, by its path and not only its name."""
    files = sorted(folder.rglob("*.json"))
    return {str(file.relative_to(folder)): _dashboard_problems(_load(file)) for file in files}


@_hide_values
def _collector_problems(collector: dict[str, Any], compose: dict[str, Any]) -> list[str]:
    """Return how the collector could be reached, grow without a limit, or send data elsewhere."""
    changed = {path for path, _ in _settings(collector)} ^ COLLECTOR_SETTINGS
    if changed:
        return [f"setting {_shown(path)}" for path in sorted(changed)]
    service, mlflow = compose["services"]["otel-collector"], compose["services"]["mlflow"]
    problems = ["keys of the service"] if set(service) != SERVICE_KEYS else []
    # A network of its own could have another driver, and `include` could bring one in.
    if not set(compose) <= {"name", "secrets", "services", "volumes"}:
        problems.append("sections of compose.yaml")
    # Otherwise, the image would run with its own configuration, which listens on every address.
    if service.get("volumes") != ["./otel-collector.yaml:/etc/otelcol/config.yaml:ro"]:
        problems.append("configuration file")
    if not str(service.get("image")).startswith("otel/opentelemetry-collector:"):
        problems.append("image")
    # The collector replaces ${NAME} and ${https:...} before it reads the values.
    problems += _expansions(collector, "$")

    # Docker can't publish a container's own loopback, so the receivers listen on the hostname of
    # the container, and the published address is what has to be a loopback one (ADR-0009).
    if (service["hostname"], mlflow["hostname"]) != ("otel-collector", "mlflow"):
        problems.append("hostname")
    listening = {}
    for name, protocol in collector["receivers"]["otlp"]["protocols"].items():
        host, _, listening[name] = protocol["endpoint"].rpartition(":")
        if host != service["hostname"]:
            problems.append(f"address of receiver {name}")
    layers = _load_toml(MANIFEST)["layers"]
    if listening["http"] != layers["L5"]["gateway_tracing_addr"].rpartition(":")[2]:
        problems.append("port of receiver http differs from gateway_tracing_addr")
    for port in service["ports"]:
        if set(port) != {"host_ip", "published", "target"} or port["host_ip"] != "127.0.0.1":
            problems.append("published address")
        # The broker ports are also forbidden inside a container (REVIEW.md).
        ports = {int(port["published"]), int(port["target"])}
        problems += [
            f"forbidden port {n}" for n in ports & set(layers["L10_L11"]["forbidden_ports"])
        ]
        if len(ports) != 1:
            problems.append("published port")
    # With this, the check of the container ports above also covers the receivers.
    if sorted(listening.values()) != sorted(str(port["target"]) for port in service["ports"]):
        problems.append("receivers and published ports differ")

    exporter = collector["exporters"]["otlp_http/mlflow"]
    [mlflow_port] = [arg[7:] for arg in mlflow["command"] if arg.startswith("--port=")]
    if exporter["endpoint"] != f"http://{mlflow['hostname']}:{mlflow_port}":
        problems.append("address of the exporter")
    pipeline = collector["service"]["pipelines"]["traces"]
    if pipeline != {"receivers": ["otlp"], "exporters": ["otlp_http/mlflow"]}:
        problems.append("pipeline")
    # Metrics would open one more port in the container.
    if collector["service"]["telemetry"]["metrics"]["level"] != "none":
        problems.append("telemetry")

    # While MLflow is down, spans wait in memory. The default counts requests of any size. Decoded
    # spans need more memory than their serialized size, so the queue gets at most one eighth.
    memory = re.fullmatch("([1-9][0-9]*)([mg])", str(service.get("mem_limit")))
    most = int(memory[1]) * {"m": 1024**2, "g": 1024**3}[memory[2]] // 8 if memory else 0
    queue = exporter["sending_queue"]
    size = queue["queue_size"]
    if queue["sizer"] != "bytes" or type(size) is not int or not 0 < size <= most:
        problems.append("queue")
    return problems


def _jobs_with_a_strict_build(workflow: dict[str, Any]) -> set[str]:
    """Return the jobs with a step that always runs the strict docs build and can fail on it."""
    # GitHub also skips a job that needs a skipped one, or whose matrix is empty.
    optional = {"continue-on-error", "defaults", "if", "needs", "strategy"}
    jobs = {} if "defaults" in workflow else workflow["jobs"]
    found = set()
    for name, job in jobs.items():
        for step in job.get("steps", []):
            lines = [line.strip() for line in step.get("run", "").splitlines()]
            # By default, GitHub runs the lines with `bash -e`, so every one of them can fail.
            plain = set(step) == {"name", "run"} and all(map(PLAIN_COMMAND.fullmatch, lines))
            if not optional & set(job) and plain and STRICT_BUILD in lines:
                found.add(name)
    return found


def _just_check_problems(just: dict[str, Any]) -> list[str]:
    """Return why `just check` would not fail on a failed docs build."""
    docs = just["recipes"]["docs"]
    problems = []
    if "docs" not in [needed["recipe"] for needed in just["recipes"]["check"]["dependencies"]]:
        problems.append("dependency")
    # `just` stops after a failed line, unless the line starts with `-`. A line above the build
    # could skip it or join it with a backslash. A script goes on after a failed line.
    script = docs["shebang"] or just["settings"]["default_script"]
    if script or docs["body"][:1] != [[STRICT_BUILD]]:
        problems.append("recipe")
    return problems


def _nav_pages(node: object) -> Iterator[str]:
    """Yield every page in a Zensical nav, but no titles and no web addresses."""
    if isinstance(node, dict):
        # Zensical's `_convert_nav_item` returns after the first key, silently dropping any others.
        if len(node) != 1:
            raise ValueError(f"nav mapping must have exactly one key, got {len(node)}")
        node = list(node.values())
    if isinstance(node, list):
        for child in node:
            yield from _nav_pages(child)
    elif isinstance(node, str) and "://" not in node:
        yield node


def _evidence_rows(adr: str) -> list[list[str]]:
    """Return the cells of the table below the heading `Primary-Source Evidence`."""
    section = adr.split("\n## Primary-Source Evidence\n")[1]
    # Markdown ends a table at the first blank line, and shows the rows after it as plain text.
    header, line, *rows = section[section.index("\n|") + 1 :].split("\n\n")[0].splitlines()
    assert header == "| Upstream | License | Version | Proof / status |"
    assert line == "| :--- | :--- | :--- | :--- |"
    parsed: list[list[str]] = []
    for row in rows:
        if "<!--" in row or "-->" in row or not (row.startswith("|") and row.endswith("|")):
            raise ValueError(f"malformed evidence row: {row!r}")
        parsed.append([cell.strip() for cell in re.split(r"(?<!\\)\|", row)[1:-1]])
    return parsed


def _names(url: str) -> set[str]:
    """Return `owner/repository` and `repository` for a link to GitHub, or else the host."""
    parts = urlsplit(url).path.casefold().strip("/").split("/")
    on_github = urlsplit(url).hostname == "github.com" and len(parts) > 1
    return {"/".join(parts[:2]), parts[1]} if on_github else {str(urlsplit(url).hostname)}


def _status_problems(entry: dict[str, Any], rows: list[tuple[list[str], str]]) -> list[str]:
    """Compare the first words of each proof with the lists of names in the manifest."""
    problems = []
    for kind, words in STATUS_WORDS.items():
        listed = {name.casefold() for name in set(entry.get(kind, [])) - NOT_AN_UPSTREAM}
        for name in listed:
            proofs = [proof for links, proof in rows if name in set().union(*map(_names, links))]
            if not proofs:
                problems.append(f"no row for {name}")
            problems += [f"{name} is in {kind}" for proof in proofs if not proof.startswith(words)]
        # A row can't show that it is a winner, because others have a release date too.
        known = listed | (ONLY_IN_THE_ADR if kind == "rejected" else set())
        for links, proof in rows:
            if kind != "winners" and proof.startswith(words):
                names = [_names(link) for link in links]
                problems += [f"{min(n)} is not in {kind}" for n in names if not n & known]
    return problems


def _evidence_problems(layer: str, adr: str, manifest: dict[str, Any]) -> list[str]:
    """Return where an evidence table contradicts the manifest entry of its layer, or `uv.lock`.

    It can't find a winner that is missing in the manifest, because the row doesn't say that it is
    one. It doesn't check the cooldown: `exclude-newer` does that for `uv.lock`, and the review does
    it for the images.
    """
    entry = manifest["layers"][layer]
    problems, rows = [], []
    if adr.split("\n## Primary-Source Evidence\n")[1].count("\n\n|") != 1:
        problems.append("blank line in the table")
    for cells in _evidence_rows(adr):
        links = re.findall(r"\[([^\]]+)\]\((https://[^)\s]+)\)", cells[0])
        if len(cells) != 4 or not all(cells) or not links:
            problems.append(f"cells {cells[0]}")
            continue
        # In a copied row, one of the two can still name the other upstream.
        for text, url in links:
            repository = re.match(r"https://github\.com/[^/]+/[^/]+(/releases/tag/|$)", url)
            if repository and text.casefold() not in _names(url):
                problems.append(f"link of {text}")
        rows.append(([url for _, url in links], *cells[1:]))
    problems += _status_problems(entry, [(links, proof) for links, _, _, proof in rows])

    pins = dict(entry["pins"])
    if layer == "L9":
        pins["postgres"] = manifest["layers"]["L10_L11"]["pins"]["postgres"]
        rejected = re.findall(r"^- \*\*Rejected:\*\* (.+)$", adr, re.MULTILINE)
        if [set(re.findall("`([^`]+)`", names)) for names in rejected] != [
            set(entry["rejected"]) - NOT_AN_UPSTREAM
        ]:
            problems.append("list of rejected names")
    problems += [f"pin {name}" for name in sorted(set(pins) ^ set(RELEASES[layer]))]

    locked = {p["name"]: p for p in _load_toml(REPO_ROOT / "uv.lock")["package"]}
    image = _load(COMPOSE)["services"]["postgres"]["image"]

    for name in sorted(set(pins) & set(RELEASES[layer])):
        version = pins[name]
        license_id, pages, *details = RELEASES[layer][name]
        package = locked.get(name.replace("_", "-"), {})
        files = [package.get("sdist", {}), *package.get("wheels", [])]
        uploaded_dts = [
            datetime.datetime.fromisoformat(str(file["upload-time"])) for file in files if file
        ]
        uploaded = {dt.date().isoformat() for dt in uploaded_dts}
        latest_dt = max(uploaded_dts) if uploaded_dts else None
        latest = latest_dt.date().isoformat() if latest_dt else ""
        words = version, version.replace(".", "_"), latest
        details = [text.format(*words) for text in details]
        if not package and name not in IMAGES:
            problems.append(f"{name} is not in uv.lock")
        # A row that stays for an old version counts too.
        found = [row for row in rows if any(link.startswith(pages) for link in row[0])]
        if len(found) != 1:
            problems.append(f"{len(found)} rows for {name}")
            continue
        [(links, spdx, shown, proof)] = found
        if pages + details.pop(0) not in links or shown != f"`{version}`":
            problems.append(f"version of {name}")
        if spdx != license_id:
            problems.append(f"license of {name}")
        if name == "postgres":
            tag, _, digest = image.partition("@")
            pg_tag = tag.partition(":")[2]
            pg_url = f"https://hub.docker.com/v2/repositories/library/postgres/tags/{pg_tag}"
            details += [f"`{tag}`", f"]({pg_url})", f"Digest: `{digest}`"]
        # The number and not the text, because the one of the image comes from compose.yaml.
        problems += [f"proof of {name}: {i}" for i, text in enumerate(details) if text not in proof]

        if name == "mlflow_skinny":
            # The server in the same row can come out on the day after the wheel.
            days = [datetime.date.fromisoformat(day) for day in uploaded]
            uploaded |= {str(day + datetime.timedelta(days=1)) for day in days}
        exemption = entry.get(f"{name}_security_patch_exemption")
        if exemption:
            uploaded = {exemption["published_utc"][:10]}
        dates = re.findall(rf"(?:^Released|/\), released) {DAY}", proof)
        all_days = re.findall(r"(?<![0-9-])([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9-])", proof)
        bad_days = False
        for day_text in all_days:
            try:
                datetime.date.fromisoformat(day_text)
            except ValueError:
                bad_days = True
        raw_times = re.findall(r"`<= ([^`]+)`", proof)
        parsed_times: list[datetime.datetime] = []
        bad_times = False
        for raw_ts in raw_times:
            try:
                parsed = datetime.datetime.fromisoformat(raw_ts)
                if parsed.tzinfo != datetime.UTC or not raw_ts.endswith(("Z", "+00:00")):
                    bad_times = True
                parsed_times.append(parsed)
            except ValueError:
                bad_times = True
        if not re.match(f"Released {DAY}", proof) or bad_days:
            problems.append(f"no release date of {name}")
        elif (
            "<= " in proof
            and (not raw_times or bad_times)
            or bad_times
            or (
                latest_dt is not None
                and parsed_times
                # `uv.lock` truncates PyPI upload times to milliseconds; match at ms precision.
                and any(
                    ts.replace(microsecond=(ts.microsecond // 1000) * 1000)
                    != latest_dt.replace(microsecond=(latest_dt.microsecond // 1000) * 1000)
                    or ts < latest_dt
                    for ts in parsed_times
                )
            )
            or uploaded
            and not (dates and set(dates) <= uploaded)
        ):
            problems.append(f"release date of {name}")
        if package and package["version"] != version:
            problems.append(f"version of {name} in uv.lock")
    return problems


def test_l9_dashboard_sql_only_reads() -> None:
    problems = _folder_problems(DASHBOARDS)
    assert problems and not any(problems.values()), problems


def test_l9_dashboards_with_the_same_file_name_are_all_checked(tmp_path: Path) -> None:
    reviewed = json.dumps(_load(DASHBOARDS / "l10-overview.json"))
    for folder, text in (("a", reviewed.replace("false", "true")), ("b", reviewed)):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "overview.json").write_text(text, encoding="utf-8")
    problems = _folder_problems(tmp_path)
    assert "editable" in problems["a/overview.json"] and problems["b/overview.json"] == []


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
        ("COMMENT ON TABLE l10.t IS 'x'", "not a SELECT"),
        ("WITH t AS (DELETE FROM l10.t RETURNING x) SELECT x FROM t", "not a SELECT"),
        ("SELECT x FROM (MERGE l10.t) AS t", "write merge"),
        ("SELECT 1; DROP TABLE l10.t", "other ;"),
        ("SELECT x INTO l10.copy FROM l10.t", "write into"),
        ("SELECT x FROM l10.t FOR UPDATE", "write update"),
        ("SELECT x FROM l10.t FOR KEY SHARE", "write share"),
        ("SELECT set_config('default_transaction_read_only', 'off', false)", "function set_config"),
        ("SELECT pg_catalog.lo_create (0)", "function lo_create"),
        ("SELECT l10.count(1)", "function count"),
        ("SELECT query_to_xml('DROP TABLE l10.t', true, true, '')", "function query_to_xml"),
        ("SELECT (16400::oid).lo_unlink", "function after a bracket"),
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
        "SELECT a.x || '.' || b.y AS name FROM l10.a JOIN l10.b ON (a.x != b.y) WHERE a.x % 2 = 0",
        "SELECT count(*) FILTER (WHERE x > 0) AS positive, CAST(x AS int) FROM l10.t GROUP BY (x)",
        "SELECT name, comment FROM pg_available_extensions",
    ],
)
def test_l9_a_query_that_only_reads_is_accepted(query: str) -> None:
    assert _sql_problems(query) == []


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"editable": True}, "editable"),
        ({"editable": 0}, "editable"),
        ({"title": "${name}"}, "expansion"),
        ({"title": "[[name]]"}, "expansion"),
        ({"links": [{"$name": 1}]}, "expansion"),
        ({"templating": {"list": [{"type": "query", "query": "DELETE FROM l10.t"}]}}, "templating"),
        ({"annotations": {"list": [{"rawQuery": "DELETE FROM l10.t"}]}}, "annotations"),
        ({"panels": []}, "queries: 0 in 0 targets"),
        ({"panels": [{"libraryPanel": {"uid": "x"}}]}, "library panel"),
        ({"extra": {"rawSql": "SELECT 1"}}, "queries: "),
        ({"extra": {"targets": [{"rawSql": "SELECT 1", "sql": {}}]}}, "keys of a target"),
        ({"panels": [{"targets": [{"rawSql": "SELECT lo_create(0)"}]}]}, "function lo_create"),
    ],
)
def test_l9_a_weaker_dashboard_is_refused(
    tmp_path: Path, change: dict[str, Any], problem: str
) -> None:
    file = tmp_path / "x.json"
    # JSON can also write a dollar sign as \u0024, which a search in the file would miss.
    text = json.dumps(_load(DASHBOARDS / "l10-overview.json") | change).replace("$", "\\u0024")
    file.write_text(text, encoding="utf-8")
    problems = _dashboard_problems(_load(file))
    assert any(found.startswith(problem) for found in problems), problems


def test_l9_collector_is_local_and_bounded() -> None:
    """The bounds are the queue and the memory of the container, as no processor is configured.

    These are settings. Compose's bridge network doesn't block a connection to the outside.
    """
    problems = _collector_problems(_load(COLLECTOR), _load(COMPOSE))
    assert problems == []


GRPC = "receivers.otlp.protocols.grpc.endpoint"
HTTP = "receivers.otlp.protocols.http"
EXPORTER = "exporters.otlp_http/mlflow"
SERVICE = "services.otel-collector"


@pytest.mark.parametrize(
    ("path", "value", "problem"),
    [
        (GRPC, "0.0.0.0:4317", "address of receiver grpc"),  # noqa: S104
        (GRPC, ":4317", "address of receiver grpc"),
        (GRPC, "otel-collector:14317", "receivers and published ports differ"),
        (f"{HTTP}.endpoint", "otel-collector:4317", "port of receiver http"),
        (f"{HTTP}.cors", {"allowed_origins": ["*"]}, "setting receivers.otlp.protocols.http.*"),
        ("receivers.prometheus", {}, "setting receivers.*"),
        (f"{SERVICE}.hostname", "0.0.0.0", "hostname"),  # noqa: S104
        (f"{SERVICE}.ports.0.host_ip", "0.0.0.0", "published address"),  # noqa: S104
        (f"{SERVICE}.ports.0", {"published": "4317", "target": 4317}, "published address"),
        (f"{SERVICE}.ports.0", "4317:4317", "TypeError in line "),
        (f"{SERVICE}.ports.0.published", "4137", "published port"),
        (f"{SERVICE}.ports.0.published", "4002", "forbidden port 4002"),
        (f"{SERVICE}.ports.0.target", 4002, "forbidden port 4002"),
        ("extensions", {"zpages": {"endpoint": "otel-collector:55679"}}, "setting *"),
        ("service.telemetry.metrics.level", "basic", "telemetry"),
        ("service.telemetry.traces", {"processors": []}, "setting service.telemetry.traces.*"),
        (f"{EXPORTER}.endpoint", "https://collector.example.com", "address of the exporter"),
        (f"{EXPORTER}.endpoint", "http://mlflow:5001", "address of the exporter"),
        (f"{EXPORTER}.traces_endpoint", "http://192.0.2.1", f"setting {EXPORTER}.*"),
        (f"{EXPORTER}.proxy_url", "http://192.0.2.1", f"setting {EXPORTER}.*"),
        (f"{EXPORTER}.headers.x-mlflow-experiment-id", "${env:TOKEN}", "expansion"),
        ("exporters.debug", {}, "setting exporters.*"),
        (f"{EXPORTER}.sending_queue.sizer", "requests", "queue"),
        (f"{EXPORTER}.sending_queue.queue_size", 1024**5, "queue"),
        (f"{EXPORTER}.sending_queue.queue_size", 0, "queue"),
        (f"{EXPORTER}.sending_queue.queue_size", True, "queue"),
        (f"{EXPORTER}.sending_queue", {}, f"setting {EXPORTER}.sending_queue"),
        (f"{EXPORTER}.sending_queue.enabled", False, f"setting {EXPORTER}.sending_queue.*"),
        (
            f"{EXPORTER}.sending_queue.block_on_overflow",
            True,
            f"setting {EXPORTER}.sending_queue.*",
        ),
        (f"{EXPORTER}.sending_queue.batch", {}, f"setting {EXPORTER}.sending_queue.*"),
        (f"{EXPORTER}.retry_on_failure", {"max_elapsed_time": 0}, f"setting {EXPORTER}.*"),
        ("processors", {"batch": None}, "setting *"),
        ("service.pipelines.traces.processors", ["memory_limiter"], "setting service.pipelines."),
        ("service.pipelines.traces.exporters", ["otlp_http"], "pipeline"),
        ("service.pipelines.traces.receivers", ["otlp", "x"], "setting service.pipelines."),
        ("networks", {"default": {"driver": "macvlan"}}, "sections of compose.yaml"),
        (f"{SERVICE}.mem_limit", "1m", "queue"),
        (f"{SERVICE}.mem_limit", "0", "queue"),
        (f"{SERVICE}.network_mode", "host", "keys of the service"),
        (f"{SERVICE}.command", ["--config=https://example.com"], "keys of the service"),
        (f"{SERVICE}.environment", {"HTTPS_PROXY": "x"}, "keys of the service"),
        (f"{SERVICE}.image", "otel/opentelemetry-collector-contrib:0.167.0", "image"),
        (
            f"{SERVICE}.volumes",
            ["./otel-collector.yaml:/etc/otelcol/config.yml:ro"],
            "configuration file",
        ),
    ],
)
def test_l9_a_weaker_collector_is_refused(path: str, value: object, problem: str) -> None:
    collector, compose = _load(COLLECTOR), _load(COMPOSE)
    *parents, last = path.split(".")
    node: Any = compose if path.startswith(("services", "networks")) else collector
    for parent in parents:
        node = node[int(parent)] if isinstance(node, list) else node[parent]
    node[int(last) if isinstance(node, list) else last] = value
    problems = _collector_problems(collector, compose)
    assert any(found.startswith(problem) for found in problems), problems


def test_l9_a_refused_value_is_not_shown(tmp_path: Path) -> None:
    secret = "-".join(("synthetic", "value"))
    collector, compose = _load(COLLECTOR), _load(COMPOSE)
    collector["exporters"]["otlp_http/mlflow"] |= {
        "endpoint": f"http://user:{secret}@mlflow:5000/$",
        "sending_queue": {"sizer": secret, "queue_size": secret},
    }
    collector["receivers"]["otlp"]["protocols"]["grpc"]["endpoint"] = f"{secret}:4317"
    compose["services"]["otel-collector"] |= {"image": secret, "volumes": [secret], secret: 1}
    problems = _collector_problems(collector, compose | {secret: 1})
    problems += _collector_problems(collector, {"services": secret})
    # A key without the space after its colon, and a value without a key.
    collector["exporters"]["otlp_http/mlflow"]["headers"] = {f"authorization:{secret}": None}
    problems += _collector_problems(collector | {secret: None}, compose)
    problems += _dashboard_problems({"title": f"${secret}", "targets": [{"rawSql": f"'{secret}'"}]})
    assert len(problems) > 10 and secret not in str(problems)
    file = tmp_path / "x.yaml"
    for text in (f"key: [{secret}", f"key: {secret}\xe9"):
        file.write_text(text, encoding="latin-1")
        with pytest.raises(pytest.fail.Exception) as failure:
            _load(file)
        assert str(failure.value) == "x.yaml is not valid"


@pytest.mark.parametrize(
    ("name", "event", "jobs"),
    [
        ("ci.yml", "pull_request", {"linux-gates", "macos-arm64-native"}),
        ("pages.yml", "push", {"build"}),
    ],
)
def test_l9_workflows_run_the_strict_build(name: str, event: str, jobs: set[str]) -> None:
    workflow = _load(WORKFLOWS / name)
    assert _jobs_with_a_strict_build(workflow) >= jobs
    # YAML 1.1 reads the key `on` as true. With `paths-ignore`, a change could go unchecked.
    assert workflow[True][event] == {"branches": ["main"]}


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (STRICT_BUILD, f"# {STRICT_BUILD}"),
        (STRICT_BUILD, f"echo {STRICT_BUILD}"),
        (STRICT_BUILD, f"{STRICT_BUILD} || true"),
        (STRICT_BUILD, STRICT_BUILD.removesuffix(" --strict")),
        ("uv run --no-sync ruff", "set +e"),
        ("uv run --no-sync ruff", "if false; then"),
        ("uv run --no-sync ruff", "uv run --no-sync ruff \\"),
        ("        run: |\n", "        if: false\n        run: |\n"),
        ("        run: |\n", "        shell: bash {0}\n        run: |\n"),
        ("        run: |\n", "        continue-on-error: true\n        run: |\n"),
        ("    steps:\n", "    continue-on-error: true\n    steps:\n"),
        ("    steps:\n", "    needs: changes\n    steps:\n"),
        ("jobs:\n", "defaults:\n  run:\n    shell: bash {0}\njobs:\n"),
    ],
)
def test_l9_a_workflow_without_a_strict_build_is_found(old: str, new: str) -> None:
    workflow = (
        "jobs:\n  docs:\n    steps:\n      - name: Docs\n        run: |\n"
        f"          uv run --no-sync ruff\n          {STRICT_BUILD}\n"
    )
    assert _jobs_with_a_strict_build(yaml.safe_load(workflow)) == {"docs"}
    assert old in workflow
    assert _jobs_with_a_strict_build(yaml.safe_load(workflow.replace(old, new))) == set()


def test_l9_just_check_runs_the_strict_build(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each JUST_* variable sets an option. They are removed here and not with `env`, and errors are
    # checked below, because pytest would show the arguments of a failed call.
    for variable in [name for name in os.environ if name.startswith("JUST_")]:
        monkeypatch.delenv(variable)
    assert shutil.which("just"), "just CLI must be installed"
    command = ["just", "--dump", "--dump-format", "json"]
    res = subprocess.run(command, cwd=REPO_ROOT, text=True, capture_output=True, check=False)
    assert res.returncode == 0, res.stderr
    just = json.loads(res.stdout)
    assert _just_check_problems(just) == []
    docs, check = just["recipes"]["docs"], just["recipes"]["check"]
    for recipe, change, problem in (
        (docs, {"body": [[f"-{STRICT_BUILD}"], ["rm -rf site"]]}, "recipe"),
        (docs, {"body": [[f"# {STRICT_BUILD}"], ["rm -rf site"]]}, "recipe"),
        (docs, {"body": [["echo docs \\"], [STRICT_BUILD]]}, "recipe"),
        (docs, {"shebang": True}, "recipe"),
        (just["settings"], {"default_script": True}, "recipe"),
        (check, {"dependencies": []}, "dependency"),
    ):
        reviewed = dict(recipe)
        recipe.update(change)
        assert _just_check_problems(just) == [problem], change
        recipe.update(reviewed)


def test_l9_nav_has_every_page_once() -> None:
    # `test_harness_contracts.py` looks for the other mistake, an entry without a page. The strict
    # build accepts both. The nav uses TOML 1.1, which the `tomllib` of Python 3.13 can't read.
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
    (tmp_path / "zensical.toml").write_bytes((REPO_ROOT / "zensical.toml").read_bytes())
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
    problems = _evidence_problems(layer, ADRS[layer].read_text("utf-8"), _load_toml(MANIFEST))
    assert problems == []


def _row(name: str) -> str:
    """Match the start of a row, so that a later version or date breaks no test below."""
    return rf"(\n\| \[{name}\][^\n]*?"


@pytest.mark.parametrize(
    ("layer", "pattern", "new", "problem"),
    [
        ("L8", _row("pytest-dev/pytest") + r"\| `)[^`]+", r"\g<1>0.0.1", "version of pytest"),
        ("L8", r"(/inspect_ai/releases/tag/)[^)]+", r"\g<1>0.0.1", "version of inspect_ai"),
        ("L8", _row("HypothesisWorks/hypothesis") + r"\| )[^|]+", r"\1MIT ", "license of hypo"),
        ("L8", _row("HypothesisWorks/hypothesis") + r"\|)[^|]+\|", r"\1", "cells [Hypothesis"),
        ("L8", r"\[openai/openai-python\]", "[openai/openai]", "link of openai/openai"),
        ("L8", _row("openai/openai-python") + "Released )" + DAY, r"\g<1>2020-01-01", "release "),
        ("L9", _row("grafana/grafana") + r"\|)(?=\n)", r"\1\1", "2 rows for grafana"),
        ("L9", r"(\n\| \[zensical/zensical\])", r"\n\1", "0 rows for zensical"),
        ("L8", r"(\n\| \[openai/evals\])", r"\n\1", "blank line in the table"),
        ("L8", r"(`<= )[0-9-]+", r"\g<1>2020-01-01", "release date of inspect_ai"),
        ("L9", r"mlflow-skinny/[0-9.]+/", "mlflow-skinny/0.0.1/", "proof of mlflow_skinny"),
        ("L9", _row("mlflow/mlflow") + r"\[PyPI `)[0-9.]+", r"\g<1>0.0.1", "proof of mlflow_sk"),
        (
            "L9",
            _row("mlflow/mlflow") + ", released )" + DAY,
            r"\g<1>2020-01-01",
            "proof of mlflow_",
        ),
        ("L9", _row("mlflow/mlflow") + "Released )" + DAY, r"\g<1>2020-01-01", "release date of m"),
        ("L9", r"(/\), released [0-9-]+, )Apache-2\.0", r"\1MIT", "proof of mlflow_skinny"),
        ("L9", _row("mlflow/mlflow") + r"/mlflow:v)[0-9.]+", r"\g<1>0.0.1", "proof of mlflow:"),
        ("L9", r"`postgres:[^`]+(`[^|]*pushed)", r"`postgres:0.1\1", "proof of postgres"),
        ("L9", r"(library/postgres/tags/)[^)]+", r"\g<1>0.1", "proof of postgres"),
        ("L9", r"(Digest: `sha256:)[0-9a-f]", r"\1x", "proof of postgres"),
        ("L9", _row("postgres/postgres") + "Released )" + DAY, r"\1", "no release date of postg"),
        ("L9", r"\[zensical/zensical\]", "[a/b]", "link of a/b"),
        ("L9", r"(\*\*Rejected:\*\* [^`\n]*)`[^`]+`", r"\1", "list of rejected names"),
        ("L9", r"\n- \*\*Rejected:\*\* .*", "", "list of rejected names"),
    ],
)
def test_l8_l9_drifted_evidence_is_refused(
    layer: str, pattern: str, new: str, problem: str
) -> None:
    adr, edits = re.subn(pattern, new, ADRS[layer].read_text(encoding="utf-8"), count=1)
    assert edits == 1
    problems = _evidence_problems(layer, adr, _load_toml(MANIFEST))
    assert any(found.startswith(problem) for found in problems), problems


@pytest.mark.parametrize(
    ("layer", "change", "problem"),
    [
        ("L8", {"pins": {"example": "1.0"}}, "pin example"),
        ("L8", {"pins": {"openai": "0.0.1"}}, "version of openai"),
        ("L8", {"winners": ["example/evals"]}, "no row for example/evals"),
        ("L9", {"rejected": ["example/metrics"]}, "no row for example/metrics"),
        ("L9", {"rejected": ["grafana/grafana"]}, "grafana/grafana is in rejected"),
    ],
)
def test_l8_l9_manifest_change_without_evidence_is_refused(
    layer: str, change: dict[str, Any], problem: str
) -> None:
    manifest = _load_toml(MANIFEST)
    entry = manifest["layers"][layer]
    for key, value in change.items():
        entry[key] = entry[key] | value if isinstance(value, dict) else entry[key] + value
    assert problem in _evidence_problems(layer, ADRS[layer].read_text(encoding="utf-8"), manifest)


@pytest.mark.parametrize(
    ("layer", "kind"),
    [("L8", "winners"), ("L8", "candidates_not_adopted"), ("L9", "winners"), ("L9", "rejected")],
)
def test_l8_l9_a_name_with_another_status_is_refused(layer: str, kind: str) -> None:
    adr, manifest = ADRS[layer].read_text(encoding="utf-8"), _load_toml(MANIFEST)
    entry = manifest["layers"][layer]
    name = next((name for name in entry.get(kind, []) if name not in NOT_AN_UPSTREAM), None)
    if name is None:
        pytest.skip(f"no {kind} in {layer}")
    # The first cell has a link to the repository. The proof is the last cell.
    link = rf"\n\| [^|]*github\.com/(?:[\w.-]+/)?{re.escape(name)}[)/]"
    row = rf"(?i)({link}[^\n]*(?<!\\)\| )(\S+)((?:\\\||[^|\n])*\|)"
    changed, edits = re.subn(row, r"\1Unknown\3", adr)
    assert edits == 1
    assert f"{name.casefold()} is in {kind}" in _evidence_problems(layer, changed, manifest)
    assert f"no row for {name.casefold()}" in _evidence_problems(
        layer, re.sub(row, "", adr), manifest
    )
    if kind != "winners":
        entry[kind].remove(name)
        problems = _evidence_problems(layer, adr, manifest)
        assert any(found.endswith(f" is not in {kind}") for found in problems), problems


def test_l9_the_exemption_of_grafana_must_have_the_date_of_the_row() -> None:
    adr, manifest = ADRS["L9"].read_text(encoding="utf-8"), _load_toml(MANIFEST)
    exemption = {"published_utc": "2020-01-01T00:00:00Z"}
    manifest["layers"]["L9"]["grafana_security_patch_exemption"] = exemption
    assert _evidence_problems("L9", adr, manifest) == ["release date of grafana"]


def test_l8_a_pinned_package_must_be_in_the_lockfile(monkeypatch: pytest.MonkeyPatch) -> None:
    adr, manifest = ADRS["L8"].read_text(encoding="utf-8"), _load_toml(MANIFEST)
    lock = _load_toml(REPO_ROOT / "uv.lock")
    lock["package"] = [package for package in lock["package"] if package["name"] != "openai"]
    monkeypatch.setattr(sys.modules[__name__], "_load_toml", lambda path: lock)
    assert "openai is not in uv.lock" in _evidence_problems("L8", adr, manifest)


def test_l9_nav_rejects_multi_key_mapping() -> None:
    with pytest.raises(ValueError, match="exactly one key"):
        list(_nav_pages([{"Catalog": "adrs/CATALOG.md", "ADR-0001": "adrs/ADR-0001.md"}]))


def test_l8_html_commented_evidence_row_is_refused() -> None:
    adr = ADRS["L8"].read_text(encoding="utf-8")
    commented = re.sub(
        r"(\n)(\| \[pytest-dev/pytest-xdist\][^\n]*)",
        r"\1<!-- \2 -->",
        adr,
        count=1,
    )
    assert commented != adr
    with pytest.raises(ValueError, match="malformed evidence row"):
        _evidence_rows(commented)


@pytest.mark.parametrize(
    ("layer", "pattern", "new", "problem"),
    [
        (
            "L8",
            r"(<= 2026-12-16T15:46:22)\.[0-9]+Z",
            r"\1.000000Z",
            "release date of inspect_ai",
        ),
        (
            "L8",
            r"(<= 2026-12-16T15:46:22\.[0-9]+Z)",
            "<= bad-ts",
            "release date of inspect_ai",
        ),
        (
            "L9",
            r"(postgres:18\.7-alpine3\.24` was pushed `)2026-12-16",
            r"\g<1>2026-11-31",
            "no release date of postgres",
        ),
        (
            "L9",
            r"https://hub\.docker\.com/v2/repositories/library/postgres/tags/",
            "https://hub.docker.com/v2/repository/library/postgres/tags/",
            "proof of postgres",
        ),
        (
            "L9",
            r"(Digest: `sha256:[0-9a-f]{64})(`)",
            r"\g<1>0\2",
            "proof of postgres",
        ),
    ],
)
def test_l8_l9_strict_timestamp_and_postgres_proof(
    layer: str, pattern: str, new: str, problem: str
) -> None:
    adr, edits = re.subn(pattern, new, ADRS[layer].read_text(encoding="utf-8"), count=1)
    assert edits == 1
    problems = _evidence_problems(layer, adr, _load_toml(MANIFEST))
    assert any(found.startswith(problem) for found in problems), problems
