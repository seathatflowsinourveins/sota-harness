"""Contracts between the evidence in ADR-0001 and ADR-0002 and the pins it documents.

They work offline. They build these things from UPSTREAM_MANIFEST.toml, mise.toml, mise.lock, and
pyproject.toml, and compare them as a whole: the cells of a table with their links, each version
that directly follows the name of a pinned tool, of Python, or of a CLI, each tag in a link to
their repositories, each name of a model with its role, and the settings in the Decision Outcome.

The review has to judge the rest: whether a linked page exists and supports its sentence, whether
a date or license is right, whether a newer release or advisory exists, and what the prose says
beyond that.
"""

import copy
import json
import re
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from difflib import get_close_matches
from typing import Any

import pytest
from packaging.licenses import canonicalize_license_expression
from packaging.version import Version
from zensical.config import parse_config
from zensical.markdown.render import render

from test_harness_contracts import (
    EVIDENCE_CITATION_RE,
    FRONTIER_MODEL_KEYS,
    HIDDEN_MARKDOWN_RE,
    MISE_LOCK_PLATFORMS,
    REPO_ROOT,
    _extract_evidence_section,
)

Row = dict[str, str]
MANIFEST, MISE, LOCK, PYPROJECT = (
    tomllib.loads((REPO_ROOT / name).read_text(encoding="utf-8"))
    for name in ("UPSTREAM_MANIFEST.toml", "mise.toml", "mise.lock", "pyproject.toml")
)
L0, L1 = (
    next((REPO_ROOT / "docs/adrs").glob(f"ADR-000{number}-*.md")).read_text(encoding="utf-8")
    for number in (1, 2)
)
COOLDOWN = timedelta(days=MANIFEST["lockfile_cooldown_days"])
# The reviewed repository and SPDX license of each L0 tool and of Python.
TOOLS = {
    "mise": ("jdx/mise", "MIT"),
    "uv": ("astral-sh/uv", "MIT OR Apache-2.0"),
    "fnox": ("jdx/fnox", "MIT"),
    "age": ("FiloSottile/age", "BSD-3-Clause"),
    "prek": ("j178/prek", "MIT"),
    "just": ("casey/just", "CC0-1.0"),
    "yq": ("mikefarah/yq", "MIT"),
    "python": ("astral-sh/python-build-standalone", "MPL-2.0"),
}
# The licenses above that the SPDX License List marks as OSI-approved (read 2026-12-25).
OSI_LICENSES = {"Apache-2.0", "BSD-3-Clause", "MIT", "MPL-2.0"}
# The page of a model, by the start of its name. Anthropic's address leaves out that start.
PAGES = {
    "claude-": "https://platform.claude.com/docs/en/models/{}/overview",
    "gpt-": "https://developers.openai.com/api/docs/models/gpt-{}",
    "gemini-": "https://aistudio.google.com/docs/models/gemini-{}",
    "embeddinggemma-": "https://ollama.com/library/embeddinggemma-{}",
}
# Each vendor, and its CLI: the manifest name, the name in ADR-0002, the repository, the tag prefix.
CLIS = (
    ("Anthropic", "claude_code", "Claude Code", "anthropics/claude-code", "v"),
    ("OpenAI", "codex_cli", "Codex", "openai/codex", "rust-v"),
    ("Google", "agy", "AGY", "google-antigravity/antigravity-cli", ""),
)
# Tables are known by their header line.
ADOPTED = "Upstream | License | Version | Published (UTC) | Cooled (UTC) | Proof / status"
ARTIFACTS = "Tool | `linux-x64` | `macos-arm64` | Provenance"
ADVISORIES = "Advisory | Severity | Fixed in | Effect here"
NEWER = "Release | License | Published (UTC) | Cooled (UTC) | Decision"
REJECTED_TOOLS = "Rejected | License | Latest release | Decision"
MODELS = "Model | Role | License | Released | Proof / status"
RUNTIME = "Upstream | License | Version | Proof / status"
PRIMARY = "Candidate | Released | License | Decision"
EXECUTOR = "Candidate | Released | Decision"
EMBEDDINGS = "Candidate | Created | License | Decision"
REJECTED_ROUTES = "Rejected | License | Decision"
EFFORT = "Effort | Task | Claude Code | Codex"
# Each falsification table, the roles that its adopted candidates fill, and how their cells start.
CANDIDATES = {
    PRIMARY: {
        "anthropic_primary": "**Adopted** as the Anthropic primary. ",
        "openai_primary": "**Adopted** as the OpenAI primary. ",
        "google_primary": "**Adopted** as the Google primary. ",
    },
    EXECUTOR: {"google_executor": "**Adopted.** "},
    EMBEDDINGS: {"local_embedding_only": "**Adopted.** "},
}
LINK = re.compile(r"\[([^\[\]]*)\]\(([^()\s]*)\)")
# The GitHub addresses that the ADRs may link. No part of one can be missing.
GITHUB = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+(?:/releases/tag/[^/?#]+|/blob/[^/?#]+(?:/[^/?#]+)+"
    r"|/tree/[^/?#]+(?:/[^/?#]+)*|/compare/[^/?#]+?\.\.\.[^/?#]+"
    r"|/security/advisories(?:/GHSA-[\w-]+)?)?(?:#[\w-]+)?"
)
REFUSED = (AssertionError, KeyError, ValueError)


def _tables(text: str) -> dict[str, list[Row]]:
    """Return the tables by their header line. No cell here contains an escaped pipe."""
    tables: dict[str, list[Row]] = {}
    for block in re.findall(r"(?:^\|.*\n?)+", HIDDEN_MARKDOWN_RE.sub(" ", text), re.MULTILINE):
        header, rule, *lines = (
            [cell.strip() for cell in line.strip().removeprefix("|").removesuffix("|").split("|")]
            for line in block.splitlines()
        )
        assert rule == [":---"] * len(header), f"Wrong separator below {header}"
        name = " | ".join(header)
        assert name not in tables, f"Two tables have the header {name!r}"
        assert lines, f"Empty table {name!r}"
        tables[name] = [dict(zip(header, cells, strict=True)) for cells in lines]
        _unique([(cells[0], cells) for cells in lines])
    return tables


def _time(text: str) -> datetime:
    time = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    # strptime also reads a time that has lost a digit.
    assert f"{time:%Y-%m-%dT%H:%M:%SZ}" == text, text
    return time


def _checked(adr: str) -> datetime:
    """Return the time of the check, against which every other date is compared."""
    [time] = re.findall(r"^Checked (\S+)\. ", _extract_evidence_section(adr), re.MULTILINE)
    assert _time(time) <= datetime.now(UTC), f"Checked in the future: {time}"
    return _time(time)


def _decision(adr: str) -> str:
    visible = HIDDEN_MARKDOWN_RE.sub(" ", adr)
    return visible.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]


def _is_osi(spdx: str) -> bool:
    return any(part in OSI_LICENSES for part in spdx.split(" OR "))


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    assert len(dict(pairs)) == len(pairs), f"Listed twice: {pairs}"
    return dict(pairs)


def _release(label: str, slug: str, tag: str) -> str:
    return f"[{label}](https://github.com/{slug}/releases/tag/{tag})"


def _version(text: str) -> Version:
    version = Version(text)
    # Version also reads `v1.2` and `1.02`.
    assert str(version) == text, f"Malformed version: {text!r}"
    return version


def _versions_of(name: str, text: str) -> set[str]:
    """Return whatever stands where the version of `name` belongs, also if it is malformed.

    That is directly after the name, as in `AGY 1.6.1` or `uv` (`0.14.0`). If the next word has a
    digit, everything up to the end of the code counts as the version.
    """
    return set(re.findall(rf"{re.escape(name)}[`\s(*]*([^`\s()]*\d[^`]*)`", text))


def _python_page(version: str) -> str:
    return f"https://www.python.org/downloads/release/python-{version.replace('.', '')}/"


def _tags(text: str, slug: str) -> set[str]:
    """Return every tag of the repository that the text links. `_check_links` refuses no tag."""
    link = rf"https://github\.com/{re.escape(slug)}/(?:blob|tree|releases/tag)/([^/()\s]+)"
    return set(re.findall(link, text))


def _page(name: str) -> str:
    """Return the address of a model, or of an `owner/name` on Hugging Face."""
    if "/" in name:
        return f"https://huggingface.co/{name}"
    [start] = [start for start in PAGES if name.startswith(start)]
    return PAGES[start].format(name.removeprefix(start))


def _settings(text: str) -> set[str]:
    """Return every setting that the text quotes, such as `locked = true`, but no variable."""
    return set(re.findall(r"`([a-z][\w.-]*\s*=[^`]*)`", text))


def _check_code(adr: str, known: set[str]) -> None:
    """Refuse code that is left open, is empty, or is only almost a known name."""
    visible = HIDDEN_MARKDOWN_RE.sub(" ", adr)
    for line in visible.splitlines():
        assert line.count("`") % 2 == 0 and "``" not in line, f"Open or empty code: {line}"
    for code in re.findall(r"`([^`\n]+)`", visible):
        assert code == code.strip(), f"Something is missing: {code!r}"
        # This is a typo, such as `cluade-opus-5-6`.
        assert code in known or not get_close_matches(code, known, 1, 0.81), code


def _check_links(adr: str) -> None:
    """Check each link on its own, so that a good one can't hide a broken one."""
    visible = HIDDEN_MARKDOWN_RE.sub(" ", adr)
    links = LINK.findall(visible)
    known = {slug for slug, _ in TOOLS.values()} | {slug for *_, slug, _ in CLIS}
    slugs = known | {"/".join(url.split("/")[3:5]) for _, url in links if "//github.com/" in url}
    for text, url in links:
        if url.startswith("ADR-"):
            assert (REPO_ROOT / "docs/adrs" / url.partition("#")[0]).is_file(), url
            continue
        assert EVIDENCE_CITATION_RE.match(url), f"Not an https:// link: [{text}]({url})"
        host, *path = url.removeprefix("https://").split("/")
        assert "" not in path[:-1], f"A part of the address is missing: {url}"
        # A name that is only almost right, such as `gihub.com` or `jdx/mse`, is a typo.
        if host.startswith("github.com") or get_close_matches(host, ["github.com"], 1, 0.85):
            assert GITHUB.fullmatch(url), f"Not a complete GitHub address: {url}"
            slug = "/".join(path[:2])
            assert slug in known or not get_close_matches(slug, slugs - {slug}, 1, 0.87), url
        if re.fullmatch(r"(?:GHSA|CVE)-[\w-]+", text):
            assert re.split(r"[/=]", url.rstrip("/"))[-1] == text, f"{text} links {url}"
    numbers = {path.name[:8] for path in (REPO_ROOT / "docs/adrs").glob("ADR-*.md")}
    assert set(re.findall(r"ADR-\d+", visible)) <= numbers
    rest = re.sub(r"`[^`\n]*`", " ", LINK.sub(" ", visible))
    assert not re.search(r"\]\s?\(|://", rest), "A link is not written as [text](https://...)"
    for digest in re.findall(r"sha256:(\w*)", visible):
        assert re.fullmatch(r"[0-9a-f]{64}", digest), f"Not a SHA-256: {digest}"


def _evidence(adr: str, required: set[str], optional: set[str]) -> dict[str, list[Row]]:
    """Return the evidence tables. A misspelled header is an unknown table, not a missing one."""
    _check_links(adr)
    tables, checked = _tables(_extract_evidence_section(adr)), _checked(adr)
    assert required <= set(tables) <= required | optional, sorted(tables)
    for name, rows in tables.items():
        for row in rows:
            # The artifact digests come from the releases that the table of adopted tools links.
            assert name == ARTIFACTS or LINK.search(" ".join(row.values())), row
            if (spdx := row.get("License")) is not None:
                assert canonicalize_license_expression(spdx) == spdx, row
                pages = re.findall(r"//spdx\.org/licenses/([^)]+)", " ".join(row.values()))
                assert set(pages) <= {f"{part}.html" for part in spdx.split(" OR ")}, row
            for day in (row[column] for column in ("Released", "Created") if column in row):
                assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", day, re.ASCII), row
                assert _time(f"{day}T00:00:00Z") <= checked, row
    return tables


def _is_cooled(row: Row, checked: datetime) -> bool:
    published, cooled = _time(row["Published (UTC)"]), _time(row["Cooled (UTC)"])
    assert cooled - published == COOLDOWN and published <= checked, row
    return cooled <= checked


def _check_exemption(exemption: dict[str, str], row: Row, tag: str) -> None:
    """Compare the exemption of a pin that is not cooled yet with its row."""
    assert f"`{exemption['version']}`" == row["Version"], row
    # Two builds can have the same Python version, so its exemption also names the build.
    if "python-build-standalone" in row["Upstream"]:
        assert exemption["artifact_tag"] == tag, row
    assert exemption["published_utc"] == row["Published (UTC)"], row
    # The manifest may round the end of the cooldown up to the next minute.
    late = _time(exemption["cooldown_complete_utc"]) - _time(row["Cooled (UTC)"])
    assert timedelta(0) <= late < timedelta(minutes=1), row


def _check_newer(row: Row, tags: dict[str, str], checked: datetime) -> str:
    """Return the tool of a newer release. `tags` has the adopted tag of each tool."""
    [name] = [name for name, (slug, _) in TOOLS.items() if f"github.com/{slug}/" in row["Release"]]
    slug, spdx = TOOLS[name]
    [tag] = _tags(row["Release"], slug)
    assert tag.startswith("v") == tags[name].startswith("v"), row
    assert _version(tag.removeprefix("v")) > Version(tags[name]), row
    label = f"{slug.partition('/')[2]} {tag.removeprefix('v')}"
    assert (row["Release"], row["License"]) == (_release(label, slug, tag), spdx), row
    # Once a release is cooled, waiting is no longer a reason to leave it out.
    start = "Not adopted: " if _is_cooled(row, checked) else "Wait. "
    assert row["Decision"].startswith(start), row
    return name


def _check_advisories(rows: list[Row], pins: dict[str, str], checked: datetime) -> set[str]:
    """Return the tools with an open advisory. One that the pin already fixes must go."""
    affected = set()
    for row in rows:
        assert row["Severity"] in {"Low", "Medium", "High", "Critical", "Mixed"}, row
        name = "python"
        if advisory := re.fullmatch(r"\[(GHSA-[\w-]+)\]\(\S+\) \(`([\w-]+)`\)", row["Advisory"]):
            name = advisory[2]
            url = f"https://github.com/{TOOLS[name][0]}/security/advisories/{advisory[1]}"
            assert row["Advisory"] == f"[{advisory[1]}]({url}) (`{name}`)", row
            [published] = re.findall(r"^Published (\S+)\. ", row["Effect here"])
            assert _time(published) <= checked, row
        else:
            pin, effect = pins["python"], row["Effect here"]
            minor = pin.rpartition(".")[0]
            assert re.sub(r"^(?:CVEs|More CVEs) in ", "", row["Advisory"]) in {
                f"Python `{pin}`",
                f"[Python `{pin}`]({_python_page(pin)})",
            }, row
            # The commit that the advisories cover, also as the start of the list of fixes.
            assert set(re.findall(r"commit of `([^`]*)`", effect)) <= {f"v{pin}"}, row
            fixes = f"https://github.com/python/cpython/compare/v{pin}...{minor}"
            assert {url for _, url in LINK.findall(effect) if "/compare/" in url} <= {fixes}, row
            assert set(re.findall(r"(?:the|no) `([^`]*)` (?:branch|release)", effect)) <= {minor}
            for version in re.findall(r"`([\d.,][^`]*)`", effect):
                assert version in {pin, minor} or _version(version) > Version(pin), row
        affected.add(name)
        unfixed = {"No release", f"No `{pins['python'].rpartition('.')[0]}` release"}
        fixed = row["Fixed in"]
        assert fixed in unfixed or Version(pins[name]) < _version(fixed.strip("`")), row
    return affected


def _check_status(status: dict[str, str], newer: set[str], affected: set[str]) -> None:
    """Compare what the status of each pin says with the tables of releases and advisories."""
    assert {name for name in status if "Latest " in status[name]} == set(status) - newer
    has_advisory = re.compile(r"(?<!No )(?<!no )open advisor")
    assert {name for name in status if has_advisory.search(status[name])} == affected


def _check_rejected(rows: list[Row], rejected: list[str], adr: str) -> None:
    names = []
    for row in rows:
        cell = re.fullmatch(
            r"`([\w./-]+)` \((?:for example )?\[([\w./-]+)\]\((https://[\w.-]+/([\w.-]+/[\w.-]+)\S*)\)"
            r"(?:, created (\S+))?\)",
            row["Rejected"],
        )
        assert cell, row
        name, label, url, slug, created = cell.groups()
        names.append(name)
        assert label in {slug, slug.partition("/")[2]}, row
        # The row of a tool links that tool. Any other row gives an example.
        assert "(for example [" in row["Rejected"] or f"/{slug}".endswith(f"/{name}"), row
        assert _time(f"{created or '2020-01-01'}T00:00:00Z") <= _checked(adr), row
        assert re.match(
            r"Rejected(?: by the owner| on policy \(ADR-\d{4}\))?[:.] \S", row["Decision"]
        ), row
        assert LINK.search(row["Decision"]), row
        if "Latest release" in row:
            version, published = row["Latest release"].split(", ")
            [tag] = _tags(adr, slug)
            assert f"[{label}]({url})" == _release(label, slug, tag), row
            assert version == f"`{tag.removeprefix('v')}`", row
            assert _time(published) <= _checked(adr), row
    assert names == rejected


def _check_l0(adr: str, manifest: dict[str, Any]) -> None:
    layer = manifest["layers"]["L0"]
    tables = _evidence(adr, {ADOPTED, ARTIFACTS, REJECTED_TOOLS}, {ADVISORIES, NEWER})
    checked, decision = _checked(adr), _decision(adr)
    [python] = LOCK["tools"]["python"]
    pins = layer["pins"] | {"python": python["version"]}
    names = [*layer["winners"], "python"]
    assert sorted(names) == sorted(pins) == sorted(TOOLS)

    # The adopted tools and their artifacts, in the order of the manifest.
    tags, cooling, artifacts = {"mise": f"v{pins['mise']}"}, set(), []
    for name, row in zip(names, tables[ADOPTED], strict=True):
        slug, spdx = TOOLS[name]
        if name != "mise":
            [entry] = LOCK["tools"][name]
            locked = [entry[f"platforms.{platform}"] for platform in MISE_LOCK_PLATFORMS]
            source = rf"https://github\.com/{re.escape(slug)}/releases/download/([^/]+)/[^/]+"
            [tags[name]] = {re.sub(source, r"\1", artifact["url"]) for artifact in locked}
            [provenance] = {artifact.get("provenance") for artifact in locked}
            cells = [f"`{name}`", *(f"`{artifact['checksum']}`" for artifact in locked)]
            cells.append(f"`{provenance}`" if provenance else "checksum only")
            artifacts.append(dict(zip(ARTIFACTS.split(" | "), cells, strict=True)))
        assert name == "python" or tags[name].removeprefix("v") == pins[name], name
        assert row == row | {
            "Upstream": _release(slug, slug, tags[name]),
            "License": spdx,
            "Version": f"`{pins[name]}`",
        }
        if not _is_cooled(row, checked):
            cooling.add(name)
            _check_exemption(layer[f"{name}_security_patch_exemption"], row, tags[name])
    assert tables[ARTIFACTS] == artifacts
    # Once a pin is cooled, its exemption must go.
    exemptions = {key for key in layer if key.endswith("_exemption")}
    assert exemptions == {f"{name}_security_patch_exemption" for name in cooling}
    assert ("Every pin is cooled." in adr) == (not cooling)

    # Both tables are absent when there is nothing to list. The status of each pin says the same.
    newer = {_check_newer(row, tags, checked) for row in tables.get(NEWER, [])}
    affected = _check_advisories(tables.get(ADVISORIES, []), pins, checked)
    status = {name: row["Proof / status"] for name, row in zip(names, tables[ADOPTED], strict=True)}
    _check_status(status, newer, affected)
    _check_rejected(tables[REJECTED_TOOLS], layer["rejected"], adr)

    # Only the rows of newer releases may link another tag of a pinned tool.
    current, latest = adr, {name: Version(tag) for name, tag in tags.items()}
    for row in tables.get(NEWER, []):
        name = _check_newer(row, tags, checked)
        [tag] = _tags(row["Release"], TOOLS[name][0])
        latest[name] = max(latest[name], Version(tag))
        for cell in (row["Release"], row["Decision"]):
            current = current.replace(cell, cell.replace(f"/{tag}", f"/{tags[name]}"))
    for name, tag in tags.items():
        assert _tags(current, TOOLS[name][0]) == {tag}, f"Another version of {name} is linked"
    for name, pin in layer["pins"].items():
        # The text names a pin as `uv` (`0.14.0`) once and as `uv` `0.14.0` after that.
        assert f"`{name}` (`{pin}`" in decision, f"Missing {name} {pin} in the decision"
        named = _versions_of(f"`{name}`", decision)
        assert named == {pin}, f"Another version of {name} in the decision: {named}"
        # Only the rest of the ADR may also name a release that is newer than the pin.
        for version in _versions_of(f"`{name}`", adr) - {pin}:
            assert Version(pin) < _version(version) <= latest[name], f"{name} {version}"
    # A version that directly follows other code follows the wrong name.
    assert set(re.findall(r"`([^`\n]+)` \(?`[\d.,]+`", adr)) <= set(layer["pins"])
    assert f"({' + '.join(f'`{name}`' for name in layer['winners'])})" in adr

    # The decision names the locked build and its time. The evidence may name a newer Python too.
    [build] = [row for row in tables[ADOPTED] if row["Version"] == f"`{pins['python']}`"]
    published = build["Published (UTC)"]
    assert f"The locked build `{tags['python']}` (published `{published}`)" in decision
    named = re.findall(r"build,? `([^`]*)`|`(\d{7,})`", decision + build["Proof / status"])
    assert {tag for pair in named for tag in pair if tag} == {tags["python"]}, named
    assert set(re.findall(r"Python `([^`]*)`", decision)) == {pins["python"]}
    assert set(re.findall(r"`v?(3\.\d+\.[^`]*)`", decision)) == {pins["python"]}
    page, links = _python_page(pins["python"]), LINK.findall(adr)
    assert f"]({page})" in decision, "The decision does not link the release of the locked Python"
    releases = re.compile(r"//(?:www\.)?python\.org/|/downloads/|/python-\d")
    assert {url for _, url in links if releases.search(url)} == {page}
    # A time after the word "published" is that of a release. Any other one ends a cooldown.
    started = {row["Published (UTC)"] for row in tables[ADOPTED]}
    ended = {row["Cooled (UTC)"] for row in tables[ADOPTED]}
    ended |= {layer[key]["cooldown_complete_utc"] for key in exemptions}
    for word, time in re.findall(r"(\w+) `?(\d{4}-\d{2}-\d{2}T[\w:]+)", decision):
        assert time in (started if word == "published" else ended), time
    assert MISE["tools"]["python"] == python["specifiers"][0]

    settings = MISE["settings"] | MISE["tools"] | PYPROJECT["tool"]["uv"]
    quoted = {key: f"{key} = {json.dumps(value)}" for key, value in settings.items()}
    needed = ("python", "locked", "minimum_release_age", "exclude-newer", "python-preference")
    assert _settings(decision) == {quoted[key] for key in needed}
    assert settings["minimum_release_age"] == f"{COOLDOWN.days}d"
    assert settings["exclude-newer"] == f"{COOLDOWN.days} days"
    assert set(re.findall(r"\b(\d+)[ -]?d(?:ays?)?\b", adr)) == {str(COOLDOWN.days)}
    _check_code(adr, {*TOOLS, *settings, *quoted.values()})
    platforms = ", ".join(f"`{name}`" for name in settings["lockfile_platforms"])
    assert f"per-platform checksums ({platforms}) recorded in `mise.lock`" in decision
    marks = [re.findall(r"'(\w+)'", mark) for mark in settings["environments"]]
    systems = ", ".join(f"`{system}/{cpu}`" for system, cpu in marks)
    assert f"dual-OS `uv.lock` ({systems})" in decision

    exceptions = {name: spdx for name, (_, spdx) in TOOLS.items() if not _is_osi(spdx)}
    assert exceptions == {name: e["spdx"] for name, e in layer["license_exceptions"].items()}
    assert set(re.findall(r"`(CC[^`]*)`", adr)) <= set(exceptions.values())
    excepted = re.findall(r"(?:licensed except|exception for|covers) `([^`]*)`", adr)
    assert set(excepted) == set(exceptions)
    for name, spdx in exceptions.items():
        assert f"`{name}` (`{pins[name]}`, `{spdx}`)" in decision, name
        assert f"`{name}` `{pins[name]}` is `{spdx}`" in decision, name


def _check_candidates(tables: dict[str, list[Row]], models: dict[str, Any]) -> None:
    """Check that the adopted candidates are the models of the manifest, in the order of roles."""
    released: dict[str, str] = {}
    for table, roles in CANDIDATES.items():
        adopted = []
        for row in tables[table]:
            cell, decision = row["Candidate"], row["Decision"]
            # The one candidate without a name here.
            if not cell.startswith("Anthropic's [most capable model]("):
                name = LINK.sub(r"\1", cell)
                assert cell == f"[{name}]({_page(name)})", row
                if "Released" in row:
                    assert released.setdefault(name, row["Released"]) == row["Released"], row
                for role in re.findall(r"`((?:anthropic|openai|google|local)_\w+)`", decision):
                    assert models[role] == name, row
                assert "stays approved" not in decision or name in models.values(), row
            if decision.startswith("**Adopted"):
                adopted.append(row)
            else:
                assert decision.startswith("Rejected"), row
        for (role, start), row in zip(roles.items(), adopted, strict=True):
            # A Hugging Face name has an owner, and an Ollama name has a tag.
            name = LINK.sub(r"\1", row["Candidate"]).rpartition("/")[2]
            assert name == models[role].partition(":")[0], row
            assert row["Decision"].startswith(start), row
    for row in tables[MODELS]:
        name = LINK.sub(r"\1", row["Model"]).strip("`")
        assert released.get(name, row["Released"]) == row["Released"], row
    for row in tables[PRIMARY]:
        assert row["License"] == "LicenseRef-Proprietary", row


def _check_l1(adr: str, manifest: dict[str, Any]) -> None:
    layer, models = manifest["layers"]["L1"], manifest["frontier_models"]
    tables = _evidence(adr, {MODELS, RUNTIME, REJECTED_ROUTES, *CANDIDATES}, set())
    decision = _decision(adr)
    roles = {models[role]: role for role in FRONTIER_MODEL_KEYS}
    local = models["local_embedding_only"]
    winners = [winner.removeprefix("ollama:") for winner in layer["winners"]]
    assert sorted(winners) == sorted(roles)
    for model, row in zip(winners, tables[MODELS], strict=True):
        spdx = "Apache-2.0" if model == local else "LicenseRef-Proprietary"
        assert row == row | {
            "Model": f"[`{model}`]({_page(model)})",
            "Role": f"`{roles[model]}`",
            "License": spdx,
        }
        role = f"`{roles[model]}`, `{spdx}`)" if model == local else f"`{roles[model]}`"
        assert f"`{model}` ({role}" in decision, f"Missing {model} in the decision"
    _check_candidates(tables, models)

    # The two pinned builds, and the published date of the embedding model in both tables.
    family, builds = local.partition(":")[0], models["local_embedding_digests"]
    [embedding] = [row for row in tables[MODELS] if local in row["Model"]]
    [adopted] = [row for row in tables[EMBEDDINGS] if row["Decision"].startswith("**Adopted")]
    proof = embedding["Proof / status"]
    for tag, digest in builds.items():
        manifest_url = f"https://registry.ollama.ai/v2/library/{family}/manifests/{tag}"
        assert f"[`{tag}`]({manifest_url}) `sha256:{digest}` (" in proof, tag
    assert proof.count("sha256:") == proof.count("/manifests/") == len(builds)
    card = LINK.sub(r"\1", adopted["Candidate"])
    assert f"[publisher's model card]({_page(card)})" in proof
    assert adopted["License"] == embedding["License"]
    assert f"[Published {embedding['Released']}](" in adopted["Decision"]
    assert f"[{local}]({_page(local)})" in adopted["Decision"]
    # The build that Ollama picks on a Mac. Once it is pinned, this sentence must go.
    for digest, tag in re.findall(r"not pinned: `sha256:(\w+)`, with .*? `([\w.-]+)`", decision):
        assert digest not in builds.values() and tag not in builds, f"{tag} is pinned"

    version = layer.get("pins", {}).get("ollama")
    [runtime] = tables[RUNTIME]
    assert runtime == runtime | {
        "Upstream": "[ollama/ollama](https://github.com/ollama/ollama)",
        "License": "MIT",
        "Version": f"`{version}`" if version else "—",
    }
    _check_rejected(tables[REJECTED_ROUTES], layer["rejected"], adr)

    # Only `agy models` adds an effort to the name of a model, and the ADR has one example of that.
    executor = models["google_executor"]
    listed = {f"{executor}-{effort}" for effort in manifest["effort_routing"]["tasks"]}
    example = re.compile(r"(`agy models` lists it once per effort level, such as )`([^`]*)`")
    assert {name for _, name in example.findall(adr)} <= listed
    plain = example.sub(rf"\1`{executor}`", adr)
    # Every other name is exact, and a candidate that is not in use is a link, not code.
    slugs = re.compile(r"\b(?:claude|gpt|gemini|embeddinggemma)-[^`]*")
    for code in re.findall(r"`([^`\n]+)`", plain):
        assert code in roles or not slugs.match(code), code
    prose = re.sub(r"`[^`\n]*`", " ", LINK.sub(" ", plain))
    assert not slugs.search(prose), "The name of a model is neither code nor a link"
    [option] = re.findall(r"^- \*\*Independent .*$", adr, re.MULTILINE)
    assert re.findall(r"`([^`]*)`", option) == winners, option
    named = re.findall(r"`((?:anthropic|openai|google|local)_\w+)`", adr)
    assert set(named) <= set(models), named
    leads = [f"`{models[role]}`" for role in CANDIDATES[PRIMARY]]
    assert f"the primary models {', '.join(leads[:-1])}, and {leads[-1]}." in decision
    endpoint = models["local_embedding_endpoint"]
    address = endpoint.removeprefix("http://")
    assert f"strictly on `{endpoint}`" in decision
    assert set(re.findall(r"(?:\d+\.){3}\d+:\d+", adr)) == {address}
    observed = manifest["layers"]["L2"]["observed_mac"]
    installed = {f"{label} {observed[name]}" for _, name, label, *_ in CLIS}
    tags = {local.partition(":")[2], *builds}
    quoted = {
        f'model_reasoning_effort="{models["openai_reasoning_effort"]}"',
        f'service_tier="{models["openai_service_tier"]}"',
        f"features.fast_mode={json.dumps(models['openai_fast_mode'])}",
        f"local_chat_models_permitted = {json.dumps(models['local_chat_models_permitted'])}",
    }
    assert _settings(adr) == quoted
    _check_code(plain, {*roles, *models, *listed, *tags, *installed, *quoted, endpoint, address})

    for vendor, name, label, slug, prefix in CLIS:
        version = observed[name]
        # The bullet of each vendor names its own roles, and its own CLI with its release.
        [bullet] = re.findall(rf"^- \*\*{vendor}:\*\* (.*)$", decision, re.MULTILINE)
        held = {role for role in FRONTIER_MODEL_KEYS if role.startswith(f"{vendor.lower()}_")}
        assert set(re.findall(r"` \(`(\w+)`", bullet)) == held, bullet
        assert f" via {_release(f'{label} `{version}`', slug, prefix + version)}" in bullet, bullet
        assert bullet.count("/releases/tag/") == 1, bullet
        assert _versions_of(label, adr) == {version}, label
        assert _tags(adr, slug) == {prefix + version}, f"Another version of {label} is linked"

    routing, rows = manifest["effort_routing"], []
    for effort, task in routing["tasks"].items():
        is_default = effort == routing["default"]
        agents = [name for name, level in routing["claude_agents"].items() if level == effort]
        profiles = [name for name, level in routing["codex_profiles"].items() if level == effort]
        flag = "`effortLevel` in the project settings" if is_default else f"`--effort {effort}`"
        rows.append(
            {
                "Effort": f"`{effort}`" + " (default)" * is_default,
                "Task": task[0].upper() + task[1:],
                "Claude Code": ", ".join([flag, *(f"`{name}`" for name in agents)]),
                "Codex": ", ".join(f"`-p {name}`" for name in profiles),
            }
        )
    assert _tables(decision) == {EFFORT: rows}
    assert f"`{routing['default']}` is the default of this repository" in decision


@pytest.mark.parametrize(("adr", "name"), [(L0, "ADR-0001"), (L1, "ADR-0002")])
def test_the_docs_show_every_table_with_all_its_rows(adr: str, name: str) -> None:
    parse_config(str(REPO_ROOT / "zensical.toml"))
    html = render(adr, f"adrs/{name}.md", f"adrs/{name}.html")["content"]
    shown = [table.count("<tr") for table in html.split("<table")[1:]]
    assert shown == [1 + len(rows) for rows in _tables(adr).values()]


def test_adr0001_evidence_matches_the_manifest_and_the_lockfile() -> None:
    _check_l0(L0, MANIFEST)


def test_adr0002_evidence_matches_the_manifest() -> None:
    _check_l1(L1, MANIFEST)


def _mistake(text: str, pattern: str, replacement: str) -> str:
    """Make one mistake. Call this outside pytest.raises, so that a dead pattern fails the test."""
    changed, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    assert count == 1 and changed != text, f"This mistake can no longer be made: {pattern}"
    return changed


# The patterns name no current version or date, so that a routine bump does not touch them.
UV_ROW = r"(^\| \[astral-sh/uv\]\(.*?"
PIPENV_ROW = r"(^\| `pipenv` \(.*?"
UNKNOWN_TABLE = r"\n| Relase | License |\n| :--- | :--- |\n| [a](https://example.org) | MIT |\n"


@pytest.mark.parametrize(
    ("pattern", "replacement"),
    [
        (UV_ROW + r"/releases/tag/)[\d.]+", r"\g<1>0.0.0"),
        (UV_ROW + r"\| )`[\d.]+`", r"\1`0.0.0`"),
        (UV_ROW + r"T[\d:]+Z \| )\S+Z", r"\g<1>2020-01-01T00:00:00Z"),
        (UV_ROW + r"\d)T[\d:]+Z", r"\1"),
        (UV_ROW + r"github\.com/)astral-sh/", r"\1astral/"),
        (UV_ROW + r"/uv/blob/)[\d.]+/", r"\g<1>0.0.0/"),
        (r"^\| \[jdx/fnox\]", "| [jdx/mise]"),
        (r"`uv` \(`[\d.]+`\)", "`uv` (`0.0.0`)"),
        (r"`uv` `[\d.]+`", "`uv` `0.0.0`"),
        (r"/uv/blob/[\d.]+/", "/uv/blob/0.0.0/"),
        (r"locked build `\d+`", "locked build `20200101`"),
        (r"(locked build `\d+` \(published `)\S+Z", r"\g<1>2020-01-01T00:00:00Z"),
        (r"delivers Python `[\d.]+`", "delivers Python `3.13.0`"),
        # The published time of the build, given as the end of its cooldown.
        (r"(\(published (`\S+Z`)\) was selected that way)", r"\1 and cooled on \2"),
        (r"delivers Python `3\.\d+", "delivers Python `3.99"),
        (r"/downloads/release/python-\d+/", "/downloads/release/python-31300"),
        (r"^Checked \S+\. ", ""),
        (r"^Checked (\S+)T\S+Z\. ", r"Checked \1. "),
        (r"^Checked \S+\. ", "Checked 2020-01-01T00:00:00Z. "),
        (r"^Checked \S+\. ", "Checked 2999-01-01T00:00:00Z. "),
        (r"\| CC0-1\.0 \| `", "| MIT | `"),
        (r"(`just` \(`[\d.]+`, )`CC0-1\.0`", r"\1`MIT`"),
        (r"(`just` `[\d.]+` is )`CC0-1\.0`", r"\1`MIT`"),
        (r"\| BSD-3-Clause \| `", "| MIT | `"),
        (r"\| MIT \| `", "| mit | `"),
        (r"`sha256:\w{8}", "`sha256:00000000"),
        (r"^(\| `fnox` \| `sha256.*\| )checksum only \|$", r"\1`sigstore-oidc` |"),
        (r"^\| `yq` \| `sha256", "| `jq` | `sha256"),
        (r"^\| `pipenv` \(", "| `pdm` ("),
        (
            PIPENV_ROW + r"\[)pypa/pipenv\]\(\S+\)",
            r"\1a/b](https://github.com/a/b/releases/tag/v1.0.0))",
        ),
        (PIPENV_ROW + r"`, \S+:)\d\dZ", r"\g<1>1Z"),
        (PIPENV_ROW + r"\| )`[\d.]+`, ", r"\1`0.0.0`, "),
        (PIPENV_ROW + r"`, )\d{4}-\d{2}", r"\g<1>2026-13"),
        (PIPENV_ROW + r"\| )Rejected: ", r"\1"),
        (PIPENV_ROW + r"\]\()https://[^)]+", r"\1http://example.org"),
        (PIPENV_ROW + r"/pipenv/blob/v)[\d.]+/", r"\g<1>0.0.0/"),
        (r"(^\| `pipenv` .*)", r"\1\n\1"),
        (r"^\*\*Adopted tools\.\*\*", "<!--"),
        (r"^(\| Upstream .*\n\| :--- \|) :--- \|", r"\1"),
        (r"\Z", UNKNOWN_TABLE),
        (r"`locked = true`", "`locked=false`"),
        (r"`locked = true`", "`locked`"),
        (r"minimum_release_age = \"\d+d\"", 'minimum_release_age = "0d"'),
        (r"exclude-newer = \"\d+ days\"", 'exclude-newer = "0 days"'),
        (r"python-preference = \"system\"", 'python-preference = "managed"'),
        (r"`linux/x86_64`", "`linux/arm64`"),
        (r" \+ `yq`\)", ")"),
        (r"OSI-licensed except `just`", "OSI-licensed except `yq`"),
        (r"\]\(https://spdx\.org/licenses/\)", "](https:///licenses/)"),
    ],
)
def test_a_mistake_in_the_adr0001_evidence_is_refused(pattern: str, replacement: str) -> None:
    adr = _mistake(L0, pattern, replacement)
    with pytest.raises(REFUSED):
        _check_l0(adr, MANIFEST)


@pytest.mark.parametrize(
    ("pattern", "replacement"),
    [
        (r"^\| \[`claude-opus-[\d-]+`\]", "| [`claude-opus-0`]"),
        (r"(^\| \[`gpt-[\w.-]+`\]\(\S+)\)", r"\1-mini)"),
        (r"(^\| \[gpt-[\w.-]+\]\(\S+)\)", r"\1-mini)"),
        (r"(^\| \[`gpt-[\w.-]+`\]\(https://)[^/]+", r"\1"),
        (r"\| `google_primary` \|", "| `google_executor` |"),
        (r"(\| `google_primary` \| )LicenseRef-Proprietary", r"\1MIT"),
        (r"(^\| \[claude-opus-[\d-]+\]\(.*?\| )LicenseRef-Proprietary", r"\1MIT"),
        (r"(`gemini-[\w-]+` \()`google_primary`", r"\1`google_executor`"),
        (r"plans and reviews as `google_primary`", "plans and reviews as `google_primry`"),
        (r"^- \*\*OpenAI:\*\*", "- **Anthropic:**"),
        (r"\*\*OpenAI:\*\* `[\w.-]+`", "**OpenAI:** `gpt-0`"),
        (r"and `gemini-4-neon`\. A Helium", "and `gemini-helium`. A Helium"),
        (r"`claude-opus-", "`cluade-opus-"),
        (r"Binds `127\.0\.0\.1", "Binds `127.0.01"),
        (r"(`gemini-[\w-]+)`", r"\1-lite`"),
        (r"(via \[Codex `[\d.]+`\]\()\S+", r"\1https://github.com/openai/codex)"),
        (r"(claude-code/releases/tag/v)[\d.]+", r"\g<1>0.0.0"),
        (r"(codex/blob/rust-v)[\d.]+", r"\g<1>0.0.0"),
        (r"`AGY [\d.]+`", "`AGY 0.0.0`"),
        (r"\| LicenseRef-(?!Proprietary)([\w.-]+) \|", r"| \1 |"),
        (r"(\| `openai_primary` \| .*?\| )\d{4}", r"\g<1>2999"),
        (r"(\| `openai_primary` \| .*?\| \d{4})-(\d{2})-(\d{2})", r"\1\2\3"),
        (r"(^\| \[gemini-helium\]\(.*?\| )\S+", r"\g<1>2026-01-01"),
        (r"(\(`local_embedding_only`, )`[\w.-]+`", r"\1`MIT`"),
        (r"\) `sha256:\w{8}", ") `sha256:00000000"),
        (r"\[`740m-mxfp8`\]\(", "[`740m-other`]("),
        (r"/embeddinggemma-2/manifests/", "/other/manifests/"),
        (r"\[Published \d{4}", "[Published 2020"),
        (r"(^\| \[gemini-4-carbon\].*?)Rejected for this role", r"\1**Adopted**"),
        (r"(^\| \[[\w-]+/[\w.-]+\]\(https://huggingface.*?)Rejected:", r"\1**Adopted.**"),
        (r"\*\*Adopted\*\* as the Google primary", "**Adopted** as the OpenAI primary"),
        (r"\*\*Adopted\*\* as the Google primary", "**Adopted** as the Google executor"),
        (r"^\| Candidate \| Created \|", "| Candidate | Creation |"),
        (r"(ollama/ollama\) \| MIT \| )—", r"\1`0.0.1`"),
        (r"^\| `consumer-oauth-proxy` \(", "| `oauth-proxy` ("),
        (r"(^\| `consumer-oauth-proxy` \(.*\| Rejected[^|]*?)\[[^]]+\]\([^)]+\)", r"\1forbids"),
        (r"`local_chat_models_permitted = false`", "`local_chat_models_permitted = true`"),
        (r"features\.fast_mode=false", "features.fast_mode=true"),
        (r"127\.0\.0\.1:11434", "127.0.0.1:11435"),
        (r"Binds `127\.0\.0\.1", "Binds `127.0.0.2"),
        (r"\| `-p deep` \|", "| `-p adversarial` |"),
        (r"\| `high` \(default\) \|", "| `high` |"),
        (r"\| Routine hygiene and checks \|", "| Routine checks |"),
        (r"\| `--effort medium` \|", "| `--effort max` |"),
        (r"`sota-architect`, ", "`sota-archtect`, "),
    ],
)
def test_a_mistake_in_the_adr0002_evidence_is_refused(pattern: str, replacement: str) -> None:
    adr = _mistake(L1, pattern, replacement)
    with pytest.raises(REFUSED):
        _check_l1(adr, MANIFEST)


def _missed(
    check: Callable[[str, dict[str, Any]], None], adr: str, pattern: str, mistakes: list[str]
) -> list[str]:
    """Make each mistake at each place in turn, and return the ones that the check accepts."""
    missed, places = [], list(re.finditer(pattern, adr))
    assert places, f"These mistakes can no longer be made: {pattern}"
    for place in places:
        for mistake in mistakes:
            text = adr[: place.start()] + place.expand(mistake) + adr[place.end() :]
            assert text != adr, f"Not a mistake: {mistake}"
            try:
                check(text, MANIFEST)
            except REFUSED:
                continue
            line = adr.count("\n", 0, place.start()) + 1
            missed.append(f"line {line}: {place[0]} as {place.expand(mistake)}")
    return missed


def _malformed(version: str) -> list[str]:
    first, _, rest = version.partition(".")
    return [
        f".{rest}",
        rest,
        f"{first},{rest}",
        f"{first}.{rest.replace('.', ',')}",
        f"{first}..{rest}",
        f"{first} .{rest}",
        f"{first}-{rest}",
        f"{first}.0{rest}",
        f"0{version}",
        f"v{version}",
        f"{version}.",
        f"{version}.1",
        f"{version}1",
        f"{version}rc1",
        version.rpartition(".")[0],
        first,
        "0.0.0",
    ]


def _anywhere(version: str) -> str:
    """Match the version wherever it stands: in code, in a cell, or in a link."""
    return rf"(?<![\d.]){re.escape(version)}(?!\d|\.\d)"


HELD = {str(MANIFEST["frontier_models"][role]) for role in FRONTIER_MODEL_KEYS}


@pytest.mark.parametrize("model", sorted(HELD))
def test_no_model_name_takes_an_effort_or_another_ending(model: str) -> None:
    # Not in the one example of `agy models`, and not in the address of an announcement.
    name = rf"(?<![\w-]){re.escape(model)}(?![\w-])"
    endings = [f"-{effort}" for effort in MANIFEST["effort_routing"]["tasks"]]
    endings += ["-max", "-mini", "-latest", "-", ".", "1"]
    assert _missed(_check_l1, L1, name, [rf"\g<0>{ending}" for ending in endings]) == []


def test_only_the_example_of_agy_adds_an_effort_to_a_model() -> None:
    executor = MANIFEST["frontier_models"]["google_executor"]
    example = rf"(lists it once per effort level, such as `){re.escape(executor)}-high`"
    for effort in MANIFEST["effort_routing"]["tasks"]:
        text, count = re.subn(example, rf"\g<1>{executor}-{effort}`", L1)
        assert count == 1
        _check_l1(text, MANIFEST)
    names = [f"{model}-high" for model in sorted(HELD - {executor})]
    names += [f"{executor}{end}" for end in ("-max", "-hihg", "-high-high", "high", "-", "_high")]
    names += [f"{executor[1:]}-high", f"{executor[:-1]}-high", f" {executor}-high", "", "-high"]
    assert _missed(_check_l1, L1, example, [rf"\g<1>{name}`" for name in names]) == []
    # The same name without the example of `agy models` is a mistake.
    assert _missed(_check_l1, L1, r"`agy models` lists it", ["The gateway lists it"]) == []


@pytest.mark.parametrize("name", TOOLS)
def test_no_version_of_a_tool_can_be_malformed(name: str) -> None:
    [python] = LOCK["tools"]["python"]
    version = python["version"] if name == "python" else MANIFEST["layers"]["L0"]["pins"][name]
    assert _missed(_check_l0, L0, _anywhere(version), _malformed(version)) == []


@pytest.mark.parametrize("name", [name for _, name, *_ in CLIS])
def test_no_version_of_a_cli_can_be_malformed(name: str) -> None:
    version = MANIFEST["layers"]["L2"]["observed_mac"][name]
    assert _missed(_check_l1, L1, _anywhere(version), [*_malformed(version), ""]) == []


def test_every_link_to_the_python_release_is_exact() -> None:
    [python] = LOCK["tools"]["python"]
    major, minor, patch = python["version"].split(".")
    page = rf"(www\.python\.org/downloads/release/python-){major}{minor}{patch}/"
    ends = [f"{major}{minor}0{patch}", f"{major}{minor}", major, "", f"{major}{minor}{patch}0"]
    ends += [f"{major}{minor}{int(patch) + 1}", python["version"], f"{major}0{minor}{patch}"]
    assert _missed(_check_l0, L0, page, [rf"\g<1>{end}/" for end in ends]) == []
    others = [r"\g<1>/", "www.python.org/", "www.python.org/downloads/", "docs.python.org/3/"]
    assert _missed(_check_l0, L0, page, others) == []


@pytest.mark.parametrize(("check", "adr"), [(_check_l0, L0), (_check_l1, L1)])
def test_no_link_to_a_tag_can_lose_a_part(
    check: Callable[[str, dict[str, Any]], None], adr: str
) -> None:
    link = r"https://github\.com/([\w.-]+)/([\w.-]+)/(blob|releases/tag)/([^/)]+)((?:/[^/)]+)*)\)"
    mistakes = [
        r"https://github.com/\1/\2/\3/\5)",
        r"https://github.com/\1/\2/\3\5)",
        r"https://github.com/\1/\2/\3//\4\5)",
        r"https://github.com/\1/\2/\3/\4\5/)",
        r"https://github.com/\1/\2/\3/\g<4>0\5)",
        r"https://github.com/\1/\2/\3/main\5)",
        r"https://github.com/\1/\2/\4\5)",
        r"https://github.com/\1/\2//\3/\4\5)",
        r"https://github.com/\1//\3/\4\5)",
        r"https://github.com//\2/\3/\4\5)",
        r"https://github.com\1/\2/\3/\4\5)",
        r"https://gihub.com/\1/\2/\3/\4\5)",
        r"https:///\1/\2/\3/\4\5)",
    ]
    assert _missed(check, adr, link, mistakes) == []


@pytest.mark.parametrize(
    ("check", "adr", "table", "change"),
    [
        (_check_l0, L0, ("layers", "L0", "pins"), {"uv": "0.0.0"}),
        (_check_l0, L0, ("layers", "L0"), {"rejected": ["poetry", "pipenv"]}),
        (_check_l0, L0, ("layers", "L0"), {"license_exceptions": {}}),
        (_check_l0, L0, ("layers", "L0"), {"uv_security_patch_exemption": {}}),
        (_check_l1, L1, ("layers", "L1"), {"rejected": ["local-chat-models"]}),
        (_check_l1, L1, ("layers", "L1"), {"pins": {"ollama": "0.0.0"}}),
        (_check_l1, L1, ("layers", "L2", "observed_mac"), {"agy": "0.0.0"}),
        (_check_l1, L1, ("frontier_models",), {"local_embedding_digests": {}}),
        (_check_l1, L1, ("frontier_models",), {"google_primary": "gemini-helium"}),
        (_check_l1, L1, ("effort_routing", "claude_agents"), {"sota-architect": "high"}),
        (_check_l1, L1, ("effort_routing", "codex_profiles"), {"audit": "xhigh"}),
    ],
)
def test_a_manifest_change_without_its_evidence_is_refused(
    check: Callable[[str, dict[str, Any]], None],
    adr: str,
    table: tuple[str, ...],
    change: dict[str, Any],
) -> None:
    manifest = copy.deepcopy(MANIFEST)
    target = manifest
    for key in table:
        target = target[key]
    assert target | change != target
    target.update(change)
    with pytest.raises(REFUSED):
        check(adr, manifest)


TIMES = {"Published (UTC)": "2026-03-01T12:00:00Z", "Cooled (UTC)": "2026-03-08T12:00:00Z"}
COOLING, COOLED = _time("2026-03-08T11:59:59Z"), _time("2026-03-08T12:00:00Z")


def test_an_exemption_names_the_exact_release() -> None:
    slug = TOOLS["python"][0]
    row = {"Upstream": _release(slug, slug, "20260301"), "Version": "`3.13.99`", **TIMES}
    exemption = {
        "version": "3.13.99",
        "artifact_tag": "20260301",
        "published_utc": TIMES["Published (UTC)"],
        "cooldown_complete_utc": "2026-03-08T12:00:59Z",
    }
    assert not _is_cooled(row, COOLING) and _is_cooled(row, COOLED)
    _check_exemption(exemption, row, "20260301")
    for change in (
        {"version": "3.13.98"},
        {"artifact_tag": "20260228"},
        {"published_utc": "2026-03-01T12:00:01Z"},
        {"cooldown_complete_utc": "2026-03-08T12:01:00Z"},
        {"cooldown_complete_utc": "2026-03-08T11:59:00Z"},
    ):
        with pytest.raises(AssertionError):
            _check_exemption(exemption | change, row, "20260301")


def test_a_newer_release_waits_until_it_is_cooled_and_then_needs_a_reason() -> None:
    tags = {"prek": "v1.9.0"}
    link = _release("prek 1.10.0", "j178/prek", "v1.10.0")
    row = {"Release": link, "License": "MIT", "Decision": "Wait. No security fix.", **TIMES}
    reason = {"Decision": "Not adopted: it breaks the template."}
    assert _check_newer(row, tags, COOLING) == _check_newer(row | reason, tags, COOLED) == "prek"
    for change, checked in (
        ({}, COOLED),
        (reason, COOLING),
        ({"License": "CC0-1.0"}, COOLING),
        ({"Release": link.replace("1.10.0", "1.8.0")}, COOLING),
        ({"Release": link.replace("[prek 1.10.0]", "[prek 1.11.0]")}, COOLING),
        ({"Release": link.replace("com/j178/", "com/b/")}, COOLING),
        ({"Published (UTC)": "2026-03-02T12:00:00Z"}, COOLING),
    ):
        with pytest.raises(REFUSED):
            _check_newer(row | change, tags, checked)


def test_an_advisory_that_the_pin_fixes_must_go() -> None:
    row = {
        "Advisory": "[GHSA-1](https://github.com/j178/prek/security/advisories/GHSA-1) (`prek`)",
        "Severity": "High",
        "Fixed in": "`1.10.0`",
        "Effect here": "Published 2026-03-01T12:00:00Z. None.",
    }
    pins = {"prek": "1.9.0", "python": "3.13.99"}
    assert _check_advisories([row], pins, COOLED) == {"prek"}
    assert _check_advisories([row | {"Fixed in": "No release"}], pins, COOLED) == {"prek"}
    python = row | {"Advisory": "CVEs in Python `3.13.99`", "Fixed in": "No `3.13` release"}
    assert _check_advisories([python], pins, COOLED) == {"python"}
    for change in (
        {"Fixed in": "`1.9.0`"},
        {"Fixed in": "`1.10`, later"},
        {"Fixed in": "No `3.12` release"},
        {"Severity": "Hihg"},
        {"Advisory": row["Advisory"].replace("j178/prek", "jdx/mise")},
        {"Advisory": "CVEs in Python `3.13.98`", "Fixed in": "`3.13.100`"},
        {"Advisory": "CVEs in Python `3.13.99`", "Fixed in": "`3.13.99`"},
        {"Advisory": "CVEs in Python `3.13.99`", "Effect here": "The commit of `v3.13.98`."},
        {"Effect here": "Published 2026-03-09T12:00:00Z. None."},
        {"Effect here": "None."},
    ):
        with pytest.raises(REFUSED):
            _check_advisories([row | change], pins, COOLED)


def test_the_status_of_a_pin_matches_the_releases_and_advisories() -> None:
    status = {"a": "Latest release. No open advisories.", "b": "Has open advisories, see below."}
    _check_status(status, {"b"}, {"b"})
    for newer, affected in ((set(), {"b"}), ({"a", "b"}, {"b"}), ({"b"}, set()), ({"b"}, {"a"})):
        with pytest.raises(AssertionError):
            _check_status(status, newer, affected)


def test_every_link_is_checked_on_its_own() -> None:
    neighbour = next((REPO_ROOT / "docs/adrs").glob("ADR-0005-*.md")).name
    good = f"[a](https://example.org/a) [b]({neighbour}#consequences) and `http://127.0.0.1:1`\n"
    _check_links(good + "[GHSA-1](https://example.org/GHSA-1) [CVE-1](https://a.org/r?id=CVE-1)")
    for path in (
        "",
        "#readme",
        "/blob/v1/a/b.md#L1",
        "/tree/v1",
        "/tree/main/a",
        "/releases/tag/v1",
        "/compare/v1...v2",
        "/security/advisories",
        "/security/advisories/GHSA-1",
    ):
        _check_links(good + f"[c](https://github.com/jdx/mise{path})")
    _check_links(good + "[c](https://docs.github.com/en) [d](https://github.com/astral-sh/ruff)")
    for bad in (
        "[b](http://example.org/b)",
        "[b](https:///b)",
        "[b](https://localhost/b)",
        "[b](example.org/b)",
        "[b]()",
        "[b](ADR-0011-missing.md)",
        "ADR-0011",
        "[b] (https://example.org/b)",
        "https://example.org/b",
        "[GHSA-1](https://example.org/GHSA-12)",
        "[b](https://example.org//b)",
        "[b](https://github.com/jdx/mise/blob//docs/a.md)",
        "[b](https://github.com/jdx/mise/blob/v1)",
        "[b](https://github.com/jdx/mise/blob/v1/)",
        "[b](https://github.com/jdx/mise/tree/)",
        "[b](https://github.com/jdx/mise/releases/tag/)",
        "[b](https://github.com/jdx/mise/releases/tag)",
        "[b](https://github.com/jdx/mise/releases/tga/v1)",
        "[b](https://github.com/jdx/mise/compare/v1..v2)",
        "[b](https://github.com/jdx/mise/compare/...v2)",
        "[b](https://github.com/jdx/mise/)",
        "[b](https://github.com/jdx)",
        "[b](https://github.com/jdx/mse)",
        "[b](https://github.com/jxd/mise)",
        "[b](https://github.comjdx/mise)",
        "[b](https://github.co/jdx/mise)",
        "[b](https://github.com/a/bcdefgh) [b](https://github.com/a/bcdefhg)",
        "`sha256:abc`",
    ):
        with pytest.raises(AssertionError):
            _check_links(good + bad)
