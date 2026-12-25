"""Contracts between the evidence in ADR-0001 and ADR-0002 and the pins it documents.

They work offline and compare the pins, digests, dates, licenses, roles, settings, and links of both
ADRs with UPSTREAM_MANIFEST.toml, mise.toml, mise.lock, and pyproject.toml, and with each other.

The review has to judge the rest: whether a linked page supports its sentence, whether a date or
license is right, whether a newer release or advisory exists, and what the prose says beyond that.
"""

import copy
import re
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from packaging.licenses import canonicalize_license_expression
from packaging.version import Version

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
# The licenses in use here that the SPDX License List marks as OSI-approved (read 2026-12-25).
OSI_LICENSES = {"Apache-2.0", "BSD-3-Clause", "MIT", "MPL-2.0"}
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
# Each falsification table and the roles that its adopted candidates fill, in order.
CANDIDATES = {
    PRIMARY: ["anthropic_primary", "openai_primary", "google_primary"],
    EXECUTOR: ["google_executor"],
    EMBEDDINGS: ["local_embedding_only"],
}
# Each vendor, and its CLI: the manifest name, the name in ADR-0002, the repository, the tag prefix.
CLIS = (
    ("Anthropic", "claude_code", "Claude Code", "anthropics/claude-code", "v"),
    ("OpenAI", "codex_cli", "Codex", "openai/codex", "rust-v"),
    ("Google", "agy", "AGY", "google-antigravity/antigravity-cli", ""),
)
LINK = re.compile(r"\[([^\[\]]*)\]\(([^()\s]*)\)")
# The text of the link, the owner and repository, and the tag.
RELEASE_LINK = re.compile(
    r"\[([\w./ -]+)\]\(https://github\.com/([\w.-]+/[\w.-]+)/releases/tag/([\w.-]+)\)", re.ASCII
)
REFUSED = (AssertionError, KeyError, ValueError)


def _tables(text: str) -> dict[str, list[Row]]:
    """Return the tables by their header line. No cell here contains an escaped pipe."""
    tables: dict[str, list[Row]] = {}
    for block in re.findall(r"(?:^\|.*\n?)+", text, re.MULTILINE):
        header, rule, *lines = (
            [cell.strip() for cell in line.strip().removeprefix("|").removesuffix("|").split("|")]
            for line in block.splitlines()
        )
        assert all(re.fullmatch(r":?-+:?", cell) for cell in rule), f"No table header: {header}"
        name = " | ".join(header)
        assert name not in tables, f"Two tables have the header {name!r}"
        tables[name] = [dict(zip(header, cells, strict=True)) for cells in lines]
    return tables


def _time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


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


def _tags(text: str, repository: str) -> set[str]:
    """Return every tag of the repository that the text links, for a release or for a file."""
    link = rf"https://github\.com/{re.escape(repository)}/(?:blob|tree|releases/tag)/([^/()\s]+)"
    return set(re.findall(link, text))


def _check_links(adr: str) -> None:
    """Check each link on its own, so that a good one can't hide a broken one."""
    visible = HIDDEN_MARKDOWN_RE.sub(" ", adr)
    for text, url in LINK.findall(visible):
        if url.startswith("ADR-"):
            assert (REPO_ROOT / "docs/adrs" / url.partition("#")[0]).is_file(), url
            continue
        assert EVIDENCE_CITATION_RE.match(url), f"Not an https:// link: [{text}]({url})"
        if re.fullmatch(r"(?:GHSA|CVE)-[\w-]+", text):
            assert text in url, f"The link of {text} goes to {url}"
    rest = re.sub(r"`[^`\n]*`", " ", LINK.sub(" ", visible))
    assert not re.search(r"\]\s?\(|://", rest), "A link is not written as [text](https://...)"


def _evidence(adr: str, required: set[str], optional: set[str]) -> dict[str, list[Row]]:
    """Return the evidence tables. A misspelled header is an unknown table, not a missing one."""
    _check_links(adr)
    tables, checked = _tables(_extract_evidence_section(adr)), _checked(adr)
    assert required <= set(tables) <= required | optional, sorted(tables)
    facts: dict[tuple[str, str], str] = {}
    for name, rows in tables.items():
        assert rows, f"Empty table {name!r}"
        _unique([(next(iter(row.values())), row) for row in rows])
        for row in rows:
            # The artifact digests come from the releases that the table of adopted tools links.
            assert name == ARTIFACTS or LINK.search(" ".join(row.values())), row
            if (spdx := row.get("License")) is not None:
                assert canonicalize_license_expression(spdx) == spdx, row
                pages = re.findall(r"//spdx\.org/licenses/([\w.-]+)\.html", " ".join(row.values()))
                assert set(pages) <= set(spdx.split(" OR ")), row
            for day in (row[column] for column in ("Released", "Created") if column in row):
                assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", day, re.ASCII), row
                assert _time(f"{day}T00:00:00Z") <= checked, row
            label = _label(row)
            for column in ("Released", "License"):
                if label and column in row:
                    assert facts.setdefault((label, column), row[column]) == row[column], row
    return tables


def _label(row: Row) -> str:
    """Return what the first cell links, if it is one link, and check that the link names it."""
    link = re.fullmatch(r"\[`?([\w./:-]+)`?\]\((\S+)\)", next(iter(row.values())), re.ASCII)
    if link is None:
        return ""
    assert link[1].removeprefix("claude-") in link[2], row
    return link[1]


def _is_cooled(row: Row, checked: datetime) -> bool:
    published, cooled = _time(row["Published (UTC)"]), _time(row["Cooled (UTC)"])
    assert cooled - published == COOLDOWN and published <= checked, row
    return cooled <= checked


def _check_adopted(row: Row, layer: dict[str, Any], checked: datetime) -> tuple[str, str, str]:
    """Return the tool, its repository, and its tag. A pin that isn't cooled needs an exemption."""
    link = RELEASE_LINK.fullmatch(row["Upstream"])
    assert link and link[1] == link[2], row
    name, version, tag = link[2].partition("/")[2], row["Version"].strip("`"), link[3]
    if name == "python-build-standalone":
        name = "python"
    else:
        assert tag.removeprefix("v") == version, row
    if not _is_cooled(row, checked):
        exemption = layer[f"{name}_security_patch_exemption"]
        assert exemption["version"] == version, row
        # Two builds can have the same Python version, so its exemption also names the build.
        assert name != "python" or exemption["artifact_tag"] == tag, row
        assert exemption["published_utc"] == row["Published (UTC)"], row
        # The manifest may round the end of the cooldown up to the next minute.
        late = _time(exemption["cooldown_complete_utc"]) - _time(row["Cooled (UTC)"])
        assert timedelta(0) <= late < timedelta(minutes=1), row
    return name, link[2], tag


def _check_newer(row: Row, adopted: dict[str, tuple[str, str, str]], checked: datetime) -> str:
    """Return the tool. `adopted` has its name, version, and license by its repository."""
    link = RELEASE_LINK.fullmatch(row["Release"])
    assert link, row
    version = link[3].removeprefix("v")
    name, pin, spdx = adopted[link[2]]
    assert link[1] == f"{link[2].partition('/')[2]} {version}" and row["License"] == spdx, row
    assert Version(version) > Version(pin), row
    # Once a release is cooled, waiting is no longer a reason to leave it out.
    start = "Not adopted: " if _is_cooled(row, checked) else "Wait. "
    assert row["Decision"].startswith(start), row
    return name


def _check_rejected(rows: list[Row], rejected: list[str], adr: str) -> None:
    names = [re.match(r"`([\w./-]+)` ", row["Rejected"]) for row in rows]
    assert [name and name[1] for name in names] == rejected
    for row in rows:
        example = LINK.search(row["Rejected"])
        assert example and example[1] in example[2], row
        assert re.match(
            r"Rejected(?: by the owner| on policy \(ADR-\d{4}\))?[:.] \S", row["Decision"]
        ), row
        assert LINK.search(row["Decision"]), row
        if "Latest release" in row:
            version, _, published = row["Latest release"].partition(", ")
            link = RELEASE_LINK.search(row["Rejected"])
            assert link and f"`{link[3].removeprefix('v')}`" == version, row
            assert _tags(adr, link[2]) == {link[3]}, row
            assert _time(published) <= _checked(adr), row


def _check_advisories(rows: list[Row], pins: dict[str, str], checked: datetime) -> set[str]:
    """Return the tools with an open advisory. One that the pin already fixes must go."""
    tools = set()
    for row in rows:
        assert row["Severity"] in {"Low", "Medium", "High", "Critical", "Mixed"}, row
        tool = re.search(r" \(`([\w-]+)`\)$", row["Advisory"])
        if tool:
            tools.add(tool[1])
            [published] = re.findall(r"^Published (\S+)\. ", row["Effect here"])
            assert _time(published) <= checked, row
        else:
            assert f"Python `{pins['python']}`" in row["Advisory"], row
        fixed, pin = row["Fixed in"].strip("`"), pins[tool[1] if tool else "python"]
        assert fixed.startswith("No ") or Version(pin) < Version(fixed), row
    return tools


def _check_status(status: dict[str, str], newer: set[str], affected: set[str]) -> None:
    """Compare what the status of each pin says with the tables of releases and advisories."""
    assert {name for name in status if "Latest " in status[name]} == set(status) - newer
    assert {name for name in status if "open advisor" in status[name]} == affected


def _python_versions(text: str) -> set[Version]:
    """Return every patch release that the text names: `3.13.18`, `v3.13.18`, or in a link."""
    text = re.sub(r"/release/python-3(\d\d)(\d+)/", r"`3.\1.\2`", text)
    return {Version(v) for v in re.findall(r"(?:`v?|/compare/v)(3\.\d\d\.\d+)", text)}


def _check_l0(adr: str, manifest: dict[str, Any]) -> None:
    layer = manifest["layers"]["L0"]
    tables = _evidence(adr, {ADOPTED, ARTIFACTS, REJECTED_TOOLS}, {ADVISORIES, NEWER})
    checked, decision = _checked(adr), _decision(adr)
    [python] = LOCK["tools"]["python"]
    pins = layer["pins"] | {"python": python["version"]}
    # The rows of newer releases are the only place that links another tag of a pinned tool.
    current = adr
    for row in tables.get(NEWER, []):
        current = current.replace(row["Release"], "")
    versions, releases = [], {}
    for row in tables[ADOPTED]:
        name, slug, tag = _check_adopted(row, layer, checked)
        versions.append((name, row["Version"].strip("`")))
        releases[slug] = (name, tag.removeprefix("v"), row["License"])
        assert _tags(current, slug) == {tag}, f"Another version of {name} is linked"
        if name != "mise":
            [entry] = LOCK["tools"][name]
            for platform in MISE_LOCK_PLATFORMS:
                source = f"https://github.com/{slug}/releases/download/{tag}/"
                assert entry[f"platforms.{platform}"]["url"].startswith(source), (name, platform)
        if name == "python":
            assert f"`{tag}` (published `{row['Published (UTC)']}`)" in decision, row
            assert set(re.findall(r"`(20\d{6})`", decision + row["Proof / status"])) == {tag}, row
    assert _unique(versions) == pins
    assert sorted(layer["winners"]) == sorted(layer["pins"])
    assert f"({' + '.join(f'`{name}`' for name in layer['winners'])})" in adr
    times = {row[column] for row in tables[ADOPTED] for column in row if "(UTC)" in column}
    assert set(re.findall(r"`(\d{4}-\d{2}-\d{2}T\S+)`", decision)) <= times
    # Once a pin is cooled, its exemption must go.
    status = {name: row for (name, _), row in zip(versions, tables[ADOPTED], strict=True)}
    cooling = {name for name, row in status.items() if not _is_cooled(row, checked)}
    assert {key for key in layer if key.endswith("_exemption")} == {
        f"{name}_security_patch_exemption" for name in cooling
    }
    assert ("Every pin is cooled." in adr) == (not cooling)

    for name, pin in layer["pins"].items():
        # The text names a pin as `uv` (`0.14.0`) once and as `uv` `0.14.0` after that.
        assert f"`{name}` (`{pin}`" in decision, f"Missing {name} {pin} in the decision"
        named = re.findall(rf"`{name}` \(?`([0-9.]+)`", decision)
        assert set(named) == {pin}, f"Another version of {name} in the decision: {named}"
    # The evidence may name a newer Python, for example one that fixes an advisory.
    locked_python = Version(python["version"])
    assert _python_versions(decision) == {locked_python} == {min(_python_versions(adr))}
    assert MISE["tools"]["python"] == python["specifiers"][0]

    uv = PYPROJECT["tool"]["uv"]
    settings = MISE["settings"] | MISE["tools"] | uv
    quoted = tomllib.loads("\n".join(set(re.findall(r"`([\w-]+ = [^`]+)`", decision))))
    assert {"python", "minimum_release_age", "exclude-newer"} <= set(quoted)
    assert quoted == {key: settings[key] for key in quoted}
    assert settings["minimum_release_age"] == f"{COOLDOWN.days}d"
    assert settings["exclude-newer"] == f"{COOLDOWN.days} days"
    platforms = ", ".join(f"`{name}`" for name in settings["lockfile_platforms"])
    assert f"per-platform checksums ({platforms})" in decision
    marks = [re.findall(r"'(\w+)'", mark) for mark in uv["environments"]]
    systems = ", ".join(f"`{system}/{cpu}`" for system, cpu in marks)
    assert f"dual-OS `uv.lock` ({systems})" in decision

    exceptions = {name: spdx for name, _, spdx in releases.values() if not _is_osi(spdx)}
    assert exceptions == {name: e["spdx"] for name, e in layer["license_exceptions"].items()}
    assert set(re.findall(r"`(CC[\w.-]+)`", adr)) <= set(exceptions.values())
    named = re.findall(r"(?:licensed except|exception for|covers) `([\w-]+)`", adr)
    assert set(named) == set(exceptions)
    for name, spdx in exceptions.items():
        assert f"`{name}` (`{pins[name]}`, `{spdx}`)" in decision, name

    artifacts = _unique([(row["Tool"].strip("`"), row) for row in tables[ARTIFACTS]])
    assert set(artifacts) == set(pins) - {"mise"}
    for name, row in artifacts.items():
        for platform in MISE_LOCK_PLATFORMS:
            locked = LOCK["tools"][name][0][f"platforms.{platform}"]
            assert row[f"`{platform}`"] == f"`{locked['checksum']}`", (name, platform)
            signed = locked.get("provenance") or locked.get("signer", "none").partition(":")[0]
            assert row["Provenance"] == f"`{signed}`", (name, platform)

    # Both tables are absent when there is nothing to list. The status of each pin says the same.
    newer = {_check_newer(row, releases, checked) for row in tables.get(NEWER, [])}
    affected = _check_advisories(tables.get(ADVISORIES, []), pins, checked)
    _check_status({n: row["Proof / status"] for n, row in status.items()}, newer, affected)
    _check_rejected(tables[REJECTED_TOOLS], layer["rejected"], adr)


def _check_candidates(tables: dict[str, list[Row]], models: dict[str, Any]) -> None:
    for table, roles in CANDIDATES.items():
        adopted = []
        for row in tables[table]:
            name, decision = _label(row), row["Decision"]
            # A Hugging Face name has an owner, and an Ollama name has a tag.
            held = {r for r in roles if models[r].partition(":")[0] == name.rpartition("/")[2]}
            if decision.startswith("**Adopted"):
                adopted += held or [name]
                for vendor, kind in re.findall(r"^\*\*Adopted\*\* as the (\w+) (\w+)", decision):
                    assert held == {f"{vendor.lower()}_{kind}"}, row
            else:
                assert decision.startswith("Rejected"), row
                assert "stays approved" not in decision or name in models.values(), row
            for role in set(re.findall(r"`(\w+)`", decision)) & FRONTIER_MODEL_KEYS:
                assert models[role] == name, row
        assert adopted == roles, f"Another candidate is adopted in {table!r}: {adopted}"


def _check_l1(adr: str, manifest: dict[str, Any]) -> None:
    layer, models = manifest["layers"]["L1"], manifest["frontier_models"]
    tables = _evidence(adr, {MODELS, RUNTIME, REJECTED_ROUTES, *CANDIDATES}, set())
    decision, rows = _decision(adr), []
    for row in tables[MODELS]:
        model, role = _label(row), row["Role"].strip("`")
        rows.append((role, model))
        assert f"`{model}` (`{role}`" in decision, f"Missing {model} as {role} in the decision"
        if role != "local_embedding_only":
            assert row["License"] == "LicenseRef-Proprietary", row
            continue
        assert _is_osi(row["License"]) and f"(`{role}`, `{row['License']}`)" in decision, row
        [adopted] = [r for r in tables[EMBEDDINGS] if r["Decision"].startswith("**Adopted")]
        assert adopted["License"] == row["License"], row
        assert f"[Published {row['Released']}](" in adopted["Decision"], row
        assert row["Model"].replace("`", "") in adopted["Decision"], row
        assert f"](https://huggingface.co/{_label(adopted)})" in row["Proof / status"], row
        pinned = re.findall(
            r"/manifests/([\w.-]+)\) `sha256:([0-9a-f]{64})`", row["Proof / status"]
        )
        assert _unique(pinned) == models["local_embedding_digests"]
        assert all(f"[`{tag}`](" in row["Proof / status"] for tag, _ in pinned), row
    assert _unique(rows) == {role: models[role] for role in FRONTIER_MODEL_KEYS}
    assert [model for _, model in rows] == [w.removeprefix("ollama:") for w in layer["winners"]]
    _check_candidates(tables, models)
    _check_rejected(tables[REJECTED_ROUTES], layer["rejected"], adr)
    [local_chat] = [r for r in tables[REJECTED_ROUTES] if "`local-chat-models`" in r["Rejected"]]
    permitted = str(models["local_chat_models_permitted"]).lower()
    assert f"`local_chat_models_permitted = {permitted}`" in local_chat["Decision"]

    # AGY adds the effort to the name of a model. Rejected candidates are links, not code.
    for slug in re.findall(r"`((?:claude|gpt|gemini|embeddinggemma)-[\w.:-]+)`", adr):
        assert re.sub(r"-(?:low|medium|high|xhigh)$", "", slug) in dict(rows).values(), slug
    assert set(re.findall(r"`((?:anthropic|openai|google|local)_\w+)`", adr)) <= set(models)
    endpoint = models["local_embedding_endpoint"].removeprefix("http://")
    assert set(re.findall(r"(?:\d+\.){3}\d+:\d+", adr)) == {endpoint}
    [runtime] = tables[RUNTIME]
    assert _label(runtime) == "ollama/ollama" and _is_osi(runtime["License"]), runtime
    # The build that Ollama picks on a Mac. Once it is pinned, this sentence must go.
    pinned_builds = models["local_embedding_digests"]
    for digest, tag in re.findall(r"not pinned: `sha256:(\w+)`, with .*? `([\w.-]+)`", decision):
        assert re.fullmatch(r"[0-9a-f]{64}", digest), digest
        assert digest not in pinned_builds.values() and tag not in pinned_builds, f"{tag} is pinned"
    assert set(re.findall(r"the pinned `([\w.-]+)`", decision)) <= set(pinned_builds)

    routing = manifest["effort_routing"]
    for phrase in (
        f'`model_reasoning_effort="{models["openai_reasoning_effort"]}"` by default',
        f'`service_tier="{models["openai_service_tier"]}"`',
        f"`features.fast_mode={str(models['openai_fast_mode']).lower()}`",
        f"on `{models['local_embedding_endpoint']}`",
        f"`{routing['default']}` is the default of this repository",
        "the primary models `{}`, `{}`, and `{}`".format(*(models[r] for r in CANDIDATES[PRIMARY])),
    ):
        assert phrase in decision, f"Missing {phrase!r} in the ADR-0002 Decision Outcome"
    for vendor, name, label, repository, prefix in CLIS:
        version = manifest["layers"]["L2"]["observed_mac"][name]
        assert set(re.findall(rf"{label} `?([0-9][0-9.]*[0-9])", adr)) == {version}, label
        assert _tags(adr, repository) == {prefix + version}, f"Another version of {label} is linked"
        # The bullet of each vendor names its own roles and its own CLI.
        [bullet] = re.findall(rf"^- \*\*{vendor}:\*\* (.*)$", decision, re.MULTILINE)
        roles = {role for role in FRONTIER_MODEL_KEYS if role.startswith(f"{vendor.lower()}_")}
        assert set(re.findall(r"` \(`(\w+)`", bullet)) == roles and f" via [{label} `" in bullet

    efforts = _unique([(row["Effort"], row) for row in _tables(decision)[EFFORT]])
    assert len(efforts) == len(routing["tasks"])
    for effort, task in routing["tasks"].items():
        is_default = effort == routing["default"]
        row = efforts[f"`{effort}`" + " (default)" * is_default]
        assert row["Task"].lower() == task.lower(), row
        profiles = [name for name, level in routing["codex_profiles"].items() if level == effort]
        assert row["Codex"] == ", ".join(f"`-p {name}`" for name in profiles), row
        # The project settings set the default. `max` is an ad-hoc flag above the highest level.
        flags = set(re.findall(r"`--effort (\w+)`", row["Claude Code"]))
        assert flags - ({"max"} if effort == "xhigh" else set()) == {effort} - {routing["default"]}
        agents = {name for name, level in routing["claude_agents"].items() if level == effort}
        words = set(re.findall(r"`([A-Za-z][\w-]*)`", row["Claude Code"]))
        assert words == agents | ({"effortLevel"} if is_default else set()), row


def _mistake(text: str, pattern: str, replacement: str) -> str:
    """Make one mistake. Call this outside pytest.raises, so that a dead pattern fails the test."""
    changed, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    assert count == 1 and changed != text, f"This mistake can no longer be made: {pattern}"
    return changed


def test_adr0001_evidence_matches_the_manifest_and_the_lockfile() -> None:
    _check_l0(L0, MANIFEST)


def test_adr0002_evidence_matches_the_manifest() -> None:
    _check_l1(L1, MANIFEST)


# The patterns name no current version or date, so that a routine bump does not touch them.
UV_ROW = r"(^\| \[astral-sh/uv\]\(.*?"
PIPENV_ROW = r"(^\| `pipenv` \(.*?"


@pytest.mark.parametrize(
    ("pattern", "replacement"),
    [
        (UV_ROW + r"/releases/tag/)[\d.]+", r"\g<1>0.0.0"),
        (UV_ROW + r"\| )`[\d.]+`", r"\1`0.0.0`"),
        (UV_ROW + r"T[\d:]+Z \| )\S+Z", r"\g<1>2020-01-01T00:00:00Z"),
        (UV_ROW + r"\d)T[\d:]+Z", r"\1"),
        (UV_ROW + r"github\.com/)astral-sh/", r"\1astral/"),
        (r"^\| \[jdx/fnox\]", "| [jdx/mise]"),
        (r"`uv` \(`[\d.]+`\)", "`uv` (`0.0.0`)"),
        (r"`uv` `[\d.]+`", "`uv` `0.0.0`"),
        (r"/uv/blob/[\d.]+/", "/uv/blob/0.0.0/"),
        (r"locked build `\d+`", "locked build `20200101`"),
        (r"delivers Python `[\d.]+`", "delivers Python `3.13.0`"),
        (r"^Checked \S+\. ", ""),
        (r"^Checked (\S+)T\S+Z\. ", r"Checked \1. "),
        (r"^Checked \S+\. ", "Checked 2020-01-01T00:00:00Z. "),
        (r"^Checked \S+\. ", "Checked 2999-01-01T00:00:00Z. "),
        (r"\| CC0-1\.0 \| `", "| MIT | `"),
        (r"(`just` \(`[\d.]+`, )`CC0-1\.0`", r"\1`MIT`"),
        (r"\| BSD-3-Clause \| `", "| CC0-1.0 | `"),
        (r"\| BSD-3-Clause \| `", "| BSD | `"),
        (r"\| MIT \| `", "| mit | `"),
        (r"`sha256:\w{8}", "`sha256:00000000"),
        (r"(^\| `uv` \| `sha256.*\| )`[\w-]+` \|$", r"\1`other` |"),
        (r"^\| `yq` \| `sha256", "| `jq` | `sha256"),
        (r"^\| `pipenv` \(", "| `pdm` ("),
        (PIPENV_ROW + r"\| )`[\d.]+`, ", r"\1`0.0.0`, "),
        (PIPENV_ROW + r"`, )\d{4}-\d{2}", r"\g<1>2026-13"),
        (PIPENV_ROW + r"\| )Rejected: ", r"\1"),
        (PIPENV_ROW + r"\]\()https://[^)]+", r"\1http://example.org"),
        (r"^\*\*Adopted tools\.\*\*", "<!--"),
        # A misspelled header makes a table unknown.
        (r"\Z", "\n| Relase | License |\n| :--- | :--- |\n| [a](https://example.org) | MIT |\n"),
        (r"(\| \[astral-sh/uv\].*?/uv/blob/)[\d.]+/", r"\g<1>0.0.0/"),
        (PIPENV_ROW + r"/pipenv/blob/v)[\d.]+/", r"\g<1>0.0.0/"),
        (r"minimum_release_age = \"\d+d\"", 'minimum_release_age = "0d"'),
        (r"exclude-newer = \"\d+ days\"", 'exclude-newer = "0 days"'),
        (r"python-preference = \"system\"", 'python-preference = "managed"'),
        (r"`linux/x86_64`", "`linux/arm64`"),
        (r" \+ `yq`\)", ")"),
        (r"OSI-licensed except `just`", "OSI-licensed except `yq`"),
        (r"delivers Python `3\.\d+", "delivers Python `3.99"),
        (r"(^\| `pipenv` .*)", r"\1\n\1"),
        (r"\]\(https://spdx\.org/licenses/\)", "](https:///licenses/)"),
        (r"\]\(https://spdx\.org/licenses/\)", "] (https://spdx.org/licenses/)"),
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
        (r"\| `google_primary` \|", "| `google_executor` |"),
        (r"(\| `google_primary` \| )LicenseRef-Proprietary", r"\1MIT"),
        (r"(^\| \[claude-opus-[\d-]+\]\(.*?\| )LicenseRef-Proprietary", r"\1MIT"),
        (r"(`gemini-[\w-]+` \()`google_primary`", r"\1`google_executor`"),
        (r"plans and reviews as `google_primary`", "plans and reviews as `google_primry`"),
        (r"^- \*\*OpenAI:\*\*", "- **Anthropic:**"),
        (r" via \[Codex ", " via [AGY "),
        (r"and `gemini-4-neon`\. A Helium", "and `gemini-helium`. A Helium"),
        (r"\*\*OpenAI:\*\* `[\w.-]+`", "**OpenAI:** `gpt-0`"),
        (r"(\| `openai_primary` \| .*?\| )\d{4}", r"\g<1>2999"),
        (r"(\| `openai_primary` \| .*?\| \d{4})-(\d{2})-(\d{2})", r"\1\2\3"),
        (r"(^\| \[gemini-helium\]\(.*?\| )\S+", r"\g<1>2026-01-01"),
        (r"(\| `local_embedding_only` \| )[\w.-]+", r"\1MIT"),
        (r"(\(`local_embedding_only`, )`[\w.-]+`", r"\1`MIT`"),
        (r"\) `sha256:\w{8}", ") `sha256:00000000"),
        (r"/manifests/740m-mxfp8\)", "/manifests/740m-other)"),
        (r"^\| `consumer-oauth-proxy` \(", "| `oauth-proxy` ("),
        (r"(^\| `consumer-oauth-proxy` \(.*\| Rejected[^|]*?)\[[^]]+\]\([^)]+\)", r"\1forbids"),
        (r"`local_chat_models_permitted = false`", "`local_chat_models_permitted = true`"),
        (r"(claude-code/releases/tag/v)[\d.]+", r"\g<1>0.0.0"),
        (r"(codex/releases/tag/rust-v)[\d.]+", r"\g<1>0.0.0"),
        (r"(antigravity-cli/releases/tag/)[\d.]+", r"\g<1>0.0.0"),
        (r"`AGY [\d.]+`", "`AGY 0.0.0`"),
        (r"features\.fast_mode=false", "features.fast_mode=true"),
        (r"127\.0\.0\.1:11434", "127.0.0.1:11435"),
        (r"Binds `127\.0\.0\.1", "Binds `127.0.0.2"),
        (r"\| `-p deep` \|", "| `-p adversarial` |"),
        (r"\| `high` \(default\) \|", "| `high` |"),
        (r"\| Routine hygiene and checks \|", "| Routine checks |"),
        (r"\| `--effort low` \|", "| `--effort medium` |"),
        (r"\| `--effort medium` \|", "| `--effort max` |"),
        (r"\| `--effort medium` \|", "| `effortLevel` |"),
        (r"\| LicenseRef-(?!Proprietary)([\w.-]+) \|", r"| \1 |"),
        (r"(^\| \[[\w-]+/[\w.-]+\]\(https://huggingface.*?)Rejected:", r"\1**Adopted.**"),
        (r"\[Published \d{4}", "[Published 2020"),
        (r"(`gemini-[\w-]+)`", r"\1-lite`"),
        (r"(codex/blob/rust-v)[\d.]+", r"\g<1>0.0.0"),
        (r"(^\| \[gemini-4-carbon\].*?)Rejected for this role", r"\1**Adopted**"),
        (r"\*\*Adopted\*\* as the Google primary", "**Adopted** as the OpenAI primary"),
        (r"\*\*Adopted\*\* as the Google primary", "**Adopted** as the Google executor"),
        (r"^\| Candidate \| Created \|", "| Candidate | Creation |"),
        (r"(^\| \[`gpt-[\w.-]+`\]\(https://)[^/]+", r"\1"),
        (r"(^\| \[`gpt-[\w.-]+`\]\(https://.*?/)gpt-[\w.-]+", r"\1gpt-0"),
        (r"`claude-sonnet-5-6`, `gpt", "`claude-sonnet-0`, `gpt"),
        (r"`sota-architect`, ", ""),
        (r"`sota-architect`, ", "`sota-archtect`, "),
    ],
)
def test_a_mistake_in_the_adr0002_evidence_is_refused(pattern: str, replacement: str) -> None:
    adr = _mistake(L1, pattern, replacement)
    with pytest.raises(REFUSED):
        _check_l1(adr, MANIFEST)


@pytest.mark.parametrize(
    ("check", "adr", "table", "change"),
    [
        (_check_l0, L0, ("layers", "L0", "pins"), {"uv": "0.0.0"}),
        (_check_l0, L0, ("layers", "L0"), {"rejected": ["poetry", "pipenv"]}),
        (_check_l0, L0, ("layers", "L0"), {"license_exceptions": {}}),
        (_check_l1, L1, ("layers", "L1"), {"rejected": ["local-chat-models"]}),
        (_check_l1, L1, ("layers", "L2", "observed_mac"), {"agy": "0.0.0"}),
        (_check_l1, L1, ("frontier_models",), {"local_embedding_digests": {}}),
        (_check_l1, L1, ("frontier_models",), {"google_primary": "gemini-helium"}),
        (_check_l0, L0, ("layers", "L0"), {"uv_security_patch_exemption": {}}),
        (_check_l1, L1, ("effort_routing", "claude_agents"), {"sota-architect": "high"}),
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


def test_a_pin_that_is_not_cooled_needs_a_matching_exemption() -> None:
    link = "[a/tool](https://github.com/a/tool/releases/tag/v1.1.0)"
    row = {"Upstream": link, "Version": "`1.1.0`", **TIMES}
    exemption = {
        "version": "1.1.0",
        "published_utc": TIMES["Published (UTC)"],
        "cooldown_complete_utc": TIMES["Cooled (UTC)"],
    }
    assert _check_adopted(row, {}, COOLED) == ("tool", "a/tool", "v1.1.0")
    _check_adopted(row, {"tool_security_patch_exemption": exemption}, COOLING)
    with pytest.raises(KeyError):
        _check_adopted(row, {}, COOLING)
    for key in exemption:
        wrong = {"tool_security_patch_exemption": exemption | {key: "other"}}
        with pytest.raises(REFUSED):
            _check_adopted(row, wrong, COOLING)


def test_the_exemption_of_a_python_build_names_that_build() -> None:
    slug = "astral-sh/python-build-standalone"
    link = f"[{slug}](https://github.com/{slug}/releases/tag/20260301)"
    row = {"Upstream": link, "Version": "`3.13.99`", **TIMES}
    exemption = {
        "version": "3.13.99",
        "artifact_tag": "20260301",
        "published_utc": TIMES["Published (UTC)"],
        "cooldown_complete_utc": "2026-03-08T12:00:59Z",
    }
    _check_adopted(row, {"python_security_patch_exemption": exemption}, COOLING)
    for change in (
        {"artifact_tag": "20260228"},
        {"cooldown_complete_utc": "2026-03-08T12:01:00Z"},
        {"cooldown_complete_utc": "2026-03-08T11:59:00Z"},
    ):
        with pytest.raises(AssertionError):
            wrong = {"python_security_patch_exemption": exemption | change}
            _check_adopted(row, wrong, COOLING)


def test_a_newer_release_waits_until_it_is_cooled_and_then_needs_a_reason() -> None:
    tools = {"a/tool": ("tool", "1.9.0", "MIT")}
    link = "[tool 1.10.0](https://github.com/a/tool/releases/tag/v1.10.0)"
    row = {"Release": link, "License": "MIT", "Decision": "Wait. No security fix.", **TIMES}
    reason = {"Decision": "Not adopted: it breaks the template."}
    _check_newer(row, tools, COOLING)
    _check_newer(row | reason, tools, COOLED)
    for change, checked in (
        ({}, COOLED),
        (reason, COOLING),
        ({"License": "CC0-1.0"}, COOLING),
        ({"Release": link.replace("1.10.0", "1.8.0")}, COOLING),
        ({"Release": link.replace("[tool 1.10.0]", "[tool 1.11.0]")}, COOLING),
        ({"Release": link.replace("com/a/", "com/b/")}, COOLING),
        ({"Published (UTC)": "2026-03-02T12:00:00Z"}, COOLING),
    ):
        with pytest.raises(REFUSED):
            _check_newer(row | change, tools, checked)


def test_an_advisory_that_the_pin_fixes_must_go() -> None:
    row = {
        "Advisory": "[GHSA-1](https://example.org/GHSA-1) (`tool`)",
        "Severity": "High",
        "Fixed in": "`1.10.0`",
        "Effect here": "Published 2026-03-01T12:00:00Z. None.",
    }
    pins = {"tool": "1.9.0", "python": "3.13.99"}
    assert _check_advisories([row], pins, COOLED) == {"tool"}
    assert _check_advisories([row | {"Fixed in": "No release"}], pins, COOLED) == {"tool"}
    python = row | {"Advisory": "CVEs in Python `3.13.99`", "Fixed in": "No `3.13` release"}
    assert _check_advisories([python], pins, COOLED) == set()
    for change in (
        {"Fixed in": "`1.9.0`"},
        {"Fixed in": "`1.10`, later"},
        {"Severity": "Hihg"},
        {"Advisory": "CVEs in Python `3.13.98`", "Fixed in": "`3.13.100`"},
        {"Advisory": "CVEs in Python `3.13.99`", "Fixed in": "`3.13.99`"},
        {"Effect here": "Published 2026-03-09T12:00:00Z. None."},
        {"Effect here": "None."},
    ):
        with pytest.raises(REFUSED):
            _check_advisories([row | change], pins, COOLED)


def test_the_status_of_a_pin_matches_the_releases_and_advisories() -> None:
    status = {"a": "Latest release.", "b": "Two open advisories, see below."}
    _check_status(status, {"b"}, {"b"})
    for newer, affected in (
        (set(), {"b"}),
        ({"a", "b"}, {"b"}),
        ({"b"}, set()),
        ({"b"}, {"a", "b"}),
    ):
        with pytest.raises(AssertionError):
            _check_status(status, newer, affected)


def test_every_link_is_checked_on_its_own() -> None:
    good = "[a](https://example.org/a) and `http://127.0.0.1:1`\n"
    neighbour = next((REPO_ROOT / "docs/adrs").glob("ADR-0005-*.md")).name
    _check_links(good + f"[GHSA-1](https://example.org/GHSA-1) [b]({neighbour}#consequences)")
    for bad in (
        "[b](http://example.org/b)",
        "[b](https:///b)",
        "[b](https://localhost/b)",
        "[b](example.org/b)",
        "[b]()",
        "[b](ADR-0011-missing.md)",
        "[b] (https://example.org/b)",
        "https://example.org/b",
        "[GHSA-1](https://example.org/GHSA-2)",
    ):
        with pytest.raises(AssertionError):
            _check_links(good + bad)
