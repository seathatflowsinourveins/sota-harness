"""Contracts between the evidence in ADR-0001 and ADR-0002 and the pins it documents.

The tests work offline. They compare the ADRs with UPSTREAM_MANIFEST.toml, mise.toml, and mise.lock,
and check the form of each date, license, and link. They can't tell whether a linked page supports
its row, or whether a newer release exists. That is left to the review.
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
MANIFEST, MISE, LOCK = (
    tomllib.loads((REPO_ROOT / name).read_text(encoding="utf-8"))
    for name in ("UPSTREAM_MANIFEST.toml", "mise.toml", "mise.lock")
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
NEWER = "Release | License | Published (UTC) | Cooled (UTC) | Decision"
REJECTED_TOOLS = "Rejected | License | Latest release | Decision"
MODELS = "Model | Role | License | Released | Proof / status"
EMBEDDINGS = "Candidate | Created | License | Decision"
REJECTED_ROUTES = "Rejected | License | Decision"
EFFORT = "Effort | Task | Claude Code | Codex"
# The text of the link, the owner and repository, and the tag.
RELEASE_LINK = re.compile(
    r"\[([\w./ -]+)\]\(https://github\.com/([\w.-]+/[\w.-]+)/releases/tag/([\w.-]+)\)", re.ASCII
)
REFUSED = (AssertionError, KeyError, ValueError)


def _tables(text: str) -> dict[str, list[Row]]:
    """Return the visible tables by their header line. No cell here contains an escaped pipe."""
    tables: dict[str, list[Row]] = {}
    for block in re.findall(r"(?:^\|.*\n?)+", HIDDEN_MARKDOWN_RE.sub(" ", text), re.MULTILINE):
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
    return adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]


def _is_osi(spdx: str) -> bool:
    return any(part in OSI_LICENSES for part in spdx.split(" OR "))


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    assert len(dict(pairs)) == len(pairs), f"Listed twice: {pairs}"
    return dict(pairs)


def _evidence(adr: str) -> dict[str, list[Row]]:
    """Return the evidence tables. Every row needs a link, an SPDX license, and past dates."""
    tables, checked = _tables(_extract_evidence_section(adr)), _checked(adr)
    released: dict[str, str] = {}
    for name, rows in tables.items():
        for row in rows:
            # The artifact digests come from the releases that the table of adopted tools links.
            assert name == ARTIFACTS or EVIDENCE_CITATION_RE.search(" ".join(row.values())), row
            if (spdx := row.get("License")) is not None:
                assert canonicalize_license_expression(spdx) == spdx, row
            for day in (row[column] for column in ("Released", "Created") if column in row):
                assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", day, re.ASCII), row
                assert _time(f"{day}T00:00:00Z") <= checked, row
            if "Released" in row and (model := re.match(r"\[`?([\w.:-]+)`?\]\(", row[[*row][0]])):
                assert released.setdefault(model[1], row["Released"]) == row["Released"], row
    return tables


def _is_cooled(row: Row, checked: datetime) -> bool:
    published, cooled = _time(row["Published (UTC)"]), _time(row["Cooled (UTC)"])
    assert cooled - published == COOLDOWN and published <= checked, row
    return cooled <= checked


def _check_adopted(row: Row, layer: dict[str, Any], checked: datetime) -> tuple[str, str, str]:
    """Return the tool, its repository, and its tag. A pin that isn't cooled needs an exemption."""
    link = RELEASE_LINK.fullmatch(row["Upstream"])
    assert link and link[1] == link[2], row
    name, version = link[2].partition("/")[2], row["Version"].strip("`")
    if name == "python-build-standalone":
        name = "python"
    else:
        assert link[3].removeprefix("v") == version, row
    if not _is_cooled(row, checked):
        exemption = layer[f"{name}_security_patch_exemption"]
        assert exemption["version"] == version, row
        assert exemption["published_utc"] == row["Published (UTC)"], row
        assert exemption["cooldown_complete_utc"] == row["Cooled (UTC)"], row
    return name, link[2], link[3]


def _check_newer(row: Row, tools: dict[str, tuple[str, str, str]], checked: datetime) -> None:
    link = RELEASE_LINK.fullmatch(row["Release"])
    assert link, row
    name, version = link[2].partition("/")[2], link[3].removeprefix("v")
    slug, pin, spdx = tools[name]
    assert (link[1], link[2], row["License"]) == (f"{name} {version}", slug, spdx), row
    assert Version(version) > Version(pin), row
    # Once a release is cooled, waiting is no longer a reason to leave it out.
    assert row["Decision"].startswith("Not adopted: " if _is_cooled(row, checked) else "Wait. "), (
        row
    )


def _check_rejected(rows: list[Row], rejected: list[str], checked: datetime) -> None:
    names = [re.match(r"`([\w-]+)` ", row["Rejected"]) for row in rows]
    assert [name and name[1] for name in names] == rejected
    for row in rows:
        assert EVIDENCE_CITATION_RE.search(row["Rejected"]), row
        assert re.match(
            r"Rejected(?: by the owner| on policy \(ADR-\d{4}\))?[:.] \S", row["Decision"]
        ), row
        assert EVIDENCE_CITATION_RE.search(row["Decision"]), row
        if "Latest release" in row:
            version, _, published = row["Latest release"].partition(", ")
            link = RELEASE_LINK.search(row["Rejected"])
            assert link and f"`{link[3].removeprefix('v')}`" == version, row
            assert _time(published) <= checked, row


def _check_l0(adr: str, manifest: dict[str, Any]) -> None:
    layer, tables = manifest["layers"]["L0"], _evidence(adr)
    checked, decision = _checked(adr), _decision(adr)
    [python] = LOCK["tools"]["python"]
    pins = layer["pins"] | {"python": python["version"]}
    adopted = []
    for row in tables[ADOPTED]:
        name, slug, tag = _check_adopted(row, layer, checked)
        adopted.append((name, (slug, row["Version"].strip("`"), row["License"])))
        if name != "mise":
            [entry] = LOCK["tools"][name]
            for platform in MISE_LOCK_PLATFORMS:
                source = f"https://github.com/{slug}/releases/download/{tag}/"
                assert entry[f"platforms.{platform}"]["url"].startswith(source), (name, platform)
        if name == "python":
            assert f"`{tag}` (published `{row['Published (UTC)']}`)" in decision, row
    tools = _unique(adopted)
    assert {name: version for name, (_, version, _) in tools.items()} == pins
    assert sorted(layer["winners"]) == sorted(layer["pins"])
    requests = {name: MISE["tools"][name] for name in pins if name != "mise"}
    assert requests | {"python": python["version"], "mise": pins["mise"]} == pins
    assert requests["python"] == python["specifiers"][0]

    for name, pin in layer["pins"].items():
        # The text names a pin as `uv` (`0.14.0`) once and as `uv` `0.14.0` after that.
        assert f"`{name}` (`{pin}`" in decision, f"Missing {name} {pin} in the decision"
        named = re.findall(rf"`{name}` \(?`([0-9.]+)`", decision)
        named += re.findall(rf"/{name}/(?:blob|releases/tag)/v?([0-9.]+)[/)]", decision)
        assert set(named) == {pin}, f"Another version of {name} in the decision: {named}"
    assert set(re.findall(r"Python `(\d+\.\d+\.\d+)`", decision)) == {python["version"]}

    exceptions = {name: {"spdx": spdx} for name, (*_, spdx) in tools.items() if not _is_osi(spdx)}
    assert exceptions == {n: {"spdx": e["spdx"]} for n, e in layer["license_exceptions"].items()}
    for name, exception in exceptions.items():
        assert f"`{name}` (`{pins[name]}`, `{exception['spdx']}`)" in decision, name

    artifacts = _unique([(row["Tool"].strip("`"), row) for row in tables[ARTIFACTS]])
    assert set(artifacts) == set(requests)
    for name, row in artifacts.items():
        for platform in MISE_LOCK_PLATFORMS:
            locked = LOCK["tools"][name][0][f"platforms.{platform}"]
            assert row[f"`{platform}`"] == f"`{locked['checksum']}`", (name, platform)
            signed = locked.get("provenance") or locked.get("signer", "none").partition(":")[0]
            assert row["Provenance"] == f"`{signed}`", (name, platform)

    # The table is absent when every pin is the latest release.
    for row in tables.get(NEWER, []):
        _check_newer(row, tools, checked)
    _check_rejected(tables[REJECTED_TOOLS], layer["rejected"], checked)


def _check_l1(adr: str, manifest: dict[str, Any]) -> None:
    layer, models = manifest["layers"]["L1"], manifest["frontier_models"]
    tables, decision, rows = _evidence(adr), _decision(adr), []
    for row in tables[MODELS]:
        link = re.fullmatch(r"\[`([\w.:-]+)`\]\(https://\S+\)", row["Model"], re.ASCII)
        assert link, row
        model, role = link[1], row["Role"].strip("`")
        rows.append((role, model))
        assert f"`{model}` (`{role}`" in decision, f"Missing {model} as {role} in the decision"
        if role != "local_embedding_only":
            assert row["License"] == "LicenseRef-Proprietary", row
            continue
        assert _is_osi(row["License"]) and f"(`{role}`, `{row['License']}`)" in decision, row
        adopted = [
            r["License"] for r in tables[EMBEDDINGS] if r["Decision"].startswith("**Adopted")
        ]
        assert adopted == [row["License"]]
        pinned = re.findall(
            r"/manifests/([\w.-]+)\) `sha256:([0-9a-f]{64})`", row["Proof / status"]
        )
        assert _unique(pinned) == models["local_embedding_digests"]
    assert _unique(rows) == {role: models[role] for role in FRONTIER_MODEL_KEYS}
    assert [model for _, model in rows] == [w.removeprefix("ollama:") for w in layer["winners"]]
    _check_rejected(tables[REJECTED_ROUTES], layer["rejected"], _checked(adr))
    [local_chat] = [r for r in tables[REJECTED_ROUTES] if "`local-chat-models`" in r["Rejected"]]
    permitted = str(models["local_chat_models_permitted"]).lower()
    assert f"`local_chat_models_permitted = {permitted}`" in local_chat["Decision"]

    observed = manifest["layers"]["L2"]["observed_mac"]
    for phrase in (
        f'`model_reasoning_effort="{models["openai_reasoning_effort"]}"` by default',
        f'`service_tier="{models["openai_service_tier"]}"`',
        f"`features.fast_mode={str(models['openai_fast_mode']).lower()}`",
        f"`{models['local_embedding_endpoint']}`",
        f"/anthropics/claude-code/releases/tag/v{observed['claude_code']})",
        f"/openai/codex/releases/tag/rust-v{observed['codex_cli']})",
        f"/google-antigravity/antigravity-cli/releases/tag/{observed['agy']})",
    ):
        assert phrase in decision, f"Missing {phrase!r} in the ADR-0002 Decision Outcome"
    for label, cli in (("Claude Code", "claude_code"), ("Codex", "codex_cli"), ("AGY", "agy")):
        assert set(re.findall(rf"{label} `?([0-9][0-9.]*[0-9])", adr)) == {observed[cli]}, label

    routing = manifest["effort_routing"]
    profiles = {effort: name for name, effort in routing["codex_profiles"].items()}
    efforts = _unique([(row["Effort"], row) for row in _tables(decision)[EFFORT]])
    assert len(efforts) == len(routing["tasks"])
    for effort, task in routing["tasks"].items():
        row = efforts[f"`{effort}`" + " (default)" * (effort == routing["default"])]
        assert row["Task"].lower() == task.lower(), row
        assert row["Codex"] == f"`-p {profiles[effort]}`", row
        # `max` is the ad-hoc flag that the last row names. No task is routed to it.
        assert set(re.findall(r"`--effort (\w+)`", row["Claude Code"])) <= {effort, "max"}, row
        named = {agent for agent in routing["claude_agents"] if f"`{agent}`" in row["Claude Code"]}
        assert named == {a for a, level in routing["claude_agents"].items() if level == effort}, row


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
        (r"\| `google_fast` \|", "| `google_executor` |"),
        (r"(\| `google_fast` \| )LicenseRef-Proprietary", r"\1MIT"),
        (r"(`gemini-[\w-]+` \()`google_long_horizon`", r"\1`google_fast`"),
        (r"\*\*OpenAI:\*\* `[\w.-]+`", "**OpenAI:** `gpt-0`"),
        (r"\| LicenseRef-OpenMDW-1\.1 \|", "| OpenMDW-1.1 |"),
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
        (r"\| `-p deep` \|", "| `-p adversarial` |"),
        (r"\| `high` \(default\) \|", "| `high` |"),
        (r"\| Routine hygiene and checks \|", "| Routine checks |"),
        (r"\| `--effort low` \|", "| `--effort medium` |"),
        (r"`sota-architect`, ", ""),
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
        (_check_l1, L1, ("frontier_models",), {"google_fast": "gemini-helium"}),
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
        with pytest.raises(AssertionError):
            _check_adopted(row, wrong, COOLING)


def test_a_newer_release_waits_until_it_is_cooled_and_then_needs_a_reason() -> None:
    tools = {"tool": ("a/tool", "1.9.0", "MIT")}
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
        with pytest.raises(AssertionError):
            _check_newer(row | change, tools, checked)
