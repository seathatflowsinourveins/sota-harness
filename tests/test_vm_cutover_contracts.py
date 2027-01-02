"""Contract tests for the guest versions and the SSH exception of SOTA-Harness-VM (ADR-0010).

They compare UPSTREAM_MANIFEST.toml with the ADR and check the main rules of the exception. They
also check that the headless Orca server is only a decision, with its runbook deferred. A digest of
the whole ADR-0010, the whole ADR-0003, and the two manifest tables refuses every other edit of the
reviewed text.
No test sees the Windows host or the virtual machine, so none of them proves what runs there.
"""

import copy
import hashlib
import re
import tomllib
from datetime import date, datetime, timedelta
from functools import reduce
from operator import getitem
from pathlib import Path
from typing import Any

import pytest
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_TEXT = (REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8")
MANIFEST = tomllib.loads(MANIFEST_TEXT)
L10_L11 = MANIFEST["layers"]["L10_L11"]
ADR = next((REPO_ROOT / "docs/adrs").glob("ADR-0010-*.md")).read_text(encoding="utf-8")
ADR_0003 = next((REPO_ROOT / "docs/adrs").glob("ADR-0003-*.md")).read_text(encoding="utf-8")

# Pinned here as well, so that editing the manifest and the ADR together still fails.
GUEST_KEYS = {
    *("guest_os", "pins", "apt_versions", "ollama_linux_sha256", "containerd_io_upgrade"),
    *("docker_ce_pull_path_embedded_containerd", "runc_upgrade", "moby_sys_user_upgrade"),
}
GUEST_OS = "Ubuntu 26.04 (resolute) amd64"
DOCKER, DOCKER_COMPOSE, CONTAINERD, OLLAMA = "29.10.2", "5.8.1", "2.4.3", "0.40.26"
# The package docker-ce-cli comes from docker/cli and not from moby/moby. The times are the ones of
# its signed tag and of the commit that the tag points to.
DOCKER_CLI_TAGGED = "2026-12-10T19:00:14Z"
DOCKER_CLI_COMMIT = "57d3ebd50e85d419aea23dcbab0d012e0863e930"
DOCKER_CLI_COMMITTED = "2026-12-10T17:21:09Z"
DOCKER_COMPOSE_COMMIT = "60046ef6022f64924562cb01806aaee0353ea5a1"
DOCKER_COMPOSE_RELEASED = "2026-11-27T13:24:04Z"
DOCKER_COMPOSE_COMMITTED = "2026-11-27T13:08:01Z"
DOCKER_COMPOSE_DEB_SHA256 = "c15670304afafe04c69459d8f1be629fbc398607d53fe8db4938af663ebf3210"
BUILDX_CVE = "CVE-2026-93325"
BUILDX_GHSA = "GHSA-gwr2-q96m-6682"
BUILDX_FIXED_VERSION = "0.37.2"
BUILDX_FIX_RELEASED = "2026-09-30T17:55:10Z"
BUILDX_FIX_COMMIT = "2d379c0c3f22da0d2759d132a0ec81ca949098f0"
BUILDX_EXCLUSION = (
    "solely to minimize attack surface, because this host pulls digest-pinned official images "
    "without building them."
)
OLLAMA_ARCHIVE = "ollama-linux-amd64.tar.zst"
OLLAMA_SHA256 = "af4d3fd9162092b20626fcf1c28903d45fffe4b32a58a10343121467122a802d"
CONTAINERD_FIX = "2.4.4"
CONTAINERD_CVES = ["CVE-2026-156993", "CVE-2026-156994", "CVE-2026-53490"]
# These parts come inside the packages above, so they have a version but no pin of their own.
# `docker pull` uses the first one, and the last two CVEs above are about pulling images.
ENGINE_CONTAINERD, PULL_PATH_CVES = "2.4.2", CONTAINERD_CVES[1:]
RUNC, RUNC_FIXES, RUNC_CVES = "1.5.3", {"1.5": "1.5.4", "1.6": "1.6.1"}, ["CVE-2026-151720"]
SYS_USER, SYS_USER_FIX, SYS_USER_CVES = "0.4.0", "0.5.1", ["CVE-2026-135844"]
BROKER_PORTS = [4001, 4002, 7496, 7497, 8796, 8798, 9223]
GUEST_IP, HOST_IP = "192.168.77.2", "192.168.77.1"
INSTALLER_BOOT_LINE = "`systemd.mask=ssh.socket systemd.mask=ssh.service systemd.ssh_auto=no`"
NO_WILDCARD = "never `0.0.0.0:22` or `[::]:22`"
KEY_ONLY_SETTINGS = [
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "AuthenticationMethods publickey",
    "PermitRootLogin no",
    f"AllowUsers sota@{HOST_IP}",
]
FORWARDING_SETTINGS = [
    "AllowTcpForwarding local",
    "AllowStreamLocalForwarding no",
    "AllowAgentForwarding no",
    "X11Forwarding no",
]
ORCA_VERSION = "1.4.323"
ORCA_ARCHIVE_SIZE = "71,799,850"
ORCA_ARCHIVE_SHA256 = "ad32d7b57e9004c9cf1b7be5bdee18b1103ca2bc397a367e4735786ea8a17e9f"
ORCA_REPO = "https://github.com/stablyai/orca"
ORCA_EVIDENCE = [
    f"{ORCA_REPO}/releases/tag/v{ORCA_VERSION}",
    f"{ORCA_REPO}/releases/download/v{ORCA_VERSION}/orca-server-sha256sums.txt",
    f"{ORCA_REPO}/blob/v{ORCA_VERSION}/docs/site/content/docs/remote-servers.mdx",
    f"{ORCA_REPO}/blob/v{ORCA_VERSION}/docs/site/content/docs/ssh.mdx",
]
# The runbook of the headless server is deferred, so neither ADR may name a step of it.
ORCA_RUNBOOK_STEPS = [
    "serve service install",
    "systemctl --user",
    "orca-ide pair",
    "orca-ide account",
    "orca-ide worktree",
    "orca-ide status",
    "serve reset-identity",
    "--allow-public",
]
TUNNEL_TEMPLATE = "configs/gateway/local.sota.banked-gateway-tunnel.plist.template"
# The larger weight applies first: broker ports, then SSH, then the rule that drops the replies.
BROKER_WEIGHTS, SSH_WEIGHT, GATEWAY_WEIGHT = range(300, 307), 250, 200
SSH_CLIENT_PORTS = range(49152, 65536)
ACL_RULES = [
    f"- **Weights `{BROKER_WEIGHTS[0]}` to `{BROKER_WEIGHTS[-1]}`, deny:** the "
    f"`{2 * len(BROKER_PORTS)}` rules for the seven forbidden broker ports, one outbound and one "
    "inbound for each port, both with the same weight. They name no address, so they hold for "
    "every IPv4 and IPv6 address.",
    f"- **Weight `{SSH_WEIGHT}`, allow:** the SSH rule, the only allow rule. It lets the replies "
    "of the virtual machine pass the gateway rule. It is inbound and stateful "
    f"(`-Stateful $True`), for TCP from `{HOST_IP}`, remote ports "
    f"`{SSH_CLIENT_PORTS[0]}-{SSH_CLIENT_PORTS[-1]}`, to `{GUEST_IP}`, local port `22`.",
    f"- **Weight `{GATEWAY_WEIGHT}`, deny:** outbound TCP to the host gateway `{HOST_IP}` on "
    "every port.",
]

# ADR-0010 keeps the agents away from live trading, and its rules refer to each other and to the
# bind exception in ADR-0003. So any edit of the two ADRs, or of the two manifest tables with their
# comments, needs a review of the whole text. Only then change this digest. The failed test prints
# the new one.
REVIEWED_SHA256 = "1515cba3d4817d52ee9a3ee6e06fc67e9d5787b69eb3eb01bb302e481d45cfaa"


def _decision(adr: str) -> str:
    return adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]


def _bullet(adr: str, title: str) -> list[str]:
    """Return the one decision bullet with this bold title, up to the next item of its own list.

    A line without a list marker belongs to the bullet at any indentation, as when it is rendered.
    """
    lines = _decision(adr).splitlines()
    starts = [i for i, line in enumerate(lines) if line.lstrip().startswith(f"- **{title}**")]
    assert len(starts) == 1, f"Expected exactly one decision bullet {title!r}, got {len(starts)}"
    first = lines[starts[0]]
    indent = len(first) - len(first.lstrip())
    bullet = [first.strip()]
    for line in lines[starts[0] + 1 :]:
        marker = re.match(r"( *)(?:[-*+]|\d+\.) ", line)
        if marker and len(marker[1]) <= indent:
            break
        bullet.append(line.strip())
    return bullet


def _assert_has(adr: str, title: str, *sentences: str) -> str:
    text = "\n".join(_bullet(adr, title))
    for sentence in sentences:
        assert sentence in text, f"ADR-0010 {title!r} lacks: {sentence}"
    return text


def _ssh_settings(text: str) -> list[str]:
    """Return every code span with a capitalized keyword and a value, such as `Port 22`.

    The reviewed keywords also count in any other case, so that a second value for them shows up.
    """
    settings = [f"ListenAddress {GUEST_IP}", *KEY_ONLY_SETTINGS, *FORWARDING_SETTINGS]
    reviewed = "|".join(setting.split()[0] for setting in settings)
    return re.findall(rf"`((?:[A-Z][A-Za-z0-9]+|(?i:{reviewed})) [^`]+)`", text)


def _versions(text: str) -> set[str]:
    """Return every three-part version number, but no part of an IP address."""
    return set(re.findall(r"(?<![\d.])\d+\.\d+\.\d+(?!\.?\d)", text))


def _evidence_row(adr: str, repo: str) -> tuple[str, list[str]]:
    """Return the linked release tag and the cells of the one evidence row for this repository."""
    evidence = adr.partition("\n## Primary-Source Evidence\n")[2]
    link = rf"^\| \[[^\]]+\]\(https://github\.com/{re.escape(repo)}/releases/tag/([^)]+)\)"
    rows = [(m[1], line) for line in evidence.splitlines() if (m := re.match(link, line))]
    assert len(rows) == 1, f"ADR-0010 must have exactly one evidence row for {repo}: {rows}"
    tag, line = rows[0]
    return tag, [cell.strip() for cell in line.strip("|").split(" | ")]


def _check_guest_pins(guest: dict[str, Any], adr: str) -> None:
    _assert_has(
        adr,
        "Tuning decisions (2026-12-24):",
        "The versions of Docker Engine, Docker Compose, containerd, and Ollama below are pins.",
        "`UPSTREAM_MANIFEST.toml` under `[layers.L10_L11.sota_harness_vm]`",
    )
    assert guest.keys() == GUEST_KEYS
    assert guest["guest_os"] == GUEST_OS
    assert guest["pins"] == {
        "docker_ce": DOCKER,
        "docker_ce_cli": DOCKER,
        "containerd_io": CONTAINERD,
        "docker_compose_plugin": DOCKER_COMPOSE,
        "ollama_linux": OLLAMA,
    }
    docker_deb = f"5:{DOCKER}-1~ubuntu.26.04~resolute"
    containerd_deb = f"{CONTAINERD}-1~ubuntu.26.04~resolute"
    compose_deb = f"{DOCKER_COMPOSE}-1~ubuntu.26.04~resolute"
    assert guest["apt_versions"] == {
        "docker_ce": docker_deb,
        "docker_ce_cli": docker_deb,
        "containerd_io": containerd_deb,
        "docker_compose_plugin": compose_deb,
    }
    digests = guest["ollama_linux_sha256"]
    assert digests.keys() == {OLLAMA_ARCHIVE}
    assert re.fullmatch(r"[0-9a-f]{64}", digests[OLLAMA_ARCHIVE]), "Not a SHA-256 hex digest"
    assert digests[OLLAMA_ARCHIVE] == OLLAMA_SHA256

    docker_text = _assert_has(
        adr,
        "Docker:",
        f"The pins are Engine `{DOCKER}`, `containerd.io` `{CONTAINERD}`, "
        f"and `docker-compose-plugin` `{DOCKER_COMPOSE}`,",
        f"`{docker_deb}` for `docker-ce` and `docker-ce-cli`, "
        f"`{containerd_deb}` for `containerd.io`, "
        f"and `{compose_deb}` for `docker-compose-plugin`.",
        f"`docker-buildx-plugin` is intentionally excluded {BUILDX_EXCLUSION}",
        f"Its high advisory (`{BUILDX_CVE}`, `{BUILDX_GHSA}`) is fixed in "
        f"`v{BUILDX_FIXED_VERSION}` and is not the reason.",
        "installs the four packages with `--no-install-recommends`.",
        "Reject `docker-buildx-plugin` in the APT plan or `dpkg-query` inventory",
        "reject any Buildx plugin in the Docker CLI inventory",
    )
    assert _versions(docker_text) == {DOCKER, CONTAINERD, DOCKER_COMPOSE, BUILDX_FIXED_VERSION}
    assert set(re.findall(r"[\w.:]+-\d+~ubuntu[\w.~]+", adr)) == {
        docker_deb,
        containerd_deb,
        compose_deb,
    }
    ollama_text = _assert_has(
        adr,
        "Ollama:",
        f"The pin is `{OLLAMA}`, from the release archive `{OLLAMA_ARCHIVE}`.",
        f"It is checked by its SHA-256 `{OLLAMA_SHA256}`",
    )
    assert _versions(ollama_text) == {OLLAMA}
    assert re.findall(r"[0-9a-f]{32,}", ollama_text) == [OLLAMA_SHA256]
    for repo, tag, spdx, version in (
        ("moby/moby", f"docker-v{DOCKER}", "Apache-2.0", DOCKER),
        ("docker/cli", f"v{DOCKER}", "Apache-2.0", DOCKER),
        ("docker/compose", f"v{DOCKER_COMPOSE}", "Apache-2.0", DOCKER_COMPOSE),
        ("containerd/containerd", f"v{CONTAINERD}", "Apache-2.0", CONTAINERD),
        ("ollama/ollama", f"v{OLLAMA}", "MIT", OLLAMA),
    ):
        linked, cells = _evidence_row(adr, repo)
        assert (linked, cells[1:3]) == (tag, [spdx, f"`{version}`"]), f"Evidence row of {repo}"
    cli_sources, _, _, cli_status = _evidence_row(adr, "docker/cli")[1]
    assert f"(https://github.com/docker/cli/commit/{DOCKER_CLI_COMMIT})" in cli_sources
    for fact in (
        "Source of the package `docker-ce-cli`.",
        f"The signed tag `v{DOCKER}` was made at `{DOCKER_CLI_TAGGED}`,",
        f"the commit `{DOCKER_CLI_COMMIT}` of `{DOCKER_CLI_COMMITTED}`.",
        f"The package `{docker_deb}` is the newest `docker-ce-cli` in the index.",
    ):
        assert fact in cli_status, f"Evidence row of docker/cli lacks: {fact}"
    compose_sources, _, _, compose_status = _evidence_row(adr, "docker/compose")[1]
    assert f"(https://github.com/docker/compose/commit/{DOCKER_COMPOSE_COMMIT})" in compose_sources
    buildx_adv = f"https://github.com/docker/buildx/security/advisories/{BUILDX_GHSA}"
    buildx_fix = f"https://github.com/docker/buildx/releases/tag/v{BUILDX_FIXED_VERSION}"
    for source in (buildx_adv, buildx_fix, f"https://osv.dev/vulnerability/{BUILDX_CVE}"):
        assert f"({source})" in compose_sources, f"docker/compose sources lack: {source}"
    for fact in (
        "Source of the package `docker-compose-plugin`.",
        f"Released {DOCKER_COMPOSE_RELEASED}, past the cooldown of 7 days;",
        f"commit `{DOCKER_COMPOSE_COMMIT}` of `{DOCKER_COMPOSE_COMMITTED}`.",
        f"The package `{compose_deb}` (index SHA-256 `{DOCKER_COMPOSE_DEB_SHA256}`)",
        f"is intentionally excluded via `--no-install-recommends` {BUILDX_EXCLUSION}",
        f"`{BUILDX_GHSA}` (`{BUILDX_CVE}`, high) is fixed in `v{BUILDX_FIXED_VERSION}`, "
        f"published `{BUILDX_FIX_RELEASED}` from commit `{BUILDX_FIX_COMMIT}`.",
    ):
        assert fact in compose_status, f"Evidence row of docker/compose lacks: {fact}"
    checksums = f"(https://github.com/ollama/ollama/releases/download/v{OLLAMA}/sha256sum.txt)"
    assert checksums in _evidence_row(adr, "ollama/ollama")[1][0], "Checksums of another release"


def _check_containerd_upgrade(
    guest: dict[str, Any], adr: str, evidence_updated_at: str = MANIFEST["evidence_updated_at"]
) -> None:
    upgrade = guest["containerd_io_upgrade"]
    dates = ["published_utc", "cooldown_complete_utc", "apt_checked_utc"]
    assert upgrade.keys() == {"minimum", "cves_fixed", "security_patch_exemption", *dates}
    # The fix does not wait for the cooldown, so the dates below are a record and not a gate.
    assert upgrade["security_patch_exemption"] is True
    assert upgrade["minimum"] == CONTAINERD_FIX
    # Once the pin has the fix, this check is out of date. `_check_embedded_parts` then still holds
    # for Docker Engine, but its values for runc and moby/sys/user must come from the new package.
    assert Version(guest["pins"]["containerd_io"]) < Version(upgrade["minimum"])
    assert upgrade["cves_fixed"] == CONTAINERD_CVES
    for key in dates:
        assert re.fullmatch(r"[0-9-]{10}T[0-9:]{8}Z", upgrade[key]), f"{key} is not in UTC"
    # Not `fromisoformat`: since Python 3.14, it reads 24:00:00 as the start of the next day.
    published, cooldown_end, checked = (
        datetime.strptime(upgrade[key], "%Y-%m-%dT%H:%M:%SZ") for key in dates
    )
    assert cooldown_end == published + timedelta(days=MANIFEST["lockfile_cooldown_days"])
    assert published < checked
    # Compared as dates, because as text the malformed `2026-12-5` sorts after `2026-12-25`.
    # `fromisoformat` also takes forms such as `20261225`, but the manifest uses only one.
    updated = date.fromisoformat(evidence_updated_at)
    assert evidence_updated_at == updated.isoformat(), "Not in the form YYYY-MM-DD"
    assert updated >= checked.date(), "Older than the apt check"

    text = _assert_has(
        adr,
        "containerd upgrade:",
        f"The pin is still `{CONTAINERD}`,",
        f"the cooldown of 7 days for `{CONTAINERD_FIX}` ends on {cooldown_end:%Y-%m-%d} "
        f"at {cooldown_end:%H:%M:%S} UTC",
        f"raises the pin to `{CONTAINERD_FIX}` or newer as soon as the index has it",
        "`security_patch_exemption = true` in `UPSTREAM_MANIFEST.toml` exempts it from the "
        "cooldown, as an exemption did for Grafana `13.4.1` until its cooldown ended",
        "`SOTA-Harness-VM` creation does not block waiting for Docker to publish "
        f"`{CONTAINERD_FIX}`.",
        "The owner checks the index again right before the installation.",
        f"Otherwise, the owner installs the pinned `{guest['apt_versions']['containerd_io']}`.",
        "upgrades `containerd.io` in place with `apt-mark unhold`, `apt-get install`, and "
        "`apt-mark hold`.",
    )
    date_hold = "If the cooldown is still running at that time, the installation waits for its end."
    assert date_hold not in text, "The upgrade waits for the end of the cooldown again"
    listed = re.search(
        rf"three known vulnerabilities that `{CONTAINERD_FIX}` fixes: ([^.]+)\.", text
    )
    assert listed is not None, "The list of fixed vulnerabilities has another form"
    assert re.findall(r"CVE-[0-9-]+", listed[1]) == upgrade["cves_fixed"]
    status = _evidence_row(adr, "containerd/containerd")[1][3]
    assert status.startswith(f"Checked {checked:%Y-%m-%d} at {checked:%H:%M:%S} UTC.")
    assert f"`{CONTAINERD_FIX}`, released {upgrade['published_utc']}, was not in it." in status
    _assert_has(
        adr,
        "Runtime CVE closure:",
        "version comparison for each of the five CVEs",
        "An empty scan cannot close a CVE.",
        f"`containerd >= {upgrade['minimum']}` on 2.4.x",
    )


def _check_embedded_parts(guest: dict[str, Any], adr: str) -> None:
    """Check the parts inside the pinned packages that each need a fix of their own."""
    # `get` makes a lost key fail the comparison. Comparing whole tables also refuses an extra key,
    # such as one `minimum` of 1.5.4 for every branch of runc, which would let 1.6.0 pass.
    assert guest.get("docker_ce_pull_path_embedded_containerd") == ENGINE_CONTAINERD
    assert guest.get("runc_upgrade") == {
        "bundled_in_pin": RUNC,
        "minimum_by_branch": RUNC_FIXES,
        "cves_fixed": RUNC_CVES,
    }
    assert guest.get("moby_sys_user_upgrade") == {
        "bundled_in_pin": SYS_USER,
        "minimum": SYS_USER_FIX,
        "cves_fixed": SYS_USER_CVES,
    }

    upgrade_text = _assert_has(
        adr,
        "containerd upgrade:",
        f"copy of containerd's library, which is `v{ENGINE_CONTAINERD}` in Engine `{DOCKER}`",
        "two of the three therefore stay open for `docker pull` after the upgrade",
        f"`{PULL_PATH_CVES[0]}` needs an Engine release with the library at `{CONTAINERD_FIX}` or "
        f"newer. `{PULL_PATH_CVES[1]}` needs more than that,",
        "It stays open until an Engine release says that it fixes it.",
    )
    closure_text = _assert_has(
        adr,
        "Runtime CVE closure:",
        "verify the Engine's embedded library separately",
        f"`{PULL_PATH_CVES[1]}` also requires destination-policy enforcement on the pull path",
        f"`runc >= {RUNC_FIXES['1.5']}` on 1.5.x or `runc >= {RUNC_FIXES['1.6']}` on 1.6.x. "
        "Check any other branch against its own fixes.",
        f"`1.6.0` fails `{RUNC_CVES[0]}`",
        f"`moby/sys/user >= v{SYS_USER_FIX}` for `{SYS_USER_CVES[0]}`",
        f"The pinned package ships runc `{RUNC}` with `v{SYS_USER}`.",
        "Do not install a conflicting standalone runc package.",
    )
    # The ADR counts five CVEs. The manifest must list each of them once, and no other.
    listed = [
        *guest["containerd_io_upgrade"]["cves_fixed"],
        *guest["runc_upgrade"]["cves_fixed"],
        *guest["moby_sys_user_upgrade"]["cves_fixed"],
    ]
    assert len(listed) == 5
    assert set(re.findall(r"CVE-[0-9-]+", upgrade_text + closure_text)) == set(listed)

    engine_sources, *_, engine_status = _evidence_row(adr, "moby/moby")[1]
    containerd_sources, *_, containerd_status = _evidence_row(adr, "containerd/containerd")[1]
    runc_sources, *runc_cells, runc_status = _evidence_row(adr, "opencontainers/runc")[1]
    assert runc_cells == ["Apache-2.0", ", ".join(f"`{fix}`" for fix in RUNC_FIXES.values())]
    runc_url = "https://github.com/opencontainers/runc"
    for cell, text in (
        (engine_sources, f"[`go.mod`](https://github.com/moby/moby/blob/docker-v{DOCKER}/go.mod)"),
        (
            engine_status,
            f"its `go.mod` has containerd's library at `v{ENGINE_CONTAINERD}`, which the three "
            "advisories in the `containerd` row below cover.",
        ),
        *((containerd_sources, f"[{cve}](https://") for cve in CONTAINERD_CVES + RUNC_CVES),
        (
            containerd_status,
            "The first of the three advisories is about restoring checkpoint images, the other two "
            "about pulling untrusted images.",
        ),
        (
            containerd_status,
            '"Go library callers do not enforce the destination policy by default", which is the '
            f"fix for `{PULL_PATH_CVES[1]}`.",
        ),
        (
            containerd_status,
            f"The package also brings `runc` `v{RUNC}`, which `{RUNC_CVES[0]}` (high) covers.",
        ),
        (runc_sources, f"[{RUNC_CVES[0]}]({runc_url}/security/advisories/"),
        # The text of each of these links must name the same version or CVE as its address.
        *((runc_sources, f"{fix}]({runc_url}/releases/tag/v{fix})") for fix in RUNC_FIXES.values()),
        *(
            (runc_sources, f"[{branch} dependency]({runc_url}/blob/v{fix}/go.mod)")
            for branch, fix in RUNC_FIXES.items()
        ),
        (runc_sources, f"[{SYS_USER_CVES[0]}](https://ubuntu.com/security/{SYS_USER_CVES[0]})"),
        (runc_status, "Both versions are minimums in `UPSTREAM_MANIFEST.toml`, not pins."),
        (
            runc_status,
            f"Both runc releases shipped on 2026-12-18 with `moby/sys/user v{SYS_USER_FIX}`.",
        ),
    ):
        assert text in cell, f"The evidence in ADR-0010 lacks: {text}"


def _check_ssh_exception(adr: str) -> None:
    _assert_has(
        adr,
        "SSH exception (`SOTA-Internal`):",
        "not in force until the conditions below are met",
        f"its SSH server on `{GUEST_IP}:22`, the address of the virtual machine on",
        "It accepts keys only.",
        f"The exception covers no other address, port, or service, and {NO_WILDCARD}.",
    )
    # The Orca port on Windows is an old finding of a preflight and not a listener of the guest.
    endpoints = re.findall(
        r"(?<![\d.])(192\.168\.77\.\d+|0\.0\.0\.0|\[::\]|\*):(\d+)",
        adr.partition("\n## Primary-Source Evidence\n")[0].replace(NO_WILDCARD, ""),
    )
    assert set(endpoints) == {(GUEST_IP, "22"), ("0.0.0.0", "6770")}  # noqa: S104
    # The approval and the decision must name the same address and port everywhere.
    assert set(re.findall(r"192\.168\.77\.\d+:\d+", adr)) == {f"{GUEST_IP}:22"}
    owner = [line for line in adr.splitlines() if line.startswith("| Owner directive on the SSH")]
    assert len(owner) == 1
    assert f"approves the narrow, key-only listener on `{GUEST_IP}:22`" in owner[0]
    settings = _ssh_settings(_assert_has(adr, "SSH exception (`SOTA-Internal`):"))
    assert settings == [f"ListenAddress {GUEST_IP}", *KEY_ONLY_SETTINGS, *FORWARDING_SETTINGS]
    _assert_has(
        adr,
        "Listener:",
        f"clears `ListenStream=` and then sets it to `{GUEST_IP}:22`",
        f"`ss -ltnp` must show port `22` on `{GUEST_IP}` only",
    )

    _assert_has(
        adr,
        "When it applies:",
        "Not during the freeze.",
        "waits for the freeze-lift comment on `seathatflowsinourveins/noesis#622` "
        "and for an `L11` maintenance window that the owner approves",
        f"The `{2 * len(BROKER_PORTS) + 1}` deny rules and the three block rules under "
        '"Broker-port blocks" below must be in place and checked before the virtual machine '
        "first starts.",
        "on 2026-12-25 the owner approved `openssh-server` for the SSH server of this virtual "
        "machine only.",
        "`UPSTREAM_MANIFEST.toml` records `SSH-OpenSSH`, the license of its main parts, under "
        "`[layers.L10_L11]` in `license_notes`. That is a provenance note, not a waiver, and it "
        "covers nothing else. Neither step puts the exception in force.",
        "The SSH server is not installed until all of these are in place: the freeze-lift comment, "
        "the independent out-of-band owner confirmation, the `L11` maintenance window, the "
        f"`{2 * len(BROKER_PORTS) + 1}` ACL deny rules, and the `3` Defender Firewall blocks.",
    )
    for title in ("Installer:", "Mac-to-VM SSH reachability:"):
        _assert_has(adr, title, INSTALLER_BOOT_LINE)

    _assert_has(adr, "Keys only:", "every use of the key needs a person")
    _assert_has(
        adr,
        "Forwarding:",
        "the client never uses `-R`, `-w`, agent forwarding, or X11 forwarding",
        "On the Windows host, it does not use `-L` or `-D` either",
        # Without these, the client still opens every forward that its configuration files set.
        "So every connection to this virtual machine uses `ssh -F none`, which reads no "
        f"configuration file, as in `{TUNNEL_TEMPLATE}`.",
        "Before each connection from the Windows host, the owner runs `ssh -G -F none` with the "
        "same arguments.",
        "The output must have no line that starts with `localforward`, `remoteforward`, or "
        "`dynamicforward`, and it must have the lines `forwardagent no`, `forwardx11 no`, and "
        "`tunnel false`. Otherwise, the owner does not connect.",
    )
    assert (REPO_ROOT / TUNNEL_TEMPLATE).is_file()


def _check_acl_rules(adr: str) -> None:
    """Compare the list of rules exactly, and the text around it by its main sentences."""
    assert [line for line in _bullet(adr, "Order of the ACL rules:")[1:] if line] == ACL_RULES
    ports = [f"`{port}`" for port in BROKER_PORTS]
    _assert_has(adr, "Strict Isolation Today:", f"; forbidden ports {', '.join(ports)})")
    _assert_has(
        adr,
        "Listening ports:",
        f"None of the forbidden broker ports {', '.join(ports[:-1])}, and {ports[-1]} was",
    )
    count = 2 * len(BROKER_PORTS)
    _assert_has(
        adr,
        "Why it opens no broker port:",
        f"The rules for the broker ports come first, and all `{count}` stay.",
        "An outbound allow rule for local port `22` is rejected.",
        f"SSH works only from a source port inside `{SSH_CLIENT_PORTS[0]}-{SSH_CLIENT_PORTS[-1]}`.",
        "the rule is still not made wider",
    )
    _assert_has(
        adr,
        "Broker-port blocks:",
        f"creates `{count + 1}` deny rules: the `{count}` rules for the seven forbidden broker "
        f"ports and the rule for the host gateway `{HOST_IP}`.",
        "Three block rules in Windows Defender Firewall back the deny rules up on the host.",
        "The SSH exception neither changes nor removes any of these rules",
        "The gateway rule covers only the IPv4 address.",
        "`Get-NetAdapterBinding` must return exactly one `ms_tcpip6` binding for "
        "`vEthernet (SOTA-Internal)` with `Enabled=False`",
        "outbound remote port and inbound local port",
        "Never narrow a broader deny",
    )


def _check_defender_blocks(adr: str) -> None:
    rules = _assert_has(
        adr,
        "Effective Defender blocks:",
        "`Get-NetFirewallRule -PolicyStore ActiveStore`",
        "exactly one enabled `Block` rule per name",
        "`PrimaryStatus=OK` and `Profile=Any`",
        "exactly one associated filter of each type",
        "`Program=Any` and `Service=Any`",
        "`Package` and rule `Owner` must both be present and null or empty",
        "Reject every non-empty value",
    )
    assert re.findall(r"`(Block-SOTA-VM-[^`]+)`", rules) == [
        "Block-SOTA-VM-Broker-Ports-In",
        "Block-SOTA-VM-Broker-Ports-Out",
        "Block-SOTA-VM-To-Host-Gateway",
    ]
    _assert_has(
        adr,
        "Effective enforcement:",
        "`EnforcementStatus` must be a nonempty `uint16[]` containing `Enforced` (1)",
        "Only `ProfileInactive` (5) may accompany it, in any order",
        "`[1]` and `[5, 1]` pass",
        "`[5]` alone and any code outside `{1, 5}` fail",
        "`Get-NetConnectionProfile`",
        "`DomainAuthenticated` to `Domain`",
        "`Get-NetFirewallProfile -PolicyStore ActiveStore` must show `Enabled=True`",
        "absent from `DisabledInterfaceAliases`",
    )
    _assert_has(
        adr,
        "Authenticated bypass:",
        "`AllowBypass` (3)",
        "Query `Get-NetFirewallSecurityFilter` directly in `ActiveStore`",
        "`OverrideBlockRules=True`",
        "Reject overlap in either direction, uncertain overlap or incomplete evidence",
    )


def _reviewed_digest(adr_0010: str, adr_0003: str, manifest: str) -> str:
    # Both tables, with the comment between them and every blank line up to the next header.
    body = r"(?:(?!\[).*\n)*"
    guest = r"# The guest system of SOTA-Harness-VM.*\n\[layers\.L10_L11\.sota_harness_vm\]\n"
    found = re.findall(rf"^\[layers\.L10_L11\]\n{body}{guest}{body}", manifest, re.MULTILINE)
    assert len(found) == 1, "The manifest tables or the comment between them have another form"
    # The separator keeps text that moves from one file to the next from giving the same digest.
    return hashlib.sha256("\0".join((adr_0010, adr_0003, found[0])).encode()).hexdigest()


def test_guest_versions_are_pinned_and_match_the_adr() -> None:
    _check_guest_pins(L10_L11["sota_harness_vm"], ADR)


def test_containerd_upgrade_is_tracked() -> None:
    _check_containerd_upgrade(L10_L11["sota_harness_vm"], ADR)


def test_embedded_parts_are_tracked() -> None:
    _check_embedded_parts(L10_L11["sota_harness_vm"], ADR)


def test_defender_blocks_cover_all_processes_on_the_active_interface() -> None:
    _check_defender_blocks(ADR)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("`Program=Any`", "`Program=`"),
        ("`Service=Any`", "`Service=sshd`"),
        ("present and null or empty", "absent or `Any`"),
        ("containing `Enforced` (1)", "containing `ProfileInactive` (5)"),
        ("Only `ProfileInactive` (5)", "Any other status"),
        ("must show `Enabled=True`", "may show `Enabled=False`"),
        ("`AllowBypass` (3)", "`Allow` only"),
        ("`OverrideBlockRules=True`", "`OverrideBlockRules=False`"),
        ("either direction, uncertain overlap", "the inbound direction"),
    ],
)
def test_a_weaker_defender_contract_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_defender_blocks(ADR.replace(old, new))


def test_ssh_exception_is_narrow_and_key_only() -> None:
    _check_ssh_exception(ADR)


def test_headless_orca_server_and_license_exception_contracts() -> None:
    # The license is only recorded. Neither the note nor the owner directive behind it permits
    # anything, so every condition of the SSH exception stays.
    assert "license_exceptions" not in L10_L11
    assert L10_L11["license_notes"] == {
        "openssh_server": {
            "spdx": "SSH-OpenSSH",
            "scope": "sota_harness_vm_guest_ssh_server_only_provenance_only",
        }
    }
    directives = [
        line for line in ADR.splitlines() if line.startswith("| Owner directive of 2026-12-30 ")
    ]
    assert len(directives) == 1
    for phrase in (
        "The license of a repository is recorded for provenance only",
        "The directive widens nothing here and puts no exception in force. It is about choosing "
        "repositories, so the terms of a service still limit its use, as for TradingView above. "
        "Preserves the TradingView scope, the scope of `openssh-server` "
        f"(key-only, on `{GUEST_IP}:22` of `SOTA-Harness-VM`), "
        "the freeze-lift comment, independent out-of-band owner confirmation, the `L11` "
        f"maintenance window, `{2 * len(BROKER_PORTS) + 1}` ACL deny rules, `3` Defender Firewall "
        "blocks, `target_ecosystem_front_door_bots = 0`, and `MAC_BROKER_PORTS=0`.",
    ):
        assert phrase in directives[0], f"Owner directive of 2026-12-30 lacks: {phrase}"
    for name, adr in (("ADR-0010", ADR), ("ADR-0003", ADR_0003)):
        for phrase in (
            "`127.0.0.1:6768`",
            f"`{GUEST_IP}:22`",
            "`target_ecosystem_front_door_bots = 0`",
            "`upstream_stable_per_machine`",
        ):
            assert phrase in adr, f"{name} lacks: {phrase}"
        for step in ORCA_RUNBOOK_STEPS:
            assert step not in adr, f"{name} has a step of the deferred runbook: {step}"

    for phrase in (
        "port `6768`",
        "CGNAT `100.64.0.0/10`",
        "`orca serve --port 6768 --bind <tailscale-ip> --no-pairing --refuse-public`",
    ):
        assert phrase in ADR_0003, f"ADR-0003 lacks: {phrase}"
    option_a = "\n".join(
        _bullet(
            ADR_0003,
            "Loopback-only headless Orca server on Linux (Option A, for `SOTA-Harness-VM`):",
        )
    )
    for phrase in (
        "`stablyai/orca` (`MIT`)",
        "it is not installed or tested yet",
        "has the architectural decision, observed release, and deferred runbook status.",
        "- **Deferred runbook:** Headless `orca-ide serve` is not installed, tested, or authorized "
        "to run yet. Its installation, profile isolation, runtime verification, account "
        "enrollment, and remote pairing runbook is deferred to a separate, independently reviewed "
        "amendment of `ADR-0010` written and tested against the live `SOTA-Harness-VM`, "
        "which has existed since 2026-12-26.",
        "- **Option B, a listener on a Tailscale or other non-loopback address of the virtual "
        "machine:** Rejected,",
        "- **Option C, the virtual machine as a plain SSH target of the Mac's Orca:** Rejected,",
    ):
        assert phrase in option_a, f"ADR-0003 Option A lacks: {phrase}"

    bullets = {
        "Architectural direction (Option A):": (
            "as the target `L2` runtime for `SOTA-Harness-VM`, not installed or tested yet.",
            "`stablyai/orca` (`MIT`, `upstream_stable_per_machine` per",
            "it is not among the pins in `[layers.L10_L11.sota_harness_vm]`",
            "`orca-server-linux-x64.tar.gz`",
            f"for `v{ORCA_VERSION}`: `{ORCA_ARCHIVE_SIZE}` bytes and SHA-256 "
            f"`{ORCA_ARCHIVE_SHA256}`",
            "the release actually installed must be verified against its own checksums.",
        ),
        "Loopback and zero-bots boundary:": (
            "zero new Hyper-V ACL allow rules or firewall exceptions",
            "zero Tailscale on `SOTA-Harness-VM` and no change to the SSH exception",
            "`target_ecosystem_front_door_bots = 0`",
            "Options B and C rejected per",
        ),
        "Not authorized to install, start, enroll, or pair under this ADR (runbook deferred):": (
            "Zero installation, systemd unit activation, runtime startup, account enrollment, or "
            "remote Mac↔VM pairing is authorized by this ADR.",
            "Before installing or running `orca-ide serve` on `SOTA-Harness-VM`, a separate, "
            "independently reviewed amendment of this ADR must define and verify the complete "
            "operational runbook against the live VM",
        ),
    }
    # Any other item here would be a step of the runbook.
    items = _bullet(ADR, "Headless Orca runtime (`orca-ide serve`, loopback-only):")[1:]
    assert [re.findall(r"^- \*\*(.+?)\*\*", item) for item in items] == [[key] for key in bullets]
    for title, sentences in bullets.items():
        _assert_has(ADR, title, *sentences)

    tag, cells = _evidence_row(ADR, "stablyai/orca")
    assert (tag, cells[1:3]) == (f"v{ORCA_VERSION}", ["MIT", f"`{ORCA_VERSION}`"])
    # Keep the four distribution sources separate from the listener implementation evidence.
    assert re.findall(r"\]\(([^)]+)\)", cells[0]) == ORCA_EVIDENCE
    assert "/src/" not in " ".join(cells)
    for fact in (
        "Released 2026-12-25T17:04:15Z.",
        f"`{ORCA_ARCHIVE_SIZE}` bytes",
        f"GitHub reports SHA-256 `{ORCA_ARCHIVE_SHA256}`",
        "must match both `orca-server-sha256sums.txt` and GitHub",
        "Not installed or run yet.",
        "Rejected: Option B, a non-loopback or Tailscale listener on the virtual machine, and "
        "Option C, a plain SSH target of the Mac's Orca,",
        "The operational runbook is deferred.",
    ):
        assert fact in cells[3], f"Evidence row of stablyai/orca lacks: {fact}"
    assert "orca" not in " ".join(L10_L11["sota_harness_vm"]["pins"])
    assert MANIFEST["layers"]["L2"]["classification"] == "upstream_stable_per_machine"
    assert MANIFEST["layers"]["L2"]["target_ecosystem_front_door_bots"] == 0


def test_orca_listener_scope_agrees_across_both_decisions_and_consequences() -> None:
    for text in (
        "\n".join(_bullet(ADR_0003, "No new exception:")),
        "\n".join(_bullet(ADR, "Loopback and zero-bots boundary:")),
        ADR.partition("\n## Consequences\n")[2].partition("\n## ")[0],
    ):
        assert "one RPC listener at `127.0.0.1:6768`" in text
        assert "only attributed loopback listeners" in text
        assert "agent-hook" in text and "relays" in text and "detached terminal daemon" in text
        assert "zero non-loopback listeners and zero forbidden ports" in text
    _assert_has(
        ADR,
        "Listener inventory:",
        f"`v{ORCA_VERSION}`",
        "random `127.0.0.1` port at startup",
        "`bot-tool-relay.ts`",
        "`daemon-tool-relay-front.ts`",
        "on first use",
        "both address families",
        "detached terminal daemon",
        "Reject wildcard, non-loopback, unattributed and forbidden-port listeners",
        "Any test-owned residue fails",
    )


def test_analytics_candidate_is_isolated_and_sized_per_connection() -> None:
    _assert_has(
        ADR,
        "Database qualification:",
        "[ADR-0009](ADR-0009-L9-observability-and-strict-docs.md)",
        f"`postgres:{L10_L11['pins']['postgres']}-alpine3.24`",
        "`postgres:18.7-trixie`",
        "`grafana_ro` must have neither DuckDB execution nor privileged file access",
    )
    _assert_has(
        ADR,
        "Container budget:",
        "`pg_duckdb 1.2.3`",
        "`duckdb.memory_limit` defaults to `4096 MB` per PostgreSQL connection",
        "Only `0` selects 80% of RAM",
        "positive `duckdb.memory_limit`",
        "`duckdb.threads` and `duckdb.async_threads`",
        "`duckdb.max_workers_per_postgres_scan`",
        "concurrent connections",
    )


@pytest.mark.parametrize(
    ("link", "reason"),
    [
        ("[PostgreSQL 19.0]", "no 19.x bug-fix release"),
        ("`pgduckdb/pgduckdb:18-v1.2.3`", "`postgres:18-bookworm`"),
        ("[Marimo 0.26.1]", "Python scripts"),
    ],
)
def test_visualization_alternatives_are_explicitly_rejected(link: str, reason: str) -> None:
    evidence = ADR.partition("\n## Primary-Source Evidence\n")[2]
    rows = [line for line in evidence.splitlines() if line.startswith(f"| {link}")]
    assert len(rows) == 1, f"Expected a single decision for {link}"
    assert "Not chosen" in rows[0] and reason in rows[0]


def test_notebook_qualification_blocks_known_incorrect_results() -> None:
    _assert_has(
        ADR,
        "Notebook qualification:",
        "`perspective-python[jupyter]==5.13.1`",
        "`jupyterlab==4.7.0`",
        "`jupyter-server>=2.21.3,<3`",
        "wheel already bundles `@perspective-dev/jupyterlab`",
        "no separate npm install",
        "`jupyter labextension list`",
    )
    _assert_has(
        ADR,
        "Known failures in 5.13.1:",
        "https://github.com/perspective-dev/perspective/issues/3333",
        "`4.0` instead of `4.5`",
        "JSONL",
        "`JSON.parse`",
        "`(1.5, 2.5, 3.5)`",
        "`(2.5, 4.5, 6.5)`",
        "a fixed release that passes the regressions or an approved exclusion",
    )
    tag, cells = _evidence_row(ADR, "jupyter-server/jupyter_server")
    assert tag == "v2.21.3" and "GHSA-p6gg-pvcp-hw66" in cells[0]


def test_ssh_exception_keeps_every_broker_port_rule() -> None:
    assert L10_L11["forbidden_ports"] == BROKER_PORTS
    assert MANIFEST["mac_broker_ports"] == 0
    assert len(BROKER_WEIGHTS) == len(BROKER_PORTS)
    assert min(BROKER_WEIGHTS) > SSH_WEIGHT > GATEWAY_WEIGHT
    # Weights do not matter for a connection that the SSH rule has let in, so its ports count too.
    assert not set(BROKER_PORTS) & set(SSH_CLIENT_PORTS)
    _check_acl_rules(ADR)


KEPT_SENTENCES = (
    (ADR, 'Their weights are under "Order of the ACL rules" above.'),
    (ADR, "are therefore:"),
    (ADR, "No static NAT mapping, port proxy, or Tailscale route may"),
    (ADR, "Its private key is never stored"),
    (ADR, "the owner sets `install-server: false`"),
    (ADR, "never with a broker port. The console"),
    (ADR, "The storage driver `overlay2` is rejected"),
    (ADR, "The owner installs exactly these versions."),
    (ADR, "Never probe a broker port from the"),
    (ADR, "So the address `192.168.77.1` of the"),
    (ADR, "Ubuntu published this package in"),
    (ADR, "So a comment, review, or message under that shared account does not prove human"),
    (ADR, "That needs the owner's direct confirmation out-of-band, through an independent"),
    (ADR, "It covers only that work, and only until the owner withdraws it"),
    (ADR, "So before you start any of it, read `AGENTS.md` on the current `main` with `gh api "),
    (ADR, "Read this ADR with the same command and its own path, `docs/adrs/ADR-0010-"),
    (ADR, "For any other work, the list below must still name it, the owner's freeze-lift comment"),
    (ADR, "must still be visible and unedited, and no newer comment there may withdraw it."),
    (ADR, "If a command fails or you can't check this, don't start."),
    (
        ADR,
        "For GitHub work in `noesis`, merges included, rule 6 of `AGENTS.md` must still allow it.",
    ),
    (ADR, "the squash-merging of pull requests in `noesis` by agents, once every deterministic CI"),
    (ADR, "an opposite-family, cold-start blind review of the exact 40-character head SHA has"),
    (ADR, "reported `P0=0 P1=0` within two fix rounds, and the required status `cold-review` is"),
    (ADR, "is `success`, and never with `--admin`, `--no-verify`, or a force-push."),
    (ADR, '`src/tier0_sota/risk.py` byte-immutable, `LIVE_EXECUTION_ENABLED="false"`,'),
    (ADR, "zero live broker ports, and `Noesis-SOTA` and `.wslconfig` untouched."),
    (ADR, "Any other `L11` work needs its own out-of-band confirmation by the owner."),
    (
        ADR,
        "A change on the trading host still needs the owner's direct confirmation, even if a merge",
    ),
    (ADR, "Pull requests there still land in their reviewed order, starting with the live-"),
    (ADR, "and agents never bulk-drain them or close an open draft (item 1)."),
    (ADR, "So it needs a new direct confirmation from the owner that names it."),
    (
        ADR,
        'only as long as "What the owner has confirmed" above names their retirement, and step 2',
    ),
    (ADR, "If rule 6 of `AGENTS.md` still allows it, submit any `sota-harness`-side dependency"),
    (ADR_0003, "topology, but only under the conditions that ADR-0010 sets."),
    (MANIFEST_TEXT, "had no containerd.io at or above `minimum`"),
    (MANIFEST_TEXT, "CVE-2026-156994 and CVE-2026-53490 stay open"),
    (MANIFEST_TEXT, "CVE-2026-53490 also needs destination-policy"),
    (MANIFEST_TEXT, "A newer containerd_io proves neither fix"),
    (MANIFEST_TEXT, "# runc 1.6.0 fails although"),
    (MANIFEST_TEXT, "# Do not install a separate runc"),
    (MANIFEST_TEXT, "SSH-OpenSSH"),
)


def test_reviewed_text_is_unchanged() -> None:
    for text, sentence in KEPT_SENTENCES:
        assert text.count(sentence) == 1, sentence
    digest = _reviewed_digest(ADR, ADR_0003, MANIFEST_TEXT)
    assert digest == REVIEWED_SHA256, "Review the whole text again first"


def test_reviewed_digest_covers_both_adrs_and_manifest_comments() -> None:
    digest = _reviewed_digest(ADR, ADR_0003, MANIFEST_TEXT)
    assert _reviewed_digest("", ADR_0003, MANIFEST_TEXT) != digest
    assert _reviewed_digest(ADR, "", MANIFEST_TEXT) != digest
    edited = MANIFEST_TEXT.replace("\n[banned_packages]", "\n# New comment\n[banned_packages]")
    assert _reviewed_digest(ADR, ADR_0003, edited) != digest


@pytest.mark.parametrize(
    ("table", "key", "value"),
    [
        ("pins", "docker_ce", "29.10.1"),
        ("pins", "containerd_io", "2.4.4"),
        ("pins", "ollama_linux", "latest"),
        ("apt_versions", "docker_ce", "5:29.10.2-1~ubuntu.24.04~noble"),
        ("apt_versions", "containerd_io", "2.4.3-2~ubuntu.26.04~resolute"),
        ("pins", "docker_ce_cli", "29.10.1"),
        ("apt_versions", "docker_ce_cli", "5:29.10.1-1~ubuntu.26.04~resolute"),
        ("pins", "docker_compose_plugin", "5.8.0"),
        ("apt_versions", "docker_compose_plugin", "5.8.0-1~ubuntu.26.04~resolute"),
        ("ollama_linux_sha256", OLLAMA_ARCHIVE, OLLAMA_SHA256.upper()),
        ("ollama_linux_sha256", OLLAMA_ARCHIVE, OLLAMA_SHA256[:-1]),
        ("ollama_linux_sha256", OLLAMA_ARCHIVE, OLLAMA_SHA256[::-1]),
        ("ollama_linux_sha256", "ollama-linux-arm64.tar.zst", OLLAMA_SHA256),
    ],
)
def test_a_changed_guest_pin_is_refused(table: str, key: str, value: str) -> None:
    guest = copy.deepcopy(L10_L11["sota_harness_vm"])
    guest[table][key] = value
    with pytest.raises(AssertionError):
        _check_guest_pins(guest, ADR)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("minimum", "2.4.3"),
        ("minimum", "2.4.5"),
        ("published_utc", "2026-12-21T21:31:15Z"),
        ("cooldown_complete_utc", "2026-12-28T21:31:15Z"),
        ("apt_checked_utc", "2026-12-24T01:37:59Z"),
        ("apt_checked_utc", "2026-12-25T01:37:59Z"),
        ("apt_checked_utc", "2026-12-25T01:37:59+05:00"),
        ("security_patch_exemption", False),
        ("cves_fixed", CONTAINERD_CVES[:2]),
    ],
)
def test_a_changed_containerd_upgrade_note_is_refused(key: str, value: object) -> None:
    guest = copy.deepcopy(L10_L11["sota_harness_vm"])
    guest["containerd_io_upgrade"][key] = value
    with pytest.raises(AssertionError):
        _check_containerd_upgrade(guest, ADR)


def test_a_containerd_time_at_hour_24_is_refused() -> None:
    guest = copy.deepcopy(L10_L11["sota_harness_vm"])
    guest["containerd_io_upgrade"]["apt_checked_utc"] = "2026-12-25T24:00:00Z"
    # The ADR names the same moment, so nothing but the hour is wrong.
    adr = ADR.replace("Checked 2026-12-26 at 02:05:00 UTC.", "Checked 2026-12-26 at 00:00:00 UTC.")
    with pytest.raises(ValueError, match="T24:00:00Z"):
        _check_containerd_upgrade(guest, adr)


def _guest_and_table(path: tuple[str, ...]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return a copy of the guest table, and the table in it that holds the last key of the path."""
    guest = copy.deepcopy(L10_L11["sota_harness_vm"])
    return guest, reduce(getitem, path[:-1], guest)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("docker_ce_pull_path_embedded_containerd",), "2.4.4"),
        (("docker_ce_pull_path_embedded_containerd",), "v2.4.2"),
        (("runc_upgrade", "bundled_in_pin"), "1.5.4"),
        (("runc_upgrade", "minimum_by_branch", "1.5"), "1.5.3"),
        (("runc_upgrade", "minimum_by_branch", "1.6"), "1.6.0"),
        (("runc_upgrade", "minimum_by_branch", "1.7"), "1.7.0"),
        # 1.6.0 is newer than this minimum, but does not have the fix.
        (("runc_upgrade", "minimum"), "1.5.4"),
        (("runc_upgrade", "cves_fixed"), []),
        (("runc_upgrade", "cves_fixed"), SYS_USER_CVES),
        (("moby_sys_user_upgrade", "bundled_in_pin"), "0.5.1"),
        (("moby_sys_user_upgrade", "minimum"), "0.5.0"),
        (("moby_sys_user_upgrade", "cves_fixed"), []),
        (("moby_sys_user_upgrade", "cves_fixed"), RUNC_CVES),
        # The ADR names five CVEs, so none may be missing from the three lists or be there twice.
        (("containerd_io_upgrade", "cves_fixed"), CONTAINERD_CVES[:2]),
        (("containerd_io_upgrade", "cves_fixed"), [*CONTAINERD_CVES, CONTAINERD_CVES[0]]),
    ],
)
def test_a_changed_entry_of_an_embedded_part_is_refused(
    path: tuple[str, ...], value: object
) -> None:
    guest, table = _guest_and_table(path)
    table[path[-1]] = value
    with pytest.raises(AssertionError):
        _check_embedded_parts(guest, ADR)


@pytest.mark.parametrize("new_name", [None, "other_name"])
@pytest.mark.parametrize(
    "path",
    [
        ("docker_ce_pull_path_embedded_containerd",),
        ("runc_upgrade",),
        ("runc_upgrade", "bundled_in_pin"),
        ("runc_upgrade", "minimum_by_branch"),
        ("runc_upgrade", "minimum_by_branch", "1.5"),
        ("runc_upgrade", "minimum_by_branch", "1.6"),
        ("runc_upgrade", "cves_fixed"),
        ("moby_sys_user_upgrade",),
        ("moby_sys_user_upgrade", "bundled_in_pin"),
        ("moby_sys_user_upgrade", "minimum"),
        ("moby_sys_user_upgrade", "cves_fixed"),
    ],
)
def test_a_lost_or_renamed_entry_of_an_embedded_part_is_refused(
    path: tuple[str, ...], new_name: str | None
) -> None:
    guest, table = _guest_and_table(path)
    value = table.pop(path[-1])
    if new_name:
        table[new_name] = value
    with pytest.raises(AssertionError):
        _check_embedded_parts(guest, ADR)
    if table is guest:
        with pytest.raises(AssertionError):
            _check_guest_pins(guest, ADR)


@pytest.mark.parametrize(
    ("value", "error", "message"),
    [
        ("2026-12-5", ValueError, "Invalid isoformat string"),
        ("2026-12-32", ValueError, "day"),
        ("20261225", AssertionError, "Not in the form YYYY-MM-DD"),
        ("2026-12-24", AssertionError, "Older than the apt check"),
    ],
)
def test_a_malformed_or_old_evidence_date_is_refused(
    value: str, error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message):
        _check_containerd_upgrade(L10_L11["sota_harness_vm"], ADR, value)


OLD_ENGINE = "        Install Engine `29.10.1`.\n"
OLD_ROW = "| [moby/moby](https://github.com/moby/moby/releases/tag/docker-v29.10.1) | - | - | - |\n"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("The pins are Engine `29.10.2`", "The pins are Engine `29.10.1`"),
        ("for `docker-ce` and `docker-ce-cli`", "for `docker-ce`"),
        # Without a list marker, Markdown joins the new line to the bullet above it.
        ("        - **containerd upgrade:**", f"{OLD_ENGINE}        - **containerd upgrade:**"),
        ("The pins are Engine", "The candidate is Engine `29.10.1`. The pins are Engine"),
        ("The package `2.4.3-1~ubuntu.26.04~", "The package `2.4.2-1~ubuntu.26.04~"),
        ("The pin is still `2.4.3`", "The pin is still `2.4.2`"),
        ("`v2.4.2` in Engine `29.10.2`", "`v2.4.2` in Engine `29.10.1`"),
        ("with the library at `2.4.4` or newer", "with the library at `2.4.3` or newer"),
        ("download/v0.40.26/sha256sum.txt", "download/v0.40.22/sha256sum.txt"),
        ("and Ollama below are pins.", "and Ollama below are candidates."),
        ("22a802d` and not installed", f"22a802d` or `{'a' * 64}` and not installed"),
        ("| [moby/moby](", f"{OLD_ROW}| [moby/moby]("),
        ("| MIT | `0.40.26` |", "| MIT | `0.40.22` |"),
        # The client has its own repository, so the evidence of moby/moby does not cover it.
        (
            "| [docker/cli](https://github.com/docker/cli/",
            "| [docker/cli](https://github.com/moby/",
        ),
        ("docker/cli/releases/tag/v29.10.2", "docker/cli/releases/tag/v29.10.1"),
        ("/commit/57d3ebd50e85", "/commit/c48360f51c53"),
        ("the commit `57d3ebd50e85", "the commit `c48360f51c53"),
        ("of `2026-12-10T17:21:09Z`", "of `2026-12-20T17:21:09Z`"),
        ("made at `2026-12-10T19:00:14Z`", "made at `2026-12-20T19:00:14Z`"),
        ("is the newest `docker-ce-cli`", "is not the newest `docker-ce-cli`"),
        ("(`CVE-2026-93325`, `GHSA-gwr2-q96m-6682`)", "(`CVE-2026-00000`, `GHSA-gwr2-q96m-6682`)"),
        ("`GHSA-gwr2-q96m-6682` (`CVE-2026-93325`,", "`GHSA-gwr2-q96m-6682` (`CVE-2026-00000`,"),
        ("is fixed in `v0.37.2` and is", "is fixed in `v0.37.1` and is"),
        ("is fixed in `v0.37.2`, published", "has no patched version yet, published"),
        ("docker/buildx/releases/tag/v0.37.2", "docker/buildx/releases/tag/v0.37.1"),
        ("plugin` is intentionally excluded solely to", "plugin` is no longer excluded solely to"),
        ("`--no-install-recommends` solely to", "`--no-install-recommends`, but not only to"),
        (
            f"/commit/{DOCKER_COMPOSE_COMMIT}",
            "/commit/0000000000000000000000000000000000000000",
        ),
        (DOCKER_COMPOSE_DEB_SHA256, "0" * 64),
        ("| Apache-2.0 | `29.10.2` | Checked 2026-12-25. Source", "| — | `29.10.2` | Source"),
        ("`CVE-2026-156994` (medium), and ", ""),
        ("and `CVE-2026-53490` (low)", "and `CVE-2026-53940` (low)"),
        ("does not block waiting for Docker", "blocks waiting for Docker"),
        ("`security_patch_exemption = true`", "`security_patch_exemption = false`"),
        ("`apt-mark unhold`, ", ""),
        (
            " Otherwise, the owner installs the pinned",
            " If the cooldown is still running at that time, the installation waits for its end. "
            "Otherwise, the owner installs the pinned",
        ),
        ("vulnerabilities that `2.4.4` fixes", "vulnerabilities that `2.4.3` fixes"),
        ("two of the three therefore stay open", "none of the three stays open"),
        ("`runc >= 1.6.1`", "`runc >= 1.6.0`"),
        ("`runc >= 1.5.4`", "`runc >= 1.5.3`"),
        ("`moby/sys/user >= v0.5.1`", "`moby/sys/user >= v0.4.0`"),
        ("reject any Buildx plugin", "accept any Buildx plugin"),
        ("An empty scan cannot close a CVE.", "An empty scan closes a CVE."),
        ("also requires destination-policy enforcement", "does not require destination policy"),
        ("released 2026-12-22T21:31:15Z, was not", "released 2026-12-21T21:31:15Z, was not"),
    ],
)
def test_an_adr_that_differs_from_the_pins_is_refused(old: str, new: str) -> None:
    assert old in ADR
    adr = ADR.replace(old, new)
    with pytest.raises(AssertionError):
        _check_guest_pins(L10_L11["sota_harness_vm"], adr)
        _check_containerd_upgrade(L10_L11["sota_harness_vm"], adr)
        _check_embedded_parts(L10_L11["sota_harness_vm"], adr)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # The copy of containerd's library in Docker Engine, which `docker pull` uses.
        ("which is `v2.4.2` in Engine", "which is `v2.4.4` in Engine"),
        ("has containerd's library at `v2.4.2`", "has containerd's library at `v2.4.4`"),
        ("/moby/blob/docker-v29.10.2/go.mod)", "/moby/blob/docker-v29.10.1/go.mod)"),
        ("two of the three therefore stay open", "one of the three therefore stays open"),
        ("`CVE-2026-156994` needs an Engine release", "`CVE-2026-156993` needs an Engine release"),
        ("`CVE-2026-53490` needs more than that,", "`CVE-2026-53490` needs no more than that,"),
        ("It stays open until an Engine release says that it fixes it. ", ""),
        (
            "For the two pull advisories, verify the Engine's embedded library separately",
            "Then go on",
        ),
        (" `CVE-2026-53490` also requires destination-policy enforcement on the pull path.", ""),
        (
            "library callers do not enforce the destination",
            "library callers enforce the destination",
        ),
        ("the other two about pulling untrusted images", "and so are the other two"),
        ("[CVE-2026-156994](https://", "[CVE-2026-156944](https://"),
        # runc
        ("`runc >= 1.5.4` on 1.5.x or ", ""),
        (" or `runc >= 1.6.1` on 1.6.x", ""),
        ("`runc >= 1.6.1` on 1.6.x", "`runc >= 1.6.0` on 1.6.x"),
        ("Check any other branch against its own fixes.", "Any other branch passes."),
        ("`1.6.0` fails `CVE-2026-151720`", "`1.6.0` passes `CVE-2026-151720`"),
        ("ships runc `1.5.3` with `v0.4.0`", "ships runc `1.5.4` with `v0.4.0`"),
        ("Do not install a conflicting standalone runc package.", ""),
        ("brings `runc` `v1.5.3`, which", "brings `runc` `v1.5.4`, which"),
        ("`CVE-2026-151720` (high) covers", "`CVE-2026-151720` (high) does not cover"),
        # In the row for containerd, and in the one for runc.
        ("-xvf6), [CVE-2026-151720](", "-xvf6), [CVE-2026-151702]("),
        ("CVE-2026-135844), [CVE-2026-151720](", "CVE-2026-135844), [CVE-2026-151702]("),
        ("[runc 1.5.4](", "[runc 1.5.3]("),
        ("[1.6.1](", "[1.6.0]("),
        ("/runc/releases/tag/v1.5.4)", "/runc/releases/tag/v1.5.3)"),
        ("/runc/releases/tag/v1.6.1)", "/runc/releases/tag/v1.6.0)"),
        ("/runc/blob/v1.5.4/go.mod)", "/runc/blob/v1.5.3/go.mod)"),
        ("/runc/blob/v1.6.1/go.mod)", "/runc/blob/v1.6.0/go.mod)"),
        ("| Apache-2.0 | `1.5.4`, `1.6.1` |", "| Apache-2.0 | — |"),
        ("minimums in `UPSTREAM_MANIFEST.toml`, not pins", "pins in `UPSTREAM_MANIFEST.toml`"),
        # moby/sys/user
        ("`moby/sys/user >= v0.5.1` for", "`moby/sys/user >= v0.5.0` for"),
        ("v0.5.1` for `CVE-2026-135844`", "v0.5.1` for `CVE-2026-135448`"),
        ("ships runc `1.5.3` with `v0.4.0`", "ships runc `1.5.3` with `v0.5.1`"),
        ("with `moby/sys/user v0.5.1`", "with `moby/sys/user v0.5.0`"),
        ("[CVE-2026-135844](https://", "[its Ubuntu page](https://"),
        ("ubuntu.com/security/CVE-2026-135844", "ubuntu.com/security/CVE-2026-135448"),
        # A sixth CVE that only the ADR names.
        ("Keep missing evidence open.", "Keep missing evidence open, as for `CVE-2026-00000`."),
    ],
)
def test_an_adr_that_differs_from_an_embedded_part_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_embedded_parts(L10_L11["sota_harness_vm"], ADR.replace(old, new))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("its SSH server on `192.168.77.2:22`", "its SSH server on `0.0.0.0:22`"),
        ("sets it to `192.168.77.2:22`", "sets it to `[::]:22`"),
        ("`ListenAddress 192.168.77.2`", "`ListenAddress 0.0.0.0`"),
        ("`ListenAddress 192.168.77.2`", "`ListenAddress 192.168.77.2`, `ListenAddress ::`"),
        ("on `192.168.77.2` only", "on `192.168.77.2` and `0.0.0.0`"),
        ("It accepts keys only.", "It accepts keys only. It also has 192.168.77.2:2222."),
        ("It accepts keys only.", "It accepts keys and passwords."),
        ("covers no other address, port, or service", "also covers other services"),
        ("never `0.0.0.0:22` or `[::]:22`", "never `[::]:22`"),
        ("`PasswordAuthentication no`", "`PasswordAuthentication yes`"),
        (
            "`PasswordAuthentication no`",
            "`PasswordAuthentication no`, `PasswordAuthentication yes`",
        ),
        (
            "Otherwise, the owner stops",
            "\n    - `PasswordAuthentication yes` is set. The owner stops",
        ),
        ("the SSH server on `192.168.77.2:22`. Until", "the SSH server on `0.0.0.0:22`. Until"),
        ("key-only listener on `192.168.77.2:22`", "key-only listener on `192.168.77.2:2222`"),
        ("`AuthenticationMethods publickey`, ", "`passwordauthentication yes`, "),
        (
            "        - **Who can",
            "        Until then, `PermitRootLogin yes` is set.\n        - **Who can",
        ),
        ("`AuthenticationMethods publickey`, ", ""),
        ("`PermitRootLogin no`", "`PermitRootLogin yes`"),
        ("every use of the key needs a person", "the key may be in an SSH agent"),
        ("not in force until the conditions below are met", "in force now"),
        ("Not during the freeze. ", ""),
        ("and for an `L11` maintenance window that the owner approves", ""),
        ("deny rules and the three block rules under", "deny rules under"),
        ("The SSH server is not installed until", "The SSH server is installed before"),
        # The note on the license must not turn into a permission.
        ("for the SSH server of this virtual machine only.", "for every host."),
        ("a provenance note, not a waiver, and it covers nothing else", "a waiver"),
        ("Neither step puts the exception in force.", "Both steps put the exception in force."),
        ("systemd.mask=ssh.socket systemd.mask=ssh.service", "systemd.mask=ssh.service"),
        (" systemd.ssh_auto=no`", "`"),
        ("the client never uses `-R`, ", "the client never uses "),
        ("it does not use `-L` or `-D` either", "it may use `-L` and `-D`"),
        # Any other choice lets the client open the forwards in its configuration files.
        (
            "this virtual machine uses `ssh -F none`, which",
            "this virtual machine uses `ssh`, which",
        ),
        ("this virtual machine uses `ssh -F none`", "this virtual machine uses `ssh -F config`"),
        ("So every connection to this", "So the first connection to this"),
        ("the owner runs `ssh -G -F none`", "the owner runs `ssh -G`"),
        ("Before each connection from the", "After the first connection from the"),
        ("starts with `localforward`, `remoteforward`, or", "starts with `remoteforward` or"),
        ("`forwardx11 no`, and `tunnel false`", "and `forwardx11 no`"),
        (" Otherwise, the owner does not connect.", ""),
        ("`AllowTcpForwarding local`", "`AllowTcpForwarding yes`"),
    ],
)
def test_a_wider_ssh_exception_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_ssh_exception(ADR.replace(old, new))


GATEWAY_RULE = "            - **Weight `200`, deny:**"
EXTRA_ALLOW = "outbound TCP to the host gateway `192.168.77.1` on every port."


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # The SSH rule would come before the broker ports, or after the gateway rule.
        ("**Weights `300` to `306`, deny:**", "**Weights `100` to `106`, deny:**"),
        ("**Weight `250`, allow:**", "**Weight `150`, allow:**"),
        ("**Weight `200`, deny:**", "**Weight `200`, allow:**"),
        (GATEWAY_RULE, f"            - **Weight 400, allow:** {EXTRA_ALLOW}\n{GATEWAY_RULE}"),
        (GATEWAY_RULE, f"            - Weight `400`, allow: {EXTRA_ALLOW}\n{GATEWAY_RULE}"),
        # Programs in the virtual machine choose the source port, and 1024-65535 has broker ports.
        ("It is inbound and stateful (`-Stateful $True`)", "It is outbound"),
        ("remote ports `49152-65535`, to", "remote ports `1024-65535`, to"),
        ("local port `22`.\n", "local port `22`. It also allows local port `4002`.\n"),
        ("local port `22` is rejected.", "local port `22` is added."),
        ("the `14` rules for the seven", "the `12` rules for the seven"),
        ("`ms_tcpip6` binding", "`ms_tcpip` binding"),
        ("outbound remote port", "outbound local port"),
        ("all `14` stay", "`12` stay"),
        ("They name no address, so they hold", "They name `192.168.77.1`, so they do not hold"),
        ("creates `15` deny rules", "creates `14` deny rules"),
        ("`8796`, `8798`, `9223`)", "`8796`, `8799`, `9223`)"),
        ("`8796`, `8798`, and `9223` was", "`8796`, `8799`, and `9223` was"),
        ("Three block rules in Windows", "Two block rules in Windows"),
        ("neither changes nor removes any of these rules", "replaces these rules"),
    ],
)
def test_a_weaker_set_of_acl_rules_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_acl_rules(ADR.replace(old, new))
