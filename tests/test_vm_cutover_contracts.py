"""Contract tests for the guest versions, the SSH exception, and the loopback-only Orca server of
SOTA-Harness-VM (ADR-0010).

They compare UPSTREAM_MANIFEST.toml with the ADR and check the main rules of the exception. A
digest of the whole ADR and of the manifest table refuses every other edit of the reviewed text.
No test sees the Windows host or the virtual machine, so none of them proves what runs there.
"""

import copy
import hashlib
import re
import shlex
import tomllib
from datetime import date, datetime, timedelta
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
GUEST_KEYS = {"guest_os", "pins", "apt_versions", "ollama_linux_sha256", "containerd_io_upgrade"}
GUEST_OS = "Ubuntu 26.04 (resolute) amd64"
DOCKER, DOCKER_COMPOSE, CONTAINERD, OLLAMA = "29.10.2", "5.8.1", "2.4.3", "0.40.24"
# The package docker-ce-cli comes from docker/cli and not from moby/moby. The times are the ones of
# its signed tag and of the commit that the tag points to.
DOCKER_CLI_TAGGED = "2026-12-10T19:00:14Z"
DOCKER_CLI_COMMIT = "57d3ebd50e85d419aea23dcbab0d012e0863e930"
DOCKER_CLI_COMMITTED = "2026-12-10T17:21:09Z"
DOCKER_COMPOSE_COMMIT = "60046ef6022f64924562cb01806aaee0353ea5a1"
DOCKER_COMPOSE_RELEASED = "2026-11-27T13:24:04Z"
DOCKER_COMPOSE_COMMITTED = "2026-11-27T13:08:01Z"
DOCKER_COMPOSE_DEB_SHA256 = "c15670304afafe04c69459d8f1be629fbc398607d53fe8db4938af663ebf3210"
BUILDX_UNPATCHED_CVE = "CVE-2026-93325"
BUILDX_UNPATCHED_GHSA = "GHSA-gwr2-q96m-6682"
OLLAMA_ARCHIVE = "ollama-linux-amd64.tar.zst"
OLLAMA_SHA256 = "0c19ca9dd31b1c942442ddbe2eb901a9961ee55d127e3d0828f34cb4beef2245"
CONTAINERD_FIX = "2.4.4"
CONTAINERD_CVES = ["CVE-2026-156993", "CVE-2026-156994", "CVE-2026-53490"]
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

# The headless Orca server has no exception to the loopback rule and must never need one.
ORCA_VERSION = "1.4.319"
ORCA_ARCHIVE = "orca-server-linux-x64.tar.gz"
ORCA_ARCHIVE_BYTES = "70,595,359"
ORCA_SHA256 = "07645edac39da6b5b540725179ee800519db872c5cbee2037e6fba35819d7cea"
ORCA_ENDPOINT = "127.0.0.1:6768"
ORCA_BULLET = "Headless Orca runtime (`orca-ide serve`, loopback-only):"
ORCA_INSTALL = (
    "/opt/orca-server/bin/orca-ide serve service install "
    "--command /opt/orca-server/bin/orca-ide --port 6768 --bind 127.0.0.1 --refuse-public"
)

# `orca` runs on the Mac and `orca-ide` in the virtual machine. Without `--bind`, both listen on
# every address, so each command needs its own one.
SERVE_BINDS = {"orca": "<tailscale-ip>", "orca-ide": "127.0.0.1"}
SERVE_COMMAND = re.compile(
    # The program, whose path may be in quotes.
    r"(?<![\w-])(orca(?:-ide)?)[\"']?"
    # Options before `serve`, each with an optional value that is neither an option nor `serve`.
    r"((?:[ \t]+-[A-Za-z-]\S*(?:[ \t]+(?!-|serve(?![\w-]))[^\s`;&|#]+)?)*)"
    r"\s+serve(?![\w-])([^`\n;&|#]*)"
)
# These sentences only name the command. A bare command anywhere else counts as one to run.
SERVE_MENTIONS = (
    ORCA_BULLET,
    "Without `--bind`, `orca serve` `1.4.319` listens on `0.0.0.0` from startup.",
    "`stablyai/orca` (`MIT`), with `orca-ide serve`. It is",
    f"loopback-only `orca-ide serve` (`{ORCA_ENDPOINT}`)",
    "and `orca-ide serve service install`. By its source, the installer accepts",
)
# Every sentence of ADR-0010 about the list of paired devices. That list leaves out a phone pairing
# link that nobody has used yet, so no sentence may take an empty list as proof.
PAIRED_LIST = re.compile(
    r"orca pair devices|No paired devices|empty (?:\w+ )?(?:list|output)", re.I
)
PAIRED_LIST_SENTENCES = [
    "`orca pair devices --environment local` lists paired clients and unused access links "
    "(`Last seen Never`), and `orca pair revoke <id> --environment local` withdraws one entry.",
    "But by its source, `orca pair devices` includes a phone only when `lastSeenAt > 0`.",
    "So even the output `No paired devices or access links.` never proves that no unused phone "
    "pairing link is open.",
    "An empty list from `orca pair devices --environment local` is not enough here either.",
    "In `listPairingDevices()`, `orca pair devices` keeps a phone only when `lastSeenAt > 0`, so "
    "it leaves out an unused phone pairing link, which works until it expires or is "
    "withdrawn.",
]

# ADR-0010 keeps the agents away from live trading, and its rules refer to each other. So any edit
# of it, or of the manifest table with its comments, needs a review of the whole text. Only then
# change this digest. The failed test prints the new one.
REVIEWED_SHA256 = "40596e3617f1bc345b9d5925e29c5fd9d95fee0ae8233709ea442bd0af37059b"


def _decision(adr: str) -> str:
    return adr.partition("\n## Decision Outcome\n")[2].partition("\n## ")[0]


def _bullet(adr: str, title: str) -> list[str]:
    """Return the one decision bullet with this bold title, up to the next item of its own list.

    A line without a list marker belongs to the bullet at any indentation, as when it is rendered.
    """
    lines = _decision(adr).splitlines()
    starts = [i for i, line in enumerate(lines) if line.lstrip().startswith(f"- **{title}**")]
    assert len(starts) == 1, f"ADR-0010 must have exactly one bullet {title!r}, got {len(starts)}"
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
        f"unpatched high advisory (`{BUILDX_UNPATCHED_CVE}`, `{BUILDX_UNPATCHED_GHSA}`)",
        "installs the four packages with `--no-install-recommends`.",
    )
    assert _versions(docker_text) == {DOCKER, CONTAINERD, DOCKER_COMPOSE}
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
    buildx_adv = f"https://github.com/docker/buildx/security/advisories/{BUILDX_UNPATCHED_GHSA}"
    assert f"({buildx_adv})" in compose_sources
    for fact in (
        "Source of the package `docker-compose-plugin`.",
        f"Released {DOCKER_COMPOSE_RELEASED}, past the cooldown of 7 days;",
        f"commit `{DOCKER_COMPOSE_COMMIT}` of `{DOCKER_COMPOSE_COMMITTED}`.",
        f"The package `{compose_deb}` (index SHA-256 `{DOCKER_COMPOSE_DEB_SHA256}`)",
        f"`{BUILDX_UNPATCHED_GHSA}` (`{BUILDX_UNPATCHED_CVE}`, high)",
    ):
        assert fact in compose_status, f"Evidence row of docker/compose lacks: {fact}"
    checksums = f"(https://github.com/ollama/ollama/releases/download/v{OLLAMA}/sha256sum.txt)"
    assert checksums in _evidence_row(adr, "ollama/ollama")[1][0], "Checksums of another release"


def _check_containerd_upgrade(
    guest: dict[str, Any], adr: str, evidence_updated_at: str = MANIFEST["evidence_updated_at"]
) -> None:
    upgrade = guest["containerd_io_upgrade"]
    dates = ["published_utc", "cooldown_complete_utc", "apt_checked_utc"]
    assert upgrade.keys() == {"minimum", "cves_fixed", *dates}
    assert upgrade["minimum"] == CONTAINERD_FIX
    # Once the pin has the fix, the part about the package is out of date. Keep what this check says
    # about Docker Engine until the Engine pin has a fixed copy of the library too.
    assert Version(guest["pins"]["containerd_io"]) < Version(upgrade["minimum"])
    assert upgrade["cves_fixed"] == CONTAINERD_CVES
    for key in dates:
        assert re.fullmatch(r"[0-9-]{10}T[0-9:]{8}Z", upgrade[key]), f"{key} is not in UTC"
    published, cooldown_end, checked = (datetime.fromisoformat(upgrade[key]) for key in dates)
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
        "The owner checks the index again right before the installation.",
        # Docker Engine has its own copy of the library, so the package alone is not enough.
        f"copy of containerd's library, which is `v2.4.2` in Engine `{DOCKER}`",
        "two of the three therefore stay open for `docker pull` after the upgrade",
        f"needs an Engine release with the library at `{CONTAINERD_FIX}` or newer",
    )
    listed = re.search(
        rf"three known vulnerabilities that `{CONTAINERD_FIX}` fixes: ([^.]+)\.", text
    )
    assert listed is not None, "The list of fixed vulnerabilities has another form"
    assert re.findall(r"CVE-[0-9-]+", listed[1]) == upgrade["cves_fixed"]
    status = _evidence_row(adr, "containerd/containerd")[1][3]
    assert status.startswith(f"Checked {checked:%Y-%m-%d} at {checked:%H:%M:%S} UTC.")
    assert f"`{CONTAINERD_FIX}`, released {upgrade['published_utc']}, was not in it." in status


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

    when = _assert_has(
        adr,
        "When it applies:",
        "Not during the freeze.",
        "waits for the freeze-lift comment on `seathatflowsinourveins/noesis#622` "
        "and for an `L11` maintenance window that the owner approves",
        f"The `{2 * len(BROKER_PORTS) + 1}` deny rules and the three block rules under "
        '"Broker-port blocks" below must be in place and checked before the virtual machine '
        "first starts.",
        "The canonical host-bind docs now list this exception alongside the one in [ADR-0003]",
        "`AGENTS.md`, `REVIEW.md`, and the six other docs (`README.md`, `HANDOFF_BOOTSTRAP.md`, "
        "`configs/fleet/SOUL_BASE.md`, and the three files in `.claude/agents/`)",
        "on 2026-12-25 the owner approved the bounded personal-workspace license exception for "
        "`openssh-server` that `UPSTREAM_MANIFEST.toml` records under `[layers.L10_L11]`",
        "it covers only the SSH server of this virtual machine",
        # The closed prerequisites must not read as if the exception applied now.
        "Neither step puts the exception in force.",
        "The SSH server is not installed until all of these are in place: the freeze-lift comment, "
        "the independent out-of-band owner confirmation, the `L11` maintenance window, the "
        f"`{2 * len(BROKER_PORTS) + 1}` ACL deny rules, and the `3` Defender Firewall blocks.",
    )
    assert L10_L11["license_exceptions"].keys() == {"openssh_server"}
    assert f"`{L10_L11['license_exceptions']['openssh_server']['spdx']}`" in when
    assert "sole exception" not in adr
    assert "decision on this is still open" not in adr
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


def _check_loopback_orca_server(adr: str) -> None:
    text = _assert_has(
        adr,
        ORCA_BULLET,
        "not installed or tested yet",
        "upstream `stablyai/orca` (`MIT`) on its own loopback",
        "It is `upstream_stable_per_machine` per [ADR-0003]",
        "not among the pins in `[layers.L10_L11.sota_harness_vm]`",
    )
    _assert_has(
        adr,
        "Server archive:",
        f"`{ORCA_ARCHIVE}` holds the server without the desktop app",
        "(zero GTK, X11, or Xvfb)",
        "checks it against the `orca-server-sha256sums.txt` of the same release",
        f"for `v{ORCA_VERSION}`: `{ORCA_ARCHIVE_BYTES}` bytes and the SHA-256 `{ORCA_SHA256}`",
    )
    _assert_has(
        adr,
        "User service:",
        f"As the user `sota`, the owner runs `{ORCA_INSTALL}`.",
        "needs no unit file of its own in `configs/systemd/`",
        "`loginctl enable-linger sota`",
    )
    _assert_has(
        adr,
        "Loopback only:",
        f"listens on `{ORCA_ENDPOINT}` of the virtual machine and on no other address",
        "zero non-loopback listeners, zero Hyper-V ACL allow rules, and zero Tailscale on "
        "`SOTA-Harness-VM`, and it does not change the SSH exception",
        "`--bind` is required",
        "`ss -ltnp` must show port `6768` on `127.0.0.1` only. Otherwise, the owner stops the "
        "service at once.",
    )
    _assert_has(
        adr,
        "No bots:",
        "`target_ecosystem_front_door_bots = 0` stays.",
        "stateless ephemeral worktrees only, and no bot is created on it",
    )
    _assert_has(
        adr,
        "Pairing from the Mac:",
        "Only after the freeze, and only once the SSH exception is in force",
        'and the condition under "Other clients and open links of the Mac" is met.',
        "uses `ssh -F none` with `-o ExitOnForwardFailure=yes` and one `-L` forward from its own "
        f"`{ORCA_ENDPOINT}` to `{ORCA_ENDPOINT}` of the virtual machine",
        "The Windows host still never uses `-L` or `-D`, because of the mirrored networking of "
        "WSL.",
    )
    # Another program on the Mac could have the port, and `ssh` alone would only warn about it.
    _assert_has(
        adr,
        "Check of the forward:",
        "before the access link is pasted, and again after every new start of the forward, the "
        "owner runs `lsof -nP -iTCP -sTCP:LISTEN` on the Mac.",
        f"It must show exactly one listener on `{ORCA_ENDPOINT}`, and its process ID must be the "
        "one of this `ssh` process.",
        "Otherwise, the owner closes the forward and neither pairs nor uses the saved server.",
    )
    _assert_has(
        adr,
        "Access link:",
        "`/opt/orca-server/bin/orca-ide pair --address 127.0.0.1`",
        "with the forward open and checked, the owner opens **Settings → Remote Orca Servers → "
        "Add server** in the Orca desktop app, pastes the link into the **Access link** field, "
        "and enters the name `sota-harness-vm`",
        # Without this option, the dialog refuses the loopback address of the forward.
        "until the option **I reach this address through an SSH tunnel** is on",
        "The link is pasted nowhere else. So it gets neither into the shell history nor into the "
        "arguments of a process",
        "The command `orca environment add` is not used, because it takes the link only as an "
        "argument.",
        "it is treated like a password and never goes into Git, an issue, or a log",
        "`/opt/orca-server/bin/orca-ide pair devices` and "
        "`/opt/orca-server/bin/orca-ide pair revoke <id>`",
    )
    # No place in the ADR may hand the link to a command, not even as an alternative.
    for leak in ("--pairing-code", "ORCA_PAIRING_CODE", "pbpaste", "orca://", "environment add --"):
        assert leak not in adr, f"The access link must stay out of process arguments: {leak}"
    # Orca can save a server that never answered, so only its own answers count.
    _assert_has(
        adr,
        "Check of the paired server:",
        "A saved server alone does not prove that the pairing worked",
        "The pairing counts as successful only after two checks on the Mac.",
        "`orca host name --environment sota-harness-vm` must print the name that `hostname` prints "
        "in the virtual machine, and the platform `linux`",
        "the `runtimeId` in `orca status --environment sota-harness-vm --json` must be the one "
        "that `/opt/orca-server/bin/orca-ide status --json` prints in the virtual machine, and it "
        "must differ from the one of the Mac in `orca status --environment local --json`",
        "If either check fails, the owner removes the server with `orca environment rm "
        "--environment sota-harness-vm`, revokes the link in the virtual machine, and closes the "
        "forward.",
    )
    _assert_has(
        adr,
        "Accounts and work:",
        "It refuses `--environment`, so the owner runs it in a shell of the virtual machine, "
        "where the program is `/opt/orca-server/bin/orca-ide`.",
        "`orca worktree create --environment sota-harness-vm --agent <id> "
        "--repo <selector> --name <name>`",
    )
    # The Mac's own clients would get around the rule against `-L` on the Windows host.
    _assert_has(
        adr,
        "Other clients and open links of the Mac:",
        "Whoever has an unused access link or phone pairing link of the Mac can pair first",
        "it keeps working until it is rotated or revoked",
    )
    _assert_has(
        adr,
        "Before the pairing:",
        f"Blocked with Orca `{ORCA_VERSION}`, because the owner cannot prove there that the Mac "
        "has no unused phone pairing link.",
        "The pairing needs all of these revoked on the Mac: every paired client and every unused "
        "access link or phone pairing link.",
        "A phone pairing link that was issued but never used has `lastSeenAt: 0`, so it stays "
        "valid until it expires or is withdrawn, without being listed.",
        "**Settings → Remote Orca Servers → Share this computer → Active links → Revoke** does "
        "the same as the command, but that list leaves out phones too",
        "Rotating proves nothing either: `orca pair --rotate` replaces only unused access links, "
        "`orca pair --mobile --rotate` replaces only unused phone pairing links, and each makes a "
        "new link at once.",
        "The block ends in only one of two ways. Either a later Orca release can list and revoke "
        "every unused link, phone pairing links included, and the owner confirms with it that none "
        "is left on the Mac and no client is paired, apart from entries that a change of this ADR "
        "accepts. Or the owner explicitly accepts this way in a change of this ADR. Until then, "
        "the pairing does not take place.",
    )
    _assert_has(
        adr,
        "As long as the access lasts:",
        "The condition stays in force without a break while the forward is open or the server "
        "`sota-harness-vm` is saved on the Mac.",
        "no person and no agent creates a new pairing offer on the Mac, neither with `orca pair` "
        "nor with **Create link** nor for a phone, unless a change of this ADR accepts it first",
        "The owner repeats the check that ended the block before every new start of the forward.",
        "the owner closes the forward at once, removes the saved server, and revokes the entry",
    )
    sentences = [part for line in adr.splitlines() for part in re.split(r"(?<=\.) ", line)]
    listed = [sentence for sentence in sentences if PAIRED_LIST.search(sentence)]
    assert listed == PAIRED_LIST_SENTENCES, "Another claim about the list of paired devices"
    # The bullet stands beside the SSH exception and not inside it, so it can't widen that one.
    assert ORCA_BULLET not in "\n".join(_bullet(adr, "SSH exception (`SOTA-Internal`):"))

    # The rest holds for the whole ADR, so no other place can name a second address or option.
    _check_serve_binds(adr)
    assert set(re.findall(r"--bind[ =]`?([^\s`]+)", adr)) == {"127.0.0.1"}
    assert set(re.findall(r"--(?:pairing-)?address[ =]`?([^\s`]+)", adr)) == {"127.0.0.1"}
    assert set(re.findall(r"([^\s`(\"]+):6768(?!\d)", adr)) == {"127.0.0.1"}
    assert adr.count("serve service install --") == 1
    assert "--allow-public" not in adr
    assert set(re.findall(r"target_ecosystem_front_door_bots = (\w+)", adr)) == {"0"}
    assert re.findall(r"[0-9a-f]{32,}", text) == [ORCA_SHA256]
    assert _versions(text) == {ORCA_VERSION}

    linked, cells = _evidence_row(adr, "stablyai/orca")
    assert (linked, cells[1:3]) == (f"v{ORCA_VERSION}", ["MIT", f"`{ORCA_VERSION}`"])
    release = f"https://github.com/stablyai/orca/releases/download/v{ORCA_VERSION}"
    assert f"({release}/orca-server-sha256sums.txt)" in cells[0], "Checksums of another release"
    for fact in (
        "Checked 2026-12-25. Released 2026-12-22T11:31:19Z.",
        f"We downloaded `{ORCA_ARCHIVE}`: it has `{ORCA_ARCHIVE_BYTES}` bytes",
        f"`{ORCA_SHA256}`",
        "`orca-ide serve --bind 127.0.0.1 --pairing-address 127.0.0.1`",
        "Not chosen: a direct Tailscale or other non-loopback Orca listener",
        "`orca account` requires an Orca runtime on the host",
        "`--rotate` drops only the unused links of one kind, **Active links** leaves out phones, "
        "and the **Add server** form refuses a loopback link until its SSH tunnel option is on",
        "saves a server that does not answer",
    ):
        assert fact in cells[3], f"Evidence row of stablyai/orca lacks: {fact}"
    owner = (
        "| Owner directive of 2026-12-25 (SSH-OpenSSH license exception and loopback headless Orca)"
    )
    rows = [line for line in adr.splitlines() if line.startswith(owner)]
    assert len(rows) == 1
    for kept in (
        "`openssh-server` on `SOTA-Harness-VM` only",
        f"loopback-only `orca-ide serve` (`{ORCA_ENDPOINT}`)",
        "Preserves the freeze-lift comment, independent out-of-band owner confirmation, the `L11` "
        f"maintenance window, `{2 * len(BROKER_PORTS) + 1}` ACL deny rules, `3` Defender Firewall "
        "blocks, `target_ecosystem_front_door_bots = 0`, and `MAC_BROKER_PORTS=0`.",
    ):
        assert kept in rows[0], f"The owner directive lacks: {kept}"


def _shell_words(text: str) -> list[str]:
    """Split a part of a command as a shell does, so that quotes can't hide an option or a value."""
    try:
        return shlex.split(text)
    except ValueError:
        # A quote without its partner, as in `bash -c "orca-ide serve"`, belongs to no word.
        return re.sub(r"[\"']", "", text).split()


def _option_values(words: list[str], option: str) -> list[str]:
    """Return the values of `<option> <value>` and `<option>=<value>`, empty if one is missing."""
    values = [value for word, value in zip(words, [*words[1:], ""], strict=True) if word == option]
    return values + [word.partition("=")[2] for word in words if word.startswith(f"{option}=")]


def _check_serve_binds(adr: str) -> None:
    """Fail unless every command that starts an Orca server has its own reviewed address and port.

    An option counts on both sides of `serve`, and both `--port <n>` and `--port=<n>` are read.
    """
    # In a code block, a backslash continues the command on the next line.
    text = re.sub(r"\\\n\s*", " ", adr)
    for mention in SERVE_MENTIONS:
        text = text.replace(mention, "")
    commands = [
        (m[0], m[1], _shell_words(m[2]), _shell_words(m[3])) for m in SERVE_COMMAND.finditer(text)
    ]
    assert commands, "No command that starts an Orca server"
    for command, program, options, args in commands:
        if args[:2] in (["service", "status"], ["service", "uninstall"]):
            continue
        words = [*options, "serve", *args]
        binds = _option_values(words, "--bind")
        assert binds == [SERVE_BINDS[program]], f"Wrong or missing --bind: {command}"
        ports = _option_values(words, "--port")
        short_ports = [word for word in words if word.startswith("-p")]
        assert short_ports == [], f"Wrong or missing --port: {command}"
        # The exception of the Mac covers port 6768 only, so its command must name the port. So
        # must the installed service. Any other command in the virtual machine may leave it out.
        # Options may stand before, between, or after the words `service` and `install`.
        is_service_install = "service" in args and "install" in args[args.index("service") + 1 :]
        if program == "orca" or is_service_install or ports:
            assert ports == ["6768"], f"Wrong or missing --port: {command}"
        pairing_addrs = _option_values(words, "--pairing-address")
        if pairing_addrs:
            assert set(pairing_addrs) == {"127.0.0.1"}, f"Wrong --pairing-address: {command}"


def _check_orca_server_in_adr_0003(adr: str) -> None:
    """Check the second copy of the install command, which the owner could run just as well."""
    _check_serve_binds(adr)
    for sentence in (
        "`SOTA-Harness-VM` on `192.168.77.2:22`, which [ADR-0010]",
        "defines and which is not in force during the freeze.",
        f"Then the upstream command `{ORCA_INSTALL}` writes and starts a systemd unit",
        f"It listens on `{ORCA_ENDPOINT}` of the virtual machine only, so it adds zero "
        "non-loopback listeners.",
        "zero standing bots (`target_ecosystem_front_door_bots = 0`)",
        "non-loopback address of the virtual machine:** Rejected,",
        "plain SSH target of the Mac's Orca:** Rejected,",
    ):
        assert sentence in adr, f"ADR-0003 lacks: {sentence}"
    binds = set(re.findall(r"--bind[ =]`?([^\s`]+)", adr))
    assert binds == {"127.0.0.1", "<tailscale-ip>", "<literal-ip>"}
    assert set(re.findall(r"--(?:pairing-)?address[ =]`?([^\s`]+)", adr)) == {"127.0.0.1"}
    assert set(re.findall(r"([^\s`(\"]+):6768(?!\d)", adr)) == {"127.0.0.1"}
    assert "--allow-public" not in adr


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
    )


def _reviewed_digest(adr: str, manifest: str) -> str:
    # The table goes from the comment above its header to the next header, with every blank line.
    start = r"^# The guest system of SOTA-Harness-VM[^\n]*\n\[layers\.L10_L11\.sota_harness_vm\]\n"
    found = re.findall(rf"{start}.*?(?=^\[)", manifest, re.MULTILINE | re.DOTALL)
    assert len(found) == 1, "The manifest table or the comment above it has another form"
    return hashlib.sha256(f"{adr}\n{found[0]}".encode()).hexdigest()


def test_guest_versions_are_pinned_and_match_the_adr() -> None:
    _check_guest_pins(L10_L11["sota_harness_vm"], ADR)


def test_containerd_upgrade_is_tracked() -> None:
    _check_containerd_upgrade(L10_L11["sota_harness_vm"], ADR)


def test_ssh_exception_is_narrow_and_key_only() -> None:
    _check_ssh_exception(ADR)


def test_headless_orca_server_is_loopback_only() -> None:
    _check_loopback_orca_server(ADR)
    _check_orca_server_in_adr_0003(ADR_0003)
    # It is observed per machine like the other L2 tools, and a guest pin would say otherwise.
    assert "orca" not in " ".join(L10_L11["sota_harness_vm"]["pins"])
    assert MANIFEST["layers"]["L2"]["classification"] == "upstream_stable_per_machine"
    assert MANIFEST["layers"]["L2"]["target_ecosystem_front_door_bots"] == 0


def test_ssh_exception_keeps_every_broker_port_rule() -> None:
    assert L10_L11["forbidden_ports"] == BROKER_PORTS
    assert MANIFEST["mac_broker_ports"] == 0
    assert len(BROKER_WEIGHTS) == len(BROKER_PORTS)
    assert min(BROKER_WEIGHTS) > SSH_WEIGHT > GATEWAY_WEIGHT
    # Weights do not matter for a connection that the SSH rule has let in, so its ports count too.
    assert not set(BROKER_PORTS) & set(SSH_CLIENT_PORTS)
    _check_acl_rules(ADR)


def test_reviewed_text_is_unchanged() -> None:
    digest = _reviewed_digest(ADR, MANIFEST_TEXT)
    assert digest == REVIEWED_SHA256, "Review the whole text again first"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            'Their weights are under "Order of the ACL rules" above.',
            "Their weights are 100 to 106.",
        ),
        ("are therefore:", "are therefore, after an allow rule with weight `400`:"),
        ("No static NAT mapping, port proxy, or Tailscale route may", "A port proxy may"),
        ("Its private key is never stored", "Its private key is stored"),
        ("the owner sets `install-server: false`", "the owner sets `install-server: true`"),
        ("never with a broker port. The console", "also with a broker port. The console"),
        ("The storage driver `overlay2` is rejected", "The storage driver `overlay2` is used"),
        ("The owner installs exactly these versions.", "The owner installs these or newer ones."),
        ("Never probe a broker port from the", "Probe every broker port from the"),
        ("So the address `192.168.77.1` of the", "So the address `192.168.77.2` of the"),
        ("| [moby/moby](", "| [moby/moby] | - | - | An older row. |\n| [moby/moby]("),
        ("Ubuntu published this package in", "Ubuntu has not published this package in"),
    ],
)
def test_another_edit_of_the_reviewed_text_is_refused(old: str, new: str) -> None:
    assert old in ADR
    assert _reviewed_digest(ADR.replace(old, new), MANIFEST_TEXT) != REVIEWED_SHA256


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("had no containerd.io at or above `minimum`", "had containerd.io at `minimum`"),
        ("\n[banned_packages]", "\n# The index has the fixed version now.\n\n[banned_packages]"),
    ],
)
def test_an_edited_comment_in_the_manifest_table_is_refused(old: str, new: str) -> None:
    assert MANIFEST_TEXT.count(old) == 1
    assert _reviewed_digest(ADR, MANIFEST_TEXT.replace(old, new)) != REVIEWED_SHA256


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
        ("apt_checked_utc", "2026-12-25T01:37:59+05:00"),
        ("cves_fixed", CONTAINERD_CVES[:2]),
    ],
)
def test_a_changed_containerd_upgrade_note_is_refused(key: str, value: object) -> None:
    guest = copy.deepcopy(L10_L11["sota_harness_vm"])
    guest["containerd_io_upgrade"][key] = value
    with pytest.raises(AssertionError):
        _check_containerd_upgrade(guest, ADR)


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
        ("download/v0.40.24/sha256sum.txt", "download/v0.40.22/sha256sum.txt"),
        ("and Ollama below are pins.", "and Ollama below are candidates."),
        ("eef2245` and not installed", f"eef2245` or `{'a' * 64}` and not installed"),
        ("| [moby/moby](", f"{OLD_ROW}| [moby/moby]("),
        ("| MIT | `0.40.24` |", "| MIT | `0.40.22` |"),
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
        (
            f"/commit/{DOCKER_COMPOSE_COMMIT}",
            "/commit/0000000000000000000000000000000000000000",
        ),
        (DOCKER_COMPOSE_DEB_SHA256, "0" * 64),
        ("| Apache-2.0 | `29.10.2` | Checked 2026-12-25. Source", "| — | `29.10.2` | Source"),
        ("`CVE-2026-156994` (medium), and ", ""),
        ("and `CVE-2026-53490` (low)", "and `CVE-2026-53940` (low)"),
        ("vulnerabilities that `2.4.4` fixes", "vulnerabilities that `2.4.3` fixes"),
        ("two of the three therefore stay open", "none of the three stays open"),
        ("released 2026-12-22T21:31:15Z, was not", "released 2026-12-21T21:31:15Z, was not"),
    ],
)
def test_an_adr_that_differs_from_the_pins_is_refused(old: str, new: str) -> None:
    assert old in ADR
    adr = ADR.replace(old, new)
    with pytest.raises(AssertionError):
        _check_guest_pins(L10_L11["sota_harness_vm"], adr)
        _check_containerd_upgrade(L10_L11["sota_harness_vm"], adr)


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
        # The closed prerequisites say nothing about the ones that are still open.
        ("Neither step puts the exception in force.", "Both steps put the exception in force."),
        ("in place: the freeze-lift comment, ", "in place: "),
        ("comment, the independent out-of-band owner confirmation, the", "comment, the"),
        ("the `15` ACL deny rules, and the `3` Defender", "and the `3` Defender"),
        ("covers only the SSH server of this", "covers every package of this"),
        ("Two earlier prerequisites are closed.", "It is the sole exception."),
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


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("--bind 127.0.0.1 --refuse-public`", "--bind 0.0.0.0 --refuse-public`"),
        ("--bind 127.0.0.1 --refuse-public`", "--bind 192.168.77.2 --refuse-public`"),
        ("--bind 127.0.0.1 --refuse-public`", "--refuse-public`"),
        ("--bind 127.0.0.1 --refuse-public`", "--bind 127.0.0.1`"),
        ("--bind 127.0.0.1 --refuse-public`", "--bind 127.0.0.1 --allow-public`"),
        ("--port 6768 --bind", "--port 6769 --bind"),
        # The command in the evidence row counts by itself.
        ("serve --bind 127.0.0.1 --pairing-address", "serve --pairing-address"),
        ("`--refuse-public` is a second layer.", "Or run `orca-ide serve`."),
        # Another place that names a second address or a second way to start the server.
        ("`--refuse-public` is a second layer.", "`orca-ide serve --bind ::` works too."),
        ("`--refuse-public` is a second layer.", "It also has `192.168.77.2:6768`."),
        ("`--refuse-public` is a second layer.", "It also has `0.0.0.0:6768`."),
        ("`--refuse-public` is a second layer.", "It also has `[::]:6768`."),
        ("of the virtual machine and on no other address", "and on the switch"),
        ("zero Hyper-V ACL allow rules", "one Hyper-V ACL allow rule"),
        ("zero Tailscale on `SOTA-Harness-VM`", "Tailscale on `SOTA-Harness-VM`"),
        ("must show port `6768` on `127.0.0.1` only", "must show port `6768`"),
        (ORCA_SHA256, "0" * 64),
        (ORCA_SHA256, ORCA_SHA256.upper()),
        (f"SHA-256 `{ORCA_SHA256}`. A paired", f"SHA-256 `{'a' * 64}`. A paired"),
        ("for `v1.4.319`: ", "for `v1.4.318`: "),
        ("orca/releases/tag/v1.4.319)", "orca/releases/tag/v1.4.318)"),
        ("download/v1.4.319/orca-server", "download/v1.4.318/orca-server"),
        ("`orca-server-linux-x64.tar.gz` holds", "`orca-server-linux-arm64.tar.gz` holds"),
        ("| MIT | `1.4.319` |", "| Apache-2.0 | `1.4.319` |"),
        ("needs no unit file of its own", "needs a unit file of its own"),
        ("target_ecosystem_front_door_bots = 0", "target_ecosystem_front_door_bots = 1"),
        ("no bot is created on it", "one bot is created on it"),
        ("Only after the freeze, and only once", "At any time, even before"),
        ("The Windows host still never uses `-L` or `-D`", "The Windows host uses `-L`"),
        ("The Mac then uses `ssh -F none` with", "The Mac then uses `ssh` with"),
        ("with `-o ExitOnForwardFailure=yes` and one", "with one"),
        ("`-o ExitOnForwardFailure=yes`", "`-o ExitOnForwardFailure=no`"),
        ('and the condition under "Other clients and open links of the Mac" is met', "at least"),
        # Another program on the Mac could answer in place of the forward.
        ("before the access link is pasted, and again after every", "after the first"),
        ("exactly one listener on `127.0.0.1:6768`", "a listener on `127.0.0.1:6768`"),
        ("must be the one of this `ssh` process", "does not matter"),
        ("forward and neither pairs nor uses the saved server", "forward later"),
        ("bin/orca-ide pair --address 127.0.0.1`", "bin/orca-ide pair --address 192.168.77.2`"),
        # Each command names the program by the same full path as the install command.
        ("`/opt/orca-server/bin/orca-ide pair --address", "`orca-ide pair --address"),
        ("`/opt/orca-server/bin/orca-ide pair devices`", "`orca-ide pair devices`"),
        ("`/opt/orca-server/bin/orca-ide pair revoke <id>`", "`orca-ide pair revoke <id>`"),
        ("`/opt/orca-server/bin/orca-ide status --json`", "`orca-ide status --json`"),
        ("the program is `/opt/orca-server/bin/orca-ide`.", "the program is `orca-ide`."),
        ("is treated like a password and never goes", "goes"),
        # The link would be an argument of a process, or in the shell history.
        ("pastes the link into the **Access link** field", "passes the link to `orca`"),
        ("`--refuse-public` is a second layer.", "`orca --pairing-code <link>` works too."),
        ("`--refuse-public` is a second layer.", "`orca environment add --name vm` works too."),
        ("`--refuse-public` is a second layer.", 'It comes from `"$(pbpaste)"`.'),
        ("`--refuse-public` is a second layer.", "It may be in `ORCA_PAIRING_CODE`."),
        ("`orca environment add` is not used", "`orca environment add` is used"),
        ("**I reach this address through an SSH tunnel** is on", "for tunnels is on"),
        # Orca can save a server that is not the virtual machine or never answered.
        ("does not prove that the pairing worked", "proves that the pairing worked"),
        ("only after two checks on the Mac", "once the server is saved"),
        ("must print the name that `hostname` prints in the virtual machine", "must print a name"),
        ("and the platform `linux`", "and any platform"),
        (
            "be the one that `/opt/orca-server/bin/orca-ide status --json` prints in the virtual "
            "machine",
            "exist",
        ),
        ("it must differ from the one of the Mac", "it may equal the one of the Mac"),
        ("If either check fails, the owner removes the server", "The owner may keep the server"),
        # Whoever is paired with the Mac, or still can pair with it, gets to the virtual machine.
        ("every paired client and every unused access link or phone pairing link", "every client"),
        ("and every unused access link or phone pairing link", "and every unused access link"),
        ("Blocked with Orca `1.4.319`, because the owner cannot prove", "The owner can prove"),
        ("lists paired clients and unused access links (`Last seen", "lists all links (`Last seen"),
        ("includes a phone only when `lastSeenAt > 0`", "includes every phone"),
        ("so it stays valid until it expires", "so it is not valid"),
        ("never proves that no unused phone pairing link", "proves that no unused phone link"),
        ("but that list leaves out phones too", "and that list is complete"),
        ("Rotating proves nothing either:", "Rotating is enough:"),
        ("`orca pair --mobile --rotate` replaces only", "`orca pair --mobile --rotate` ends all"),
        ("and each makes a new link at once", "and neither makes a new link"),
        ("list and revoke every unused link, phone pairing links included, and", "list links, and"),
        ("the owner confirms with it that none is left", "the owner assumes that none is left"),
        ("Or the owner explicitly accepts this way in a change of this ADR.", "Or it is urgent."),
        ("is not enough here either", "is enough here"),
        ("so it leaves out an unused phone pairing link, which works until", "and lists all"),
        # The same wrong claim in a new sentence, inside and outside the bullet.
        *(
            (place, f"{place} {claim}")
            for place in (
                "Until then, the pairing does not take place.",
                "never holds a pairing link.",
            )
            for claim in (
                "An empty `orca pair devices` list proves that no phone link is open.",
                "`No paired devices or access links.` means that zero phone links are left.",
                "An empty device list proves zero unused phone links.",
            )
        ),
        ("keeps working until it is rotated or revoked", "stops working"),
        ("The condition stays in force without a break while", "The condition ends when"),
        ("the forward is open or the server `sota-harness-vm` is saved", "the owner is present"),
        ("no person and no agent creates a new pairing offer", "anyone may create an offer"),
        ("neither with `orca pair` nor with **Create link** nor for a phone", "with `orca pair`"),
        ("unless a change of this ADR accepts it first", "unless the owner is asked"),
        ("ended the block before every new start of the forward.", "ended the block once."),
        ("closes the forward at once, removes the saved server, and", "later"),
        ("Until then, the pairing does not take place.", "The pairing does not wait for this."),
        (" --repo <selector> --name <name>`", "`"),
        ("It refuses `--environment`, so", "It takes `--environment`, so"),
        # Inside the SSH exception, the bullet would look like a part of it.
        ("    - **Headless Orca runtime", "        - **Headless Orca runtime"),
        ("ACL deny rules, `3` Defender Firewall blocks, `target", "ACL deny rules, `target"),
    ],
)
def test_a_wider_orca_server_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_loopback_orca_server(ADR.replace(old, new))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("--bind 127.0.0.1 --refuse-public`", "--bind 0.0.0.0 --refuse-public`"),
        ("--bind 127.0.0.1 --refuse-public`", "--bind 127.0.0.1`"),
        # Each command counts by itself, so another one with `--bind` does not make up for it.
        ("serve --bind 127.0.0.1 --pairing-address", "serve --pairing-address"),
        ("--port 6768 --bind 127.0.0.1 --refuse-public`", "--port 6768 --refuse-public`"),
        ("--port 6768 --bind <tailscale-ip> --no-pairing", "--port 6768 --no-pairing"),
        ("--bind <tailscale-ip> --no-pairing", "--bind 127.0.0.1 --no-pairing"),
        ("orca serve --port 6768 --bind", "orca serve --bind"),
        ("orca serve --port 6768 --bind", "orca serve --port 6769 --bind"),
        ("orca serve --port 6768 --bind", "orca serve --port 6768 --port 6769 --bind"),
        ("orca serve --port 6768 --bind", "orca serve -p 6768 --bind"),
        ("orca serve --port 6768 --bind", "orca --port 6769 serve --bind"),
        ("--pairing-address 127.0.0.1", "--pairing-address 192.168.77.2"),
        ("--pairing-address 127.0.0.1", "--pairing-address 127.0.0.10"),
        ("--pairing-address 127.0.0.1", "--pairing-address 0.0.0.0"),
        (
            "serve --bind 127.0.0.1 --pairing-address",
            "serve --bind <tailscale-ip> --pairing-address",
        ),
        ("listens on `127.0.0.1:6768`", "listens on `192.168.77.2:6768`"),
        ("and which is not in force during the freeze", ""),
        (
            "address of the virtual machine:** Rejected",
            "address of the virtual machine:** Accepted",
        ),
        ("also adds zero standing bots (`target", "also adds one standing bot (`target"),
        (
            "So `configs/systemd/` needs no",
            "It also has `0.0.0.0:6768`. So `configs/systemd/` has no",
        ),
    ],
)
def test_a_wider_orca_server_in_adr_0003_is_refused(old: str, new: str) -> None:
    assert old in ADR_0003
    with pytest.raises(AssertionError):
        _check_orca_server_in_adr_0003(ADR_0003.replace(old, new))


@pytest.mark.parametrize("adr", [ADR, ADR_0003])
@pytest.mark.parametrize(
    "command",
    [
        "`orca serve`",
        "`orca-ide serve --port 6768`",
        "`orca-ide --json serve --port 6768`",
        "`orca-ide serve service install --port 6768`",
        "`orca-ide serve --bind=0.0.0.0`",
        "`orca-ide serve --bind 127.0.0.10`",
        "`orca-ide serve --bind 127.0.0.1 --bind 0.0.0.0`",
        "`orca serve --bind 127.0.0.1`",
        # An option with a value before `serve` must not hide the command.
        "`orca --port 6768 serve service install --refuse-public`",
        "`orca-ide --port 6768 serve service install --refuse-public`",
        "`orca -p 6768 serve --refuse-public`",
        # Quotes around the program or an option must not hide the command or the option.
        '`"/opt/orca-server/bin/orca-ide" serve --port 6768`',
        "`'/opt/orca-server/bin/orca-ide' serve --port 6768`",
        '`"orca" serve --port 6768`',
        '`"/opt/orca-server/bin/orca-ide" --port 6768 serve --refuse-public`',
        '`orca-ide serve --bind "0.0.0.0"`',
        '`orca-ide serve --bind 127.0.0.1 "--bind=0.0.0.0"`',
        "`bash -c \"orca-ide serve --bind 127.0.0.1 '--bind=0.0.0.0'\"`",
        "\n```bash\norca-ide serve \\\n  --port 6768\n```",
        "\n```bash\norca-ide serve --bind 127.0.0.1 && orca-ide serve --port 6769\n```",
    ],
)
def test_a_serve_command_without_its_own_bind_is_refused(adr: str, command: str) -> None:
    with pytest.raises(AssertionError, match="Wrong or missing --bind"):
        _check_serve_binds(f"{adr}\nThe owner runs {command}\n")


@pytest.mark.parametrize("adr", [ADR, ADR_0003])
@pytest.mark.parametrize(
    ("command", "error"),
    [
        *(
            (command, "Wrong or missing --port")
            for command in (
                "`orca serve --bind <tailscale-ip>`",
                "`orca serve --port 6769 --bind <tailscale-ip>`",
                "`orca serve --port=6769 --bind <tailscale-ip>`",
                "`orca serve --port 6768 --port 6769 --bind <tailscale-ip>`",
                "`orca serve -p 6768 --bind <tailscale-ip>`",
                "`orca serve --port 6768 -p6769 --bind <tailscale-ip>`",
                "`orca --port 6769 serve --bind <tailscale-ip>`",
                "`orca -p 6768 serve --bind <tailscale-ip>`",
                "`orca --port 6769 serve --port 6768 --bind <tailscale-ip>`",
                "`orca-ide serve --port 6769 --bind 127.0.0.1`",
                "`orca-ide serve -p 6768 --bind 127.0.0.1`",
                "`orca-ide --port 6769 serve --bind 127.0.0.1`",
                "`orca-ide serve service install --bind 127.0.0.1`",
                # An option on either side of `service` must not hide the installation.
                "`orca-ide serve --bind 127.0.0.1 service install --refuse-public`",
                "`orca-ide serve service --bind 127.0.0.1 install --refuse-public`",
                "`orca-ide --bind 127.0.0.1 serve service install --refuse-public`",
                "`orca-ide serve --bind 127.0.0.1 --port '6769'`",
            )
        ),
        *(
            (command, "Wrong --pairing-address")
            for command in (
                "`orca-ide serve --bind 127.0.0.1 --pairing-address 192.168.77.2`",
                "`orca-ide serve --bind 127.0.0.1 --pairing-address=127.0.0.10`",
                "`orca-ide --pairing-address 192.168.77.2 serve --bind 127.0.0.1`",
                "`orca serve --port 6768 --bind <tailscale-ip> --pairing-address 192.168.77.2`",
            )
        ),
    ],
)
def test_a_serve_command_with_another_port_or_pairing_address_is_refused(
    adr: str, command: str, error: str
) -> None:
    with pytest.raises(AssertionError, match=error):
        _check_serve_binds(f"{adr}\nThe owner runs {command}\n")


@pytest.mark.parametrize("adr", [ADR, ADR_0003])
@pytest.mark.parametrize(
    "command",
    [
        "`orca-ide serve service status`",
        "`orca-ide serve service uninstall`",
        "`orca-ide serve --bind=127.0.0.1`",
        "`orca serve --port 6768 --bind <tailscale-ip> --refuse-public`",
        "`orca --port 6768 --bind <tailscale-ip> serve --refuse-public`",
        "`orca serve --port=6768 --bind=<tailscale-ip>`",
        '`"/opt/orca-server/bin/orca-ide" serve --bind "127.0.0.1" --port="6768"`',
        "`'orca' serve --port '6768' --bind '<tailscale-ip>'`",
        "`orca-ide serve --bind 127.0.0.1 --port 6768 service install --refuse-public`",
        "\n```bash\n/opt/orca-server/bin/orca-ide serve \\\n  --bind 127.0.0.1\n```",
    ],
)
def test_a_serve_command_that_needs_no_other_bind_is_accepted(adr: str, command: str) -> None:
    _check_serve_binds(f"{adr}\nThe owner runs {command}\n")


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
