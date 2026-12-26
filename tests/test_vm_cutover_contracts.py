"""Contract tests for the guest versions and the SSH exception of SOTA-Harness-VM (ADR-0010).

They compare UPSTREAM_MANIFEST.toml with the ADR and check the main rules of the exception and of
the headless Orca server. A digest of the whole ADR-0010, the whole ADR-0003, and the two manifest
tables refuses every other edit of the reviewed text.
No test sees the Windows host or the virtual machine, so none of them proves what runs there.
"""

import copy
import hashlib
import re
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
ORCA = "/opt/orca-server/bin/orca-ide"
ORCA_INSTALL = (
    f"{ORCA} serve service install --command {ORCA} --port 6768 --bind 127.0.0.1 --refuse-public"
)
MAC_ENV = (
    "env -u ORCA_USER_DATA_PATH -u ORCA_APP_EXECUTABLE_NEEDS_APP_ROOT -u ORCA_DEV_USER_DATA_PATH"
)
# Every guest command needs the same profile, or an inherited variable picks another one. Orca
# reads XDG_CONFIG_HOME for its default profile on Linux, but not on macOS.
GUEST_ENV = f"{MAC_ENV} -u XDG_CONFIG_HOME"
ORCA_ARCHIVE_SHA256 = "07645edac39da6b5b540725179ee800519db872c5cbee2037e6fba35819d7cea"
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
REVIEWED_SHA256 = "b6a2f9a9c308b45dd80cb576505861cacd4bb4eed9921aa401f5ca4fbb00621a"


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

    _assert_has(
        adr,
        "When it applies:",
        "Not during the freeze.",
        "waits for the freeze-lift comment on `seathatflowsinourveins/noesis#622` "
        "and for an `L11` maintenance window that the owner approves",
        f"The `{2 * len(BROKER_PORTS) + 1}` deny rules and the three block rules under "
        '"Broker-port blocks" below must be in place and checked before the virtual machine '
        "first starts.",
        "on 2026-12-25 the owner approved the bounded personal-workspace license exception for "
        "`openssh-server` that `UPSTREAM_MANIFEST.toml` records under `[layers.L10_L11]`.",
        "it covers only the SSH server of this virtual machine. Neither step puts the exception "
        "in force.",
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


def test_ssh_exception_is_narrow_and_key_only() -> None:
    _check_ssh_exception(ADR)


def test_headless_orca_server_and_license_exception_contracts() -> None:
    assert L10_L11["license_exceptions"] == {
        "openssh_server": {
            "spdx": "SSH-OpenSSH",
            "scope": "personal_workspace_sota_harness_vm_guest_ssh_server_only",
        }
    }
    for name, adr in (("ADR-0010", ADR), ("ADR-0003", ADR_0003)):
        for phrase in (
            f"`{GUEST_ENV} {ORCA_INSTALL}`",
            "`127.0.0.1:6768`",
            f"`{GUEST_IP}:22`",
            "target_ecosystem_front_door_bots = 0",
        ):
            assert phrase in adr, f"{name} lacks: {phrase}"
        # Only the launch argument check of ADR-0010 names this flag, and it refuses it.
        assert adr.count("--allow-public") == (name == "ADR-0010"), name
        assert f"`{ORCA} " not in adr, f"{name} has a guest command without its environment"
        assert f"{MAC_ENV} {ORCA}" not in adr, f"{name} has a guest command with the Mac prefix"
        assert "XDG_CONFIG_HOME orca " not in adr, f"{name} has a Mac command with the guest prefix"
    for phrase in (
        "port `6768`",
        "CGNAT `100.64.0.0/10`",
        "`orca serve --port 6768 --bind <tailscale-ip> --no-pairing --refuse-public`",
        "why remote pairing from the Mac is deferred",
    ):
        assert phrase in ADR_0003, f"ADR-0003 lacks: {phrase}"
    assert "and the way to pair it" not in ADR_0003
    # Without a subcommand, `account` only prints help and exits 0.
    assert f"`{GUEST_ENV} {ORCA} account`" not in ADR
    # Every sign-in names its agent, and Orca 1.4.319 cannot add an Antigravity account this way.
    assert f"`{GUEST_ENV} {ORCA} account add`" not in ADR
    assert f"{ORCA} account add --agent antigravity" not in ADR
    # `status --json` prints the whole response, so these fields sit under `result`.
    bare_paths = r"(?<!result\.)\b(?:runtime\.(?:reachable|runtimeId)|app\.pid)\b"
    assert re.findall(bare_paths, ADR) == []
    # `ps` can clip the arguments, and a stopped unit alone can leave a listener behind.
    assert "ps -o args=" not in ADR
    assert "Otherwise, the owner stops the service at once." not in ADR
    for title, sentences in {
        "Server archive:": (
            "`orca-server-linux-x64.tar.gz`",
            f"`70,595,359` bytes and the SHA-256 `{ORCA_ARCHIVE_SHA256}`",
        ),
        "User service:": (
            "Every guest command needs the same verified guest profile environment: service "
            "installation, `status`, account management (`account add`, `account list`, `account "
            "select`, and `account rm`), and `worktree create`.",
            "gets an explicitly verified `ORCA_USER_DATA_PATH` that matches the data directory of "
            "the intended guest server",
            f"every such command is prefixed with `{GUEST_ENV}`",
            "`getPlatformUserDataPath()` puts the default profile into `$XDG_CONFIG_HOME/orca`",
            "The installer takes the profile from `resolveLaunchUserDataPath()`",
        ),
        "Loopback only:": (
            "It adds zero non-loopback listeners, zero Hyper-V ACL allow rules, and zero Tailscale",
            "`ss -ltnp` must show port `6768` on `127.0.0.1` only, and zero Orca listeners outside "
            "`127.0.0.1` on any other port. If this check fails, for example because a "
            "non-loopback listener is on port `6768` or because nothing listens there, the owner "
            "follows the failure procedure at the end of this item.",
            # Without `--environment local`, an inherited ORCA_ENVIRONMENT picks the server.
            f"`{GUEST_ENV} {ORCA} status --environment local --json` must report "
            "`result.runtime.reachable: true` and a nonempty `result.runtime.runtimeId` UUID, and "
            "its `result.app.pid` must be the process ID that `ss -ltnp` shows for port `6768`",
            "the owner does not use it and follows the failure procedure at the end of this item.",
            "The exit code alone never counts",
            "`ok: true`, `result.runtime.reachable: false`, `result.runtime.runtimeId: null`, and "
            '`_meta.runtimeId: "none"`',
            "It exits with `1` in that case only without `--json`.",
            "the owner makes four checks, and accepts the runtime only when all four pass",
            "By `orca serve --help`, `--supervise` waits while another Orca process already serves "
            "the profile. So a matching `result.app.pid` alone does not prove that the installed "
            "service owns the listener, or that the listener runs with `--no-pairing` and "
            "`--refuse-public`.",
            "`/proc/<pid>/cgroup` of this listener PID, and `systemctl --user status` for the "
            "unit, must show that the PID belongs to the control group of the installed systemd "
            "user unit: `orca-serve.service` for the default profile, or "
            "`orca-serve-<suffix>.service` for a non-default profile.",
            "the untruncated argv of the listener process, read only with "
            r"`tr '\0' '\n' < /proc/<pid>/cmdline` (each argument on its own line, with no "
            "terminal-width clipping), must carry `--bind 127.0.0.1`, `--port 6768`, "
            "`--no-pairing`, and `--refuse-public`, and none of `--allow-public`, "
            "`--pairing-address`, `--mobile-pairing`, or `--grant-desktop-control`.",
            "**Failure procedure for all four checks:** Stopping the service alone is not enough",
            # A stopped unit that stays enabled comes back with the next boot.
            "`installServeService()` runs `systemctl --user enable` for the unit, and `loginctl "
            "enable-linger sota` starts the enabled units of that user at boot. So a rejected unit "
            "that is only stopped stays enabled and restarts automatically after a reboot.",
            "stopping the service alone does not clear an existing listener. The generated systemd "
            "unit uses `KillMode=process`, so a stop kills only the main process of the unit and "
            "can leave its other processes running. It also never reaches an Orca process outside "
            "the unit, such as the one that `--supervise` waits for.",
            # The process that `--supervise` waits for can listen on any port.
            "that other Orca process can occupy the intended profile on a different port. Then "
            "`--supervise` waits and the first check fails, but a look at port `6768` alone would "
            "miss that process, even if it listens beyond loopback on its own port.",
            "So whenever any of the four checks fails, the owner does not accept the runtime and "
            "takes these steps in this order. (1) Run `systemctl --user disable --now <unit>`, "
            "where `<unit>` is `orca-serve.service` or `orca-serve-<suffix>.service`, and confirm "
            "with `systemctl --user is-enabled <unit>` and `systemctl --user is-active <unit>` "
            "that the unit is disabled and inactive.",
            "(2) Identify every process that occupies the intended Orca profile, by "
            "`result.app.pid` from the `status` command of the second check, the process ID in the "
            "metadata and the lock of the profile, `journalctl --user -u <unit>`, and `ps` with "
            "`ss -ltnp`. Also identify every listener on port `6768`.",
            "the owner reads only the process ID and never prints the whole file.",
            "(3) Inspect all listening sockets of every such process across all ports with `ss "
            "-ltnp`. Terminate every offending listener and every unauthorized or wrong-port "
            "profile occupant.",
            "After a failed check, every process that still listens on port `6768` is an offending "
            "one, on `127.0.0.1` too, every Orca process that listens outside `127.0.0.1` on any "
            "port is one as well, and every process that still occupies the intended profile is "
            "unauthorized.",
            "(4) Before proceeding, re-run both `ss -ltnp`, which must confirm that zero listeners "
            "remain on port `6768` and that zero unauthorized or non-loopback Orca listeners "
            f"remain on any port, and `{GUEST_ENV} {ORCA} status --environment local --json`, "
            "which must report `result.runtime.reachable: false` and `result.app.pid: null`.",
            "This second answer proves that no process still occupies the intended profile only if "
            "the lock of the profile and `ps` name no live process either",
            "An error from `status` does not count",
            "The unit stays disabled and inactive until the configuration is fixed and all four "
            "checks pass again.",
            "if any check of that run fails, the owner starts over at step (1).",
        ),
        "Local guest accounts and work:": (
            "in a shell that is reached over key-only `ssh -F none`",
            'with the same verified guest profile environment as under "User service" above',
            "A bare `account` only prints help and exits `0`",
            "The subcommands refuse `--environment`",
            f"`{GUEST_ENV} {ORCA} account add --agent claude`",
            f"`{GUEST_ENV} {ORCA} account add --agent codex`",
            f"`{GUEST_ENV} {ORCA} account list`",
            f"`{GUEST_ENV} {ORCA} account select --agent <agent> --account <id>`",
            f"`{GUEST_ENV} {ORCA} account rm --agent <agent> --account <id>`",
            "`ACCOUNT_HANDLERS` accepts only `claude`, `codex`, `opencode`, and `devin` for "
            "`account add`",
            "It rejects `account add --agent antigravity` with `Unsupported --agent "
            '"antigravity"`.',
            "`account list`, `account select --agent antigravity --account <id>`, and `account rm "
            "--agent antigravity --account <id>` are supported once an account exists.",
            "headless Antigravity enrollment inside `SOTA-Harness-VM` is an open gap outside "
            "`orca-ide account add`",
            f"`{GUEST_ENV} {ORCA} worktree create --environment local ",
        ),
        "Remote pairing from the Mac (deferred / not authorized in this ADR):": (
            "is **not authorized by this ADR**",
            "(`listPairingDevices()`) leaves out a phone pairing link that was issued but never "
            "used (`lastSeenAt: 0`)",
            "each `ORCA_USER_DATA_PATH` profile has its own pairing grants",
            "it does not report which grants existed before",
            "zero `orca-ide pair` offers are issued on `SOTA-Harness-VM`",
            "zero `ssh -L` tunnel to port `6768` of the virtual machine is opened from the Mac",
            "zero `sota-harness-vm` remote server entry is added on the Mac",
            "Pairing needs a separate, independently reviewed amendment of this ADR.",
        ),
    }.items():
        _assert_has(ADR, title, *sentences)
    # The deferral may name these tools, but no step may pair, open the tunnel, or reset a profile.
    for banned in (
        "16768",
        f"{ORCA} pair",
        f"{ORCA} serve reset-identity",
        "--environment sota-harness-vm",
        "Add server",
        "environment add",
        "--pairing-code",
        "ORCA_PAIRING_CODE",
        "ORCA_REMOTE_PAIRING",
        "orca://",
        "pbpaste",
    ):
        assert banned not in ADR, f"ADR-0010 has: {banned}"
    cells = _evidence_row(ADR, "stablyai/orca")[1]
    for source in (
        "src/cli/runtime/status/status.ts",
        "src/cli/server/serve-service.ts",
        "src/shared/remote-runtime/serve-supervisor/orcad-serve-argv.ts",
        "src/cli/server/serve-reset-identity.ts",
        "src/cli/output/command-result-output.ts",
        "src/cli/runtime/profile/metadata.ts",
        "src/cli/specs/account.ts",
        "src/cli/accounts/account.ts",
        "src/main/runtime/rpc/server/runtime-rpc-mobile-devices.ts",
        "src/main/runtime/rpc/server/pairing/device-entry.ts",
    ):
        assert f"https://github.com/stablyai/orca/blob/v1.4.319/{source})" in cells[0], source
    envelope = "`runtime.*` and `app.*` sit under `result`, while `_meta.runtimeId` is top-level"
    assert envelope in cells[3]
    assert "`installServeService()` also runs `systemctl --user enable`" in cells[3]
    assert "`ACCOUNT_HANDLERS` rejects `--agent antigravity` on `account add`" in cells[3]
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
    digest = _reviewed_digest(ADR, ADR_0003, MANIFEST_TEXT)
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
    assert _reviewed_digest(ADR.replace(old, new), ADR_0003, MANIFEST_TEXT) != REVIEWED_SHA256


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("100.64.0.0/10", "100.64.0.0/8"),
        ("port `6768`", "port `6769`"),
        (" --no-pairing", ""),
    ],
)
def test_an_edit_of_adr_0003_is_refused(old: str, new: str) -> None:
    assert old in ADR_0003
    assert _reviewed_digest(ADR, ADR_0003.replace(old, new), MANIFEST_TEXT) != REVIEWED_SHA256


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("had no containerd.io at or above `minimum`", "had containerd.io at `minimum`"),
        ("\n[banned_packages]", "\n# The index has the fixed version now.\n\n[banned_packages]"),
        ("SSH-OpenSSH", "BSD-2-Clause"),
    ],
)
def test_an_edited_comment_in_the_manifest_table_is_refused(old: str, new: str) -> None:
    assert MANIFEST_TEXT.count(old) == 1
    assert _reviewed_digest(ADR, ADR_0003, MANIFEST_TEXT.replace(old, new)) != REVIEWED_SHA256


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
