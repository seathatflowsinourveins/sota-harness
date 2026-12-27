"""Contract tests for the guest versions and the SSH exception of SOTA-Harness-VM (ADR-0010).

They compare UPSTREAM_MANIFEST.toml with the ADR and check the main rules of the exception. They
also check the cooled sovereign visualization candidate metadata, hardened guest verification
invariants, and that the headless Orca server is only a decision, with its runbook deferred. A
digest of the whole ADR-0010, the whole ADR-0003, and the three L10_L11 manifest tables refuses
every other edit of the reviewed text.
No test sees the Windows host or the virtual machine, so none of them proves what runs there.
"""

import copy
import hashlib
import re
import tomllib
from datetime import UTC, date, datetime, timedelta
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
DOCKER, DOCKER_COMPOSE, CONTAINERD, OLLAMA = "29.10.2", "5.8.1", "2.4.3", "0.40.25"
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
OLLAMA_SHA256 = "48dae470e2cf4a5d42d36dcf8a9364facef4bd277bf2a7a5e7518a9991d4ef99"
CONTAINERD_FIX = "2.4.4"
CONTAINERD_CVES = ["CVE-2026-156993", "CVE-2026-156994", "CVE-2026-53490"]
EXPECTED_SOVEREIGN_VIZ_CANDIDATES = {
    "duckdb": {
        "version": "2.0.1",
        "spdx": "MIT",
        "published_utc": "2026-11-20T13:34:16Z",
        "status": "cooled_candidate_not_deployed",
    },
    "pg_duckdb": {
        "version": "1.2.3",
        "spdx": "MIT",
        "published_utc": "2026-12-14T00:31:13Z",
        "embeds_duckdb": "2.0.1",
        "status": "cooled_candidate_deferred_glibc_and_role_boundary",
        "glibc_vs_alpine_note": (
            "PG18 binary targets glibc (manylinux_2_28), incompatible with current Alpine "
            "postgres:18.7-alpine3.24"
        ),
        "role_boundary_note": (
            "grafana_ro has neither duckdb.postgres_role execution privileges nor "
            "LocalFileSystem permissions (pg_read_server_files + pg_write_server_files)"
        ),
    },
    "perspective": {
        "version": "5.13.1",
        "spdx": "Apache-2.0",
        "published_utc": "2026-12-16T13:55:39Z",
        "package": "perspective-python[jupyter]",
        "widget_dependency": "anywidget",
        "status": "cooled_candidate_not_deployed",
    },
    "jupyterlab": {
        "version": "4.7.0",
        "spdx": "BSD-3-Clause",
        "published_utc": "2026-12-14T16:06:02Z",
        "view_only_mode": "opt_in_non_writable_no_kernel",
        "status": "cooled_candidate_not_deployed",
    },
}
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
ORCA_ARCHIVE_SIZE = "70,595,359"
ORCA_ARCHIVE_SHA256 = "07645edac39da6b5b540725179ee800519db872c5cbee2037e6fba35819d7cea"
ORCA_REPO = "https://github.com/stablyai/orca"
ORCA_EVIDENCE = [
    f"{ORCA_REPO}/releases/tag/v1.4.319",
    f"{ORCA_REPO}/releases/download/v1.4.319/orca-server-sha256sums.txt",
    f"{ORCA_REPO}/blob/v1.4.319/docs/site/content/docs/remote-servers.mdx",
    f"{ORCA_REPO}/blob/v1.4.319/docs/site/content/docs/ssh.mdx",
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
    f"`{2 * len(BROKER_PORTS)}` rules for the seven forbidden broker ports, one outbound "
    "(`Protocol=TCP`, `RemotePort` = broker port, `LocalPort=Any`) and one inbound "
    "(`Protocol=TCP`, `LocalPort` = broker port, `RemotePort=Any`) for each port relative "
    "to the VM, both with the same weight. They name no address, so they hold for every IPv4 "
    "and IPv6 address.",
    f"- **Weight `{SSH_WEIGHT}`, allow:** the SSH rule, the only allow rule. It lets the replies "
    "of the virtual machine pass the gateway rule. It is inbound and stateful "
    f"(`-Stateful $True`), for TCP from `{HOST_IP}`, remote ports "
    f"`{SSH_CLIENT_PORTS[0]}-{SSH_CLIENT_PORTS[-1]}`, to `{GUEST_IP}`, local port `22`.",
    f"- **Weight `{GATEWAY_WEIGHT}`, deny:** outbound TCP to the host gateway `{HOST_IP}` on "
    "every port.",
]

# ADR-0010 keeps the agents away from live trading, and its rules refer to each other and to the
# bind exception in ADR-0003. So any edit of the two ADRs, or of the three L10_L11 manifest tables
# with their comments, needs a review of the whole text. Only then change this digest. The failed
# test prints the new one.
REVIEWED_SHA256 = "111f6a98e037bdcafd448a57b6596be46f03e87bb173c616632f2d90aea3ff5d"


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
    assert upgrade.keys() == {"minimum", "cves_fixed", "security_patch_exemption", *dates}
    # The fix does not wait for the cooldown, so the dates below are a record and not a gate.
    assert upgrade["security_patch_exemption"] is True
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
        "`security_patch_exemption = true` in `UPSTREAM_MANIFEST.toml` exempts it from the "
        "cooldown, as `grafana_security_patch_exemption` does for Grafana",
        "`SOTA-Harness-VM` creation does not block waiting for Docker to publish "
        f"`{CONTAINERD_FIX}`.",
        "The owner checks the index again right before the installation.",
        f"Otherwise, the owner installs the pinned `{guest['apt_versions']['containerd_io']}`.",
        "upgrades `containerd.io` in place with `apt-mark unhold`, `apt-get install`, and "
        "`apt-mark hold`.",
        # Docker Engine has its own copy of the library, so the package alone is not enough.
        f"copy of containerd's library, which is `v2.4.2` in Engine `{DOCKER}`",
        "two of the three therefore stay open for `docker pull` after the upgrade",
        f"needs an Engine release with the library at `{CONTAINERD_FIX}` or newer",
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
    # All three L10_L11 tables, with the comments between them and every blank line up to
    # [banned_packages]. Anchoring the end rejects any unreviewed subtable added before it.
    body = r"(?:(?!\[).*\n)*"
    guest = r"# The guest system of SOTA-Harness-VM.*\n\[layers\.L10_L11\.sota_harness_vm\]\n"
    viz = (
        r"# Cooled sovereign analytical visualization candidates.*\n"
        r"\[layers\.L10_L11\.sovereign_viz_candidates\]\n"
    )
    found = re.findall(
        rf"^\[layers\.L10_L11\]\n{body}{guest}{body}{viz}{body}(?=\[banned_packages\]\n)",
        manifest,
        re.MULTILINE,
    )
    assert len(found) == 1, "The L10_L11 manifest tables or comments between them have another form"
    # The separator keeps text that moves from one file to the next from giving the same digest.
    return hashlib.sha256("\0".join((adr_0010, adr_0003, found[0])).encode()).hexdigest()


def _is_remediated_runc_version(raw: str) -> bool:
    """Return True iff raw is a stable runc release remediating CVE-2026-135844 & CVE-2026-151720.

    Requires zero prerelease/build suffix and either stable 1.5.x (patch >= 4) or stable >= 1.6.1,
    explicitly excluding 1.6.0-rc.1..1.6.0 and all prereleases such as 1.6.1-rc.1.
    """
    match = re.fullmatch(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", raw)
    if match is None:
        return False
    major, minor, patch = (int(part) for part in match.groups())
    return (major == 1 and minor == 5 and patch >= 4) or (major, minor, patch) >= (1, 6, 1)


def _check_sovereign_viz_candidates(
    viz: dict[str, Any], adr: str, evidence_updated_at: str = MANIFEST["evidence_updated_at"]
) -> None:
    assert viz == EXPECTED_SOVEREIGN_VIZ_CANDIDATES
    assert viz["pg_duckdb"]["embeds_duckdb"] == viz["duckdb"]["version"]
    updated = date.fromisoformat(evidence_updated_at)
    assert evidence_updated_at == updated.isoformat(), "Not in the form YYYY-MM-DD"
    # evidence_updated_at is date-only, so conservatively treat it as 00:00:00Z on that day;
    # any non-midnight published_utc therefore requires the next full UTC calendar day.
    checked_at = datetime(updated.year, updated.month, updated.day, tzinfo=UTC)
    cooldown = timedelta(days=MANIFEST["lockfile_cooldown_days"])
    for name, entry in viz.items():
        published_raw = entry["published_utc"]
        assert re.fullmatch(r"[0-9-]{10}T[0-9:]{8}Z", published_raw), f"{name} not UTC"
        published_dt = datetime.fromisoformat(published_raw)
        assert published_dt + cooldown <= checked_at, f"{name} has not cooled"
    _assert_has(
        adr,
        "Cooled Sovereign Visualization Candidates & Lockstep Bans (2026-12-26):",
        "`[layers.L10_L11.sovereign_viz_candidates]`",
        "`duckdb` `2.0.1`",
        "`2026-11-20T13:34:16Z`",
        "`pg_duckdb` `1.2.3`",
        "`2026-12-14T00:31:13Z`",
        "embeds DuckDB `2.0.1`",
        "targets glibc (`manylinux_2_28`), so it is incompatible with the current Alpine/musl "
        "`postgres:18.7-alpine3.24`",
        "`grafana_ro` (`configs/observability/postgres/init.sql`) has neither "
        "`duckdb.postgres_role` execution privileges",
        "nor `LocalFileSystem` permissions",
        "`perspective-python` `5.13.1`",
        "`2026-12-16T13:55:39Z`",
        "Bare `perspective-python` declares zero required runtime dependencies",
        "`[jupyter]` extra (`perspective-python[jupyter]`)",
        "imports `anywidget`",
        "renders `csv`, `json`, and `arrow` files only",
        "`jupyterlab` `4.7.0`",
        "`2026-12-14T16:06:02Z`",
        "View-only mode for read-only (non-writable) notebooks is opt-in and starts no kernel",
        '"superset"',
        '"apache-superset"',
        '"metabase"',
        '"evidence"',
        "without substituting `mysql-connector-python`",
        "blocks static Python `import` statements across scanned Python files (it does not detect "
        "dynamic imports such as `importlib.import_module` or `exec`, or non-scanned file types; "
        "see [ADR-0007](ADR-0007-L7-policy-formal-verification-and-supply-chain.md))",
    )


def _check_hardened_guest_verification(adr: str) -> None:
    _assert_has(
        adr,
        "Docker:",
        'Setting `"ip": "127.0.0.1"` in `daemon.json` applies only to the default bridge network; '
        "short port publications (such as `3000:3000`) on user-defined bridge networks do not "
        "inherit daemon `ip`, so every published container port must set an explicit `host_ip` "
        "of `127.0.0.1` (or `::1`)",
    )
    _assert_has(
        adr,
        "containerd upgrade:",
        "Interim `containerd.io` `2.4.3` bundles `runc` `v1.5.3`, so no conflicting `runc` `1.6.1` "
        "floor is pinned while `2.4.3` remains active",
        "a **stable** release (`MAJOR.MINOR.PATCH` with optional leading `v` tag prefix, rejecting "
        "both prerelease `-` and SemVer build-metadata `+` suffixes) matching either patched "
        "`1.5.x` (`major == 1`, `minor == 5`, `patch >= 4`) or stable `>= 1.6.1` "
        "(`(major, minor, patch) >= (1, 6, 1)`)",
        "`CVE-2026-135844` (`GHSA-ffh6-8jcg-cjmw`, medium — unbounded reads parsing `/etc/passwd` "
        "when `HOME` is unset) was fixed in both `1.5.4` and `1.6.0`, whereas `1.6.0-rc.1` through "
        "`1.6.0` remain affected by `CVE-2026-151720` (`GHSA-xvf6-j2xc-68w3`, high — `tmpcopyup`, "
        "fixed in stable `1.5.4` and `1.6.1`), and all prerelease and build-metadata suffixes "
        "(such as `1.6.0-rc.1`, `1.6.1-rc.1`, and `1.5.4+build.1`) are excluded",
        "verify the actual bundled `runc` version satisfies this stable branch-aware predicate "
        "(`MAJOR.MINOR.PATCH` with optional leading `v`, stable `1.5.x` with `patch >= 4`, or "
        "stable `>= 1.6.1`, zero prerelease or build-metadata suffix)",
    )
    _assert_has(
        adr,
        "Hardened Guest Verification Contract (2026-12-26):",
        "never omits independent out-of-band owner confirmation or an approved `L11` maintenance "
        "window",
        "never relies on mere rule counts",
        "`14` broker-port denies at weights `300`–`306` with exact direction-specific protocol "
        "and port fields relative to the VM (`Direction=Inbound`, `Protocol=TCP`, "
        "`LocalPort=<broker_port>`, `RemotePort=Any`; `Direction=Outbound`, `Protocol=TCP`, "
        "`LocalPort=Any`, `RemotePort=<broker_port>` across all `7` forbidden ports — rejecting "
        "transposed `LocalPort`/`RemotePort` assignments)",
        "outbound host-gateway deny to `192.168.77.1` at weight `200`",
        "conditional inbound stateful SSH allow at weight `250`",
        "`3` named Windows Defender Firewall block rules enabled in `-PolicyStore ActiveStore` "
        "with `Action=Block`, applicable to the active profile bound to "
        "`vEthernet (SOTA-Internal)` (`Get-NetConnectionProfile`), profile `Enabled=True`, and "
        "affirmative ActiveStore enforcement confirmed strictly by `EnforcementStatus` containing "
        "solely `Full` (`1`) — never substituting `PrimaryStatus == OK` (general health only) — "
        "rejecting missing, mixed, or non-full enforcement states including `InactiveProfile` "
        "(`5`) and `LocalFirewallRulesDisallowed` (`16`)",
        "`Block-SOTA-VM-Broker-Ports-In` (`Direction=Inbound`, `Protocol=TCP`, `LocalPort` = "
        "`{4001, 4002, 7496, 7497, 8796, 8798, 9223}`, `RemotePort=Any`, `LocalAddress=Any`, "
        "`RemoteAddress=192.168.77.0/24` or `192.168.77.2`, "
        '`InterfaceAlias="vEthernet (SOTA-Internal)"`)',
        "`Block-SOTA-VM-Broker-Ports-Out` (`Direction=Outbound`, `Protocol=TCP`, "
        "`LocalPort=Any`, `RemotePort` = `{4001, 4002, 7496, 7497, 8796, 8798, 9223}`, "
        "`LocalAddress=Any`, `RemoteAddress=192.168.77.0/24` or `192.168.77.2`, "
        '`InterfaceAlias="vEthernet (SOTA-Internal)"`)',
        "`Block-SOTA-VM-To-Host-Gateway` (`Direction=Inbound`, `Protocol=TCP`, `LocalPort=Any`, "
        "`RemotePort=Any`, `LocalAddress=192.168.77.1`, `RemoteAddress=192.168.77.0/24` or "
        '`192.168.77.2`, `InterfaceAlias="vEthernet (SOTA-Internal)"`)',
        "exact anchored endpoint check (`192.168.77.2:22` exact, rejecting prefix collisions such "
        "as longer port suffixes like `:2222`)",
        "run **both** global `sshd -T` and connection-specific "
        "`sshd -T -C user=sota,host=192.168.77.1,addr=192.168.77.1,laddr=192.168.77.2,lport=22`",
        "exact `listenaddress 192.168.77.2:22` with zero additional `listenaddress` lines",
        "the complete effective `allowusers` output set equal to the approved singleton "
        "`allowusers sota@192.168.77.1` with zero additional `allowusers` lines or accounts",
        "`usedns no`",
        "`passwordauthentication no` (explicitly rejecting `passwordauthentication yes`)",
        "`kbdinteractiveauthentication no`",
        "`authenticationmethods publickey`",
        "`permitrootlogin no`",
        "`allowtcpforwarding local`",
        "`allowstreamlocalforwarding no`",
        "`allowagentforwarding no`",
        "`x11forwarding no`",
        "inspect the active `sshd_config` and all included drop-in files (`Include`, including "
        "`sshd_config.d/*.conf`) to confirm zero conditional `Match`, `AllowUsers`, "
        "`AllowGroups`, or `PasswordAuthentication yes` clauses can admit any account other than "
        "`sota@192.168.77.1` or weaken key-only authentication",
        "fail closed if any `localforward`, `remoteforward`, or `dynamicforward` line is present",
        "`forwardagent no`, `forwardx11 no`, and `tunnel false`",
        "short port mappings (such as `3000:3000`) on user-defined bridge networks do not inherit "
        "Docker daemon `ip`",
        "`#clear Unattended-Upgrade::Allowed-Origins;` and "
        "`#clear Unattended-Upgrade::Origins-Pattern;`",
        "`apt-config dump Unattended-Upgrade::Allowed-Origins` and "
        "`apt-config dump Unattended-Upgrade::Origins-Pattern`",
        "`4` held packages: `docker-ce`, `docker-ce-cli`, `containerd.io`, "
        "`docker-compose-plugin`, never letting bare `wc -l` succeed on `0`",
        "confirm `docker-buildx-plugin` is absent",
        "never using `grep -qv`, which succeeds on mixed output",
        '`Health == "healthy"` on `grafana`, `postgres`, and `mlflow`',
        "`otel-collector` defines no Docker `healthcheck` in `configs/observability/compose.yaml`",
        "Trivy exits `0` by default even when findings exist and returns a configured valid "
        "portable nonzero `--exit-code` in `1`–`125` on findings (`--exit-code 1` is this "
        "repository's convention for failing gates; values such as `256` wrap to `0` under "
        "POSIX/Go `os.Exit`)",
    )
    evidence = adr.partition("\n## Primary-Source Evidence\n")[2]
    for fact in (
        "https://canonical.com/legal/intellectual-property-policy",
        "Ubuntu Server is a multi-license aggregate across its component packages, "
        "not uniformly `GPL-2.0-only`.",
        "https://github.com/evidence-dev/evidence/releases/tag/%40evidence-dev/evidence%4040.1.8",
        "`@evidence-dev/evidence@40.1.8`, `MIT`, `2026-02-06T16:08:58Z`, not `universal-sql@3.0.1`",
        "Release `published_at` is `2026-12-19T09:09:59Z`; the archive "
        "`ollama-linux-amd64.tar.zst` has `updated_at` `2026-12-19T20:51:16Z`",
        "returns a configured valid portable nonzero `--exit-code` in `1`–`125` on findings "
        "(`--exit-code 1` is this repository's convention for failing gates; values such as "
        "`256` wrap to `0` under POSIX/Go `os.Exit`)",
        "`#clear Unattended-Upgrade::Allowed-Origins;` and "
        "`#clear Unattended-Upgrade::Origins-Pattern;`",
        "requires a stable release (zero prerelease suffix) matching `1.5.x` (`major == 1`, "
        "`minor == 5`, `patch >= 4`) or `>= 1.6.1` (`CVE-2026-135844` was fixed in `1.5.4` "
        "and `1.6.0`, whereas `1.6.0-rc.1` through `1.6.0` remain affected by `CVE-2026-151720`",
    ):
        assert fact in evidence, f"ADR-0010 evidence lacks: {fact}"


def test_guest_versions_are_pinned_and_match_the_adr() -> None:
    _check_guest_pins(L10_L11["sota_harness_vm"], ADR)


def test_containerd_upgrade_is_tracked() -> None:
    _check_containerd_upgrade(L10_L11["sota_harness_vm"], ADR)


def test_sovereign_viz_candidates_are_recorded_and_match_the_adr() -> None:
    _check_sovereign_viz_candidates(L10_L11["sovereign_viz_candidates"], ADR)


def test_hardened_guest_verification_contract_is_preserved() -> None:
    _check_hardened_guest_verification(ADR)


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
        "amendment of `ADR-0010` written and tested against the live VM once `SOTA-Harness-VM` "
        "exists.",
        "It listens on `127.0.0.1:6768` of the virtual machine only, so it adds zero non-loopback "
        "listeners.",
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
            f"for `v1.4.319`: `{ORCA_ARCHIVE_SIZE}` bytes and SHA-256 `{ORCA_ARCHIVE_SHA256}`",
            "the release actually installed must be verified against its own checksums.",
        ),
        "Loopback and zero-bots boundary:": (
            "Strictly `127.0.0.1:6768` inside `SOTA-Harness-VM` (zero non-loopback listeners, zero "
            "Hyper-V ACL allow rules, zero Tailscale on `SOTA-Harness-VM`, and zero changes to the "
            "SSH exception) with `target_ecosystem_front_door_bots = 0`",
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
    assert (tag, cells[1:3]) == ("v1.4.319", ["MIT", "`1.4.319`"])
    # Exactly these four public sources, so no link to a source file under `src/` is left.
    assert re.findall(r"\]\(([^)]+)\)", cells[0]) == ORCA_EVIDENCE
    assert "/blob/v1.4.319/src/" not in " ".join(cells)
    for fact in (
        "Released 2026-12-22T11:31:19Z.",
        f"`{ORCA_ARCHIVE_SIZE}` bytes",
        f"`{ORCA_ARCHIVE_SHA256}` matches `orca-server-sha256sums.txt` and GitHub.",
        "Not installed or run yet.",
        "Rejected: Option B, a non-loopback or Tailscale listener on the virtual machine, and "
        "Option C, a plain SSH target of the Mac's Orca,",
        "The operational runbook is deferred.",
    ):
        assert fact in cells[3], f"Evidence row of stablyai/orca lacks: {fact}"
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
        ("Candidate metadata only;", "Deployed by default;"),
        ('duckdb = { version = "2.0.1"', 'duckdb = { version = "2.0.2"'),
        ('pg_duckdb = { version = "1.2.3"', 'pg_duckdb = { version = "1.2.4"'),
        ('perspective = { version = "5.13.1"', 'perspective = { version = "5.13.2"'),
        ('jupyterlab = { version = "4.7.0"', 'jupyterlab = { version = "4.7.1"'),
    ],
)
def test_an_edited_comment_in_the_manifest_table_is_refused(old: str, new: str) -> None:
    assert MANIFEST_TEXT.count(old) == 1
    assert _reviewed_digest(ADR, ADR_0003, MANIFEST_TEXT.replace(old, new)) != REVIEWED_SHA256


def test_an_unreviewed_manifest_subtable_before_banned_packages_is_refused() -> None:
    injected = MANIFEST_TEXT.replace(
        "\n[banned_packages]",
        '\n[layers.L10_L11.unreviewed]\npin = "1.0.0"\n\n[banned_packages]',
    )
    with pytest.raises(AssertionError, match="L10_L11 manifest tables"):
        _reviewed_digest(ADR, ADR_0003, injected)


@pytest.mark.parametrize(
    ("candidate", "key", "value"),
    [
        ("duckdb", "version", "2.0.2"),
        ("duckdb", "spdx", "Apache-2.0"),
        ("duckdb", "published_utc", "2026-12-25T00:00:00Z"),
        ("pg_duckdb", "version", "1.2.4"),
        ("pg_duckdb", "embeds_duckdb", "1.5.6"),
        ("pg_duckdb", "glibc_vs_alpine_note", "compatible with Alpine"),
        ("pg_duckdb", "role_boundary_note", "grafana_ro has full access"),
        ("perspective", "version", "5.13.2"),
        ("perspective", "package", "perspective-python"),
        ("perspective", "widget_dependency", "none"),
        ("jupyterlab", "version", "4.7.1"),
        ("jupyterlab", "view_only_mode", "enabled_by_default"),
    ],
)
def test_a_changed_sovereign_viz_candidate_is_refused(candidate: str, key: str, value: str) -> None:
    viz = copy.deepcopy(L10_L11["sovereign_viz_candidates"])
    viz[candidate][key] = value
    with pytest.raises(AssertionError):
        _check_sovereign_viz_candidates(viz, ADR)


def test_sovereign_viz_cooldown_requires_next_utc_day_for_non_midnight_release() -> None:
    viz = L10_L11["sovereign_viz_candidates"]
    # Perspective was published 2026-12-16T13:55:39Z; date-only 2026-12-23 cannot prove cooldown.
    with pytest.raises(AssertionError, match="perspective has not cooled"):
        _check_sovereign_viz_candidates(viz, ADR, evidence_updated_at="2026-12-23")
    with pytest.raises(AssertionError, match="Not in the form YYYY-MM-DD"):
        _check_sovereign_viz_candidates(viz, ADR, evidence_updated_at="20261226")
    _check_sovereign_viz_candidates(viz, ADR, evidence_updated_at="2026-12-24")
    _check_sovereign_viz_candidates(viz, ADR, evidence_updated_at="2026-12-26")


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.5.3", False),
        ("1.5.4-rc.1", False),
        ("1.05.4", False),
        ("1.5.4+build.1", False),
        ("1.5.4", True),
        ("1.5.5", True),
        ("1.6.0-rc.1", False),
        ("1.6.0", False),
        ("1.6.1-rc.1", False),
        ("1.6.1", True),
        ("1.7.0", True),
        ("2.0.0-rc.1", False),
        ("2.0.0", True),
    ],
)
def test_runc_branch_aware_stable_remediation_predicate(version: str, expected: bool) -> None:
    assert _is_remediated_runc_version(version) is expected
    assert _is_remediated_runc_version(f"v{version}") is expected


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("never relies on mere rule counts", "relies on rule counts"),
        (
            "`Direction=Inbound`, `Protocol=TCP`, `LocalPort` = "
            "`{4001, 4002, 7496, 7497, 8796, 8798, 9223}`, `RemotePort=Any`",
            "`Direction=Inbound`, `Protocol=TCP`, `LocalPort=Any`, `RemotePort` = "
            "`{4001, 4002, 7496, 7497, 8796, 8798, 9223}`",
        ),
        (
            "`Direction=Outbound`, `Protocol=TCP`, `LocalPort=Any`, `RemotePort` = "
            "`{4001, 4002, 7496, 7497, 8796, 8798, 9223}`",
            "`Direction=Outbound`, `Protocol=TCP`, `LocalPort` = "
            "`{4001, 4002, 7496, 7497, 8796, 8798, 9223}`, `RemotePort=Any`",
        ),
        ("`LocalAddress=192.168.77.1`", "`LocalAddress=Any`"),
        ("`RemoteAddress=192.168.77.0/24`", "`RemoteAddress=Any`"),
        ('`InterfaceAlias="vEthernet (SOTA-Internal)"`', '`InterfaceAlias="Any"`'),
        ("longer port suffixes like `:2222`", "longer port suffixes"),
        ("exact `listenaddress 192.168.77.2:22`", "exact `listenaddress 192.168.77.2`"),
        (
            "`sshd -T -C user=sota,host=192.168.77.1,"
            "addr=192.168.77.1,laddr=192.168.77.2,lport=22`",
            "`sshd -T -C user=sota,addr=192.168.77.1,laddr=192.168.77.2,lport=22`",
        ),
        ("with zero additional `allowusers` lines or accounts", "among other `allowusers` lines"),
        ("`usedns no`, ", ""),
        ("`kbdinteractiveauthentication no`, ", ""),
        ("explicitly rejecting `passwordauthentication yes`", "matching key names"),
        ("do not inherit Docker daemon `ip`", "inherit Docker daemon `ip`"),
        (
            "`#clear Unattended-Upgrade::Allowed-Origins;` and "
            "`#clear Unattended-Upgrade::Origins-Pattern;`",
            "`#clear Unattended-Upgrade::Allowed-Origins;`",
        ),
        ("`4` held packages: `docker-ce`, `docker-ce-cli`, ", "`2` held packages: "),
        ("confirm `docker-buildx-plugin` is absent", "allow `docker-buildx-plugin`"),
        ("never using `grep -qv`", "using `grep -qv`"),
        ('`Health == "healthy"` on `grafana`, `postgres`, and `mlflow`', "four running containers"),
        ("valid portable nonzero `--exit-code` in `1`–`125`", "any nonzero `--exit-code`"),
        ("(`major == 1`, `minor == 5`, `patch >= 4`)", "(`1.5.4 <= v < 1.6.0`)"),
        (
            "whereas `1.6.0-rc.1` through `1.6.0` remain affected by `CVE-2026-151720`",
            "and `1.6.0` fixes both",
        ),
        ("not uniformly `GPL-2.0-only`.", "uniformly `GPL-2.0-only`."),
        ("rejecting transposed `LocalPort`/`RemotePort` assignments", "ignoring port fields"),
        (
            "enabled in `-PolicyStore ActiveStore` with `Action=Block`",
            "enabled with `Action=Block`",
        ),
        (
            "rejecting missing, mixed, or non-full enforcement states including "
            "`InactiveProfile` (`5`) and `LocalFirewallRulesDisallowed` (`16`)",
            "ignoring enforcement status",
        ),
        (
            "strictly by `EnforcementStatus` containing solely `Full` (`1`)",
            "by `PrimaryStatus == OK`",
        ),
        ("all included drop-in files (`Include`, including `sshd_config.d/*.conf`)", "main config"),
        ("zero conditional `Match`, `AllowUsers`, `AllowGroups`", "only `sota` `Match`"),
    ],
)
def test_a_weakened_hardened_guest_verification_is_refused(old: str, new: str) -> None:
    assert old in ADR
    with pytest.raises(AssertionError):
        _check_hardened_guest_verification(ADR.replace(old, new))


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
        ("download/v0.40.25/sha256sum.txt", "download/v0.40.22/sha256sum.txt"),
        ("and Ollama below are pins.", "and Ollama below are candidates."),
        ("1d4ef99` and not installed", f"1d4ef99` or `{'a' * 64}` and not installed"),
        ("| [moby/moby](", f"{OLD_ROW}| [moby/moby]("),
        ("| MIT | `0.40.25` |", "| MIT | `0.40.22` |"),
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
