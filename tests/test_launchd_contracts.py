"""Contract tests for the macOS LaunchAgent templates of Orca and XERJ (ADR-0003, ADR-0006)."""

import os
import plistlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any
from xml.etree import ElementTree
from xml.parsers.expat import ExpatError

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ORCA = "com.stablyai.orca.serve"
NODE = "org.xerj.node-sota-harness"
# launchd expands neither $HOME nor ~, so the owner puts the absolute path here.
HOME = "REPLACE_WITH_HOME"
XERJ_FILES = f"{HOME}/.local/share/xerj"
HARDENING: dict[str, Any] = {
    "LimitLoadToSessionType": "Aqua",
    "ProcessType": "Background",
    "LowPriorityIO": True,
    "AbandonProcessGroup": False,
    "ThrottleInterval": 30,
}


def _agent(label: str, arguments: list[str], **extra: Any) -> dict[str, Any]:
    log = f"{HOME}/Library/Logs/{label}.log"
    return {
        "Label": label,
        "ProgramArguments": arguments,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "StandardOutPath": log,
        "StandardErrorPath": log,
        **HARDENING,
        **extra,
    }


# The complete content of each template, so an unknown key or argument is an error too.
AGENTS = {
    ORCA: _agent(
        ORCA,
        [
            "/Applications/Orca.app/Contents/Resources/bin/orca",
            "serve",
            *("--port", "6768"),
            *("--bind", "REPLACE_WITH_TAILSCALE_IP"),
            "--no-pairing",
            "--refuse-public",
        ],
        EnvironmentVariables={
            "ORCA_USER_DATA_PATH": f"{HOME}/Library/Application Support/orca",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        },
        ExitTimeOut=90,
    ),
    NODE: _agent(
        NODE,
        [
            f"{HOME}/.local/bin/xerj",
            *("--bind", "127.0.0.1"),
            *("--port", "9210"),
            *("--config", f"{XERJ_FILES}/xerj.sota-harness.toml"),
            *("--data-dir", f"{XERJ_FILES}/sota-harness-data"),
            "--no-auto-port",
            *("--embed-mode", "proxy"),
            *("--shutdown-timeout", "30"),
        ],
        EnvironmentVariables={
            "XERJ_AUTO_PORT": "0",
            "XERJ_EMBED_MODE": "proxy",
            "XERJ_SHUTDOWN_TIMEOUT_SECS": "30",
        },
        ExitTimeOut=45,
        StandardErrorPath=f"{XERJ_FILES}/sota-harness-data/node.err.log",
        WorkingDirectory=f"{XERJ_FILES}/sota-harness-data",
    ),
}
FORBIDDEN_PORTS = tomllib.loads((REPO_ROOT / "UPSTREAM_MANIFEST.toml").read_text(encoding="utf-8"))[
    "layers"
]["L10_L11"]["forbidden_ports"]
# These apply to the whole file, because people also copy commands from the comments.
FORBIDDEN_TEXT = {
    "home path": r"/(?:Users|home)/|~[A-Za-z0-9_]",
    "email or login": r"[\w.+-]+@[\w-]",
    "shared temp folder": r"/tmp\b",  # noqa: S108
    # Only loopback and the Tailscale range. Rejects other IPv4 and non-loopback/wildcard IPv6.
    "address": (
        r"(?<![\d.])(?!127\.0\.0\.1(?!\d|\.\d)|100\.64\.0\.0/10(?!\d))\d+(?:\.\d+){3}"
        r"|(?<![0-9A-Fa-f:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}(?![0-9A-Fa-f:])"
        r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){6}\d+(?:\.\d+){3}"
        r"|(?<![0-9A-Fa-f:])(?!::1(?![0-9A-Fa-f:/]|\.\d)|::1/128(?![0-9A-Fa-f:/]|\.\d))"
        r"(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?::"
        r"(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?(?![0-9A-Fa-f:])"
    ),
    "broker port": rf"(?<!\d)(?:{'|'.join(map(str, FORBIDDEN_PORTS))})(?!\d)",
    "no authentication": r"--insecure|(?<![\w-])-k\b",
    "write tools": r"--allow-writes",
}


def _read(label: str) -> str:
    # ASCII only, so no look-alike letter can hide in a file.
    path = REPO_ROOT / "configs" / "launchd" / f"{label}.plist.template"
    return path.read_text(encoding="ascii")


def _typed(value: Any) -> bytes:
    """Return the XML form, because in Python `True == 1` and `30 == 30.0`."""
    return plistlib.dumps(value)


def _errors(label: str, text: str) -> set[str]:
    """Return the broken text rules and the keys that are missing, wrong, unknown, or repeated."""
    errors = {name for name, pattern in FORBIDDEN_TEXT.items() if re.search(pattern, text)}
    try:
        plist = plistlib.loads(text.encode(), fmt=plistlib.FMT_XML)
    except (ExpatError, ValueError):
        return errors | {"XML"}
    # plistlib keeps the last of two equal keys without an error. It also refuses entities, so the
    # second parser never sees one.
    for element in ElementTree.fromstring(text).iter("dict"):  # noqa: S314
        keys = [key.text or "" for key in element.findall("key")]
        errors |= {f"repeated {key}" for key in keys if keys.count(key) > 1}
    expected = AGENTS[label]
    errors |= plist.keys() ^ expected.keys()
    shared = plist.keys() & expected.keys()
    return errors | {key for key in shared if _typed(plist[key]) != _typed(expected[key])}


def _changed(label: str, **change: Any) -> str:
    return plistlib.dumps(plistlib.loads(_read(label).encode()) | change).decode()


def test_launchd_folder_has_only_the_two_reviewed_templates() -> None:
    # A Git hook sets GIT_* variables, which could point git at another repository.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    listed = subprocess.check_output(
        ["git", "ls-files", "-s", "--", "configs/launchd"], cwd=REPO_ROOT, env=env, text=True
    )
    files = {line.split("\t")[1]: line.split()[0] for line in listed.splitlines()}
    assert files == {f"configs/launchd/{label}.plist.template": "100644" for label in AGENTS}


@pytest.mark.parametrize("label", AGENTS)
def test_template_has_exactly_the_reviewed_content(label: str) -> None:
    assert _errors(label, _read(label)) == set()


def _decoded_strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*_decoded_strings(k), *_decoded_strings(v))]
    if isinstance(value, list):
        return [s for item in value for s in _decoded_strings(item)]
    return [value] if isinstance(value, str) else []


@pytest.mark.skipif(sys.platform != "darwin", reason="plutil exists only on macOS")
@pytest.mark.parametrize("label", AGENTS)
def test_filled_in_template_passes_plutil(label: str, tmp_path: Path) -> None:
    text = _read(label).replace(HOME, str(tmp_path)).replace("REPLACE_WITH_TAILSCALE_IP", "::1")
    # The instructions name every placeholder, and nothing else is left to fill in.
    assert "REPLACE_WITH" not in text
    parsed = plistlib.loads(text.encode(), fmt=plistlib.FMT_XML)
    assert all("REPLACE_WITH" not in s for s in _decoded_strings(parsed))
    copy = tmp_path / f"{label}.plist"
    copy.write_text(text, encoding="utf-8")
    res = subprocess.run(["/usr/bin/plutil", "-lint", str(copy)], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


def test_encoded_placeholder_is_found_after_parsing() -> None:
    encoded = _read(NODE).replace("REPLACE_WITH_HOME", "REPLACE&#95;WITH_HOME", 1)
    parsed = plistlib.loads(encoded.encode(), fmt=plistlib.FMT_XML)
    assert any("REPLACE_WITH" in s for s in _decoded_strings(parsed))


def test_templates_agree_with_the_documented_commands() -> None:
    adr = next((REPO_ROOT / "docs" / "adrs").glob("ADR-0003-*.md")).read_text(encoding="utf-8")
    orca = " ".join(AGENTS[ORCA]["ProgramArguments"][1:])
    assert f"`orca {orca.replace('REPLACE_WITH_TAILSCALE_IP', '<tailscale-ip>')}`" in adr
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    node_base = " ".join(AGENTS[NODE]["ProgramArguments"][1:9]).replace(HOME, "~")
    assert f"\nxerj service install --name sota-harness {node_base}\n" in readme
    assert AGENTS[NODE]["ProgramArguments"][9:] == [
        "--no-auto-port",
        "--embed-mode",
        "proxy",
        "--shutdown-timeout",
        "30",
    ]
    assert AGENTS[NODE]["EnvironmentVariables"] == {
        "XERJ_AUTO_PORT": "0",
        "XERJ_EMBED_MODE": "proxy",
        "XERJ_SHUTDOWN_TIMEOUT_SECS": "30",
    }


@pytest.mark.parametrize("label", AGENTS)
def test_every_missing_key_is_found(label: str) -> None:
    for key in AGENTS[label]:
        plist = plistlib.loads(_read(label).encode())
        del plist[key]
        assert _errors(label, plistlib.dumps(plist).decode()) == {key}


@pytest.mark.parametrize("label", AGENTS)
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("LimitLoadToSessionType", "Background"),
        ("LimitLoadToSessionType", ["Aqua", "Background"]),
        ("ProcessType", "Interactive"),
        ("LowPriorityIO", False),
        ("LowPriorityIO", 1),
        ("AbandonProcessGroup", True),
        ("AbandonProcessGroup", 0),
        ("ThrottleInterval", 0),
        ("ThrottleInterval", 10),
        ("ThrottleInterval", 30.0),
        ("ThrottleInterval", "30"),
        ("RunAtLoad", False),
        ("KeepAlive", True),
        ("StandardOutPath", "/dev/null"),
        ("StandardErrorPath", "~/Library/Logs/agent.log"),
        # Unknown keys. launchd runs `Program` instead of the first program argument.
        ("Program", "/bin/sh"),
        ("UserName", "root"),
        ("EnvironmentVariables", {"XERJ_AUTH": "ApiKey x"}),
    ],
)
def test_a_weaker_or_unknown_value_is_found(label: str, key: str, value: object) -> None:
    assert _errors(label, _changed(label, **{key: value})) == {key}


@pytest.mark.parametrize("label", AGENTS)
def test_every_missing_or_added_argument_is_found(label: str) -> None:
    arguments = AGENTS[label]["ProgramArguments"]
    for i in range(len(arguments)):
        fewer = arguments[:i] + arguments[i + 1 :]
        assert _errors(label, _changed(label, ProgramArguments=fewer)) == {"ProgramArguments"}
    more = [*arguments, "--verbose"]
    assert _errors(label, _changed(label, ProgramArguments=more)) == {"ProgramArguments"}


@pytest.mark.parametrize(
    ("label", "old", "new", "error"),
    [
        (ORCA, "REPLACE_WITH_TAILSCALE_IP", "0.0.0.0", "address"),  # noqa: S104
        (ORCA, "REPLACE_WITH_TAILSCALE_IP", "192.168.1.20", "address"),
        (ORCA, "REPLACE_WITH_TAILSCALE_IP", "100.64.1.20", "address"),
        (ORCA, "REPLACE_WITH_TAILSCALE_IP", "::", "address"),
        (ORCA, "--refuse-public", "--allow-public", None),
        (ORCA, "--no-pairing", "--mobile-pairing", None),
        (NODE, "127.0.0.1", "0.0.0.0", "address"),  # noqa: S104
        (NODE, "127.0.0.1", "localhost", None),
        (NODE, "9210", "9200", None),
        (NODE, "--no-auto-port", "--auto-port", None),
        (NODE, "proxy", "neural", None),
        (NODE, "30", "60", None),
    ],
)
def test_a_changed_service_argument_is_found(
    label: str, old: str, new: str, error: str | None
) -> None:
    arguments = AGENTS[label]["ProgramArguments"]
    assert old in arguments
    text = _changed(label, ProgramArguments=[new if arg == old else arg for arg in arguments])
    assert _errors(label, text) == {"ProgramArguments"} | ({error} if error else set())


@pytest.mark.parametrize("label", AGENTS)
@pytest.mark.parametrize(
    ("text", "error"),
    [
        # Split, because no tracked file may have a personal home path in it, not even a test.
        ("/Us" + "ers/someone/Library/Logs", "home path"),
        ("/ho" + "me/someone", "home path"),
        ("~someone/Library/Logs", "home path"),
        ("someone" + "@example.com", "email or login"),
        ("/tmp/agent.log", "shared temp folder"),  # noqa: S108
        ("/private/tmp/agent.log", "shared temp folder"),
        ("0.0.0.0", "address"),  # noqa: S104
        ("100.101.102.103", "address"),
        ("::", "address"),
        ("[::]", "address"),
        ("http://[::]:9210/", "address"),
        ("::0", "address"),
        ("0:0:0:0:0:0:0:0", "address"),
        ("::ffff:0.0.0.0", "address"),
        ("::ffff:127.0.0.1", "address"),
        ("0:0:0:0:0:ffff:127.0.0.1", "address"),
        ("fe80::1", "address"),
        ("2001:db8::1", "address"),
        ("127.0.0.1.2", "address"),
        ("::1.2.3.4", "address"),
        ("127.0.0.1:4001", "broker port"),
        ("127.0.0.1:4002", "broker port"),
        ("127.0.0.1:7496", "broker port"),
        ("127.0.0.1:7497", "broker port"),
        ("127.0.0.1:8796", "broker port"),
        ("127.0.0.1:8798", "broker port"),
        ("127.0.0.1:9223", "broker port"),
        ("--insecure", "no authentication"),
        ("-k", "no authentication"),
        ("--allow-writes", "write tools"),
    ],
)
def test_forbidden_text_is_found_in_arguments_and_comments(
    label: str, text: str, error: str
) -> None:
    arguments = [*AGENTS[label]["ProgramArguments"], text]
    changed = _changed(label, ProgramArguments=arguments)
    assert _errors(label, changed) == {"ProgramArguments", error}
    # XML doesn't allow two hyphens in a comment, so a long flag there breaks the file as well.
    invalid = {"XML"} if "--" in text else set()
    assert _errors(label, _read(label).replace("<!--", f"<!-- {text}", 1)) == {error} | invalid


@pytest.mark.parametrize(
    "env",
    [
        {"XERJ_AUTO_PORT": "1", "XERJ_EMBED_MODE": "proxy", "XERJ_SHUTDOWN_TIMEOUT_SECS": "30"},
        {"XERJ_AUTO_PORT": "true", "XERJ_EMBED_MODE": "proxy", "XERJ_SHUTDOWN_TIMEOUT_SECS": "30"},
        {"XERJ_AUTO_PORT": "0", "XERJ_EMBED_MODE": "neural", "XERJ_SHUTDOWN_TIMEOUT_SECS": "30"},
        {"XERJ_AUTO_PORT": "0", "XERJ_EMBED_MODE": "auto", "XERJ_SHUTDOWN_TIMEOUT_SECS": "30"},
        {"XERJ_AUTO_PORT": "0", "XERJ_EMBED_MODE": "proxy", "XERJ_SHUTDOWN_TIMEOUT_SECS": "60"},
        {"XERJ_AUTO_PORT": "0", "XERJ_EMBED_MODE": "proxy"},
        {"XERJ_EMBED_MODE": "proxy", "XERJ_SHUTDOWN_TIMEOUT_SECS": "30"},
        {},
    ],
)
def test_node_environment_overrides_are_found(env: dict[str, str]) -> None:
    assert _errors(NODE, _changed(NODE, EnvironmentVariables=env)) == {"EnvironmentVariables"}


def test_node_separates_private_stderr_and_exceeds_shutdown_budget() -> None:
    assert AGENTS[NODE]["StandardErrorPath"] != AGENTS[NODE]["StandardOutPath"]
    shutdown = int(AGENTS[NODE]["EnvironmentVariables"]["XERJ_SHUTDOWN_TIMEOUT_SECS"])
    args = AGENTS[NODE]["ProgramArguments"]
    assert args[args.index("--shutdown-timeout") + 1] == str(shutdown)
    assert AGENTS[NODE]["ExitTimeOut"] > shutdown
    assert _errors(NODE, _changed(NODE, StandardErrorPath=AGENTS[NODE]["StandardOutPath"])) == {
        "StandardErrorPath"
    }
    for timeout in (5, shutdown):
        assert _errors(NODE, _changed(NODE, ExitTimeOut=timeout)) == {"ExitTimeOut"}
    plist = plistlib.loads(_read(NODE).encode())
    del plist["ExitTimeOut"]
    assert _errors(NODE, plistlib.dumps(plist).decode()) == {"ExitTimeOut"}


@pytest.mark.parametrize(
    "env",
    [
        {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        {
            "ORCA_USER_DATA_PATH": f"{HOME}/Library/Application Support/orca-alt",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        },
        {"ORCA_USER_DATA_PATH": "", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        {},
    ],
)
def test_orca_profile_override_is_found(env: dict[str, str]) -> None:
    assert _errors(ORCA, _changed(ORCA, EnvironmentVariables=env)) == {"EnvironmentVariables"}


@pytest.mark.parametrize("label", AGENTS)
@pytest.mark.parametrize(
    "text",
    [
        "::1",
        "[::1]",
        "http://[::1]:9210/",
        "::1/128",
        "Only listens on 127.0.0.1.",
        "Or ::1.",
        "in 100.64.0.0/10.",
        "Uses ::1/128.",
    ],
)
def test_permitted_addresses_and_sentence_punctuation_are_accepted_in_comments(
    label: str, text: str
) -> None:
    assert _errors(label, _read(label).replace("<!--", f"<!-- {text}", 1)) == set()


@pytest.mark.parametrize("label", AGENTS)
def test_a_repeated_key_or_broken_xml_is_found(label: str) -> None:
    text = _read(label)
    key = "  <key>ProcessType</key>\n"
    repeated = text.replace(key, f"{key}  <string>Interactive</string>\n{key}")
    assert _errors(label, repeated) == {"repeated ProcessType"}
    assert _errors(label, text.replace("</plist>", "")) == {"XML"}
