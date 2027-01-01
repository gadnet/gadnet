from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOAS = REPO / "scripts" / "deployment" / "doas.conf"
API = REPO / "router" / "api"


def _permits() -> list[tuple[str, tuple[str, ...]]]:
    out = []
    for line in DOAS.read_text(encoding="utf-8").splitlines():
        if not line.startswith("permit") or " cmd " not in line:
            continue
        rest = line.split(" cmd ", 1)[1].split()
        cmd, tail = rest[0], rest[1:]
        args = tuple(tail[1:]) if tail[:1] == ["args"] else ()
        out.append((cmd, args))
    return out


@pytest.mark.parametrize(
    "name",
    [
        "sysctl",
        "redis-cli",
        "systemctl",
        "lbu",
        "rmmod",
        "lsmod",
        "rc-update",
        "udevadm",
        "reboot",
        "shutdown",
        "poweroff",
        "halt",
        "openrc-shutdown",
        "ifconfig",
        "vconfig",
        "brctl",
        "wpa_passphrase",
        "tc",
        "unbound-control",
        "unbound-checkconf",
    ],
)
def test_no_args_less_permit(name):
    bare = [
        cmd for cmd, args in _permits() if cmd.rsplit("/", 1)[-1] == name and not args
    ]
    assert bare == []


def _doas_argv_literals() -> set[tuple[str, ...]]:
    found = set()
    for path in API.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.List) or len(node.elts) < 2:
                continue
            if not all(
                isinstance(e, ast.Constant) and isinstance(e.value, str)
                for e in node.elts
            ):
                continue
            values = tuple(e.value for e in node.elts)  # type: ignore[attr-defined]
            if values[0] == "doas" and values[1].rsplit("/", 1)[-1] in (
                "rc-update",
                "udevadm",
            ):
                found.add(values[1:])
    return found


def test_every_caller_matches_a_permit():
    allowed = {(cmd, *args) for cmd, args in _permits() if args}
    calls = _doas_argv_literals()
    assert calls, "no rc-update/udevadm caller found - the scan is broken"
    assert calls <= allowed, sorted(calls - allowed)
