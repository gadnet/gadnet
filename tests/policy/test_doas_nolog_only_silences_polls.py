from __future__ import annotations

import re
from pathlib import Path

DOAS = Path(__file__).resolve().parents[2] / "scripts" / "deployment" / "doas.conf"
RULE = re.compile(
    r"^permit\s+(?P<opts>(?:\w+\s+)*?)(?P<user>[\w-]+)\s+as\s+root\s+cmd\s+(?P<cmd>\S+)(?:\s+args(?P<args>.*))?$"
)


_RETIRED_FIREWALL_CMDS = re.compile(
    r"/(?:iptables|ip6tables|arptables|ipset|xtables-guard\.sh)(?:-\w+)?$"
)


def test_no_retired_iptables_or_ipset_permits_remain() -> None:
    offenders = [
        f"doas.conf:{r['line']} {r['cmd']}"
        for r in _rules()
        if _RETIRED_FIREWALL_CMDS.search(r["cmd"])
    ]
    assert not offenders, offenders


def _rules() -> list[dict]:
    out = []
    for n, line in enumerate(DOAS.read_text(encoding="utf-8").splitlines(), 1):
        m = RULE.match(line.strip())
        if m:
            out.append(
                {
                    "line": n,
                    "user": m.group("user"),
                    "nolog": "nolog" in m.group("opts").split(),
                    "cmd": m.group("cmd"),
                    "args": m.group("args"),
                }
            )
    return out


def test_every_nolog_permit_is_narrow_and_shadows_an_existing_broad_one() -> None:
    rules = _rules()
    nolog = [r for r in rules if r["nolog"]]
    assert nolog, "expected the read-only poller block"
    for r in nolog:
        assert (
            r["args"] is not None and r["args"].strip()
        ), f"doas.conf:{r['line']} nolog without args silences every use of {r['cmd']}"
        broad_before = [
            b
            for b in rules
            if b["user"] == r["user"]
            and b["cmd"] == r["cmd"]
            and b["args"] is None
            and b["line"] < r["line"]
        ]
        assert broad_before, (
            f"doas.conf:{r['line']} nolog permit for {r['cmd']} would GRANT, not "
            "just silence: no broad permit precedes it"
        )
