from __future__ import annotations

import re
from pathlib import Path

import pytest

IPTABLES_BASE = (
    Path(__file__).resolve().parents[3]
    / "router"
    / "system"
    / "init.d"
    / "iptables-base"
)


@pytest.fixture(scope="module")
def script() -> str:
    return IPTABLES_BASE.read_text(encoding="utf-8")


def test_doq_server_port_env_declared(script: str) -> None:
    assert re.search(
        r'DOQ_SERVER_PORT="\$\{DOQ_SERVER_PORT:-853\}"',
        script,
    ), "DOQ_SERVER_PORT env declaration with :-853 default not found"


def test_base_doq_rejects_unmatched_traffic(script: str) -> None:
    for family in (4, 6):
        rules = [
            line
            for line in script.splitlines()
            if f"_ibn{family} $I " in line and "udp dport $doq" in line
        ]
        assert rules
        assert all("reject with " in line for line in rules)
    assert "DOQ_ENABLED" not in script


def test_base_doh_has_no_post_setup_listener_grant(script: str) -> None:
    assert "v4in_059" not in script
    lines = script.splitlines()
    grants = [index for index, line in enumerate(lines) if "v6in_044" in line]
    assert {lines[index - 1].strip() for index in grants} == {
        'if [ "$stage" != post_admin ]; then'
    }


def test_stage1_udp_853_unscoped(script: str) -> None:
    (rule,) = [line for line in script.splitlines() if "_ibn4 $I v4in_017 " in line]
    assert '"udp dport $doq"' in rule and "iifname" not in rule
