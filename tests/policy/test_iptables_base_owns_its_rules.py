from __future__ import annotations

from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_INIT_SCRIPT = _REPO / "router" / "system" / "init.d" / "iptables-base"


@pytest.fixture(scope="module")
def script_lines() -> list[str]:
    assert _INIT_SCRIPT.is_file(), f"missing {_INIT_SCRIPT}"
    return _INIT_SCRIPT.read_text(encoding="utf-8").split("\n")


def test_init_script_has_no_crlf():
    assert (
        b"\r" not in _INIT_SCRIPT.read_bytes()
    ), "CR bytes in an OpenRC init script break the shebang"


def test_boot_window_permit_is_inserted_below_the_guard_chains(script_lines):
    body = "\n".join(script_lines)
    assert "iptables -I FORWARD 1" not in body
    assert "post_admin:boot_window_permit" in body


def test_arp_pin_dispatch_is_restored_after_each_arp_flush(script_lines):
    code_lines = [ln for ln in script_lines if not ln.lstrip().startswith("#")]
    code = "\n".join(code_lines)
    assert "arptables -F INPUT" not in code
    assert "ebtables -F FORWARD" not in code
    skeleton = (_REPO / "router" / "system" / "nftables" / "gadnet.nft").read_text(
        encoding="utf-8"
    )
    assert "GADNET_ARP_PIN" in skeleton


def test_start_emits_the_reset_event_through_a_bounded_fifo_write(script_lines):
    body = "\n".join(script_lines)
    assert '_ib_emit_event "firewall.base.reset"' in body
    helper = body.split("_ib_emit_event() {", 1)[1].split("}", 1)[0]
    assert "_ib_bounded" in helper and "/run/gadnet/events.fifo" in helper

    from api.network.zones.manager import ZoneManager

    assert ZoneManager.FIREWALL_RESET_EVENT == "firewall.base.reset"
