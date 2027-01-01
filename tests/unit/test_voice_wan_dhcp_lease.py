import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import wan_dhcp_lease
from api.admin.voice.assistant_session import direct_request, informational_reply
from api.admin.voice.status_reads import read_status

_ACTION = "get_wan_dhcp_lease"


def _root_parser():
    wrapper = Path(__file__).resolve().parents[2] / "scripts/security/gadnet-priv.sh"
    source = wrapper.read_text(encoding="utf-8").split("<<'PYWANDHCP'\n", 1)[1]
    return source.split("\nsignal.alarm(2)", 1)[0]


def _packet(fields, *, overload=b""):
    header = bytearray(240)
    header[0] = 2
    header[16:20] = bytes([192, 0, 2, 9])
    header[236:240] = bytes.fromhex("63825363")
    header[108 : 108 + len(overload)] = overload
    return bytes(header) + fields


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        (_packet(b"\x35\x01\x05\x33\x04\xff\xff\xff\xff\xff"), 0xFFFFFFFF),
        (
            _packet(
                b"\x35\x01\x05\x34\x01\x01\xff",
                overload=b"\x33\x04\x00\x00\x0e\x10\xff",
            ),
            3600,
        ),
        (_packet(b"\x35\x01\x02\x33\x04\x00\x00\x0e\x10\xff"), None),
        (_packet(b"\x35\x01\x05\x33\x04\x00\x00"), None),
        (_packet(b"\x35\x01\x05\x33\x04\x00\x00\x00\x00\xff"), None),
    ],
)
def test_root_dhcp_decoder_requires_ack_and_sane_single_lease(packet, expected):
    probe = _root_parser() + f"""
try:
    print(json.dumps(decode_lease({packet!r})))
except ValueError:
    print("null")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-"],
        input=probe,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert json.loads(result.stdout) == (
        ["192.0.2.9", expected] if expected is not None else None
    )


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        ("pl", "Kiedy wygasa dzierżawa DHCP na WAN?"),
        ("pl", "Jak długo jest ważna dzierżawa DHCP na WAN-ie?"),
        ("en", "When does the WAN DHCP lease expire?"),
        ("en", "How long does my WAN DHCP lease last?"),
    ],
)
def test_dhcp_lease_question_has_direct_status_intent(language, prompt):
    identifier = uuid4()
    assert informational_reply(prompt, "admin", identifier, language) is None
    assert direct_request(prompt, "admin", identifier).operation == _ACTION


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_live_assignment_matches_finite_and_infinite_saved_lease(
    monkeypatch, language
):
    observed = datetime.now(UTC) - timedelta(minutes=5)
    record = {
        "status": "recorded",
        "interface": "eth0",
        "duration_seconds": 3600,
        "modified_at": observed.timestamp(),
        "address": "192.0.2.9",
        "server": "never include",
    }
    reader = AsyncMock(side_effect=lambda *_: json.dumps(record).encode())
    monkeypatch.setattr(wan_dhcp_lease.privileged, "_run_async", reader)
    monkeypatch.setattr(
        wan_dhcp_lease, "read_config", lambda: SimpleNamespace(mode="dhcp")
    )
    monkeypatch.setattr(
        wan_dhcp_lease,
        "_read_wan_ipv4_subnet",
        AsyncMock(return_value=("eth0", [{"local": record["address"]}])),
    )
    result = await read_status(_ACTION, language)
    assert result.success
    assert result.details["lease_status"] == "finite"
    assert result.details["lease_saved_at"] == observed.isoformat()
    assert (
        result.details["estimated_expiry"]
        == (observed + timedelta(hours=1)).isoformat()
    )
    assert "never include" not in repr(result)
    assert "3600" in result.message

    record["duration_seconds"] = 0xFFFFFFFF
    assert (await read_status(_ACTION, language)).details["lease_status"] == "unlimited"
    record["address"] = "192.0.2.8"
    mismatch = await read_status(_ACTION, language)
    assert (
        not mismatch.success and mismatch.details["lease_status"] == "address_mismatch"
    )
    assert reader.await_args.args == ("wan_dhcp_lease", [], None, 1.5)


async def test_saved_static_mode_and_read_failure_remain_distinct(monkeypatch):
    cfg = SimpleNamespace(mode="static")
    monkeypatch.setattr(wan_dhcp_lease, "read_config", lambda: cfg)
    reader = AsyncMock(side_effect=OSError)
    monkeypatch.setattr(wan_dhcp_lease.privileged, "_run_async", reader)
    assert (await read_status(_ACTION, "en")).details[
        "lease_status"
    ] == "not_applicable"
    reader.assert_not_awaited()

    cfg.mode = "dhcp"
    monkeypatch.setattr(
        wan_dhcp_lease, "_read_wan_ipv4_subnet", AsyncMock(return_value=None)
    )
    unavailable = await read_status(_ACTION, "en")
    assert not unavailable.success
    assert unavailable.details["lease_status"] == "unavailable"
