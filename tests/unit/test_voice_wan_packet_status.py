from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import wan_packet_status
from api.admin.voice.assistant_session import direct_request
from api.admin.voice.status_reads import read_status
from api.monitoring.network_diagnostics import InterfacePackets, WanPacketSample


@pytest.mark.parametrize(
    "phrase",
    [
        "Pokaż bieżący ruch na WAN",
        "Ile teraz pobiera router?",
        "Show current WAN traffic",
        "How fast is the WAN uploading?",
    ],
)
def test_wan_traffic_intent_selects_passive_read(phrase):
    command = direct_request(phrase, "admin", uuid4())
    assert command is not None and command.operation == "get_wan_live_traffic"


async def test_live_traffic_uses_actual_sample_time_and_keeps_wan_layers_separate(
    monkeypatch,
):
    first = WanPacketSample(
        "eth0",
        "ppp0",
        10.0,
        {
            "eth0": InterfacePackets(2, {}, 100, 100),
            "ppp0": InterfacePackets(3, {}, 100, 100),
        },
    )
    second = WanPacketSample(
        "eth0",
        "ppp0",
        11.25,
        {
            "eth0": InterfacePackets(2, {}, 1_250_100, 312_600),
            "ppp0": InterfacePackets(3, {}, 625_100, 156_350),
        },
    )
    observe = AsyncMock(return_value=(first, second))
    monkeypatch.setattr(wan_packet_status, "_observe_wan", observe)
    result = await read_status("get_wan_live_traffic", "en")
    assert result.success
    assert result.details == {
        "interval_ms": 1250,
        "interfaces": {
            "ppp0": {"download_bps": 4_000_000, "upload_bps": 1_000_000},
            "eth0": {"download_bps": 8_000_000, "upload_bps": 2_000_000},
        },
    }
    assert "1.25 seconds" in result.message and "receiving 4 Mbit/s" in result.message
    observe.assert_awaited_once_with(1.0)


@pytest.mark.parametrize(
    "event",
    ["reset", "recreated", "failover", "no_second", "missing_bytes", "clock", "idle"],
)
async def test_wan_traffic_rejects_invalid_deltas_but_reports_zero_for_idle(
    monkeypatch, event
):
    first = WanPacketSample(
        "eth0", "eth0", 10.0, {"eth0": InterfacePackets(2, {}, 100, 200)}
    )
    name = "eth1" if event == "failover" else "eth0"
    second = WanPacketSample(
        name,
        name,
        10.0 if event == "clock" else 11.0,
        {
            name: InterfacePackets(
                3 if event == "recreated" else 2,
                {},
                99 if event == "reset" else None if event == "missing_bytes" else 100,
                200,
            ),
        },
    )
    monkeypatch.setattr(
        wan_packet_status,
        "_observe_wan",
        AsyncMock(return_value=(first, None if event == "no_second" else second)),
    )
    result = await read_status("get_wan_live_traffic", "pl")
    assert result.success is (event == "idle")
    if event == "idle":
        assert result.details["interfaces"] == {
            "eth0": {"download_bps": 0, "upload_bps": 0}
        }
        assert result.message.count("eth0") == 1
    else:
        assert result.details["interval_ms"] is None
        assert "niedostępny" in result.message


@pytest.mark.parametrize(
    "phrase",
    [
        "Czy WAN gubi pakiety?",
        "Pokaż błędy na WAN",
        "Ile pakietów odrzuca WAN?",
        "Show WAN interface errors",
        "Is WAN dropping packets?",
    ],
)
def test_wan_packet_intent_is_distinct_from_addresses(phrase):
    session = uuid4()
    for prompt, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        (phrase, "get_wan_packet_status"),
    ):
        command = direct_request(prompt, "admin", session)
        assert command is not None
        assert command.operation == operation


@pytest.mark.parametrize("event", ["stable", "reset", "replacement", "failover"])
async def test_packet_counts_and_changes_preserve_interface_identity(
    monkeypatch, event
):
    counts = {"errors_in": 20, "errors_out": 1, "drops_in": 100, "drops_out": 0}
    old = WanPacketSample("eth0", "ppp0", 10.0, {"eth0": InterfacePackets(2, counts)})
    new = WanPacketSample(
        "eth0" if event != "failover" else "eth1",
        "ppp0",
        10.27,
        {
            "eth0" if event != "failover" else "eth1": InterfacePackets(
                3 if event == "replacement" else 2,
                {**counts, "errors_in": 22, "drops_in": 1 if event == "reset" else 105},
            )
        },
    )
    monkeypatch.setattr(
        wan_packet_status, "_observe_wan", AsyncMock(return_value=(old, new))
    )

    result = await read_status("get_wan_packet_status", "en")
    assert result.success
    assert result.details["interfaces"]["ppp0"] == {"counters": None, "changes": None}
    row = result.details["interfaces"][new.physical]
    assert row["counters"]["errors_in"] == 22
    if event == "stable":
        assert result.details["interval_ms"] == 270
        assert row["changes"] == {
            "errors_in": 2,
            "errors_out": 0,
            "drops_in": 5,
            "drops_out": 0,
        }
    else:
        assert row["changes"] is None
        assert "interval_ms" not in result.details
    assert (
        "packet loss across the connection requires a separate check" in result.message
    )


async def test_zero_on_a_shared_interface_is_reported_once(monkeypatch):
    counters = dict.fromkeys(("errors_in", "errors_out", "drops_in", "drops_out"), 0)
    sample = InterfacePackets(2, counters)
    first = WanPacketSample("eth0", "eth0", 20.0, {"eth0": sample})
    last = WanPacketSample("eth0", "eth0", 20.3, {"eth0": sample})
    monkeypatch.setattr(
        wan_packet_status, "_observe_wan", AsyncMock(return_value=(first, last))
    )
    result = await read_status("get_wan_packet_status", "pl")
    assert result.success
    assert list(result.details["interfaces"]) == ["eth0"]
    assert result.details["interfaces"]["eth0"]["changes"] == counters
    assert "błędy odbioru 0" in result.message


async def test_no_reading_is_unavailable_instead_of_zero(monkeypatch):
    monkeypatch.setattr(
        wan_packet_status,
        "sample_wan_packets",
        lambda: WanPacketSample("eth0", "eth0", 10.0, {}),
    )
    result = await read_status("get_wan_packet_status", "pl")
    assert not result.success and result.details == {}
    assert "niedostępny" in result.message
