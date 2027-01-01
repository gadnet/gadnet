from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter import dnsmasq_fallback


@pytest.mark.parametrize(
    ("requested", "reported", "expected"),
    [
        ("", '"127.0.0.1#5354 10 0"\n', "inactive"),
        ("", '"192.0.2.9 1 0"\n', "other_upstreams"),
        ("server=192.0.2.9\n", '"127.0.0.1#5354 10 0"\n', "pending"),
        ("server=192.0.2.9\n", '"192.0.2.9#5355 10 0"\n', "pending"),
        ("server=192.0.2.9\nserver=2001:db8::9\n", '"192.0.2.9 1 0"\n', "partial"),
        (
            "server=192.0.2.9\nserver=2001:db8::9\n",
            '"192.0.2.9 1 0"\n"2001:db8::9 2 0"\n',
            "loaded",
        ),
        ("server=192.0.2.9\n", "", None),
    ],
)
async def test_dnsmasq_reports_loaded_servers_separately_from_file(
    tmp_path, monkeypatch, requested, reported, expected
):
    path = tmp_path / "fallback.servers"
    if requested:
        path.write_text(requested, encoding="utf-8")
    monkeypatch.setattr(dnsmasq_fallback, "_SERVERS_FILE", path)
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
        AsyncMock(return_value=(0, reported.encode("ascii"), b"")),
    )
    if expected is None:
        with pytest.raises(OSError):
            await dnsmasq_fallback.dnsmasq_fallback_state()
    else:
        assert await dnsmasq_fallback.dnsmasq_fallback_state() == expected
