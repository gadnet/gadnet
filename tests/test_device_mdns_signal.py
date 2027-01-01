from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from api.devices.manager import DeviceInfo, DeviceManager

_MAC = "00:11:22:33:44:55"
_IP = "192.0.2.5"


@pytest.mark.asyncio
class TestReadArpTableKeepsMdnsSignal:
    @pytest_asyncio.fixture
    def mock_db(self):
        with patch("api.devices.manager.db") as mock:
            mock.get = AsyncMock(return_value=None)
            mock.set = AsyncMock(return_value=True)
            mock.keys = AsyncMock(return_value=[])
            mock.sadd = AsyncMock(return_value=1)
            mock.zadd = AsyncMock(return_value=1)
            yield mock

    @staticmethod
    async def _fake_exec(cmd, **kwargs):
        if list(cmd)[:3] == ["ip", "neigh", "show"]:
            return 0, f"{_IP} dev br-lan lladdr {_MAC} REACHABLE\n", ""
        return 1, "", ""

    async def _run(self, device_manager, avahi_stdout: bytes | None, classify):
        async def _fake_subprocess(cmd, **kwargs):
            if avahi_stdout is None:
                raise FileNotFoundError("no avahi")
            return 0, avahi_stdout, b""

        with (
            patch("api.devices.manager.get_config", side_effect=RuntimeError("no cfg")),
            patch(
                "api.devices.manager.execute_validated_device_command",
                side_effect=self._fake_exec,
            ),
            patch("socket.gethostbyaddr", side_effect=OSError("no DNS in tests")),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                side_effect=_fake_subprocess,
            ),
            patch.object(
                device_manager,
                "_validate_arp_entry",
                AsyncMock(return_value={"valid": True, "reason": "test"}),
            ),
            patch.object(device_manager, "_classify_device", classify),
        ):
            return await device_manager._read_arp_table()

    async def test_avahi_answer_is_kept_as_mdns_name_and_fed_to_classifier(
        self, mock_db
    ):
        manager = DeviceManager()
        classify = AsyncMock(return_value=("media", "Google", "Google"))
        devices = await self._run(
            manager, f"{_IP}\tChromecast-Living-Room.local\n".encode(), classify
        )
        assert len(devices) == 1
        device = devices[0]
        assert device.hostname == "Chromecast-Living-Room.local"
        assert device.hostname_source == "mdns"
        assert device.mdns_name == "Chromecast-Living-Room.local"
        classify.assert_awaited_once()
        assert classify.await_args.kwargs["mdns_name"] == "Chromecast-Living-Room.local"

    async def test_no_resolver_answer_leaves_signal_empty(self, mock_db):
        manager = DeviceManager()
        classify = AsyncMock(return_value=("unknown", None, None))
        devices = await self._run(manager, None, classify)
        assert devices[0].hostname == ""
        assert devices[0].hostname_source is None
        assert devices[0].mdns_name is None
        assert classify.await_args.kwargs["mdns_name"] is None


def test_classify_device_passes_mdns_name_to_iot_database():
    manager = DeviceManager()
    with patch("api.devices.iot_database.iot_database.identify_device") as identify:
        identify.return_value = None
        with patch("api.devices.manager.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            import asyncio

            asyncio.run(
                manager._classify_device("unknown", _MAC, mdns_name="Sonos-Kitchen")
            )
    assert identify.call_args.kwargs["mdns_name"] == "Sonos-Kitchen"


def test_iot_database_mdns_matcher_recognises_a_brand():
    from api.devices.iot_database import iot_database

    match = iot_database.identify_device(mdns_name="Sonos-7828CA.local")
    assert match is not None
    assert match.match_type == "mdns"
    assert match.device.brand.lower() == "sonos"


@pytest.mark.asyncio
async def test_store_preserves_mdns_name_when_avahi_is_quiet():
    stored = {
        "mac_address": _MAC,
        "ip_address": _IP,
        "hostname": "Chromecast-Living-Room",
        "hostname_source": "mdns",
        "mdns_name": "Chromecast-Living-Room",
        "is_online": True,
    }
    writes: list[dict] = []
    with patch("api.devices.manager.db") as mock_db:
        mock_db.get = AsyncMock(return_value=dict(stored))
        mock_db.set = AsyncMock(side_effect=lambda k, v: writes.append(v))
        mock_db.sadd = AsyncMock(return_value=1)
        mock_db.zadd = AsyncMock(return_value=1)
        await DeviceManager()._store_device_info(
            DeviceInfo(mac_address=_MAC, ip_address=_IP, hostname="unknown")
        )
    assert writes[0]["mdns_name"] == "Chromecast-Living-Room"
    assert writes[0]["hostname_source"] == "mdns"
    assert writes[0]["hostname"] == "Chromecast-Living-Room"


@pytest.mark.asyncio
async def test_get_all_devices_projects_identity_fields():
    key = f"device_info:{_MAC}"
    record = {
        "mac_address": _MAC,
        "ip_address": _IP,
        "hostname": "unknown",
        "mdns_name": "Sonos-Kitchen",
        "hostname_source": "mdns",
        "vendor": "Sonos",
        "device_type": "speaker",
        "os": "Sonos OS",
        "identity_source": "dhcp_vendor_class",
        "identity_confidence": 0.9,
        "fingerprint": {
            "dhcp_vendor_class": "Sonos",
            "dhcp_param_list": "1,3,6",
            "dhcp_fp": "abc",
            "dhcp_client_id_present": True,
            "last_updated": "x",
        },
    }

    def _smembers(key):
        return {key_} if key == "index:device_info" else set()

    key_ = key
    with patch("api.devices.manager.db") as mock_db:
        mock_db.smembers = AsyncMock(side_effect=_smembers)
        mock_db.keys = AsyncMock(return_value=[])
        mock_db.sadd = AsyncMock(return_value=1)
        mock_db.pipeline = lambda: mock_db
        mock_db.get = MagicMock()
        mock_db.execute = AsyncMock(side_effect=[[record], [None]])
        manager = DeviceManager()
        manager._all_devices_cache = None
        result = await manager.get_all_devices(force_refresh=True)
    devices = result["devices"] if isinstance(result, dict) else result
    row = next(d for d in devices if d.get("mac_address") == _MAC)
    assert row["name"] == "Sonos-Kitchen"
    assert row["name_source"] == "mdns"
    assert row["icon"] == "speaker"
    assert row["os"] == "Sonos OS"
    assert row["fingerprint"] == {
        "dhcp_vendor_class": "Sonos",
        "dhcp_param_list": "1,3,6",
        "dhcp_fp": "abc",
    }
    assert "info_name" not in row
