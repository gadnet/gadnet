from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

from api.core.db_utils.constants import (
    mac_cert_binding_cid_key,
    mac_cert_binding_key,
    mac_from_cert_binding_key,
)
from api.network.zones.services.dhcp_service import DHCPService

_MAC = "08:be:ac:00:53:87"


def test_cid_alias_never_yields_a_pseudo_mac():
    assert mac_from_cert_binding_key(mac_cert_binding_key(_MAC)) == _MAC
    assert mac_from_cert_binding_key(mac_cert_binding_key(_MAC.upper())) == _MAC
    assert mac_from_cert_binding_key(mac_cert_binding_cid_key("01:" + _MAC)) is None
    assert mac_from_cert_binding_key(b"mac_cert_binding:" + _MAC.encode()) == _MAC
    assert mac_from_cert_binding_key("dhcp_lease:" + _MAC) is None
    assert mac_from_cert_binding_key("mac_cert_binding:") is None


def test_dhcp_host_line_has_no_colon_bearing_field_besides_the_mac():
    line = DHCPService._dhcp_host_line("zone_admin", _MAC, "192.168.1.10", "admin", "")
    fields = line.strip().split(",")
    assert fields[0] == "set:zone_admin"
    assert fields[1] == _MAC
    assert all(":" not in f for f in fields[2:])


def test_hosts_file_temp_name_is_a_dotfile(tmp_path, monkeypatch):
    import os
    import tempfile

    seen: list[str] = []
    real = tempfile.NamedTemporaryFile

    def spy(*args, **kwargs):
        tmp = real(*args, **kwargs)
        seen.append(os.path.basename(tmp.name))
        return tmp

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", spy)
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))

    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    hosts_file = tmp_path / "admin.conf"

    async def _fake_db_get(key):
        if key == "network_zone:admin":
            return {
                "flat_mode_ip_start": "192.168.1.2",
                "flat_mode_ip_end": "192.168.1.10",
            }
        if key == "zone_assignment:aa":
            return {
                "zone_id": "admin",
                "device_mac": _MAC,
                "device_name": "admin",
                "static_ip": "192.168.1.10",
            }
        return None

    db = MagicMock()
    db.get = AsyncMock(side_effect=_fake_db_get)

    async def _fake_mget(keys):
        return [await _fake_db_get(key) for key in keys]

    db.mget = AsyncMock(side_effect=_fake_mget)
    db.smembers = AsyncMock(return_value={"zone_assignment:aa"})
    db.keys = AsyncMock(return_value=[])
    db.sadd = AsyncMock()

    async def go():
        with (
            patch("api.core.database.db", db),
            patch(
                "api.network.zones.services.dhcp_service._execute_validated_command",
                new=AsyncMock(return_value=(0, "", "")),
            ),
            patch.object(
                svc, "_get_lease_time_for_cert", new=AsyncMock(return_value=None)
            ),
        ):
            return await svc.generate_flat_mode_hosts("admin")

    import asyncio

    assert asyncio.run(go()) is True
    assert hosts_file.exists()
    assert seen and all(name.startswith(".") for name in seen)
    assert not any(name.endswith(".conf") for name in seen)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["admin.conf"]


