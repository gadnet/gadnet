from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.core.database_keys import DatabaseKeys
from api.devices import merge_proposals

NEW = "aa:bb:cc:dd:ee:10"
OLD1 = "aa:bb:cc:dd:ee:01"
OLD2 = "aa:bb:cc:dd:ee:02"


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(merge_proposals, "db", db)
    return db


@pytest.fixture
def audit(monkeypatch):
    fake = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", fake)
    return fake


@pytest.fixture
def netcfg(monkeypatch):
    network = SimpleNamespace(
        NETMAP_BLOCK_FOLLOW_FINGERPRINT=False,
        DEVICE_MERGE_PROPOSALS_ENABLED=True,
        DEVICE_MERGE_PROPOSAL_TTL_HOURS=2,
    )
    monkeypatch.setattr(
        "api.core.config.get_config", lambda: SimpleNamespace(network=network)
    )
    return network


@pytest.fixture
def zones(monkeypatch):
    zones_by_mac = {}

    async def _zone(mac):
        value = zones_by_mac.get(mac)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(
        "api.network.zones.zone_manager",
        SimpleNamespace(get_device_zone=_zone),
    )
    return zones_by_mac


class TestFingerprintFor:
    async def test_stored_values_win(self, fdb):
        fdb.kv[DatabaseKeys.device_info_key(NEW)] = {"fingerprint": {"dhcp_fp": "f1"}}
        assert await merge_proposals.fingerprint_for(NEW, "h", None) == "f1"
        fdb.kv[DatabaseKeys.device_info_key(NEW)] = {"dhcp_fp": "f2"}
        assert await merge_proposals.fingerprint_for(NEW, "h", None) == "f2"

    async def test_computed_with_vendor(self, monkeypatch, fdb):
        seen = {}

        def _compute(**kwargs):
            seen.update(kwargs)
            return "computed"

        monkeypatch.setattr(
            "api.devices.device_fingerprint.compute_dhcp_fingerprint", _compute
        )
        fdb.kv[DatabaseKeys.device_info_key(NEW)] = {"vendor": "Apple"}
        assert await merge_proposals.fingerprint_for(NEW, "iphone", "cid") == (
            "computed"
        )
        assert seen == {
            "mac": NEW,
            "client_id": "cid",
            "hostname": "iphone",
            "nic_vendor": "Apple",
        }


class TestOnLease:
    async def test_without_fingerprint_nothing_is_written(self, fdb, netcfg):
        await merge_proposals.on_lease_fingerprint(NEW, "192.168.1.9", None)
        assert fdb.sets == {}

    async def test_first_mac_for_fingerprint_proposes_nothing(self, fdb, netcfg):
        await merge_proposals.on_lease_fingerprint(NEW.upper(), "192.168.1.9", "fp")
        assert fdb.sets["device_fp_macs:fp"] == {NEW}
        assert fdb.expiry["device_fp_macs:fp"] == 90 * 86400
        assert not any(k.startswith("device_merge_proposal:") for k in fdb.kv)

    async def test_best_old_mac_is_proposed(self, fdb, netcfg, zones, audit):
        fdb.sets["device_fp_macs:fp"] = {OLD1, OLD2, "aa:bb:cc:dd:ee:03"}
        fdb.kv[f"device_merge_dismissed:{NEW}:aa:bb:cc:dd:ee:03"] = True
        fdb.kv[DatabaseKeys.device_info_key(OLD1)] = {"name": "Kid phone"}
        zones[OLD1] = RuntimeError("zones not ready")
        zones[OLD2] = "trusted"
        fdb.sets[DatabaseKeys.connection_rule_by_device_key(OLD2)] = {"r1", "r2"}
        audit.log_security_event.side_effect = RuntimeError("audit down")

        await merge_proposals.on_lease_fingerprint(NEW, "192.168.1.9", "fp")

        proposal = fdb.kv[f"device_merge_proposal:{NEW}"]
        assert proposal["old_mac"] == OLD2
        assert proposal["old_zone"] == "trusted"
        assert proposal["rule_count"] == 2
        assert fdb.expiry[f"device_merge_proposal:{NEW}"] == 7200

    async def test_existing_proposal_is_not_replaced(self, fdb, netcfg, zones):
        fdb.sets["device_fp_macs:fp"] = {OLD1}
        fdb.kv[f"device_merge_proposal:{NEW}"] = {"old_mac": "kept"}
        await merge_proposals.on_lease_fingerprint(NEW, "192.168.1.9", "fp")
        assert fdb.kv[f"device_merge_proposal:{NEW}"] == {"old_mac": "kept"}

    async def test_worthless_old_mac_is_not_proposed(self, fdb, netcfg, zones):
        fdb.sets["device_fp_macs:fp"] = {OLD1}
        zones[OLD1] = "isolation"
        await merge_proposals.on_lease_fingerprint(NEW, "192.168.1.9", "fp")
        assert f"device_merge_proposal:{NEW}" not in fdb.kv


class TestListAndDismiss:
    async def test_list_newest_first(self, fdb):
        fdb.kv["device_merge_proposal:a"] = {"mac": "a", "created_at": "2026-01"}
        fdb.kv["device_merge_proposal:b"] = {"mac": "b", "created_at": "2026-03"}
        fdb.kv["device_merge_proposal:c"] = "garbage"
        proposals = await merge_proposals.list_proposals()
        assert [p["mac"] for p in proposals] == ["b", "a"]

    async def test_dismiss(self, fdb, audit):
        with pytest.raises(LookupError):
            await merge_proposals.dismiss(NEW, "root")
        fdb.kv[f"device_merge_proposal:{NEW}"] = {"old_mac": OLD1.upper()}
        await merge_proposals.dismiss(NEW, "root")
        assert fdb.kv[f"device_merge_dismissed:{NEW}:{OLD1}"] is True
        assert f"device_merge_proposal:{NEW}" not in fdb.kv
        assert audit.log_security_event.await_args.kwargs["details"] == {
            "mac": NEW,
            "old_mac": OLD1,
        }
