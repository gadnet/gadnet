import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.snapshots import worker as snapshot_worker
from api.admin.snapshots.worker import (
    _parse_ip_neigh_output,
    _parse_proc_arp_output,
)


class TestParseIpNeighOutput:
    def test_reachable_entry(self):
        sample = "192.168.8.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        result = _parse_ip_neigh_output(sample)
        assert result["count"] == 1
        entry = result["entries"]["192.168.8.1"]
        assert entry["mac"] == "aa:bb:cc:dd:ee:ff"
        assert entry["dev"] == "eth0"
        assert entry["state"] == "REACHABLE"

    def test_multiple_entries_with_states(self):
        sample = (
            "192.168.8.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
            "192.168.8.42 dev br-lan lladdr 11:22:33:44:55:66 STALE\n"
            "fe80::1 dev eth0 lladdr 99:88:77:66:55:44 router REACHABLE\n"
        )
        result = _parse_ip_neigh_output(sample)
        assert result["count"] == 3
        assert result["entries"]["192.168.8.42"]["state"] == "STALE"
        assert result["entries"]["fe80::1"]["state"] == "REACHABLE"

    def test_skips_truncated_lines(self):
        sample = (
            "192.168.8.1\n" "192.168.8.2 dev eth0 lladdr aa:bb:cc:11:22:33 REACHABLE\n"
        )
        result = _parse_ip_neigh_output(sample)
        assert result["count"] == 1
        assert "192.168.8.2" in result["entries"]


class TestParseProcArpOutput:
    def test_skips_header_only(self):
        sample = "IP address       HW type     Flags       HW address            Mask     Device\n"
        result = _parse_proc_arp_output(sample)
        assert result["count"] == 0
        assert result["entries"] == {}

    def test_valid_entries(self):
        sample = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.8.42     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
            "192.168.8.50     0x1         0x2         11:22:33:44:55:66     *        br-lan\n"
        )
        result = _parse_proc_arp_output(sample)
        assert result["count"] == 2
        assert result["entries"]["192.168.8.42"]["mac"] == "aa:bb:cc:dd:ee:ff"
        assert result["entries"]["192.168.8.42"]["dev"] == "eth0"

    def test_skips_zero_mac(self):
        sample = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.8.42     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
            "192.168.8.50     0x1         0x2         11:22:33:44:55:66     *        eth0\n"
        )
        result = _parse_proc_arp_output(sample)
        assert result["count"] == 1
        assert "192.168.8.42" not in result["entries"]
        assert "192.168.8.50" in result["entries"]

    def test_skips_malformed_mac(self):
        sample = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.8.42     0x1         0x2         not-a-mac             *        eth0\n"
            "192.168.8.50     0x1         0x2         11:22:33:44:55:66     *        eth0\n"
        )
        result = _parse_proc_arp_output(sample)
        assert result["count"] == 1
        assert "192.168.8.50" in result["entries"]


class TestSnapshotWorkerRunOnce:

    @pytest.mark.asyncio
    async def test_run_once_collects_concurrently_and_writes_all_keys(
        self, monkeypatch
    ):
        entered = 0
        release = asyncio.Event()

        async def _collector(errors, payload):
            nonlocal entered
            entered += 1
            if entered == 3:
                release.set()
            await asyncio.wait_for(release.wait(), timeout=2)
            return payload

        worker = snapshot_worker.SnapshotWorker()
        monkeypatch.setattr(
            worker, "_snapshot_firewall", lambda errors: _collector(errors, {"fw": 1})
        )
        monkeypatch.setattr(
            worker, "_snapshot_arp_neigh", lambda errors: _collector(errors, {"an": 1})
        )
        monkeypatch.setattr(
            worker, "_snapshot_arp_proc", lambda errors: _collector(errors, {"ap": 1})
        )

        set_calls: list[tuple] = []

        async def _fake_set(key, value, expire=None):
            set_calls.append((key, value, expire))
            return True

        monkeypatch.setattr(snapshot_worker, "db", SimpleNamespace(set=_fake_set))

        result = await worker.run_once()

        assert [c[0] for c in set_calls] == [
            snapshot_worker.KEY_FIREWALL,
            snapshot_worker.KEY_ARP_NEIGH,
            snapshot_worker.KEY_ARP_PROC,
        ]
        assert result["kinds"] == ["firewall", "arp_neigh", "arp"]
        assert not result["errors"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("failure", [False, OSError("storage offline")])
    async def test_unstored_snapshot_does_not_block_other_kinds(
        self, monkeypatch, failure
    ):
        worker = snapshot_worker.SnapshotWorker()
        for collector in (
            "_snapshot_firewall",
            "_snapshot_arp_neigh",
            "_snapshot_arp_proc",
        ):
            monkeypatch.setattr(
                worker, collector, AsyncMock(return_value={"present": True})
            )
        store = AsyncMock(side_effect=[failure, True, True])
        monkeypatch.setattr(
            snapshot_worker,
            "db",
            SimpleNamespace(set=store, exists=AsyncMock(return_value=True)),
        )
        broadcast = AsyncMock()
        monkeypatch.setattr("api.admin.routes.websocket.broadcast", broadcast)

        result = await worker.run_once()

        assert result["errors"] == {"firewall": "storage_unavailable"}
        assert result["kinds"] == ["arp_neigh", "arp"]
        assert worker.failed_runs == 1 and worker.successful_runs == 0
        assert broadcast.await_args.args[2]["kinds"] == ["arp_neigh", "arp"]
