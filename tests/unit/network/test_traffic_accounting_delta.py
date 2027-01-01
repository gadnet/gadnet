from __future__ import annotations

from api.network.traffic_accounting.collector import _TrafficAccountingCollector
from api.network.traffic_accounting.parser import ConntrackFlow


def _counting_collector():
    c = _TrafficAccountingCollector()
    c._primed = True
    return c


def _flow(src, dst, out_bytes, in_bytes, sport=1000, dport=443):
    return ConntrackFlow(
        family="ipv4",
        protocol="tcp",
        orig_src=src,
        orig_dst=dst,
        orig_sport=sport,
        orig_dport=dport,
        orig_bytes=out_bytes,
        reply_bytes=in_bytes,
    )


def test_first_sighting_counts_full_counter():
    c = _counting_collector()
    deltas = c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 100, 200)])
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert d.bytes_out == 100
    assert d.bytes_in == 200
    assert d.new_conn == 1


def test_growth_counts_only_delta():
    c = _counting_collector()
    c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 100, 200)])
    deltas = c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 150, 500)])
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert d.bytes_out == 50
    assert d.bytes_in == 300
    assert d.new_conn == 0


def test_vanished_flow_not_recounted():
    c = _counting_collector()
    c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 100, 200)])
    deltas = c._compute_deltas([_flow("192.168.1.6", "2.2.2.2", 10, 20)])
    assert ("192.168.1.5", "1.1.1.1") not in deltas
    assert deltas[("192.168.1.6", "2.2.2.2")].bytes_out == 10
    assert len(c._working_set) == 1


def test_lower_counter_is_a_new_flow_counted_once():
    c = _counting_collector()
    c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 1000, 2000)])
    deltas = c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 30, 40)])
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert (d.bytes_out, d.bytes_in, d.new_conn) == (30, 40, 1)
    deltas = c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 50, 90)])
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert (d.bytes_out, d.bytes_in, d.new_conn) == (20, 50, 0)


def test_first_snapshot_of_a_process_only_seeds_the_working_set():
    c = _TrafficAccountingCollector()
    assert c._compute_deltas([_flow("192.168.1.5", "1.1.1.1", 10**9, 10**9)]) == {}
    deltas = c._compute_deltas(
        [
            _flow("192.168.1.5", "1.1.1.1", 10**9 + 100, 10**9 + 200),
            _flow("192.168.1.5", "8.8.8.8", 7, 9, sport=2000),
        ]
    )
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert (d.bytes_out, d.bytes_in, d.new_conn) == (100, 200, 0)
    n = deltas[("192.168.1.5", "8.8.8.8")]
    assert (n.bytes_out, n.bytes_in, n.new_conn) == (7, 9, 1)


def test_loopback_flows_are_not_traffic():
    c = _counting_collector()
    deltas = c._compute_deltas(
        [
            _flow("127.0.0.1", "127.0.0.1", 9 * 10**8, 9 * 10**8, dport=6379),
            _flow("::1", "::1", 5000, 5000, dport=53),
            _flow("192.168.1.5", "1.1.1.1", 100, 200),
        ]
    )
    assert set(deltas) == {("192.168.1.5", "1.1.1.1")}
    assert len(c._working_set) == 1


def test_multiple_flows_same_destination_aggregate():
    c = _counting_collector()
    deltas = c._compute_deltas(
        [
            _flow("192.168.1.5", "1.1.1.1", 100, 200, sport=1000),
            _flow("192.168.1.5", "1.1.1.1", 50, 60, sport=1001),
        ]
    )
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert d.bytes_out == 150
    assert d.bytes_in == 260
    assert d.new_conn == 2


def test_working_set_cap_enforced(monkeypatch):
    c = _counting_collector()
    monkeypatch.setattr(c, "_max_tracked_flows", lambda: 1024)
    flows = [
        _flow("192.168.1.5", f"10.0.0.{i % 256}", 10, 10, sport=20000 + i)
        for i in range(2000)
    ]
    c._compute_deltas(flows)
    assert len(c._working_set) <= 1024


class _KVClient:
    def __init__(self):
        self.kv: dict[str, str] = {}

    async def set(self, key, value, ex=None):
        self.kv[key] = value

    async def delete(self, key):
        self.kv.pop(key, None)

    async def exists(self, key):
        return int(key in self.kv)


async def test_zero_byte_verdict_reaches_another_process_through_redis(monkeypatch):

    from api.network.traffic_accounting import collector as mod

    client = _KVClient()
    fake_db = type("DB", (), {"redis_backend": type("RB", (), {"client": client})()})()
    monkeypatch.setattr("api.core.database.db", fake_db, raising=False)
    monkeypatch.setattr(
        mod._TrafficAccountingCollector, "_poll_interval_seconds", lambda self: 15.0
    )

    worker_side = _TrafficAccountingCollector()
    worker_side._warn_if_no_accounting([_flow("192.168.1.5", "1.1.1.1", 0, 0)])
    await worker_side._publish_accounting_state()
    assert await mod.no_byte_accounting_reported() is True

    worker_side._warn_if_no_accounting([_flow("192.168.1.5", "1.1.1.1", 5, 0)])
    await worker_side._publish_accounting_state()
    assert await mod.no_byte_accounting_reported() is False
