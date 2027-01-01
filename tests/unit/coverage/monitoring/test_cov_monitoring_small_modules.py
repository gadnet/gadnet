from __future__ import annotations

import asyncio
import sys
import threading
import time
from types import SimpleNamespace

import pytest
from _cov_monitoring_helpers import FakeProc, fake_open_factory

from api.core import config as core_config
from api.monitoring import hardware_health as hh
from api.monitoring import metrics as m
from api.monitoring import metrics_history as mh
from api.monitoring import nft_state
from api.monitoring import redis_memory as rm
from api.monitoring import router_check as rc
from api.monitoring import system_status as ss
from api.network.netfilter import names, nft

@pytest.fixture
def gateway(monkeypatch):
    from api.network import gateway_detector as gd

    state = {"gw": SimpleNamespace(gateway_ip="10.0.0.1")}

    async def _cached():
        if isinstance(state["gw"], BaseException):
            raise state["gw"]
        return state["gw"]

    monkeypatch.setattr(gd.gateway_detector, "get_cached_gateway", _cached)
    return state


@pytest.fixture
def spawn(monkeypatch):
    calls: list[tuple] = []
    state = {"proc": FakeProc(0)}

    async def _exec(*cmd, **_kw):
        calls.append(cmd)
        return state["proc"]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    state["calls"] = calls
    return state


async def test_router_online_when_ping_succeeds_linux(gateway, spawn, monkeypatch):
    monkeypatch.setattr(rc.platform, "system", lambda: "Linux")
    assert await rc.check_router_status() == "online"
    assert spawn["calls"][0] == ("ping", "-c", "1", "-W", "1", "10.0.0.1")


async def test_router_offline_when_ping_fails_windows_syntax(
    gateway, spawn, monkeypatch
):
    monkeypatch.setattr(rc.platform, "system", lambda: "Windows")
    spawn["proc"] = FakeProc(1)
    assert await rc.check_router_status() == "offline"
    assert spawn["calls"][0][:3] == ("ping", "-n", "1")


async def test_router_offline_on_timeout(gateway, spawn):
    spawn["proc"] = FakeProc(raise_timeout=True)
    assert await rc.check_router_status() == "offline"


async def test_router_unknown_without_gateway(gateway, spawn):
    gateway["gw"] = None
    assert await rc.check_router_status() == "unknown"
    assert spawn["calls"] == []


async def test_router_unknown_on_detector_error(gateway, spawn):
    gateway["gw"] = RuntimeError("boom")
    assert await rc.check_router_status() == "unknown"


class _InfoClient:
    def __init__(self, memory, stats, fail=False):
        self.memory, self.stats, self.fail = memory, stats, fail

    async def info(self, section):
        if self.fail:
            raise ConnectionError("down")
        return self.memory if section == "memory" else self.stats


async def test_redis_snapshot_computes_percent_and_tolerates_junk():
    snap = await rm.redis_memory_snapshot(
        _InfoClient(
            {"used_memory": "50", "maxmemory": 200, "maxmemory_policy": "allkeys-lru"},
            {"evicted_keys": "garbage"},
        )
    )
    assert snap == {
        "used_bytes": 50,
        "max_bytes": 200,
        "percent": 25.0,
        "policy": "allkeys-lru",
        "evicted_keys": None,
    }


async def test_redis_snapshot_no_limit_has_no_percent():
    snap = await rm.redis_memory_snapshot(_InfoClient({"used_memory": 10}, {}))
    assert snap["percent"] is None and snap["policy"] == ""


def test_memory_findings_threshold_and_evictions():
    snap = {"percent": 90.0, "evicted_keys": 7}
    found = rm.memory_findings(snap, previous_evicted=4, threshold=85)
    assert found == [
        "database memory 90% of its limit",
        "3 key(s) dropped to stay under the limit",
    ]
    assert rm.memory_findings(snap, None, 95) == []
    assert rm.memory_findings({"percent": None, "evicted_keys": 0}, 0, 1) == []
    assert rm.memory_findings({"percent": None, "evicted_keys": None}, 4, 1) == []


@pytest.fixture
def alerts(monkeypatch):
    from api.infrastructure.notifications import dispatch

    sent: list[dict] = []

    async def _notify(alert_id, **kw):
        sent.append({"alert_id": alert_id, **kw})

    monkeypatch.setattr(dispatch, "notify_admin_alert", _notify)
    monkeypatch.setattr(rm, "_last_evicted", [])
    return sent


async def test_check_redis_memory_alerts_high_usage(alerts, monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "REDIS_MEMORY_ALERT_PERCENT", "50")
    client = _InfoClient({"used_memory": 60, "maxmemory": 100}, {"evicted_keys": 0})
    await rm.check_redis_memory(client)
    assert len(alerts) == 1
    assert alerts[0]["alert_id"] == "redis_memory"
    assert alerts[0]["event_key"] == "high"
    assert alerts[0]["severity"] == "medium"


async def test_check_redis_memory_eviction_needs_a_previous_tick(alerts, monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "REDIS_MEMORY_ALERT_PERCENT", "99")
    client = _InfoClient({"used_memory": 10, "maxmemory": 100}, {"evicted_keys": 5})
    await rm.check_redis_memory(client)
    assert alerts == []
    client.stats = {}
    await rm.check_redis_memory(client)
    assert alerts == [] and rm._last_evicted == [5]
    client.stats = {"evicted_keys": 9}
    await rm.check_redis_memory(client)
    assert alerts[0]["event_key"] == "evicting"
    assert alerts[0]["severity"] == "high"
    assert "4 key(s) dropped" in alerts[0]["body"]


async def test_check_redis_memory_never_raises_on_snapshot_error(alerts):
    await rm.check_redis_memory(_InfoClient({}, {}, fail=True))
    assert alerts == [] and rm._last_evicted == []


@pytest.fixture
def hw(monkeypatch):
    monkeypatch.setattr(hh, "_sysfs_cache", [])
    monkeypatch.setattr(hh, "_throttle_cache", [])
    state = {"glob": {}, "which": None}
    monkeypatch.setattr(
        hh, "glob", SimpleNamespace(glob=lambda p: list(state["glob"].get(p, [])))
    )
    monkeypatch.setattr(hh, "shutil", SimpleNamespace(which=lambda n: state["which"]))
    return state


def test_decode_throttled_splits_now_and_since_boot():
    st = hh.decode_throttled(0x50005)
    assert st.now == ["under_voltage", "throttled"]
    assert st.since_boot == ["under_voltage", "throttled"]
    assert st.to_dict()["raw"] == 0x50005


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("throttled=0x50000\n", 0x50000),
        ("0x4", 4),
        ("50005", 0x50005),
        ("nonsense", None),
    ],
)
def test_parse_word(text, expected):
    assert hh._parse_word(text) == expected


async def test_read_throttled_from_sysfs_and_cached(hw, tmp_path):
    node = tmp_path / "get_throttled"
    node.write_text("50005\n", encoding="ascii")
    hw["glob"]["/sys/devices/platform/*/*firmware*/get_throttled"] = [str(node)]
    first = await hh.read_throttled()
    assert first.now == ["under_voltage", "throttled"]
    node.write_text("0\n", encoding="ascii")
    assert (await hh.read_throttled()) is first
    hh._throttle_cache[:] = [(time.monotonic() - 3600, first)]
    assert (await hh.read_throttled()).now == []


async def test_read_throttled_falls_back_to_vcgencmd(hw, monkeypatch):
    from api.infrastructure.system import subprocess_manager

    hw["which"] = "/usr/bin/vcgencmd"
    calls = []

    async def _run(cmd, timeout):
        calls.append(cmd)
        return 0, b"throttled=0x2\n", b""

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", _run)
    st = await hh._read_throttled_uncached()
    assert calls == [["vcgencmd", "get_throttled"]]
    assert st.now == ["freq_capped"]


async def test_read_throttled_vcgencmd_failures(hw, monkeypatch):
    from api.infrastructure.system import subprocess_manager

    hw["which"] = "/usr/bin/vcgencmd"

    async def _rc1(cmd, timeout):
        return 1, b"", b"err"

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", _rc1)
    assert await hh._read_throttled_uncached() is None

    async def _boom(cmd, timeout):
        raise OSError("no exec")

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", _boom)
    assert await hh._read_throttled_uncached() is None


async def test_unreadable_sysfs_node_and_no_vcgencmd_gives_none(hw, tmp_path):
    hw["glob"][hh._SYSFS_PATTERNS[0]] = [str(tmp_path / "missing")]
    assert await hh._read_throttled_uncached() is None
    assert hh._sysfs_cache == [str(tmp_path / "missing")]


async def test_no_source_at_all_gives_none(hw):
    assert await hh._read_throttled_uncached() is None
    assert hh._sysfs_cache == [None]


def test_read_cpu_temperature(monkeypatch):
    monkeypatch.setattr(
        hh,
        "open",
        fake_open_factory(
            {
                "/sys/class/thermal/thermal_zone0/temp": "garbage",
                "/sys/class/hwmon/hwmon0/temp1_input": "61500\n",
            }
        ),
        raising=False,
    )
    assert hh.read_cpu_temperature() == 61.5
    monkeypatch.setattr(hh, "open", fake_open_factory({}), raising=False)
    assert hh.read_cpu_temperature() is None


def test_temperature_thresholds_never_inverted(monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "HW_TEMP_WARN_C", "80")
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "HW_TEMP_CRIT_C", "70")
    assert hh.temperature_thresholds() == (80.0, 80.0)


def test_hardware_alerts(monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "HW_TEMP_WARN_C", "75")
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "HW_TEMP_CRIT_C", "82")
    assert hh.hardware_alerts(None, None) == []
    assert hh.hardware_alerts(60.0, hh.decode_throttled(0)) == []
    warn = hh.hardware_alerts(76.0, None)
    assert warn[0]["type"] == "high_temperature" and warn[0]["severity"] == "warning"
    crit = hh.hardware_alerts(90.0, hh.decode_throttled(0b1011))
    types = {a["type"]: a for a in crit}
    assert types["high_temperature"]["severity"] == "critical"
    assert types["under_voltage"]["severity"] == "critical"
    assert "freq_capped, soft_temp_limit" in types["throttled"]["message"]


async def test_hardware_snapshot(hw, monkeypatch):
    hh._throttle_cache[:] = [(time.monotonic(), hh.decode_throttled(1))]
    snap = await hh.hardware_snapshot(55.0)
    assert snap["temperature_c"] == 55.0
    assert snap["throttle"]["now"] == ["under_voltage"]
    hh._throttle_cache[:] = [(time.monotonic(), None)]
    assert (await hh.hardware_snapshot(None))["throttle"] is None


def _fake_psutil(monkeypatch, value=42.0, on_call=None):
    def cpu_percent(interval=None):
        if on_call:
            on_call()
        if interval:
            time.sleep(0.005)
        return value

    mod = SimpleNamespace(cpu_percent=cpu_percent)
    monkeypatch.setitem(sys.modules, "psutil", mod)
    return mod


def test_background_monitor_records_and_stops(monkeypatch):
    seen = threading.Event()
    _fake_psutil(monkeypatch, 33.0, on_call=seen.set)
    mon = ss.BackgroundCPUMonitor()
    mon.start()
    mon.start()
    assert seen.wait(2)
    deadline = time.monotonic() + 2
    while mon.get_cpu_percent() != 33.0 and time.monotonic() < deadline:
        time.sleep(0.005)
    assert mon.is_running and mon.get_cpu_percent() == 33.0
    mon.stop()
    assert not mon.is_running and mon._thread is None


def test_background_monitor_without_psutil_exits(monkeypatch):
    monkeypatch.setitem(sys.modules, "psutil", None)
    mon = ss.BackgroundCPUMonitor()
    mon._running = True
    mon._monitor_loop()
    assert mon.get_cpu_percent() == 0.0


def test_background_monitor_survives_psutil_error(monkeypatch):
    def boom(interval=None):
        raise RuntimeError("sensor")

    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(cpu_percent=boom))
    mon = ss.BackgroundCPUMonitor()
    mon._running = True
    mon._monitor_loop()
    assert mon.get_cpu_percent() == 0.0


class _StubMonitor:
    def __init__(self, running, value=0.0):
        self.is_running = running
        self.value = value
        self.started = False

    def start(self):
        self.started = True

    def get_cpu_percent(self):
        return self.value


async def test_cpu_usage_first_call_starts_monitor(monkeypatch):
    _fake_psutil(monkeypatch, 12.5)
    stub = _StubMonitor(False)
    monkeypatch.setattr(ss, "_cpu_monitor", stub)
    assert await ss.SystemStatusMonitor()._get_cpu_usage() == 12.5
    assert stub.started


async def test_cpu_usage_reads_background_value(monkeypatch):
    _fake_psutil(monkeypatch)
    monkeypatch.setattr(ss, "_cpu_monitor", _StubMonitor(True, 77.0))
    assert await ss.SystemStatusMonitor()._get_cpu_usage() == 77.0


async def test_cpu_usage_proc_stat_fallback_without_psutil(monkeypatch):
    monkeypatch.setitem(sys.modules, "psutil", None)
    monkeypatch.setattr(
        ss, "open", fake_open_factory({"/proc/stat": "cpu 10 0 10 80\n"}), raising=False
    )
    assert await ss.SystemStatusMonitor()._get_cpu_usage() == pytest.approx(20.0)
    monkeypatch.setattr(ss, "open", fake_open_factory({}), raising=False)
    assert await ss.SystemStatusMonitor()._get_cpu_usage() == 25.0


async def test_cpu_usage_unexpected_error_returns_zero(monkeypatch):
    _fake_psutil(monkeypatch)

    class _Broken:
        @property
        def is_running(self):
            raise RuntimeError("x")

    monkeypatch.setattr(ss, "_cpu_monitor", _Broken())
    assert await ss.SystemStatusMonitor()._get_cpu_usage() == 0.0


def _sample(name, labels=None):
    return m.registry.get_sample_value(name, labels or {}) or 0.0


def test_time_subprocess_observes_even_on_error():
    before = _sample("gadnet_subprocess_seconds_count", {"tool": "covtool"})
    with pytest.raises(ValueError), m.time_subprocess("covtool"):
        raise ValueError
    assert _sample("gadnet_subprocess_seconds_count", {"tool": "covtool"}) == before + 1


def test_time_onboarding_step_counts_outcome():
    labels = {"step": "covstep", "outcome": "success"}
    fail_labels = {"step": "covstep", "outcome": "failure"}
    b_ok = _sample("gadnet_onboarding_attempts_total", labels)
    b_fail = _sample("gadnet_onboarding_attempts_total", fail_labels)
    with m.time_onboarding_step("covstep") as st:
        st["outcome"] = "success"
    with pytest.raises(RuntimeError), m.time_onboarding_step("covstep"):
        raise RuntimeError
    assert _sample("gadnet_onboarding_attempts_total", labels) == b_ok + 1
    assert _sample("gadnet_onboarding_attempts_total", fail_labels) == b_fail + 1


async def test_metrics_endpoint_exposes_registry():
    resp = await m.metrics_endpoint(None)
    assert resp.media_type == m.CONTENT_TYPE_LATEST
    assert b"gadnet_audit_events_total" in resp.body


async def test_lag_sampler_start_is_idempotent_and_stop_cancels(monkeypatch):
    monkeypatch.setattr(m, "_lag_sampler_task", None)
    before = _sample("gadnet_event_loop_lag_seconds_count")
    m.start_event_loop_lag_sampler(0.0)
    task = m._lag_sampler_task
    m.start_event_loop_lag_sampler(0.0)
    assert m._lag_sampler_task is task
    for _ in range(5):
        await asyncio.sleep(0)
    await m.stop_event_loop_lag_sampler()
    assert m._lag_sampler_task is None and task.cancelled()
    assert _sample("gadnet_event_loop_lag_seconds_count") >= before
    await m.stop_event_loop_lag_sampler()


class _ZsetDB:
    def __init__(self):
        self.z: dict[str, dict[str, float]] = {}
        self.ttl: dict[str, int] = {}
        self.fail = False

    async def zadd(self, key, member, score):
        if self.fail:
            raise ConnectionError("down")
        self.z.setdefault(key, {})[member] = score

    async def zremrangebyscore(self, key, lo, hi):
        zs = self.z.get(key, {})
        for k in [k for k, s in zs.items() if lo <= s <= hi]:
            del zs[k]

    async def expire(self, key, secs):
        self.ttl[key] = secs

    async def zrevrangebyscore(self, key, lo, hi, count=None):
        if self.fail:
            raise ConnectionError("down")
        items = sorted(
            ((s, mbr) for mbr, s in self.z.get(key, {}).items() if lo <= s <= hi),
            reverse=True,
        )
        return [mbr for _s, mbr in items][:count]


@pytest.fixture
def hist(monkeypatch):
    db = _ZsetDB()
    monkeypatch.setattr(mh, "db", db)
    monkeypatch.setattr(mh, "_window_seconds", lambda: 600)
    monkeypatch.setattr(mh, "_max_points", lambda: 100)
    return db


async def test_record_and_read_back_oldest_first(hist):
    now = time.time()
    await mh.record("cpu_percent", 10, ts=now - 30)
    await mh.record("cpu_percent", "20.5", ts=now - 10)
    pts = await mh.series("cpu_percent")
    assert [p["v"] for p in pts] == [10.0, 20.5]
    assert hist.ttl[mh._key("cpu_percent")] == 660


async def test_record_trims_window_and_skips_invalid(hist):
    now = time.time()
    await mh.record("ram_percent", 1, ts=now - 10_000)
    await mh.record("ram_percent", 2, ts=now)
    for bad in (None, "x", float("nan"), float("inf")):
        await mh.record("ram_percent", bad, ts=now)
    await mh.record("not_a_series", 5)
    assert len(hist.z[mh._key("ram_percent")]) == 1
    assert mh._key("not_a_series") not in hist.z


async def test_record_and_series_swallow_storage_errors(hist):
    hist.fail = True
    await mh.record("dns_qps", 1)
    assert await mh.series("dns_qps") == []
    assert await mh.series("unknown") == []


async def test_series_skips_corrupt_members_and_downsamples(hist):
    now = time.time()
    key = mh._key("failed_auth")
    hist.z[key] = {"not json": now - 1, '{"t": 1}': now - 2}
    for i in range(50):
        await mh.record("failed_auth", i, ts=now - 500 + i * 10)
    pts = await mh.series("failed_auth", window_seconds=600, max_points=5)
    assert 1 <= len(pts) <= 5
    assert all(set(p) == {"t", "v"} for p in pts)


def test_window_for_clamps(monkeypatch):
    monkeypatch.setattr(mh, "_window_seconds", lambda: 3600)
    assert mh.window_for(None) == 3600
    assert mh.window_for(-5) == 3600
    assert mh.window_for(60) == 60
    assert mh.window_for(99999) == 3600


def test_downsample_averages_buckets():
    pts = [{"t": float(t), "v": float(t)} for t in range(10)]
    out = mh.downsample(pts, 0.0, 10.0, 2)
    assert out == [{"t": 2.0, "v": 2.0}, {"t": 7.0, "v": 7.0}]
    assert mh.downsample(pts, 0, 10, 50) is pts
    assert mh.downsample(pts, 10, 0, 2) is pts


def test_config_backed_window_and_cap_are_positive():
    assert mh._window_seconds() > 0 and mh._max_points() > 0


def _rule(chain, verdict_expr, packets=0, byts=0):
    expr = [{"counter": {"packets": packets, "bytes": byts}}, verdict_expr]
    return {"rule": {"family": "inet", "table": "gadnet", "chain": chain, "expr": expr}}


def _doc(chains, rules):
    return {
        "nftables": [{"chain": {"name": c}} for c in chains]
        + ["junk", {"chain": "not-a-dict"}]
        + rules
    }


async def test_read_table_and_summaries(monkeypatch):
    nat = names.BASE_POSTROUTING
    doc = _doc(
        [names.BASE_FORWARD, nat, "ZONE_GUEST"],
        [
            _rule("ZONE_GUEST", {"accept": None}, 3, 300),
            _rule("ZONE_GUEST", {"drop": None}, 1, 10),
            _rule(nat, {"masquerade": None}),
            _rule("UNLISTED", {"accept": None}),
        ],
    )

    async def _list(**kw):
        assert kw == {"terse": True}
        return doc

    monkeypatch.setattr(nft, "list_table", _list)
    view = await nft_state.read_table()
    assert view.chains == [names.BASE_FORWARD, nat, "ZONE_GUEST"]
    summary = nft_state.filter_summary(view)
    assert summary["rule_count"] == 3
    assert nat not in summary["chains"]
    assert summary["chains"]["ZONE_GUEST"] == {
        "rule_count": 2,
        "packets": 4,
        "bytes": 310,
    }
    assert summary["chains"]["UNLISTED"]["rule_count"] == 1
    assert nft_state.filter_rule_count(view) == 3
    assert nft_state.has_masquerade(view)
    assert not nft_state.is_filter_chain(nat)


def test_forward_dispatch_intact_and_broken():
    expected = names.FORWARD_DISPATCH
    good = nft_state.TableView(
        chains=[names.BASE_FORWARD],
        rules=nft.rules_from(
            {
                "nftables": [
                    _rule(names.BASE_FORWARD, {"jump": {"target": c}}) for c in expected
                ]
            }
        ),
    )
    status = nft_state.forward_dispatch(good)
    assert status.intact and status.in_order == len(expected) and not status.missing

    bad_rules = [
        _rule(names.BASE_FORWARD, {"jump": {"target": c}}) for c in expected[1:]
    ]
    bad_rules.append(_rule(names.BASE_FORWARD, {"counter": {}}))
    bad_rules.append(_rule(names.BASE_FORWARD, {"accept": None}))
    bad = nft_state.TableView(
        chains=[names.BASE_FORWARD], rules=nft.rules_from({"nftables": bad_rules})
    )
    st = nft_state.forward_dispatch(bad)
    assert not st.intact
    assert st.in_order == 0
    assert st.missing == [expected[0]]
    assert "(no verdict)" in st.unexpected and "accept" in st.unexpected

    empty = nft_state.forward_dispatch(nft_state.TableView(chains=[], rules=[]))
    assert not empty.present and not empty.intact and empty.rule_count == 0


def test_zone_chain_name():
    assert nft_state.zone_chain_name("smart-home") == "ZONE_SMART_HOME"
