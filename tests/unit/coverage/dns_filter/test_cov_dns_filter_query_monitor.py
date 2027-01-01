import asyncio
import builtins
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

from api.core.config import SYSTEM_CONFIG

dqm = importlib.import_module("api.network.dns_filter.dns_query_monitor")

UNBOUND_LINE = "[1790540406] unbound[3633:0] info: 192.168.1.10 bank.example. A IN"


@pytest.fixture
def sinks(monkeypatch, fake_db):  # noqa: F811
    stats = importlib.import_module("api.network.dns_filter.dns_stats")
    rec = SimpleNamespace(queries=[], blocks=[])
    agg = SimpleNamespace(
        record_query=lambda d, t: rec.queries.append((d, t)),
        record_block=lambda d, source=None: rec.blocks.append((d, source)),
    )
    monkeypatch.setattr(stats, "dns_stats_aggregator", agg)
    usage = importlib.import_module("api.network.ai_access.usage")
    ai = SimpleNamespace(
        recorded=[],
        maybe_flush=AsyncMock(),
        flush=AsyncMock(),
    )
    ai.record = lambda src, dom, blocked: ai.recorded.append((src, dom, blocked))
    monkeypatch.setattr(usage, "ai_usage_recorder", ai)
    c2 = importlib.import_module("api.network.dns_filter.c2_beacon_detector")
    monkeypatch.setattr(c2, "c2_beacon_detector", SimpleNamespace(observe=AsyncMock()))
    cm = importlib.import_module("api.network.dns_filter.conditional_manager")
    cond = SimpleNamespace(check_trigger=AsyncMock())
    monkeypatch.setattr(cm, "conditional_block_manager", cond)
    fa = importlib.import_module("api.detection.fraud_analyzer")
    fraud = SimpleNamespace(check_fraud_trigger=AsyncMock(side_effect=RuntimeError))
    monkeypatch.setattr(fa, "fraud_analyzer", fraud)
    audit = FakeAudit()
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(al, "audit_logger", audit)
    dispatch = importlib.import_module("api.infrastructure.notifications.dispatch")
    alerts = AsyncMock()
    monkeypatch.setattr(dispatch, "notify_admin_alert", alerts)
    return SimpleNamespace(
        rec=rec, ai=ai, cond=cond, audit=audit, alerts=alerts, db=fake_db, fraud=fraud
    )


async def test_process_query_lines(sinks):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    await mon._process_line(UNBOUND_LINE)
    await mon._process_line(
        "May 17 dnsmasq[1]: 5 fe80::1%br-lan/53 query[AAAA] Example.COM from fe80::1%br-lan"
    )
    assert sinks.rec.queries == [("bank.example", "A"), ("example.com", "AAAA")]
    assert sinks.cond.check_trigger.await_args_list[1].args == (
        "example.com",
        "fe80::1",
    )
    assert sinks.ai.recorded[0] == ("192.168.1.10", "bank.example", False)
    await mon._process_line("x query[A] a.example from 127.0.0.1")
    await mon._process_line("x query[A] " + "a" * 64 + ".example from 10.0.0.1")
    await mon._process_line("x query[A] " + ("a." * 130) + "x from 10.0.0.1")
    await mon._process_line("x query[A] a..example from 10.0.0.1")
    assert len(sinks.rec.queries) == 2
    assert mon._lines_matched == 6


async def test_rpz_lines_counted(sinks):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    block = (
        "[1] unbound[1:0] info: rpz: applied [gadnet-ads] *.ads.example. nxdomain "
        "192.168.1.10@53321 x.ads.example. A IN"
    )
    passthru = block.replace("nxdomain", "passthru")
    loop = block.replace("192.168.1.10", "127.0.0.1")
    for line in (block, passthru, loop):
        await mon._process_line(line)
    assert sinks.rec.blocks == [("x.ads.example", "gadnet-ads")]
    assert sinks.ai.recorded == [("192.168.1.10", "x.ads.example", True)]


@pytest.mark.parametrize("source", ["127.0.0.2", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1"])
async def test_loopback_forms_do_not_reach_query_or_rpz_sinks(sinks, source):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    await mon._process_line(UNBOUND_LINE.replace("192.168.1.10", source))
    await mon._process_line(
        "[1] unbound[1:0] info: rpz: applied [test] ads.example. nxdomain "
        f"{source}@53000 ads.example. A IN"
    )

    assert sinks.rec.queries == [] and sinks.rec.blocks == []
    assert sinks.ai.recorded == []
    sinks.cond.check_trigger.assert_not_awaited()
    sinks.fraud.check_fraud_trigger.assert_not_awaited()


async def test_unmatched_lines_and_format_warning(sinks):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    for _ in range(21):
        await mon._process_line("dnsmasq[1]: query[BOGUS] weird")
    await mon._process_line("dnsmasq[1]: DHCPACK something")
    assert mon._format_warning_issued is True
    assert mon._lines_with_query_token == 21
    assert mon._lines_matched == 0


async def test_unbound_format_warning_rearms_after_a_valid_query(sinks, caplog):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    invalid = UNBOUND_LINE.replace("bank.example. A", "private.example. UNKNOWN")
    for _ in range(21):
        await mon._process_line(invalid)
    await mon._process_line(UNBOUND_LINE)
    assert mon._format_warning_issued is False
    for _ in range(20):
        await mon._process_line(invalid)

    assert caplog.text.count("DNS query log format may have changed") == 2
    assert "private.example" not in caplog.text and "192.168.1.10" not in caplog.text


async def test_idn_observer_failure_preserves_protection_dispatch(sinks, monkeypatch):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    observer = AsyncMock(side_effect=RuntimeError("observer unavailable"))
    monkeypatch.setattr(mon, "_check_idn_homograph_at_query_time", observer)

    await mon._process_line(UNBOUND_LINE)

    sinks.cond.check_trigger.assert_awaited_once_with("bank.example", "192.168.1.10")
    sinks.fraud.check_fraud_trigger.assert_awaited_once_with(
        "bank.example", "192.168.1.10"
    )


async def test_trigger_error_latch_and_idn(sinks):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    sinks.cond.check_trigger.side_effect = RuntimeError("redis")
    await mon._process_line(UNBOUND_LINE)
    await mon._process_line(UNBOUND_LINE)
    assert mon._trigger_error_warned is True
    homograph = "p\u0430ypal.com"
    await mon._check_idn_homograph_at_query_time(homograph, "10.0.0.5")
    await mon._check_idn_homograph_at_query_time(homograph, "10.0.0.5")
    assert sinks.audit.types() == ["dns_idn_homograph_observed"]
    assert sinks.alerts.await_count == 1
    assert mon._idn_observe_throttled == 1
    await mon._check_idn_homograph_at_query_time("plain.example", "10.0.0.5")
    assert mon._idn_observe_total == 2


async def test_idn_cap_and_audit_failure(sinks, monkeypatch):
    mon = dqm.DNSQueryMonitor(log_path="unused.log")
    monkeypatch.setattr(dqm, "_IDN_OBSERVE_MAX_KEYS", 1)
    sinks.audit.log_security_event = AsyncMock(side_effect=RuntimeError)
    await mon._check_idn_homograph_at_query_time("p\u0430ypal.com", "10.0.0.1")
    await mon._check_idn_homograph_at_query_time("p\u0430ypal.com", "10.0.0.2")
    assert list(mon._idn_observe_seen) == [("10.0.0.2", "p\u0430ypal.com")]


def test_read_new_lines(tmp_path, monkeypatch):
    log = tmp_path / "q.log"
    log.write_text("one\n\ntwo\n")
    mon = dqm.DNSQueryMonitor(log_path=str(log))
    pos, lines = mon._read_new_lines(str(log), 0)
    assert lines == ["one", "two"] and pos == log.stat().st_size
    assert mon._read_new_lines(str(log), pos) == (pos, [])
    assert mon._read_new_lines(str(tmp_path / "missing"), 0) is None
    real_open = builtins.open
    errors = [PermissionError("denied"), PermissionError("denied"), OSError("io")]

    def _open(path, *a, **k):
        if errors and str(path) == str(log):
            raise errors.pop(0)
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", _open)
    assert mon._read_new_lines(str(log), 0) is None
    assert mon._eacces_warned is True
    assert mon._read_new_lines(str(log), 0) is None
    assert mon._read_new_lines(str(log), 0) is None
    assert mon._read_new_lines(str(log), 0)[1] == ["one", "two"]
    assert mon._eacces_warned is False


def test_default_log_path(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_QUERY_LOG_PATH", "/tmp/x.log")
    assert dqm._default_log_path() == "/tmp/x.log"
    config = importlib.import_module("api.core.config")

    def _boom(*a, **k):
        raise RuntimeError

    monkeypatch.setattr(config, "_get_system_value", _boom)
    assert dqm._default_log_path() == dqm.DNS_QUERY_LOG_PATH


def test_log_batch_preserves_split_record(tmp_path, monkeypatch):
    monkeypatch.setattr(dqm, "_QUERY_LOG_BATCH_BYTES", 12)
    log = tmp_path / "q.log"
    log.write_bytes(b"first\nsecond")
    mon = dqm.DNSQueryMonitor(log_path=str(log))
    assert (
        mon._read_new_lines(str(log), 0, expected_inode=log.stat().st_ino + 1) is None
    )

    pos, lines = mon._read_new_lines(str(log), 0)
    assert (pos, lines) == (6, ["first"])
    assert mon._read_new_lines(str(log), pos) == (pos, [])
    with log.open("ab") as handle:
        handle.write(b" line\nlast\n")

    pos, lines = mon._read_new_lines(str(log), pos)
    assert (pos, lines) == (18, ["second line"])
    assert mon._read_new_lines(str(log), pos) == (23, ["last"])


def test_log_batch_skips_oversized_record_and_historical_fragment(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(dqm, "_QUERY_LOG_BATCH_BYTES", 8)
    log = tmp_path / "q.log"
    log.write_bytes(b"x" * 18 + b"\nnext\n")
    mon = dqm.DNSQueryMonitor(log_path=str(log))

    assert mon._read_new_lines(str(log), 0) == (8, [])
    assert mon._read_new_lines(str(log), 8) == (16, [])
    assert mon._read_new_lines(str(log), 16) == (24, ["next"])
    assert mon._read_new_lines(str(log), 18) == (24, ["next"])


async def test_query_log_poll_drains_batches_and_isolates_record_failures(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(dqm, "_QUERY_LOG_BATCH_BYTES", 16)
    log = tmp_path / "q.log"
    log.write_bytes(b"bad\nsecond\nnext-part\n")
    mon = dqm.DNSQueryMonitor(log_path=str(log))
    mon._log_was_missing = True
    processing = AsyncMock(side_effect=[RuntimeError("record"), None, None])
    monkeypatch.setattr(mon, "_process_line", processing)

    assert await mon._poll_query_log() == 0
    assert [call.args[0] for call in processing.await_args_list] == ["bad", "second"]
    assert await mon._poll_query_log() == 1
    processing.assert_awaited_with("next-part")
    assert mon._position == log.stat().st_size


async def test_monitor_loop_tails_and_rotates(sinks, tmp_path, monkeypatch):
    log = tmp_path / "unbound.log"
    mon = dqm.DNSQueryMonitor(log_path=str(log))
    processed: list = []

    async def _proc(line):
        processed.append(line)

    mon._process_line = _proc
    steps = {"n": 0}
    real_sleep = asyncio.sleep

    async def _sleep(seconds):
        steps["n"] += 1
        n = steps["n"]
        if n == 1:
            log.write_text("first\n")
        elif n == 2:
            with open(log, "a") as fh:
                fh.write("second\n")
        elif n == 3:
            log.write_text("x\n")
        elif n == 4:
            raise RuntimeError("transient")
        elif n >= 6:
            mon._running = False
        await real_sleep(0)

    monkeypatch.setattr(dqm.asyncio, "sleep", _sleep)
    mon._running = True
    await mon._monitor_loop()
    assert processed[:3] == ["first", "second", "x"]
    assert sinks.db.store[mon._HEARTBEAT_KEY]["log_path"] == str(log)
    assert sinks.ai.maybe_flush.await_count >= 2


async def test_existing_log_starts_at_end(sinks, tmp_path, monkeypatch):
    log = tmp_path / "unbound.log"
    log.write_text("old line\n")
    mon = dqm.DNSQueryMonitor(log_path=str(log))
    processed: list = []

    async def _proc(line):
        processed.append(line)

    mon._process_line = _proc

    async def _sleep(seconds):
        mon._running = False

    monkeypatch.setattr(dqm.asyncio, "sleep", _sleep)
    mon._running = True
    await mon._monitor_loop()
    assert processed == []
    assert mon._position == log.stat().st_size


async def test_start_stop_and_liveness(sinks, tmp_path, monkeypatch):
    mon = dqm.DNSQueryMonitor(log_path=str(tmp_path / "none.log"))
    monkeypatch.setattr(dqm, "dns_query_monitor", mon)
    assert await dqm.DNSQueryMonitor.is_running_anywhere() is False
    await mon.start()
    await mon.start()
    assert mon.is_running and await dqm.DNSQueryMonitor.is_running_anywhere()
    await asyncio.sleep(0)
    await mon.stop()
    assert mon._task is None and not mon.is_running
    sinks.ai.flush.assert_awaited_once()
    assert mon._HEARTBEAT_KEY not in sinks.db.store
    sinks.db.store[mon._HEARTBEAT_KEY] = {"pid": 1}
    assert await dqm.DNSQueryMonitor.is_running_anywhere() is True
    sinks.ai.flush.side_effect = RuntimeError
    await mon.stop()


async def test_stopping_old_monitor_preserves_new_heartbeat(sinks, tmp_path):
    old = dqm.DNSQueryMonitor(log_path=str(tmp_path / "q.log"))
    new = dqm.DNSQueryMonitor(log_path=str(tmp_path / "q.log"))
    await old._refresh_heartbeat()
    await new._refresh_heartbeat()

    await old.stop()

    assert sinks.db.store[old._HEARTBEAT_KEY] == new._heartbeat
    await new.stop()
    assert old._HEARTBEAT_KEY not in sinks.db.store


async def test_stale_local_heartbeat_is_ignored_and_task_can_restart(
    sinks, tmp_path, monkeypatch
):
    mon = dqm.DNSQueryMonitor(log_path=str(tmp_path / "q.log"))
    monkeypatch.setattr(dqm, "dns_query_monitor", mon)

    async def finish_after_heartbeat():
        await mon._refresh_heartbeat()

    pending = asyncio.Event()
    loop = AsyncMock(side_effect=finish_after_heartbeat)
    monkeypatch.setattr(mon, "_monitor_loop", loop)
    await mon.start()
    assert mon._task is not None
    await mon._task

    old_heartbeat = sinks.db.store[mon._HEARTBEAT_KEY]
    assert not mon.is_running
    assert not await dqm.DNSQueryMonitor.is_running_anywhere()

    loop.side_effect = pending.wait
    await mon.start()
    assert mon.is_running and mon._heartbeat != old_heartbeat
    await mon.stop()
    assert mon._HEARTBEAT_KEY not in sinks.db.store


async def test_remote_heartbeat_requires_redis_and_valid_payload(sinks):
    key = dqm.DNSQueryMonitor._HEARTBEAT_KEY
    sinks.db.store[key] = {"pid": 1}
    sinks.db.redis_ok = False
    assert not await dqm.DNSQueryMonitor.is_running_anywhere()

    sinks.db.redis_ok = True
    sinks.db.store[key] = {"pid": "1"}
    assert not await dqm.DNSQueryMonitor.is_running_anywhere()
