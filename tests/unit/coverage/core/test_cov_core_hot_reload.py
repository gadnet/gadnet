from __future__ import annotations

import asyncio
import json
import sys
import types

import pytest
from redis.exceptions import TimeoutError as RedisTimeoutError

from api.core import config as cfgmod
from api.core import config_hot_reload as hot
from api.core import database, process_identity, pubsub_utils
from api.core.redirects import js_string_literal, safe_local_path


class FakePubSub:

    def __init__(self, messages, end_exc=asyncio.CancelledError):
        self.messages = list(messages)
        self.end_exc = end_exc
        self.subscribed: list[str] = []
        self.unsubscribed: list[str] = []
        self.closed = False
        self.fail_close = False

    async def subscribe(self, ch):
        self.subscribed.append(ch)

    async def psubscribe(self, ch):
        self.subscribed.append(ch)

    async def unsubscribe(self, ch):
        if self.fail_close:
            raise ConnectionError("gone")
        self.unsubscribed.append(ch)

    async def punsubscribe(self, ch):
        self.unsubscribed.append(ch)

    async def aclose(self):
        self.closed = True

    async def get_message(self, ignore_subscribe_messages=True, timeout=None):
        if self.messages:
            return self.messages.pop(0)
        raise self.end_exc()


def _install_client(monkeypatch, pubsubs):
    queue = list(pubsubs)
    client = types.SimpleNamespace(pubsub=lambda: queue.pop(0))
    fake_db = types.SimpleNamespace(redis_backend=types.SimpleNamespace(client=client))
    monkeypatch.setattr(database, "_db_instance", fake_db)


@pytest.fixture
def monitoring(monkeypatch):
    mon = cfgmod.get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_MODE", mon.TRAFFIC_ACCT_MODE)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_ENABLED", mon.TRAFFIC_ACCT_ENABLED)
    monkeypatch.setattr(mon, "_traffic_acct_mode_epoch", mon.traffic_acct_mode_epoch)
    monkeypatch.setattr(
        mon, "_traffic_acct_mode_revision", mon.traffic_acct_mode_revision
    )
    return mon


@pytest.fixture
def sysconf(monkeypatch):
    data: dict[str, str] = {}
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", data)
    return data


def test_apply_traffic_acct_mode_live(monitoring, sysconf):
    hot.apply_traffic_acct_mode_live("off")
    assert monitoring.TRAFFIC_ACCT_MODE == "off"
    assert monitoring.TRAFFIC_ACCT_ENABLED is False
    sysconf["TRAFFIC_ACCT_MODE"] = "aggregate"
    hot.apply_traffic_acct_mode_live("garbage")
    assert monitoring.TRAFFIC_ACCT_MODE == "aggregate"
    sysconf["TRAFFIC_ACCT_MODE"] = "also-garbage"
    hot.apply_traffic_acct_mode_live("")
    assert monitoring.TRAFFIC_ACCT_MODE == "aggregate"


def test_kick_traffic_poll_job(monkeypatch):
    from api.scheduling import scheduler

    calls = []
    sched = types.SimpleNamespace(modify_job=lambda job, **kw: calls.append((job, kw)))
    monkeypatch.setattr(scheduler, "get_scheduler", lambda: sched)
    hot._kick_traffic_poll_job()
    assert calls[0][0] == "traffic_accounting_poll"
    assert "next_run_time" in calls[0][1]
    monkeypatch.setattr(scheduler, "get_scheduler", lambda: None)
    hot._kick_traffic_poll_job()

    def boom():
        raise RuntimeError("no scheduler")

    monkeypatch.setattr(scheduler, "get_scheduler", boom)
    hot._kick_traffic_poll_job()
    assert len(calls) == 1


async def test_traffic_mode_listener_uses_disk_and_kicks_only_on_change(
    monitoring, sysconf, monkeypatch, system_conf_path
):
    hot.apply_traffic_acct_mode_live("off")
    system_conf_path.write_text("TRAFFIC_ACCT_MODE=off\n", encoding="utf-8")
    ps = FakePubSub(
        [
            {"type": "message", "data": b"off"},
            {"type": "subscribe", "data": 1},
            {"type": "message", "data": "aggregate"},
        ]
    )
    receive = ps.get_message

    async def receive_after_save(**kwargs):
        if len(ps.messages) == 2:
            system_conf_path.write_text(
                "TRAFFIC_ACCT_MODE=aggregate\n", encoding="utf-8"
            )
        return await receive(**kwargs)

    monkeypatch.setattr(ps, "get_message", receive_after_save)
    _install_client(monkeypatch, [ps])
    kicks = []
    monkeypatch.setattr(
        hot,
        "_kick_traffic_poll_job",
        lambda: kicks.append(monitoring.TRAFFIC_ACCT_MODE),
    )
    with pytest.raises(asyncio.CancelledError):
        await hot.traffic_acct_mode_pubsub_listener(kick_poll_job=True)
    assert monitoring.TRAFFIC_ACCT_MODE == "aggregate"
    assert kicks == ["aggregate"]
    assert sysconf["TRAFFIC_ACCT_MODE"] == "aggregate"
    assert ps.subscribed == [hot.TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL]
    assert ps.closed


async def test_traffic_mode_listener_reconnects(
    monitoring, sysconf, monkeypatch, system_conf_path
):
    hot.apply_traffic_acct_mode_live("off")
    system_conf_path.write_text("TRAFFIC_ACCT_MODE=off\n", encoding="utf-8")
    first = FakePubSub([], end_exc=RedisTimeoutError)
    first.fail_close = True
    second = FakePubSub([], end_exc=RuntimeError)
    third = FakePubSub([{"type": "message", "data": b"per-device"}])
    _install_client(monkeypatch, [first, second, third])
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)
        if len(sleeps) == 1:
            system_conf_path.write_text(
                "TRAFFIC_ACCT_MODE=per-device\n", encoding="utf-8"
            )

    monkeypatch.setattr(hot.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await hot.traffic_acct_mode_pubsub_listener()
    assert sleeps == [10.0, 10.0]
    assert monitoring.TRAFFIC_ACCT_MODE == "per-device"


async def test_traffic_reconnect_observes_new_epoch_in_same_mode(
    monitoring, sysconf, monkeypatch, system_conf_path
):
    epoch_key = cfgmod.TRAFFIC_ACCT_MODE_EPOCH_KEY
    first_epoch, new_epoch = "0" * 32, "1" * 32
    hot.apply_traffic_acct_mode_live("per-device", epoch=first_epoch)
    revision = monitoring.traffic_acct_mode_revision
    system_conf_path.write_text(
        f"TRAFFIC_ACCT_MODE=per-device\n{epoch_key}={first_epoch}\n", encoding="utf-8"
    )
    first = FakePubSub([], end_exc=RedisTimeoutError)
    second = FakePubSub([])
    _install_client(monkeypatch, [first, second])

    async def reconnect(_delay):
        system_conf_path.write_text(
            f"TRAFFIC_ACCT_MODE=per-device\n{epoch_key}={new_epoch}\n", encoding="utf-8"
        )

    kicks = []
    monkeypatch.setattr(hot.asyncio, "sleep", reconnect)
    monkeypatch.setattr(
        hot,
        "_kick_traffic_poll_job",
        lambda: kicks.append(monitoring.traffic_acct_mode_epoch),
    )
    with pytest.raises(asyncio.CancelledError):
        await hot.traffic_acct_mode_pubsub_listener(kick_poll_job=True)
    assert monitoring.TRAFFIC_ACCT_MODE == "per-device"
    assert monitoring.traffic_acct_mode_revision == revision + 1
    assert sysconf[epoch_key] == new_epoch
    assert kicks == [new_epoch]


async def test_listeners_wait_for_client(monkeypatch, system_conf_path):
    fake_db = types.SimpleNamespace(redis_backend=types.SimpleNamespace(client=None))
    monkeypatch.setattr(database, "_db_instance", fake_db)
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)
        raise asyncio.CancelledError

    monkeypatch.setattr(hot.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await hot.traffic_acct_mode_pubsub_listener()
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sleeps == [5.0, 5.0]


def test_apply_system_value_from_disk(sysconf, monkeypatch):
    monkeypatch.setattr(
        cfgmod, "_load_system_conf", lambda: {"WEBPUSH_MIN_SEVERITY": "high"}
    )
    sysconf.update(PUSH_TTL_SECONDS="86400", IPS_AUTO_CRITICAL="false")
    assert hot.apply_system_value_from_disk("WEBPUSH_MIN_SEVERITY") is True
    assert hot.apply_system_value_from_disk("PUSH_TTL_SECONDS") is True
    assert hot.apply_system_value_from_disk("IPS_AUTO_CRITICAL") is False
    assert hot.apply_system_value_from_disk("UNKNOWN_KEY") is False
    assert sysconf == {"WEBPUSH_MIN_SEVERITY": "high", "IPS_AUTO_CRITICAL": "false"}
    assert hot.apply_system_value_from_disk("lower") is False
    assert hot.apply_system_value_from_disk("") is False


@pytest.fixture
def system_conf_path(tmp_path, monkeypatch):
    path = tmp_path / "system.conf"
    monkeypatch.setattr(cfgmod, "_find_system_conf_path", lambda: str(path))
    return path


async def test_config_changed_listener(sysconf, monkeypatch, system_conf_path):
    system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=high\n", encoding="utf-8")
    first = FakePubSub([], end_exc=TimeoutError)
    second = FakePubSub([], end_exc=ValueError)
    third = FakePubSub(
        [
            {
                "type": "pmessage",
                "channel": b"config:changed:WEBPUSH_MIN_SEVERITY",
                "data": "low",
            },
            {"type": "pmessage", "channel": "config:changed:bad-key", "data": "1"},
            {"type": "message", "channel": "x", "data": "ignored"},
        ]
    )
    _install_client(monkeypatch, [first, second, third])

    async def fake_sleep(s):
        return None

    monkeypatch.setattr(hot.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sysconf == {"WEBPUSH_MIN_SEVERITY": "high"}
    assert third.subscribed == [hot.CONFIG_CHANGED_PATTERN]
    assert third.closed


async def test_iter_pubsub_messages_filters(monkeypatch):
    class PS:
        def __init__(self):
            self.timeouts = []
            self.items = [None, {"type": "subscribe"}, {"type": "message", "n": 1}]

        async def get_message(self, ignore_subscribe_messages, timeout):
            self.timeouts.append(timeout)
            return self.items.pop(0)

    ps = PS()
    gen = pubsub_utils.iter_pubsub_messages(ps, timeout=0.5)
    assert await gen.__anext__() == {"type": "message", "n": 1}
    assert ps.timeouts == [0.5, 0.5, 0.5]
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", {"PUBSUB_POLL_TIMEOUT_SEC": "2.5"})
    assert pubsub_utils._poll_timeout() == 2.5

    def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(pubsub_utils, "_get_system_value", boom)
    assert pubsub_utils._poll_timeout() == 15.0


def test_process_identity(monkeypatch):
    monkeypatch.setattr(process_identity, "_explicit_role", None)
    monkeypatch.delenv("GADNET_PROCESS_ROLE", raising=False)
    monkeypatch.setattr(sys, "argv", ["/opt/gadnet/api/worker.py"])
    assert process_identity.get_process_role() == "gadnet-worker"
    monkeypatch.setattr(sys, "argv", [])
    assert process_identity.get_process_role() == "gadnet"
    monkeypatch.setenv("GADNET_PROCESS_ROLE", "custom")
    assert process_identity.get_process_role() == "custom"
    process_identity.set_process_role("gadnet-enforcer")
    assert process_identity.get_process_role() == "gadnet-enforcer"
    assert process_identity.log_file_for_role("/l/api.log") == "/l/api-enforcer.log"
    assert process_identity.log_file_for_role("/l/api", "gadnet-worker") == (
        "/l/api-worker"
    )
    assert process_identity.log_file_for_role("/l/api.log", "gadnet") == "/l/api.log"
    process_identity.set_process_role("")
    assert process_identity._explicit_role is None


@pytest.mark.parametrize(
    "target,expected",
    [
        ("/admin", "/admin"),
        ("/a?b=1", "/a?b=1"),
        (None, None),
        ("", None),
        ("x" * 600, None),
        ("relative", None),
        ("//evil.com", None),
        ("/\\evil.com", None),
        ("/%5Cevil.com", None),
        ("/\tevil", None),
        ("/%2F%2Fevil.com", None),
        ("/%0aevil", None),
    ],
)
def test_safe_local_path(target, expected):
    assert safe_local_path(target) == expected


def test_js_string_literal_escapes_script_breakers():
    out = js_string_literal('</script>&"  ')
    assert "<" not in out and ">" not in out and "&" not in out
    assert " " not in out and " " not in out
    assert json.loads(out) == '</script>&"  '


@pytest.mark.parametrize("pattern", [False, True])
@pytest.mark.parametrize("failure", ["subscribe", "unsubscribe"])
async def test_subscription_errors_still_close(monkeypatch, pattern, failure):
    ps = FakePubSub([])

    async def broken(*args):
        raise ConnectionError("injected connection loss")

    method = ("p" if pattern else "") + failure
    monkeypatch.setattr(ps, method, broken)
    _install_client(monkeypatch, [ps])

    async def stop_retry(*args):
        raise asyncio.CancelledError

    monkeypatch.setattr(hot.asyncio, "sleep", stop_retry)
    listener = (
        hot.config_changed_pubsub_listener
        if pattern
        else hot.traffic_acct_mode_pubsub_listener
    )
    with pytest.raises(asyncio.CancelledError):
        await listener()
    assert ps.closed


async def test_config_reconnect_recovers_change_without_message(
    sysconf, monkeypatch, system_conf_path
):
    sysconf["WEBPUSH_MIN_SEVERITY"] = "low"
    system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=low\n", encoding="utf-8")
    _install_client(monkeypatch, [FakePubSub([], TimeoutError), FakePubSub([])])

    async def retry(*args):
        system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=high\n", encoding="utf-8")

    monkeypatch.setattr(hot.asyncio, "sleep", retry)
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sysconf["WEBPUSH_MIN_SEVERITY"] == "high"


async def test_traffic_subscription_recovers_persisted_mode(
    monitoring, sysconf, monkeypatch, system_conf_path
):
    hot.apply_traffic_acct_mode_live("off")
    system_conf_path.write_text("TRAFFIC_ACCT_MODE=aggregate\n", encoding="utf-8")
    kicks = []
    monkeypatch.setattr(
        hot,
        "_kick_traffic_poll_job",
        lambda: kicks.append(monitoring.TRAFFIC_ACCT_MODE),
    )
    ps = FakePubSub([])
    _install_client(monkeypatch, [ps])
    with pytest.raises(asyncio.CancelledError):
        await hot.traffic_acct_mode_pubsub_listener(kick_poll_job=True)
    assert monitoring.TRAFFIC_ACCT_MODE == "aggregate"
    assert monitoring.TRAFFIC_ACCT_ENABLED is True
    assert kicks == ["aggregate"]
    assert ps.closed


async def test_idle_read_recovers_missed_config_change(
    sysconf, monkeypatch, system_conf_path
):
    system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=low\n", encoding="utf-8")
    ps = FakePubSub([])
    reads = 0

    async def idle_then_stop(**kwargs):
        nonlocal reads
        reads += 1
        if reads == 1:
            system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=high\n", encoding="utf-8")
            return
        raise asyncio.CancelledError

    monkeypatch.setattr(ps, "get_message", idle_then_stop)
    _install_client(monkeypatch, [ps])
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sysconf["WEBPUSH_MIN_SEVERITY"] == "high"
    assert ps.closed


async def test_listener_reads_each_version_once_and_keeps_non_live_values(
    sysconf, monkeypatch, system_conf_path
):
    import threading

    sysconf["IPS_AUTO_CRITICAL"] = "false"
    system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=low\n", encoding="utf-8")
    original_read = cfgmod._read_system_conf
    parse_threads = []
    main_thread = threading.get_ident()

    def read(path):
        parse_threads.append(threading.get_ident())
        return original_read(path)

    allowed_message = {
        "type": "pmessage",
        "channel": "config:changed:WEBPUSH_MIN_SEVERITY",
        "data": "low",
    }
    ignored_message = {
        "type": "pmessage",
        "channel": "config:changed:IPS_AUTO_CRITICAL",
        "data": "true",
    }
    ps = FakePubSub([ignored_message, allowed_message, allowed_message, None])
    original_receive = ps.get_message

    async def receive(**kwargs):
        if len(ps.messages) == 4:
            updated = system_conf_path.with_suffix(".next")
            updated.write_text(
                "WEBPUSH_MIN_SEVERITY=high\nPUSH_TTL_SECONDS=120\nIPS_AUTO_CRITICAL=true\n",
                encoding="utf-8",
            )
            updated.replace(system_conf_path)
        elif len(ps.messages) == 3:
            assert sysconf["WEBPUSH_MIN_SEVERITY"] == "low"
        return await original_receive(**kwargs)

    monkeypatch.setattr(cfgmod, "_read_system_conf", read)
    monkeypatch.setattr(ps, "get_message", receive)
    _install_client(monkeypatch, [ps])
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sysconf == {
        "WEBPUSH_MIN_SEVERITY": "high",
        "PUSH_TTL_SECONDS": "120",
        "IPS_AUTO_CRITICAL": "false",
    }
    assert len(parse_threads) == 2
    assert main_thread not in parse_threads


async def test_listener_discards_snapshot_replaced_during_read(
    sysconf, monkeypatch, system_conf_path
):
    sysconf["WEBPUSH_MIN_SEVERITY"] = "medium"
    system_conf_path.write_text("WEBPUSH_MIN_SEVERITY=low\n", encoding="utf-8")
    replacement = system_conf_path.with_suffix(".next")
    replacement.write_text("WEBPUSH_MIN_SEVERITY=high\n", encoding="utf-8")
    read_system_conf = cfgmod._read_system_conf

    def read(path):
        values = read_system_conf(path)
        if replacement.exists():
            replacement.replace(system_conf_path)
        return values

    ps = FakePubSub([None])
    receive = ps.get_message

    async def check_before_idle(**kwargs):
        if ps.messages:
            assert sysconf["WEBPUSH_MIN_SEVERITY"] == "medium"
        return await receive(**kwargs)

    monkeypatch.setattr(cfgmod, "_read_system_conf", read)
    monkeypatch.setattr(ps, "get_message", check_before_idle)
    _install_client(monkeypatch, [ps])
    with pytest.raises(asyncio.CancelledError):
        await hot.config_changed_pubsub_listener()
    assert sysconf["WEBPUSH_MIN_SEVERITY"] == "high"


def test_reconcile_keeps_state_when_config_cannot_be_loaded(
    sysconf, monitoring, monkeypatch
):
    sysconf["WEBPUSH_MIN_SEVERITY"] = "high"
    hot.apply_traffic_acct_mode_live("off")
    monkeypatch.setattr(cfgmod, "_load_system_conf", dict)
    hot.reconcile_live_system_values()
    hot.reconcile_traffic_mode()
    assert sysconf["WEBPUSH_MIN_SEVERITY"] == "high"
    assert monitoring.TRAFFIC_ACCT_MODE == "off"


def test_reconcile_does_not_change_ips_settings(sysconf, monkeypatch):
    sysconf["IPS_AUTO_CRITICAL"] = "false"
    monkeypatch.setattr(
        cfgmod,
        "_load_system_conf",
        lambda: {"IPS_AUTO_CRITICAL": "true", "WEBPUSH_MIN_SEVERITY": "high"},
    )
    hot.reconcile_live_system_values()
    assert sysconf["IPS_AUTO_CRITICAL"] == "false"
    assert sysconf["WEBPUSH_MIN_SEVERITY"] == "high"
