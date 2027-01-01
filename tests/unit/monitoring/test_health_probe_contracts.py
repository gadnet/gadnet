import asyncio
import json
import threading
from functools import partial
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core import database
from api.core.config import SYSTEM_CONFIG
from api.core.exceptions import HTTPServiceUnavailableError
from api.monitoring import health_check as hc


async def test_redis_probe_cannot_accept_a_fallback_read(monkeypatch):
    fake = SimpleNamespace(
        get=AsyncMock(return_value=None), ping=AsyncMock(return_value=False)
    )
    monkeypatch.setattr(database, "db", fake)
    assert await hc._check_redis_ping() is False
    fake.ping.assert_awaited_once_with(primary_only=True)
    fake.get.assert_not_awaited()


async def test_redis_probe_timeout_is_not_ready(monkeypatch):
    async def stalled(**kwargs):
        await asyncio.Event().wait()

    monkeypatch.setitem(SYSTEM_CONFIG, "DATABASE_HEALTH_TIMEOUT_SECONDS", "0.01")
    monkeypatch.setattr(database, "db", SimpleNamespace(ping=stalled))
    assert await hc._check_redis_ping() is False


async def test_readiness_does_not_publish_exception_details(monkeypatch):
    ping = AsyncMock(side_effect=RuntimeError("/private/store secret-value"))
    monkeypatch.setattr(database, "db", SimpleNamespace(ping=ping))
    response = await hc.readiness_probe()
    assert response.status_code == 503
    assert json.loads(response.body) == {
        "status": "not_ready",
        "reason": "database unavailable",
    }


async def test_readiness_timeout_returns_503(monkeypatch):
    async def stalled():
        await asyncio.Event().wait()

    monkeypatch.setitem(SYSTEM_CONFIG, "DATABASE_HEALTH_TIMEOUT_SECONDS", "0.01")
    monkeypatch.setattr(database, "db", SimpleNamespace(ping=stalled))
    response = await hc.readiness_probe()
    assert response.status_code == 503


def test_restart_log_tail_is_bounded_and_decodes_partial_utf8(tmp_path, monkeypatch):
    log = tmp_path / "restart.log"
    log.write_bytes(b"old history" * 10000 + "ąDONE".encode())
    monkeypatch.setitem(SYSTEM_CONFIG, "RESTART_LOG_TAIL_BYTES", "5")
    assert hc._read_restart_log_tail(str(log)) == "\ufffdDONE"


async def test_restart_log_read_runs_off_event_loop(tmp_path, monkeypatch):
    log = tmp_path / "restart.log"
    log.write_text("restart pending")
    event_thread = threading.get_ident()
    threads = []
    original = hc._read_restart_log_tail

    def read(path):
        threads.append(threading.get_ident())
        return original(path)

    monkeypatch.setattr(hc, "RESTART_LOG_PATH", str(log))
    monkeypatch.setattr(hc, "_read_restart_log_tail", read)
    monkeypatch.setattr(hc, "_check_dns_resolution", AsyncMock(return_value=False))
    monkeypatch.setattr(hc, "_check_redis_ping", AsyncMock(return_value=False))
    monkeypatch.setattr(hc, "_check_certificate_files", lambda: False)
    monkeypatch.setattr(
        hc, "_get_health_status_detail", AsyncMock(return_value=("unhealthy", []))
    )
    monkeypatch.setattr(hc, "_check_internet_egress", AsyncMock(return_value=False))
    monkeypatch.setattr(hc, "_read_restart_in_progress", AsyncMock(return_value=False))
    result = await hc.get_restart_status()
    assert not result.redirect_ready
    assert threads and all(t != event_thread for t in threads)


@pytest.mark.parametrize("error_type", [FileNotFoundError, PermissionError, ValueError])
async def test_restart_log_errors_do_not_publish_internal_details(
    monkeypatch, error_type
):
    def fail(_path):
        raise error_type("/private/store secret-value")

    monkeypatch.setattr(hc, "_read_restart_log_tail", fail)
    with pytest.raises(HTTPServiceUnavailableError) as raised:
        await hc.get_restart_status()
    assert raised.value.detail["message"] == "Restart log unavailable"
    assert raised.value.detail["error_reference"].startswith("GAD-503-")
    assert raised.value.status_code == 503


async def test_restart_probes_overlap_and_read_handover_lock_last(monkeypatch):
    started, completed = set(), set()
    all_started = asyncio.Event()

    async def probe(name, result, *_args):
        started.add(name)
        if len(started) == 4:
            all_started.set()
        await all_started.wait()
        completed.add(name)
        return result

    async def restart_lock():
        assert completed == {"dns", "redis", "health", "egress"}
        return True

    event_thread = threading.get_ident()
    cert_threads = []

    def certificates():
        cert_threads.append(threading.get_ident())
        return True

    monkeypatch.setattr(
        hc,
        "_load_restart_log",
        AsyncMock(return_value="RESTART COMPLETED SUCCESSFULLY"),
    )
    monkeypatch.setattr(hc, "_check_dns_resolution", partial(probe, "dns", True))
    monkeypatch.setattr(hc, "_check_redis_ping", partial(probe, "redis", True))
    monkeypatch.setattr(
        hc, "_get_health_status_detail", partial(probe, "health", ("healthy", []))
    )
    monkeypatch.setattr(hc, "_check_internet_egress", partial(probe, "egress", True))
    monkeypatch.setattr(hc, "_check_certificate_files", certificates)
    monkeypatch.setattr(hc, "_read_restart_in_progress", restart_lock)

    result = await asyncio.wait_for(hc.get_restart_status(), timeout=1)
    assert result.success and result.redirect_ready
    assert not result.handover_ready
    assert result.message.startswith("Restart still in progress")
    assert cert_threads and all(t != event_thread for t in cert_threads)
