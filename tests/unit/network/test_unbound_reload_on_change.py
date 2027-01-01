from __future__ import annotations

import asyncio
import os
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter import unbound_utils
from api.network.dns_filter.unbound_config_generator import (
    EVERYONE_TARGET,
    ScopedDomainList,
    UnboundConfigGenerator,
)


def _plain_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_digest_ignores_timestamp_lines_only():
    a = (
        "# GADNET\n# Updated: 2026-10-01T18:46:17Z\nserver:\n"
        "@ IN SOA localhost. root.localhost. (\n"
        "    1790700377 ; serial (timestamp)\n)\nads.example CNAME .\n"
    )
    b = a.replace("18:46:17", "19:05:40").replace("1790700377", "1790701540")
    assert unbound_utils.config_digest(a) == unbound_utils.config_digest(b)
    assert unbound_utils.config_digest(a) == unbound_utils.config_digest(
        b.encode("utf-8")
    )
    c = b.replace("ads.example", "more-ads.example")
    assert unbound_utils.config_digest(a) != unbound_utils.config_digest(c)


@pytest.mark.asyncio
async def test_atomic_write_leaves_a_file_differing_only_in_timestamp(tmp_path):
    target = tmp_path / "rpz-conditional.conf"
    target.write_text("# Updated: 2026-10-01T18:00:00Z\nrpz:\n", encoding="utf-8")
    mtime = target.stat().st_mtime_ns
    with (
        patch.object(unbound_utils, "_atomic_write_sync", side_effect=_plain_write),
        patch.object(unbound_utils, "schedule_lbu_commit_debounced") as commit,
    ):
        wrote = await unbound_utils.atomic_write(
            target, "# Updated: 2026-10-01T19:00:00Z\nrpz:\n"
        )
        assert wrote is False
        assert target.stat().st_mtime_ns == mtime
        commit.assert_not_called()

        wrote = await unbound_utils.atomic_write(
            target, "# Updated: 2026-10-01T19:00:00Z\nrpz:\n    name: x\n"
        )
        assert wrote is True
        assert "name: x" in target.read_text(encoding="utf-8")
        commit.assert_called_once()


@pytest.mark.asyncio
async def test_generator_render_an_hour_later_owes_no_reload(tmp_path):
    from tests.unit.network.test_dns_policy_front import _render

    (tmp_path / "rpz").mkdir()
    (tmp_path / "conf.d").mkdir()
    gen = UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"),
        conf_directory=str(tmp_path / "conf.d"),
        ttl=300,
    )
    everyone = ScopedDomainList(
        name="src-adguard",
        tag="gs_adguard",
        scope="source",
        targets=[EVERYONE_TARGET],
        blacklist={"ads.example"},
    )
    gen.begin_transaction()
    await _render(gen, tmp_path, scoped_lists=[everyone])
    await gen.commit_transaction()
    assert gen.reload_pending
    gen.reload_pending = False

    later = datetime.now(UTC) + timedelta(hours=1)

    class _Later(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ARG003
            return later

    gen2 = UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"),
        conf_directory=str(tmp_path / "conf.d"),
        ttl=300,
    )
    with (
        patch(
            "api.network.dns_filter.unbound_config_generator.datetime",
            _Later,
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.time.time",
            return_value=time.time() + 3600,
        ),
    ):
        gen2.begin_transaction()
        await _render(gen2, tmp_path, scoped_lists=[everyone])
        await gen2.commit_transaction()
    assert gen2.changed_paths == set()
    assert gen2.reload_pending is False


@pytest.mark.asyncio
async def test_generator_rechecks_cached_digest_after_external_replacement(tmp_path):
    gen = UnboundConfigGenerator(conf_directory=str(tmp_path))
    target = tmp_path / "policy.conf"
    desired = "# policy A\n"
    target.write_text(desired, encoding="utf-8")
    previous = target.stat()
    gen.begin_transaction()
    await gen._atomic_write(target, desired)
    assert gen.changed_paths == set()

    replacement = tmp_path / "replacement"
    replacement.write_text("# policy B\n", encoding="utf-8")
    os.utime(replacement, ns=(previous.st_atime_ns, previous.st_mtime_ns))
    replacement.replace(target)
    with patch.object(unbound_utils, "_atomic_write_sync", side_effect=_plain_write):
        await gen._atomic_write(target, desired)
    assert target.read_text(encoding="utf-8") == desired
    assert gen.changed_paths == {target}


@pytest.fixture
def watched(tmp_path):
    conf = tmp_path / "unbound.conf"
    conf.write_text("server:\n", encoding="utf-8")
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    rpz_dir = tmp_path / "rpz"
    rpz_dir.mkdir()
    (rpz_dir / "a.rpz").write_text("a\n", encoding="utf-8")
    with patch.object(
        unbound_utils,
        "_reload_watch_paths",
        return_value=([conf], [conf_dir, rpz_dir]),
    ):
        yield rpz_dir


@pytest.mark.asyncio
async def test_unchanged_configuration_is_not_reloaded_again(watched):
    now = AsyncMock(return_value=True)
    with patch.object(unbound_utils, "_reload_unbound_now", now):
        assert await unbound_utils.reload_unbound() is True
        assert now.await_count == 1
        assert await unbound_utils.reload_needed() is False

        assert await unbound_utils.reload_unbound() is True
        assert await unbound_utils.reload_unbound() is True
        assert now.await_count == 1

        f = watched / "a.rpz"
        f.write_text("a\nb\n", encoding="utf-8")
        assert await unbound_utils.reload_needed() is True
        assert await unbound_utils.reload_unbound() is True
        assert now.await_count == 2

        assert await unbound_utils.reload_unbound(force=True) is True
        assert now.await_count == 3


@pytest.mark.asyncio
async def test_a_failed_reload_is_retried_on_the_next_call(watched):
    now = AsyncMock(side_effect=[False, True])
    with patch.object(unbound_utils, "_reload_unbound_now", now):
        assert await unbound_utils.reload_unbound() is False
        assert await unbound_utils.reload_unbound() is True
    assert now.await_count == 2


@pytest.mark.asyncio
async def test_callers_within_the_settle_window_share_one_reload(watched):
    started = 0

    async def slow_reload():
        nonlocal started
        started += 1
        await asyncio.sleep(0.05)
        return True

    with (
        patch.object(unbound_utils, "_reload_unbound_now", side_effect=slow_reload),
        patch.object(unbound_utils, "_reload_settle_seconds", return_value=0.1),
        patch.object(
            unbound_utils,
            "_config_fingerprint_sync",
            side_effect=lambda: os.urandom(8).hex(),
        ),
    ):
        results = await asyncio.gather(
            *(unbound_utils.reload_unbound() for _ in range(5))
        )
    assert results == [True] * 5
    assert started == 1


@pytest.mark.asyncio
async def test_a_write_during_a_running_reload_gets_its_own_reload(watched):
    gate = asyncio.Event()
    entered = asyncio.Event()
    calls = 0

    async def reload_now():
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            await gate.wait()
        return True

    with patch.object(unbound_utils, "_reload_unbound_now", side_effect=reload_now):
        first = asyncio.create_task(unbound_utils.reload_unbound())
        await asyncio.wait_for(entered.wait(), timeout=5)
        (watched / "a.rpz").write_text("changed\n", encoding="utf-8")
        second = asyncio.create_task(unbound_utils.reload_unbound())
        await asyncio.sleep(0.01)
        gate.set()
        assert await first is True
        assert await second is True
    assert calls == 2


@pytest.mark.asyncio
async def test_known_state_survives_an_api_restart_only_for_the_same_unbound(
    watched, tmp_path
):
    state = tmp_path / "unbound-reload.state"
    pid = {"value": "4242"}
    now = AsyncMock(return_value=True)
    with (
        patch.object(unbound_utils, "_reload_state_path", return_value=state),
        patch.object(unbound_utils, "_unbound_pid", side_effect=lambda: pid["value"]),
        patch.object(unbound_utils, "_reload_unbound_now", now),
    ):
        assert await unbound_utils.reload_unbound() is True
        assert state.exists()

        unbound_utils._reload_fingerprint = None
        assert await unbound_utils.reload_unbound() is True
        assert now.await_count == 1

        unbound_utils._reload_fingerprint = None
        pid["value"] = "5151"
        assert await unbound_utils.reload_needed() is True
        assert await unbound_utils.reload_unbound() is True
        assert now.await_count == 2


@pytest.mark.asyncio
async def test_conditional_reload_skips_checkconf_when_nothing_moved():
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager
    from api.network.dns_filter.unbound_config_generator import (
        unbound_config_generator,
    )

    mgr = ConditionalBlockManager.__new__(ConditionalBlockManager)
    check = AsyncMock(return_value=(True, ""))
    reload = AsyncMock(return_value=True)
    with (
        patch.object(mgr, "_enforcement_deferred", return_value=False, create=True),
        patch.object(unbound_utils, "reload_needed", AsyncMock(return_value=False)),
        patch.object(unbound_config_generator, "check_config", check),
        patch("api.network.dns_filter.conditional_manager.reload_unbound", reload),
    ):
        assert await mgr._safe_reload_unbound() is True
    check.assert_not_awaited()
    reload.assert_not_awaited()

    with (
        patch.object(mgr, "_enforcement_deferred", return_value=False, create=True),
        patch.object(unbound_utils, "reload_needed", AsyncMock(return_value=True)),
        patch.object(unbound_config_generator, "check_config", check),
        patch("api.network.dns_filter.conditional_manager.reload_unbound", reload),
    ):
        assert await mgr._safe_reload_unbound() is True
    check.assert_awaited_once()
    reload.assert_awaited_once()
