import shutil
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.core import config
from api.infrastructure.system import lbu_debounce, privileged
from api.startup import lifespan


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        (300, 300),
        (600, 600),
        ("invalid", 300),
        ("nan", 300),
        ("inf", 300),
        (0, 300),
        (-1, 300),
    ],
)
async def test_commit_uses_configured_budget(monkeypatch, configured, expected):
    monkeypatch.setattr(config, "_get_system_value", lambda *args: configured)
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_lbu_low_disk_paths", list)
    runner = AsyncMock(return_value=b"")
    monkeypatch.setattr(privileged, "_run_async", runner)
    assert await privileged.priv_lbu_commit_async() is True
    runner.assert_awaited_once_with("lbu_commit", [], None, expected)


@pytest.mark.asyncio
async def test_explicit_shutdown_budget_is_preserved(monkeypatch):
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_lbu_low_disk_paths", list)
    runner = AsyncMock(return_value=b"")
    monkeypatch.setattr(privileged, "_run_async", runner)
    await privileged.priv_lbu_commit_async(timeout=17)
    runner.assert_awaited_once_with("lbu_commit", [], None, 17)


@pytest.mark.parametrize(("commit", "wait"), [(300, 180), (600, 180), (300, 900)])
def test_old_card_update_budget_includes_the_full_commit(
    monkeypatch, tmp_path, commit, wait
):
    values = {"LBU_COMMIT_TIMEOUT": commit, "UPDATE_COMMIT_WAIT_SEC": wait}
    monkeypatch.setattr(
        config, "_get_system_value", lambda key, default=None: values.get(key, default)
    )
    monkeypatch.setattr(lifespan.time, "time", lambda: 1000)
    monkeypatch.setattr(lifespan.time, "monotonic", lambda: 500)
    request = tmp_path / "missing-request"
    budget = max(wait, commit + 60)
    assert (
        lifespan._update_commit_deadline(str(request))
        == 500 + budget - lifespan._UPDATE_COMMIT_MARGIN_SECONDS
    )
    assert lbu_debounce._update_hold_seconds() == 60 + budget + 300


@pytest.mark.asyncio
async def test_retry_does_not_outlive_the_applier_budget(monkeypatch):
    flush = AsyncMock(side_effect=[False, True])
    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", flush)
    monkeypatch.setattr(lbu_debounce, "lbu_commit_timeout_seconds", lambda: 300)
    monkeypatch.setattr(lbu_debounce.time, "monotonic", lambda: 1000)
    assert await lbu_debounce.flush_lbu_commit_until("update-apply", 1120) is False
    assert flush.await_count == 1


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX shell required")
@pytest.mark.parametrize(
    ("commit", "wait", "expected"), [(300, 180, 360), (600, 180, 660), (300, 900, 900)]
)
def test_applier_waits_for_the_same_budget(commit, wait, expected):
    source = Path("router/scripts/service/gadnet-update-apply.sh").read_text(
        encoding="utf-8"
    )
    block = source[source.index('COMMIT_WAIT="') : source.index('RETAIN_ROLLBACKS="')]
    result = subprocess.run(
        [
            shutil.which("sh"),
            "-c",
            f'LBU_COMMIT_TIMEOUT={commit}\nUPDATE_COMMIT_WAIT_SEC={wait}\n{block}\necho "$COMMIT_WAIT"',
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(expected)
