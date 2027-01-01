from __future__ import annotations

import time

import pytest

from api.infrastructure.system import lbu_debounce


def _flush_results(monkeypatch: pytest.MonkeyPatch, results: list[bool]) -> list[str]:
    calls: list[str] = []

    async def fake_flush(reason: str = "pre-reboot", **_: object) -> bool:
        calls.append(reason)
        return results.pop(0)

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", fake_flush)
    monkeypatch.setattr(lbu_debounce.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(lbu_debounce, "lbu_commit_timeout_seconds", lambda: 120.0)
    return calls


@pytest.mark.asyncio
async def test_retries_until_a_commit_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _flush_results(monkeypatch, [False, False, True])
    deadline = time.monotonic() + 600
    assert await lbu_debounce.flush_lbu_commit_until("update-apply", deadline) is True
    assert calls == ["update-apply"] * 3


@pytest.mark.asyncio
async def test_no_new_attempt_without_time_for_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _flush_results(monkeypatch, [False, True])
    deadline = time.monotonic() + 30
    assert await lbu_debounce.flush_lbu_commit_until("update-apply", deadline) is False
    assert calls == ["update-apply"]


@pytest.mark.asyncio
async def test_first_success_needs_no_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _flush_results(monkeypatch, [True])
    assert await lbu_debounce.flush_lbu_commit_until("x", time.monotonic()) is True
    assert calls == ["x"]
