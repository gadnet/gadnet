from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from api.startup import lifespan


@pytest.fixture
def commit_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    request = tmp_path / "update-commit-request"
    result = tmp_path / "update-commit-result"
    monkeypatch.setattr(lifespan, "UPDATE_COMMIT_REQUEST_PATH", str(request))
    monkeypatch.setattr(lifespan, "UPDATE_COMMIT_RESULT_PATH", str(result))
    monkeypatch.setattr(lifespan, "_UPDATE_COMMIT_POLL_SECONDS", 0.01)

    from api.infrastructure.logging.audit_logger import audit_logger

    async def _no_audit(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(audit_logger, "log_security_event", _no_audit)

    return {"request": request, "result": result}


def _stub_commit(
    monkeypatch: pytest.MonkeyPatch,
    *,
    succeeds: bool | list[bool],
    budget: float = 0.0,
) -> list[str]:
    import functools
    import time

    calls: list[str] = []
    outcomes = list(succeeds) if isinstance(succeeds, list) else None

    async def _flush(reason: str = "") -> bool:
        calls.append(reason)
        return outcomes.pop(0) if outcomes is not None else bool(succeeds)

    from api.infrastructure.system import lbu_debounce

    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", _flush)
    monkeypatch.setattr(
        lbu_debounce,
        "flush_lbu_commit_until",
        functools.partial(
            lbu_debounce.flush_lbu_commit_until,
            min_attempt_seconds=0.0,
            retry_delay_seconds=0.0,
        ),
    )
    monkeypatch.setattr(
        lifespan, "_update_commit_deadline", lambda _req: time.monotonic() + budget
    )
    return calls


async def _wait_for(path: Path, timeout: float = 30.0) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if path.exists():
            return True
        await asyncio.sleep(0.01)
    return False


@pytest.mark.asyncio
async def test_request_written_after_the_watcher_started_is_answered(
    commit_paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _stub_commit(monkeypatch, succeeds=True)

    watcher = asyncio.create_task(lifespan._watch_update_commit_requests())
    try:
        await asyncio.sleep(0.05)
        commit_paths["request"].write_text("", encoding="utf-8")

        assert await _wait_for(commit_paths["result"]), "commit was never answered"
    finally:
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher

    assert commit_paths["result"].read_text(encoding="utf-8") == "ok"
    assert not commit_paths["request"].exists()
    assert calls == ["update-apply"]


@pytest.mark.asyncio
async def test_failed_commit_is_reported_as_failed_not_silently_ok(
    commit_paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_commit(monkeypatch, succeeds=False)

    watcher = asyncio.create_task(lifespan._watch_update_commit_requests())
    try:
        commit_paths["request"].write_text("", encoding="utf-8")
        assert await _wait_for(commit_paths["result"])
    finally:
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher

    assert commit_paths["result"].read_text(encoding="utf-8") == "failed"


@pytest.mark.asyncio
async def test_commit_that_lost_the_lock_is_retried_within_the_budget(
    commit_paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _stub_commit(monkeypatch, succeeds=[False, True], budget=60.0)

    watcher = asyncio.create_task(lifespan._watch_update_commit_requests())
    try:
        commit_paths["request"].write_text("", encoding="utf-8")
        assert await _wait_for(commit_paths["result"])
    finally:
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher

    assert commit_paths["result"].read_text(encoding="utf-8") == "ok"
    assert calls == ["update-apply", "update-apply"]


@pytest.mark.asyncio
async def test_watcher_survives_a_failing_iteration(
    commit_paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[int] = []

    async def _flush(reason: str = "") -> bool:
        attempts.append(len(attempts))
        if len(attempts) == 1:
            raise RuntimeError("transient")
        return True

    from api.infrastructure.system import lbu_debounce

    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", _flush)

    watcher = asyncio.create_task(lifespan._watch_update_commit_requests())
    try:
        commit_paths["request"].write_text("", encoding="utf-8")
        assert await _wait_for(commit_paths["result"])
        assert commit_paths["result"].read_text(encoding="utf-8") == "failed"
        assert not watcher.done()

        commit_paths["result"].unlink()
        commit_paths["request"].write_text("", encoding="utf-8")
        assert await _wait_for(commit_paths["result"])
        assert commit_paths["result"].read_text(encoding="utf-8") == "ok"
    finally:
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher

    assert len(attempts) == 2


@pytest.mark.asyncio
async def test_watcher_does_nothing_while_no_request_exists(
    commit_paths: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _stub_commit(monkeypatch, succeeds=True)

    watcher = asyncio.create_task(lifespan._watch_update_commit_requests())
    try:
        await asyncio.sleep(0.1)
    finally:
        watcher.cancel()
        with pytest.raises(asyncio.CancelledError):
            await watcher

    assert calls == []
    assert not commit_paths["result"].exists()
