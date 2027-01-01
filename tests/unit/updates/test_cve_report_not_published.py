from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.unit.updates.test_manifest_freshness import INSTALLED, _install, _manifest

from api.updates import checker, state
from api.updates.manifest import UpdateClient, UpdateFetchError


def _response(status: int) -> SimpleNamespace:
    return SimpleNamespace(status=status, reason="Not Found", headers={})


def test_a_non_200_answer_carries_its_status() -> None:
    client = UpdateClient.__new__(UpdateClient)
    with pytest.raises(UpdateFetchError) as caught:
        client._reject_bad_response(_response(404), "https://u/x.json", 1024)
    assert caught.value.status == 404


async def _run(monkeypatch, tmp_path: Path, exc: UpdateFetchError) -> state.UpdateState:
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, [INSTALLED]))

    async def _fail(self: object, version: str) -> None:
        raise exc

    monkeypatch.setattr(checker.UpdateClient, "fetch_cve_report", _fail)
    await checker.run_update_check(triggered_by="test")
    return state.load(tmp_path)


@pytest.mark.asyncio
async def test_a_404_is_recorded_as_not_published(tmp_path: Path, monkeypatch) -> None:
    saved = await _run(
        monkeypatch,
        tmp_path,
        UpdateFetchError("HTTP 404 Not Found for https://u/cve.json", status=404),
    )
    assert saved.cve_report_error_kind == "not_published"
    assert "404" in (saved.cve_report_error or "")


@pytest.mark.asyncio
async def test_any_other_failure_stays_a_fetch_failure(
    tmp_path: Path, monkeypatch
) -> None:
    saved = await _run(
        monkeypatch, tmp_path, UpdateFetchError("transport error fetching x: reset")
    )
    assert saved.cve_report_error_kind == "fetch_failed"
