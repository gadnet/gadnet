from __future__ import annotations

import pytest
from tests.unit.coverage.scheduling._cov_scheduling_helpers import (
    FakeDb,
    RecordingLogger,
)


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database

    fake = FakeDb()
    monkeypatch.setattr(database, "_db_instance", fake)
    return fake


@pytest.fixture
def sched_log(monkeypatch):
    from api.scheduling import scheduler as sched_mod

    rec = RecordingLogger()
    monkeypatch.setattr(sched_mod, "get_module_logger", lambda _name: rec)
    monkeypatch.setattr(sched_mod, "_audit_silent_logger", rec)
    return rec
