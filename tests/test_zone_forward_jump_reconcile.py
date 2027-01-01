from __future__ import annotations

from api.infrastructure.middleware.server_timing import (
    _slowlog_gate_open,
    _slowlog_last_emit,
)


def test_slowlog_gate_allows_first_then_suppresses_within_window() -> None:
    _slowlog_last_emit.pop("/admin/api/test", None)
    assert _slowlog_gate_open("/admin/api/test", 60.0) is True
    assert _slowlog_gate_open("/admin/api/test", 60.0) is False


def test_slowlog_gate_is_per_route() -> None:
    _slowlog_last_emit.pop("/admin/api/a", None)
    _slowlog_last_emit.pop("/admin/api/b", None)
    assert _slowlog_gate_open("/admin/api/a", 60.0) is True
    assert _slowlog_gate_open("/admin/api/b", 60.0) is True


def test_slowlog_gate_disabled_records_every_request() -> None:
    _slowlog_last_emit.pop("/admin/api/always", None)
    assert _slowlog_gate_open("/admin/api/always", 0) is True
    assert _slowlog_gate_open("/admin/api/always", 0) is True
