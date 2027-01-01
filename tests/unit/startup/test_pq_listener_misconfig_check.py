from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.certificates import ssl_manager
from api.startup import lifespan


class _Audit:
    def __init__(self) -> None:
        self.events: list[dict] = []

    async def log_security_event(self, **kwargs) -> None:
        self.events.append(kwargs)


def _config(enabled: bool, tmp_path):
    leaf = tmp_path / "server_leaf_pq.crt"
    leaf.write_text("present")
    sec = SimpleNamespace(
        PQ_LISTENER_ENABLED=enabled,
        CA_PQ_SERVER_CERT_PATH=str(leaf),
        CA_PQ_SERVER_KEY_PATH=str(tmp_path / "server_leaf_pq.key"),
        CA_PQ_SERVER_HOSTNAME="admin-pq.gadnet",
    )
    return lambda: SimpleNamespace(security=sec)


@pytest.fixture
def audit(monkeypatch):
    sink = _Audit()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger", sink, raising=True
    )
    return sink


@pytest.mark.asyncio
async def test_leaf_on_disk_that_does_not_load_is_misconfigured(
    monkeypatch, tmp_path, audit
):
    monkeypatch.setattr("api.core.config.get_config", _config(True, tmp_path))
    monkeypatch.setattr(ssl_manager, "_PQ_SSL_CONTEXT", None)
    monkeypatch.setattr(
        ssl_manager,
        "_PQ_SSL_BUILD_ERROR",
        "ML-DSA-65 leaf at /etc/gadnet/ca/pq/server_leaf_pq.crt could not be "
        "loaded: [SSL] PEM lib (_ssl.c:4187)",
    )

    await lifespan._check_pq_listener_misconfig()

    assert [e["event_type"] for e in audit.events] == ["pq_listener_misconfigured"]
    assert "PEM lib" in audit.events[0]["details"]["reason"]


@pytest.mark.asyncio
async def test_without_a_recorded_build_the_check_builds_it(
    monkeypatch, tmp_path, audit
):
    monkeypatch.setattr("api.core.config.get_config", _config(True, tmp_path))
    monkeypatch.setattr(ssl_manager, "_PQ_SSL_CONTEXT", None)
    monkeypatch.setattr(ssl_manager, "_PQ_SSL_BUILD_ERROR", None)
    calls = []

    def probe():
        calls.append(1)
        return "ML-DSA-65 leaf certificate or key not found"

    monkeypatch.setattr(ssl_manager, "probe_configured_pq_listener", probe)

    await lifespan._check_pq_listener_misconfig()

    assert calls == [1]
    assert audit.events[0]["details"]["reason"].startswith("ML-DSA-65 leaf")


@pytest.mark.asyncio
async def test_a_built_listener_emits_nothing(monkeypatch, tmp_path, audit):
    monkeypatch.setattr("api.core.config.get_config", _config(True, tmp_path))
    monkeypatch.setattr(ssl_manager, "_PQ_SSL_CONTEXT", object())

    await lifespan._check_pq_listener_misconfig()

    assert audit.events == []


def test_status_panel_flags_a_present_leaf_that_failed_to_load(monkeypatch, tmp_path):
    from api.admin.routes import pqc_status
    from api.core import config as config_mod

    leaf = tmp_path / "server_leaf_pq.crt"
    leaf.write_text("present")
    monkeypatch.setattr(config_mod, "_resolve_pq_listener_enabled", lambda: True)
    monkeypatch.setattr(
        config_mod,
        "_get_system_value",
        lambda key, default=None: (
            str(leaf) if key == "CA_PQ_SERVER_CERT_PATH" else default
        ),
    )
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager",
        lambda: SimpleNamespace(pq_server_cert=leaf),
    )
    monkeypatch.setattr(ssl_manager, "_PQ_SSL_BUILD_ERROR", "could not be loaded")

    state = pqc_status._collect_pq_listener_state()

    assert state.leaf_cert_present is True
    assert state.misconfigured is True
    assert state.misconfig_reason == "could not be loaded"
