from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _cov_routes_helpers import FakeCAManager, TestPKI
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.registration.mdm_profile  # noqa: F401
import api.routes.pki as pki_mod


def _security(tmp_path: Path, **overrides) -> SimpleNamespace:
    base = {
        "SERVER_CERT_PATH": str(tmp_path / "server.pem"),
        "CA_CERT_PATH": str(tmp_path / "ca" / "root_ca.crt"),
        "CA_PQ_INTERMEDIATE_CRL_PATH": str(tmp_path / "pq" / "intermediate-pq.crl"),
        "CA_PQ_ROOT_CRL_PATH": str(tmp_path / "pq" / "root-pq.crl"),
        "CA_PQ_ROOT_CERT_PATH": str(tmp_path / "pq" / "root.crt"),
        "CA_PQ_INTERMEDIATE_CERT_PATH": str(tmp_path / "pq" / "int.crt"),
        "CA_PQ_INTERMEDIATE_KEY_PATH": str(tmp_path / "pq" / "int.key"),
        "CA_PQ_SERVER_CERT_PATH": str(tmp_path / "pq" / "leaf.crt"),
        "REVOCATION_LIST_FILE": str(tmp_path / "revoked.txt"),
        "PQ_LISTENER_ENABLED": False,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class _ConfigProxy:

    def __init__(self, sec):
        import api.core.config as core_config

        self.security = sec
        self._real = core_config.get_config()

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.fixture
def env(tmp_path, monkeypatch):
    pki = TestPKI(tmp_path / "ca")
    pki.write()
    manager = FakeCAManager(pki)
    sec = _security(tmp_path)
    cfg = _ConfigProxy(sec)
    monkeypatch.setattr(pki_mod, "_ca_dir", lambda: pki.ca_dir)
    monkeypatch.setattr(pki_mod, "InternalCAManager", lambda: manager)
    monkeypatch.setattr(pki_mod, "get_config", lambda: cfg)
    import api.core.config as core_config

    monkeypatch.setattr(core_config, "get_config", lambda: cfg)
    app = FastAPI()
    app.include_router(pki_mod.pki_router)
    pki_mod.clear_intermediate_key_cache()
    yield SimpleNamespace(
        pki=pki, manager=manager, sec=sec, app=app, client=TestClient(app)
    )
    pki_mod.clear_intermediate_key_cache()
