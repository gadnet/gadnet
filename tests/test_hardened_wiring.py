from __future__ import annotations

import ssl
from types import SimpleNamespace

import aiohttp
import pytest


@pytest.mark.asyncio
async def test_category_manager_uses_hardened_connector(monkeypatch):
    import importlib

    cm_mod = importlib.import_module("api.network.dns_filter.category_manager")
    captured: dict[str, aiohttp.TCPConnector] = {}

    real_session = aiohttp.ClientSession

    def _capture_session(*args, **kwargs):
        if "connector" in kwargs and kwargs["connector"] is not None:
            captured["connector"] = kwargs["connector"]
        return real_session(*args, **kwargs)

    monkeypatch.setattr(aiohttp, "ClientSession", _capture_session)

    cm = cm_mod.CategoryManager()

    async def _stub_templates():
        return None

    monkeypatch.setattr(cm, "_create_default_templates", _stub_templates)

    try:
        ok = await cm.initialize()
        assert ok, "CategoryManager.initialize() returned False"
        assert "connector" in captured, (
            "CategoryManager.initialize() opened ClientSession without "
            "connector= kwarg — drops hybrid PQ posture (T0-1 follow-up)."
        )
        conn = captured["connector"]
        assert isinstance(conn._ssl, ssl.SSLContext), (
            "CategoryManager session connector must carry an explicit "
            "SSLContext from make_hardened_aiohttp_connector."
        )
        assert conn._ssl.options & ssl.OP_NO_TICKET
    finally:
        await cm.shutdown()


@pytest.fixture
def acme_test_client(monkeypatch, tmp_path):
    from api.certificates import acme_client

    config = SimpleNamespace(security=SimpleNamespace(CERT_DIR=tmp_path))
    monkeypatch.setattr(acme_client, "get_config", lambda: config)
    return acme_client.ACMEClient(staging=True)


@pytest.mark.asyncio
async def test_acme_client_shares_one_hardened_connector(acme_test_client):
    client = acme_test_client
    try:
        c1 = client._get_shared_connector()
        c2 = client._get_shared_connector()
        assert c1 is c2, (
            "ACMEClient must reuse one shared connector across _load_directory / "
            "_get_nonce / _acme_post (avoids ssl-context churn + handshake repeat)."
        )
        assert isinstance(c1._ssl, ssl.SSLContext), (
            "ACMEClient shared connector must carry an explicit hybrid-PQ "
            "SSLContext."
        )
        assert c1._ssl.options & ssl.OP_NO_TICKET
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_acme_client_close_is_idempotent(acme_test_client):
    client = acme_test_client
    _ = client._get_shared_connector()
    await client.close()
    await client.close()


def test_geoip_route_imports_hardened_helper():
    from api.admin.routes import geoip as geoip_mod

    assert hasattr(geoip_mod, "make_hardened_aiohttp_connector"), (
        "geoip route lost its make_hardened_aiohttp_connector import — "
        "MaxMind download would silently drop hybrid PQ posture."
    )
