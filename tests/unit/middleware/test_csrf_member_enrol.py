from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.infrastructure.middleware.csrf.exempt import (
    EXCLUDED_PREFIXES,
    ORIGIN_ONLY_PREFIXES,
    is_csrf_exempt,
)
from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

ORIGIN = "https://admin.gadnet"


def test_enrol_prefix_is_origin_gated_not_blanket_exempt():
    mw = CSRFProtectionMiddleware(app=MagicMock())
    assert "/auth/enrol/" in mw.origin_only_prefixes
    assert "/auth/enrol/" not in mw.excluded_prefixes
    assert "/auth/enrol/" in ORIGIN_ONLY_PREFIXES
    assert "/auth/enrol/" not in EXCLUDED_PREFIXES
    assert is_csrf_exempt("/auth/enrol/abc/options", "POST")
    assert is_csrf_exempt("/auth/enrol/abc/complete", "POST")
    assert not any("/auth/enrolment".startswith(p) for p in mw.origin_only_prefixes)


class _Gate(CSRFProtectionMiddleware):

    def __init__(self, app):
        super().__init__(app)
        self._allowed_origins = {ORIGIN}


@pytest.fixture
def client():
    app = FastAPI()

    @app.post("/auth/enrol/{token}/options")
    async def _options(token: str):
        return {"reached": "options", "token": token}

    @app.post("/auth/enrol/{token}/complete")
    async def _complete(token: str):
        return {"reached": "complete", "token": token}

    app.add_middleware(_Gate)
    with patch.object(
        CSRFProtectionMiddleware, "_add_csrf_token_to_response", new=AsyncMock()
    ):
        yield TestClient(app)


@pytest.mark.parametrize("step", ["options", "complete"])
def test_same_origin_post_without_any_csrf_token_reaches_the_route(client, step):
    r = client.post(
        f"/auth/enrol/tok123/{step}",
        json={},
        headers={"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"},
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"reached": step, "token": "tok123"}


def test_cross_site_post_is_refused_by_the_origin_gate(client):
    r = client.post(
        "/auth/enrol/tok123/options",
        json={},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert r.status_code == 403
    assert r.json()["error"] == "CSRF_ORIGIN_REJECTED"


def test_post_without_fetch_metadata_is_refused(client):
    r = client.post("/auth/enrol/tok123/complete", json={})
    assert r.status_code == 403
    assert r.json()["error"] == "CSRF_ORIGIN_REJECTED"
