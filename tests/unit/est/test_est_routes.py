from __future__ import annotations

import base64
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from api.certificates.est_enrollment import ESTAuthError, ESTValidationError
from api.core.config import ESTConfig
from api.est import routes as est_routes
from api.est.listener import create_est_app


@pytest.fixture
def est_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    cfg = ESTConfig(EST_ENABLED=True, EST_MAX_CSR_BYTES=4096)
    monkeypatch.setattr(
        est_routes, "resolve_effective_est_config", lambda: (cfg, "default")
    )
    monkeypatch.setattr(
        est_routes,
        "redis_rate_limiter",
        type(
            "RL",
            (),
            {
                "check_rate_limit": AsyncMock(
                    return_value=(est_routes.RateLimitStatus.ALLOWED, {})
                )
            },
        )(),
    )
    return TestClient(create_est_app())


def test_cacerts_and_csrattrs_headers(
    est_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        est_routes, "get_ca_certs", AsyncMock(return_value=b"Q0FDRVJUUw==\n")
    )
    monkeypatch.setattr(
        est_routes, "get_csr_attrs", AsyncMock(return_value=b"Q1NSQVRUUlM=\n")
    )

    r1 = est_client.get("/.well-known/est/cacerts")
    assert r1.status_code == 200
    assert r1.headers["content-type"].startswith("application/pkcs7-mime")
    assert r1.headers["content-transfer-encoding"] == "base64"
    assert "strict-transport-security" not in r1.headers
    assert r1.headers["x-content-type-options"] == "nosniff"

    r2 = est_client.get("/.well-known/est/pq/csrattrs")
    assert r2.status_code == 200
    assert r2.headers["content-type"].startswith("application/csrattrs")
    assert r2.headers["content-transfer-encoding"] == "base64"


def test_simpleenroll_and_simplereenroll_contracts(
    est_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        est_routes,
        "simple_enroll",
        AsyncMock(side_effect=ESTAuthError("Basic authentication required")),
    )
    r_unauth = est_client.post(
        "/.well-known/est/simpleenroll",
        content=b"AAAA",
        headers={"Content-Type": "application/pkcs10"},
    )
    assert r_unauth.status_code == 401
    assert r_unauth.headers["www-authenticate"] == 'Basic realm="GADNET EST"'

    r_big = est_client.post(
        "/.well-known/est/simpleenroll",
        content=b"A" * 5000,
        headers={"Content-Type": "application/pkcs10"},
    )
    assert r_big.status_code == 413

    monkeypatch.setattr(
        est_routes,
        "simple_enroll",
        AsyncMock(return_value=base64.encodebytes(b"CERT")),
    )
    r_ok = est_client.post(
        "/.well-known/est/mtls/simpleenroll",
        content=b"AAAA",
        headers={
            "Content-Type": "application/pkcs10",
            "Authorization": "Basic Zm9vOmJhcg==",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.headers["content-type"].startswith("application/pkcs7-mime")
    assert r_ok.headers["cache-control"] == "no-store"

    monkeypatch.setattr(
        est_routes,
        "simple_reenroll",
        AsyncMock(side_effect=ESTValidationError("Bad CSR")),
    )
    r_bad = est_client.post(
        "/.well-known/est/simplereenroll",
        content=b"bad",
        headers={"Content-Type": "application/pkcs10"},
    )
    assert r_bad.status_code == 400


def test_unsupported_est_operations_return_501(est_client: TestClient) -> None:
    for path in (
        "/.well-known/est/serverkeygen",
        "/.well-known/est/client/serverkeygen",
        "/.well-known/est/fullcmc",
        "/.well-known/est/pq/fullcmc",
    ):
        resp = est_client.post(path, content=b"")
        assert resp.status_code == 501
