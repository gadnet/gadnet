from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.middleware import AuthenticationMiddleware
from api.auth.webauthn.related_origins import (
    WELL_KNOWN_WEBAUTHN_PATH,
    related_origins,
    related_origins_router,
)
from api.core.config import _get_system_value


def test_document_lists_the_setup_and_admin_origins():
    host = _get_system_value("GADNET_HOSTNAME", "gadnet")
    port = _get_system_value("GADNET_PORT", 8443, value_type=int)
    origins = related_origins()
    for expected in (
        f"https://setup.{host}:{port}",
        f"https://admin.{host}:{port}",
        f"https://admin.{host}",
    ):
        assert expected in origins


def test_route_answers_json_without_a_session():
    app = FastAPI()
    app.include_router(related_origins_router)
    response = TestClient(app).get(WELL_KNOWN_WEBAUTHN_PATH)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {"origins": related_origins()}


def test_authentication_middleware_exempts_exactly_this_path():
    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path(WELL_KNOWN_WEBAUTHN_PATH)
    assert not middleware._is_exempt_path("/.well-known/webauthn-other")


def test_auth_router_set_mounts_the_document():
    from api.startup.router_config import _include_auth_routers

    app = FastAPI()
    _include_auth_routers(app)
    response = TestClient(app).get(WELL_KNOWN_WEBAUTHN_PATH)
    assert response.status_code == 200
    assert response.json() == {"origins": related_origins()}
