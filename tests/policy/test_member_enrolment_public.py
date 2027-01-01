def test_enrolment_is_auth_exempt_and_nothing_wider():
    from api.auth.middleware import AuthenticationMiddleware

    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path("/auth/enrol/abc")
    assert middleware._is_exempt_path("/auth/enrol/abc/options")
    assert middleware._is_exempt_path("/auth/enrol/abc/complete")
    assert not middleware._is_exempt_path("/auth/enrolment")
    assert not middleware._is_exempt_path("/admin/users")


def test_admin_host_middleware_bypasses_auth_paths():
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    assert "/auth/" in AdminCertificateMiddleware.BYPASS_PATHS


def test_enrolment_router_is_mounted():
    from pathlib import Path

    src = (
        Path(__file__).resolve().parents[2]
        / "router/api"
        / "startup"
        / "router_config.py"
    ).read_text(encoding="utf-8")
    assert "from api.auth.enrol import enrol_router" in src
    assert "app.include_router(enrol_router)" in src
