from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]


def test_restart_status_is_auth_exempt():
    from api.auth.middleware import AuthenticationMiddleware

    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path("/api/restart-status")
    assert not middleware._is_exempt_path("/api/restart-statusx")
    assert not middleware._is_exempt_path("/api/restart")


def test_restart_page_still_polls_that_path():
    page = (_ROOT / "router/api" / "templates" / "service_restarting.html").read_text(
        encoding="utf-8"
    )
    assert "const restartStatusUrl = '/api/restart-status';" in page
