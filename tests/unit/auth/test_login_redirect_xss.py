from __future__ import annotations

import re

import pytest
from starlette.requests import Request

from api.auth.endpoints import _render_webauthn_login_page, _validate_redirect_url
from api.core.redirects import js_string_literal, safe_local_path
from api.registration.certificate.verification_routes import _safe_redirect


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/auth/login",
            "headers": [],
            "query_string": b"",
        }
    )


@pytest.mark.parametrize(
    "target",
    [
        "/admin/",
        "/admin/devices?zone=guest",
        "/member/#top",
        "/admin/a%20b",
    ],
)
def test_local_paths_are_kept(target: str) -> None:
    assert safe_local_path(target) == target
    assert _validate_redirect_url(target) == target
    assert _safe_redirect(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "//evil.example",
        "/\\evil.example",
        "/\\/evil.example",
        "/\t/evil.example",
        "/%2F/evil.example",
        "/%5Cevil.example",
        "https://evil.example/",
        "javascript:alert(1)",
        "admin/",
        "/" + "a" * 600,
        "",
    ],
)
def test_off_origin_targets_are_refused(target: str) -> None:
    assert safe_local_path(target) is None
    assert _validate_redirect_url(target) is None
    assert _safe_redirect(target) is None


def test_js_literal_cannot_close_the_string_or_the_script() -> None:
    literal = js_string_literal('/";alert(1)//</script><script>x ')
    assert literal.startswith('"') and literal.endswith('"')
    inner = literal[1:-1]
    assert '"' not in inner.replace('\\"', "")
    assert "<" not in literal and ">" not in literal
    assert " " not in literal


def test_login_page_embeds_redirect_as_inert_literal() -> None:
    hostile = '/";alert(document.cookie)//</script>'
    html = _render_webauthn_login_page(_request(), hostile, "admin").body.decode()
    line = re.search(r"^const REDIRECT = (.*);$", html, re.MULTILINE)
    assert line is not None
    assert "alert(document.cookie)" not in html.split("<script", 1)[1].replace(
        line.group(1), ""
    )
    assert "</script>" not in line.group(1)
    assert html.count("</script>") == 1


def test_login_page_falls_back_to_admin_for_unsafe_redirect() -> None:
    html = _render_webauthn_login_page(
        _request(), "/\\evil.example", "admin"
    ).body.decode()
    assert 'const REDIRECT = "/admin/";' in html
