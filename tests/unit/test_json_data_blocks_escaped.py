from __future__ import annotations

import json
from unittest.mock import patch

import pytest
from starlette.requests import Request

_HOSTILE = "</script><script>alert(1)</script>&"


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/admin/",
            "query_string": b"",
            "headers": [(b"host", b"admin.gadnet.lan")],
            "scheme": "https",
            "server": ("admin.gadnet.lan", 443),
        }
    )


def _block(html: str, marker: str) -> str:
    start = html.index(marker)
    return html[html.index(">", start) + 1 : html.index("</script>", start)]


def test_readiness_data_block_escapes_markup() -> None:
    from api.admin.pwa import templates
    from api.monitoring.admin_readiness import AdminReadiness, ReadinessIssue

    readiness = AdminReadiness(
        ready=False,
        issues=[ReadinessIssue(code="x", blocking=True, heal="none", detail=_HOSTILE)],
        health_status="degraded",
        process_pid=1,
    )
    resp = templates.TemplateResponse(
        request=_request(),
        name="admin_not_ready.html",
        context={
            "request": _request(),
            "readiness": readiness,
            "correlation_id": None,
            "checked_at": "now",
            "csp_nonce": "n",
        },
    )
    html = resp.body.decode()
    block = _block(html, 'id="readiness-data"')
    assert "<" not in block and "&" not in block.replace("\\u0026", "")
    assert json.loads(block)["issues"][0]["detail"] == _HOSTILE


@pytest.mark.asyncio
async def test_pqc_initial_payload_escapes_markup() -> None:
    from api.admin import pwa
    from api.admin.routes import pqc_status

    with patch.object(
        pqc_status, "peek_cached_pqc_payload", return_value={"note": _HOSTILE}
    ):
        resp = await pwa.pqc_status_page(_request(), current_user=None)
    html = resp.body.decode()
    block = _block(html, 'id="pqc-initial"')
    assert "<" not in block
    assert json.loads(block) == {"note": _HOSTILE}
