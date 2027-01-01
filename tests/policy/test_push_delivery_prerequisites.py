from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

from starlette.requests import Request
from starlette.responses import Response

REPO = Path(__file__).resolve().parents[2]
RESTART_SCRIPT = REPO / "router" / "scripts" / "service" / "gadnet-restart.sh"
PUSH_PROTECTION_JS = REPO / "router/api" / "static" / "js" / "push-protection.js"


def _restart_script() -> str:
    return RESTART_SCRIPT.read_text(encoding="utf-8")


def test_restart_script_cycles_the_worker_too():
    body = _restart_script()
    assert "rc-service gadnet-worker stop" in body
    assert "rc-service gadnet-worker start" in body


def test_worker_stops_before_the_api_and_starts_after_it():
    body = _restart_script()
    worker_stop = body.index("rc-service gadnet-worker stop")
    api_stop = body.index("rc-service gadnet stop")
    api_start = body.index("rc-service gadnet start")
    worker_start = body.index("rc-service gadnet-worker start")

    assert worker_stop < api_stop, "worker must stop before the API it follows"
    assert api_start < worker_start, "worker must start after the API"


def test_worker_calls_are_guarded_and_cannot_break_the_api_restart():
    body = _restart_script()
    assert body.count("[ -x /etc/init.d/gadnet-worker ]") == 2

    worker_start_line = next(
        line for line in body.splitlines() if "rc-service gadnet-worker start" in line
    )
    assert "gadnet_start_rc" not in worker_start_line


def _run_dispatch(path: str, host: str = "admin.gadnet.local"):
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    middleware = AdminCertificateMiddleware(app=None)
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "scheme": "https",
        "headers": [(b"host", host.encode())],
        "client": ("192.168.1.76", 51470),
        "server": (host, 8443),
    }
    request = Request(scope)

    reached = {"value": False}

    async def call_next(_request):
        reached["value"] = True
        return Response("ok", status_code=200)

    async def _go():
        with patch(
            "api.infrastructure.middleware.admin_cert._get_db", return_value=None
        ):
            return await middleware.dispatch(request, call_next)

    response = asyncio.run(_go())
    return response, reached["value"]


def test_service_worker_script_is_never_served_behind_a_redirect():
    response, reached = _run_dispatch("/sw.js")

    assert reached, "/sw.js must be passed through, not intercepted"
    assert response.status_code < 300, (
        f"/sw.js answered {response.status_code}; a browser refuses to register "
        "a service worker served from behind a redirect"
    )


def test_the_bypass_is_not_a_blanket_hole():
    response, reached = _run_dispatch("/admin/push-protection")

    assert not reached, "an admin path must not sail through the cert middleware"
    assert response.status_code >= 300


def test_ui_separates_never_sent_from_sent_but_unconfirmed():
    body = PUSH_PROTECTION_JS.read_text(encoding="utf-8")

    assert "last.pending > 0" in body, "the give-up branch must consult `pending`"
    assert "The router never reported sending this notification" in body

    never_sent = body.index("The router never reported sending this notification")
    accepted = body.index("The push service accepted the message")
    assert never_sent < accepted, (
        "the never-sent case must be tested first; otherwise a pending job "
        "still reports that the push service took custody"
    )
