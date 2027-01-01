from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

from starlette.requests import Request


def test_configured_admin_wizard_link_redirects_to_admin_host():
    from api.core.config import get_config
    from api.registration.certificate import core_routes

    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/registration/certificate/setup",
            "headers": [(b"host", b"setup.gadnet.lan:8443")],
            "query_string": b"",
            "scheme": "https",
            "server": ("setup.gadnet.lan", 8443),
            "client": ("192.168.1.2", 50000),
        }
    )
    with patch(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    ):
        response = asyncio.run(
            core_routes.serve_certificate_setup_page(
                request, setup_id="Lt3GmZr7-FFGMQfb9L_iEg", token="x" * 40, resume=None
            )
        )

    config = get_config()
    assert response.status_code == 303
    assert response.headers["location"] == (
        f"https://admin.{config.pwa.RP_ID}:{config.network.GADNET_PORT}/admin/"
    )
