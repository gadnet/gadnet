from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_TEMPLATE = _ROOT / "router/api" / "templates" / "setup_certificate.html"
_SCRIPT = _ROOT / "router/api" / "static" / "js" / "setup-certificate.js"


@pytest.fixture
def ap_running(monkeypatch):
    from api.network.wireless.setup_ap import APStatus

    ap_info = SimpleNamespace(
        ssid="GadNet-Setup-A1B2C3",
        password="ABCDEFGHJKLMNPQRSTUV",
        status=APStatus.RUNNING,
    )
    import api.network as network_pkg

    monkeypatch.setattr(
        network_pkg,
        "setup_ap_manager",
        SimpleNamespace(
            ap_info=ap_info, is_admin_configured=AsyncMock(return_value=False)
        ),
        raising=False,
    )
    return ap_info


@pytest.mark.asyncio
async def test_the_join_credentials_reach_the_wizard(ap_running):
    from api.registration.certificate.mobile_routes import _setup_ap_join_data

    data = await _setup_ap_join_data()

    assert data is not None, "the Setup AP is running but no join data was offered"
    assert data["ssid"] == "GadNet-Setup-A1B2C3"
    assert data["password"] == "ABCDEFGHJKLMNPQRSTUV"
    assert data["qr"].startswith("WIFI:T:WPA;"), (
        "the phone joins by scanning a ZXing WIFI: payload; anything else is "
        "just text on screen"
    )
    assert "S:GadNet-Setup-A1B2C3;" in data["qr"]
    assert "P:ABCDEFGHJKLMNPQRSTUV;" in data["qr"]


@pytest.mark.asyncio
async def test_no_network_is_advertised_when_the_ap_is_down(monkeypatch):
    import api.network as network_pkg
    from api.network.wireless.setup_ap import APStatus
    from api.registration.certificate.mobile_routes import _setup_ap_join_data

    monkeypatch.setattr(
        network_pkg,
        "setup_ap_manager",
        SimpleNamespace(
            ap_info=SimpleNamespace(
                ssid="GadNet-Setup-A1B2C3",
                password="ABCDEFGHJKLMNPQRSTUV",
                status=APStatus.STOPPED,
            )
        ),
        raising=False,
    )
    assert await _setup_ap_join_data() is None

    monkeypatch.setattr(
        network_pkg, "setup_ap_manager", SimpleNamespace(ap_info=None), raising=False
    )
    assert await _setup_ap_join_data() is None


@pytest.mark.asyncio
async def test_a_broken_ap_lookup_does_not_break_the_handoff(monkeypatch):
    from api.registration.certificate.mobile_routes import _setup_ap_join_data

    class _Exploding:
        @property
        def ap_info(self):
            raise RuntimeError("setup AP subsystem unavailable")

    import api.network as network_pkg

    monkeypatch.setattr(network_pkg, "setup_ap_manager", _Exploding(), raising=False)
    assert await _setup_ap_join_data() is None


def test_the_wifi_qr_is_a_real_png(ap_running):
    from api.registration.certificate.mobile_routes import _qr_png_base64

    png = base64.b64decode(_qr_png_base64("WIFI:T:WPA;S:x;P:y;H:false;;"))
    assert png.startswith(b"\x89PNG\r\n\x1a\n"), "not a PNG"


def test_an_operator_ssid_with_separators_survives_the_qr():
    from api.registration.certificate.mobile_routes import _escape_wifi_qr

    assert _escape_wifi_qr("my;net") == "my\\;net"
    assert _escape_wifi_qr('a:b,c"d\\e') == 'a\\:b\\,c\\"d\\\\e'


def test_the_step_five_instructions_name_the_real_network(ap_running):
    from api.registration.certificate._helpers.vlan_transition import (
        _get_network_names,
    )

    assert _get_network_names()["setup_ssid"] == "GadNet-Setup-A1B2C3"


def test_the_wizard_asks_for_the_join_step_before_the_setup_qr():
    template = _TEMPLATE.read_text(encoding="utf-8")
    assert 'id="phone-wifi-step"' in template, "no Wi-Fi join panel on the QR step"
    assert 'id="phone-wifi-qr"' in template
    assert 'id="phone-wifi-ssid"' in template
    assert 'id="phone-wifi-password"' in template
    assert template.index('id="phone-wifi-step"') < template.index(
        'id="qr-container"'
    ), "the Wi-Fi step must precede the setup QR"

    source = _SCRIPT.read_text(encoding="utf-8")
    assert "showPhoneWifiStep" in source, "nothing reveals the Wi-Fi panel"


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_the_wizard_script_still_parses():
    result = subprocess.run(
        ["node", "--check", str(_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr[:500]


@pytest.mark.asyncio
async def test_the_response_carries_the_join_fields(ap_running, monkeypatch):
    import json

    from api.registration.certificate import mobile_routes

    monkeypatch.setattr(mobile_routes, "check_rate_limit", AsyncMock(return_value=None))
    monkeypatch.setattr(mobile_routes.db, "set", AsyncMock(return_value=True))
    monkeypatch.setattr(
        mobile_routes,
        "get_client_ip",
        lambda _request: "192.168.1.50",
        raising=False,
    )

    from api.auth.services.session_validator import session_validator

    monkeypatch.setattr(
        session_validator,
        "validate_for_webauthn",
        AsyncMock(return_value=SimpleNamespace(is_valid=True, error_message=None)),
    )

    from api.infrastructure.logging import audit_logger as audit_mod

    monkeypatch.setattr(
        audit_mod.audit_logger, "log_security_event", AsyncMock(return_value=None)
    )

    body = mobile_routes.MobileQRRequest(setup_id="A" * 24, session_token="B" * 32)
    request = SimpleNamespace(
        headers={}, client=SimpleNamespace(host="192.168.1.50"), state=SimpleNamespace()
    )

    response = await mobile_routes.generate_mobile_certificate_qr(request, body)
    payload = json.loads(bytes(response.body).decode())

    assert payload["success"] is True
    assert payload["qr_code"], "the setup QR must still be produced"
    assert payload["wifi_ssid"] == "GadNet-Setup-A1B2C3"
    assert payload["wifi_password"] == "ABCDEFGHJKLMNPQRSTUV"
    assert payload["wifi_qr_code"], "the Wi-Fi join QR never reached the wizard"
