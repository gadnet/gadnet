from __future__ import annotations

import plistlib
import xml.etree.ElementTree as ET
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import wifi as wifi_module
from api.auth.dependencies import (
    get_current_user_from_request,
    verify_csrf_token_state_changing,
)
from api.network.wireless import connection_profiles as cp
from api.network.wireless.wifi_config import WiFiSecurityMode

_WLAN_NS = "{http://www.microsoft.com/networking/WLAN/profile/v1}"


def _wlan(xml_text: str) -> ET.Element:
    return ET.fromstring(xml_text)


def _wlan_text(root: ET.Element, path: str) -> str | None:
    node = root.find("/".join(_WLAN_NS + part for part in path.split("/")))
    return None if node is None else node.text


def test_windows_profile_is_a_wlan_profile_windows_can_import() -> None:
    xml_text = cp.windows_wlan_profile(
        "Home Net", "correct horse", WiFiSecurityMode.WPA2_WPA3, hidden=False
    )
    root = _wlan(xml_text)

    assert root.tag == _WLAN_NS + "WLANProfile"
    assert _wlan_text(root, "name") == "Home Net"
    assert _wlan_text(root, "SSIDConfig/SSID/name") == "Home Net"
    assert _wlan_text(root, "SSIDConfig/SSID/hex") == b"Home Net".hex().upper()
    assert _wlan_text(root, "SSIDConfig/nonBroadcast") == "false"
    assert _wlan_text(root, "connectionMode") == "auto"
    assert _wlan_text(root, "MSM/security/authEncryption/authentication") == "WPA2PSK"
    assert _wlan_text(root, "MSM/security/authEncryption/encryption") == "AES"
    assert _wlan_text(root, "MSM/security/sharedKey/keyType") == "passPhrase"
    assert _wlan_text(root, "MSM/security/sharedKey/protected") == "false"
    assert _wlan_text(root, "MSM/security/sharedKey/keyMaterial") == "correct horse"


def test_windows_profile_wpa3_only_uses_sae_and_hidden_sets_nonbroadcast() -> None:
    root = _wlan(
        cp.windows_wlan_profile("N", "p" * 8, WiFiSecurityMode.WPA3, hidden=True)
    )
    assert _wlan_text(root, "MSM/security/authEncryption/authentication") == "WPA3SAE"
    assert _wlan_text(root, "SSIDConfig/nonBroadcast") == "true"


def test_windows_profile_escapes_xml_metacharacters_in_the_passphrase() -> None:
    root = _wlan(
        cp.windows_wlan_profile("A&B", "x<y>&\"z'1", WiFiSecurityMode.WPA2, False)
    )
    assert _wlan_text(root, "name") == "A&B"
    assert _wlan_text(root, "MSM/security/sharedKey/keyMaterial") == "x<y>&\"z'1"


def test_apple_profile_carries_one_managed_wifi_payload() -> None:
    plist = plistlib.loads(
        cp.apple_wifi_mobileconfig(
            "Home Net", "correct horse", WiFiSecurityMode.WPA2_WPA3, hidden=True
        ).encode()
    )
    assert plist["PayloadType"] == "Configuration"
    assert plist["PayloadRemovalDisallowed"] is False
    (payload,) = plist["PayloadContent"]
    assert payload["PayloadType"] == "com.apple.wifi.managed"
    assert payload["SSID_STR"] == "Home Net"
    assert payload["Password"] == "correct horse"
    assert payload["AutoJoin"] is True
    assert payload["HIDDEN_NETWORK"] is True
    assert payload["EncryptionType"] == "WPA2"
    assert payload["DisableAssociationMACRandomization"] is True


def test_apple_profile_appends_the_device_identity_payload() -> None:
    identity = {"PayloadType": "com.apple.security.scep", "Challenge": "c" * 32}
    plist = plistlib.loads(
        cp.build_connection_profile(
            cp.PLATFORM_APPLE,
            "Home Net",
            "correct horse",
            WiFiSecurityMode.WPA2,
            False,
            device_identity=identity,
        ).content.encode()
    )
    wifi, scep = plist["PayloadContent"]
    assert wifi["PayloadType"] == "com.apple.wifi.managed"
    assert scep == identity
    assert "certificate" in plist["PayloadDescription"]


def test_apple_profile_wpa3_only_and_identifiers_are_unique_per_render() -> None:
    a = plistlib.loads(
        cp.apple_wifi_mobileconfig("N", "p" * 8, WiFiSecurityMode.WPA3, False).encode()
    )
    b = plistlib.loads(
        cp.apple_wifi_mobileconfig("N", "p" * 8, WiFiSecurityMode.WPA3, False).encode()
    )
    assert a["PayloadContent"][0]["EncryptionType"] == "WPA3"
    assert a["PayloadIdentifier"] != b["PayloadIdentifier"]
    assert a["PayloadUUID"] != b["PayloadUUID"]


def _keyfile_sections(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1], {})
            continue
        assert current is not None, line
        key, _, value = line.partition("=")
        current[key] = value
    return sections


def test_networkmanager_keyfile_shape() -> None:
    kf = _keyfile_sections(
        cp.networkmanager_keyfile(
            "Home Net", "correct horse", WiFiSecurityMode.WPA2_WPA3, hidden=True
        )
    )
    assert kf["connection"]["type"] == "wifi"
    assert kf["connection"]["id"] == "Home Net"
    assert kf["connection"]["autoconnect"] == "true"
    assert kf["wifi"]["ssid"] == "Home Net"
    assert kf["wifi"]["hidden"] == "true"
    assert kf["wifi-security"]["key-mgmt"] == "wpa-psk"
    assert kf["wifi-security"]["psk"] == "correct horse"
    assert kf["ipv4"]["method"] == "auto"
    assert kf["ipv6"]["method"] == "auto"


def test_networkmanager_keyfile_wpa3_uses_sae_and_semicolon_ssid_goes_as_bytes() -> (
    None
):
    kf = _keyfile_sections(
        cp.networkmanager_keyfile("a;b", "p" * 8, WiFiSecurityMode.WPA3, hidden=False)
    )
    assert kf["wifi-security"]["key-mgmt"] == "sae"
    assert kf["wifi"]["ssid"] == "97;59;98;"
    assert "hidden" not in kf["wifi"]


def test_networkmanager_keyfile_escapes_backslash() -> None:
    kf = _keyfile_sections(
        cp.networkmanager_keyfile("N", "a\\b" + "x" * 6, WiFiSecurityMode.WPA2, False)
    )
    assert kf["wifi-security"]["psk"] == "a\\\\bxxxxxx"


@pytest.mark.parametrize(
    ("platform", "suffix", "content_type"),
    [
        ("windows", ".xml", "application/xml"),
        ("apple", ".mobileconfig", cp.APPLE_PROFILE_CONTENT_TYPE),
        ("linux", ".nmconnection", "text/plain"),
        ("qr", "-wifi-qr.png", "image/png"),
    ],
)
def test_build_connection_profile_names_the_file_after_the_ssid(
    platform: str, suffix: str, content_type: str
) -> None:
    profile = cp.build_connection_profile(
        platform, "My Net/2", "p" * 8, WiFiSecurityMode.WPA2, False
    )
    assert profile.platform == platform
    assert profile.filename == "My_Net_2" + suffix
    assert profile.content_type == content_type
    assert profile.content


def test_wifi_qr_payload_escapes_zxing_metacharacters() -> None:
    assert (
        cp.wifi_qr_payload("a;b", 'p:1,2"x', hidden=True)
        == 'WIFI:T:WPA;S:a\\;b;P:p\\:1\\,2\\"x;H:true;;'
    )


def test_qr_profile_is_a_png_data_url_the_overlay_can_show_inline() -> None:
    import base64

    profile = cp.build_connection_profile(
        "qr", "Home Net", "correct horse", WiFiSecurityMode.WPA2_WPA3, False
    )
    assert profile.content.startswith("data:image/png;base64,")
    png = base64.b64decode(profile.content.split(",", 1)[1])
    assert png[:8] == b"\x89PNG\r\n\x1a\n"


def test_build_connection_profile_rejects_unknown_platform() -> None:
    with pytest.raises(ValueError):
        cp.build_connection_profile(
            "android", "N", "p" * 8, WiFiSecurityMode.WPA2, False
        )


class _Admin:
    username = "admin"
    roles = ["admin"]


@pytest.fixture
def audit(monkeypatch) -> AsyncMock:
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock()
    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", mock)
    return mock


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(wifi_module.wifi_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: _Admin()
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    return TestClient(app)


def test_connection_profile_route_renders_from_the_body_and_never_caches(
    client: TestClient, audit: AsyncMock
) -> None:
    resp = client.post(
        "/wifi/connection-profile",
        json={
            "ssid": "New Net",
            "password": "correct horse",
            "security_mode": "wpa3",
            "hidden": False,
            "platform": "windows",
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"].startswith("no-store")
    body = resp.json()
    assert body["platform"] == "windows"
    assert body["filename"] == "New_Net.xml"
    root = _wlan(body["content"])
    assert _wlan_text(root, "MSM/security/sharedKey/keyMaterial") == "correct horse"
    assert _wlan_text(root, "MSM/security/authEncryption/authentication") == "WPA3SAE"

    audit.assert_awaited_once()
    kwargs = audit.await_args.kwargs
    assert kwargs["event_type"] == "wifi_profile_downloaded"
    assert kwargs["details"] == {
        "ssid": "New Net",
        "platform": "windows",
        "security_mode": "wpa3",
        "device_identity": False,
    }
    assert "correct horse" not in repr(kwargs)
    assert body["device_recognize_url"] is None


def test_apple_profile_route_adds_the_device_certificate_for_the_admin_device(
    client: TestClient, audit: AsyncMock, monkeypatch
) -> None:
    identity = {"PayloadType": "com.apple.security.scep", "Challenge": "c" * 32}
    lookup = AsyncMock(return_value=identity)
    monkeypatch.setattr(wifi_module, "_admin_device_identity", lookup)
    resp = client.post(
        "/wifi/connection-profile",
        json={"ssid": "New Net", "password": "correct horse", "platform": "apple"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    payloads = plistlib.loads(body["content"].encode())["PayloadContent"]
    assert [p["PayloadType"] for p in payloads] == [
        "com.apple.wifi.managed",
        "com.apple.security.scep",
    ]
    assert body["device_recognize_url"].endswith("/admin-device/recognize")
    assert lookup.await_args.args[0] == "admin"
    assert audit.await_args.kwargs["details"]["device_identity"] is True


def test_device_identity_only_for_a_caller_on_its_admin_reservation(
    monkeypatch,
) -> None:
    import asyncio

    from api.auth.services import admin_wifi_device

    monkeypatch.setattr(
        admin_wifi_device, "reservation_serial_for", AsyncMock(return_value=None)
    )
    challenge = AsyncMock()
    monkeypatch.setattr("api.routes.scep.create_scep_challenge", challenge)
    assert (
        asyncio.run(wifi_module._admin_device_identity("admin", "192.168.1.233"))
        is None
    )
    challenge.assert_not_awaited()


def test_device_identity_payload_is_bound_to_the_reservation(monkeypatch) -> None:
    import asyncio
    from types import SimpleNamespace

    from api.auth.services import admin_wifi_device

    monkeypatch.setattr(
        admin_wifi_device,
        "reservation_serial_for",
        AsyncMock(return_value="webauthn:abc"),
    )
    monkeypatch.setattr(
        "api.routes.provisioning.apple_scep_endpoint",
        AsyncMock(return_value=("https://gadnet.lan:8443/scep", "ab" * 20)),
    )
    challenge = AsyncMock(
        return_value=SimpleNamespace(
            challenge_password="x" * 43, challenge_id="11111111-2222"
        )
    )
    monkeypatch.setattr("api.routes.scep.create_scep_challenge", challenge)
    payload = asyncio.run(wifi_module._admin_device_identity("admin", "192.168.1.4"))
    assert payload["PayloadType"] == "com.apple.security.scep"
    assert payload["Challenge"] == "x" * 43
    assert payload["KeyIsExtractable"] is False
    assert payload["PayloadIdentifier"] == "pl.gadnet.admin-device.11111111-2222"
    kwargs = challenge.await_args.kwargs
    assert kwargs["purpose"] == "admin_wifi_device"
    assert kwargs["reservation_serial"] == "webauthn:abc"


def test_device_identity_failure_leaves_a_wifi_only_profile(monkeypatch) -> None:
    import asyncio

    from api.auth.services import admin_wifi_device

    monkeypatch.setattr(
        admin_wifi_device,
        "reservation_serial_for",
        AsyncMock(side_effect=RuntimeError("redis down")),
    )
    assert (
        asyncio.run(wifi_module._admin_device_identity("admin", "192.168.1.4")) is None
    )


def test_connection_profile_route_applies_the_save_paths_validation(
    client: TestClient, audit: AsyncMock
) -> None:
    short = client.post(
        "/wifi/connection-profile",
        json={"ssid": "N", "password": "short", "platform": "apple"},
    )
    assert short.status_code == 422
    unknown = client.post(
        "/wifi/connection-profile",
        json={"ssid": "N", "password": "p" * 8, "platform": "android"},
    )
    assert unknown.status_code == 422
    audit.assert_not_awaited()


def test_client_link_reports_wifi_when_the_request_ip_is_a_station(
    client: TestClient, monkeypatch
) -> None:
    mgr = wifi_module.wifi_config_manager
    monkeypatch.setattr(type(mgr), "is_ready", property(lambda self: True))
    monkeypatch.setattr(
        mgr,
        "get_connected_stations",
        AsyncMock(
            return_value=[
                {
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "hostname": "admin-laptop",
                    "ip_address": "testclient",
                    "is_online": True,
                }
            ]
        ),
    )
    resp = client.get("/wifi/client-link")
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"].startswith("no-store")
    assert resp.json() == {
        "client_ip": "testclient",
        "via_wifi": True,
        "mac": "aa:bb:cc:dd:ee:ff",
        "hostname": "admin-laptop",
    }


def test_client_link_answers_wired_when_no_station_matches_or_manager_is_down(
    client: TestClient, monkeypatch
) -> None:
    mgr = wifi_module.wifi_config_manager
    monkeypatch.setattr(type(mgr), "is_ready", property(lambda self: True))
    monkeypatch.setattr(
        mgr,
        "get_connected_stations",
        AsyncMock(return_value=[{"mac": "x", "ip_address": "10.0.0.9"}]),
    )
    assert client.get("/wifi/client-link").json()["via_wifi"] is False

    monkeypatch.setattr(
        mgr, "get_connected_stations", AsyncMock(side_effect=RuntimeError("boom"))
    )
    assert client.get("/wifi/client-link").json()["via_wifi"] is False

    monkeypatch.setattr(type(mgr), "is_ready", property(lambda self: False))
    assert client.get("/wifi/client-link").json()["via_wifi"] is False
