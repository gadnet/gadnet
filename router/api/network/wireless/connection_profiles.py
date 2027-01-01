from __future__ import annotations

import base64
import io
import plistlib
import uuid
from dataclasses import dataclass
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

import qrcode
import qrcode.constants

from .wifi_config import WiFiSecurityMode

PLATFORM_WINDOWS = "windows"
PLATFORM_APPLE = "apple"
PLATFORM_LINUX = "linux"
PLATFORM_QR = "qr"
PLATFORMS: tuple[str, ...] = (
    PLATFORM_WINDOWS,
    PLATFORM_APPLE,
    PLATFORM_LINUX,
    PLATFORM_QR,
)

APPLE_PROFILE_CONTENT_TYPE = "application/x-apple-aspen-config"

_ORGANIZATION = "gadnet.pl"


@dataclass(frozen=True)
class ConnectionProfile:

    platform: str
    filename: str
    content_type: str
    content: str


def _safe_filename_stem(ssid: str) -> str:
    stem = "".join(c if c.isalnum() or c in "-_" else "_" for c in ssid).strip("_")
    return stem or "gadnet-wifi"


def _ssid_hex(ssid: str) -> str:
    return ssid.encode("utf-8").hex().upper()


def windows_wlan_profile(
    ssid: str, password: str, security_mode: WiFiSecurityMode, hidden: bool
) -> str:
    authentication = "WPA3SAE" if security_mode == WiFiSecurityMode.WPA3 else "WPA2PSK"
    non_broadcast = "true" if hidden else "false"
    name = _xml_escape(ssid)
    key = _xml_escape(password)
    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        f"  <name>{name}</name>\n"
        "  <SSIDConfig>\n"
        "    <SSID>\n"
        f"      <hex>{_ssid_hex(ssid)}</hex>\n"
        f"      <name>{name}</name>\n"
        "    </SSID>\n"
        f"    <nonBroadcast>{non_broadcast}</nonBroadcast>\n"
        "  </SSIDConfig>\n"
        "  <connectionType>ESS</connectionType>\n"
        "  <connectionMode>auto</connectionMode>\n"
        "  <MSM>\n"
        "    <security>\n"
        "      <authEncryption>\n"
        f"        <authentication>{authentication}</authentication>\n"
        "        <encryption>AES</encryption>\n"
        "        <useOneX>false</useOneX>\n"
        "      </authEncryption>\n"
        "      <sharedKey>\n"
        "        <keyType>passPhrase</keyType>\n"
        "        <protected>false</protected>\n"
        f"        <keyMaterial>{key}</keyMaterial>\n"
        "      </sharedKey>\n"
        "    </security>\n"
        "  </MSM>\n"
        "</WLANProfile>\n"
    )


def apple_wifi_mobileconfig(
    ssid: str,
    password: str,
    security_mode: WiFiSecurityMode,
    hidden: bool,
    device_identity: dict[str, Any] | None = None,
) -> str:
    encryption = "WPA3" if security_mode == WiFiSecurityMode.WPA3 else "WPA2"
    payload_uuid = str(uuid.uuid4()).upper()
    profile_uuid = str(uuid.uuid4()).upper()
    payloads: list[dict[str, Any]] = [
        {
            "PayloadType": "com.apple.wifi.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": f"pl.gadnet.wifi.{profile_uuid}.network",
            "PayloadUUID": payload_uuid,
            "PayloadDisplayName": f"WiFi: {ssid}",
            "SSID_STR": ssid,
            "HIDDEN_NETWORK": bool(hidden),
            "AutoJoin": True,
            "EncryptionType": encryption,
            "Password": password,
            "IsHotspot": False,
            "ProxyType": "None",
            "DisableAssociationMACRandomization": True,
        }
    ]
    if device_identity is not None:
        payloads.append(device_identity)
    profile = {
        "PayloadDisplayName": f"WiFi: {ssid}",
        "PayloadDescription": (
            f"Joins the {ssid} WiFi network automatically. Install it before "
            "saving the new WiFi settings on the router so this device "
            "reconnects on its own."
            + (
                " It also adds this device's certificate, by which the router "
                "recognises it as the administrator's device on the new network."
                if device_identity is not None
                else ""
            )
        ),
        "PayloadIdentifier": f"pl.gadnet.wifi.{profile_uuid}",
        "PayloadOrganization": _ORGANIZATION,
        "PayloadType": "Configuration",
        "PayloadUUID": profile_uuid,
        "PayloadVersion": 1,
        "PayloadRemovalDisallowed": False,
        "PayloadContent": payloads,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML).decode("utf-8")


def _keyfile_value(value: str) -> str:
    return value.replace("\\", "\\\\")


def _keyfile_ssid(ssid: str) -> str:
    if ";" in ssid:
        return ";".join(str(b) for b in ssid.encode("utf-8")) + ";"
    return _keyfile_value(ssid)


def networkmanager_keyfile(
    ssid: str, password: str, security_mode: WiFiSecurityMode, hidden: bool
) -> str:
    key_mgmt = "sae" if security_mode == WiFiSecurityMode.WPA3 else "wpa-psk"
    lines = [
        "[connection]",
        f"id={_keyfile_value(ssid)}",
        f"uuid={uuid.uuid4()}",
        "type=wifi",
        "autoconnect=true",
        "",
        "[wifi]",
        "mode=infrastructure",
        f"ssid={_keyfile_ssid(ssid)}",
    ]
    if hidden:
        lines.append("hidden=true")
    lines += [
        "",
        "[wifi-security]",
        f"key-mgmt={key_mgmt}",
        f"psk={_keyfile_value(password)}",
        "",
        "[ipv4]",
        "method=auto",
        "",
        "[ipv6]",
        "method=auto",
        "",
    ]
    return "\n".join(lines)


def wifi_qr_payload(ssid: str, password: str, hidden: bool) -> str:

    def _esc(value: str) -> str:
        for ch in ("\\", ";", ",", ":", '"'):
            value = value.replace(ch, f"\\{ch}")
        return value

    flag = "true" if hidden else "false"
    return f"WIFI:T:WPA;S:{_esc(ssid)};P:{_esc(password)};H:{flag};;"


def wifi_qr_png_data_url(ssid: str, password: str, hidden: bool) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(wifi_qr_payload(ssid, password, hidden))
    qr.make(fit=True)
    buffer = io.BytesIO()
    qr.make_image(fill_color="black", back_color="white").save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode()


def build_connection_profile(
    platform: str,
    ssid: str,
    password: str,
    security_mode: WiFiSecurityMode,
    hidden: bool,
    device_identity: dict[str, Any] | None = None,
) -> ConnectionProfile:
    stem = _safe_filename_stem(ssid)
    if platform == PLATFORM_WINDOWS:
        return ConnectionProfile(
            platform=platform,
            filename=f"{stem}.xml",
            content_type="application/xml",
            content=windows_wlan_profile(ssid, password, security_mode, hidden),
        )
    if platform == PLATFORM_APPLE:
        return ConnectionProfile(
            platform=platform,
            filename=f"{stem}.mobileconfig",
            content_type=APPLE_PROFILE_CONTENT_TYPE,
            content=apple_wifi_mobileconfig(
                ssid, password, security_mode, hidden, device_identity
            ),
        )
    if platform == PLATFORM_LINUX:
        return ConnectionProfile(
            platform=platform,
            filename=f"{stem}.nmconnection",
            content_type="text/plain",
            content=networkmanager_keyfile(ssid, password, security_mode, hidden),
        )
    if platform == PLATFORM_QR:
        return ConnectionProfile(
            platform=platform,
            filename=f"{stem}-wifi-qr.png",
            content_type="image/png",
            content=wifi_qr_png_data_url(ssid, password, hidden),
        )
    raise ValueError(f"Unsupported connection-profile platform: {platform}")
