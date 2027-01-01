from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime
from urllib.parse import urlparse, urlunparse
from xml.sax.saxutils import escape  # nosec B406

try:
    import defusedxml.ElementTree as ET  # noqa: N817
except ImportError:
    import xml.etree.ElementTree as ET  # noqa: N817  # nosec B405

import aiohttp

from ...infrastructure.logging.logger_factory import get_module_logger
from .credential_vault import CameraCredential
from .models import CameraProfile, VideoEncoding

_logger = get_module_logger(__name__)

_MAX_SOAP_RESPONSE_BYTES = 2 * 1024 * 1024

_DEVICE_NS = "http://www.onvif.org/ver10/device/wsdl"
_MEDIA10_NS = "http://www.onvif.org/ver10/media/wsdl"
_MEDIA2_NS = "http://www.onvif.org/ver20/media/wsdl"

_MEDIA10_PATH = "/onvif/media_service"
_MEDIA2_PATH = "/onvif/media2_service"
_DEVICE_PATH = "/onvif/device_service"

_ENCODING_MAP: dict[str, VideoEncoding] = {
    "h264": "H264",
    "h265": "H265",
    "hevc": "H265",
    "jpeg": "JPEG",
    "mjpeg": "JPEG",
    "mpeg4": "MPEG4",
    "mpv4-es": "MPEG4",
}


class OnvifError(RuntimeError):
    pass


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _findall_local(root: ET.Element, name: str) -> list[ET.Element]:
    return [el for el in root.iter() if _local(el.tag) == name]


def _find_local(root: ET.Element, name: str) -> ET.Element | None:
    for el in root.iter():
        if _local(el.tag) == name:
            return el
    return None


def _child_local(parent: ET.Element, name: str) -> ET.Element | None:
    for el in parent:
        if _local(el.tag) == name:
            return el
    return None


def _text(el: ET.Element | None) -> str:
    return (el.text or "").strip() if el is not None else ""


def _int_or_none(value: str) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _normalise_encoding(raw: str) -> VideoEncoding:
    return _ENCODING_MAP.get(raw.strip().lower(), "unknown")


def _security_header(cred: CameraCredential | None) -> str:
    if cred is None or not cred.username:
        return ""
    nonce = secrets.token_bytes(16)
    created = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = hashlib.sha1(  # noqa: S324
        nonce + created.encode("utf-8") + cred.password.encode("utf-8")
    ).digest()
    return (
        '<s:Header><Security s:mustUnderstand="1"'
        ' xmlns="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-wssecurity-secext-1.0.xsd">'
        "<UsernameToken>"
        f"<Username>{escape(cred.username)}</Username>"
        '<Password Type="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f"{base64.b64encode(digest).decode()}</Password>"
        '<Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f"{base64.b64encode(nonce).decode()}</Nonce>"
        f"<Created>{created}</Created>"
        "</UsernameToken></Security></s:Header>"
    )


def _envelope(body: str, cred: CameraCredential | None) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        f"{_security_header(cred)}"
        f"<s:Body>{body}</s:Body></s:Envelope>"
    ).encode()


def service_url(base: str, path: str) -> str:
    parsed = urlparse(base)
    if not parsed.scheme or not parsed.netloc:
        raise OnvifError(f"unusable ONVIF service URL: {base!r}")
    return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


class OnvifClient:

    def __init__(
        self,
        *,
        base_url: str,
        credential: CameraCredential | None,
        timeout_sec: int,
    ) -> None:
        self._base = base_url
        self._cred = credential
        self._timeout = aiohttp.ClientTimeout(total=timeout_sec)

    async def _call(
        self, *, path: str, body: str, session: aiohttp.ClientSession
    ) -> ET.Element:
        url = service_url(self._base, path)
        try:
            async with session.post(
                url,
                data=_envelope(body, self._cred),
                headers={"Content-Type": "application/soap+xml; charset=utf-8"},
                timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                if (
                    resp.content_length is not None
                    and resp.content_length > _MAX_SOAP_RESPONSE_BYTES
                ):
                    raise OnvifError("response exceeds SOAP size limit")
                payload = bytearray()
                async for chunk in resp.content.iter_chunked(64 * 1024):
                    if len(payload) + len(chunk) > _MAX_SOAP_RESPONSE_BYTES:
                        raise OnvifError("response exceeds SOAP size limit")
                    payload.extend(chunk)
                if resp.status >= 400:
                    reason = _soap_fault_reason(payload) or f"HTTP {resp.status}"
                    raise OnvifError(reason)
        except aiohttp.ClientError as exc:
            raise OnvifError(f"transport: {exc!r}") from exc
        except TimeoutError as exc:
            raise OnvifError("timeout") from exc

        try:
            return ET.fromstring(
                payload.decode("utf-8", errors="replace")
            )  # nosec B314
        except ET.ParseError as exc:
            raise OnvifError(f"unparseable response: {exc!r}") from exc

    async def get_device_information(
        self, session: aiohttp.ClientSession
    ) -> dict[str, str]:
        root = await self._call(
            path=_DEVICE_PATH,
            body=f'<GetDeviceInformation xmlns="{_DEVICE_NS}"/>',
            session=session,
        )
        return {
            "manufacturer": _text(_find_local(root, "Manufacturer")),
            "model": _text(_find_local(root, "Model")),
            "firmware": _text(_find_local(root, "FirmwareVersion")),
            "serial": _text(_find_local(root, "SerialNumber")),
        }

    async def get_profiles(
        self, session: aiohttp.ClientSession
    ) -> tuple[list[CameraProfile], bool]:
        try:
            root = await self._call(
                path=_MEDIA2_PATH,
                body=f'<GetProfiles xmlns="{_MEDIA2_NS}"/>',
                session=session,
            )
            profiles = _parse_profiles(root)
            if profiles:
                return (profiles, True)
        except OnvifError as exc:
            _logger.debug(f"Media2 GetProfiles unavailable ({exc}); trying Media10")

        root = await self._call(
            path=_MEDIA10_PATH,
            body=f'<GetProfiles xmlns="{_MEDIA10_NS}"/>',
            session=session,
        )
        return (_parse_profiles(root), False)

    async def get_supported_encodings(
        self, session: aiohttp.ClientSession, *, media2: bool
    ) -> list[VideoEncoding]:
        ns, path = (
            (_MEDIA2_NS, _MEDIA2_PATH) if media2 else (_MEDIA10_NS, _MEDIA10_PATH)
        )
        try:
            root = await self._call(
                path=path,
                body=f'<GetVideoEncoderConfigurationOptions xmlns="{ns}"/>',
                session=session,
            )
        except OnvifError as exc:
            _logger.debug(f"encoder options unavailable: {exc}")
            return []

        found: list[VideoEncoding] = []

        for el in _findall_local(root, "Encoding"):
            enc = _normalise_encoding(_text(el))
            if enc != "unknown" and enc not in found:
                found.append(enc)

        for name in ("JPEG", "H264", "MPEG4"):
            if _find_local(root, name) is not None:
                enc = _normalise_encoding(name)
                if enc not in found:
                    found.append(enc)

        return found

    async def get_snapshot_uri(
        self, session: aiohttp.ClientSession, *, profile_token: str, media2: bool
    ) -> str:
        ns, path = (
            (_MEDIA2_NS, _MEDIA2_PATH) if media2 else (_MEDIA10_NS, _MEDIA10_PATH)
        )
        root = await self._call(
            path=path,
            body=(
                f'<GetSnapshotUri xmlns="{ns}">'
                f"<ProfileToken>{escape(profile_token)}</ProfileToken>"
                "</GetSnapshotUri>"
            ),
            session=session,
        )
        uri = _text(_find_local(root, "Uri"))
        if not uri:
            raise OnvifError("no snapshot URI in response")
        return uri

    async def get_stream_uri(
        self, session: aiohttp.ClientSession, *, profile_token: str, media2: bool
    ) -> str:
        if media2:
            body = (
                f'<GetStreamUri xmlns="{_MEDIA2_NS}">'
                "<Protocol>RtspUnicast</Protocol>"
                f"<ProfileToken>{escape(profile_token)}</ProfileToken>"
                "</GetStreamUri>"
            )
            path = _MEDIA2_PATH
        else:
            body = (
                f'<GetStreamUri xmlns="{_MEDIA10_NS}">'
                "<StreamSetup>"
                '<Stream xmlns="http://www.onvif.org/ver10/schema">RTP-Unicast</Stream>'
                '<Transport xmlns="http://www.onvif.org/ver10/schema">'
                "<Protocol>RTSP</Protocol></Transport>"
                "</StreamSetup>"
                f"<ProfileToken>{escape(profile_token)}</ProfileToken>"
                "</GetStreamUri>"
            )
            path = _MEDIA10_PATH

        root = await self._call(path=path, body=body, session=session)
        uri = _text(_find_local(root, "Uri"))
        if not uri:
            raise OnvifError("no stream URI in response")
        return uri


def _soap_fault_reason(payload: bytes) -> str:
    try:
        root = ET.fromstring(payload.decode("utf-8", errors="replace"))  # nosec B314
    except ET.ParseError:
        return ""
    for name in ("Text", "faultstring", "Value"):
        el = _find_local(root, name)
        if el is not None and _text(el):
            return _text(el)
    return ""


def _parse_profiles(root: ET.Element) -> list[CameraProfile]:
    profiles: list[CameraProfile] = []
    for prof in _findall_local(root, "Profiles"):
        token = prof.get("token") or prof.get("Token") or ""
        if not token:
            continue

        name = _text(_child_local(prof, "Name"))

        encoder = _find_local(prof, "VideoEncoderConfiguration")
        if encoder is None:
            encoder = _find_local(prof, "VideoEncoder")

        encoding: VideoEncoding = "unknown"
        width = height = fps = bitrate = None
        if encoder is not None:
            encoding = _normalise_encoding(_text(_find_local(encoder, "Encoding")))
            resolution = _find_local(encoder, "Resolution")
            if resolution is not None:
                width = _int_or_none(_text(_find_local(resolution, "Width")))
                height = _int_or_none(_text(_find_local(resolution, "Height")))
            rate = _find_local(encoder, "RateControl")
            if rate is not None:
                fps = _int_or_none(_text(_find_local(rate, "FrameRateLimit")))
                bitrate = _int_or_none(_text(_find_local(rate, "BitrateLimit")))

        profiles.append(
            CameraProfile(
                token=token,
                name=name,
                encoding=encoding,
                width=width,
                height=height,
                fps=fps,
                bitrate_kbps=bitrate,
            )
        )
    return profiles


__all__ = [
    "OnvifClient",
    "OnvifError",
    "service_url",
]
