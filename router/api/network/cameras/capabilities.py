from __future__ import annotations

import hashlib
import re
import secrets
from urllib.parse import urlparse
from urllib.request import parse_http_list, parse_keqv_list

import aiohttp

from ...core.config import get_config
from ...infrastructure.logging.logger_factory import get_module_logger
from .addressing import url_is_on_host
from .credential_vault import CameraCredential
from .models import CameraCapabilities, CameraProfile
from .onvif_client import OnvifClient, OnvifError

_logger = get_module_logger(__name__)

_JPEG_MAGIC = b"\xff\xd8"

MAX_FRAME_BYTES = 8 * 1024 * 1024

_MJPEG_PATHS: dict[str, tuple[str, ...]] = {
    "axis": ("/axis-cgi/mjpg/video.cgi",),
    "dahua": ("/cgi-bin/mjpg/video.cgi?channel=1&subtype=1",),
    "amcrest": ("/cgi-bin/mjpg/video.cgi?channel=1&subtype=1",),
    "hikvision": ("/ISAPI/Streaming/channels/102/httpPreview",),
    "foscam": ("/cgi-bin/CGIStream.cgi?cmd=GetMJStream",),
    "reolink": (),
    "": ("/mjpg/video.mjpg", "/video.mjpg", "/videostream.cgi"),
}

_MULTIPART_RE = re.compile(r"multipart/x-mixed-replace", re.IGNORECASE)


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()  # noqa: S324


def _digest_header(
    *, challenge: str, username: str, password: str, method: str, uri: str
) -> str | None:
    fields = {
        key.lower(): value
        for key, value in parse_keqv_list(
            parse_http_list(challenge.partition(" ")[2])
        ).items()
    }
    realm = fields.get("realm")
    nonce = fields.get("nonce")
    if (
        not realm
        or not nonce
        or any(
            ord(char) < 32 or ord(char) == 127
            for value in (username, realm, nonce, uri, fields.get("opaque", ""))
            for char in value
        )
    ):
        return None

    algorithm = fields.get("algorithm", "MD5").upper()
    base_algorithm = algorithm.removesuffix("-SESS")
    algorithms = {"MD5": "md5", "SHA-256": "sha256", "SHA-512-256": "sha512_256"}
    if base_algorithm not in algorithms:
        return None

    def digest(value: str) -> str:
        return hashlib.new(
            algorithms[base_algorithm], value.encode("utf-8")
        ).hexdigest()

    def quoted(value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Invalid Digest parameter")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    offered_qop = {v.strip().lower() for v in fields.get("qop", "").split(",")}
    qop = (
        "auth"
        if "auth" in offered_qop
        else "auth-int" if "auth-int" in offered_qop else None
    )
    if "qop" in fields and qop is None:
        return None
    cnonce = secrets.token_hex(16)
    ha1 = digest(f"{username}:{realm}:{password}")
    if algorithm.endswith("-SESS"):
        ha1 = digest(f"{ha1}:{nonce}:{cnonce}")
    a2 = f"{method}:{uri}"
    if qop == "auth-int":
        a2 += ":" + digest("")
    ha2 = digest(a2)

    if qop:
        nc = "00000001"
        response = digest(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
        parts = [
            f"username={quoted(username)}",
            f"realm={quoted(realm)}",
            f"nonce={quoted(nonce)}",
            f"uri={quoted(uri)}",
            f'response="{response}"',
            f"qop={qop}",
            f"nc={nc}",
            f'cnonce="{cnonce}"',
        ]
    else:
        response = digest(f"{ha1}:{nonce}:{ha2}")
        parts = [
            f"username={quoted(username)}",
            f"realm={quoted(realm)}",
            f"nonce={quoted(nonce)}",
            f"uri={quoted(uri)}",
            f'response="{response}"',
        ]

    parts.append(
        f"algorithm={base_algorithm}" + ("-sess" if algorithm.endswith("-SESS") else "")
    )
    if algorithm.endswith("-SESS") and not qop:
        parts.append(f'cnonce="{cnonce}"')
    opaque = fields.get("opaque")
    if opaque:
        parts.append(f"opaque={quoted(opaque)}")
    return "Digest " + ", ".join(parts)


def _challenge_schemes(challenges: list[str]) -> tuple[str | None, bool]:
    digest: str | None = None
    basic = False
    for line in challenges:
        scheme = line.strip().split(" ", 1)[0].lower()
        if scheme == "digest" and digest is None:
            digest = line.strip()
        elif scheme == "basic" or re.search(r",\s*basic\b", line, re.IGNORECASE):
            basic = True
    return digest, basic


def authorization_for_challenge(
    challenges: list[str],
    *,
    credential: CameraCredential | None,
    url: str,
    method: str = "GET",
) -> str | None:
    if not credential or not credential.username:
        return None
    digest, basic = _challenge_schemes(challenges)
    if digest is not None:
        parsed = urlparse(url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return _digest_header(
            challenge=digest,
            username=credential.username,
            password=credential.password,
            method=method,
            uri=path,
        )
    if basic:
        if urlparse(url).scheme != "https":
            _logger.debug(
                f"camera at {urlparse(url).hostname} only offers Basic auth over "
                "plain HTTP; the password crosses the camera's segment in cleartext"
            )
        return aiohttp.BasicAuth(credential.username, credential.password).encode()
    return None


async def http_get_authenticated(
    session: aiohttp.ClientSession,
    url: str,
    *,
    credential: CameraCredential | None,
    timeout: aiohttp.ClientTimeout,
    read_bytes: int | None = None,
) -> tuple[int, str, bytes]:

    async def _once(
        headers: dict[str, str] | None,
    ) -> tuple[int, str, bytes, list[str]]:
        async with session.get(
            url, headers=headers, timeout=timeout, allow_redirects=False
        ) as resp:
            ctype = resp.headers.get("Content-Type", "")
            challenges = list(resp.headers.getall("WWW-Authenticate", []))
            if read_bytes is not None:
                body = await resp.content.read(read_bytes)
            else:
                payload = bytearray()
                async for chunk in resp.content.iter_chunked(64 * 1024):
                    payload.extend(chunk)
                    if len(payload) > MAX_FRAME_BYTES:
                        raise aiohttp.ClientPayloadError("camera reply too large")
                body = bytes(payload)
            return (resp.status, ctype, body, challenges)

    status, ctype, body, challenges = await _once(None)

    if status == 401 and credential:
        header = authorization_for_challenge(challenges, credential=credential, url=url)
        if header:
            status, ctype, body, _ = await _once({"Authorization": header})

    return (status, ctype, body)


def choose_substream(profiles: list[CameraProfile]) -> CameraProfile | None:
    if not profiles:
        return None
    sized = [p for p in profiles if p.pixels > 0]
    if sized:
        return min(sized, key=lambda p: p.pixels)
    return profiles[-1]


async def _verify_snapshot(
    session: aiohttp.ClientSession,
    uri: str,
    *,
    credential: CameraCredential | None,
    timeout: aiohttp.ClientTimeout,
) -> bool:
    try:
        status, ctype, body = await http_get_authenticated(
            session, uri, credential=credential, timeout=timeout
        )
    except (aiohttp.ClientError, TimeoutError) as exc:
        _logger.debug(f"snapshot verification failed for {uri}: {exc!r}")
        return False

    if status != 200:
        return False
    if body[:2] != _JPEG_MAGIC:
        _logger.debug(f"snapshot at {uri} was not a JPEG (content-type {ctype!r})")
        return False
    return True


async def _probe_mjpeg(
    session: aiohttp.ClientSession,
    *,
    base_url: str,
    manufacturer: str,
    credential: CameraCredential | None,
    timeout: aiohttp.ClientTimeout,
) -> tuple[str | None, str]:
    parsed = urlparse(base_url)
    if not parsed.scheme or not parsed.netloc:
        return (None, "no usable base URL")

    vendor_key = ""
    lowered = manufacturer.lower()
    for key in _MJPEG_PATHS:
        if key and key in lowered:
            vendor_key = key
            break

    candidates: list[str] = []
    candidates.extend(_MJPEG_PATHS.get(vendor_key, ()))
    if vendor_key != "":
        candidates.extend(_MJPEG_PATHS[""])

    for path in candidates:
        url = f"{parsed.scheme}://{parsed.netloc}{path}"
        try:
            status, ctype, _body = await http_get_authenticated(
                session,
                url,
                credential=credential,
                timeout=timeout,
                read_bytes=4096,
            )
        except (aiohttp.ClientError, TimeoutError):
            continue
        if status == 200 and _MULTIPART_RE.search(ctype):
            return (url, "verified")

    return (None, "no vendor MJPEG endpoint answered")


async def probe_camera(
    *,
    base_url: str,
    credential: CameraCredential | None,
) -> CameraCapabilities:
    config = get_config()
    timeout_sec = int(config.network.CAMERA_PROBE_TIMEOUT_SEC)
    timeout = aiohttp.ClientTimeout(total=timeout_sec)
    caps = CameraCapabilities()

    client = OnvifClient(
        base_url=base_url, credential=credential, timeout_sec=timeout_sec
    )

    connector = aiohttp.TCPConnector(limit=4, force_close=True)
    async with aiohttp.ClientSession(connector=connector) as session:
        try:
            info = await client.get_device_information(session)
            caps.manufacturer = info["manufacturer"]
            caps.model = info["model"]
            caps.firmware = info["firmware"]
            caps.serial = info["serial"]
        except OnvifError as exc:
            _logger.debug(f"GetDeviceInformation failed for {base_url}: {exc}")

        try:
            caps.profiles, caps.media2 = await client.get_profiles(session)
        except OnvifError as exc:
            caps.probe_error = f"GetProfiles: {exc}"
            return caps

        substream = choose_substream(caps.profiles)
        if substream is None:
            caps.probe_error = "camera reported no usable media profile"
            return caps
        caps.substream_token = substream.token

        caps.encodings_supported = await client.get_supported_encodings(
            session, media2=caps.media2
        )

        try:
            uri = await client.get_snapshot_uri(
                session, profile_token=substream.token, media2=caps.media2
            )
            if url_is_on_host(uri, urlparse(base_url).hostname):
                caps.snapshot_uri = uri
                caps.snapshot_verified = await _verify_snapshot(
                    session, uri, credential=credential, timeout=timeout
                )
            else:
                _logger.warning("camera named a snapshot address of another host")
        except OnvifError as exc:
            _logger.debug(f"GetSnapshotUri failed for {base_url}: {exc}")

        mjpeg_uri, reason = await _probe_mjpeg(
            session,
            base_url=base_url,
            manufacturer=caps.manufacturer,
            credential=credential,
            timeout=timeout,
        )
        if mjpeg_uri:
            caps.mjpeg = "active"
            caps.mjpeg_uri = mjpeg_uri
        elif "JPEG" in caps.encodings_supported:
            caps.mjpeg = "supported_not_enabled"
            _logger.debug(f"{base_url}: JPEG encoder present but {reason}")
        else:
            caps.mjpeg = "absent"

        try:
            substream.stream_uri = await client.get_stream_uri(
                session, profile_token=substream.token, media2=caps.media2
            )
        except OnvifError as exc:
            _logger.debug(f"GetStreamUri failed for {base_url}: {exc}")

    return caps


__all__ = [
    "choose_substream",
    "authorization_for_challenge",
    "http_get_authenticated",
    "probe_camera",
]
