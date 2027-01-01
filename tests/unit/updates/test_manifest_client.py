from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from api.updates.manifest import (
    SIG_SUFFIX,
    UpdateClient,
    UpdateFetchError,
    UpdateVerificationError,
)
from api.updates.models import Release, ReleaseArtifact

BASE = "https://updates.example.invalid/v1/manifest.json"


class _FakeContent:
    def __init__(self, body: bytes, chunk: int = 64 * 1024) -> None:
        self._body = body
        self._chunk = chunk

    async def iter_chunked(self, size: int):
        step = min(size, self._chunk)
        for i in range(0, len(self._body), step):
            yield self._body[i : i + step]


class _FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict | None = None) -> None:
        self.status = status
        self.reason = "stub"
        self.headers = headers or {}
        self.content = _FakeContent(body)

    async def __aenter__(self) -> _FakeResponse:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None


class _FakeSession:

    def __init__(self, routes: dict[str, _FakeResponse]) -> None:
        self.routes = routes
        self.requested: list[str] = []

    def get(self, url: str, **_kwargs: object) -> _FakeResponse:
        self.requested.append(url)
        return self.routes.get(url, _FakeResponse(404, b""))

    async def close(self) -> None:
        return None


def _manifest_bytes(version: str = "2.0.1", kind: str = "security") -> bytes:
    return json.dumps(
        {
            "schema": 1,
            "generated": datetime(2026, 8, 30, tzinfo=UTC).isoformat(),
            "channel": "stable",
            "releases": [
                {
                    "version": version,
                    "released": "2026-08-30",
                    "kind": kind,
                    "artifact": {
                        "path": f"artifacts/gadnet-api-{version}.tar.gz",
                        "sha256": "a" * 64,
                        "size": 10,
                    },
                }
            ],
        }
    ).encode()


def _client(session: _FakeSession, tmp_path: Path) -> UpdateClient:
    key = tmp_path / "pub.pem"
    key.write_text("stub", encoding="utf-8")
    return UpdateClient(manifest_url=BASE, pubkey_path=key, session=session)


@pytest.mark.asyncio
async def test_valid_manifest_is_parsed(tmp_path: Path) -> None:
    body = _manifest_bytes()
    session = _FakeSession(
        {
            BASE: _FakeResponse(200, body),
            BASE + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    async with _client(session, tmp_path) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
        ):
            manifest = await client.fetch_manifest()

    assert manifest.channel == "stable"
    assert manifest.releases[0].version == "2.0.1"
    assert manifest.releases[0].kind == "security"


@pytest.mark.asyncio
async def test_bad_signature_rejects_before_parsing(tmp_path: Path) -> None:
    session = _FakeSession(
        {
            BASE: _FakeResponse(200, b"this is not json at all"),
            BASE + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    async with _client(session, tmp_path) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=False)
        ):
            with pytest.raises(UpdateVerificationError):
                await client.fetch_manifest()


@pytest.mark.asyncio
async def test_redirect_is_refused(tmp_path: Path) -> None:
    session = _FakeSession(
        {BASE: _FakeResponse(302, b"", {"Location": "http://elsewhere"})}
    )
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="redirects are disabled"):
            await client.fetch_manifest()


@pytest.mark.asyncio
async def test_non_200_is_refused(tmp_path: Path) -> None:
    session = _FakeSession({BASE: _FakeResponse(503, b"")})
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="HTTP 503"):
            await client.fetch_manifest()


@pytest.mark.asyncio
async def test_declared_oversize_is_refused(tmp_path: Path) -> None:
    session = _FakeSession(
        {BASE: _FakeResponse(200, b"x", {"Content-Length": str(99 * 1024 * 1024)})}
    )
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="over the"):
            await client.fetch_manifest()


@pytest.mark.asyncio
async def test_stream_oversize_is_refused_without_content_length(
    tmp_path: Path,
) -> None:
    huge = b"x" * (5 * 1024 * 1024)
    session = _FakeSession({BASE: _FakeResponse(200, huge)})
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="mid-stream"):
            await client.fetch_manifest()


@pytest.mark.asyncio
async def test_bundle_digest_mismatch_leaves_nothing_staged(tmp_path: Path) -> None:
    payload = b"payload-bytes"
    release = Release(
        version="2.0.1",
        released="2026-08-30",
        kind="security",
        artifact=ReleaseArtifact(
            path="artifacts/x.tar.gz", sha256="b" * 64, size=len(payload)
        ),
    )
    url = "https://updates.example.invalid/v1/artifacts/x.tar.gz"
    session = _FakeSession(
        {url: _FakeResponse(200, payload), url + SIG_SUFFIX: _FakeResponse(200, b"sig")}
    )
    destination = tmp_path / "bundle" / "x.tar.gz"

    async with _client(session, tmp_path) as client:
        with patch(
            "api.updates.manifest.verify_slhdsa_file", AsyncMock(return_value=True)
        ):
            with pytest.raises(UpdateVerificationError, match="digest mismatch"):
                await client.download_bundle(release, destination)

    assert not destination.exists(), "a digest-mismatched bundle must not be staged"
    assert not list(
        destination.parent.glob("*.part")
    ), "the streamed temp file must not survive a failed verification"


@pytest.mark.asyncio
async def test_bundle_is_staged_when_signature_and_digest_agree(
    tmp_path: Path,
) -> None:
    payload = b"payload-bytes"
    release = Release(
        version="2.0.1",
        released="2026-08-30",
        kind="security",
        artifact=ReleaseArtifact(
            path="artifacts/x.tar.gz",
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        ),
    )
    url = "https://updates.example.invalid/v1/artifacts/x.tar.gz"
    session = _FakeSession(
        {url: _FakeResponse(200, payload), url + SIG_SUFFIX: _FakeResponse(200, b"sig")}
    )
    destination = tmp_path / "bundle" / "x.tar.gz"

    seen: dict[str, bytes] = {}

    async def _verify(payload_path: Path, sig_path: Path, pubkey: Path) -> bool:
        seen["payload"] = payload_path.read_bytes()
        seen["signature"] = sig_path.read_bytes()
        return True

    async with _client(session, tmp_path) as client:
        with patch("api.updates.manifest.verify_slhdsa_file", _verify):
            out = await client.download_bundle(release, destination)

    assert out.read_bytes() == payload
    assert not list(destination.parent.glob("*.part")), "no partial file left behind"
    assert seen["payload"] == payload
    assert seen["signature"] == b"sig"
    assert (tmp_path / "bundle" / ("x.tar.gz" + SIG_SUFFIX)).read_bytes() == b"sig"


@pytest.mark.parametrize(
    "bad_path",
    [
        "https://elsewhere.invalid/evil.tar.gz",
        "/absolute/evil.tar.gz",
        "../../evil.tar.gz",
        "artifacts/../../evil.tar.gz",
        "",
    ],
)
def test_artifact_path_cannot_escape_the_manifest_directory(bad_path: str) -> None:
    with pytest.raises(ValueError):
        ReleaseArtifact(path=bad_path, sha256="c" * 64, size=1)


@pytest.mark.parametrize("bad_digest", ["", "short", "z" * 64, "A" * 63])
def test_artifact_digest_shape_is_enforced(bad_digest: str) -> None:
    with pytest.raises(ValueError):
        ReleaseArtifact(path="a.tar.gz", sha256=bad_digest, size=1)


class _TimingOutSession:

    def __init__(self, error: BaseException | None = None) -> None:
        self.error = error or TimeoutError("read timeout")

    def get(self, url: str, **_kwargs: object):
        raise self.error

    async def close(self) -> None:
        return None


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("read timeout"),
        OSError(104, "Connection reset by peer"),
        aiohttp.ClientError("connector failure"),
    ],
)
@pytest.mark.asyncio
async def test_transport_failures_become_update_fetch_errors(
    tmp_path: Path, error: BaseException
) -> None:
    session = _TimingOutSession(error)
    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="transport error"):
            await client.fetch_manifest()


def test_asyncio_timeout_is_the_builtin_timeout_error() -> None:
    assert asyncio.TimeoutError is TimeoutError
    assert not issubclass(TimeoutError, aiohttp.ClientError)


@pytest.mark.asyncio
async def test_a_timeout_is_recorded_in_last_check_error(
    tmp_path: Path, monkeypatch
) -> None:
    from types import SimpleNamespace

    from api.updates import checker, state

    key = tmp_path / "pub.pem"
    key.write_text("stub", encoding="utf-8")

    cfg = SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            SBOM_PATH=str(tmp_path / "inventory.json"),
            MANIFEST_URL=BASE,
            PUBKEY_PATH=str(key),
            ALLOW_PRIVATE_MIRROR=False,
            KEYSET_DIR=str(tmp_path / "keyset"),
            KEYSET_ENABLED=False,
            KEYSET_FILENAME="keyset.json",
            KEYSET_MAX_KEYS=4,
            KEYSET_ALLOW_RESCUE=False,
            DEVICE_CERT_PATH=str(tmp_path / "cert.pem"),
            DEVICE_KEY_PATH=str(tmp_path / "cert.key"),
            CHANNEL="stable",
            AUTO_SECURITY=True,
            AUTO_FEATURE=False,
            NOTIFY_PUSH=False,
            MANIFEST_MAX_AGE_DAYS=90,
        )
    )

    def _build_client(**_kwargs: object) -> UpdateClient:
        return UpdateClient(
            manifest_url=BASE, pubkey_path=key, session=_TimingOutSession()
        )

    monkeypatch.setattr(checker, "get_config", lambda: cfg)
    monkeypatch.setattr(checker, "_ensure_device_identity", AsyncMock())
    monkeypatch.setattr(checker, "UpdateClient", _build_client)
    monkeypatch.setattr(checker, "_installed_version", lambda: "2.0.0")
    monkeypatch.setattr(checker, "_audit", AsyncMock())

    summary = await checker.run_update_check(triggered_by="test")

    assert "Update check failed" in summary
    assert "transport error" in (state.load(tmp_path).last_check_error or "")


@pytest.mark.asyncio
async def test_a_streamed_bundle_is_bounded_and_leaves_no_partial(
    tmp_path: Path,
) -> None:
    huge = b"x" * (2 * 1024 * 1024)
    url = "https://updates.example.invalid/v1/artifacts/x.tar.gz"
    session = _FakeSession(
        {url: _FakeResponse(200, huge), url + SIG_SUFFIX: _FakeResponse(200, b"sig")}
    )
    destination = tmp_path / "bundle" / "x.tar.gz"

    async with _client(session, tmp_path) as client:
        with pytest.raises(UpdateFetchError, match="mid-stream"):
            await client._stream_to_file(url, 1024, destination)

    assert not destination.exists(), "an oversize stream must not leave a file"


@pytest.mark.asyncio
async def test_stream_returns_the_digest_of_what_it_wrote(tmp_path: Path) -> None:
    payload = b"some-bundle-bytes" * 1000
    url = "https://updates.example.invalid/v1/artifacts/x.tar.gz"
    session = _FakeSession({url: _FakeResponse(200, payload)})
    destination = tmp_path / "bundle" / "x.tar.gz"

    async with _client(session, tmp_path) as client:
        digest, size = await client._stream_to_file(url, 10 * 1024 * 1024, destination)

    assert digest == hashlib.sha256(payload).hexdigest()
    assert size == len(payload)
    assert destination.read_bytes() == payload


@pytest.mark.asyncio
async def test_large_download_outlives_document_deadline(tmp_path, monkeypatch):
    from api.updates import manifest

    monkeypatch.setattr(manifest, "HTTP_STREAM_TOTAL_TIMEOUT", 2)
    monkeypatch.setattr(manifest, "HTTP_SOCK_READ_TIMEOUT", 1)
    payload = b"first chunk followed by the rest of the image"

    async def slow_image(request):
        response = web.StreamResponse()
        await response.prepare(request)
        await response.write(payload[:5])
        await asyncio.sleep(0.2)
        try:
            await response.write(payload[5:])
        except ConnectionResetError:
            pass
        return response

    app = web.Application()
    app.router.add_get("/image", slow_image)
    async with TestServer(app) as server:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=0.05)
        ) as session:
            async with _client(session, tmp_path) as client:
                destination = tmp_path / "image.part"
                digest, size = await client._stream_to_file(
                    str(server.make_url("/image")), 1024, destination
                )
                assert destination.read_bytes() == payload
                assert size == len(payload)
                assert digest == hashlib.sha256(payload).hexdigest()
                with pytest.raises(UpdateFetchError, match="TimeoutError"):
                    await client._get_bytes(str(server.make_url("/image")), 1024)


@pytest.mark.asyncio
async def test_stalled_image_times_out_and_removes_partial(tmp_path, monkeypatch):
    from api.updates import manifest

    monkeypatch.setattr(manifest, "HTTP_STREAM_TOTAL_TIMEOUT", 2)
    monkeypatch.setattr(manifest, "HTTP_SOCK_READ_TIMEOUT", 0.05)

    async def stalled_image(request):
        response = web.StreamResponse()
        await response.prepare(request)
        await response.write(b"partial")
        await asyncio.sleep(0.2)
        return response

    app = web.Application()
    app.router.add_get("/image", stalled_image)
    async with TestServer(app) as server:
        async with aiohttp.ClientSession() as session:
            async with _client(session, tmp_path) as client:
                destination = tmp_path / "image.part"
                with pytest.raises(UpdateFetchError, match="after 7 bytes"):
                    await client._stream_to_file(
                        str(server.make_url("/image")), 1024, destination
                    )
                assert not destination.exists()


def test_base_url_is_the_manifest_directory(tmp_path: Path) -> None:
    key = tmp_path / "pub.pem"
    key.write_text("stub", encoding="utf-8")
    client = UpdateClient(manifest_url=BASE, pubkey_path=key, session=_FakeSession({}))
    assert client._base_url() == "https://updates.example.invalid/v1/"


def _signed_release(payload: bytes) -> Release:
    return Release(
        version="2.0.1",
        released="2026-08-30",
        kind="security",
        artifact=ReleaseArtifact(
            path="artifacts/x.tar.gz",
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        ),
    )


def _store_with_successor(tmp_path: Path, status: str):  # noqa: ANN202
    from api.updates.keyset import TrustedKey, TrustStore

    anchor = tmp_path / "anchor.pem"
    anchor.write_text("anchor", encoding="utf-8")
    successor = tmp_path / "successor.pem"
    successor.write_text("successor", encoding="utf-8")
    store = TrustStore(
        keys=(
            TrustedKey(
                id="sha256:" + "a" * 64,
                algorithm="SLH-DSA-SHA2-128s",
                path=anchor,
                status="current",
                is_anchor=True,
            ),
            TrustedKey(
                id="sha256:" + "b" * 64,
                algorithm="SLH-DSA-SHA2-128s",
                path=successor,
                status=status,
            ),
        ),
        sequence=2,
    )
    return anchor, successor, store


async def _download_with_only_successor_valid(
    tmp_path: Path, status: str
) -> tuple[Path, Path, list[Path]]:
    payload = b"payload-bytes"
    url = "https://updates.example.invalid/v1/artifacts/x.tar.gz"
    session = _FakeSession(
        {url: _FakeResponse(200, payload), url + SIG_SUFFIX: _FakeResponse(200, b"sig")}
    )
    anchor, successor, store = _store_with_successor(tmp_path, status)
    tried: list[Path] = []

    async def _only_successor(payload_path: Path, sig_path: Path, pubkey: Path) -> bool:
        tried.append(pubkey)
        return pubkey == successor

    client = UpdateClient(
        manifest_url=BASE, pubkey_path=anchor, session=session, trust_store=store
    )
    destination = tmp_path / "bundle" / "x.tar.gz"
    async with client:
        with patch("api.updates.manifest.verify_slhdsa_file", _only_successor):
            await client.download_bundle(_signed_release(payload), destination)
    return destination, successor, tried


@pytest.mark.asyncio
async def test_bundle_signed_by_a_learned_key_is_staged(tmp_path: Path) -> None:
    destination, successor, tried = await _download_with_only_successor_valid(
        tmp_path, "current"
    )
    assert destination.read_bytes() == b"payload-bytes"
    assert tried == [successor]


@pytest.mark.asyncio
async def test_bundle_signed_by_a_retired_key_is_refused(tmp_path: Path) -> None:
    with pytest.raises(UpdateVerificationError, match="any of 1 trusted key"):
        await _download_with_only_successor_valid(tmp_path, "retired")
    assert not (tmp_path / "bundle" / "x.tar.gz").exists()
