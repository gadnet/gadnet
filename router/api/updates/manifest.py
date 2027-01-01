from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import aiohttp
from pydantic import ValidationError

from api.certificates.openssl_cli import verify_slhdsa_file

from .distribution import headers_for
from .keyset import TrustedKey, TrustStore, verify_with_any
from .models import (
    CLIENT_APP_PATH_RE,
    CLIENT_APP_SIGNATURE_SUFFIX,
    MAX_MIRROR_BYTES,
    MIRROR_PATH_RE,
    SIG_SUFFIX,
    ClientApp,
    CveReport,
    Manifest,
    PolicyCatalog,
    Release,
    ReleaseInventory,
)

logger = logging.getLogger(__name__)

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
MAX_BUNDLE_BYTES = 128 * 1024 * 1024
MAX_SYSTEM_BYTES = 512 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024

MAX_KEYSET_BYTES = 64 * 1024


HTTP_TOTAL_TIMEOUT = 120
HTTP_SOCK_READ_TIMEOUT = 30
HTTP_STREAM_TOTAL_TIMEOUT = 60 * 60

STREAM_CHUNK_BYTES = 256 * 1024


def _anchor_only_store(pubkey_path: Path) -> TrustStore:
    return TrustStore(
        keys=(
            TrustedKey(
                id="",
                algorithm="SLH-DSA-SHA2-128s",
                path=pubkey_path,
                status="current",
                is_anchor=True,
            ),
        ),
        sequence=0,
    )


_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class UpdateFetchError(RuntimeError):

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class UpdateSpaceError(UpdateFetchError):

    def __init__(
        self,
        message: str,
        *,
        need_bytes: int = 0,
        free_bytes: int = 0,
        reserve_bytes: int = 0,
    ) -> None:
        super().__init__(message)
        self.need_bytes = need_bytes
        self.free_bytes = free_bytes
        self.reserve_bytes = reserve_bytes


class UpdateVerificationError(RuntimeError):
    pass


def _make_resolver(allow_private: bool):

    class _Resolver(aiohttp.DefaultResolver):  # type: ignore[valid-type, misc]
        async def resolve(self, host: str, port: int, family: int) -> list[dict]:
            results = await super().resolve(host, port, family)
            if allow_private:
                return results
            for res in results:
                raw = res.get("host")
                if not raw:
                    continue
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if any(ip in net for net in _PRIVATE_NETWORKS):
                    raise UpdateFetchError(
                        f"SSRF protection: {host} resolves to private address {ip}. "
                        "Set UPDATE_ALLOW_PRIVATE_MIRROR=true to permit an "
                        "internal mirror."
                    )
            return results

    return _Resolver()


def _make_connector(
    allow_private: bool, client_context: ssl.SSLContext | None = None
) -> aiohttp.TCPConnector:
    resolver = _make_resolver(allow_private)
    try:
        if client_context is not None:
            from api.certificates.ssl_manager import apply_strict_tls_options

            apply_strict_tls_options(client_context)
            return aiohttp.TCPConnector(ssl=client_context, resolver=resolver)

        from api.infrastructure.security.url_validator import (
            make_hardened_aiohttp_connector,
        )

        return make_hardened_aiohttp_connector(resolver=resolver)
    except Exception:  # noqa: BLE001
        logger.warning(
            "Hardened TLS connector unavailable; falling back to defaults",
            exc_info=True,
        )
        if client_context is not None:
            return aiohttp.TCPConnector(ssl=client_context, resolver=resolver)
        return aiohttp.TCPConnector(resolver=resolver)


@dataclass
class FetchedDocument:

    payload: bytes
    signature: bytes
    url: str


def _flush_to_disk(handle) -> None:
    handle.flush()
    os.fsync(handle.fileno())


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class UpdateClient:

    def __init__(
        self,
        *,
        manifest_url: str,
        pubkey_path: str | Path,
        allow_private_mirror: bool = False,
        session: aiohttp.ClientSession | None = None,
        device_cert_path: str | Path | None = None,
        device_key_path: str | Path | None = None,
        trust_store: TrustStore | None = None,
        verify_when: datetime | None = None,
        max_keys: int = 4,
        keyset_filename: str = "keyset.json",
    ) -> None:
        self._manifest_url = manifest_url
        self._pubkey_path = Path(pubkey_path)
        self._allow_private = allow_private_mirror
        self._session = session
        self._owns_session = session is None
        self._device_cert = Path(device_cert_path) if device_cert_path else None
        self._device_key = Path(device_key_path) if device_key_path else None
        self._verify_when = verify_when
        self._max_keys = max_keys
        self._keyset_filename = keyset_filename
        self._store = trust_store or _anchor_only_store(self._pubkey_path)
        self._verified_by: TrustedKey | None = None

    def _load_client_context(self) -> ssl.SSLContext | None:
        if self._device_cert is None or self._device_key is None:
            return None
        if not (self._device_cert.exists() and self._device_key.exists()):
            logger.warning(
                "Device identity %s is not present; the update fetch will be "
                "anonymous and a server that requires identity will redirect it",
                self._device_cert,
            )
            return None
        context = ssl.create_default_context()
        try:
            context.load_cert_chain(
                certfile=str(self._device_cert), keyfile=str(self._device_key)
            )
        except (OSError, ssl.SSLError) as exc:
            logger.error(
                "Device identity %s could not be loaded (%s); continuing "
                "anonymously",
                self._device_cert,
                exc,
            )
            return None
        return context

    def set_trust_store(self, store: TrustStore) -> None:
        self._store = store

    @property
    def verified_by(self) -> TrustedKey | None:
        return self._verified_by

    async def _distribution_options(self, url: str) -> dict:
        from api.core.config import _get_system_value

        marker = (
            Path(str(_get_system_value("BOOT_MEDIA_PATH", "/media/mmcblk0p1")))
            / "GADNETID.JSN"
        )
        headers = await asyncio.to_thread(headers_for, url, marker)
        return {"headers": headers} if headers else {}

    async def __aenter__(self) -> UpdateClient:
        if self._session is None:
            context = await asyncio.to_thread(self._load_client_context)
            self._session = aiohttp.ClientSession(
                connector=_make_connector(self._allow_private, client_context=context),
                timeout=aiohttp.ClientTimeout(
                    total=HTTP_TOTAL_TIMEOUT, sock_read=HTTP_SOCK_READ_TIMEOUT
                ),
                headers={"User-Agent": "GADNET-Updater/1.0"},
            )
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._owns_session and self._session is not None:
            await self._session.close()
            self._session = None

    def _reject_bad_response(self, response, url: str, max_bytes: int) -> None:
        if response.status in (301, 302, 303, 307, 308):
            raise UpdateFetchError(
                f"redirects are disabled for update fetches "
                f"(HTTP {response.status} from {url}). If the server "
                f"requires device identity, this is what it returns to "
                f"a router it did not recognise - check that "
                f"{self._device_cert} exists and that its fleet id is "
                f"one the server holds a key for."
            )
        if response.status != 200:
            raise UpdateFetchError(
                f"HTTP {response.status} {response.reason} for {url}",
                status=response.status,
            )

        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise UpdateFetchError(
                f"{url} declares {declared} bytes, over the {max_bytes} limit"
            )

    async def _get_bytes(self, url: str, max_bytes: int) -> bytes:
        if self._session is None:
            raise UpdateFetchError("UpdateClient used outside its async context")

        try:
            async with self._session.get(
                url, allow_redirects=False, **await self._distribution_options(url)
            ) as response:
                self._reject_bad_response(response, url, max_bytes)

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.content.iter_chunked(64 * 1024):
                    total += len(chunk)
                    if total > max_bytes:
                        raise UpdateFetchError(
                            f"{url} exceeded the {max_bytes} byte limit mid-stream"
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            detail = str(exc) or type(exc).__name__
            raise UpdateFetchError(f"transport error fetching {url}: {detail}") from exc

    async def _stream_to_file(
        self,
        url: str,
        max_bytes: int,
        destination: Path,
        progress: Callable[[int], None] | None = None,
    ) -> tuple[str, int]:
        if self._session is None:
            raise UpdateFetchError("UpdateClient used outside its async context")

        digest = hashlib.sha256()
        total = 0

        def _append(handle, chunk: bytes) -> None:
            handle.write(chunk)
            digest.update(chunk)

        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("wb") as handle:
                async with self._session.get(
                    url,
                    **await self._distribution_options(url),
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(
                        total=HTTP_STREAM_TOTAL_TIMEOUT,
                        connect=HTTP_SOCK_READ_TIMEOUT,
                        sock_read=HTTP_SOCK_READ_TIMEOUT,
                    ),
                ) as response:
                    self._reject_bad_response(response, url, max_bytes)

                    async for chunk in response.content.iter_chunked(
                        STREAM_CHUNK_BYTES
                    ):
                        total += len(chunk)
                        if total > max_bytes:
                            raise UpdateFetchError(
                                f"{url} exceeded the {max_bytes} byte limit mid-stream"
                            )
                        await asyncio.to_thread(_append, handle, chunk)
                        if progress is not None:
                            progress(total)
                await asyncio.to_thread(_flush_to_disk, handle)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            destination.unlink(missing_ok=True)
            detail = str(exc) or type(exc).__name__
            raise UpdateFetchError(
                f"transport error fetching {url} after {total} bytes: {detail}"
            ) from exc
        except BaseException:
            destination.unlink(missing_ok=True)
            raise

        return digest.hexdigest(), total

    async def _fetch_signed(self, url: str, max_bytes: int) -> FetchedDocument:
        payload = await self._get_bytes(url, max_bytes)
        signature = await self._get_bytes(url + SIG_SUFFIX, MAX_SIGNATURE_BYTES)
        return FetchedDocument(payload=payload, signature=signature, url=url)

    async def _verify(self, doc: FetchedDocument) -> None:
        candidates = self._store.candidates(self._verify_when)
        key = await verify_with_any(
            doc.payload, doc.signature, candidates, max_keys=self._max_keys
        )
        if key is None:
            raise UpdateVerificationError(
                f"SLH-DSA signature verification failed for {doc.url}: no match "
                f"against any of {len(candidates)} trusted key(s). "
                "Refusing to use these bytes."
            )
        self._verified_by = key

    async def _verify_bundle_file(
        self, payload: Path, signature: Path, url: str
    ) -> None:
        candidates = self._store.candidates(self._verify_when)
        for key in list(candidates)[: self._max_keys]:
            try:
                if await verify_slhdsa_file(payload, signature, key.path):
                    self._verified_by = key
                    return
            except Exception:  # noqa: BLE001
                logger.warning(
                    "Bundle verification against %s raised; trying the next key",
                    key.id or key.path,
                    exc_info=True,
                )
        raise UpdateVerificationError(
            f"SLH-DSA signature verification failed for {url}: no match against "
            f"any of {len(candidates)} trusted key(s). Refusing to use these bytes."
        )

    async def fetch_manifest(self) -> Manifest:
        doc = await self._fetch_signed(self._manifest_url, MAX_DOCUMENT_BYTES)
        await self._verify(doc)
        try:
            return Manifest.model_validate_json(doc.payload)
        except ValidationError as exc:
            raise UpdateVerificationError(
                f"manifest from {doc.url} is malformed: {exc}"
            ) from exc

    async def fetch_manifest_document(self) -> FetchedDocument:
        doc = await self._fetch_signed(self._manifest_url, MAX_DOCUMENT_BYTES)
        await self._verify(doc)
        return doc

    async def download_artifact(
        self,
        path: str,
        sha256: str,
        size: int,
        destination: Path,
        progress: Callable[[int], None] | None = None,
        *,
        exact_size: bool = True,
    ) -> None:
        from .disk_space import ensure_free_space

        await ensure_free_space(destination.parent, size, label=f"{path}")
        url = urljoin(self._base_url(), path)
        part = Path(str(destination) + ".part")
        try:
            digest, got = await self._stream_to_file(url, size, part, progress)
            if digest != sha256.strip().lower() or (exact_size and got != size):
                raise UpdateVerificationError(
                    f"{url} does not match the signed manifest "
                    f"(sha256 {digest[:12]}, {got} bytes; expected "
                    f"{sha256[:12]}, {size} bytes)"
                )
            await asyncio.to_thread(part.replace, destination)
            await asyncio.to_thread(_fsync_dir, destination.parent)
        finally:
            part.unlink(missing_ok=True)

    async def fetch_keyset(self) -> FetchedDocument:
        url = urljoin(self._base_url(), self._keyset_filename)
        return await self._fetch_signed(url, MAX_KEYSET_BYTES)

    async def fetch_policy_catalog(
        self, filename: str = "policies.json"
    ) -> PolicyCatalog:
        url = urljoin(self._base_url(), filename)
        doc = await self._fetch_signed(url, MAX_DOCUMENT_BYTES)
        await self._verify(doc)
        try:
            return PolicyCatalog.model_validate_json(doc.payload)
        except ValidationError as exc:
            raise UpdateVerificationError(
                f"policy catalogue at {url} verified but does not parse: {exc}"
            ) from exc

    async def fetch_list_mirror(
        self, path: str, sha256: str, max_bytes: int = MAX_MIRROR_BYTES
    ) -> bytes:
        if not MIRROR_PATH_RE.fullmatch(path) or not path.endswith(f"/{sha256}.txt"):
            raise UpdateVerificationError(f"refusing mirror path {path!r}")
        url = urljoin(self._base_url(), path)
        payload = await self._get_bytes(url, max_bytes)
        actual = hashlib.sha256(payload).hexdigest()
        if actual != sha256:
            raise UpdateVerificationError(
                f"mirrored list {url} hashes to {actual[:16]}..., the signed "
                f"catalogue says {sha256[:16]}... - refusing it"
            )
        return payload

    async def download_client_app(
        self, app: ClientApp, destination: Path, max_bytes: int
    ) -> Path:
        if not CLIENT_APP_PATH_RE.fullmatch(app.path):
            raise UpdateVerificationError(f"refusing client app path {app.path!r}")
        if app.size > max_bytes:
            raise UpdateVerificationError(
                f"client app {app.path} is {app.size} bytes, over the "
                f"{max_bytes} byte limit"
            )
        from .disk_space import ensure_free_space

        await ensure_free_space(
            destination.parent, app.size, label=f"client app {app.filename}"
        )
        url = urljoin(self._base_url(), app.path)
        part = Path(str(destination) + ".part")
        try:
            digest, size = await self._stream_to_file(url, app.size, part)
            if digest != app.sha256:
                raise UpdateVerificationError(
                    f"client app {url} hashes to {digest[:16]}..., the signed "
                    f"manifest says {app.sha256[:16]}... - refusing it"
                )
            if size != app.size:
                raise UpdateVerificationError(
                    f"client app size mismatch for {url}: manifest says "
                    f"{app.size}, got {size}"
                )
            await asyncio.to_thread(part.replace, destination)
            await asyncio.to_thread(_fsync_dir, destination.parent)
        finally:
            part.unlink(missing_ok=True)
        return destination

    async def fetch_client_app_signature(self, app: ClientApp) -> bytes:
        if not CLIENT_APP_PATH_RE.fullmatch(app.path):
            raise UpdateVerificationError(f"refusing client app path {app.path!r}")
        url = urljoin(self._base_url(), app.path + CLIENT_APP_SIGNATURE_SUFFIX)
        return await self._get_bytes(url, MAX_SIGNATURE_BYTES)

    async def fetch_cve_report(self, version: str) -> CveReport:
        url = urljoin(self._base_url(), f"security/cve-{version}.json")
        doc = await self._fetch_signed(url, MAX_DOCUMENT_BYTES)
        await self._verify(doc)
        try:
            return CveReport.model_validate_json(doc.payload)
        except ValidationError as exc:
            raise UpdateVerificationError(
                f"CVE report from {url} is malformed: {exc}"
            ) from exc

    async def fetch_sbom(self, version: str) -> ReleaseInventory:
        url = urljoin(self._base_url(), f"sbom/sbom-{version}.json")
        doc = await self._fetch_signed(url, MAX_DOCUMENT_BYTES)
        await self._verify(doc)
        try:
            inventory = ReleaseInventory.model_validate_json(doc.payload)
        except ValidationError as exc:
            raise UpdateVerificationError(
                f"component inventory from {url} is malformed: {exc}"
            ) from exc
        if inventory.version != version:
            raise UpdateVerificationError(
                f"component inventory from {url} describes {inventory.version}, "
                f"not {version}"
            )
        return inventory

    async def download_bundle(self, release: Release, destination: Path) -> Path:
        declared = release.artifact.size
        if declared > MAX_BUNDLE_BYTES:
            raise UpdateVerificationError(
                f"bundle {release.artifact.path} is {declared} bytes, over the "
                f"{MAX_BUNDLE_BYTES} byte limit"
            )
        from .disk_space import ensure_free_space

        await ensure_free_space(
            destination.parent, declared, label=f"update bundle {release.version}"
        )

        url = urljoin(self._base_url(), release.artifact.path)
        signature = await self._get_bytes(url + SIG_SUFFIX, MAX_SIGNATURE_BYTES)

        destination.parent.mkdir(parents=True, exist_ok=True)
        part = Path(str(destination) + ".part")
        sig_final = Path(str(destination) + SIG_SUFFIX)
        sig_part = Path(str(sig_final) + ".part")

        try:
            digest, size = await self._stream_to_file(url, declared, part)
            await asyncio.to_thread(sig_part.write_bytes, signature)

            await self._verify_bundle_file(part, sig_part, url)
            if digest != release.artifact.sha256:
                raise UpdateVerificationError(
                    f"bundle digest mismatch for {url}: manifest says "
                    f"{release.artifact.sha256}, got {digest}"
                )
            if size != release.artifact.size:
                raise UpdateVerificationError(
                    f"bundle size mismatch for {url}: manifest says "
                    f"{release.artifact.size}, got {size}"
                )

            await asyncio.to_thread(part.replace, destination)
            await asyncio.to_thread(sig_part.replace, sig_final)
            await asyncio.to_thread(_fsync_dir, destination.parent)
            if sig_final.parent != destination.parent:
                await asyncio.to_thread(_fsync_dir, sig_final.parent)
        finally:
            part.unlink(missing_ok=True)
            sig_part.unlink(missing_ok=True)

        return destination

    def _base_url(self) -> str:
        parsed = urlparse(self._manifest_url)
        directory = parsed.path.rsplit("/", 1)[0] + "/"
        return f"{parsed.scheme}://{parsed.netloc}{directory}"
