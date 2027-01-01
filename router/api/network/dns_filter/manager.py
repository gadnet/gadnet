#!/usr/bin/env python3

import asyncio
import hashlib
import ipaddress
import re
import socket
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

import aiohttp

from ...core.config import _get_system_value
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import NetworkError, ValidationError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ._storage import save_model, scan_and_load
from .models import (
    CustomDomain,
    CustomDomainCreate,
    CustomDomainList,
    CustomDomainListCreate,
    CustomDomainListUpdate,
    CustomListAction,
    CustomListAssignment,
    CustomListAssignmentCreate,
    CustomListAssignmentScope,
    DeviceDNSOverride,
    DeviceDNSOverrideUpdate,
    DNSFilterSettings,
    DNSFilterSettingsUpdate,
    DNSFilterStatistics,
    DNSListSource,
    DNSListSourceCreate,
    DNSListSourceUpdate,
    DomainLookupResult,
    ListFormat,
    ListType,
    OverrideMode,
    SourceStatus,
    ZoneDNSAssignment,
    ZoneDNSAssignmentUpdate,
)
from .parsers import ParseResult, normalize_domain, parse_list_detailed
from .rpz_generator import rpz_generator
from .unbound_config_generator import scoped_list_name, unbound_config_generator

if TYPE_CHECKING:
    from .unbound_config_generator import ScopedDomainList


def _scoped_tag(prefix: str, target: str) -> str:
    if not target.endswith("_a") and re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_]{0,23}", target
    ):
        return f"{prefix}_{target}"
    head = re.sub(r"[^A-Za-z0-9_]", "_", target[:8])
    digest = hashlib.sha256(target.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}__{head}_{digest}"


_UNSET = object()


_BACKGROUND: set[asyncio.Task] = set()


def _browser_policy_dirty(reason: str) -> None:
    from ...browser.events import notify_browser_policy_dirty

    notify_browser_policy_dirty(reason=reason)


def _configure_c2_detector(settings: object) -> None:
    try:
        from ...core.config import get_config
        from .c2_beacon_detector import DEFAULT_EXCLUDE_DOMAINS, c2_beacon_detector

        operator_flag = bool(
            getattr(get_config().monitoring, "ZT_C2_BEACON_ENABLED", False)
        )
        c2_beacon_detector.configure(
            enabled=bool(getattr(settings, "c2_enabled", False)) or operator_flag,
            window_seconds=getattr(settings, "c2_window_seconds", 300),
            threshold=getattr(settings, "c2_subdomain_threshold", 200),
            interval_enabled=getattr(settings, "c2_interval_enabled", True),
            interval_min_samples=getattr(settings, "c2_interval_min_samples", 8),
            interval_cv_threshold=getattr(settings, "c2_interval_cv_threshold", 0.15),
            interval_min_seconds=getattr(settings, "c2_interval_min_seconds", 2.0),
            interval_max_seconds=getattr(settings, "c2_interval_max_seconds", 3600.0),
            interval_history_samples=getattr(
                settings, "c2_interval_history_samples", None
            ),
            interval_history_max_age_seconds=getattr(
                settings, "c2_interval_history_max_age_seconds", None
            ),
            realert_seconds=float(
                _get_system_value("C2_BEACON_REALERT_SECONDS", 86400, int)
            ),
            exclude_domains=str(
                _get_system_value("C2_BEACON_EXCLUDE_DOMAINS", DEFAULT_EXCLUDE_DOMAINS)
            ),
        )
    except Exception as e:
        get_module_logger(__name__).debug(f"c2_beacon_detector configure skipped: {e}")


@dataclass
class SourceRefreshOutcome:

    success: bool
    message: str
    changed: bool = False
    error_code: str | None = None


def _same_source_rules(
    before_blocked: Any, before_allowed: Any, blocked: list[str], allowed: list[str]
) -> bool:
    return all(
        isinstance(old, list)
        and all(isinstance(value, str) for value in old)
        and set(old) == set(new)
        for old, new in ((before_blocked, blocked), (before_allowed, allowed))
    )


class _TransientFetchError(NetworkError):
    pass


_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _push_service_whitelist_domains() -> set[str]:
    from ...core.config import get_config

    network = get_config().network
    if not network.PUSH_EGRESS_ALLOWLIST_ENABLED:
        return set()
    out: set[str] = set()
    for host in network.push_service_domains_list:
        normalized = normalize_domain(host)
        if normalized:
            out.add(normalized)
    return out


def _pki_revocation_whitelist_domains() -> set[str]:
    from ...core.config import get_config

    network = get_config().network
    if not network.PKI_REVOCATION_ALLOWLIST_ENABLED:
        return set()
    out: set[str] = set()
    for host in network.pki_revocation_domains_list:
        normalized = normalize_domain(host)
        if normalized:
            out.add(normalized)
    return out


class _SafeResolver(aiohttp.DefaultResolver):  # type: ignore[valid-type, misc]

    async def resolve(self, host: str, port: int = 0, family: int = 0) -> list[dict]:
        results = await super().resolve(host, port, family)
        if host.lower() in DNSFilterManager.trusted_source_hosts():
            return results
        for res in results:
            ip_str = res.get("host")
            if not ip_str:
                continue
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if any(ip in network for network in DNSFilterManager._PRIVATE_NETWORKS):
                raise ValidationError(
                    f"SSRF protection: {host} resolves to private IP {ip}"
                )
        return results


def _feed_key_url(url: str, secret: str) -> str:
    parts = urlsplit(url)
    query = [
        (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != "key"
    ]
    query.append(("key", secret))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
    )


@asynccontextmanager
async def _feed_response(
    factory: Callable[[], Any], *, authenticated: bool
) -> AsyncIterator[Any]:
    try:
        async with factory() as response:
            yield response
    except (NetworkError, ValidationError, _TransientFetchError):
        raise
    except Exception:
        if authenticated:
            raise NetworkError("Authenticated DNS source request failed") from None
        raise


class DNSFilterManager:

    PREFIX_SOURCE = DatabaseKeys.DNS_LIST_SOURCE_PREFIX.rstrip(":")
    PREFIX_DOMAINS = DatabaseKeys.DNS_SOURCE_DOMAINS_PREFIX.rstrip(":")
    PREFIX_CUSTOM = DatabaseKeys.DNS_CUSTOM_DOMAIN_PREFIX.rstrip(":")
    PREFIX_ZONE = DatabaseKeys.DNS_ZONE_ASSIGNMENT_PREFIX.rstrip(":")
    PREFIX_DEVICE = DatabaseKeys.DNS_DEVICE_OVERRIDE_PREFIX.rstrip(":")
    PREFIX_SETTINGS = DatabaseKeys.DNS_SETTINGS_KEY

    SOURCE_MAX_SHRINK_PERCENT = _get_system_value(
        "DNS_FILTER_SOURCE_MAX_SHRINK_PERCENT", 50, int
    )
    SOURCE_SHRINK_MIN_BASELINE = _get_system_value(
        "DNS_FILTER_SOURCE_SHRINK_MIN_BASELINE", 1000, int
    )
    FETCH_RETRIES = _get_system_value("DNS_FILTER_FETCH_RETRIES", 2, int)
    FETCH_RETRY_BACKOFF_SEC = _get_system_value(
        "DNS_FILTER_FETCH_RETRY_BACKOFF_SEC", 5, int
    )

    MAX_CUSTOM_DOMAINS_PER_ZONE = _get_system_value(
        "DNS_MAX_CUSTOM_DOMAINS_PER_ZONE", 50000, int
    )

    RPZ_ENABLED = _get_system_value("RPZ_ENABLED", "true", str).lower() == "true"

    HTTP_TIMEOUT = 60
    HTTP_SOCK_READ = 30
    HTTP_MAX_SIZE = 50 * 1024 * 1024

    KNOWN_CHECKSUMS: dict[str, str] = {}

    TRUSTED_SOURCES = frozenset(
        {
            "https://hole.cert.pl/domains/domains.txt",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "https://adaway.org/hosts.txt",
            "https://pgl.yoyo.org/adservers/serverlist.php",
            "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-pihole-filters/hostfile.txt",
            "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt",
            "https://raw.githubusercontent.com/xRuffKez/NRD/main/lists/14-day_phishing/domains-only.txt",
            "https://openphish.com/feed.txt",
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        }
    )

    def __init__(self):
        self._initialized = False
        self._http_session: aiohttp.ClientSession | None = None
        self._settings: DNSFilterSettings | None = None
        self._apply_lock = asyncio.Lock()
        self._refresh_locks: dict[str, asyncio.Lock] = {}
        self._last_rpz_apply_hash: str | None = None
        if not self.RPZ_ENABLED:
            get_module_logger(__name__).warning(
                "RPZ blocking disabled via env (RPZ_ENABLED=false) — DNS "
                "category/list/conditional blocking is a no-op. Re-enable "
                "RPZ_ENABLED=true unless explicitly auditing baseline."
            )

    @staticmethod
    def _log_task_exception(task: asyncio.Task) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc:
            get_module_logger(__name__).error(f"Background task failed: {exc}")

    async def initialize(self) -> bool:
        if self._initialized:
            return True

        try:
            get_module_logger(__name__).info("Initializing DNS Filter Manager...")

            await rpz_generator.initialize()

            await unbound_config_generator.initialize()

            self._settings = await self._load_settings()

            self._http_session = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(resolver=_SafeResolver()),
                timeout=aiohttp.ClientTimeout(
                    total=self.HTTP_TIMEOUT,
                    sock_read=self.HTTP_SOCK_READ,
                ),
                headers={"User-Agent": "GADNET-DNS-Filter/1.0"},
            )

            _configure_c2_detector(self._settings)

            self._initialized = True
            get_module_logger(__name__).info(
                "DNS Filter Manager initialized successfully"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize DNS Filter Manager: {e}"
            )
            return False

    async def shutdown(self) -> None:
        if self._http_session and not self._http_session.closed:
            await self._http_session.close()
            self._http_session = None

    async def _load_settings(self) -> DNSFilterSettings:
        data = await db.get(DatabaseKeys.dns_settings_key())
        if data:
            try:
                return DNSFilterSettings(**data)
            except Exception as e:
                get_module_logger(__name__).error(
                    f"DNS filter settings in Redis do not validate, using "
                    f"defaults without overwriting them: {e}"
                )
                return DNSFilterSettings()

        settings = DNSFilterSettings()
        await db.set(DatabaseKeys.dns_settings_key(), settings.model_dump(mode="json"))
        return settings

    async def get_settings(
        self, *, for_policy_apply: bool = False
    ) -> DNSFilterSettings:
        if for_policy_apply:
            data = await db.get(DatabaseKeys.dns_settings_key())
            if data is None:
                return DNSFilterSettings()
            try:
                return DNSFilterSettings.model_validate(data)
            except ValueError as exc:
                raise RuntimeError("Stored DNS filter settings are invalid") from exc
        if not self._settings:
            self._settings = await self._load_settings()
        return self._settings

    def _compute_checksum(self, content: str) -> str:
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    async def _verify_checksum(
        self, source_url: str, content: str, expected_checksum: str | None = None
    ) -> tuple[bool, str]:
        computed = self._compute_checksum(content)

        if expected_checksum:
            if computed.lower() == expected_checksum.lower():
                get_module_logger(__name__).info(f"Checksum verified for {source_url}")
                return (True, computed)
            get_module_logger(__name__).error(
                f"Checksum mismatch for {source_url}: "
                f"expected {expected_checksum[:16]}..., got {computed[:16]}..."
            )
            return (False, computed)

        if source_url in self.KNOWN_CHECKSUMS:
            known = self.KNOWN_CHECKSUMS[source_url]
            if computed.lower() == known.lower():
                get_module_logger(__name__).info(
                    f"Checksum verified against known hash for {source_url}"
                )
                return (True, computed)
            get_module_logger(__name__).warning(
                f"Checksum differs from known hash for {source_url}: "
                f"known {known[:16]}..., got {computed[:16]}..."
            )
            return (True, computed)

        checksum_url = f"{source_url}.sha256"
        try:
            async with self._http_session.get(
                checksum_url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=10, sock_read=10),
            ) as response:
                if response.status == 200:
                    checksum_content = await response.text()
                    remote_checksum = checksum_content.strip().split()[0]

                    if computed.lower() == remote_checksum.lower():
                        get_module_logger(__name__).info(
                            f"Checksum verified from {checksum_url}"
                        )
                        return (True, computed)
                    get_module_logger(__name__).error(
                        f"Checksum mismatch: {checksum_url} says {remote_checksum[:16]}..., "
                        f"computed {computed[:16]}..."
                    )
                    return (False, computed)
                get_module_logger(__name__).debug(
                    f"No checksum file at {checksum_url} (status {response.status})"
                )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Could not fetch checksum from {checksum_url}: {e}"
            )

        get_module_logger(__name__).debug(
            f"No checksum verification for {source_url}, computed: {computed[:16]}..."
        )
        return (True, computed)

    async def set_known_checksum(self, url: str, checksum: str) -> None:
        self.KNOWN_CHECKSUMS[url] = checksum.lower()
        get_module_logger(__name__).info(
            f"Set known checksum for {url}: {checksum[:16]}..."
        )

    _PRIVATE_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("192.0.0.0/24"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    ]

    @staticmethod
    def trusted_source_hosts() -> set[str]:
        raw = _get_system_value("DNS_FILTER_TRUSTED_SOURCE_HOSTS", "", str) or ""
        return {h.strip().lower() for h in raw.split(",") if h.strip()}

    async def _validate_url_not_private(self, url: str) -> None:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            raise ValidationError(f"Invalid URL: no hostname in {url}")

        if hostname.lower() in self.trusted_source_hosts():
            get_module_logger(__name__).info(
                f"Source host {hostname} is operator-trusted "
                "(DNS_FILTER_TRUSTED_SOURCE_HOSTS); private-address guard skipped"
            )
            return

        try:
            results = await asyncio.get_event_loop().run_in_executor(
                None, lambda: socket.getaddrinfo(hostname, None, socket.AF_UNSPEC)
            )
        except socket.gaierror:
            raise ValidationError(f"Cannot resolve hostname: {hostname}")

        for family, _, _, _, sockaddr in results:
            ip_str = sockaddr[0]
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                continue

            for network in self._PRIVATE_NETWORKS:
                if ip in network:
                    raise ValidationError(
                        f"URL resolves to private/reserved IP ({ip}). "
                        f"External blocklist sources must resolve to public IPs."
                    )

    async def _read_response_bounded(
        self, response: aiohttp.ClientResponse, max_size: int
    ) -> str:
        chunks: list[bytes] = []
        total = 0

        async for chunk in response.content.iter_chunked(65536):
            total += len(chunk)
            if total > max_size:
                raise ValidationError(
                    f"Response body exceeds maximum size ({max_size} bytes)"
                )
            chunks.append(chunk)

        return b"".join(chunks).decode("utf-8", errors="replace")

    async def _resolve_source_secret(self, source: DNSListSource) -> str | None:
        if source.auth_scheme == "none":
            return None
        if not source.api_key_secret_ref:
            raise ValidationError(
                "Authenticated DNS source requires a secret reference"
            )
        try:
            from ...infrastructure.security.secrets_manager import secrets_manager

            secret = await secrets_manager.get_secret(source.api_key_secret_ref)
            if not secret:
                raise ValueError("Missing credential")
            return secret
        except Exception:
            raise ValidationError("DNS source secret unavailable") from None

    async def _fetch_plain_feed(
        self, source: DNSListSource, conditional: bool = False
    ) -> tuple[str | None, dict[str, str | None]]:
        headers: dict[str, str] = {}
        if conditional:
            if source.etag:
                headers["If-None-Match"] = source.etag
            if source.last_modified:
                headers["If-Modified-Since"] = source.last_modified
        url = source.url
        secret = await self._resolve_source_secret(source)
        if source.auth_scheme != "none" and not secret:
            raise ValidationError("DNS source secret unavailable")
        if secret and source.auth_scheme == "header":
            headers["Authorization"] = f"Bearer {secret}"
        elif secret and source.auth_scheme == "query":
            url = _feed_key_url(url, secret)

        async with _feed_response(
            lambda: self._http_session.get(
                url, allow_redirects=False, headers=headers or None
            ),
            authenticated=secret is not None,
        ) as response:
            reason = "authenticated source" if secret else response.reason
            if response.status in (301, 302, 303, 307, 308):
                redirect_loc = (
                    "[redacted]"
                    if secret
                    else response.headers.get("Location", "unknown")
                )
                raise NetworkError(
                    f"SSRF protection: redirects disabled for source "
                    f"fetch (HTTP {response.status} → {redirect_loc}); "
                    f"whitelist target explicitly if intended"
                )
            if response.status == 304 and conditional:
                return (None, {})
            if response.status == 429 or response.status >= 500:
                raise _TransientFetchError(f"HTTP {response.status}: {reason}")
            if response.status != 200:
                raise NetworkError(f"HTTP {response.status}: {reason}")

            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > self.HTTP_MAX_SIZE:
                raise ValidationError(f"List too large: {content_length} bytes")

            body = await self._read_response_bounded(response, self.HTTP_MAX_SIZE)
            etag = response.headers.get("ETag")
            last_modified = response.headers.get("Last-Modified")
            return (
                body,
                {
                    "etag": etag if etag and len(etag) <= 256 else None,
                    "last_modified": (
                        last_modified
                        if last_modified and len(last_modified) <= 64
                        else None
                    ),
                },
            )

    async def _fetch_catalog_mirror(
        self, source: DNSListSource, force: bool, have_copy: bool
    ) -> tuple[DNSListSource, str | None]:
        from api.updates import policy_catalog

        await policy_catalog.freshen_for_scheduled_refresh(
            max_age_minutes=source.refresh_interval_minutes
        )
        source = await self.get_source(source.source_id) or source
        if not source.mirror_path or not source.expected_sha256:
            raise ValidationError(
                f"{source.name} is a GADNET list without a published snapshot; "
                f"refresh the catalogue"
            )
        if not force and have_copy and source.content_sha256 == source.expected_sha256:
            return source, None
        body = await policy_catalog.download_mirror(
            source.mirror_path, source.expected_sha256
        )
        return source, body.decode("utf-8")

    async def _fetch_with_retry(
        self, source: DNSListSource, conditional: bool
    ) -> tuple[str | None, dict[str, str | None]]:
        attempts = 1 + max(0, self.FETCH_RETRIES)
        delay = max(0, self.FETCH_RETRY_BACKOFF_SEC)
        for attempt in range(1, attempts + 1):
            try:
                return await self._fetch_plain_feed(source, conditional)
            except (
                TimeoutError,
                _TransientFetchError,
                aiohttp.ClientConnectionError,
                aiohttp.ClientPayloadError,
            ) as e:
                reason = str(e) or type(e).__name__
                if attempt == attempts:
                    raise NetworkError(f"{reason} (after {attempts} attempts)") from e
                get_module_logger(__name__).info(
                    f"Fetch of {source.name} failed ({reason}); "
                    f"retry {attempt}/{attempts - 1} in {delay}s"
                )
                await asyncio.sleep(delay)
                delay *= 2
        raise NetworkError("unreachable")  # pragma: no cover

    async def _fetch_gsb_api_v4(self, source: DNSListSource) -> str:
        secret = await self._resolve_source_secret(source)
        if not secret:
            raise NetworkError(
                "GSB v4 source has no api_key_secret_ref configured. "
                "Set the secret via the secrets manager and reference it."
            )
        url = _feed_key_url(source.url, secret)
        body = {
            "client": {"clientId": "gadnet", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": self._parse_gsb_seed(source.description),
            },
        }
        async with _feed_response(
            lambda: self._http_session.post(url, json=body, allow_redirects=False),
            authenticated=True,
        ) as response:
            if response.status == 429:
                try:
                    await audit_logger.log_security_event(
                        event_type="dns_phishing_source_quota_exhausted",
                        username="system",
                        details={
                            "source_id": source.source_id,
                            "source_name": source.name,
                        },
                        severity="medium",
                    )
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                raise NetworkError(
                    "GSB v4 quota exhausted (HTTP 429). "
                    "Slow down refresh interval or upgrade tier."
                )
            if response.status != 200:
                raise NetworkError(f"GSB v4 HTTP {response.status}")

            payload = await response.json()
            matches = payload.get("matches", []) or []
            from urllib.parse import urlparse

            hosts: list[str] = []
            for m in matches:
                threat = m.get("threat", {})
                u = threat.get("url", "")
                try:
                    host = urlparse(u).hostname
                    if host:
                        hosts.append(host)
                except Exception:
                    continue
            return "\n".join(hosts) + "\n" if hosts else ""

    @staticmethod
    def _parse_gsb_seed(description: str | None) -> list[dict[str, str]]:
        if not description:
            return []
        try:
            import json

            seed = json.loads(description)
            if isinstance(seed, list):
                return [
                    {"url": item["url"]}
                    for item in seed
                    if isinstance(item, dict) and item.get("url")
                ]
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        return []

    async def update_settings(
        self, updates: DNSFilterSettingsUpdate
    ) -> DNSFilterSettings:
        settings = await self.get_settings()
        update_data = updates.model_dump(exclude_unset=True)

        for key in update_data:
            setattr(settings, key, getattr(updates, key))

        await db.set(DatabaseKeys.dns_settings_key(), settings.model_dump(mode="json"))
        self._settings = settings

        if any(
            k in update_data
            for k in (
                "c2_enabled",
                "c2_window_seconds",
                "c2_subdomain_threshold",
                "c2_interval_enabled",
                "c2_interval_min_samples",
                "c2_interval_cv_threshold",
                "c2_interval_min_seconds",
                "c2_interval_max_seconds",
                "c2_interval_history_samples",
                "c2_interval_history_max_age_seconds",
            )
        ):
            _configure_c2_detector(settings)

        if "content_blocking" in update_data:
            _browser_policy_dirty("content_blocking_settings")
            try:
                from ...browser.filter_lists import refresh_filter_lists

                task = asyncio.get_running_loop().create_task(refresh_filter_lists())
                _BACKGROUND.add(task)
                task.add_done_callback(_BACKGROUND.discard)
                task.add_done_callback(self._log_task_exception)
            except RuntimeError:
                pass

        get_module_logger(__name__).info(
            f"DNS filter settings updated: {list(update_data.keys())}"
        )
        return settings

    async def create_source(self, request: DNSListSourceCreate) -> DNSListSource:
        await self._validate_url_not_private(request.url)

        source = DNSListSource(
            name=request.name,
            url=request.url,
            description=request.description,
            format=request.format,
            list_type=request.list_type,
            category=request.category,
            refresh_interval_minutes=request.refresh_interval_minutes,
            enabled=request.enabled,
            expected_sha256=getattr(request, "expected_sha256", None),
            catalog_id=getattr(request, "catalog_id", None),
            origin=request.origin,
            mirror_path=request.mirror_path,
            catalog_sequence=request.catalog_sequence,
            auth_scheme=request.auth_scheme,
            api_key_secret_ref=request.api_key_secret_ref,
        )

        key = DatabaseKeys.dns_list_source_key(source.source_id)
        await db.set(key, source.model_dump(mode="json"))

        get_module_logger(__name__).info(
            f"Created DNS list source: {source.name} ({source.source_id})"
        )

        await self._auto_assign_source_to_zones(source.source_id)

        if source.enabled:
            task = asyncio.create_task(self.refresh_source_and_apply(source.source_id))
            task.add_done_callback(self._log_task_exception)
            _BACKGROUND_TASKS.add(task)
            task.add_done_callback(_BACKGROUND_TASKS.discard)

        return source

    async def refresh_source_and_apply(
        self, source_id: str, force: bool = False
    ) -> SourceRefreshOutcome:
        outcome = await self.refresh_source_detailed(source_id, force=force)
        if outcome.success and outcome.changed:
            _browser_policy_dirty("dns_source_changed")
            applied = await self.apply_all_zones()
            if not applied:
                outcome.message = (
                    f"{outcome.message} (resolver re-apply failed, will retry)"
                )
        return outcome

    async def get_source(
        self, source_id: str, *, primary_only: bool = False
    ) -> DNSListSource | None:
        key = DatabaseKeys.dns_list_source_key(source_id)
        if primary_only:
            (data,) = await db.mget_primary([key])
            if data is None:
                return None
            source = DNSListSource.model_validate(data)
            if source.source_id != source_id:
                raise ValueError(
                    "The stored DNS source does not match the requested ID"
                )
            return source
        data = await db.get(key)
        return DNSListSource(**data) if data else None

    async def list_sources(
        self, *, require_complete: bool = False, primary_only: bool = False
    ) -> list[DNSListSource]:
        sources = await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_LIST_SOURCES,
            DNSListSource,
            log_label="source entry",
            require_complete=require_complete,
            primary_only=primary_only,
        )

        return sorted(sources, key=lambda s: s.name)

    async def update_source(
        self, source_id: str, updates: DNSListSourceUpdate
    ) -> DNSListSource | None:
        source = await self.get_source(source_id)
        if not source:
            return None

        update_data = updates.model_dump(exclude_unset=True)

        new_url = update_data.get("url")
        if new_url:
            await self._validate_url_not_private(new_url)

        content_fields = ("url", "format", "list_type")
        content_changed = any(
            k in update_data and update_data[k] != getattr(source, k)
            for k in content_fields
        )

        for key, value in update_data.items():
            setattr(source, key, value)

        if content_changed:
            source.etag = None
            source.last_modified = None
            source.content_sha256 = None
            source.domain_count = 0
            source.allow_count = 0

        source.updated_at = datetime.now(UTC)

        key = DatabaseKeys.dns_list_source_key(source_id)
        await db.set(key, source.model_dump(mode="json"))

        get_module_logger(__name__).info(f"Updated DNS list source: {source.name}")

        if content_changed and source.enabled:
            task = asyncio.create_task(self.refresh_source_and_apply(source_id))
            task.add_done_callback(self._log_task_exception)
            _BACKGROUND_TASKS.add(task)
            task.add_done_callback(_BACKGROUND_TASKS.discard)
        return source

    async def delete_source(self, source_id: str) -> bool:
        source = await self.get_source(source_id)
        if not source:
            return False

        await db.delete(DatabaseKeys.dns_list_source_key(source_id))

        await db.delete(DatabaseKeys.dns_source_domains_key(source_id))
        await db.delete(DatabaseKeys.dns_source_allow_key(source_id))
        self._refresh_locks.pop(source_id, None)

        for assignment in await self.list_assignments():
            if assignment.source_id == source_id:
                await self.delete_assignment(assignment.assignment_id)

        get_module_logger(__name__).info(f"Deleted DNS list source: {source.name}")
        return True

    async def refresh_source(
        self, source_id: str, force: bool = False
    ) -> tuple[bool, str]:
        outcome = await self.refresh_source_detailed(source_id, force=force)
        return (outcome.success, outcome.message)

    async def refresh_source_detailed(
        self, source_id: str, force: bool = False
    ) -> SourceRefreshOutcome:
        lock = self._refresh_locks.setdefault(source_id, asyncio.Lock())
        if lock.locked():
            return SourceRefreshOutcome(
                False,
                "A refresh of this source is already running",
                error_code="busy",
            )
        async with lock:
            return await self._refresh_source_locked(source_id, force)

    async def _refresh_source_locked(
        self, source_id: str, force: bool
    ) -> SourceRefreshOutcome:
        source = await self.get_source(source_id)
        if not source:
            return SourceRefreshOutcome(
                False, "Source not found", error_code="not_found"
            )

        if not source.enabled:
            return SourceRefreshOutcome(
                False, "Source is disabled", error_code="disabled"
            )

        get_module_logger(__name__).info(f"Refreshing DNS list source: {source.name}")

        source.status = SourceStatus.REFRESHING
        source.last_attempt = datetime.now(UTC)
        await self._save_source(source)

        error_code = "fetch"
        try:
            source, content, validators = await self._fetch_source_content(
                source, force
            )
            if content is None:
                return await self._finish_unchanged_source_refresh(source)

            error_code = "checksum"
            computed_checksum = await self._verify_source_content(source, content)

            settings = await self.get_settings()
            parsed = await asyncio.to_thread(
                parse_list_detailed, content, source.format, settings.max_list_size
            )
            del content

            if source.list_type == ListType.WHITELIST:
                blocked: list[str] = []
                allowed = sorted(set(parsed.listed) | set(parsed.exceptions))
            else:
                blocked = parsed.listed
                allowed = parsed.exceptions
            total = len(blocked) + len(allowed)

            if total == 0:
                error_code = "empty"
                raise ValidationError(
                    f"0 of {parsed.lines} rule lines could be read as "
                    f"'{source.format.value}' - is this the right format for "
                    f"this list? The last good copy is kept."
                )

            previous = source.domain_count + source.allow_count
            pct = self.SOURCE_MAX_SHRINK_PERCENT
            if (
                not force
                and pct > 0
                and previous >= self.SOURCE_SHRINK_MIN_BASELINE
                and total * 100 < previous * (100 - pct)
            ):
                error_code = "shrink"
                raise ValidationError(
                    f"The list shrank from {previous} to {total} entries "
                    f"(more than {pct}%). The last good copy is kept; refresh "
                    f"with 'accept new size' if the change is expected."
                )

            error_code = "storage"
            changed = await self._store_source_rules(source_id, blocked, allowed)
            return await self._finish_source_refresh(
                source,
                blocked,
                allowed,
                parsed,
                validators,
                computed_checksum,
                changed=changed,
                force=force,
                max_list_size=settings.max_list_size,
            )

        except asyncio.CancelledError:
            await self._mark_source_refresh_interrupted(source)
            raise

        except Exception as exc:
            return await self._report_source_refresh_failure(source, error_code, exc)

    async def _finish_unchanged_source_refresh(
        self, source: DNSListSource
    ) -> SourceRefreshOutcome:
        source.status = SourceStatus.ACTIVE
        source.last_refresh = datetime.now(UTC)
        source.last_error = None
        source.last_error_code = None
        source.updated_at = datetime.now(UTC)
        await self._save_source(source)
        return SourceRefreshOutcome(True, f"Unchanged: {source.domain_count} domains")

    async def _verify_source_content(self, source: DNSListSource, content: str) -> str:
        verified, checksum = await self._verify_checksum(
            source.url, content, source.expected_sha256
        )
        if not verified:
            raise ValidationError(
                f"Checksum verification failed for {source.name}. "
                "Content may have been tampered with."
            )
        return checksum

    @staticmethod
    async def _store_source_rules(
        source_id: str, blocked: list[str], allowed: list[str]
    ) -> bool:
        domains_key = DatabaseKeys.dns_source_domains_key(source_id)
        saved = await db.get(domains_key)
        before_blocked, before_allowed = (
            (saved.get("blocked"), saved.get("allowed"))
            if isinstance(saved, dict)
            else (saved, await db.get(DatabaseKeys.dns_source_allow_key(source_id)))
        )
        changed = not await asyncio.to_thread(
            _same_source_rules, before_blocked, before_allowed, blocked, allowed
        )
        if changed:
            if not await db.set(domains_key, {"blocked": blocked, "allowed": allowed}):
                raise RuntimeError("DNS source rules could not be saved")
        return changed

    async def _mark_source_refresh_interrupted(self, source: DNSListSource) -> None:
        source.status = SourceStatus.ERROR
        source.last_error = "Refresh interrupted"
        source.last_error_code = "interrupted"
        source.updated_at = datetime.now(UTC)
        await self._save_source(source)

    async def _fetch_source_content(
        self, source: DNSListSource, force: bool
    ) -> tuple[DNSListSource, str | None, dict[str, str | None]]:
        if not self._http_session or self._http_session.closed:
            raise NetworkError("HTTP session not initialized. Call initialize() first.")

        validators: dict[str, str | None] = {}
        content: str | None
        if source.origin == "gadnet":
            source, content = await self._fetch_catalog_mirror(
                source,
                force,
                await db.exists(DatabaseKeys.dns_source_domains_key(source.source_id)),
            )
        else:
            await self._validate_url_not_private(source.url)

            conditional = (
                not force
                and bool(source.etag or source.last_modified)
                and await db.exists(
                    DatabaseKeys.dns_source_domains_key(source.source_id)
                )
            )

            if source.format == ListFormat.GSB_API_V4:
                content = await self._fetch_gsb_api_v4(source)
            else:
                content, validators = await self._fetch_with_retry(source, conditional)
        return source, content, validators

    async def _finish_source_refresh(
        self,
        source: DNSListSource,
        blocked: list[str],
        allowed: list[str],
        parsed: ParseResult,
        validators: dict[str, str | None],
        computed_checksum: str,
        *,
        changed: bool,
        force: bool,
        max_list_size: int,
    ) -> SourceRefreshOutcome:
        source.status = SourceStatus.ACTIVE
        source.last_refresh = datetime.now(UTC)
        source.last_error = None
        source.last_error_code = None
        source.domain_count = len(blocked)
        source.allow_count = len(allowed)
        source.parsed_lines = parsed.lines
        source.rejected_lines = parsed.rejected
        source.truncated = parsed.truncated
        source.content_sha256 = computed_checksum
        source.etag = validators.get("etag")
        source.last_modified = validators.get("last_modified")
        source.updated_at = datetime.now(UTC)
        await self._save_source(source)

        message = f"Refreshed: {len(blocked)} domains"
        if allowed:
            message += f", {len(allowed)} allowed"
        if parsed.rejected:
            message += f"; {parsed.rejected} of {parsed.lines} lines not usable"
        if parsed.truncated:
            message += f"; TRUNCATED at the {max_list_size}-entry limit"

        get_module_logger(__name__).info(f"Refreshed {source.name}: {message}")
        await audit_logger.log_security_event(
            event_type="dns_blocklist_refreshed",
            username="system",
            details={
                "source_id": source.source_id,
                "source_name": source.name,
                "source_url": source.url,
                "domain_count": len(blocked),
                "allow_count": len(allowed),
                "rejected_lines": parsed.rejected,
                "truncated": parsed.truncated,
                "forced": force,
                "sha256": computed_checksum,
                "checksum_verified": True,
            },
            severity="low",
        )
        return SourceRefreshOutcome(True, message, changed=changed)

    async def _report_source_refresh_failure(
        self, source: DNSListSource, error_code: str, e: Exception
    ) -> SourceRefreshOutcome:
        error_msg = str(e) or type(e).__name__
        get_module_logger(__name__).error(
            f"Failed to refresh {source.name}: {error_msg}"
        )

        sanitized_error = error_msg
        if len(sanitized_error) > 300:
            sanitized_error = sanitized_error[:300] + "..."

        source.status = SourceStatus.ERROR
        source.last_error = sanitized_error
        source.last_error_code = error_code
        source.updated_at = datetime.now(UTC)
        await self._save_source(source)

        await audit_logger.log_security_event(
            event_type="dns_blocklist_refresh_failed",
            username="system",
            details={
                "source_id": source.source_id,
                "source_name": source.name,
                "source_url": source.url,
                "error": sanitized_error,
                "error_code": error_code,
            },
            severity="medium",
        )

        return SourceRefreshOutcome(False, error_msg, error_code=error_code)

    async def _save_source(self, source: DNSListSource) -> None:
        await db.set(
            DatabaseKeys.dns_list_source_key(source.source_id),
            source.model_dump(mode="json"),
        )

    async def get_source_domains(self, source_id: str) -> list[str]:
        cache_key = DatabaseKeys.dns_source_domains_key(source_id)
        domains = await db.get(cache_key)
        if isinstance(domains, dict):
            domains = domains.get("blocked")
        return domains if isinstance(domains, list) else []

    async def get_source_allow_domains(self, source_id: str) -> list[str]:
        saved = await db.get(DatabaseKeys.dns_source_domains_key(source_id))
        if isinstance(saved, dict):
            allowed = saved.get("allowed")
            return allowed if isinstance(allowed, list) else []
        domains = await db.get(DatabaseKeys.dns_source_allow_key(source_id))
        if isinstance(domains, list):
            return domains
        source = await self.get_source(source_id)
        if source and source.list_type == ListType.WHITELIST:
            return saved if isinstance(saved, list) else []
        return []

    @staticmethod
    async def _read_source_rules(
        source: DNSListSource, *, require_complete: bool = False
    ) -> tuple[list[str], list[str]]:
        domain_key = DatabaseKeys.dns_source_domains_key(source.source_id)
        allow_key = DatabaseKeys.dns_source_allow_key(source.source_id)
        if require_complete:
            saved, allowed = await db.mget_confirmed_records([domain_key, allow_key])
            if (
                saved is None
                and allowed is None
                and (source.domain_count or source.allow_count)
            ):
                raise ValueError("Enabled DNS source contents unavailable")
        else:
            saved = await db.get(domain_key)
            allowed = None
        if isinstance(saved, dict):
            blocked = saved.get("blocked")
            allowed = saved.get("allowed")
            return (
                blocked if isinstance(blocked, list) else [],
                allowed if isinstance(allowed, list) else [],
            )

        domains = saved if isinstance(saved, list) else []
        if not require_complete:
            allowed = await db.get(allow_key)
        if source.list_type == ListType.WHITELIST:
            return [], allowed if isinstance(allowed, list) else domains
        return domains, allowed if isinstance(allowed, list) else []

    async def add_custom_domain(
        self, request: CustomDomainCreate, created_by: str | None = None
    ) -> CustomDomain:
        normalized = normalize_domain(request.domain)
        if not normalized:
            raise ValidationError(f"Invalid domain: {request.domain}")

        domain = CustomDomain(
            domain=normalized,
            list_type=request.list_type,
            zone_id=request.zone_id,
            comment=request.comment,
            created_by=created_by,
            expires_at=request.expires_at,
        )

        key = DatabaseKeys.dns_custom_domain_key(domain.domain_id)
        await db.set(key, domain.model_dump(mode="json"))

        get_module_logger(__name__).info(
            f"Added custom domain: {normalized} ({domain.list_type.value})"
        )
        return domain

    async def add_custom_domains_bulk(
        self,
        domains: list[str],
        list_type: ListType,
        zone_id: str | None = None,
        comment: str | None = None,
        created_by: str | None = None,
    ) -> tuple[int, int, list[str]]:
        existing_domains = await self.list_custom_domains(zone_id=zone_id)
        current_count = len(existing_domains)
        if current_count + len(domains) > self.MAX_CUSTOM_DOMAINS_PER_ZONE:
            zone_label = zone_id or "global"
            raise ValueError(
                f"Zone '{zone_label}' would exceed the maximum of "
                f"{self.MAX_CUSTOM_DOMAINS_PER_ZONE} custom domains "
                f"(current: {current_count}, adding: {len(domains)})"
            )

        success_count = 0
        error_count = 0
        rejected: list[str] = []

        async def _add_one(domain_str: str) -> None:
            request = CustomDomainCreate(
                domain=domain_str,
                list_type=list_type,
                zone_id=zone_id,
                comment=comment,
            )
            await self.add_custom_domain(request, created_by)

        chunk_size = 500
        for i in range(0, len(domains), chunk_size):
            chunk = domains[i : i + chunk_size]
            tasks = [_add_one(d) for d in chunk]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for raw, r in zip(chunk, results):
                if isinstance(r, Exception):
                    error_count += 1
                    rejected.append(str(raw))
                else:
                    success_count += 1

        get_module_logger(__name__).info(
            f"Bulk add: {success_count} added, {error_count} errors"
        )
        return (success_count, error_count, rejected)

    async def get_custom_domain(self, domain_id: str) -> CustomDomain | None:
        key = DatabaseKeys.dns_custom_domain_key(domain_id)
        data = await db.get(key)
        if data:
            return CustomDomain(**data)
        return None

    async def list_custom_domains(
        self,
        list_type: ListType | None = None,
        zone_id: str | None = _UNSET,
        global_only: bool = False,
        *,
        primary_only: bool = False,
    ) -> list[CustomDomain]:
        if primary_only:
            now = datetime.now(UTC)
            return await scan_and_load(
                DatabaseKeys.Patterns.ALL_DNS_CUSTOM_DOMAINS,
                CustomDomain,
                filter_fn=lambda row: (
                    (list_type is None or row.list_type == list_type)
                    and (not global_only or row.zone_id is None)
                    and (zone_id is _UNSET or row.zone_id == zone_id)
                    and (row.expires_at is None or row.expires_at > now)
                ),
                sort_key=lambda row: row.domain,
                log_label="custom domain",
                require_complete=True,
                primary_only=True,
            )
        domains = []
        cursor = 0

        while True:
            new_cursor, keys = await db.scan(
                cursor=cursor,
                match=DatabaseKeys.Patterns.ALL_DNS_CUSTOM_DOMAINS,
                count=1000,
            )

            if keys:
                values = await db.mget(keys)
                for key, data in zip(keys, values):
                    if data:
                        try:
                            domain = CustomDomain(**data)

                            if list_type and domain.list_type != list_type:
                                continue
                            if global_only and domain.zone_id is not None:
                                continue
                            if zone_id is not _UNSET and domain.zone_id != zone_id:
                                continue

                            if domain.expires_at and domain.expires_at < datetime.now(
                                UTC
                            ):
                                await db.delete(key)
                                continue

                            domains.append(domain)
                        except Exception as e:
                            get_module_logger(__name__).warning(
                                f"Skipping corrupted custom domain record: {e}"
                            )

            if new_cursor == 0:
                break
            cursor = new_cursor

        return sorted(domains, key=lambda d: d.domain)

    async def delete_custom_domain(self, domain_id: str) -> bool:
        key = DatabaseKeys.dns_custom_domain_key(domain_id)
        domain = await self.get_custom_domain(domain_id)
        if not domain:
            return False

        await db.delete(key)
        get_module_logger(__name__).info(f"Deleted custom domain: {domain.domain}")
        return True

    async def get_zone_assignment(self, zone_id: str) -> ZoneDNSAssignment | None:
        key = DatabaseKeys.dns_zone_assignment_key(zone_id)
        data = await db.get(key)
        if data:
            return ZoneDNSAssignment(**data)
        return None

    async def get_or_create_zone_assignment(self, zone_id: str) -> ZoneDNSAssignment:
        assignment = await self.get_zone_assignment(zone_id)
        if not assignment:
            assignment = ZoneDNSAssignment(zone_id=zone_id)
            await self._save_zone_assignment(assignment)
        return assignment

    async def _save_zone_assignment(self, assignment: ZoneDNSAssignment) -> None:
        await save_model(
            DatabaseKeys.dns_zone_assignment_key(assignment.zone_id), assignment
        )

    async def update_zone_assignment(
        self, zone_id: str, updates: ZoneDNSAssignmentUpdate
    ) -> ZoneDNSAssignment:
        assignment = await self.get_or_create_zone_assignment(zone_id)
        update_data = updates.model_dump(exclude_unset=True)

        for key, value in update_data.items():
            setattr(assignment, key, value)

        assignment.updated_at = datetime.now(UTC)
        await self._save_zone_assignment(assignment)
        _browser_policy_dirty("dns_zone_assignment_changed")

        get_module_logger(__name__).info(f"Updated DNS assignment for zone '{zone_id}'")
        return assignment

    async def delete_zone_assignment(self, zone_id: str) -> bool:
        key = DatabaseKeys.dns_zone_assignment_key(zone_id)
        await db.delete(key)
        get_module_logger(__name__).info(f"Deleted DNS assignment for zone '{zone_id}'")
        return True

    async def list_zone_assignments(
        self, *, require_complete: bool = False
    ) -> list[ZoneDNSAssignment]:
        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_ZONE_ASSIGNMENTS,
            ZoneDNSAssignment,
            log_label="zone assignment",
            require_complete=require_complete,
        )

    async def _auto_assign_source_to_zones(self, source_id: str) -> None:
        rows = await self.list_zone_assignments()
        zone_ids = await self._all_zone_ids(rows) | {a.zone_id for a in rows}
        assignments = [
            await self.get_or_create_zone_assignment(zone_id)
            for zone_id in sorted(zone_ids)
        ]
        for assignment in assignments:
            if source_id not in assignment.enabled_sources:
                assignment.enabled_sources.append(source_id)
                assignment.updated_at = datetime.now(UTC)
                await self._save_zone_assignment(assignment)

        if assignments:
            get_module_logger(__name__).info(
                f"Auto-assigned source '{source_id}' to {len(assignments)} zones"
            )

    async def get_device_override(self, device_uuid: str) -> DeviceDNSOverride | None:
        key = DatabaseKeys.dns_device_override_key(device_uuid)
        data = await db.get(key)
        if data:
            return DeviceDNSOverride(**data)
        return None

    async def set_device_override(
        self, device_uuid: str, updates: DeviceDNSOverrideUpdate
    ) -> DeviceDNSOverride:
        override = await self.get_device_override(device_uuid)
        if not override:
            override = DeviceDNSOverride(device_uuid=device_uuid)

        update_data = updates.model_dump(exclude_unset=True)
        for key, value in update_data.items():
            setattr(override, key, value)

        override.updated_at = datetime.now(UTC)

        key = DatabaseKeys.dns_device_override_key(device_uuid)
        await db.set(key, override.model_dump(mode="json"))

        get_module_logger(__name__).info(
            f"Set device override for device:{device_uuid[:16]}..."
        )
        return override

    async def delete_device_override(self, device_uuid: str) -> bool:
        key = DatabaseKeys.dns_device_override_key(device_uuid)
        override = await self.get_device_override(device_uuid)
        if not override:
            return False

        await db.delete(key)
        get_module_logger(__name__).info(
            f"Deleted device override for device:{device_uuid[:16]}..."
        )
        return True

    async def list_device_overrides(
        self, *, require_complete: bool = False, primary_only: bool = False
    ) -> list[DeviceDNSOverride]:
        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_DEVICE_OVERRIDES,
            DeviceDNSOverride,
            log_label="device override",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )

    @staticmethod
    async def _compile_keyword_variants(domain_list: CustomDomainList) -> None:
        if domain_list.entry_type != "keyword":
            if domain_list.keyword_matching is not None:
                raise ValueError("Word matching modes apply only to keyword lists")
            return
        if domain_list.keyword_matching is None:
            domain_list.keyword_variants = {}
            return
        from .keyword_matching import compile_terms

        entries = await asyncio.to_thread(
            compile_terms, domain_list.domains, domain_list.keyword_matching
        )
        domain_list.keyword_variants = {
            entry["term"]: entry["variants"] for entry in entries
        }

    async def create_custom_list(
        self, request: CustomDomainListCreate, created_by: str | None = None
    ) -> CustomDomainList:
        from .entry_types import normalise_entries

        valid_domains, rejected = normalise_entries(request.entry_type, request.domains)

        domain_list = CustomDomainList(
            name=request.name,
            description=request.description,
            list_type=request.list_type,
            entry_type=request.entry_type,
            domains=valid_domains,
            domain_count=len(valid_domains),
            keyword_match=request.keyword_match,
            keyword_action=request.keyword_action,
            keyword_matching=request.keyword_matching,
            created_by=created_by,
            rejected_domains=rejected,
        )

        await self._compile_keyword_variants(domain_list)
        meta_key = DatabaseKeys.dns_custom_list_key(domain_list.list_id)
        data_to_save = domain_list.model_dump(mode="json")
        data_to_save["domains"] = []
        await db.set(meta_key, data_to_save)

        domains_key = DatabaseKeys.dns_custom_list_domains_key(domain_list.list_id)
        await db.set(domains_key, valid_domains)

        get_module_logger(__name__).info(
            f"Created named domain list: {domain_list.name} ({domain_list.list_id}) "
            f"with {len(valid_domains)} domains"
        )
        return domain_list

    async def get_custom_list(
        self, list_id: str, *, primary_only: bool = False
    ) -> CustomDomainList | None:
        meta_key = DatabaseKeys.dns_custom_list_key(list_id)
        domains_key = DatabaseKeys.dns_custom_list_domains_key(list_id)
        if primary_only:
            data, entries = await db.mget_primary([meta_key, domains_key])
            if data is None:
                if not await db.absence_confirmed_primary(meta_key):
                    raise ValueError("Named DNS list metadata is unreadable")
                return None
            row = CustomDomainList.model_validate(data)
            if row.list_id != list_id:
                raise ValueError("Named DNS list ID does not match its key")
            if entries is not None:
                if not isinstance(entries, list) or not all(
                    isinstance(entry, str) for entry in entries
                ):
                    raise ValueError("Named DNS list entries are unreadable")
                row.domains = entries
            if "domain_count" in row.model_fields_set and row.domain_count != len(
                row.domains
            ):
                raise ValueError("Named DNS list entry count does not match")
            if entries is None and not await db.absence_confirmed_primary(domains_key):
                raise ValueError("Named DNS list entries are unreadable")
            row.domain_count = len(row.domains)
            return row
        data = await db.get(meta_key)
        if data:
            domains = await db.get(domains_key)
            if domains and isinstance(domains, list):
                data["domains"] = domains
            return CustomDomainList(**data)
        return None

    async def list_custom_lists(
        self, list_type: ListType | None = None, *, primary_only: bool = False
    ) -> list[CustomDomainList]:
        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_CUSTOM_LISTS,
            CustomDomainList,
            filter_fn=(lambda dl: list_type is None or dl.list_type == list_type),
            sort_key=lambda dl: dl.name,
            log_label="custom list",
            require_complete=primary_only,
            primary_only=primary_only,
        )

    async def update_custom_list(
        self, list_id: str, updates: CustomDomainListUpdate
    ) -> CustomDomainList | None:
        domain_list = await self.get_custom_list(list_id)
        if not domain_list:
            return None

        update_data = updates.model_dump(exclude_unset=True)

        rejected: list[str] = []
        if "domains" in update_data:
            from .entry_types import normalise_entries

            valid_domains, rejected = normalise_entries(
                domain_list.entry_type, update_data["domains"]
            )
            update_data["domains"] = valid_domains
            update_data["domain_count"] = len(valid_domains)

        for key, value in update_data.items():
            setattr(domain_list, key, value)

        await self._compile_keyword_variants(domain_list)

        domain_list.updated_at = datetime.now(UTC)

        meta_key = DatabaseKeys.dns_custom_list_key(list_id)
        data_to_save = domain_list.model_dump(mode="json")
        data_to_save["domains"] = []
        await db.set(meta_key, data_to_save)

        domains_key = DatabaseKeys.dns_custom_list_domains_key(list_id)
        await db.set(domains_key, domain_list.domains)

        get_module_logger(__name__).info(
            f"Updated named domain list: {domain_list.name}"
        )
        domain_list.rejected_domains = rejected
        _browser_policy_dirty("list_updated")
        return domain_list

    async def delete_custom_list(self, list_id: str) -> bool:
        domain_list = await self.get_custom_list(list_id)
        if not domain_list:
            return False

        assignments = await self.list_assignments()
        for assignment in assignments:
            if assignment.list_id == list_id:
                await self.delete_assignment(assignment.assignment_id)

        meta_key = DatabaseKeys.dns_custom_list_key(list_id)
        await db.delete(meta_key)

        domains_key = DatabaseKeys.dns_custom_list_domains_key(list_id)
        await db.delete(domains_key)

        get_module_logger(__name__).info(
            f"Deleted named domain list: {domain_list.name}"
        )
        _browser_policy_dirty("list_deleted")
        return True

    async def _list_entry_type(self, list_id: str) -> str:
        meta = await db.get(DatabaseKeys.dns_custom_list_key(list_id))
        if not isinstance(meta, dict):
            return "missing"
        return str(meta.get("entry_type") or "domain")

    async def get_custom_list_domains(self, list_id: str) -> list[str]:
        domains_key = DatabaseKeys.dns_custom_list_domains_key(list_id)
        domains = await db.get(domains_key)
        return domains if isinstance(domains, list) else []

    async def create_assignment(
        self, request: CustomListAssignmentCreate, created_by: str | None = None
    ) -> CustomListAssignment:
        if request.source_id:
            source = await self.get_source(request.source_id)
            if not source:
                raise ValidationError(f"List source not found: {request.source_id}")
            list_name = source.name
        else:
            domain_list = await self.get_custom_list(request.list_id or "")
            if not domain_list:
                raise ValidationError(f"List not found: {request.list_id}")
            list_name = domain_list.name

        if request.scope == CustomListAssignmentScope.ZONE and not request.zone_id:
            raise ValidationError("zone_id is required for zone scope")
        if (
            request.scope == CustomListAssignmentScope.DEVICE
            and not request.device_uuid
        ):
            raise ValidationError("device_uuid is required for device scope")
        if request.scope == CustomListAssignmentScope.USER and not request.username:
            raise ValidationError("username is required for user scope")
        if request.scope == CustomListAssignmentScope.ROLE and not request.role:
            raise ValidationError("role is required for role scope")
        if request.scope == CustomListAssignmentScope.ALL and (
            request.zone_id or request.device_uuid or request.username or request.role
        ):
            raise ValidationError("An all-clients assignment names no target")

        assignment = CustomListAssignment(
            list_id=request.list_id,
            source_id=request.source_id,
            scope=request.scope,
            action=request.action,
            zone_id=request.zone_id,
            device_uuid=request.device_uuid,
            username=request.username,
            role=request.role,
            priority=request.priority,
            enabled=request.enabled,
            created_by=created_by,
        )

        key = DatabaseKeys.dns_list_assignment_key(assignment.assignment_id)
        await db.set(key, assignment.model_dump(mode="json"))

        if request.scope == CustomListAssignmentScope.ZONE:
            index_key = DatabaseKeys.dns_list_assignments_by_zone_key(request.zone_id)
            await self._add_to_set(index_key, assignment.assignment_id)
        elif request.scope == CustomListAssignmentScope.DEVICE:
            index_key = DatabaseKeys.dns_list_assignments_by_device_key(
                request.device_uuid
            )
            await self._add_to_set(index_key, assignment.assignment_id)
        elif request.scope == CustomListAssignmentScope.USER:
            index_key = DatabaseKeys.dns_list_assignments_by_user_key(request.username)
            await self._add_to_set(index_key, assignment.assignment_id)
        elif request.scope == CustomListAssignmentScope.ROLE:
            index_key = DatabaseKeys.dns_list_assignments_by_role_key(request.role)
            await self._add_to_set(index_key, assignment.assignment_id)

        scope_target = assignment.target
        get_module_logger(__name__).info(
            f"Created list assignment: {list_name} -> {request.scope.value}:{scope_target}"
        )
        _browser_policy_dirty("assignment_created")
        return assignment

    async def _add_to_set(self, key: str, value: str) -> None:
        current = await db.get(key)
        if not current:
            current = []
        if value not in current:
            current.append(value)
        await db.set(key, current)

    async def _remove_from_set(self, key: str, value: str) -> None:
        current = await db.get(key)
        if current and value in current:
            current.remove(value)
            if current:
                await db.set(key, current)
            else:
                await db.delete(key)

    async def get_assignment(self, assignment_id: str) -> CustomListAssignment | None:
        key = DatabaseKeys.dns_list_assignment_key(assignment_id)
        data = await db.get(key)
        if data:
            return CustomListAssignment(**data)
        return None

    async def delete_assignment(self, assignment_id: str) -> bool:
        assignment = await self.get_assignment(assignment_id)
        if not assignment:
            return False

        if assignment.scope == CustomListAssignmentScope.ZONE and assignment.zone_id:
            index_key = DatabaseKeys.dns_list_assignments_by_zone_key(
                assignment.zone_id
            )
            await self._remove_from_set(index_key, assignment_id)
        elif (
            assignment.scope == CustomListAssignmentScope.DEVICE
            and assignment.device_uuid
        ):
            index_key = DatabaseKeys.dns_list_assignments_by_device_key(
                assignment.device_uuid
            )
            await self._remove_from_set(index_key, assignment_id)
        elif assignment.scope == CustomListAssignmentScope.USER and assignment.username:
            index_key = DatabaseKeys.dns_list_assignments_by_user_key(
                assignment.username
            )
            await self._remove_from_set(index_key, assignment_id)
        elif assignment.scope == CustomListAssignmentScope.ROLE and assignment.role:
            index_key = DatabaseKeys.dns_list_assignments_by_role_key(assignment.role)
            await self._remove_from_set(index_key, assignment_id)

        key = DatabaseKeys.dns_list_assignment_key(assignment_id)
        await db.delete(key)

        get_module_logger(__name__).info(f"Deleted list assignment: {assignment_id}")
        _browser_policy_dirty("assignment_deleted")
        return True

    async def list_assignments(
        self,
        scope: CustomListAssignmentScope | None = None,
        target_id: str | None = None,
        *,
        require_complete: bool = False,
        primary_only: bool = False,
    ) -> list[CustomListAssignment]:
        assignments = []

        if target_id and scope and not primary_only:
            if scope == CustomListAssignmentScope.ZONE:
                index_key = DatabaseKeys.dns_list_assignments_by_zone_key(target_id)
            elif scope == CustomListAssignmentScope.DEVICE:
                index_key = DatabaseKeys.dns_list_assignments_by_device_key(target_id)
            elif scope == CustomListAssignmentScope.USER:
                index_key = DatabaseKeys.dns_list_assignments_by_user_key(target_id)
            elif scope == CustomListAssignmentScope.ROLE:
                index_key = DatabaseKeys.dns_list_assignments_by_role_key(target_id)
            else:
                index_key = None

            if index_key:
                assignment_ids = await db.get(index_key)
                if assignment_ids:
                    for aid in assignment_ids:
                        assignment = await self.get_assignment(aid)
                        if assignment:
                            assignments.append(assignment)

                return sorted(assignments, key=lambda a: a.priority)

        assignments = await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_LIST_ASSIGNMENTS,
            CustomListAssignment,
            filter_fn=lambda a: (scope is None or a.scope == scope)
            and (not primary_only or target_id is None or a.target == target_id),
            log_label="assignment",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )

        return sorted(assignments, key=lambda a: a.priority)

    async def get_assignments_for_zone(
        self, zone_id: str
    ) -> list[CustomListAssignment]:
        return await self.list_assignments(
            scope=CustomListAssignmentScope.ZONE, target_id=zone_id
        )

    async def get_assignments_for_device(
        self, device_uuid: str
    ) -> list[CustomListAssignment]:
        return await self.list_assignments(
            scope=CustomListAssignmentScope.DEVICE, target_id=device_uuid
        )

    async def get_assignments_for_user(
        self, username: str
    ) -> list[CustomListAssignment]:
        return await self.list_assignments(
            scope=CustomListAssignmentScope.USER, target_id=username
        )

    async def get_assignments_for_role(self, role: str) -> list[CustomListAssignment]:
        return await self.list_assignments(
            scope=CustomListAssignmentScope.ROLE, target_id=role
        )

    async def get_domains_from_assignments(
        self, assignments: list[CustomListAssignment]
    ) -> tuple[set[str], set[str]]:
        blacklist: set[str] = set()
        whitelist: set[str] = set()

        sorted_assignments = sorted(assignments, key=lambda a: a.priority)

        entry_types: dict[str, str] = {}
        for assignment in sorted_assignments:
            if not assignment.enabled or not assignment.list_id:
                continue
            if assignment.list_id not in entry_types:
                entry_types[assignment.list_id] = await self._list_entry_type(
                    assignment.list_id
                )
            if entry_types[assignment.list_id] != "domain":
                continue

            domains = await self.get_custom_list_domains(assignment.list_id)

            if assignment.action == CustomListAction.ALLOW:
                whitelist.update(domains)
                blacklist -= set(domains)
            elif assignment.action == CustomListAction.BLOCK:
                for domain in domains:
                    if domain not in whitelist:
                        blacklist.add(domain)

        return (blacklist, whitelist)

    async def get_effective_domains_for_zone(
        self, zone_id: str, include_sources: bool = True, create: bool = True
    ) -> tuple[set[str], set[str]]:
        blacklist: set[str] = set()
        whitelist: set[str] = set()

        if create:
            assignment = await self.get_or_create_zone_assignment(zone_id)
        else:
            assignment = await self.get_zone_assignment(zone_id) or ZoneDNSAssignment(
                zone_id=zone_id
            )

        if include_sources and (
            assignment.blacklist_enabled or assignment.whitelist_enabled
        ):
            for source_id in assignment.enabled_sources:
                source = await self.get_source(source_id)
                if not source or not source.enabled:
                    continue

                if (
                    source.list_type == ListType.BLACKLIST
                    and assignment.blacklist_enabled
                ):
                    blocked, allowed = await self._read_source_rules(source)
                    blacklist.update(blocked)
                    whitelist.update(allowed)
                elif (
                    source.list_type == ListType.WHITELIST
                    and assignment.whitelist_enabled
                ):
                    whitelist.update(await self.get_source_allow_domains(source_id))

        global_domains = await self.list_custom_domains(global_only=True)
        for domain in global_domains:
            if domain.list_type == ListType.BLACKLIST and assignment.blacklist_enabled:
                blacklist.add(domain.domain)
            elif (
                domain.list_type == ListType.WHITELIST and assignment.whitelist_enabled
            ):
                whitelist.add(domain.domain)

        zone_domains = await self.list_custom_domains(zone_id=zone_id)
        for domain in zone_domains:
            if domain.list_type == ListType.BLACKLIST and assignment.blacklist_enabled:
                blacklist.add(domain.domain)
            elif (
                domain.list_type == ListType.WHITELIST and assignment.whitelist_enabled
            ):
                whitelist.add(domain.domain)

        zone_list_assignments = await self.get_assignments_for_zone(zone_id)
        if include_sources:
            for a in zone_list_assignments:
                if not a.enabled or not a.source_id:
                    continue
                source = await self.get_source(a.source_id)
                if not source or not source.enabled:
                    continue
                entries = await self._source_entries(source)
                if a.action == CustomListAction.ALLOW:
                    whitelist.update(entries)
                else:
                    blacklist.update(entries)
        if zone_list_assignments:
            list_blacklist, list_whitelist = await self.get_domains_from_assignments(
                zone_list_assignments
            )
            whitelist.update(list_whitelist)
            for domain_name in list_blacklist:
                if domain_name not in whitelist:
                    blacklist.add(domain_name)

        push_domains = _push_service_whitelist_domains()
        if push_domains:
            whitelist.update(push_domains)
            blacklist.difference_update(push_domains)

        revocation_domains = _pki_revocation_whitelist_domains()
        if revocation_domains:
            whitelist.update(revocation_domains)
            blacklist.difference_update(revocation_domains)

        return (blacklist, whitelist)

    async def lookup_domain(
        self,
        domain: str,
        zone_id: str | None = None,
        device_uuid: str | None = None,
    ) -> DomainLookupResult:
        from .domain_lookup import explain_domain

        return await explain_domain(domain, zone_id=zone_id, device_uuid=device_uuid)

    async def generate_zone_rpz(self, zone_id: str) -> str | None:
        if not self.RPZ_ENABLED:
            get_module_logger(__name__).debug(
                f"RPZ generation skipped for zone '{zone_id}' (RPZ_ENABLED=false)"
            )
            return None

        blacklist, whitelist = await self.get_effective_domains_for_zone(zone_id)

        return await rpz_generator.generate_zone_rpz(
            zone_id=zone_id,
            blacklist_domains=blacklist,
            whitelist_domains=whitelist,
        )

    async def collect_scoped_domain_lists(
        self, *, require_complete: bool = False
    ) -> list:
        from .unbound_config_generator import EVERYONE_TARGET, ScopedDomainList

        lists: list[ScopedDomainList] = []

        @contextmanager
        def collect(label: str) -> Iterator[None]:
            try:
                yield
            except Exception as exc:
                if require_complete:
                    raise RuntimeError(f"Unable to collect {label}") from exc
                get_module_logger(__name__).warning(
                    "%s collection failed: %s", label, exc
                )

        zone_assignments: list[ZoneDNSAssignment] = []
        list_assignments: list[CustomListAssignment] = []
        with collect("list assignment"):
            list_assignments = [
                a
                for a in await self.list_assignments(require_complete=require_complete)
                if a.enabled
            ]
        with collect("zone lists"):
            zone_assignments = list(
                await self.list_zone_assignments(require_complete=require_complete)
            )
            async for scoped_list in self._collect_zone_lists(
                zone_assignments, list_assignments
            ):
                lists.append(scoped_list)

        overrides: list[DeviceDNSOverride] = []
        with collect("device overrides"):
            overrides = [
                o
                for o in await self.list_device_overrides(
                    require_complete=require_complete
                )
                if o.enabled
            ]
        with collect("device lists"):
            lists.extend(await self._collect_device_lists(overrides, list_assignments))

        for scope in (CustomListAssignmentScope.USER, CustomListAssignmentScope.ROLE):
            with collect(f"{scope.value} lists"):
                lists.extend(
                    await self._collect_principal_lists(scope, list_assignments)
                )

        with collect("all-client lists"):
            everyone = [
                a
                for a in list_assignments
                if a.scope == CustomListAssignmentScope.ALL and a.list_id
            ]
            if everyone:
                bl, wl = await self.get_domains_from_assignments(everyone)
                lists.append(
                    ScopedDomainList(
                        name="everyone",
                        tag=_scoped_tag("ga", "everyone"),
                        scope="zone",
                        targets=[EVERYONE_TARGET],
                        blacklist=set(bl) - set(wl),
                        whitelist=set(wl),
                    )
                )

        with collect("guardian grants"):
            lists.extend(
                await self._collect_guardian_lists(require_complete=require_complete)
            )

        with collect("source lists"):
            lists.extend(
                await self._collect_source_lists(
                    zone_assignments,
                    _scoped_tag,
                    overrides,
                    [a for a in list_assignments if a.source_id],
                    require_complete=require_complete,
                )
            )

        return [sl for sl in lists if not sl.empty]

    @staticmethod
    async def _collect_guardian_lists(
        *, require_complete: bool = False
    ) -> list["ScopedDomainList"]:
        from ...auth.guardian import active_grants
        from .unbound_config_generator import ScopedDomainList

        lists: list[ScopedDomainList] = []
        grants = (
            await active_grants(require_complete=True)
            if require_complete
            else await active_grants()
        )
        for username, domains in sorted(grants.items()):
            if not domains:
                continue
            lists.append(
                ScopedDomainList(
                    name=scoped_list_name("grant", username),
                    tag=_scoped_tag("gg", username),
                    scope="user",
                    targets=[username],
                    whitelist=set(domains),
                    zone_lock_exempt=True,
                )
            )
        return lists

    async def _collect_zone_lists(
        self,
        zone_assignments: list[ZoneDNSAssignment],
        assignments: list[CustomListAssignment],
    ) -> AsyncIterator["ScopedDomainList"]:
        from .unbound_config_generator import ScopedDomainList

        zone_ids = [a.zone_id for a in zone_assignments]
        known_zones: set[str] | None = None
        for a in assignments:
            if (
                a.scope == CustomListAssignmentScope.ZONE
                and a.list_id
                and a.zone_id
                and a.zone_id not in zone_ids
            ):
                if known_zones is None:
                    known_zones = await self._all_zone_ids(zone_assignments)
                if known_zones and a.zone_id not in known_zones:
                    continue
                zone_ids.append(a.zone_id)
        for zone_id in zone_ids:
            blacklist, whitelist = await self.get_effective_domains_for_zone(
                zone_id, include_sources=False, create=False
            )
            yield ScopedDomainList(
                name=scoped_list_name("zone", zone_id),
                tag=_scoped_tag("gz", zone_id),
                scope="zone",
                targets=[zone_id],
                blacklist=set(blacklist),
                whitelist=set(whitelist),
            )

    async def _collect_device_lists(
        self,
        overrides: list[DeviceDNSOverride],
        assignments: list[CustomListAssignment],
    ) -> list["ScopedDomainList"]:
        from .device_keys import is_mac_key, normalize_device_key
        from .unbound_config_generator import ScopedDomainList

        device_lists: dict[str, ScopedDomainList] = {}
        for override in overrides:
            o_key = normalize_device_key(override.device_uuid) or (override.device_uuid)
            device_lists[o_key] = ScopedDomainList(
                name=scoped_list_name(
                    "device", o_key.replace(":", "") if is_mac_key(o_key) else o_key
                ),
                tag=_scoped_tag("gd", o_key),
                scope="device",
                targets=[o_key],
                blacklist=set(override.custom_blacklist),
                whitelist=set(override.custom_whitelist),
            )
        for a in assignments:
            if (
                a.scope != CustomListAssignmentScope.DEVICE
                or not a.list_id
                or not a.device_uuid
            ):
                continue
            bl, wl = await self.get_domains_from_assignments([a])
            d_key = normalize_device_key(a.device_uuid) or a.device_uuid
            entry = device_lists.setdefault(
                d_key,
                ScopedDomainList(
                    name=scoped_list_name(
                        "device", d_key.replace(":", "") if is_mac_key(d_key) else d_key
                    ),
                    tag=_scoped_tag("gd", d_key),
                    scope="device",
                    targets=[d_key],
                ),
            )
            entry.whitelist |= set(wl)
            entry.blacklist |= set(bl) - entry.whitelist
        return list(device_lists.values())

    async def _collect_principal_lists(
        self, scope: CustomListAssignmentScope, assignments: list[CustomListAssignment]
    ) -> list["ScopedDomainList"]:
        from .unbound_config_generator import ScopedDomainList

        lists: dict[str, ScopedDomainList] = {}
        user_scope = scope == CustomListAssignmentScope.USER
        for assignment in assignments:
            if assignment.scope != scope or not assignment.list_id:
                continue
            target = assignment.username if user_scope else assignment.role
            if not target:
                continue
            blacklist, whitelist = await self.get_domains_from_assignments([assignment])
            entry = lists.setdefault(
                target,
                ScopedDomainList(
                    name=scoped_list_name(scope.value, target),
                    tag=_scoped_tag("gu" if user_scope else "gr", target),
                    scope="user" if user_scope else "role",
                    targets=[target],
                ),
            )
            entry.whitelist |= set(whitelist)
            entry.blacklist |= set(blacklist) - entry.whitelist
        return list(lists.values())

    @staticmethod
    async def _all_zone_ids(zone_assignments: list) -> set[str]:
        del zone_assignments
        try:
            from ..zones.manager import zone_manager

            zones = await zone_manager.list_zones()
            return {z.zone_id for z in zones if getattr(z, "zone_id", None)}
        except Exception as e:
            get_module_logger(__name__).debug(f"zone registry unavailable: {e}")
            return set()

    async def _source_entries(self, source: DNSListSource) -> frozenset[str]:
        blocked, allowed = await self._source_rule_sets(source)
        return blocked if source.list_type == ListType.BLACKLIST else allowed

    @staticmethod
    def _source_set_revision(source: DNSListSource) -> tuple | None:
        if not source.content_sha256 and source.last_refresh is None:
            return None
        return (
            id(db),
            source.list_type.value,
            source.content_sha256,
            str(source.last_refresh),
            str(source.updated_at),
            int(source.domain_count or 0),
            int(getattr(source, "allow_count", 0) or 0),
        )

    async def _source_rule_sets(
        self, source: DNSListSource, *, require_complete: bool = False
    ) -> tuple[frozenset[str], frozenset[str]]:
        cache: dict[str, tuple[tuple, tuple[frozenset[str], frozenset[str]], bool]] = (
            self.__dict__.setdefault("_source_sets", {})
        )
        revision = self._source_set_revision(source)
        key = source.source_id
        cached = cache.get(key)
        if (
            revision is not None
            and cached is not None
            and cached[0] == revision
            and (cached[2] or not require_complete)
        ):
            return cached[1]
        blocked, allowed = (
            await self._read_source_rules(source, require_complete=True)
            if require_complete
            else await self._read_source_rules(source)
        )
        entries = frozenset(blocked), frozenset(allowed)
        if revision is not None:
            cache[key] = (revision, entries, require_complete)
        else:
            cache.pop(key, None)
        return entries

    def _prune_source_sets(self, live_source_ids: set[str]) -> None:
        cache = self.__dict__.get("_source_sets")
        if not cache:
            return
        for key in cache.keys() - live_source_ids:
            cache.pop(key, None)

    async def _collect_source_lists(
        self,
        zone_assignments: list[ZoneDNSAssignment],
        tag_fn: Callable[[str, str], str],
        overrides: list[DeviceDNSOverride] | None = None,
        source_assignments: list[CustomListAssignment] | None = None,
        *,
        require_complete: bool = False,
    ) -> list["ScopedDomainList"]:
        from .unbound_config_generator import EVERYONE_TARGET

        sources = {
            s.source_id: s
            for s in await self.list_sources(require_complete=require_complete)
            if s.enabled
        }

        natural, inverted, device_drop = self._source_list_targets(
            sources, zone_assignments, overrides or [], source_assignments or []
        )
        all_zone_ids = await self._all_zone_ids(zone_assignments)
        for bucket in natural.values():
            zones = set(bucket["zones"]) - {EVERYONE_TARGET}
            if all_zone_ids and all_zone_ids <= zones:
                bucket["zones"] = [EVERYONE_TARGET]

        self._prune_source_sets(set(sources))
        lists: list[ScopedDomainList] = []
        for source_id in sorted(set(natural) | set(inverted)):
            lists.extend(
                await self._render_source_lists(
                    sources[source_id],
                    tag_fn,
                    natural.get(source_id),
                    inverted.get(source_id),
                    device_drop.get(source_id, []),
                    require_complete=require_complete,
                )
            )
        return lists

    @staticmethod
    def _source_list_targets(
        sources: dict[str, DNSListSource],
        zone_assignments: list[ZoneDNSAssignment],
        overrides: list[DeviceDNSOverride],
        source_assignments: list[CustomListAssignment],
    ) -> tuple[
        dict[str, dict[str, list[str]]],
        dict[str, dict[str, list[str]]],
        dict[str, list[str]],
    ]:
        from .unbound_config_generator import EVERYONE_TARGET

        def _targets() -> dict[str, list[str]]:
            return {"zones": [], "devices": [], "users": [], "roles": []}

        def _add(bucket: dict[str, list[str]], key: str, value: str) -> None:
            if value and value not in bucket[key]:
                bucket[key].append(value)

        natural: dict[str, dict[str, list[str]]] = {}
        inverted: dict[str, dict[str, list[str]]] = {}
        device_drop: dict[str, list[str]] = {}
        for override in overrides:
            for source_id in override.custom_sources or []:
                if source_id in sources:
                    _add(
                        natural.setdefault(source_id, _targets()),
                        "devices",
                        override.device_uuid,
                    )
            for source_id in override.blocked_sources or []:
                if source_id in sources:
                    device_drop.setdefault(source_id, []).append(override.device_uuid)
        for assignment in zone_assignments:
            for source_id in list(getattr(assignment, "enabled_sources", []) or []):
                source = sources.get(source_id)
                if source is None:
                    continue
                is_block = source.list_type == ListType.BLACKLIST
                if (is_block and assignment.blacklist_enabled) or (
                    not is_block and assignment.whitelist_enabled
                ):
                    _add(
                        natural.setdefault(source_id, _targets()),
                        "zones",
                        assignment.zone_id,
                    )
        for a in source_assignments:
            source = sources.get(a.source_id)
            if source is None or not a.enabled:
                continue
            own_action = (
                CustomListAction.BLOCK
                if source.list_type == ListType.BLACKLIST
                else CustomListAction.ALLOW
            )
            bucket = (natural if a.action == own_action else inverted).setdefault(
                a.source_id, _targets()
            )
            if a.scope == CustomListAssignmentScope.ZONE:
                _add(bucket, "zones", a.zone_id or "")
            elif a.scope == CustomListAssignmentScope.DEVICE:
                _add(bucket, "devices", a.device_uuid or "")
            elif a.scope == CustomListAssignmentScope.USER:
                _add(bucket, "users", a.username or "")
            elif a.scope == CustomListAssignmentScope.ROLE:
                _add(bucket, "roles", a.role or "")
            elif a.scope == CustomListAssignmentScope.ALL:
                _add(bucket, "zones", EVERYONE_TARGET)

        return natural, inverted, device_drop

    async def _render_source_lists(
        self,
        source: DNSListSource,
        tag_fn: Callable[[str, str], str],
        used: dict[str, list[str]] | None,
        flipped: dict[str, list[str]] | None,
        dropped: list[str],
        *,
        require_complete: bool = False,
    ) -> list["ScopedDomainList"]:
        from .unbound_config_generator import ScopedDomainList

        lists: list[ScopedDomainList] = []
        source_id = source.source_id
        if source_id.endswith(("-allow", "-as-block")):
            digest = hashlib.sha256(source_id.encode("utf-8")).hexdigest()[:16]
            src_name = f"src--{digest}"
        else:
            src_name = scoped_list_name("src", source_id)
        is_block = source.list_type == ListType.BLACKLIST
        blocked, allowed = (
            await self._source_rule_sets(source, require_complete=True)
            if require_complete
            else await self._source_rule_sets(source)
        )
        entries = blocked if is_block else allowed
        exceptions = allowed if is_block else frozenset()
        if used:
            common = {
                "targets": used["zones"],
                "device_targets": used["devices"],
                "user_targets": used["users"],
                "role_targets": used["roles"],
                "excluded_devices": dropped,
            }
            if is_block and entries:
                lists.append(
                    ScopedDomainList(
                        name=src_name,
                        tag=tag_fn("gs", source_id),
                        scope="source",
                        blacklist=entries,
                        display_name=source.name,
                        **common,
                    )
                )
            allow = exceptions if is_block else entries
            if allow:
                lists.append(
                    ScopedDomainList(
                        name=f"{src_name}-allow",
                        tag=tag_fn("gsa", source_id),
                        scope="source_allow",
                        whitelist=allow,
                        display_name=source.name,
                        **common,
                    )
                )
        if flipped:
            common = {
                "targets": flipped["zones"],
                "device_targets": flipped["devices"],
                "user_targets": flipped["users"],
                "role_targets": flipped["roles"],
                "excluded_devices": dropped,
            }
            if is_block:
                whitelist = entries | exceptions
                if whitelist:
                    lists.append(
                        ScopedDomainList(
                            name=f"{src_name}-as-allow",
                            tag=tag_fn("gsx", source_id),
                            scope="source_allow",
                            whitelist=whitelist,
                            display_name=source.name,
                            **common,
                        )
                    )
            elif entries:
                lists.append(
                    ScopedDomainList(
                        name=f"{src_name}-as-block",
                        tag=tag_fn("gsx", source_id),
                        scope="source",
                        blacklist=entries,
                        display_name=source.name,
                        **common,
                    )
                )
        return lists

    async def _reapply_through_pipeline(
        self, trigger: str, *, persist_state: bool = True
    ) -> bool:
        from ...infrastructure.system.lbu_debounce import (
            schedule_lbu_commit_debounced,
        )
        from .category_manager import category_manager

        if persist_state:
            schedule_lbu_commit_debounced(f"dns filter: {trigger}")
        if persist_state:
            success, msg = await category_manager._trigger_reapply()
        else:
            success, msg = await category_manager._trigger_reapply(
                require_session_sources=True
            )
        if success:
            if category_manager.last_apply_reloaded:
                await audit_logger.log_security_event(
                    event_type="dns_unbound_reloaded",
                    username="system",
                    severity="low",
                    details={"trigger": trigger},
                )
            get_module_logger(__name__).info(f"Applied DNS filter config ({trigger})")
            return True
        get_module_logger(__name__).error(
            f"DNS filter re-apply failed ({trigger}): {msg}"
        )
        return False

    async def apply_zone_configuration(self, zone_id: str) -> bool:
        if not self.RPZ_ENABLED:
            get_module_logger(__name__).debug(
                f"RPZ apply skipped for zone '{zone_id}' (RPZ_ENABLED=false)"
            )
            return True

        async with self._apply_lock:
            return await self._reapply_through_pipeline(
                f"apply_zone_configuration:{zone_id}"
            )

    async def apply_all_zones(self, *, persist_state: bool = True) -> bool:
        if not self.RPZ_ENABLED:
            get_module_logger(__name__).debug(
                "RPZ apply-all skipped (RPZ_ENABLED=false)"
            )
            return True

        async with self._apply_lock:
            return await self._apply_all_zones_unlocked(persist_state=persist_state)

    async def _apply_all_zones_unlocked(self, *, persist_state: bool = True) -> bool:
        try:
            return await self._reapply_through_pipeline(
                "apply_all_zones", persist_state=persist_state
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to apply all zone configs: {e}")
            return False

    async def regenerate_all_zones_if_changed(self) -> bool:
        if not self.RPZ_ENABLED:
            get_module_logger(__name__).debug("RPZ regen skipped (RPZ_ENABLED=false)")
            return True

        import json

        async with self._apply_lock:
            content: dict[str, list[list[str]]] = {}
            for sl in await self.collect_scoped_domain_lists():
                content[sl.name] = [
                    sorted(sl.blacklist),
                    sorted(sl.whitelist),
                    sl.scope,
                    sl.tag,
                    sorted(sl.targets),
                    sorted(getattr(sl, "device_targets", []) or []),
                    sorted(getattr(sl, "excluded_devices", []) or []),
                ]
            new_hash = hashlib.sha256(
                json.dumps(content, sort_keys=True).encode("utf-8")
            ).hexdigest()

            if new_hash == self._last_rpz_apply_hash:
                get_module_logger(__name__).debug(
                    "RPZ unchanged since last apply (hash=%s) - skipping "
                    "Unbound reload",
                    new_hash[:12],
                )
                return True

            applied = await self._apply_all_zones_unlocked()
            if applied:
                self._last_rpz_apply_hash = new_hash
            return applied

    async def initialize_zone(self, zone_id: str) -> None:
        get_module_logger(__name__).info(
            f"Initializing DNS filter for new zone '{zone_id}'"
        )

        all_sources = await self.list_sources()
        enabled_source_ids = [s.source_id for s in all_sources if s.enabled]

        assignment = ZoneDNSAssignment(
            zone_id=zone_id,
            enabled_sources=enabled_source_ids,
            whitelist_enabled=True,
            blacklist_enabled=True,
            override_mode=OverrideMode.MERGE,
        )
        await self._save_zone_assignment(assignment)

        if self.RPZ_ENABLED:
            async with self._apply_lock:
                await self._reapply_through_pipeline(f"initialize_zone:{zone_id}")

        get_module_logger(__name__).info(f"DNS filter initialized for zone '{zone_id}'")

    async def cleanup_zone(self, zone_id: str) -> None:
        get_module_logger(__name__).info(
            f"Cleaning up DNS filter for deleted zone '{zone_id}'"
        )

        await self.delete_zone_assignment(zone_id)

        zone_domains = await self.list_custom_domains(zone_id=zone_id)
        for domain in zone_domains:
            await self.delete_custom_domain(domain.domain_id)

        await self._delete_zone_scoped_assignments(zone_id)

        await rpz_generator.remove_zone_rpz(zone_id)
        try:
            zone_rpz = f"{scoped_list_name('zone', zone_id)}.rpz"
            (rpz_generator.rpz_directory / zone_rpz).unlink(missing_ok=True)
        except Exception as _rm_err:
            get_module_logger(__name__).debug(f"zone RPZ cleanup: {_rm_err}")
        if self.RPZ_ENABLED:
            async with self._apply_lock:
                await self._reapply_through_pipeline(f"cleanup_zone:{zone_id}")

        get_module_logger(__name__).info(f"DNS filter cleaned up for zone '{zone_id}'")

    async def _delete_zone_scoped_assignments(self, zone_id: str) -> None:
        try:
            for a in await self.list_assignments():
                if a.scope == CustomListAssignmentScope.ZONE and a.zone_id == zone_id:
                    await self.delete_assignment(a.assignment_id)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"zone '{zone_id}' list assignment cleanup failed: {e}"
            )
        try:
            from .category_manager import category_manager
            from .models import PolicyAssignmentScope

            removed = 0
            for pa in await category_manager.list_policy_assignments():
                if pa.scope == PolicyAssignmentScope.ZONE and pa.zone_id == zone_id:
                    await db.delete(
                        DatabaseKeys.dns_policy_assignment_key(pa.assignment_id)
                    )
                    removed += 1
            if removed:
                _browser_policy_dirty("zone_deleted")
        except Exception as e:
            get_module_logger(__name__).warning(
                f"zone '{zone_id}' policy assignment cleanup failed: {e}"
            )

    async def sync_zones(self, existing_zone_ids: list[str]) -> None:
        assignments = await self.list_zone_assignments()
        configured_zones = {a.zone_id for a in assignments}

        for zone_id in existing_zone_ids:
            if zone_id not in configured_zones:
                if await db.exists(DatabaseKeys.dns_zone_assignment_key(zone_id)):
                    get_module_logger(__name__).error(
                        f"DNS filter assignment for zone '{zone_id}' exists but "
                        f"does not validate; leaving it untouched"
                    )
                    continue
                get_module_logger(__name__).info(
                    f"Creating missing DNS filter assignment for zone '{zone_id}'"
                )
                await self.initialize_zone(zone_id)

    async def get_statistics(self) -> DNSFilterStatistics:
        sources = await self.list_sources()
        custom_domains = await self.list_custom_domains()
        assignments = await self.list_zone_assignments()
        overrides = await self.list_device_overrides()

        total_domains = sum(s.domain_count for s in sources)
        total_blocked_domains = sum(
            s.domain_count for s in sources if s.list_type == ListType.BLACKLIST
        )
        total_allowed_domains = sum(
            s.domain_count for s in sources if s.list_type == ListType.WHITELIST
        )

        last_refresh = None
        for source in sources:
            if source.last_refresh:
                if not last_refresh or source.last_refresh > last_refresh:
                    last_refresh = source.last_refresh

        return DNSFilterStatistics(
            total_sources=len(sources),
            active_sources=len(
                [s for s in sources if s.enabled and s.status == SourceStatus.ACTIVE]
            ),
            total_domains=total_domains,
            total_blocked_domains=total_blocked_domains,
            total_allowed_domains=total_allowed_domains,
            custom_rules=len(custom_domains),
            zones_configured=len(assignments),
            device_overrides=len(overrides),
            last_refresh=last_refresh,
        )


dns_filter_manager = DNSFilterManager()


__all__ = [
    "DNSFilterManager",
    "dns_filter_manager",
]
