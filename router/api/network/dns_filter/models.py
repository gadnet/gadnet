#!/usr/bin/env python3

import ipaddress
import json
import re
import uuid
from datetime import datetime
from enum import Enum
from hashlib import sha256
from typing import Annotated, Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

_DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$"
)


def _canonical_domain(value: str) -> str:
    from .parsers import _normalize_domain_or_raise

    return _normalize_domain_or_raise(value)


def _canonical_domain_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    from .parsers import _normalize_domain_list_or_raise

    cleaned = [v for v in values if not (isinstance(v, str) and not v.strip())]
    return _normalize_domain_list_or_raise(cleaned)


def _conditional_domain_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            continue
        bare = raw.strip().lower()
        bare = (bare.removeprefix("*.")).strip(".")
        if "." not in bare:
            raise ValueError(
                f"Domain must have at least 2 labels (e.g., example.com): {raw}"
            )
    return _canonical_domain_list(values)


def _stored_domain(value: str) -> str:
    try:
        return _canonical_domain(value)
    except ValueError:
        if not isinstance(value, str) or not value.strip():
            raise
        return value.strip().lower().strip(".")


def _stored_domain_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    return [_stored_domain(v) for v in values if isinstance(v, str) and v.strip()]


from datetime import UTC


def _validate_source_url(value: str, *, report_empty: bool = True) -> str:
    value = value.strip() if value else ""
    if not value and report_empty:
        raise ValueError("URL cannot be empty")
    if not value.startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://")
    if len(value) > 2048:
        raise ValueError("URL too long (max 2048 characters)")
    return value


class ListFormat(str, Enum):

    TXT = "txt"
    HOSTS = "hosts"
    RPZ = "rpz"
    JSON = "json"
    ADBLOCK = "adblock"
    OPENPHISH = "openphish"
    GSB_API_V4 = "gsb_api_v4"


class SourceAuthScheme(str, Enum):

    NONE = "none"
    HEADER = "header"
    QUERY = "query"


class ListType(str, Enum):

    WHITELIST = "whitelist"
    BLACKLIST = "blacklist"


class OverrideMode(str, Enum):

    MERGE = "merge"
    ZONE_ONLY = "zone_only"
    GLOBAL_ONLY = "global_only"


class SourceStatus(str, Enum):

    ACTIVE = "active"
    ERROR = "error"
    DISABLED = "disabled"
    REFRESHING = "refreshing"


class SourceCategory(str, Enum):

    SECURITY = "security"
    ADULT = "adult"
    PRODUCTIVITY = "productivity"
    ADVERTISING = "advertising"
    CUSTOM = "custom"
    OTHER = "other"


class DNSListSource(BaseModel):

    source_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    url: str
    description: str | None = Field(default=None, max_length=500)
    format: ListFormat = ListFormat.HOSTS
    list_type: ListType = ListType.BLACKLIST
    category: SourceCategory = SourceCategory.OTHER
    refresh_interval_minutes: int = Field(
        default=1440, ge=5, le=10080
    )
    enabled: bool = True
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    catalog_id: str | None = Field(default=None, max_length=64)
    origin: Literal["gadnet", "external"] = "external"
    mirror_path: str | None = Field(default=None, max_length=200)
    catalog_sequence: int | None = None
    catalog_withdrawn: bool = False
    status: SourceStatus = SourceStatus.ACTIVE
    last_refresh: datetime | None = None
    last_attempt: datetime | None = None
    last_error: str | None = None
    last_error_code: str | None = None
    domain_count: int = 0
    allow_count: int = 0
    parsed_lines: int = 0
    rejected_lines: int = 0
    truncated: bool = False
    content_sha256: str | None = Field(default=None, max_length=64)
    etag: str | None = Field(default=None, max_length=256)
    last_modified: str | None = Field(default=None, max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    auth_scheme: SourceAuthScheme = SourceAuthScheme.NONE
    api_key_secret_ref: str | None = Field(default=None, max_length=128)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Source name cannot be empty")
        if len(v) > 100:
            raise ValueError("Source name must be <= 100 characters")
        return v.strip()

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return _validate_source_url(v)


class DNSListSourceCreate(BaseModel):

    name: str
    url: str
    description: str | None = Field(default=None, max_length=500)
    format: ListFormat = ListFormat.HOSTS
    list_type: ListType = ListType.BLACKLIST
    category: SourceCategory = SourceCategory.OTHER
    refresh_interval_minutes: int = Field(default=1440, ge=5, le=10080)
    enabled: bool = True
    auth_scheme: SourceAuthScheme = SourceAuthScheme.NONE
    api_key_secret_ref: str | None = Field(default=None, max_length=128)
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    catalog_id: str | None = Field(default=None, max_length=64)
    origin: Literal["gadnet", "external"] = "external"
    mirror_path: str | None = Field(default=None, max_length=200)
    catalog_sequence: int | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Source name cannot be empty")
        if len(v) > 100:
            raise ValueError("Source name must be <= 100 characters")
        return v.strip()

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return _validate_source_url(v)


class DNSListSourceUpdate(BaseModel):

    name: str | None = None
    url: str | None = None
    description: str | None = Field(default=None, max_length=500)
    format: ListFormat | None = None
    list_type: ListType | None = None
    category: SourceCategory | None = None
    refresh_interval_minutes: int | None = Field(default=None, ge=5, le=10080)
    enabled: bool | None = None
    auth_scheme: SourceAuthScheme | None = None
    api_key_secret_ref: str | None = Field(default=None, max_length=128)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v.strip():
            raise ValueError("Source name cannot be empty")
        if len(v) > 100:
            raise ValueError("Source name must be <= 100 characters")
        return v.strip()

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str | None) -> str | None:
        if v is None:
            return v
        return _validate_source_url(v)


class CustomDomain(BaseModel):

    domain_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    domain: str
    list_type: ListType
    zone_id: str | None = None
    comment: str | None = None
    created_by: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        return _stored_domain(v)


class CustomDomainCreate(BaseModel):

    domain: str
    list_type: ListType
    zone_id: str | None = None
    comment: str | None = None
    expires_at: datetime | None = None

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        return _canonical_domain(v)


class CustomDomainBulkCreate(BaseModel):

    domains: list[Annotated[str, Field(max_length=253)]] = Field(..., max_length=1000)
    list_type: ListType
    zone_id: str | None = None
    comment: str | None = None


ListEntryType = Literal[
    "domain",
    "keyword",
    "url_pattern",
    "youtube_channel",
    "youtube_video",
    "social_handle",
]
KeywordMatch = Literal["url", "metadata", "text"]
KeywordAction = Literal["block_page", "hide_element"]
KeywordMatching = Literal["exact", "inflections", "fuzzy"]


class CustomDomainList(BaseModel):

    list_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    list_type: ListType
    entry_type: ListEntryType = "domain"
    domains: list[str] = Field(default_factory=list)
    domain_count: int = 0
    keyword_match: list[KeywordMatch] | None = None
    keyword_action: KeywordAction | None = None
    keyword_matching: KeywordMatching | None = None
    keyword_variants: dict[str, list[str]] = Field(default_factory=dict)
    created_by: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    rejected_domains: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("List name cannot be empty")
        return v.strip()


class CustomDomainListCreate(BaseModel):

    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    list_type: ListType
    entry_type: ListEntryType = "domain"
    domains: list[str] = Field(default_factory=list, max_length=10000)
    keyword_match: list[KeywordMatch] | None = None
    keyword_action: KeywordAction | None = None
    keyword_matching: KeywordMatching | None = None


class CustomDomainListUpdate(BaseModel):

    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = None
    list_type: ListType | None = None
    domains: list[str] | None = Field(default=None, max_length=10000)
    keyword_match: list[KeywordMatch] | None = None
    keyword_action: KeywordAction | None = None
    keyword_matching: KeywordMatching | None = None


class CustomListAssignmentScope(str, Enum):

    ZONE = "zone"
    DEVICE = "device"
    USER = "user"
    ROLE = "role"
    ALL = "all"


class CustomListAction(str, Enum):

    BLOCK = "block"
    ALLOW = "allow"


def _one_list_reference(list_id: str | None, source_id: str | None) -> None:
    if bool(list_id) == bool(source_id):
        raise ValueError("Set exactly one of list_id (named list) or source_id")


class CustomListAssignment(BaseModel):

    assignment_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    list_id: str | None = None
    source_id: str | None = None
    scope: CustomListAssignmentScope
    action: CustomListAction
    zone_id: str | None = None
    device_uuid: str | None = None
    username: str | None = None
    role: str | None = None
    priority: int = Field(default=100, ge=1, le=1000)
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str | None = None

    @model_validator(mode="after")
    def _check_reference(self) -> "CustomListAssignment":
        _one_list_reference(self.list_id, self.source_id)
        return self

    @property
    def target(self) -> str | None:
        return self.zone_id or self.device_uuid or self.username or self.role


_UUID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

_ASSIGNMENT_USERNAME_RE = r"^[a-zA-Z0-9_.@-]{1,64}$"
_ASSIGNMENT_ZONE_ID_RE = r"^[a-zA-Z0-9_-]{1,64}$"
_ASSIGNMENT_DEVICE_RE = r"^[a-zA-Z0-9:_-]{1,64}$"
_ASSIGNMENT_ROLE_RE = r"^[a-z0-9][a-z0-9_-]{1,31}$"


class CustomListAssignmentCreate(BaseModel):

    list_id: str | None = Field(default=None, pattern=_UUID_RE)
    source_id: str | None = Field(default=None, pattern=_UUID_RE)
    scope: CustomListAssignmentScope
    action: CustomListAction
    zone_id: str | None = Field(default=None, pattern=_ASSIGNMENT_ZONE_ID_RE)
    device_uuid: str | None = Field(default=None, pattern=_ASSIGNMENT_DEVICE_RE)
    username: str | None = Field(default=None, pattern=_ASSIGNMENT_USERNAME_RE)
    role: str | None = Field(default=None, pattern=_ASSIGNMENT_ROLE_RE)
    priority: int = Field(default=100, ge=1, le=1000)
    enabled: bool = True

    @model_validator(mode="after")
    def _check_reference(self) -> "CustomListAssignmentCreate":
        _one_list_reference(self.list_id, self.source_id)
        if self.device_uuid is not None:
            self.device_uuid = _device_key(self.device_uuid, strict=True)
        return self


class ZoneDNSAssignment(BaseModel):

    zone_id: str
    enabled_sources: list[str] = Field(default_factory=list)
    whitelist_enabled: bool = True
    blacklist_enabled: bool = True
    override_mode: OverrideMode = OverrideMode.MERGE
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("zone_id")
    @classmethod
    def validate_zone_id(cls, v: str) -> str:
        if not re.match(r"^[a-zA-Z0-9_-]+$", v):
            raise ValueError(
                "Zone ID must contain only alphanumeric, underscore, and hyphen"
            )
        return v


class ZoneDNSAssignmentUpdate(BaseModel):

    enabled_sources: list[str] | None = None
    whitelist_enabled: bool | None = None
    blacklist_enabled: bool | None = None
    override_mode: OverrideMode | None = None


class DeviceDNSOverride(BaseModel):

    device_uuid: str
    enabled: bool = True
    custom_sources: list[str] = Field(default_factory=list)
    blocked_sources: list[str] = Field(default_factory=list)
    custom_whitelist: list[str] = Field(
        default_factory=list
    )
    custom_blacklist: list[str] = Field(
        default_factory=list
    )
    override_zone: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DeviceDNSOverrideUpdate(BaseModel):

    enabled: bool | None = None
    custom_sources: list[str] | None = None
    blocked_sources: list[str] | None = None
    custom_whitelist: list[str] | None = Field(default=None, max_length=10000)
    custom_blacklist: list[str] | None = Field(default=None, max_length=10000)
    override_zone: bool | None = None

    @field_validator("custom_whitelist", "custom_blacklist", mode="before")
    @classmethod
    def _validate_domains(cls, v: list[str] | None) -> list[str] | None:
        return _canonical_domain_list(v)


class BlockDomainRequest(BaseModel):

    domain: str = Field(..., min_length=2, max_length=253)

    @field_validator("domain", mode="before")
    @classmethod
    def _normalise(cls, v: str) -> str:
        from .parsers import _normalize_domain_or_raise

        return _normalize_domain_or_raise(v)


CookieBannerMode = Literal["reject", "hide", "off"]
ThirdPartyCookieMode = Literal["block", "allow"]
StealthMode = Literal["generic", "all", "off"]
_SITE_LIST_MAX = 500


def _content_blocking_default(key: str, fallback: str) -> str:
    from ...core.config import _get_system_value

    return str(_get_system_value(key, fallback) or fallback).strip().lower()


def _c2_conf_int(key: str, fallback: int) -> int:
    from ...core.config import _get_system_value

    try:
        return int(_get_system_value(key, fallback, int))
    except (TypeError, ValueError):
        return fallback


def _default_lists() -> list[str]:
    from ...browser.filter_lists import system_conf_list_ids

    return system_conf_list_ids()


def _choice_default(key: str, fallback: str, allowed: tuple[str, ...]) -> str:
    value = _content_blocking_default(key, fallback)
    return value if value in allowed else fallback


class ContentBlockingRules(BaseModel):

    enabled: bool | None = None
    cookie_banners: CookieBannerMode | None = None
    third_party_cookies: ThirdPartyCookieMode | None = None
    stealth: StealthMode | None = None
    allow_site_pause: bool | None = None
    exempt_sites: list[str] = Field(default_factory=list, max_length=_SITE_LIST_MAX)
    third_party_cookie_sites: list[str] = Field(
        default_factory=list, max_length=_SITE_LIST_MAX
    )

    @field_validator("exempt_sites", "third_party_cookie_sites", mode="before")
    @classmethod
    def _validate_sites(cls, v: list[str] | None) -> list[str]:
        return _canonical_domain_list(v) or []

    def is_empty(self) -> bool:
        return not any(
            (
                self.enabled is not None,
                self.cookie_banners,
                self.third_party_cookies,
                self.stealth,
                self.allow_site_pause is not None,
                self.exempt_sites,
                self.third_party_cookie_sites,
            )
        )


class ContentBlockingDefaults(BaseModel):

    enabled: bool = Field(
        default_factory=lambda: _content_blocking_default(
            "BROWSER_CONTENT_BLOCKING_ENABLED", "true"
        )
        in ("1", "true", "yes", "on")
    )
    lists: list[str] = Field(default_factory=_default_lists, max_length=40)
    cookie_banners: CookieBannerMode = Field(
        default_factory=lambda: _choice_default(
            "BROWSER_COOKIE_BANNERS", "reject", ("reject", "hide", "off")
        )
    )
    third_party_cookies: ThirdPartyCookieMode = Field(
        default_factory=lambda: _choice_default(
            "BROWSER_THIRD_PARTY_COOKIES", "block", ("block", "allow")
        )
    )
    stealth: StealthMode = Field(
        default_factory=lambda: _choice_default(
            "BROWSER_ADBLOCK_STEALTH", "generic", ("generic", "all", "off")
        )
    )
    allow_site_pause: bool = True
    exempt_sites: list[str] = Field(default_factory=list, max_length=_SITE_LIST_MAX)
    third_party_cookie_sites: list[str] = Field(
        default_factory=list, max_length=_SITE_LIST_MAX
    )

    @field_validator("exempt_sites", "third_party_cookie_sites", mode="before")
    @classmethod
    def _validate_sites(cls, v: list[str] | None) -> list[str]:
        return _canonical_domain_list(v) or []

    @field_validator("lists")
    @classmethod
    def _validate_lists(cls, v: list[str]) -> list[str]:
        from ...browser.filter_lists import CATALOG, RESOURCES_ID

        unknown = [x for x in v if x not in CATALOG or x == RESOURCES_ID]
        if unknown:
            raise ValueError(f"Unknown filter lists: {', '.join(unknown)}")
        return list(dict.fromkeys(v))


class DNSFilterSettings(BaseModel):

    default_refresh_interval: int = Field(default=1440, ge=5, le=10080)
    max_list_size: int = Field(default=1000000, ge=1000)
    rpz_ttl: int = Field(default=300, ge=60, le=86400)
    log_blocked_queries: bool = True
    unbound_reload_command: str = "rc-service unbound reload"
    rpz_directory: str = "/var/lib/unbound/rpz"
    idn_homograph_action: str = Field(default="block", pattern="^(block|allow)$")
    safe_search_zones: list[str] = Field(default_factory=list)
    safe_search_device_uuids: list[str] = Field(default_factory=list)
    safe_search_usernames: list[str] = Field(default_factory=list)
    safe_search_roles: list[str] = Field(default_factory=list)
    safe_search_router_wide: bool = Field(default=False)
    safe_search_youtube_strict: bool = Field(default=False)
    content_blocking: ContentBlockingDefaults = Field(
        default_factory=ContentBlockingDefaults
    )
    c2_enabled: bool = Field(default=False)
    c2_window_seconds: int = Field(default=300, ge=30, le=3600)
    c2_subdomain_threshold: int = Field(default=200, ge=10, le=10000)
    c2_interval_enabled: bool = Field(default=True)
    c2_interval_min_samples: int = Field(default=8, ge=4, le=100)
    c2_interval_cv_threshold: float = Field(default=0.15, ge=0.0, le=1.0)
    c2_interval_min_seconds: float = Field(default=2.0, ge=0.1, le=86400.0)
    c2_interval_max_seconds: float = Field(default=3600.0, ge=1.0, le=86400.0)
    c2_interval_history_samples: int = Field(
        default_factory=lambda: _c2_conf_int("C2_INTERVAL_HISTORY_SAMPLES", 16),
        ge=4,
        le=256,
    )
    c2_interval_history_max_age_seconds: int = Field(
        default_factory=lambda: _c2_conf_int(
            "C2_INTERVAL_HISTORY_MAX_AGE_SECONDS", 86400
        ),
        ge=300,
        le=7 * 86400,
    )
    doh_block_zones: list[str] = Field(default_factory=list)


class DNSFilterSettingsUpdate(BaseModel):

    default_refresh_interval: int | None = Field(default=None, ge=5, le=10080)
    max_list_size: int | None = Field(default=None, ge=1000)
    rpz_ttl: int | None = Field(default=None, ge=60, le=86400)
    log_blocked_queries: bool | None = None
    idn_homograph_action: str | None = Field(default=None, pattern="^(block|allow)$")
    safe_search_zones: list[str] | None = Field(default=None)
    safe_search_device_uuids: list[str] | None = Field(default=None)
    safe_search_usernames: list[str] | None = Field(default=None)
    safe_search_roles: list[str] | None = Field(default=None)
    safe_search_router_wide: bool | None = Field(default=None)
    safe_search_youtube_strict: bool | None = Field(default=None)
    content_blocking: ContentBlockingDefaults | None = None
    c2_enabled: bool | None = None
    c2_window_seconds: int | None = Field(default=None, ge=30, le=3600)
    c2_subdomain_threshold: int | None = Field(default=None, ge=10, le=10000)
    c2_interval_enabled: bool | None = None
    c2_interval_min_samples: int | None = Field(default=None, ge=4, le=100)
    c2_interval_cv_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    c2_interval_min_seconds: float | None = Field(default=None, ge=0.1, le=86400.0)
    c2_interval_max_seconds: float | None = Field(default=None, ge=1.0, le=86400.0)
    c2_interval_history_samples: int | None = Field(default=None, ge=4, le=256)
    c2_interval_history_max_age_seconds: int | None = Field(
        default=None, ge=300, le=7 * 86400
    )
    doh_block_zones: list[str] | None = Field(default=None)


class DomainLookupResult(BaseModel):

    domain: str
    blocked: bool
    whitelisted: bool
    source: str | None = None
    matched_entry: str | None = None
    matched_source_name: str | None = Field(default=None, exclude=True)
    zone_id: str | None = None
    device_override: bool = False
    per_zone: list[dict] = Field(default_factory=list)
    note: str | None = None


class DNSFilterStatistics(BaseModel):

    total_sources: int = 0
    active_sources: int = 0
    total_domains: int = 0
    total_blocked_domains: int = 0
    total_allowed_domains: int = 0
    custom_rules: int = 0
    zones_configured: int = 0
    device_overrides: int = 0
    last_refresh: datetime | None = None
    queries_blocked_24h: int = 0


class CachedDomainList(BaseModel):

    source_id: str
    domains: list[str]
    domain_count: int
    refreshed_at: datetime
    expires_at: datetime


class DomainCategory(str, Enum):

    MALWARE = "malware"
    PHISHING = "phishing"
    RANSOMWARE = "ransomware"
    CRYPTOJACKING = "cryptojacking"

    ADULT = "adult"
    GAMBLING = "gambling"
    DRUGS = "drugs"
    VIOLENCE = "violence"
    WEAPONS = "weapons"
    DATING = "dating"

    SOCIAL_NETWORKS = "social_networks"
    STREAMING = "streaming"
    GAMES = "games"
    SHOPPING = "shopping"
    NEWS = "news"

    ADVERTISING = "advertising"
    TRACKER = "tracker"

    AUDIO_VIDEO = "audio_video"
    FORUMS = "forums"
    WEBMAIL = "webmail"
    CHAT = "chat"
    VPN = "vpn"
    MIXED_ADULT = "mixed_adult"
    WAREZ = "warez"
    P2P = "p2p"
    HACKING = "hacking"
    REDIRECT = "redirect"

    CUSTOM = "custom"


class CategorySourceFormat(str, Enum):

    UT1 = "ut1"
    HOSTS = "hosts"
    TXT = "txt"
    RPZ = "rpz"
    JSON = "json"
    ADBLOCK = "adblock"
    MF_REGISTER = "mf_register"


class CategorySource(BaseModel):

    source_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    category: DomainCategory
    name: str
    source_url: str
    source_format: CategorySourceFormat = CategorySourceFormat.UT1
    refresh_hours: int = Field(default=24, ge=1, le=168)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)
    domain_count: int = 0
    last_refresh: datetime | None = None
    last_error: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("source_url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return _validate_source_url(v)


class CategorySourceCreate(BaseModel):

    category: DomainCategory
    name: str
    source_url: str
    source_format: CategorySourceFormat = CategorySourceFormat.UT1
    refresh_hours: int = Field(default=24, ge=1, le=168)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)

    @field_validator("source_url")
    @classmethod
    def validate_url(cls, v: str | None) -> str | None:
        if v is None:
            return v
        return _validate_source_url(v, report_empty=False)


class CategorySourceUpdate(BaseModel):

    name: str | None = None
    source_url: str | None = None
    source_format: CategorySourceFormat | None = None
    refresh_hours: int | None = Field(default=None, ge=1, le=168)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)

    @field_validator("source_url")
    @classmethod
    def validate_url(cls, v: str | None) -> str | None:
        if v is None:
            return v
        return _validate_source_url(v, report_empty=False)


class CategoryAction(str, Enum):

    BLOCK = "block"
    ALLOW = "allow"
    LOG_ONLY = "log_only"
    INHERIT = "inherit"


from ...auth.models import (  # noqa: E402, F401
    TimeRange,
    WeeklySchedule,
)


class CategoryRule(BaseModel):

    category: DomainCategory
    action: CategoryAction = CategoryAction.INHERIT
    schedule: WeeklySchedule | None = None
    comment: str | None = None

    @field_validator("action")
    @classmethod
    def validate_action_is_implemented(cls, v: CategoryAction) -> CategoryAction:
        if v == CategoryAction.LOG_ONLY:
            raise ValueError(
                "CategoryAction.LOG_ONLY is not yet enforced by the DNS "
                "resolver and would silently behave as if no rule were set. "
                "Use BLOCK or INHERIT until LOG_ONLY enforcement ships."
            )
        return v


class OverrideDirection(str, Enum):

    BOTH = "both"
    RESTRICTIVE_ONLY = "restrictive_only"
    PERMISSIVE_ONLY = "permissive_only"


class DomainFilterPolicy(BaseModel):

    policy_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    description: str | None = None
    priority: int = Field(default=100, ge=1, le=1000)
    category_rules: list[CategoryRule] = Field(default_factory=list)
    custom_whitelist: list[str] = Field(
        default_factory=list, max_length=1000
    )
    custom_blacklist: list[str] = Field(
        default_factory=list, max_length=1000
    )
    is_template: bool = False
    safe_search: bool = False
    content_blocking: ContentBlockingRules | None = None
    allow_device_override: bool = True
    allow_user_override: bool = True
    override_direction: OverrideDirection = OverrideDirection.BOTH
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Policy name cannot be empty")
        if len(v) > 100:
            raise ValueError("Policy name must be <= 100 characters")
        return v.strip()


class DomainFilterPolicyCreate(BaseModel):

    name: str
    description: str | None = None
    priority: int = Field(default=100, ge=1, le=1000)
    category_rules: list[CategoryRule] = Field(default_factory=list)
    custom_whitelist: list[str] = Field(default_factory=list, max_length=1000)
    custom_blacklist: list[str] = Field(default_factory=list, max_length=1000)
    is_template: bool = False
    safe_search: bool = False
    content_blocking: ContentBlockingRules | None = None
    allow_device_override: bool = True
    allow_user_override: bool = True
    override_direction: OverrideDirection = OverrideDirection.BOTH

    @field_validator("custom_whitelist", "custom_blacklist", mode="before")
    @classmethod
    def _validate_custom_domains(cls, v: list[str] | None) -> list[str] | None:
        return _canonical_domain_list(v)


class DomainFilterPolicyUpdate(BaseModel):

    name: str | None = None
    description: str | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    category_rules: list[CategoryRule] | None = None
    custom_whitelist: list[str] | None = Field(default=None, max_length=1000)
    custom_blacklist: list[str] | None = Field(default=None, max_length=1000)
    is_template: bool | None = None
    safe_search: bool | None = None
    content_blocking: ContentBlockingRules | None = None
    allow_device_override: bool | None = None
    allow_user_override: bool | None = None
    override_direction: OverrideDirection | None = None
    enabled: bool | None = None

    @field_validator("custom_whitelist", "custom_blacklist", mode="before")
    @classmethod
    def _validate_custom_domains(cls, v: list[str] | None) -> list[str] | None:
        return _canonical_domain_list(v)


class PolicyAssignmentScope(str, Enum):

    ZONE = "zone"
    DEVICE = "device"
    USER = "user"
    ROLE = "role"
    ALL = "all"


_SCOPE_TARGET_FIELD = {
    PolicyAssignmentScope.ZONE: "zone_id",
    PolicyAssignmentScope.DEVICE: "device_uuid",
    PolicyAssignmentScope.USER: "username",
    PolicyAssignmentScope.ROLE: "role",
}


def _device_key(value: str, strict: bool) -> str:
    from .device_keys import normalize_device_key

    key = normalize_device_key(value)
    if key:
        return key
    if strict:
        raise ValueError(f"Not a device UUID or MAC address: {value!r}")
    return value


def _validate_assignment_scope(
    model: "PolicyAssignment | PolicyAssignmentCreate", strict: bool = False
):
    scope_fields = [model.zone_id, model.device_uuid, model.username, model.role]
    set_count = sum(1 for f in scope_fields if f is not None)
    if model.scope == PolicyAssignmentScope.ALL:
        if set_count:
            raise ValueError("An all-clients assignment names no target")
    elif set_count != 1:
        raise ValueError(
            "Exactly one scope field must be set: zone_id, device_uuid, "
            "username, or role"
        )
    expected = _SCOPE_TARGET_FIELD.get(model.scope)
    if expected and getattr(model, expected) is None:
        raise ValueError(f"{expected} is required for {model.scope.value} scope")
    if model.device_uuid is not None:
        model.device_uuid = _device_key(model.device_uuid, strict)
    if model.excluded_device_uuids:
        model.excluded_device_uuids = list(
            dict.fromkeys(
                _device_key(d.strip(), strict)
                for d in model.excluded_device_uuids
                if d.strip()
            )
        )
    if model.excluded_usernames:
        model.excluded_usernames = list(
            dict.fromkeys(u.strip() for u in model.excluded_usernames if u.strip())
        )
    if model.scope == PolicyAssignmentScope.DEVICE and (
        model.excluded_device_uuids or model.excluded_usernames
    ):
        raise ValueError("A device-scope assignment cannot carry exceptions")
    if model.scope == PolicyAssignmentScope.USER and model.excluded_usernames:
        raise ValueError(
            "A user-scope assignment can only exempt devices, not other users"
        )
    if (
        model.scope == PolicyAssignmentScope.USER
        and model.username
        and model.username in model.excluded_usernames
    ):
        raise ValueError("An assignment cannot exempt its own target")
    return model


class PolicyAssignment(BaseModel):

    assignment_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    policy_id: str
    scope: PolicyAssignmentScope
    zone_id: str | None = None
    device_uuid: str | None = None
    username: str | None = None
    role: str | None = None
    excluded_device_uuids: list[str] = Field(default_factory=list)
    excluded_usernames: list[str] = Field(default_factory=list)
    allow_device_override: bool = True
    allow_user_override: bool = True
    override_direction: OverrideDirection = OverrideDirection.BOTH
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str | None = None

    @model_validator(mode="after")
    def validate_single_scope(self):
        return _validate_assignment_scope(self)

    def exempts(self, device_uuid: str | None, username: str | None) -> bool:
        if device_uuid and device_uuid in self.excluded_device_uuids:
            return True
        return bool(username and username in self.excluded_usernames)


def dns_policy_definition_digest(record: dict) -> str:
    encoded = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return sha256(encoded.encode()).hexdigest()


class PolicyAssignmentCreate(BaseModel):

    policy_id: str
    scope: PolicyAssignmentScope
    zone_id: str | None = None
    device_uuid: str | None = None
    username: str | None = None
    role: str | None = None
    excluded_device_uuids: list[str] = Field(default_factory=list)
    excluded_usernames: list[str] = Field(default_factory=list)
    allow_device_override: bool = True
    allow_user_override: bool = True
    override_direction: OverrideDirection = OverrideDirection.BOTH
    _expected_revision: str | None = PrivateAttr(default=None)
    _expected_policy_digest: str | None = PrivateAttr(default=None)
    _restored_enabled: bool | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def validate_single_scope(self):
        return _validate_assignment_scope(self, strict=True)


class EffectiveCategoryRule(BaseModel):

    category: DomainCategory
    action: CategoryAction
    source_policy_id: str
    source_scope: PolicyAssignmentScope
    schedule: WeeklySchedule | None = None


class EffectivePolicy(BaseModel):

    zone_id: str | None = None
    device_uuid: str | None = None
    username: str | None = None
    roles: list[str] = Field(default_factory=list)
    category_rules: dict[str, EffectiveCategoryRule] = Field(default_factory=dict)
    whitelist_domains: list[str] = Field(default_factory=list)
    blacklist_domains: list[str] = Field(default_factory=list)
    policies_applied: list[str] = Field(default_factory=list)
    exempted_from: list[str] = Field(default_factory=list)
    policy_names: dict[str, str] = Field(default_factory=dict)


class CategoryStatistics(BaseModel):

    category: DomainCategory
    id: str | None = None
    name: str | None = None
    description: str | None = None
    domain_count: int = 0
    source_count: int = 0
    enabled_sources: int = 0
    last_refresh: datetime | None = None


class CategoryListStatistics(BaseModel):

    categories: list[CategoryStatistics] = Field(default_factory=list)
    total_domains: int = 0
    total_sources: int = 0


class PolicyStatistics(BaseModel):

    total_policies: int = 0
    template_policies: int = 0
    zone_assignments: int = 0
    device_assignments: int = 0
    user_assignments: int = 0
    role_assignments: int = 0
    global_assignments: int = 0


class EnhancedDomainLookupResult(BaseModel):

    domain: str
    blocked: bool
    whitelisted: bool
    category: DomainCategory | None = None
    action: CategoryAction | None = None
    source_policy_id: str | None = None
    source_policy_name: str | None = None
    source_scope: PolicyAssignmentScope | None = None
    schedule_active: bool = True
    zone_id: str | None = None
    device_uuid: str | None = None
    username: str | None = None


class ConditionalRuleStatus(str, Enum):

    ACTIVE = "active"
    DEACTIVATING = "deactivating"
    EXPIRED = "expired"
    DISABLED = "disabled"


class ConditionalRuleMode(str, Enum):

    ALWAYS = "always"
    TRIGGERED = "triggered"


def _validate_port_specs(v: list[str]) -> list[str]:
    validated: list[str] = []
    for raw in v:
        spec = raw.strip()
        if not spec:
            continue
        parts = spec.split(":")
        if len(parts) > 2:
            raise ValueError(f"Invalid port spec (too many ':'): {spec}")
        try:
            nums = [int(p) for p in parts]
        except ValueError:
            raise ValueError(f"Invalid port spec (non-numeric): {spec}")
        if any(n < 1 or n > 65535 for n in nums):
            raise ValueError(f"Port out of range 1-65535: {spec}")
        if len(nums) == 2 and nums[0] > nums[1]:
            raise ValueError(f"Port range start > end: {spec}")
        validated.append(":".join(str(n) for n in nums))
    return validated


def _rule_usernames(v: list[str] | None) -> list[str] | None:
    if v is None:
        return None
    for name in v:
        if not re.fullmatch(_ASSIGNMENT_USERNAME_RE, name):
            raise ValueError("Invalid username")
    return list(dict.fromkeys(v))


class ConditionalRule(BaseModel):

    rule_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    trigger_domains: list[str] = Field(default_factory=list, max_length=10000)
    blocked_domains: list[str] = Field(default_factory=list, max_length=10000)
    blocked_ports_tcp: list[str] = Field(default_factory=list, max_length=64)
    blocked_ports_udp: list[str] = Field(default_factory=list, max_length=64)
    timeout_minutes: int = Field(default=15, ge=1, le=1440)
    mode: ConditionalRuleMode = ConditionalRuleMode.TRIGGERED
    zone_ids: list[str] = Field(default_factory=list)
    device_ids: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list, max_length=256)
    enabled: bool = True
    is_preset: bool = False
    schedule: WeeklySchedule | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Rule name cannot be empty")
        if len(v) > 100:
            raise ValueError("Rule name must be <= 100 characters")
        return v.strip()

    @field_validator("trigger_domains", "blocked_domains")
    @classmethod
    def validate_domains(cls, v: list[str]) -> list[str]:
        return _stored_domain_list(v)  # type: ignore[return-value]

    @field_validator("usernames")
    @classmethod
    def validate_usernames(cls, v: list[str]) -> list[str]:
        return _rule_usernames(v)  # type: ignore[return-value]

    @field_validator("blocked_ports_tcp", "blocked_ports_udp")
    @classmethod
    def validate_ports(cls, v: list[str]) -> list[str]:
        return _validate_port_specs(v)


_CONTROL_FREE_TEXT_RE = r"^[^\x00-\x1f\x7f]+$"


class ConditionalPresetScope(BaseModel):

    device_ids: list[str] = Field(default_factory=list, max_length=256)
    usernames: list[str] = Field(default_factory=list, max_length=256)

    @field_validator("usernames")
    @classmethod
    def validate_usernames(cls, v: list[str]) -> list[str]:
        return _rule_usernames(v)  # type: ignore[return-value]


class ConditionalRuleCreate(BaseModel):

    name: str = Field(..., min_length=1, max_length=100, pattern=_CONTROL_FREE_TEXT_RE)
    description: str | None = Field(default=None, max_length=500)
    trigger_domains: list[str] = Field(default_factory=list, max_length=10000)
    blocked_domains: list[str] = Field(default_factory=list, max_length=10000)
    blocked_ports_tcp: list[str] = Field(default_factory=list, max_length=64)
    blocked_ports_udp: list[str] = Field(default_factory=list, max_length=64)
    timeout_minutes: int = Field(default=15, ge=1, le=1440)
    mode: ConditionalRuleMode = ConditionalRuleMode.TRIGGERED
    zone_ids: list[str] = Field(default_factory=list)
    device_ids: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list, max_length=256)
    enabled: bool = True
    schedule: WeeklySchedule | None = None

    @field_validator("trigger_domains", "blocked_domains")
    @classmethod
    def validate_domains(cls, v: list[str]) -> list[str]:
        return _conditional_domain_list(v)  # type: ignore[return-value]

    @field_validator("usernames")
    @classmethod
    def validate_usernames(cls, v: list[str]) -> list[str]:
        return _rule_usernames(v)  # type: ignore[return-value]

    @field_validator("blocked_ports_tcp", "blocked_ports_udp")
    @classmethod
    def validate_ports(cls, v: list[str]) -> list[str]:
        return _validate_port_specs(v)

    @model_validator(mode="after")
    def validate_no_domain_overlap(self):
        if self.trigger_domains and self.blocked_domains:
            overlap = set(self.trigger_domains) & set(self.blocked_domains)
            if overlap:
                raise ValueError(
                    f"Domains cannot appear in both trigger_domains and "
                    f"blocked_domains: {', '.join(sorted(overlap))}"
                )
        return self


class ConditionalRuleUpdate(BaseModel):

    name: str | None = Field(
        default=None, min_length=1, max_length=100, pattern=_CONTROL_FREE_TEXT_RE
    )
    description: str | None = None
    trigger_domains: list[str] | None = Field(default=None, max_length=10000)
    blocked_domains: list[str] | None = Field(default=None, max_length=10000)
    blocked_ports_tcp: list[str] | None = Field(default=None, max_length=64)
    blocked_ports_udp: list[str] | None = Field(default=None, max_length=64)
    timeout_minutes: int | None = Field(default=None, ge=1, le=1440)
    mode: ConditionalRuleMode | None = None
    zone_ids: list[str] | None = None
    device_ids: list[str] | None = None
    usernames: list[str] | None = Field(default=None, max_length=256)
    enabled: bool | None = None
    schedule: WeeklySchedule | None = None

    @field_validator("trigger_domains", "blocked_domains")
    @classmethod
    def validate_domains(cls, v: list[str] | None) -> list[str] | None:
        return _conditional_domain_list(v)

    @field_validator("usernames")
    @classmethod
    def validate_usernames(cls, v: list[str] | None) -> list[str] | None:
        return _rule_usernames(v)

    @field_validator("blocked_ports_tcp", "blocked_ports_udp")
    @classmethod
    def validate_ports(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _validate_port_specs(v)

    @model_validator(mode="after")
    def validate_no_domain_overlap(self):
        if self.trigger_domains is not None and self.blocked_domains is not None:
            overlap = set(self.trigger_domains) & set(self.blocked_domains)
            if overlap:
                raise ValueError(
                    f"Domains cannot appear in both trigger_domains and "
                    f"blocked_domains: {', '.join(sorted(overlap))}"
                )
        return self


class ConditionalActivation(BaseModel):

    activation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str
    rule_name: str
    zone_id: str
    device_id: str | None = None
    source_ip: str
    subject: str | None = None
    username: str | None = None
    device_mac: str | None = None
    source_addresses: list[str] = Field(default_factory=list)
    trigger_domain: str
    activated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    status: ConditionalRuleStatus = ConditionalRuleStatus.ACTIVE

    iptables_chain: str | None = None
    blocked_ips_v4: list[str] = Field(default_factory=list)
    blocked_ips_v6: list[str] = Field(default_factory=list)

    iptables_port_chain: str | None = None

    @field_validator("source_ip")
    @classmethod
    def validate_source_ip(cls, v: str) -> str:
        if v == "manual":
            return v
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
        return v


__all__ = [
    "ListFormat",
    "ListType",
    "OverrideMode",
    "SourceStatus",
    "SourceCategory",
    "DNSListSource",
    "DNSListSourceCreate",
    "DNSListSourceUpdate",
    "CustomDomain",
    "CustomDomainCreate",
    "CustomDomainBulkCreate",
    "CustomDomainList",
    "CustomDomainListCreate",
    "CustomDomainListUpdate",
    "CustomListAssignmentScope",
    "CustomListAction",
    "CustomListAssignment",
    "CustomListAssignmentCreate",
    "ZoneDNSAssignment",
    "ZoneDNSAssignmentUpdate",
    "DeviceDNSOverride",
    "DeviceDNSOverrideUpdate",
    "DNSFilterSettings",
    "DNSFilterSettingsUpdate",
    "DomainLookupResult",
    "DNSFilterStatistics",
    "CachedDomainList",
    "DomainCategory",
    "CategorySourceFormat",
    "CategoryAction",
    "OverrideDirection",
    "PolicyAssignmentScope",
    "CategorySource",
    "CategorySourceCreate",
    "CategorySourceUpdate",
    "WeeklySchedule",
    "CategoryRule",
    "DomainFilterPolicy",
    "DomainFilterPolicyCreate",
    "DomainFilterPolicyUpdate",
    "PolicyAssignment",
    "PolicyAssignmentCreate",
    "EffectiveCategoryRule",
    "EffectivePolicy",
    "CategoryStatistics",
    "CategoryListStatistics",
    "PolicyStatistics",
    "EnhancedDomainLookupResult",
    "ConditionalRuleStatus",
    "ConditionalRule",
    "ConditionalRuleCreate",
    "ConditionalRuleUpdate",
    "ConditionalActivation",
]
