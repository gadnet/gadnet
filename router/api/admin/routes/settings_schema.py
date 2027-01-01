#!/usr/bin/env python3

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from api.core.config import _FAQ_PAGE_PATH_DEFAULT, _WEBPUSH_PAGE_PATH_DEFAULT
from api.i18n import N_, _

_URL_FORBIDDEN_CHARS = frozenset('"$`\\\n\r\0')

SectionId = Literal[
    "interface",
    "security_rate_limits",
    "security_sessions",
    "security_password",
    "family_dns",
    "privacy",
    "logging",
    "updates",
    "remote_access",
    "threat_intel",
    "ssh_access",
    "notifications",
    "alerts",
    "system_info",
    "voice_assistant",
]


@dataclass(frozen=True)
class SettingField:

    key: str
    section: SectionId
    label_key: str
    description_key: str
    field_type: Literal["bool", "int", "string", "enum", "rate"]
    default: Any
    validator: Callable[[Any], str]
    requires_restart: bool = False
    hot_reload_channel: str | None = None
    choices: tuple[str, ...] = field(default_factory=tuple)
    value_type: type = str
    min_value: int | None = None
    max_value: int | None = None
    group: str | None = None
    lock_for: str | None = None


def _validate_bool(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str) and value.strip().lower() in {
        "true",
        "false",
        "1",
        "0",
        "yes",
        "no",
    }:
        return "true" if value.strip().lower() in {"true", "1", "yes"} else "false"
    raise ValueError(_("Must be true or false."))


def _make_int_validator(
    minimum: int | None, maximum: int | None
) -> Callable[[Any], str]:
    def _validate(value: Any) -> str:
        try:
            iv = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(_("Must be an integer.")) from exc
        if minimum is not None and iv < minimum:
            raise ValueError(_("Must be ≥ %(min)s.") % {"min": minimum})
        if maximum is not None and iv > maximum:
            raise ValueError(_("Must be ≤ %(max)s.") % {"max": maximum})
        return str(iv)

    return _validate


_RATE_RE = re.compile(
    r"^\s*(\d+)\s*/\s*(second|sec|minute|min|hour|hr|day)\s*$",
    re.IGNORECASE,
)


def _validate_rate(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(_("Rate must be a string like '10/minute'."))
    m = _RATE_RE.match(value)
    if not m:
        raise ValueError(
            _("Use '<count>/<window>' (e.g. '10/minute', '2000/minute', '30/hour')."),
        )
    count, window = m.group(1), m.group(2).lower()
    window_map = {
        "sec": "second",
        "second": "second",
        "min": "minute",
        "minute": "minute",
        "hr": "hour",
        "hour": "hour",
        "day": "day",
    }
    return f"{int(count)}/{window_map[window]}"


def _make_enum_validator(choices: tuple[str, ...]) -> Callable[[Any], str]:
    lowered = tuple(c.lower() for c in choices)

    def _validate(value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError(_("Must be a string."))
        v = value.strip().lower()
        if v not in lowered:
            raise ValueError(
                _("Allowed values: %(values)s.") % {"values": ", ".join(choices)},
            )
        return choices[lowered.index(v)]

    return _validate


def _validate_https_url(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(_("Must be a URL."))
    v = value.strip()
    if any(c in v for c in _URL_FORBIDDEN_CHARS) or any(c.isspace() for c in v):
        raise ValueError(_("URL contains characters that are not allowed."))
    parts = urlsplit(v)
    if parts.scheme != "https":
        raise ValueError(_("Must start with https://"))
    if not parts.netloc or not parts.hostname:
        raise ValueError(_("Must be a complete URL."))
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(_("Credentials in the URL are not allowed."))
    return v


def _validate_relay_url(value: Any) -> str:
    from api.browser.remote_config import normalise_relay_url

    canonical = normalise_relay_url(value)
    if canonical is None:
        raise ValueError(
            _("Use wss://host[:port][/path] without credentials, query or " "fragment.")
        )
    return canonical


_HHMM_RE = re.compile(r"^\s*([01]?\d|2[0-3]):([0-5]\d)\s*$")


def _validate_hhmm(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(_("Must be a time like 03:10."))
    m = _HHMM_RE.match(value)
    if not m:
        raise ValueError(_("Use HH:MM (24-hour), e.g. 03:10."))
    return f"{int(m.group(1)):02d}:{m.group(2)}"


SETTINGS_FIELDS: dict[str, SettingField] = {
    "FAMILY_DNS_ENABLED": SettingField(
        key="FAMILY_DNS_ENABLED",
        section="family_dns",
        label_key=N_("Enable DNS protection away from home"),
        description_key=N_(
            "Turning this off stops invitations and revokes existing phone access. "
            "Revocation is retried when the Family DNS service is unreachable."
        ),
        field_type="bool",
        default=False,
        validator=_validate_bool,
        value_type=bool,
    ),
    "UI_LANGUAGE": SettingField(
        key="UI_LANGUAGE",
        section="interface",
        label_key=N_("Interface language"),
        description_key=N_(
            "Language of every router page: the setup portal, the setup "
            "wizard and this admin panel. The browser's language is ignored."
        ),
        field_type="enum",
        default="en",
        validator=_make_enum_validator(("en", "pl")),
        choices=("en", "pl"),
        requires_restart=True,
    ),
    "UPDATE_ENABLED": SettingField(
        key="UPDATE_ENABLED",
        section="updates",
        label_key=N_("Enable system updates"),
        description_key=N_(
            "Off: the device never contacts the release server and never "
            "installs anything. The panel still shows what is installed."
        ),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "UPDATE_MANIFEST_URL": SettingField(
        key="UPDATE_MANIFEST_URL",
        section="updates",
        label_key=N_("Update server"),
        description_key=N_(
            "Signed release manifest URL. Authenticity is proven against a "
            "key built into the image, not against this address, so pointing "
            "it elsewhere cannot install an untrusted update."
        ),
        field_type="string",
        default="https://updates.gadnet.pl/v1/manifest.json",
        validator=_validate_https_url,
        requires_restart=True,
    ),
    "UPDATE_CHANNEL": SettingField(
        key="UPDATE_CHANNEL",
        section="updates",
        label_key=N_("Release channel"),
        description_key=N_("Which channel of the manifest this device follows."),
        field_type="enum",
        default="stable",
        validator=_make_enum_validator(("stable", "beta")),
        choices=("stable", "beta"),
        requires_restart=True,
    ),
    "UPDATE_KEYSET_ENABLED": SettingField(
        key="UPDATE_KEYSET_ENABLED",
        section="updates",
        label_key="Accept new release signing keys automatically",
        description_key=(
            "Lets the router learn a replacement signing key from a document "
            "signed by the key it already trusts, so a key rotation does not "
            "need a new image on every device. It never accepts a key it "
            "cannot trace back to one it already has."
        ),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "UPDATE_AUTO_SECURITY": SettingField(
        key="UPDATE_AUTO_SECURITY",
        section="updates",
        label_key=N_("Install security updates automatically"),
        description_key=N_(
            "Security releases install themselves in the maintenance window. "
            "Turning this off leaves known-exploitable code running until "
            "someone clicks Install."
        ),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "UPDATE_AUTO_FEATURE": SettingField(
        key="UPDATE_AUTO_FEATURE",
        section="updates",
        label_key=N_("Install feature updates automatically"),
        description_key=N_(
            "Off by default: feature releases wait for an explicit click."
        ),
        field_type="bool",
        default=False,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "UPDATE_AUTO_REBOOT": SettingField(
        key="UPDATE_AUTO_REBOOT",
        section="updates",
        label_key=N_("Reboot automatically when required"),
        description_key=N_(
            "Some package upgrades only take effect after a restart. On: the "
            "device reboots itself inside the maintenance window. Off: it "
            "shows a 'restart required' notice and waits. Upgrades to the C "
            "library or BusyBox never apply automatically either way."
        ),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "UPDATE_WINDOW_START": SettingField(
        key="UPDATE_WINDOW_START",
        section="updates",
        label_key=N_("Maintenance window starts"),
        description_key=N_(
            "Local time, HH:MM. Keep the window between the nightly backup "
            "and 04:00 so it does not overlap the daily overlay commit."
        ),
        field_type="string",
        default="03:10",
        validator=_validate_hhmm,
        requires_restart=True,
    ),
    "UPDATE_WINDOW_END": SettingField(
        key="UPDATE_WINDOW_END",
        section="updates",
        label_key=N_("Maintenance window ends"),
        description_key=N_("Local time, HH:MM."),
        field_type="string",
        default="03:50",
        validator=_validate_hhmm,
        requires_restart=True,
    ),
    "RATE_LIMIT_LOGIN": SettingField(
        key="RATE_LIMIT_LOGIN",
        section="security_rate_limits",
        label_key=N_("Login rate limit"),
        description_key=N_(
            "Maximum login attempts per source IP. Format: '<count>/<window>'."
        ),
        field_type="rate",
        default="10/minute",
        validator=_validate_rate,
        hot_reload_channel="config:changed:RATE_LIMIT_LOGIN",
    ),
    "RATE_LIMIT_API": SettingField(
        key="RATE_LIMIT_API",
        section="security_rate_limits",
        label_key=N_("General API rate limit"),
        description_key=N_(
            "Per-IP ceiling for admin-API requests. Multi-tab dashboards burn "
            "hundreds of tokens/min — size generously."
        ),
        field_type="rate",
        default="2000/minute",
        validator=_validate_rate,
        hot_reload_channel="config:changed:RATE_LIMIT_API",
    ),
    "RATE_LIMIT_REFRESH": SettingField(
        key="RATE_LIMIT_REFRESH",
        section="security_rate_limits",
        label_key=N_("Token refresh rate limit"),
        description_key=N_(
            "Per-IP ceiling for POST /auth/refresh. Refresh is a benign session "
            "keepalive, not a login attempt — keep it well above the login limit "
            "so multi-tab admin sessions never trip it. Format: '<count>/<window>'."
        ),
        field_type="rate",
        default="60/minute",
        validator=_validate_rate,
        hot_reload_channel="config:changed:RATE_LIMIT_REFRESH",
    ),
    "RATE_LIMIT_WIFI_CONFIG": SettingField(
        key="RATE_LIMIT_WIFI_CONFIG",
        section="security_rate_limits",
        label_key=N_("WiFi config endpoint rate limit"),
        description_key=N_("Rate limit for /admin/api/wifi/* writes."),
        field_type="rate",
        default="30/hour",
        validator=_validate_rate,
        hot_reload_channel="config:changed:RATE_LIMIT_WIFI_CONFIG",
    ),
    "CSRF_RATE_LIMIT_MAX": SettingField(
        key="CSRF_RATE_LIMIT_MAX",
        section="security_rate_limits",
        label_key=N_("CSRF token requests (max per window)"),
        description_key=N_(
            "Max /auth/csrf-token mints per source IP within "
            "CSRF_RATE_LIMIT_WINDOW seconds."
        ),
        field_type="int",
        default=2000,
        validator=_make_int_validator(10, 100000),
        hot_reload_channel="config:changed:CSRF_RATE_LIMIT_MAX",
        value_type=int,
        min_value=10,
        max_value=100000,
    ),
    "CSRF_RATE_LIMIT_WINDOW": SettingField(
        key="CSRF_RATE_LIMIT_WINDOW",
        section="security_rate_limits",
        label_key=N_("CSRF rate-limit window (seconds)"),
        description_key=N_("Sliding window length for CSRF_RATE_LIMIT_MAX."),
        field_type="int",
        default=60,
        validator=_make_int_validator(5, 3600),
        hot_reload_channel="config:changed:CSRF_RATE_LIMIT_WINDOW",
        value_type=int,
        min_value=5,
        max_value=3600,
    ),
    "SESSION_TIMEOUT_MINUTES": SettingField(
        key="SESSION_TIMEOUT_MINUTES",
        section="security_sessions",
        label_key=N_("Session idle timeout (minutes)"),
        description_key=N_(
            "Inactivity timeout before the JWT session is considered idle."
        ),
        field_type="int",
        default=30,
        validator=_make_int_validator(5, 1440),
        hot_reload_channel="config:changed:SESSION_TIMEOUT_MINUTES",
        value_type=int,
        min_value=5,
        max_value=1440,
    ),
    "SESSION_REFRESH_MINUTES": SettingField(
        key="SESSION_REFRESH_MINUTES",
        section="security_sessions",
        label_key=N_("Session refresh interval (minutes)"),
        description_key=N_("How often a live session is silently refreshed."),
        field_type="int",
        default=15,
        validator=_make_int_validator(1, 720),
        hot_reload_channel="config:changed:SESSION_REFRESH_MINUTES",
        value_type=int,
        min_value=1,
        max_value=720,
    ),
    "SESSION_ABSOLUTE_TIMEOUT_SECONDS": SettingField(
        key="SESSION_ABSOLUTE_TIMEOUT_SECONDS",
        section="security_sessions",
        label_key=N_("Absolute session lifetime (seconds)"),
        description_key=N_(
            "Maximum total session lifetime regardless of activity. "
            "Re-authentication required when reached."
        ),
        field_type="int",
        default=28800,
        validator=_make_int_validator(900, 604800),
        hot_reload_channel="config:changed:SESSION_ABSOLUTE_TIMEOUT_SECONDS",
        value_type=int,
        min_value=900,
        max_value=604800,
    ),
    "SESSION_LIMIT_ADMIN": SettingField(
        key="SESSION_LIMIT_ADMIN",
        section="security_sessions",
        label_key=N_("Concurrent sessions per admin"),
        description_key=N_("Maximum concurrent sessions for the admin role."),
        field_type="int",
        default=5,
        validator=_make_int_validator(1, 50),
        hot_reload_channel="config:changed:SESSION_LIMIT_ADMIN",
        value_type=int,
        min_value=1,
        max_value=50,
    ),
    "SESSION_LIMIT_USER": SettingField(
        key="SESSION_LIMIT_USER",
        section="security_sessions",
        label_key=N_("Concurrent sessions per user"),
        description_key=N_("Maximum concurrent sessions for the user role."),
        field_type="int",
        default=3,
        validator=_make_int_validator(1, 20),
        hot_reload_channel="config:changed:SESSION_LIMIT_USER",
        value_type=int,
        min_value=1,
        max_value=20,
    ),
    "MIN_PASSWORD_LENGTH": SettingField(
        key="MIN_PASSWORD_LENGTH",
        section="security_password",
        label_key=N_("Minimum password length"),
        description_key=N_("Lower bound enforced on every new password."),
        field_type="int",
        default=12,
        validator=_make_int_validator(8, 128),
        requires_restart=True,
        value_type=int,
        min_value=8,
        max_value=128,
    ),
    "MAX_PASSWORD_LENGTH": SettingField(
        key="MAX_PASSWORD_LENGTH",
        section="security_password",
        label_key=N_("Maximum password length"),
        description_key=N_("Upper bound enforced on every new password."),
        field_type="int",
        default=128,
        validator=_make_int_validator(16, 1024),
        requires_restart=True,
        value_type=int,
        min_value=16,
        max_value=1024,
    ),
    "PASSWORD_REQUIRE_UPPER": SettingField(
        key="PASSWORD_REQUIRE_UPPER",
        section="security_password",
        label_key=N_("Require uppercase letter"),
        description_key=N_("Reject passwords without at least one uppercase letter."),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        requires_restart=True,
        value_type=bool,
    ),
    "PASSWORD_REQUIRE_LOWER": SettingField(
        key="PASSWORD_REQUIRE_LOWER",
        section="security_password",
        label_key=N_("Require lowercase letter"),
        description_key=N_("Reject passwords without at least one lowercase letter."),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        requires_restart=True,
        value_type=bool,
    ),
    "PASSWORD_REQUIRE_DIGIT": SettingField(
        key="PASSWORD_REQUIRE_DIGIT",
        section="security_password",
        label_key=N_("Require digit"),
        description_key=N_("Reject passwords without at least one digit."),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        requires_restart=True,
        value_type=bool,
    ),
    "PASSWORD_REQUIRE_SPECIAL": SettingField(
        key="PASSWORD_REQUIRE_SPECIAL",
        section="security_password",
        label_key=N_("Require special character"),
        description_key=N_("Reject passwords without at least one special character."),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        requires_restart=True,
        value_type=bool,
    ),
    "MAX_FAILED_ATTEMPTS": SettingField(
        key="MAX_FAILED_ATTEMPTS",
        section="security_password",
        label_key=N_("Account lockout — max failed attempts"),
        description_key=N_(
            "Consecutive failed logins before the account locks. "
            "Counter resets after LOCKOUT_DURATION_MINUTES."
        ),
        field_type="int",
        default=5,
        validator=_make_int_validator(2, 100),
        hot_reload_channel="config:changed:MAX_FAILED_ATTEMPTS",
        value_type=int,
        min_value=2,
        max_value=100,
    ),
    "LOCKOUT_DURATION_MINUTES": SettingField(
        key="LOCKOUT_DURATION_MINUTES",
        section="security_password",
        label_key=N_("Account lockout duration (minutes)"),
        description_key=N_(
            "How long the account stays locked after exceeding the threshold."
        ),
        field_type="int",
        default=15,
        validator=_make_int_validator(1, 1440),
        hot_reload_channel="config:changed:LOCKOUT_DURATION_MINUTES",
        value_type=int,
        min_value=1,
        max_value=1440,
    ),
    "ZT_C2_BEACON_ENABLED": SettingField(
        key="ZT_C2_BEACON_ENABLED",
        section="privacy",
        label_key=N_("Advanced threat detection (DNS beaconing)"),
        description_key=N_(
            "Flags devices whose DNS queries look like command-and-control "
            "beaconing (bursts of unique subdomains, fixed-interval lookups). "
            "It only reports and can occasionally flag legitimate traffic. Needs "
            "a service restart to take effect."
        ),
        field_type="bool",
        default=True,
        validator=_validate_bool,
        value_type=bool,
        requires_restart=True,
    ),
    "SNI_MODE": SettingField(
        key="SNI_MODE",
        section="privacy",
        label_key=N_("SNI observation mode"),
        description_key=N_(
            "off=disabled, monitor=log SNI client visits (PII!), "
            "hide=verify ECH forwarding intact."
        ),
        field_type="enum",
        default="off",
        validator=_make_enum_validator(("off", "monitor", "hide")),
        hot_reload_channel="sni:mode_changed",
        choices=("off", "monitor", "hide"),
    ),
    "TRAFFIC_ACCT_MODE": SettingField(
        key="TRAFFIC_ACCT_MODE",
        section="privacy",
        label_key=N_("Traffic accounting"),
        description_key=N_(
            "per-device (default) = record which sites each device exchanges "
            "data with and how much, so anomalies can be attributed to a "
            "device; aggregate = network-wide totals only, no per-device data; "
            "off = collect nothing. Per-device is behavioral PII, disclosed in "
            "the GDPR Art. 13 notice under legitimate interest (Art. 6(1)(f)) "
            "and erased by data-subject requests."
        ),
        field_type="enum",
        default="per-device",
        validator=_make_enum_validator(("off", "aggregate", "per-device")),
        hot_reload_channel="traffic:acct_mode_changed",
        choices=("off", "aggregate", "per-device"),
    ),
    "TRAFFIC_ACCT_RETENTION_HOURS": SettingField(
        key="TRAFFIC_ACCT_RETENTION_HOURS",
        section="privacy",
        label_key=N_("Traffic accounting retention (hours)"),
        description_key=N_(
            "How long per-device destination records are kept before purge. "
            "Disclosed to data subjects in the Art. 13 privacy notice."
        ),
        field_type="int",
        default="72",
        validator=_make_int_validator(1, 8760),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=8760,
    ),
    "TRAFFIC_ACCT_PRESET": SettingField(
        key="TRAFFIC_ACCT_PRESET",
        section="privacy",
        label_key=N_("Traffic accounting preset"),
        description_key=N_(
            "tightened = shorter aggregate TTL for maximum privacy; "
            "standard = 72h (default); forensic = adds timestamped per-flow "
            "records up to 90 days for incident-response audit. Forensic "
            "requires a fresh WebAuthn assertion and is logged."
        ),
        field_type="enum",
        default="standard",
        validator=_make_enum_validator(("tightened", "standard", "forensic")),
        requires_restart=True,
        choices=("tightened", "standard", "forensic"),
    ),
    "TRAFFIC_ACCT_TIGHTENED_HOURS": SettingField(
        key="TRAFFIC_ACCT_TIGHTENED_HOURS",
        section="privacy",
        label_key=N_("Tightened aggregate retention (hours)"),
        description_key=N_(
            "Aggregate TTL when preset='tightened'. Ignored for other presets."
        ),
        field_type="int",
        default="24",
        validator=_make_int_validator(1, 72),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=72,
    ),
    "TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS": SettingField(
        key="TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS",
        section="privacy",
        label_key=N_("Forensic flow retention (days)"),
        description_key=N_(
            "Per-flow record retention when preset='forensic'. Bounded "
            "1..90; longer windows risk drifting into behavioural profiling "
            "outside Art. 6(1)(f) legitimate interest."
        ),
        field_type="int",
        default="30",
        validator=_make_int_validator(1, 90),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=90,
    ),
    "GADNET_API_LOG_MAX_MB": SettingField(
        key="GADNET_API_LOG_MAX_MB",
        section="logging",
        label_key=N_("API log: rotation size (MB)"),
        description_key=N_("Rotate /var/log/gadnet/api.log when it reaches this size."),
        field_type="int",
        default=50,
        validator=_make_int_validator(1, 1024),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=1024,
    ),
    "GADNET_API_LOG_BACKUPS": SettingField(
        key="GADNET_API_LOG_BACKUPS",
        section="logging",
        label_key=N_("API log: kept backups"),
        description_key=N_("How many rotated copies of api.log to retain on disk."),
        field_type="int",
        default=5,
        validator=_make_int_validator(0, 100),
        requires_restart=True,
        value_type=int,
        min_value=0,
        max_value=100,
    ),
    "UNBOUND_LOG_MAX_MB": SettingField(
        key="UNBOUND_LOG_MAX_MB",
        section="logging",
        label_key=N_("Unbound log: rotation size (MB)"),
        description_key=N_(
            "Rotate /var/log/unbound/unbound.log when it reaches this size."
        ),
        field_type="int",
        default=20,
        validator=_make_int_validator(1, 1024),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=1024,
    ),
    "UNBOUND_LOG_BACKUPS": SettingField(
        key="UNBOUND_LOG_BACKUPS",
        section="logging",
        label_key=N_("Unbound log: kept backups"),
        description_key=N_("How many rotated copies of unbound.log to retain."),
        field_type="int",
        default=5,
        validator=_make_int_validator(0, 100),
        requires_restart=True,
        value_type=int,
        min_value=0,
        max_value=100,
    ),
    "DNSMASQ_LOG_MAX_MB": SettingField(
        key="DNSMASQ_LOG_MAX_MB",
        section="logging",
        label_key=N_("Dnsmasq log: rotation size (MB)"),
        description_key=N_("Rotate /var/log/dnsmasq.log when it reaches this size."),
        field_type="int",
        default=20,
        validator=_make_int_validator(1, 1024),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=1024,
    ),
    "DNSMASQ_LOG_BACKUPS": SettingField(
        key="DNSMASQ_LOG_BACKUPS",
        section="logging",
        label_key=N_("Dnsmasq log: kept backups"),
        description_key=N_("How many rotated copies of dnsmasq.log to retain."),
        field_type="int",
        default=5,
        validator=_make_int_validator(0, 100),
        requires_restart=True,
        value_type=int,
        min_value=0,
        max_value=100,
    ),
    "AUDIT_FAILOVER_LOG_MAX_MB": SettingField(
        key="AUDIT_FAILOVER_LOG_MAX_MB",
        section="logging",
        label_key=N_("Audit failover journal: rotation size (MB)"),
        description_key=N_(
            "Rotate the failover JSONL journal when it reaches this size. "
            "Used only when Redis is unreachable."
        ),
        field_type="int",
        default=10,
        validator=_make_int_validator(1, 512),
        requires_restart=True,
        value_type=int,
        min_value=1,
        max_value=512,
    ),
    "AUDIT_FAILOVER_LOG_BACKUPS": SettingField(
        key="AUDIT_FAILOVER_LOG_BACKUPS",
        section="logging",
        label_key=N_("Audit failover journal: kept backups"),
        description_key=N_("Retained backups of the failover JSONL journal."),
        field_type="int",
        default=10,
        validator=_make_int_validator(0, 100),
        requires_restart=True,
        value_type=int,
        min_value=0,
        max_value=100,
    ),
}


SETTINGS_FIELDS["BROWSER_REMOTE_RELAY_URL"] = SettingField(
    key="BROWSER_REMOTE_RELAY_URL",
    section="remote_access",
    label_key=N_("Relay address"),
    description_key=N_(
        "The router attaches here and enrols its channel; paired browsers "
        "learn the address when they prepare remote access at home, so after "
        "a change each one must do that again. The relay needs to accept this "
        "router's device certificate."
    ),
    field_type="string",
    default="wss://updates.gadnet.pl/remote/v1",
    validator=_validate_relay_url,
)


def _validate_threat_feeds(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError(_("Must be a list of URLs."))
    urls = [u for u in re.split(r"[\s,]+", value.strip()) if u]
    if len(urls) > 16:
        raise ValueError(_("At most 16 feeds."))
    return ",".join(dict.fromkeys(_validate_https_url(u) for u in urls))


def _validate_cidr_list(value: Any) -> str:
    import ipaddress

    if not isinstance(value, str):
        raise ValueError(_("Must be a list of addresses."))
    out: list[str] = []
    for tok in (t for t in re.split(r"[\s,]+", value.strip()) if t):
        try:
            out.append(str(ipaddress.ip_network(tok, strict=False)))
        except ValueError as exc:
            raise ValueError(
                _("Not an address or network: %(value)s") % {"value": tok[:64]}
            ) from exc
    if len(out) > 256:
        raise ValueError(_("At most 256 entries."))
    return ",".join(dict.fromkeys(out))


def _threat_field(key: str, **kw: Any) -> SettingField:
    return SettingField(
        key=key,
        section="threat_intel",
        hot_reload_channel=f"config:changed:{key}",
        **kw,
    )


SETTINGS_FIELDS.update(
    {
        f.key: f
        for f in (
            _threat_field(
                "THREAT_IP_BLOCK_ENABLED",
                label_key=N_("Block known malicious addresses"),
                description_key=N_(
                    "Drop connections from the household to addresses on the "
                    "threat-intelligence lists below (botnet control servers, "
                    "hijacked networks). A blocked attempt is an admin alert; "
                    "the device is not isolated."
                ),
                field_type="bool",
                default=True,
                validator=_validate_bool,
                value_type=bool,
            ),
            _threat_field(
                "THREAT_IP_FEEDS",
                label_key=N_("Blocklist feeds"),
                description_key=N_(
                    "https addresses of plain IP/CIDR lists, comma-separated. "
                    "A feed that cannot be downloaded keeps its last good copy."
                ),
                field_type="string",
                default=(
                    "https://www.spamhaus.org/drop/drop.txt,"
                    "https://www.spamhaus.org/drop/dropv6.txt,"
                    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
                ),
                validator=_validate_threat_feeds,
            ),
            _threat_field(
                "THREAT_IP_REFRESH_HOURS",
                label_key=N_("Refresh interval (hours)"),
                description_key=N_("How often the feeds are downloaded again."),
                field_type="int",
                default=12,
                validator=_make_int_validator(1, 168),
                value_type=int,
                min_value=1,
                max_value=168,
            ),
            _threat_field(
                "THREAT_IP_MAX_ENTRIES",
                label_key=N_("Most networks loaded"),
                description_key=N_(
                    "Upper bound for all feeds together; a single feed larger "
                    "than this is refused and keeps its last good copy."
                ),
                field_type="int",
                default=200000,
                validator=_make_int_validator(1000, 1000000),
                value_type=int,
                min_value=1000,
                max_value=1000000,
            ),
            _threat_field(
                "THREAT_IP_ALLOWLIST",
                label_key=N_("Never block"),
                description_key=N_(
                    "Addresses or networks that are never blocked even when a "
                    "feed lists them, comma-separated."
                ),
                field_type="string",
                default="",
                validator=_validate_cidr_list,
            ),
        )
    }
)


def _validate_page_path(value: Any) -> str:
    from api.core.config import _RESERVED_PAGE_PREFIXES, _WEBPUSH_PATH_PATTERN

    if not isinstance(value, str):
        raise ValueError(_("Must be a path."))
    v = value.strip()
    if len(v) > 1:
        v = v.rstrip("/")
    if any(c in v for c in _URL_FORBIDDEN_CHARS):
        raise ValueError(_("Path contains characters that are not allowed."))
    if not v or v == "/" or not _WEBPUSH_PATH_PATTERN.match(v):
        raise ValueError(_("Must start with '/' and contain no '?', '#' or spaces."))
    lowered = v.lower()
    for prefix in _RESERVED_PAGE_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix + "/"):
            raise ValueError(
                _("This path belongs to the router (%(prefix)s).") % {"prefix": prefix}
            )
    return v


_SOUNDS = ("system", "soft", "alert", "silent")
_LOCK_DESCRIPTION = N_(
    "On: people cannot change this in their GADNET Browser; the app shows it "
    "as managed by the router."
)
_GROUP_DELIVERY = N_("Delivery to the GADNET Browser")
_GROUP_APPS = N_("What the apps start with")
_GROUP_WEBPUSH = N_("Web Push")
_GROUP_PAGES = N_("Page addresses")


def _notification_lock(key: str, target: str, label: str) -> SettingField:
    return SettingField(
        key=key,
        section="notifications",
        label_key=label,
        description_key=_LOCK_DESCRIPTION,
        field_type="bool",
        default=False,
        validator=_validate_bool,
        hot_reload_channel=f"config:changed:{key}",
        value_type=bool,
        group=_GROUP_APPS,
        lock_for=target,
    )


def _notification_int(
    key: str,
    label: str,
    description: str,
    default: int,
    low: int,
    high: int,
    group: str = _GROUP_DELIVERY,
) -> SettingField:
    return SettingField(
        key=key,
        section="notifications",
        group=group,
        label_key=label,
        description_key=description,
        field_type="int",
        default=default,
        validator=_make_int_validator(low, high),
        hot_reload_channel=f"config:changed:{key}",
        value_type=int,
        min_value=low,
        max_value=high,
    )


def _notification_bool(
    key: str,
    label: str,
    description: str,
    default: bool,
    group: str = _GROUP_DELIVERY,
) -> SettingField:
    return SettingField(
        key=key,
        section="notifications",
        group=group,
        label_key=label,
        description_key=description,
        field_type="bool",
        default=default,
        validator=_validate_bool,
        hot_reload_channel=f"config:changed:{key}",
        value_type=bool,
    )


def _notification_sound(key: str, label: str, default: str) -> SettingField:
    return SettingField(
        key=key,
        section="notifications",
        group=_GROUP_APPS,
        label_key=label,
        description_key=N_(
            "system: the device's notification sound; soft / alert: GADNET "
            "sounds; silent: no sound."
        ),
        field_type="enum",
        default=default,
        validator=_make_enum_validator(_SOUNDS),
        choices=_SOUNDS,
        hot_reload_channel=f"config:changed:{key}",
    )


NOTIFICATION_FIELDS: tuple[SettingField, ...] = (
    _notification_bool(
        "BROWSER_NOTIFICATIONS_ENABLED",
        N_("Native notifications in the GADNET Browser"),
        N_(
            "Off: nothing is queued for the apps and their receivers stop. "
            "Web Push is controlled separately below."
        ),
        True,
    ),
    _notification_int(
        "BROWSER_NOTIFICATION_POLL_SECONDS",
        N_("How often the apps check for messages (seconds)"),
        N_(
            "Shorter delivers faster; longer saves battery on phones. Reaches "
            "the apps within a minute."
        ),
        5,
        5,
        300,
    ),
    _notification_int(
        "BROWSER_NOTIFICATION_TTL_SECONDS",
        N_("Keep an undelivered message (seconds)"),
        N_(
            "A device that stays offline longer never shows the message. "
            "Default: 604800 (7 days)."
        ),
        7 * 24 * 3600,
        3600,
        30 * 24 * 3600,
    ),
    _notification_int(
        "BROWSER_NOTIFICATION_MAX_PENDING",
        N_("Most waiting messages per device"),
        N_(
            "When a device is full, the oldest information message makes room; "
            "alerts are kept first."
        ),
        200,
        10,
        500,
    ),
    _notification_int(
        "BROWSER_NOTIFICATION_DEVICE_TTL_DAYS",
        N_("Forget a silent receiver after (days)"),
        N_(
            "A device whose app has not checked in for this long is no longer "
            "a delivery target until it checks in again."
        ),
        90,
        1,
        365,
    ),
    _notification_bool(
        "BROWSER_NOTIFY_ENABLED_DEFAULT",
        N_("Notifications on"),
        N_("What a newly paired GADNET Browser starts with."),
        True,
        _GROUP_APPS,
    ),
    _notification_lock(
        "BROWSER_NOTIFY_ENABLED_LOCKED",
        "BROWSER_NOTIFY_ENABLED_DEFAULT",
        N_("Lock for everyone"),
    ),
    _notification_bool(
        "BROWSER_NOTIFY_BACKGROUND_DEFAULT",
        N_("Receive in the background"),
        N_("Keep receiving while the app window is closed."),
        True,
        _GROUP_APPS,
    ),
    _notification_lock(
        "BROWSER_NOTIFY_BACKGROUND_LOCKED",
        "BROWSER_NOTIFY_BACKGROUND_DEFAULT",
        N_("Lock for everyone"),
    ),
    _notification_bool(
        "BROWSER_NOTIFY_AUTOSTART_DEFAULT",
        N_("Start with the system"),
        N_("Start the receiver when the computer or phone starts."),
        True,
        _GROUP_APPS,
    ),
    _notification_lock(
        "BROWSER_NOTIFY_AUTOSTART_LOCKED",
        "BROWSER_NOTIFY_AUTOSTART_DEFAULT",
        N_("Lock for everyone"),
    ),
    _notification_sound("BROWSER_NOTIFY_INFO_SOUND", N_("Information sound"), "system"),
    _notification_lock(
        "BROWSER_NOTIFY_INFO_LOCKED",
        "BROWSER_NOTIFY_INFO_SOUND",
        N_("Lock for everyone"),
    ),
    _notification_sound("BROWSER_NOTIFY_ALERT_SOUND", N_("Alert sound"), "alert"),
    _notification_lock(
        "BROWSER_NOTIFY_ALERT_LOCKED",
        "BROWSER_NOTIFY_ALERT_SOUND",
        N_("Lock for everyone"),
    ),
    _notification_bool(
        "WEBPUSH_NOTIFICATION_CHANNEL_ENABLED",
        N_("Web Push alerts"),
        N_(
            "Security and certificate alerts to browsers that subscribed on "
            "the notification page."
        ),
        True,
        _GROUP_WEBPUSH,
    ),
    SettingField(
        key="WEBPUSH_MIN_SEVERITY",
        section="notifications",
        label_key=N_("Lowest Web Push severity"),
        description_key=N_("Alerts below this level are not sent over Web Push."),
        field_type="enum",
        default="medium",
        validator=_make_enum_validator(("low", "medium", "high", "critical")),
        choices=("low", "medium", "high", "critical"),
        hot_reload_channel="config:changed:WEBPUSH_MIN_SEVERITY",
        group=_GROUP_WEBPUSH,
    ),
    _notification_int(
        "PUSH_TTL_SECONDS",
        N_("Web Push: hold for an offline device (seconds)"),
        N_("How long the push service keeps a message for a sleeping device."),
        86400,
        60,
        28 * 24 * 3600,
        _GROUP_WEBPUSH,
    ),
    _notification_int(
        "PUSH_MAX_ATTEMPTS",
        N_("Web Push: delivery attempts"),
        N_("Retries for a push the service did not accept."),
        5,
        1,
        20,
        _GROUP_WEBPUSH,
    ),
    _notification_int(
        "PUSH_RECEIPT_TTL_SECONDS",
        N_("Web Push: delivery receipt kept (seconds)"),
        N_("How long a 'shown on the device' receipt can still arrive."),
        3600,
        60,
        7 * 24 * 3600,
        _GROUP_WEBPUSH,
    ),
    _notification_int(
        "NOTIFY_MAX_PER_HOUR",
        N_("Most threat notifications per hour"),
        N_("0 = no ceiling. Critical alerts are never held back."),
        50,
        0,
        10000,
        _GROUP_WEBPUSH,
    ),
    _notification_int(
        "NOTIFY_DEFAULT_COOLDOWN_SEC",
        N_("Quiet time after a repeated event (seconds)"),
        N_("0 = announce every time."),
        3600,
        0,
        7 * 24 * 3600,
        _GROUP_WEBPUSH,
    ),
    SettingField(
        key="WEBPUSH_PAGE_PATH",
        section="notifications",
        label_key=N_("Notification opt-in page address"),
        description_key=N_(
            "Path of the page where people turn notifications on. Links "
            "already shared stop working after a rename. Needs a restart."
        ),
        field_type="string",
        default=_WEBPUSH_PAGE_PATH_DEFAULT,
        validator=_validate_page_path,
        requires_restart=True,
        group=_GROUP_PAGES,
    ),
    SettingField(
        key="FAQ_PAGE_PATH",
        section="notifications",
        label_key=N_("Help page address"),
        description_key=N_(
            "Path of the help page every notification links to. It may not "
            "sit under the opt-in page. Needs a restart."
        ),
        field_type="string",
        default=_FAQ_PAGE_PATH_DEFAULT,
        validator=_validate_page_path,
        requires_restart=True,
        group=_GROUP_PAGES,
    ),
)
SETTINGS_FIELDS.update({f.key: f for f in NOTIFICATION_FIELDS})


def _alert_fields() -> tuple[SettingField, ...]:
    from api.infrastructure.notifications.alert_catalog import (
        ALERT_LEVELS,
        ALERTS,
        GROUP_LABELS,
    )

    return tuple(
        SettingField(
            key=alert.setting_key,
            section="alerts",
            group=GROUP_LABELS[alert.group],
            label_key=alert.label,
            description_key=alert.description,
            field_type="enum",
            default=alert.default_level,
            validator=_make_enum_validator(ALERT_LEVELS),
            choices=ALERT_LEVELS,
            hot_reload_channel=f"config:changed:{alert.setting_key}",
        )
        for alert in ALERTS
        if not alert.locked
    )


ALERT_FIELDS: tuple[SettingField, ...] = _alert_fields()
SETTINGS_FIELDS.update({f.key: f for f in ALERT_FIELDS})

SETTINGS_FIELDS.update(
    {
        "SSH_SESSION_MAX_MINUTES": SettingField(
            key="SSH_SESSION_MAX_MINUTES",
            section="ssh_access",
            label_key=N_("Longest temporary session (minutes)"),
            description_key=N_(
                "The most a temporary SSH session file may be valid for. The "
                "file works from the address it was prepared on until it expires."
            ),
            field_type="int",
            default=480,
            validator=_make_int_validator(15, 1440),
            value_type=int,
            min_value=15,
            max_value=1440,
        ),
        "SSH_SESSION_DEFAULT_MINUTES": SettingField(
            key="SSH_SESSION_DEFAULT_MINUTES",
            section="ssh_access",
            label_key=N_("Default temporary session (minutes)"),
            description_key=N_("The validity preselected for a new temporary session."),
            field_type="int",
            default=60,
            validator=_make_int_validator(5, 1440),
            value_type=int,
            min_value=5,
            max_value=1440,
        ),
        "SSH_KEYS_MAX": SettingField(
            key="SSH_KEYS_MAX",
            section="ssh_access",
            label_key=N_("Most permanent SSH keys"),
            description_key=N_(
                "How many public keys (admin and root together) the router keeps."
            ),
            field_type="int",
            default=10,
            validator=_make_int_validator(1, 32),
            value_type=int,
            min_value=1,
            max_value=32,
        ),
        "VOICE_ASSISTANT_ENABLED": SettingField(
            key="VOICE_ASSISTANT_ENABLED",
            section="voice_assistant",
            label_key=N_("Enable voice assistant"),
            description_key=N_(
                "Allow voice status queries after fresh passkey authentication."
            ),
            field_type="bool",
            default=False,
            validator=_validate_bool,
            value_type=bool,
        ),
        "VOICE_ASSISTANT_KEEP_IN_MEMORY": SettingField(
            key="VOICE_ASSISTANT_KEEP_IN_MEMORY",
            section="voice_assistant",
            label_key=N_("Keep model in memory"),
            description_key=N_(
                "Keep the local language model loaded in RAM to avoid loading it for each request."
            ),
            field_type="bool",
            default=True,
            validator=_validate_bool,
            value_type=bool,
        ),
        "VOICE_ASSISTANT_VOICE_FEEDBACK": SettingField(
            key="VOICE_ASSISTANT_VOICE_FEEDBACK",
            section="voice_assistant",
            label_key=N_("Spoken voice feedback"),
            description_key=N_("Speak replies using local Piper speech synthesis."),
            field_type="bool",
            default=False,
            validator=_validate_bool,
            value_type=bool,
        ),
        "VOICE_ASSISTANT_STEP_UP_TIMEOUT": SettingField(
            key="VOICE_ASSISTANT_STEP_UP_TIMEOUT",
            section="voice_assistant",
            label_key=N_("Biometric authorization timeout"),
            description_key=N_(
                "Duration in seconds that a Windows Hello / Passkey authorization remains valid (30 to 300 seconds)."
            ),
            field_type="int",
            default=300,
            validator=_make_int_validator(30, 300),
            value_type=int,
            min_value=30,
            max_value=300,
        ),
    }
)

SECTION_ORDER: tuple[SectionId, ...] = (
    "interface",
    "family_dns",
    "security_rate_limits",
    "security_sessions",
    "security_password",
    "privacy",
    "logging",
    "updates",
    "remote_access",
    "threat_intel",
    "ssh_access",
    "notifications",
    "alerts",
    "system_info",
    "voice_assistant",
)

TabId = Literal[
    "general", "updates", "security", "network", "geoblock", "privacy", "notifications"
]

TAB_ORDER: tuple[TabId, ...] = (
    "general",
    "updates",
    "security",
    "network",
    "geoblock",
    "privacy",
    "notifications",
)

SECTION_TABS: dict[SectionId, TabId] = {
    "interface": "general",
    "system_info": "general",
    "updates": "updates",
    "security_rate_limits": "security",
    "security_sessions": "security",
    "security_password": "security",
    "family_dns": "security",
    "remote_access": "network",
    "threat_intel": "security",
    "ssh_access": "security",
    "privacy": "privacy",
    "logging": "privacy",
    "notifications": "notifications",
    "alerts": "notifications",
    "voice_assistant": "general",
}


SECTION_LABELS: dict[SectionId, dict[str, str]] = {
    "family_dns": {
        "label": N_("Family DNS"),
        "description": N_(
            "Link this router to the Family DNS service before enabling protection."
        ),
    },
    "voice_assistant": {
        "label": N_("Voice Assistant"),
        "description": N_(
            "Local voice control with biometric Windows Hello / Passkey authorization."
        ),
    },
    "interface": {
        "label": N_("Interface preferences"),
        "description": N_(
            "The interface language applies to every page of the router. "
            "Per-browser preferences (auto-refresh, density) are managed by "
            "the footer popup (Display preferences)."
        ),
    },
    "security_rate_limits": {
        "label": N_("Rate limits"),
        "description": N_("Per-IP throttling on login, API, and CSRF endpoints."),
    },
    "ssh_access": {
        "label": N_("SSH access limits"),
        "description": N_(
            "Limits for the SSH access card above: how long a temporary "
            "session may last and how many permanent keys are kept."
        ),
    },
    "security_sessions": {
        "label": N_("Sessions"),
        "description": N_("Timeouts and per-role concurrent session limits."),
    },
    "security_password": {
        "label": N_("Password policy & lockout"),
        "description": N_(
            "Strength requirements for new passwords and the account-lockout "
            "policy after repeated failed logins."
        ),
    },
    "privacy": {
        "label": N_("Privacy"),
        "description": N_(
            "SNI observation mode and per-device traffic accounting. Enabling "
            "either records behavioral PII disclosed in the GDPR Art. 13 "
            "notice. For finer SNI controls see the dedicated /admin/sni-mode "
            "page."
        ),
    },
    "logging": {
        "label": N_("Log rotation"),
        "description": N_(
            "Rotation size and retained backups for the API, Unbound, "
            "dnsmasq, and audit-failover journals."
        ),
    },
    "updates": {
        "label": N_("System updates"),
        "description": N_(
            "Where signed updates come from and how eagerly they install. "
            "Changing the server address is safe: releases are verified "
            "against a key built into the image, so an untrusted address "
            "yields a failed update, never an untrusted one."
        ),
    },
    "notifications": {
        "label": N_("Notifications"),
        "description": N_(
            "How router messages reach people: the native inbox of the GADNET "
            "Browser apps, Web Push, and the notification preferences the apps "
            "start with. A locked preference is shown in the app as managed by "
            "the router. Message length (160-character title, 4000-character "
            "body) is fixed by the apps and cannot be changed here."
        ),
    },
    "remote_access": {
        "label": N_("Remote resource access"),
        "description": N_(
            "The relay through which a paired GADNET Browser away from home "
            "reaches the LAN services shared on the Devices page. It carries "
            "only encrypted traffic: the browser checks the router's own "
            "certificate inside it."
        ),
    },
    "threat_intel": {
        "label": N_("Malicious address blocking"),
        "description": N_(
            "Public threat-intelligence lists of botnet control servers and "
            "hijacked networks, refreshed on a schedule. Private and router "
            "addresses are never loaded from a feed. A change takes effect "
            "within ten minutes."
        ),
    },
    "alerts": {
        "label": N_("Admin alerts"),
        "description": N_(
            "Which events the router tells the admins about, by Web Push and "
            "in the GADNET Browser, and how: Information plays the information "
            "sound and goes away on its own, Alert plays the alert sound and "
            "stays on screen until dismissed. The audit log records every "
            "event whatever is chosen here. Emergency recovery is always an "
            "alert."
        ),
    },
    "system_info": {
        "label": N_("System information"),
        "description": N_("Read-only host details (hostname, model, version, uptime)."),
    },
}


def fields_for_section(section: SectionId) -> list[SettingField]:
    return [f for f in SETTINGS_FIELDS.values() if f.section == section]


def get_field(key: str) -> SettingField | None:
    return SETTINGS_FIELDS.get(key)


__all__ = [
    "SECTION_LABELS",
    "SECTION_ORDER",
    "SETTINGS_FIELDS",
    "SectionId",
    "SettingField",
    "fields_for_section",
    "get_field",
]
