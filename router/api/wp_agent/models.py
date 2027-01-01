from __future__ import annotations

import re
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    ValidationError,
    ValidationInfo,
    ValidatorFunctionWrapHandler,
    field_validator,
    model_validator,
)

from ..core.config import WP_AGENT_FORBIDDEN_ZONES

TransportMode = Literal["relay", "direct"]
AgentStatus = Literal["pending", "online", "degraded", "offline", "revoked"]
Severity = Literal["low", "medium", "high", "critical"]
PhpSource = Literal["", "package", "own"]
SiteCheckState = Literal["", "ok", "http_only", "local", "problem"]
FIMZone = Literal["core", "sensitive", "plugins_themes", "uploads", "other"]
ReleaseDiffStatus = Literal[
    "modified", "missing", "extra_untracked", "symlink_forbidden"
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")
_ZONE_SLUG_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def _reject_control_chars_value(value: object) -> object:
    if isinstance(value, str):
        if _CONTROL_CHAR_RE.search(value):
            raise ValueError("control characters are not allowed")
        return value
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and _CONTROL_CHAR_RE.search(item):
                raise ValueError("control characters are not allowed")
    return value


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _StoredModel(BaseModel):

    model_config = ConfigDict(extra="ignore")


class _WireModel(_StrictModel):

    @model_validator(mode="before")
    @classmethod
    def _strip_check_controls(cls, data: object) -> object:
        if isinstance(data, dict):
            for val in data.values():
                _reject_control_chars_value(val)
        return data


class ReleaseDiffItem(_WireModel):

    path: str = Field(min_length=1, max_length=512)
    status: ReleaseDiffStatus
    expected_hash: str | None = Field(default=None, max_length=64)
    actual_hash: str | None = Field(default=None, max_length=64)
    size_bytes: int | None = Field(default=None, ge=0)
    diff_summary: str | None = Field(default=None, max_length=512)
    behaviors: list[str] = Field(default_factory=list, max_length=24)


class SensorStatus(_WireModel):

    name: str = Field(min_length=1, max_length=32, pattern=r"^[a-z_]+$")
    site_id: str | None = Field(default=None, max_length=64)
    state: Literal["ok", "limited", "error"]
    since: str | None = Field(default=None, max_length=64)
    detail: str | None = Field(default=None, max_length=256)


class FileDiff(_WireModel):

    lines: list[Annotated[str, Field(pattern=r"^[ +@-]", max_length=400)]] = Field(
        min_length=1, max_length=200
    )
    added: int = Field(ge=0)
    removed: int = Field(ge=0)
    truncated: bool = False


class OpenCondition(_StoredModel):

    fingerprint: str
    event_id: str


class HostSettings(_StoredModel):

    cert_validity_days: int = Field(ge=1, le=100)
    allowed_zones: list[str] = Field(max_length=64)
    tunnel_enabled: bool
    tunnel_require_mtls: bool
    vuln_check_enabled: bool
    site_check_enabled: bool = True

    @field_validator("allowed_zones")
    @classmethod
    def _validate_allowed_zones(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in v:
            zone = item.strip().lower()
            if not zone:
                continue
            if not _ZONE_SLUG_RE.fullmatch(zone):
                raise ValueError(f"invalid zone name: {zone}")
            if zone in WP_AGENT_FORBIDDEN_ZONES:
                raise ValueError(f"zone '{zone}' is not permitted for WP agent access")
            if zone not in cleaned:
                cleaned.append(zone)
        return cleaned


class HostSettingsInput(HostSettings):
    model_config = ConfigDict(extra="forbid")


class WPAgentRecord(_StoredModel):

    agent_id: str = Field(min_length=8, max_length=64)
    label: str = Field(min_length=1, max_length=120)
    site_url: str = Field(default="", max_length=256)
    transport_mode: TransportMode = "relay"
    status: AgentStatus = "pending"
    heartbeat_timeout_s: int = Field(default=180, ge=60, le=86400)
    cert_serial: str | None = Field(default=None, max_length=128)
    cert_not_after: str | None = Field(default=None, max_length=64)
    relay_secret_digest: str | None = Field(default=None, max_length=64)
    pending_cert_serial: str | None = Field(default=None, max_length=128)
    pending_cert_not_after: str | None = Field(default=None, max_length=64)
    created_by: str = Field(min_length=1, max_length=128)
    created_at: str
    last_seen_at: str | None = None
    last_seq: int = 0
    last_boot_id: str | None = None
    offline_alerted: bool = False
    hostname: str | None = None
    ip_addresses: list[str] = Field(default_factory=list, max_length=8)
    agent_version: str | None = None
    wp_version: str | None = None
    wp_locale: str | None = None
    php_version: str | None = None
    php_source: PhpSource = ""
    web_server: str | None = None
    release_ok: bool | None = None
    release_checked_at: str | None = None
    manifest_id: str | None = None
    pinned_baseline_hash: str | None = Field(default=None, max_length=64)
    latest_baseline_hash: str | None = Field(default=None, max_length=64)
    baseline_signed: bool | None = None
    last_release_diffs: list[ReleaseDiffItem] = Field(
        default_factory=list, max_length=64
    )
    open_alert_count: int = 0
    vulnerable_count: int | None = None
    conditions: dict[str, OpenCondition] = Field(default_factory=dict)
    sensors: list[SensorStatus] = Field(default_factory=list)
    lost_frames: int = 0
    tunnel_enabled: bool = False
    settings: HostSettings | None = None
    revoked_at: str | None = None
    revoked_by: str | None = None
    ca_revocation_failed: bool = False


class EnrollTokenRecord(_StrictModel):

    token_id: str = Field(min_length=8, max_length=64)
    token_hash: str = Field(min_length=64, max_length=64)
    agent_id: str = Field(min_length=8, max_length=64)
    created_by: str
    created_at: str
    expires_at: str


class AgentAlertRecord(_StoredModel):

    event_id: str = Field(min_length=1, max_length=96)
    agent_id: str = Field(min_length=8, max_length=64)
    category: Literal[
        "fim",
        "db",
        "release",
        "proc",
        "web",
        "offline",
        "seq_anomaly",
        "health",
        "vuln",
        "site",
    ]
    severity: Severity
    summary: str = Field(min_length=1, max_length=256)
    site_id: str | None = Field(default=None, max_length=64)
    path: str | None = Field(default=None, max_length=512)
    zone: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=128)
    sha256: str | None = Field(default=None, max_length=64)
    size_bytes: int | None = Field(default=None, ge=0)
    mode: str | None = Field(default=None, max_length=16)
    uid_name: str | None = Field(default=None, max_length=64)
    heuristics: list[str] = Field(default_factory=list, max_length=16)
    behaviors: list[str] = Field(default_factory=list, max_length=24)
    diff_summary: str | None = Field(default=None, max_length=512)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    diff: FileDiff | None = None
    process_name: str | None = Field(default=None, max_length=128)
    remote_addr: str | None = Field(default=None, max_length=128)
    remote_addrs: list[str] = Field(default_factory=list, max_length=5)
    anomaly_type: str | None = Field(default=None, max_length=64)
    user_id: int | None = Field(default=None, ge=0)
    user_login: str | None = Field(default=None, max_length=128)
    roles: list[str] = Field(default_factory=list, max_length=16)
    email_sha256_16: str | None = Field(default=None, max_length=16)
    option_name: str | None = Field(default=None, max_length=128)
    observed_at: str
    received_at: str
    acknowledged: bool = False
    acknowledged_by: str | None = None
    acknowledged_at: str | None = None

    @field_validator("summary", "reason", "diff_summary", mode="before")
    @classmethod
    def _shorten(cls, value: Any, info: ValidationInfo) -> Any:
        limit = {"summary": 256, "reason": 128, "diff_summary": 512}[
            info.field_name or ""
        ]
        return value[:limit] if isinstance(value, str) else value


class InventoryItem(_WireModel):

    site_id: str = Field(min_length=1, max_length=64)
    kind: Literal["plugin", "theme"]
    slug: str = Field(min_length=1, max_length=100)
    version: str = Field(max_length=32)


class Inventory(_WireModel):

    items: list[InventoryItem] = Field(default_factory=list, max_length=200)
    omitted: int = Field(default=0, ge=0)


class StoredInventory(_StoredModel):
    received_at: str
    items: list[InventoryItem] = Field(default_factory=list)
    omitted: int = 0


class HostMeta(_WireModel):
    hostname: str = Field(min_length=1, max_length=128)
    wp_version: str = Field(default="", max_length=32)
    wp_locale: str = Field(default="", max_length=32)
    php_version: str = Field(default="", max_length=32)
    php_source: PhpSource = ""
    web_server: str = Field(default="", max_length=32)
    ip_addresses: list[IPvAnyAddress] = Field(default_factory=list, max_length=8)


class ReleaseVerification(_WireModel):
    wp_core_ok: bool
    wp_core_checked_files: int = Field(default=0, ge=0, le=500000)
    manifest_signature_ok: bool | None = None
    manifest_id: str | None = Field(default=None, max_length=128)
    baseline_hash: str | None = Field(default=None, max_length=64)
    baseline_signed: bool | None = None
    plugins_ok: bool | None = None
    plugins_checked: int = Field(default=0, ge=0, le=500000)
    diff_items: list[ReleaseDiffItem] = Field(default_factory=list, max_length=64)
    reason: str | None = Field(default=None, max_length=256)


class FIMAlertItem(_WireModel):
    event_id: str = Field(min_length=1, max_length=96)
    site_id: str | None = Field(default=None, max_length=64)
    severity: Severity
    zone: FIMZone
    path: str = Field(min_length=1, max_length=512)
    reason: str = Field(min_length=1, max_length=128)
    sha256: str | None = Field(default=None, max_length=64)
    size_bytes: int | None = Field(default=None, ge=0)
    mode: str | None = Field(default=None, max_length=16)
    uid_name: str | None = Field(default=None, max_length=64)
    heuristics: list[str] = Field(default_factory=list, max_length=16)
    behaviors: list[str] = Field(default_factory=list, max_length=24)
    diff_summary: str | None = Field(default=None, max_length=512)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    observed_at: str | None = Field(default=None, max_length=64)
    diff: FileDiff | None = None

    @field_validator("diff", mode="wrap")
    @classmethod
    def _drop_bad_diff(
        cls, value: Any, handler: ValidatorFunctionWrapHandler
    ) -> FileDiff | None:
        try:
            checked: FileDiff | None = handler(value)
        except ValidationError:
            return None
        return checked

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid event_id format")
        return v


class DBAnomalyItem(_WireModel):
    event_id: str = Field(min_length=1, max_length=96)
    site_id: str | None = Field(default=None, max_length=64)
    severity: Severity
    type: str = Field(min_length=1, max_length=64)
    user_id: int | None = Field(default=None, ge=0)
    user_login: str | None = Field(default=None, max_length=128)
    roles: list[str] = Field(default_factory=list, max_length=16)
    email_sha256_16: str | None = Field(default=None, max_length=16)
    option_name: str | None = Field(default=None, max_length=128)
    detail: str | None = Field(default=None, max_length=256)
    observed_at: str = Field(min_length=1, max_length=64)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid event_id format")
        return v


class ProcAnomalyItem(_WireModel):
    event_id: str = Field(min_length=1, max_length=96)
    site_id: str | None = Field(default=None, max_length=64)
    severity: Severity
    type: str = Field(min_length=1, max_length=64)
    pid: int | None = Field(default=None, ge=0)
    ppid: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None, max_length=128)
    parent_name: str | None = Field(default=None, max_length=128)
    exe_path: str | None = Field(default=None, max_length=512)
    cmdline_summary: str | None = Field(default=None, max_length=256)
    remote_addr: str | None = Field(default=None, max_length=128)
    detail: str | None = Field(default=None, max_length=256)
    observed_at: str = Field(min_length=1, max_length=64)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid event_id format")
        return v


class WebAnomalyItem(_WireModel):

    event_id: str = Field(min_length=1, max_length=96)
    site_id: str | None = Field(default=None, max_length=64)
    severity: Severity
    type: str = Field(pattern=r"^[a-z_]{1,64}$")
    path: str | None = Field(default=None, max_length=512)
    count: int | None = Field(default=None, ge=0)
    remote_addrs: list[IPvAnyAddress] = Field(default_factory=list, max_length=5)
    detail: str | None = Field(default=None, max_length=256)
    observed_at: str = Field(min_length=1, max_length=64)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid event_id format")
        return v


CheckState = Literal["pass", "fail", "unknown"]


class PostureItem(_WireModel):

    check: str = Field(pattern=r"^[a-z_]{1,32}$")
    state: CheckState
    detail: str = Field(default="", max_length=256)


class WebActivity(_WireModel):

    requests: int = Field(ge=0)
    counts: dict[
        Annotated[str, Field(pattern=r"^[a-z_]{1,32}$")], Annotated[int, Field(ge=0)]
    ] = Field(default_factory=dict, max_length=16)


class SitePosture(_WireModel):

    site_id: str = Field(min_length=1, max_length=64)
    items: list[PostureItem] = Field(default_factory=list, max_length=64)
    web: WebActivity | None = None


class StoredSitePosture(_StoredModel):
    received_at: str
    items: list[PostureItem] = Field(default_factory=list)
    web: WebActivity | None = None


class StoredPosture(_StoredModel):

    sites: dict[str, StoredSitePosture] = Field(default_factory=dict)


class HeartbeatFrame(_WireModel):
    schema_version: Literal["1.0"] = "1.0"
    type: Literal["heartbeat"] = "heartbeat"
    seq: int = Field(ge=1)
    boot_id: str = Field(min_length=8, max_length=64)
    uptime_s: int = Field(default=0, ge=0)
    queue_depth: int = Field(default=0, ge=0)
    agent_version: str = Field(default="", max_length=32)
    tunnel_enabled: bool = False
    sensors: list[SensorStatus] | None = Field(default=None, max_length=64)
    lost_frames: int = Field(default=0, ge=0)

    @field_validator("boot_id")
    @classmethod
    def _validate_boot_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid boot_id format")
        return v


class TelemetryBatch(_WireModel):
    schema_version: Literal["1.0"] = "1.0"
    type: Literal["telemetry_batch"] = "telemetry_batch"
    seq: int = Field(ge=1)
    boot_id: str = Field(min_length=8, max_length=64)
    timestamp: str = Field(min_length=1, max_length=64)
    agent_version: str = Field(default="", max_length=32)
    host: HostMeta
    release_verification: ReleaseVerification | None = None
    fim_alerts: list[FIMAlertItem] = Field(default_factory=list, max_length=256)
    db_anomalies: list[DBAnomalyItem] = Field(default_factory=list, max_length=256)
    proc_anomalies: list[ProcAnomalyItem] = Field(default_factory=list, max_length=64)
    web_anomalies: list[WebAnomalyItem] = Field(default_factory=list, max_length=64)
    inventory: Inventory | None = None
    posture: list[SitePosture] = Field(default_factory=list, max_length=64)

    @field_validator("boot_id")
    @classmethod
    def _validate_boot_id(cls, v: str) -> str:
        if not _SAFE_ID_RE.fullmatch(v):
            raise ValueError("invalid boot_id format")
        return v


class EnrollRequest(_StrictModel):
    csr_pem: str = Field(min_length=64, max_length=12288)


class ReenrollRequest(_StrictModel):
    csr_pem: str = Field(min_length=64, max_length=12288)
    cert_pem: str | None = Field(default=None, max_length=8192)
    nonce: str | None = Field(default=None, max_length=128)
    timestamp: str | None = Field(default=None, max_length=64)
    signature: str | None = Field(default=None, max_length=512)


class EnrollResponse(_StrictModel):
    agent_id: str
    cert_pem: str
    ca_chain_pem: str
    cert_serial: str
    cert_not_after: str


class _HostRequest(_StrictModel):
    label: str = Field(min_length=1, max_length=120)
    site_url: str = Field(default="", max_length=256)

    @field_validator("label")
    @classmethod
    def _validate_label(cls, v: str) -> str:
        if _CONTROL_CHAR_RE.search(v):
            raise ValueError("control characters are not allowed in label")
        return v

    @field_validator("site_url")
    @classmethod
    def _validate_site_url(cls, v: str) -> str:
        text = v.strip()
        if not text:
            return ""
        if _CONTROL_CHAR_RE.search(text) or any(ch.isspace() for ch in text):
            raise ValueError("invalid site_url")
        parts = urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("site_url must be http:// or https://")
        return text


class CreateAgentRequest(_HostRequest):
    transport_mode: TransportMode = "relay"
    install_method: Literal["server", "hosting"] = "server"
    heartbeat_timeout_s: int | None = Field(default=None, ge=60, le=86400)
    enroll_token_ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    settings: HostSettingsInput | None = None

    @model_validator(mode="after")
    def _hosting_uses_the_relay(self) -> CreateAgentRequest:
        if self.install_method == "hosting" and self.transport_mode != "relay":
            raise ValueError("hosting without SSH needs the relay")
        return self


class UpdateAgentRequest(_HostRequest):
    heartbeat_timeout_s: int = Field(ge=60, le=86400)
    settings: HostSettingsInput


class EnrollTransportBundle(_StrictModel):
    mode: TransportMode
    relay_url: str = ""
    relay_channel_id: str = ""
    relay_client_secret: str = ""
    direct_url: str = ""
    server_hostname: str


class EnrollBundleResponse(_StrictModel):
    agent_id: str
    label: str
    enroll_token: str
    expires_at: str
    ca_chain_pem: str
    heartbeat_timeout_s: int
    transport: EnrollTransportBundle


class AgentSummaryResponse(_StrictModel):
    agent_id: str
    label: str
    site_url: str
    transport_mode: TransportMode
    status: AgentStatus
    heartbeat_timeout_s: int
    cert_serial: str | None
    cert_not_after: str | None
    created_at: str
    last_seen_at: str | None
    hostname: str | None
    ip_addresses: list[str] = Field(default_factory=list)
    agent_version: str | None
    newer_agent: str = ""
    wp_version: str | None
    wp_locale: str | None
    php_version: str | None
    web_server: str | None
    release_ok: bool | None
    release_checked_at: str | None = None
    site_checked_at: str | None = None
    site_check_state: SiteCheckState = ""
    manifest_id: str | None
    pinned_baseline_hash: str | None = None
    latest_baseline_hash: str | None = None
    baseline_signed: bool | None = None
    release_diff_count: int = 0
    open_alert_count: int
    vulnerable_count: int | None = None
    connected: bool = False
    tunnel_enabled: bool = False
    settings: HostSettings
    sensors: list[SensorStatus] = Field(default_factory=list)
    revoked_at: str | None = None
    ca_revocation_failed: bool = False


class AgentListResponse(_StrictModel):
    enabled: bool
    direct_enabled: bool
    direct_port: int
    relay_configured: bool
    agents: list[AgentSummaryResponse]


class AgentAlertItem(AgentAlertRecord):

    has_diff: bool = False


class AgentAlertsResponse(_StrictModel):
    agent_id: str
    total: int
    alerts: list[AgentAlertItem]


class AlertDiffResponse(_StrictModel):
    event_id: str
    path: str | None
    diff: FileDiff


class Vulnerability(_StrictModel):

    uuid: str
    title: str
    cve: str = ""
    link: str = ""
    severity: Severity
    score: float | None = None
    published: str = ""


SoftwareState = Literal[
    "vulnerable", "clean", "unclear", "not_listed", "pending", "not_checkable"
]


class SoftwareItem(_StrictModel):

    site_id: str
    kind: Literal["plugin", "theme"]
    slug: str
    version: str
    state: SoftwareState
    severity: Severity | None = None
    fixed_in: str = ""
    fixed_after: bool = False
    closed: bool = False
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)


class SoftwareResponse(_StrictModel):
    agent_id: str
    enabled: bool
    inventory_at: str | None = None
    omitted: int = 0
    checked_at: str | None = None
    database_error: bool = False
    items: list[SoftwareItem] = Field(default_factory=list)


OwaspId = Literal["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]


class OwaspFinding(_StrictModel):

    code: str
    kind: Literal["check", "alert"]
    state: CheckState
    severity: Severity | None = None
    site_id: str | None = None
    detail: str = ""
    count: int = 1


class OwaspCategory(_StrictModel):

    id: OwaspId
    state: Literal[
        "ok", "attention", "problem", "partial", "unchecked", "not_checkable"
    ]
    findings: list[OwaspFinding] = Field(default_factory=list)


class OwaspResponse(_StrictModel):
    agent_id: str
    posture_at: str | None = None
    stale: bool = False
    categories: list[OwaspCategory]
    attempts: WebActivity | None = None


class SiteCertificate(_StrictModel):
    state: Literal["trusted", "untrusted", "unreachable"]
    not_after: str | None = None
    issuer: str | None = None
    problem: str | None = None


class SiteInfoResponse(_StrictModel):
    state: Literal["ok", "local", "unresolved", "no_address"]
    addresses: list[str] = Field(default_factory=list)
    certificate: SiteCertificate | None = None


class AckAlertResponse(_StrictModel):
    success: bool = True
    event_id: str


class AckAlertsRequest(_StrictModel):
    event_ids: list[str] = Field(min_length=1, max_length=500)


class AckAlertsResponse(_StrictModel):
    success: bool = True
    acknowledged: int


class RevokeAgentResponse(_StrictModel):
    success: bool = True
    agent_id: str
    status: AgentStatus = "revoked"
    ca_revocation_failed: bool = False


class DeleteAgentResponse(_StrictModel):
    success: bool = True
    agent_id: str


class ApproveBaselineRequest(_StrictModel):

    baseline_hash: str = Field(min_length=64, max_length=64)


class ApproveBaselineResponse(_StrictModel):
    success: bool = True
    agent_id: str
    pinned_baseline_hash: str | None = None


class WPZoneOption(_StrictModel):
    zone_id: str
    zone_name: str
    zone_type: str


class WPAgentSettingsResponse(_StrictModel):

    enabled: bool
    relay_url: str
    effective_relay_url: str
    direct_enabled: bool
    direct_port: int
    available_zones: list[WPZoneOption] = Field(default_factory=list)
    enroll_token_ttl_seconds: int
    default_heartbeat_timeout_seconds: int
    host_defaults: HostSettings
    direct_listener_running: bool
    direct_listener_error: str | None = None


class UpdateWPAgentSettingsRequest(_StrictModel):
    relay_url: str | None = Field(default=None, max_length=256)
    direct_enabled: bool | None = None
    direct_port: int | None = Field(default=None, ge=1024, le=65535)

    @field_validator("relay_url")
    @classmethod
    def _validate_relay_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        text = v.strip()
        if not text:
            return ""
        if _CONTROL_CHAR_RE.search(text) or any(ch.isspace() for ch in text):
            raise ValueError("invalid relay_url")
        parts = urlsplit(text)
        if parts.scheme != "wss" or not parts.hostname:
            raise ValueError("relay_url must use wss:// with a valid hostname")
        return text
