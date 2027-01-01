#!/usr/bin/env python3

from datetime import datetime
from ipaddress import IPv4Address
from typing import Any, Literal

from pydantic import BaseModel, Field, RootModel, field_validator, model_validator

from ...network.switch.models import NetworkSwitch


class NetworkStatsResponse(BaseModel):
    router_status: str
    total_devices: int
    active_sessions: int
    zones: dict[str, dict[str, Any]]


class FailedStep(BaseModel):

    step: str = Field(..., description="Identifier of the workflow step that failed")
    error: str = Field(
        ..., description="Class name + message of the underlying exception"
    )


class BlockDeviceResponse(BaseModel):

    success: bool | Literal["partial"] = Field(
        ...,
        description=(
            "True when every block step succeeded; "
            "literal 'partial' when at least one critical step failed "
            "(see failed_steps for details)."
        ),
    )
    message: str
    device_mac: str
    reason: str | None = None
    duration: int | None = None
    expires_at: str | None = None
    failed_steps: list[FailedStep] | None = None
    est_certificates_revoked: int = 0
    active_est_certificates: int = 0
    firewall_warning: str | None = Field(
        default=None,
        description=(
            "Set when the firewall DROP rule step failed. The device was "
            "moved to the isolation zone but the firewall rule did not "
            "install — the device may still have network access until "
            "the admin inspects the firewall manually and re-runs the block."
        ),
    )


class RecoverPreAdminResponse(BaseModel):

    success: bool | Literal["partial"]
    dry_run: bool
    target_zone: str
    recovered: list[dict[str, Any]] = Field(default_factory=list)
    failed: list[dict[str, Any]] = Field(default_factory=list)


class DeviceListResponse(BaseModel):

    devices: list[dict[str, Any]] = Field(default_factory=list)
    count: int
    total: int
    offset: int
    limit: int
    has_more: bool


class DeviceAuthorizeResponse(BaseModel):

    success: bool
    message: str
    device_mac: str
    zone: str
    status: str | None = None
    stage: str | None = None
    owner: str | None = None


class DeviceRevokeResponse(BaseModel):

    success: bool
    message: str
    device_mac: str


class DeviceRenameData(BaseModel):

    device_id: str
    device_mac: str
    name: str


class DeviceRenameResponse(BaseModel):

    success: bool
    message: str
    data: DeviceRenameData


class DeviceOwnerResponse(BaseModel):

    success: bool
    message: str
    device_mac: str
    owner: str | None = None
    previous_owner: str | None = None


class DeviceTagsResponse(BaseModel):

    device_mac: str
    tags: list[str] = Field(default_factory=list)


class DeviceTagsData(BaseModel):

    device_mac: str
    tags: list[str] = Field(default_factory=list)


class DeviceTagsAddResponse(BaseModel):

    success: bool
    message: str
    data: DeviceTagsData


class DeviceTagsRemoveResponse(BaseModel):

    success: bool
    message: str
    data: DeviceTagsData


class DeviceAssignmentInfo(BaseModel):

    device_mac: str
    device_name: str | None = None
    zone_id: str
    zone_name: str | None = None
    assigned_by: str
    assigned_at: str | None = None


class DeviceAssignZoneResponse(BaseModel):

    success: bool
    message: str
    assignment: DeviceAssignmentInfo
    status: str | None = None
    stage: str | None = None
    warning: str | None = None


class ZoneChangeStatusResponse(BaseModel):

    device_id: str
    mac: str | None = None
    zone_id: str | None = None
    stage: str
    error: str | None = None
    updated_at: str | None = None
    application: dict[str, Any] | None = None


class DeviceIsolateAssignment(BaseModel):

    device_mac: str
    device_name: str
    zone_id: str
    assigned_by: str


class DeviceIsolateResponse(BaseModel):

    success: bool
    message: str
    warning: str
    assignment: DeviceIsolateAssignment


class DeviceConfirmTrustResponse(BaseModel):

    status: Literal["confirmed", "denied"]
    message: str
    device_uuid: str


class AdminZoneMigrationStatus(BaseModel):

    is_in_admin_range: bool
    admin_range: str
    current_ip: str


class AdminDeviceInfoResponse(BaseModel):

    admin_username: str
    admin_device: dict[str, Any] | None = None
    pending_devices: list[dict[str, Any]] = Field(default_factory=list)
    pending_count: int
    zone_migration_status: AdminZoneMigrationStatus | None = None


class DeviceScanStartResponse(BaseModel):

    success: bool
    scan_id: str
    message: str


class DeviceScanResultResponse(BaseModel):

    success: bool
    result: dict[str, Any] | None = None
    identity: dict[str, Any] | None = None
    message: str | None = None


class DeviceScanTriggerResponse(BaseModel):

    success: bool
    scan_id: str
    target: str
    message: str


class SimpleSuccessResponse(BaseModel):

    success: bool
    message: str


class CAStatusResponse(BaseModel):

    root_ca: dict[str, Any] | None = None
    intermediate_ca: dict[str, Any] | None = None
    certificates_issued: int = 0
    infrastructure_ready: bool


class ListCertificatesResponse(BaseModel):

    certificates: list[dict[str, Any]] = Field(default_factory=list)
    total: int
    limit: int
    offset: int
    database_created: str | None = None
    last_updated: str | None = None


class CertificateDetailsResponse(RootModel[dict[str, Any]]):
    pass


class RevokeCertificateResponse(BaseModel):

    success: bool
    message: str
    data: dict[str, Any]


class RegenerateCRLResponse(BaseModel):

    success: bool
    message: str
    data: dict[str, Any]


class BackupCAData(BaseModel):

    backup_path: str | None = None
    backup_timestamp: str | None = None
    included: list[str] = Field(default_factory=list)


class BackupCAResponse(BaseModel):

    success: bool
    message: str
    data: BackupCAData


class ListCABackupsResponse(BaseModel):

    backups: list[dict[str, Any]] = Field(default_factory=list)
    count: int


class RestoreCAResponse(BaseModel):

    success: bool
    message: str
    data: dict[str, Any]


class ExpirationStatusResponse(BaseModel):

    certificates: list[dict[str, Any]] = Field(default_factory=list)


class MTLSStatusResponse(BaseModel):

    mtls_enabled: bool
    mode: Literal["CERT_OPTIONAL", "CERT_NONE"]
    override: bool | None = None
    reason: str = "unknown"
    configured_mtls_enabled: bool
    live_mode: Literal["CERT_OPTIONAL", "CERT_NONE", "CERT_REQUIRED"] | None = None


class ToggleMTLSData(BaseModel):

    mtls_enabled: bool
    mode: Literal["CERT_OPTIONAL", "CERT_NONE"]
    restart_triggered: bool
    restart_scheduled: bool = False
    restart_status_url: str | None = None


class ToggleMTLSResponse(BaseModel):

    success: bool
    message: str
    data: ToggleMTLSData


class PQListenerStatusResponse(BaseModel):

    enabled: bool
    leaf_cert_present: bool
    hostname: str
    source: Literal["override", "system.conf", "default"]


class TogglePQListenerData(BaseModel):

    pq_listener_enabled: bool
    restart_triggered: bool
    restart_scheduled: bool = False
    restart_status_url: str | None = None


class TogglePQListenerResponse(BaseModel):

    success: bool
    message: str
    data: TogglePQListenerData


class IssueLocalCertRequest(BaseModel):

    domain: str = Field(
        ...,
        description="Local hostname (e.g. nas.lan). Must match the local TLD whitelist.",
    )
    ip: IPv4Address | None = Field(
        None,
        description="Optional address for a local DNS record and IP SAN.",
    )
    validity_days: int = Field(
        47,
        ge=1,
        le=100,
        description="Cert validity in days. Default 47 (CA/B 2029 target).",
    )
    extra_sans: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Additional DNS SANs that must satisfy the same TLD whitelist.",
    )
    auto_renew: bool = Field(
        True,
        description="When True the scheduler renews this cert ~14 days before expiry.",
    )
    signature_algorithm: str = Field(
        "classical",
        pattern="^(classical|pq|dual)$",
        description=(
            "How the leaf is signed: 'classical' (EC/RSA Intermediate), "
            "'pq' (ML-DSA-65 Intermediate), or 'dual' (both). PQ/Dual "
            "require the PQ chain to be provisioned — see CA_PQ_ENABLED."
        ),
    )
    classical_key_algo: str | None = Field(
        None,
        pattern="^(ec-p256|ec-p384|rsa-2048|rsa-4096)$",
        description=(
            "Classical leaf-key algorithm. Applies when signature_algorithm "
            "is 'classical' or 'dual'. None falls back to SERVER_KEY_ALGO."
        ),
    )

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, v: str) -> str:
        from api.network.dns_filter.local_records_models import _validate_local_domain

        return _validate_local_domain(v)

    @field_validator("extra_sans")
    @classmethod
    def _validate_extra_sans(cls, v: list[str]) -> list[str]:
        from api.network.dns_filter.local_records_models import _validate_extra_san

        return [_validate_extra_san(d) for d in v]


class IssueLocalCertResponse(BaseModel):

    success: bool = True
    record_id: str
    serial_number: str
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    key_pem: str
    download_url: str
    common_name: str
    signature_algorithm: str = Field(
        "classical",
        description="Algorithm used for issuance ('classical', 'pq', or 'dual').",
    )
    pq_cert_pem: str | None = Field(
        None,
        description="PQ chain PEM. Present when signature_algorithm is 'pq' or 'dual'.",
    )
    pq_key_pem: str | None = Field(
        None,
        description="PQ leaf private key (ML-DSA-65). Delivered once, not persisted.",
    )
    pq_expiry_date: datetime | None = Field(
        None,
        description="Expiry of the PQ leaf when issued.",
    )


class ImportLocalCertResponse(BaseModel):

    success: bool = True
    record_id: str
    serial_number: str
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    download_url: str
    common_name: str


class RenewLocalCertRequest(BaseModel):

    revoke_old: bool = Field(
        True,
        description="When True the previous serial is revoked and added to the CRL.",
    )
    validity_days: int | None = Field(
        None,
        ge=1,
        le=100,
        description="Override validity for this renewal. Defaults to 47 days.",
    )


class RenewLocalCertResponse(IssueLocalCertResponse):

    previous_serial: str | None = None
    previous_serial_revocation: Literal["not_requested", "confirmed", "pending"] = (
        Field(
            "not_requested",
            description="Whether revocation, enforcement and issuer CRL publication were confirmed for all previous certificate legs, including PQ in dual mode. Pending still returns the new one-shot private keys.",
        )
    )


class LocalDnsAddressChange(BaseModel):

    previous_ip: IPv4Address | None
    ip: IPv4Address


class LocalCertListItem(BaseModel):

    record_id: str
    domain: str
    ip: str | None
    cert_serial: str | None = None
    cert_expiry: datetime | None = None
    sync_algorithm: Literal["classical", "pq"] | None = None
    auto_renew: bool
    status: Literal["active", "needs_renew", "revoked", "expired"]
    created_at: datetime
    last_renewed_at: datetime | None = None
    created_by: str
    extra_sans: list[str] = Field(default_factory=list)


class LocalCertListResponse(BaseModel):

    records: list[LocalCertListItem] = Field(default_factory=list)
    total: int


def _validate_fqdn(value: str) -> str:
    import re

    v = value.strip().rstrip(".").lower()
    if not v or len(v) > 253:
        raise ValueError("FQDN must be 1-253 characters")
    if "." not in v:
        raise ValueError("FQDN must contain at least one dot")
    label_re = re.compile(r"^(?:\*|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$")
    for label in v.split("."):
        if not label_re.match(label):
            raise ValueError(f"Invalid FQDN label: {label!r}")
    return v


class IssueCustomCertRequest(BaseModel):

    domain: str = Field(
        ...,
        min_length=1,
        max_length=253,
        description="Primary FQDN for the cert (becomes the CN and the first SAN).",
    )
    san_domains: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Additional dNSName SANs beyond the primary domain.",
    )
    san_ips: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="IP-address SANs (IPv4 or IPv6).",
    )
    validity_days: int = Field(
        47,
        ge=1,
        le=100,
        description="Cert validity in days. Default 47 (CA/B 2029 target).",
    )
    register_dns: bool = Field(
        False,
        description=(
            "When True, also write a local Unbound A-record so router clients "
            "resolve this domain to `register_dns_ip` without external DNS."
        ),
    )
    register_dns_ip: IPv4Address | None = Field(
        None,
        description="IPv4 to bind the A-record to. Required when register_dns is True.",
    )
    signature_algorithm: str = Field(
        "classical",
        pattern="^(classical|pq|dual)$",
        description=(
            "Signature algorithm: 'classical' (EC/RSA), 'pq' (ML-DSA-65), "
            "or 'dual' (both). PQ/Dual require the PQ chain enabled."
        ),
    )
    classical_key_algo: str | None = Field(
        None,
        pattern="^(ec-p256|ec-p384|rsa-2048|rsa-4096)$",
        description=(
            "Classical leaf-key algorithm when signature_algorithm is "
            "'classical' or 'dual'. None falls back to SERVER_KEY_ALGO."
        ),
    )

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, v: str) -> str:
        return _validate_fqdn(v)

    @field_validator("san_domains")
    @classmethod
    def _validate_san_domains(cls, v: list[str]) -> list[str]:
        return [_validate_fqdn(d) for d in v]

    @field_validator("san_ips")
    @classmethod
    def _validate_san_ips(cls, v: list[str]) -> list[str]:
        from ipaddress import ip_address

        out: list[str] = []
        for ip in v:
            try:
                out.append(str(ip_address(ip)))
            except ValueError as e:
                raise ValueError(f"Invalid IP SAN {ip!r}: {e}") from e
        return out

    @model_validator(mode="after")
    def _check_dns_optin(self) -> "IssueCustomCertRequest":
        if self.register_dns and self.register_dns_ip is None:
            raise ValueError("register_dns_ip is required when register_dns is True")
        if self.register_dns:
            from api.network.dns_filter.local_records_models import (
                _validate_local_domain,
            )

            try:
                _validate_local_domain(self.domain)
            except ValueError:
                return self
            raise ValueError(
                "Use the Local Domains tab — the GADNET resolver already "
                "owns this TLD"
            )
        return self


class IssueCustomCertResponse(BaseModel):

    success: bool = True
    serial_number: str
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    key_pem: str
    common_name: str
    download_url: str
    dns_record_registered: bool = False
    dns_warning: str | None = None
    signature_algorithm: str = "classical"
    pq_cert_pem: str | None = None
    pq_key_pem: str | None = None
    pq_expiry_date: datetime | None = None


class SignCSRResponse(BaseModel):

    success: bool = True
    serial_number: str
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    common_name: str
    download_url: str
    signature_algorithm: str = "classical"


class IssueDeviceServiceCertResponse(BaseModel):

    success: bool = True
    serial_number: str
    common_name: str
    device_mac: str
    profile: str
    san_dns: list[str]
    san_ips: list[str]
    expiry_date: datetime
    fingerprint_sha256: str
    cert_pem: str
    ca_chain_pem: str
    key_pem: str | None = None
    p12_b64: str | None = None
    crl_url: str
    ocsp_url: str | None = None
    download_url: str
    warnings: list[str] = Field(default_factory=list)


class DeviceServiceCertListItem(BaseModel):

    serial_number: str
    common_name: str | None = None
    device_mac: str | None = None
    profile: str | None = None
    san_dns: list[str | None] = Field(default_factory=list)
    san_ips: list[str] = Field(default_factory=list)
    issued_date: str | None = None
    expiry_date: str | None = None
    status: str
    key_origin: str | None = None
    issued_by: str | None = None


class DeviceServiceCertListResponse(BaseModel):

    success: bool = True
    enabled: bool
    certificates: list[DeviceServiceCertListItem]
    count: int


class UIOptionsResponse(BaseModel):

    zones: list[dict[str, Any]] = Field(default_factory=list)
    device_types: list[dict[str, Any]] = Field(default_factory=list)
    timezones: list[str] = Field(default_factory=list)
    all_timezones: list[str] = Field(default_factory=list)
    holiday_calendars: list[dict[str, Any]] = Field(default_factory=list)
    session_modes: list[dict[str, Any]] = Field(default_factory=list)
    timeout_options: list[dict[str, Any]] = Field(default_factory=list)
    unauthorized_actions: list[dict[str, Any]] = Field(default_factory=list)
    qos_priorities: list[dict[str, Any]] = Field(default_factory=list)
    device_tags: list[dict[str, Any]] = Field(default_factory=list)
    zone_labels: dict[str, str] = Field(default_factory=dict)
    updated_at: str | None = None


class ConfigDefaultsResponse(RootModel[dict[str, Any]]):
    pass


class DeviceTagsListResponse(BaseModel):

    tags: list[dict[str, Any]] = Field(default_factory=list)


class WiFiSecurityModesResponse(BaseModel):

    security_modes: list[dict[str, Any]] = Field(default_factory=list)


class WiFiChannelsResponse(BaseModel):

    country_code: str
    channels_2ghz: list[Any] = Field(default_factory=list)
    channels_5ghz: list[Any] = Field(default_factory=list)


class SupportedCountriesResponse(BaseModel):

    countries: list[Any] = Field(default_factory=list)


class ZoneLabelsResponse(BaseModel):

    labels: dict[str, Any] = Field(default_factory=dict)


class GetConfigValueResponse(BaseModel):

    key: str
    value: Any


class ConfigKeyData(BaseModel):

    key: str


class UpdateConfigValueResponse(SimpleSuccessResponse):

    data: ConfigKeyData


class ListCredentialsResponse(BaseModel):

    success: bool
    credentials: list[dict[str, Any]] = Field(default_factory=list)
    total_count: int
    other_accounts: list[dict[str, Any]] = Field(default_factory=list)


class CreateZoneInfo(BaseModel):

    zone_id: str
    zone_name: str
    vlan_id: int
    subnet: str
    bridge_name: str
    dhcp_enabled: bool
    internet_access: bool


class CreateZoneResponse(SimpleSuccessResponse):

    zone: CreateZoneInfo
    ipv6_warning: str | None = None


class ListZonesResponse(SimpleSuccessResponse):

    zones: list[dict[str, Any]] = Field(default_factory=list)
    total_zones: int
    network_mode: str


class ZoneStatisticsResponse(SimpleSuccessResponse):

    statistics: dict[str, Any]


class ZoneIPv6StatusResponse(SimpleSuccessResponse):

    unprotected_zones: list[dict[str, Any]] = Field(default_factory=list)
    count: int
    verified: bool = True


class GetZoneInfoResponse(SimpleSuccessResponse):

    zone: dict[str, Any]
    devices: list[dict[str, Any]] = Field(default_factory=list)


class UpdateZoneResponse(SimpleSuccessResponse):

    zone: dict[str, Any]
    applied_changes: list[str] = Field(default_factory=list)


class MoveDeviceToZoneResponse(SimpleSuccessResponse):

    model_config = {"extra": "allow"}


class DeleteZoneDryRunResponse(BaseModel):

    dry_run: bool
    zone_id: str
    device_count: int
    devices: list[dict[str, Any]] = Field(default_factory=list)
    affected_zones: list[str] = Field(default_factory=list)
    requires_migration: bool
    is_default_zone: bool
    ports: list[str] = Field(default_factory=list)
    message: str


class DeleteZoneResponse(SimpleSuccessResponse):

    zone_id: str
    deleted_by: str
    target_zone: str | None = None


class WiFiDefaultsResponse(BaseModel):

    max_clients: int
    hidden: bool
    default_channel: int
    security_mode: str
    country_code: str
    channels_2ghz: list[Any] = Field(default_factory=list)
    channels_5ghz: list[Any] = Field(default_factory=list)
    security_modes: list[dict[str, Any]] = Field(default_factory=list)

    channels_detail: list[dict[str, Any]] = Field(default_factory=list)
    bands: list[dict[str, Any]] = Field(default_factory=list)
    channel_widths: list[dict[str, Any]] = Field(default_factory=list)
    pmf_modes: list[dict[str, Any]] = Field(default_factory=list)
    capabilities: dict[str, Any] = Field(default_factory=dict)
    radio_defaults: dict[str, Any] = Field(default_factory=dict)
    radio_limits: dict[str, Any] = Field(default_factory=dict)


class WiFiConfigResponse(BaseModel):

    configured: bool
    config: dict[str, Any] | None = None
    message: str | None = None


class UpdateWiFiConfigResponse(SimpleSuccessResponse):

    ssid: str
    channel: int
    restart_pending: bool
    warning: str | None = None
    band: str | None = None
    channel_width: str | None = None
    channel_width_note: str | None = None


class WiFiStatusResponse(SimpleSuccessResponse):

    status: dict[str, Any]


class WiFiStationsResponse(SimpleSuccessResponse):

    stations: list[dict[str, Any]]
    count: int


class GenerateWiFiCredentialsResponse(BaseModel):

    ssid: str
    password: str


class WiFiQRCodeResponse(BaseModel):

    qr_image: str
    ssid: str
    password: str | None = None


class WiFiPasswordResponse(BaseModel):

    password: str


class WiFiConnectionProfileResponse(BaseModel):

    platform: str
    filename: str
    content_type: str
    content: str
    device_recognize_url: str | None = None


class WiFiClientLinkResponse(BaseModel):

    client_ip: str
    via_wifi: bool
    mac: str | None = None
    hostname: str | None = None


class WebAuthnRegisterBeginResponse(SimpleSuccessResponse):

    options: dict[str, Any]
    credential_name: str


class WebAuthnRegisteredCredential(BaseModel):

    id: str
    name: str
    device_name: str
    device_type: str
    created_at: str


class WebAuthnRegisterCompleteResponse(SimpleSuccessResponse):

    credential: WebAuthnRegisteredCredential


class WebAuthnCredentialsListResponse(BaseModel):

    credentials: list[dict[str, Any]] = Field(default_factory=list)
    count: int


class VMZoneCompatibilityResponse(BaseModel):

    zone_compatibility: dict[str, bool] = Field(default_factory=dict)
    zones_no_internet: list[str] = Field(default_factory=list)
    blocked_domains_by_zone: dict[str, list[str]] = Field(default_factory=dict)
    whitelisted_domains_by_zone: dict[str, list[str]] = Field(default_factory=dict)


class TopologyData(BaseModel):

    mode: str
    detected_at: Any | None = None
    reason: str
    override: bool
    upgrade_available: dict[str, Any] | None = None
    switches: list[NetworkSwitch] = Field(default_factory=list)


class GetTopologyResponse(SimpleSuccessResponse):

    data: TopologyData


class RedetectTopologyData(BaseModel):

    detected_mode: str
    current_mode: str
    mode_changed: bool


class RedetectTopologyResponse(SimpleSuccessResponse):

    data: RedetectTopologyData


class ApplyTopologyResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class AssignDeviceZoneData(BaseModel):

    mac: str
    zone: str
    assignment_id: str


class AssignDeviceZoneResponse(SimpleSuccessResponse):

    data: AssignDeviceZoneData


class TLSEntriesListResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int
    page: int
    per_page: int


class TLSEntryResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSBulkCreateResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSFeedsListResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int


class TLSFeedResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSFeedRefreshResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSZonePolicyResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSZonePolicyListResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int


class TLSStatisticsResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class TLSObservedListResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int


class TLSBlockedLogResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int


class TLSEnforcerRulesResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    total: int


class SwitchListResponse(SimpleSuccessResponse):

    data: list[dict[str, Any]] = Field(default_factory=list)
    count: int


class SwitchStatusResponse(SimpleSuccessResponse):

    data: dict[str, Any] | list[dict[str, Any]]
    count: int | None = None


class SwitchVLANSyncData(BaseModel):

    synced: bool
    save_required: bool = False
    uplink_port: int | None = None


class SwitchVLANSyncResponse(SimpleSuccessResponse):

    data: SwitchVLANSyncData


class RUMIngestResponse(SimpleSuccessResponse):

    accepted: int


class CreateDevicePolicyResponse(SimpleSuccessResponse):

    data: dict[str, Any]
    policy: dict[str, Any]


class GetUserPoliciesResponse(BaseModel):

    username: str
    policies: list[dict[str, Any]] = Field(default_factory=list)
    count: int


class AuditLogsResponse(BaseModel):

    logs: list[dict[str, Any]] = Field(default_factory=list)
    total: int
    limit: int
    offset: int
    hidden: int = Field(
        default=0,
        description="Entries dropped by exclude_events / exclude_statuses.",
    )
    excluded_events: list[str] = Field(default_factory=list)
    excluded_default: list[str] = Field(default_factory=list)
    excluded_statuses: list[str] = Field(default_factory=list)
    truncated: bool = False
    scanned: int = 0


class AuditConfigResponse(BaseModel):

    default_limit: int
    max_limit: int
    retention_days: int
    auth_retention_days: int
    auto_cleanup_enabled: bool
    excluded_events_default: list[str] = Field(default_factory=list)
    scan_cap: int


class SystemHealthResponse(BaseModel):

    status: str
    database: str
    db_latency_ms: float | None = None
    uptime: str
    recent_activity: int
    services: dict[str, str] = Field(default_factory=dict)
    dhcp_pool: dict[str, Any] | None = None
    zone_pool_warnings: list[str] | None = None
    timestamp: str


class PoolUtilizationResponse(BaseModel):

    admin_pool: dict[str, Any] | None = None
    zone_pools: dict[str, dict[str, Any]] = Field(default_factory=dict)


class HealthCheckSettingsResponse(RootModel[dict[str, Any]]):
    pass


class SaveHealthCheckSettingsResponse(SimpleSuccessResponse):

    bridges: list[str] = Field(default_factory=list)


class GeoIPStatusResponse(SimpleSuccessResponse):

    data: dict[str, Any]


class GDPRExportResponse(RootModel[dict[str, Any]]):
    pass


class GDPREraseResponse(RootModel[dict[str, Any]]):
    pass


class EscrowStatusResponse(BaseModel):

    escrowed: bool
    completed_at: str | None = None
    min_passphrase_chars: int
    finding: str


class EscrowConfirmResponse(BaseModel):

    escrowed: bool
    completed_at: str | None = None


class UserSummaryResponse(BaseModel):

    username: str
    display_name: str | None = None
    roles: list[str] = Field(default=["user"])
    policy_roles: list[str] = Field(default_factory=list)
    is_active: bool = True
    credential_count: int = 0
    created_at: str | None = None
    last_login: str | None = None


class UsersListResponse(BaseModel):

    users: list[UserSummaryResponse]
    total: int
    has_more: bool = False


class UserStatsResponse(BaseModel):

    total_users: int
    active_users: int
    admin_count: int


class UserDetailResponse(BaseModel):

    username: str
    uuid: str
    display_name: str | None = None
    email: str | None = None
    roles: list[str] = Field(default=["user"])
    policy_roles: list[str] = Field(default_factory=list)
    is_active: bool = True
    auth_method: str = "password"
    two_fa_method: str | None = None
    credential_count: int = 0
    created_at: str | None = None
    updated_at: str | None = None
    last_login: str | None = None


class UserActionResponse(BaseModel):

    success: bool
    message: str
    setup_url: str | None = None
    enrol_url: str | None = None
    enrol_guided_url: str | None = None
    enrol_expires_at: str | None = None
    user: UserSummaryResponse | None = None


class VMCommandResponse(BaseModel):

    success: bool
    output: str = ""
    error: str = ""
    device_mac: str = ""
    device_name: str = ""
    simulated: bool = True


class VMBrowseResponse(BaseModel):

    url: str
    domain: str
    accessible: bool
    blocked_by: str | None = None
    reason: str = ""
    device_mac: str = ""
    device_zone: str = ""
    simulated: bool = True


class VMResourceEntry(BaseModel):

    domain: str
    resource_type: str = "other"
    accessible: bool = True
    blocked_by: str | None = None


class VMBrowseResourcesResponse(BaseModel):

    url: str
    resources: list[VMResourceEntry] = []
    total: int = 0
    blocked: int = 0
    device_mac: str = ""
    simulated: bool = True
    status: str = "ok"


class VMDeviceInfo(BaseModel):

    mac_address: str
    name: str = "Unknown"
    ip_address: str = ""
    zone: str = "isolation"
    device_type: str = "unknown"
    online: bool = False
    simulated: bool = True


class PwaSimpleSuccessResponse(BaseModel):

    success: bool
    message: str


class SetupPinValidationResponse(BaseModel):

    success: bool
    message: str
    redirect_url: str


class SessionUserResponse(BaseModel):

    user: dict[str, Any]
    certificate_presented: bool | None = None


class DashboardDataResponse(BaseModel):

    user: dict[str, Any]
    device_stats: dict[str, Any]
    user_devices: list[dict[str, Any]]
    network_status: dict[str, Any]
    recent_activity: list[Any]
    system_info: dict[str, Any]
    health_checks: Any
    session_stats: dict[str, Any]
    admin_device: dict[str, Any] | None = None
    blocked_today: int | None = None
    internet_connectivity: dict[str, Any] = Field(default_factory=dict)


class DiscoverDevicesResponse(BaseModel):

    success: bool
    devices: list[dict[str, Any]] = Field(default_factory=list)
    count: int


class SetupQrResponse(BaseModel):

    success: bool
    qr_code: str
    setup_url: str
    expires_at: str


class ManualSetupTokenResponse(BaseModel):

    success: bool
    token: str
    setup_url: str
    expires_at: str
    expires_in_seconds: int


class CredentialRegisterBeginResponse(BaseModel):

    success: bool
    options: Any
    credential_name: str


class CredentialRegisterCompleteResponse(BaseModel):

    success: bool
    message: str
    credential_id: str


class CredentialStats(BaseModel):

    total_credentials: int
    active_credentials: int
    recently_used: int
    max_allowed: int
    can_add_more: bool


class CredentialStatsResponse(BaseModel):

    success: bool
    stats: CredentialStats


class SessionPoliciesStatsResponse(BaseModel):

    active_sessions: int | None = None
    active_users: int | None = None
    idle_sessions: int | None = None
    inactive_sessions: int | None = None
    last_24h_sessions: int | None = None
    total_policies: int | None = None


class ActiveSessionsListResponse(BaseModel):

    active_sessions: list[dict[str, Any]] = Field(default_factory=list)


__all__ = [
    "AdminDeviceInfoResponse",
    "AdminZoneMigrationStatus",
    "ApplyTopologyResponse",
    "AssignDeviceZoneData",
    "AssignDeviceZoneResponse",
    "AuditConfigResponse",
    "AuditLogsResponse",
    "BackupCAData",
    "BackupCAResponse",
    "BlockDeviceResponse",
    "CAStatusResponse",
    "CertificateDetailsResponse",
    "ConfigDefaultsResponse",
    "ConfigKeyData",
    "CreateDevicePolicyResponse",
    "CreateZoneInfo",
    "CreateZoneResponse",
    "DeleteZoneDryRunResponse",
    "DeleteZoneResponse",
    "DeviceAssignZoneResponse",
    "DeviceAssignmentInfo",
    "DeviceAuthorizeResponse",
    "DeviceConfirmTrustResponse",
    "DeviceIsolateAssignment",
    "DeviceIsolateResponse",
    "DeviceListResponse",
    "DeviceRenameData",
    "DeviceRenameResponse",
    "DeviceOwnerResponse",
    "DeviceRevokeResponse",
    "DeviceScanResultResponse",
    "DeviceScanStartResponse",
    "DeviceScanTriggerResponse",
    "DeviceTagsAddResponse",
    "DeviceTagsData",
    "DeviceTagsListResponse",
    "DeviceTagsRemoveResponse",
    "DeviceTagsResponse",
    "EscrowConfirmResponse",
    "EscrowStatusResponse",
    "ExpirationStatusResponse",
    "FailedStep",
    "GDPREraseResponse",
    "GDPRExportResponse",
    "GenerateWiFiCredentialsResponse",
    "GeoIPStatusResponse",
    "GetConfigValueResponse",
    "GetTopologyResponse",
    "GetUserPoliciesResponse",
    "GetZoneInfoResponse",
    "HealthCheckSettingsResponse",
    "ImportLocalCertResponse",
    "IssueCustomCertRequest",
    "IssueCustomCertResponse",
    "ListCABackupsResponse",
    "ListCertificatesResponse",
    "ListCredentialsResponse",
    "ListZonesResponse",
    "MTLSStatusResponse",
    "MoveDeviceToZoneResponse",
    "NetworkStatsResponse",
    "PQListenerStatusResponse",
    "PoolUtilizationResponse",
    "RUMIngestResponse",
    "RecoverPreAdminResponse",
    "RedetectTopologyData",
    "RedetectTopologyResponse",
    "RegenerateCRLResponse",
    "RestoreCAResponse",
    "RevokeCertificateResponse",
    "SaveHealthCheckSettingsResponse",
    "SignCSRResponse",
    "SimpleSuccessResponse",
    "SupportedCountriesResponse",
    "SwitchListResponse",
    "SwitchStatusResponse",
    "SwitchVLANSyncData",
    "SwitchVLANSyncResponse",
    "SystemHealthResponse",
    "TLSBlockedLogResponse",
    "TLSBulkCreateResponse",
    "TLSEnforcerRulesResponse",
    "TLSEntriesListResponse",
    "TLSEntryResponse",
    "TLSFeedRefreshResponse",
    "TLSFeedResponse",
    "TLSFeedsListResponse",
    "TLSObservedListResponse",
    "TLSStatisticsResponse",
    "TLSZonePolicyResponse",
    "ToggleMTLSData",
    "ToggleMTLSResponse",
    "TogglePQListenerData",
    "TogglePQListenerResponse",
    "TopologyData",
    "UIOptionsResponse",
    "UpdateConfigValueResponse",
    "UpdateWiFiConfigResponse",
    "UpdateZoneResponse",
    "VMZoneCompatibilityResponse",
    "WebAuthnCredentialsListResponse",
    "WebAuthnRegisterBeginResponse",
    "WebAuthnRegisterCompleteResponse",
    "WebAuthnRegisteredCredential",
    "WiFiChannelsResponse",
    "WiFiConfigResponse",
    "WiFiDefaultsResponse",
    "WiFiQRCodeResponse",
    "WiFiSecurityModesResponse",
    "WiFiStatusResponse",
    "ZoneIPv6StatusResponse",
    "ZoneLabelsResponse",
    "ZoneStatisticsResponse",
    "UserSummaryResponse",
    "UsersListResponse",
    "UserStatsResponse",
    "UserDetailResponse",
    "UserActionResponse",
    "VMCommandResponse",
    "VMBrowseResponse",
    "VMResourceEntry",
    "VMBrowseResourcesResponse",
    "VMDeviceInfo",
    "PwaSimpleSuccessResponse",
    "SetupPinValidationResponse",
    "SessionUserResponse",
    "DashboardDataResponse",
    "DiscoverDevicesResponse",
    "SetupQrResponse",
    "ManualSetupTokenResponse",
    "CredentialRegisterBeginResponse",
    "CredentialRegisterCompleteResponse",
    "CredentialStats",
    "CredentialStatsResponse",
    "SessionPoliciesStatsResponse",
    "ActiveSessionsListResponse",
]


class TimelineEntry(BaseModel):

    id: str
    ts_ns: int
    timestamp: str
    event_type: str
    category: Literal["sign_in", "zone", "address", "security", "change"]
    severity: str
    outcome: str | None = None
    actor: str | None = None
    ip_address: str | None = None
    facts: dict[str, Any] = Field(default_factory=dict)


class TimelineResponse(BaseModel):

    kind: Literal["user", "device", "zone"]
    entity_id: str
    entries: list[TimelineEntry] = Field(default_factory=list)
    has_more: bool = False
    next_before: str | None = None
    scan_limited: bool = False
    zone_names: dict[str, str] = Field(default_factory=dict)
    device_names: dict[str, str] = Field(default_factory=dict)


class PwaManifestIcon(BaseModel):
    src: str
    sizes: str
    type: str
    purpose: str


class PwaManifestResponse(BaseModel):
    name: str
    short_name: str
    description: str
    start_url: str
    display: str
    background_color: str
    theme_color: str
    orientation: str
    icons: list[PwaManifestIcon]
    categories: list[str]
    lang: str
    dir: str
    scope: str
    prefer_related_applications: bool


class SetupPinCountdownResponse(BaseModel):
    expires_at: str | None
    remaining_seconds: int


class SetupCompletionResponse(BaseModel):
    setup_id: str
    completed: bool
    is_expired: bool
    expires_at: str | None


class DashboardLiveMetricsResponse(BaseModel):
    versions: dict[str, str]
    cpu: dict[str, Any]
    memory: dict[str, Any]
    disk: dict[str, Any]
    uptime: dict[str, Any]
    hostname: str
    cpu_temperature: dict[str, Any]
    timestamp: str


class DashboardAggregatedResponse(DashboardDataResponse):
    connection_geography: dict[str, Any]
    environment: dict[str, Any]
    security_summary: dict[str, Any]
    crypto_summary: dict[str, Any]
    dns_summary: dict[str, Any]
    ai_summary: dict[str, Any]
    traffic_summary: dict[str, Any]
    attention: dict[str, Any]
    panel_health: dict[str, Any] = Field(alias="_panel_health")
    metadata: dict[str, Any] = Field(alias="_meta")
    timings: dict[str, float] = Field(alias="_timings")


class SecurityNewsSourcesResponse(BaseModel):
    packages: dict[str, list[dict[str, str]]]
    owner: str


class SecurityNewsItem(BaseModel):
    title: str
    url: str
    date: str | None


class SecurityNewsFeedResponse(BaseModel):
    items: list[SecurityNewsItem]
    feed_url: str
    fetched_at: str
    stale: bool


class AuditEventTypesResponse(BaseModel):
    event_types: list[str]
    default_excluded: list[str]


class MemberCertificateResponse(BaseModel):
    success: Literal[True]
    p12_b64: str
    passphrase: str
    filename: str
    expires_at: str


class P2PBlockStatusResponse(BaseModel):
    enabled: bool
    tcp_ports: str
    udp_ports: str


class P2PBlockUpdatedResponse(P2PBlockStatusResponse):
    last_apply: dict[str, Any]


class GeoblockStatusResponse(BaseModel):
    enabled: bool
    countries: list[str]
    direction: str
    country_directions: dict[str, str]
    csv_available: bool
    csv_modified_at: float | None = None
    firewall: dict[str, Any]
    last_apply: dict[str, Any] | None = None


class GeoblockUploadResponse(GeoblockStatusResponse):
    loaded_files: list[str]


class SystemControlAcceptedResponse(BaseModel):
    status: Literal["accepted"]
    action: Literal["reboot", "shutdown"]


class SystemControlStatusResponse(BaseModel):
    action: str | None
    phase: str
    ready_to_power_off: bool
    aborted: bool
    reason: str | None
    flush: dict[str, bool] | None
    persist_degraded: bool
    degraded_steps: list[str]


class VoiceTranscriptionResponse(BaseModel):
    text: str
    language: str


class AssistantActionResponse(BaseModel):

    success: bool
    message: str
    voice_feedback: bool
    speech_text: str
    speech_pending: bool = False
    speech_language: Literal["pl", "en"] | None = None
    audio_base64: str | None = None
    needs_clarification: bool | None = None
    requires_confirmation: bool | None = None
    confirmation_token: str | None = None
    steps: list[str] | None = None
    details: dict[str, Any] | None = None


class AssistantCancelledResponse(BaseModel):
    success: Literal[True]


class WifiPopupDiagnosticsResponse(BaseModel):

    wifi_config_endpoint_would_return: dict[str, Any]
    raw_current_config: dict[str, Any] | None
    current_config_error: str | None
    manager_is_ready: bool
    hostapd_conf_path: str
    hostapd_conf_exists: bool
    hostapd_conf_size_bytes: int | None
    hostapd_conf_mode: str | None
    redis_metadata_key: str
    redis_metadata_value: Any
    redis_metadata_error: str | None
    wifi_status: dict[str, Any] | None
    wifi_status_error: str | None
