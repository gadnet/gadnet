from typing import Any, Literal, NotRequired

from typing_extensions import TypedDict

from ..auth.models import UnlockRequest


class BrowserCertificate(TypedDict):

    certificate_pem: str
    ca_chain_pem: str
    serial: str
    expires_at: str


class BrowserCertificateResponse(BrowserCertificate):
    success: Literal[True]


class TunnelTokenResponse(TypedDict):
    success: Literal[True]
    token: str
    token_type: Literal["Bearer"]
    expires_in: int
    policy_poll_seconds: int


class PairRedeemedResponse(TunnelTokenResponse):
    session_id: str
    username: str
    profile_code_required: bool
    certificate: NotRequired[BrowserCertificate]
    vault_key: NotRequired[str]
    vault_key_withheld: NotRequired[bool]
    passkey_setup_url: NotRequired[str]


class BrowserPasskeyStatusResponse(TypedDict):
    registered: bool


class PairConfirmation(TypedDict):
    approval: str
    username: str
    purpose: str
    profile_code_required: bool
    profile_code_setup: bool
    profile_code_current_required: bool
    mobile_code_choice: bool
    mobile_passkey_only: bool


class PairConfirmationResponse(TypedDict):
    success: Literal[True]
    confirm: PairConfirmation
    expires_in: int


class PairApprovedResponse(TypedDict):
    success: Literal[True]
    redirect: str
    expires_in: int


class PairCancelledResponse(TypedDict):
    success: Literal[True]
    cancelled: bool


class RemoteVaultKeyResponse(TypedDict):
    vault_key: str


class VaultKeyResponse(RemoteVaultKeyResponse):
    success: Literal[True]
    passkey_setup_url: NotRequired[str]


class BrowserNotification(TypedDict):
    id: str
    type: str
    title: str
    body: str
    level: Literal["alert", "info"]
    created_at: str
    url: str
    admin_only: NotRequired[bool]


class BrowserNotificationsResponse(TypedDict):
    notifications: list[BrowserNotification]


class BrowserNotificationAck(TypedDict):
    acknowledged: int


class TurnCredentialsResponse(TypedDict):
    urls: list[str]
    username: str
    credential: str
    ttl: int


class BrowserPolicyResponse(TypedDict):

    version: str
    generated_at: str
    expires_at: str
    username: str
    language: str
    roles: list[str]
    role_defaults: dict[str, Any]
    keywords: list[dict[str, Any]]
    url_patterns: list[str]
    youtube_channels: list[str]
    youtube_videos: list[str]
    social_handles: list[str]
    youtube_channels_allow: list[str]
    youtube_videos_allow: list[str]
    social_handles_allow: list[str]
    domain_rules: dict[str, list[str]]
    domain_lists: NotRequired[list[dict[str, Any]]]
    home_only_lists: list[dict[str, str]]
    exceptions: list[str]
    entry_grants: list[dict[str, str]]
    social_rules: NotRequired[dict[str, Any]]
    safe_search: bool
    blocked_categories: list[str]
    container_selectors: list[str]
    script_version: int
    gateway: dict[str, Any]
    content_blocking: dict[str, Any]
    ai_access: dict[str, Any]
    router_host: str
    router_admin_port: NotRequired[int]
    notifications: dict[str, Any]
    devtools: bool
    fraud_protection: dict[str, Any]


class FilterListEntry(TypedDict):
    id: str
    kind: str
    sha256: str
    size: int
    updated_at: str


class BrowserFilterIndexResponse(TypedDict):
    version: str
    lists: list[FilterListEntry]


class BrowserUnlockRequestsResponse(TypedDict):
    success: Literal[True]
    requests: list[UnlockRequest]


class BrowserUnlockRequestResponse(TypedDict):
    success: Literal[True]
    created: bool
    request: UnlockRequest


class RemoteUnlockRequestView(TypedDict):
    request_id: str
    domain: str
    target_type: str
    target: str | None
    reason: str
    status: str
    created_at: str
    decided_at: str | None
    granted_until: str | None


class RemoteUnlockGrant(TypedDict):
    domain: str
    until: str
    target_type: NotRequired[str]
    target: NotRequired[str]
    valid_for_seconds: int


class RemoteUnlockRequestsResponse(TypedDict):
    requests: list[RemoteUnlockRequestView]
    grants: list[RemoteUnlockGrant]


class RemoteUnlockRequestResponse(TypedDict):
    success: Literal[True]
    created: bool
    request: RemoteUnlockRequestView


class BrowserUsageResponse(TypedDict):
    success: Literal[True]
    counted: int


class BrowserCallStateResponse(TypedDict):
    success: Literal[True]
    pulse_seconds: int
    refresh_seconds: int
    state_ttl_seconds: int


class GatewayTokenResponse(TypedDict):
    ok: bool
    username: NotRequired[str]
    session_id: NotRequired[str]
    user_uuid: NotRequired[str | None]
    error: NotRequired[str]


class PostureReportResponse(TypedDict):
    success: Literal[True]
    status: str
    compliant: NotRequired[bool]
    reasons: NotRequired[list[str]]
    source: NotRequired[str]
    age_seconds: NotRequired[int]
    report: NotRequired[dict[str, Any]]


class PostureRequirements(TypedDict):
    max_age_seconds: int
    min_windows_build: int
    max_android_patch_days: int
    require_defender: bool
    require_firewall: bool
    require_disk_encryption: bool
    require_screen_lock: bool


class PostureSettingsResponse(TypedDict):
    required: bool
    device_identification_required: bool
    requirements: PostureRequirements


class RemoteTokenResponse(TypedDict):
    token: str
    expires_in: int


class RemoteBootstrapResponse(TypedDict):
    relay_url: str
    channel: str
    client_secret: str


class RemoteNativeAccess(TypedDict):
    ports: list[int]
    allowed_packages: list[str]
    grant_hours: int


class RemoteResource(TypedDict):
    id: str
    label: str
    service: str
    port: int
    sensitive: bool
    address: str
    available: bool
    is_online: bool | None
    identity: dict[str, Any] | None
    native: NotRequired[RemoteNativeAccess]


class RemoteResourcesResponse(TypedDict):
    resources: list[RemoteResource]


class RemoteUnlockTicket(TypedDict):
    ticket: str
    expires_in: int


class RemoteUnlockPending(TypedDict):
    pending: Literal[True]


class RemoteUnlockGranted(TypedDict):
    grant: str
    expires_in: int


class RemoteSuccessResponse(TypedDict):
    success: Literal[True]


class RemoteCallStatus(TypedDict):
    call_protection: bool
    pulse_seconds: int
    refresh_seconds: int
    tail_seconds: int
    call_active: bool
    trigger_domains: list[str]
    remote_tool_domains: list[str]


class RemoteCallHitResponse(TypedDict):
    success: Literal[True]
    alerted: bool
