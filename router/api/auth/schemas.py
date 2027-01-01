#!/usr/bin/env python3
# pylint: disable=no-self-argument

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from .models import CalendarRestrictions, WeeklySchedule, validate_session_policy_zones


class AuthLoginAction(BaseModel):

    url: str
    method: Literal["GET", "POST"]
    description: str


class AuthLoginActions(BaseModel):

    certificate: AuthLoginAction
    setup: AuthLoginAction


class AuthLoginOptionsResponse(BaseModel):

    success: Literal[False]
    error: str
    message: str
    auth_options: AuthLoginActions
    redirect: str | None


class SecureCertificateRequest(BaseModel):

    username: str = Field(
        ...,
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z0-9_\-\.]+$",
        description="Username (alphanumeric, underscore, hyphen, dot allowed)",
    )
    certificate: str = Field(
        ...,
        min_length=100,
        max_length=10000,
        description="PEM encoded certificate",
    )
    device_fingerprint: str | None = Field(
        None,
        min_length=32,
        max_length=128,
        pattern=r"^[a-fA-F0-9]+$",
        description="Device fingerprint for binding validation",
    )

    @field_validator("certificate", mode="before")
    def validate_certificate_format(cls, v):
        if not v.strip():
            raise ValueError("Certificate cannot be empty")

        if (
            "-----BEGIN CERTIFICATE-----" not in v
            or "-----END CERTIFICATE-----" not in v
        ):
            raise ValueError("Invalid certificate format - must be PEM encoded")

        return v.strip()

    @field_validator("username", mode="before")
    def sanitize_username(cls, v):
        import html

        return html.escape(v.lower().strip())


class SecureWebAuthnRequest(BaseModel):

    id: str = Field(
        ..., min_length=16, max_length=512, description="WebAuthn credential ID"
    )
    rawId: str = Field(
        ..., min_length=16, max_length=512, description="Raw WebAuthn credential ID"
    )
    raw_id: str | None = Field(
        default=None, description="Raw WebAuthn credential ID (snake_case alias)"
    )
    response: dict[str, Any] = Field(..., description="WebAuthn response object")
    type: str = Field(
        default="public-key",
        pattern=r"^public-key$",
        description="WebAuthn credential type",
    )

    def model_post_init(self, __context):
        if self.rawId and not self.raw_id:
            self.raw_id = self.rawId
        elif self.raw_id and not self.rawId:
            self.rawId = self.raw_id

    @field_validator("response", mode="before")
    def validate_response_structure(cls, v):
        if not isinstance(v, dict):
            raise ValueError("WebAuthn response must be a dictionary")

        required_fields = ["clientDataJSON"]
        for field in required_fields:
            if field not in v:
                raise ValueError(f"Missing required WebAuthn response field: {field}")

        dangerous_keys = ["__", "eval", "exec", "import", "class", "def"]
        for key in v.keys():
            if any(dangerous in str(key).lower() for dangerous in dangerous_keys):
                raise ValueError(
                    f"Potentially dangerous key in WebAuthn response: {key}"
                )

        return v


class WebAuthnRegistrationResponse(BaseModel):

    id: str
    rawId: str
    raw_id: str | None = None
    response: dict[str, Any]
    type: str = "public-key"
    transports: Any = None

    def model_post_init(self, __context):
        if self.rawId and not self.raw_id:
            self.raw_id = self.rawId
        elif self.raw_id and not self.rawId:
            self.rawId = self.raw_id


class WebAuthnAuthenticationResponse(BaseModel):

    id: str
    rawId: str
    raw_id: str | None = None
    response: dict[str, Any]
    type: str = "public-key"

    def model_post_init(self, __context):
        if self.rawId and not self.raw_id:
            self.raw_id = self.rawId
        elif self.raw_id and not self.rawId:
            self.rawId = self.raw_id


class RefreshTokenRequest(BaseModel):

    refresh_token: str | None = Field(
        None,
        min_length=20,
        max_length=2048,
        description="JWT refresh token to exchange for new access token (optional if provided in HttpOnly cookie)",
    )
    device_fingerprint: str | None = Field(
        None,
        min_length=32,
        max_length=128,
        pattern=r"^[a-fA-F0-9]+$",
        description="Device fingerprint for additional security",
    )

    @field_validator("refresh_token", mode="before")
    def validate_refresh_token(cls, v):
        if not v:
            return None

        v = v.strip()
        if not v:
            return None

        parts = v.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token format")

        return v


class MeResponse(BaseModel):

    username: str = Field(..., description="Authenticated username")
    user_uuid: str = Field(..., description="Stable per-user UUID")
    roles: list[str] = Field(default_factory=list, description="Granted role list")


class UserContextSessionInfo(BaseModel):

    session_id: str = Field(..., description="Opaque session identifier (UUID)")
    username: str = Field(..., description="Authenticated username")
    zone: str = Field(..., description="Network zone the device was placed in")
    expires_at: str | None = Field(
        None, description="ISO-8601 expiry timestamp; null when no expiry"
    )
    login_time: str = Field(..., description="ISO-8601 login timestamp")


class UserContextLoginResponse(BaseModel):

    success: bool = Field(True, description="True when the session was created")
    message: str = Field(..., description="Human-readable status message")
    session: UserContextSessionInfo = Field(
        ..., description="Session details for the newly-authenticated device"
    )


class UserContextHeartbeatResponse(BaseModel):

    success: bool = Field(True, description="True when the heartbeat was accepted")
    message: str = Field(..., description="Human-readable status message")
    timestamp: str = Field(
        ..., description="ISO-8601 timestamp of the heartbeat acknowledgement"
    )


class UserContextLogoutResponse(BaseModel):

    success: bool = Field(
        ..., description="True when the session was terminated cleanly"
    )
    message: str = Field(..., description="Human-readable status message")


class PasskeyVerifyRequest(BaseModel):

    device_mac: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    ip_address: str | None = None
    credential: dict


class CreatePolicyRequest(BaseModel):

    username: str = Field(..., min_length=3, max_length=50)
    device_mac: str | None = Field(
        None,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Optional - modern devices randomize MAC addresses for privacy",
    )
    device_name: str = Field(..., min_length=1, max_length=64)
    session_mode: str = Field(
        ..., pattern=r"^(disabled|per_device|per_user|per_user_with_schedule)$"
    )
    timeout_minutes: int = Field(default=480, ge=0, le=10080)
    require_reauthentication: bool = True
    allowed_zones: list[str] = Field(default=["guest"])
    schedule: WeeklySchedule | None = None
    calendar_restrictions: CalendarRestrictions | None = None
    unauthorized_action: str = Field(
        default="quarantine", pattern=r"^(block|quarantine|isolation)$"
    )

    @field_validator("allowed_zones")
    @classmethod
    def validate_zones(cls, value: list[str]) -> list[str]:
        return validate_session_policy_zones(value)


class AuthCertificate2FAResponse(BaseModel):

    success: bool = Field(True, description="Always True on this branch")
    requires_2fa: bool = Field(
        True,
        description="True — second factor (PIN or passkey) must be presented",
    )
    cert_serial: str = Field(..., description="Hex serial of the verified certificate")
    partial_token: str = Field(
        ...,
        description="Opaque token tying the verified certificate to the upcoming 2FA step",
    )
    two_fa_method: str = Field(
        ..., description="Configured 2FA method: ``pin`` or ``passkey``"
    )
    message: str = Field(..., description="Human-readable next-step instruction")
    verify_url: str = Field(..., description="Endpoint the client should POST to next")
    expires_in: int = Field(
        ..., description="Seconds until the partial_token expires (typically 300)"
    )


class AuthWebAuthnDiagnosticsHeaders(BaseModel):

    user_agent: str = Field(
        default="", description="User-Agent (truncated to 150 chars)"
    )
    sec_fetch_mode: str | None = None
    sec_fetch_site: str | None = None


class AuthWebAuthnDiagnosticsResponse(BaseModel):

    server_time: str = Field(..., description="ISO-8601 UTC server timestamp")
    client_ip: str = Field(..., description="Client IP as observed by the server")
    is_https: bool = Field(..., description="True if the request scheme is https")
    protocol: str = Field(..., description="Request URL scheme (http/https)")
    host: str | None = None
    port: int | None = None
    origin: str | None = Field(None, description="Origin header (None if absent)")
    rp_id: str = Field(..., description="WebAuthn Relying Party ID")
    rp_name: str = Field(..., description="WebAuthn Relying Party display name")
    allowed_origins: list[str] = Field(
        default_factory=list, description="Origins WebAuthn registration accepts"
    )
    webauthn_enabled: bool = Field(
        ..., description="True when the webauthn_manager is initialised"
    )
    headers: AuthWebAuthnDiagnosticsHeaders
    troubleshooting_tips: list[str] = Field(default_factory=list)


class AuthWebAuthnBeginResponse(BaseModel):

    success: bool = Field(True, description="True when challenge generation succeeded")
    options: dict[str, Any] = Field(
        ..., description="WebAuthn PublicKeyCredentialRequestOptions"
    )


class AuthWebAuthnCompleteResponse(BaseModel):

    success: bool = Field(True)
    access_token: str = Field(..., description="JWT access token")
    refresh_token: str = Field(..., description="JWT refresh token (rotated on use)")
    token_type: str = Field("bearer", description="OAuth-style token type")
    expires_in: int = Field(..., description="Access token lifetime in seconds")
    user_id: str = Field(..., description="Authenticated user UUID")
    username: str = Field(..., description="Authenticated username")
    vlan_transition: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Zone/VLAN-transition payload when the admin's IP needed to be "
            "moved into the admin zone. Null when the user already had the "
            "right zone or no transition was required."
        ),
    )


class AuthLogoutResponse(BaseModel):

    success: bool = Field(..., description="True on a clean logout")
    message: str = Field(..., description="Human-readable status message")


class AuthRefreshResponse(BaseModel):

    success: bool = Field(True)
    access_token: str = Field(..., description="Rotated JWT access token")
    refresh_token: str = Field(..., description="Rotated JWT refresh token")
    token_type: str = Field("bearer")
    expires_in: int = Field(..., description="Access token lifetime in seconds")
    message: str = Field(..., description="Human-readable status message")


class AuthRefreshMethodNotAllowedResponse(BaseModel):

    success: bool = Field(False)
    message: str = Field(...)


class AuthUnlockChallengeCredential(BaseModel):

    id: str
    type: str = Field("public-key")
    transports: list[str] = Field(default_factory=list)


class AuthUnlockChallengeResponse(BaseModel):

    challenge: str = Field(..., description="Base64url-encoded WebAuthn challenge")
    allowCredentials: list[AuthUnlockChallengeCredential] = Field(default_factory=list)
    timeout: int = Field(60000, description="WebAuthn timeout in milliseconds")
    userVerification: str = Field("required")


class AuthSessionConfigResponse(BaseModel):

    lock_screen_timeout_minutes: int
    lock_screen_max_attempts: int
    session_timeout_minutes: int
    session_refresh_minutes: int
    idle_logout_minutes: int
    absolute_timeout_minutes: int


class AuthUnlockResponse(BaseModel):

    success: bool
    message: str


class AuthTokenStatsResponse(BaseModel):

    success: bool = Field(True)
    metrics: dict[str, Any]


class AuthUserTokenStatsResponse(BaseModel):

    success: bool = Field(True)
    user_metrics: dict[str, Any]


class AuthCsrfTokenResponse(BaseModel):

    csrf_token: str = Field(..., description="CSRF token; client must echo via header")
    expires_in: int = Field(..., description="Token lifetime in seconds (3600)")


class AuthStatusManagers(BaseModel):

    security_manager: str
    token_manager: str
    two_fa_manager: str
    limiter: str
    webauthn_manager: str


class AuthStatusResponse(BaseModel):

    status: str = Field(..., description="``healthy`` or ``degraded``")
    managers: AuthStatusManagers
    import_error: str | None = Field(
        None, description="Import-time error message if managers failed to load"
    )


class AuthAdminStatusResponse(BaseModel):

    admin_configured: bool = Field(
        ..., description="True if any admin user has been registered"
    )
    has_credentials: bool = Field(
        ...,
        description=(
            "True if at least one admin can sign in - a passkey OR a "
            "certificate-2FA record (admin_authenticator_kind)"
        ),
    )
    dev_mock_enabled: bool = Field(
        False,
        description=(
            "True when the dev seed launcher is active "
            "(IS_DEVELOPMENT + GADNET_TEST_MOCK_ADMIN=1). "
            "Frontend uses this flag to skip the passkey-required modal "
            "even when has_credentials is false. Never true in production."
        ),
    )


class AuthCertSessionResponse(BaseModel):

    success: bool = Field(True)
    username: str
    auth_method: str = Field(..., description="``certificate`` or ``existing_session``")
    expires_in: int


class UserContextStatusResponse(BaseModel):

    model_config = {"extra": "allow"}

    session_id: str | None = None
    username: str | None = None
    device_mac: str | None = None
    zone: str | None = None
    expires_at: str | None = None
    is_expired: bool | None = None


class CreatePolicyResponse(BaseModel):

    success: bool = Field(True)
    policy_id: str
    policy: dict[str, Any] = Field(
        ..., description="Created policy as ``UserSessionPolicy.model_dump()``"
    )


class UpdatePolicyResponse(BaseModel):

    success: bool = Field(True)
    policy: dict[str, Any] = Field(
        ..., description="Updated policy as ``UserSessionPolicy.model_dump()``"
    )


class DeletePolicyResponse(BaseModel):

    success: bool = Field(True)
    message: str


class ListPoliciesResponse(BaseModel):

    policies: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Each entry is a ``UserSessionPolicy.model_dump()`` dict",
    )


class GetPolicyResponse(BaseModel):

    model_config = {"extra": "allow"}


class ScheduleTemplatesResponse(BaseModel):

    templates: dict[str, dict[str, Any]] = Field(
        ...,
        description="Map of template name to ``WeeklySchedule.model_dump()``",
    )


class HolidayEntry(BaseModel):

    date: str
    name: str


class HolidaysResponse(BaseModel):

    country: str
    year: int
    holidays: list[HolidayEntry] = Field(default_factory=list)


class PasskeyChallengeResponse(BaseModel):

    model_config = {"extra": "allow"}


class EnrolPasskeyOptionsResponse(BaseModel):
    success: Literal[True]
    options: dict[str, Any]


class EnrolPasskeyCompleteResponse(BaseModel):
    success: Literal[True]
    username: str
    profile_code_set: bool
    admin_login_url: str | None


class MemberLoginCompleteResponse(BaseModel):
    success: Literal[True]
    username: str
    redirect: str


class WebAuthnRelatedOriginsResponse(BaseModel):
    origins: list[str]
