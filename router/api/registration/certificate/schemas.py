#!/usr/bin/env python3

from typing import Any

from pydantic import BaseModel, Field


class CertificatePinVerifyRequest(BaseModel):

    device_uuid: str = Field(
        ..., min_length=1, max_length=50, description="Device UUID"
    )
    cert_pin: str = Field(
        ...,
        min_length=4,
        max_length=8,
        pattern=r"^\d{4,8}$",
        description="Certificate PIN (4-8 digits)",
    )
    partial_token: str | None = Field(
        None,
        min_length=32,
        max_length=256,
        description="Partial authentication token from certificate login",
    )


class CertificatePasskeyVerifyRequest(BaseModel):

    device_uuid: str = Field(
        ..., min_length=1, max_length=50, description="Device UUID"
    )
    partial_token: str = Field(
        ...,
        min_length=32,
        max_length=128,
        description="Partial authentication token from certificate login",
    )
    credential: dict[str, Any] = Field(
        ..., description="WebAuthn credential response from navigator.credentials.get()"
    )


class TLSProbeResult(BaseModel):

    presented: bool = Field(..., description="Did the handshake carry a certificate")
    cert_pem: str | None = Field(
        None, max_length=16384, description="PEM the browser presented, if any"
    )
    attestation: str = Field(
        ..., min_length=64, max_length=64, description="Hex HMAC-SHA256 from the probe"
    )


class InstallationChallengeRequest(BaseModel):

    device_uuid: str = Field(
        ..., min_length=1, max_length=50, description="Device UUID to verify"
    )
    verification_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Verification token from certificate generation",
    )


class VerifyInstallationRequest(InstallationChallengeRequest):

    challenge: str = Field(
        ...,
        min_length=16,
        max_length=128,
        description="Server-issued possession challenge signed by the software key",
    )
    cert_pin: str | None = Field(
        None,
        min_length=4,
        max_length=8,
        pattern=r"^\d{4,8}$",
        description="Certificate PIN for 2FA verification (optional for WebAuthn)",
    )
    signature: str | None = Field(
        None,
        min_length=1,
        description="Base64-encoded signature of challenge (software key path)",
    )
    key_storage_method: str | None = Field(
        None,
        max_length=50,
        description="Key storage method: 'software', 'tpm_webauthn', or 'secure_enclave_webauthn'",
    )
    authenticator_data: str | None = Field(
        None, description="Base64url-encoded WebAuthn authenticator data (TPM path)"
    )
    client_data_json: str | None = Field(
        None, description="Base64url-encoded WebAuthn client data JSON (TPM path)"
    )
    webauthn_signature: str | None = Field(
        None, description="Base64url-encoded WebAuthn assertion signature (TPM path)"
    )
    credential_id: str | None = Field(
        None,
        description="Base64url-encoded credential ID used for assertion (TPM path)",
    )
    tls_probe: TLSProbeResult | None = Field(
        None,
        description=(
            "What the setup-time certificate probe answered (DF22-01): whether "
            "the browser presented a certificate in a TLS handshake, the PEM it "
            "presented, and the probe's HMAC attestation over token+PEM"
        ),
    )


class AssertionOptionsRequest(BaseModel):

    device_uuid: str = Field(..., min_length=1, max_length=128)
    setup_id: str = Field(..., min_length=20, max_length=50)
    session_token: str = Field(..., min_length=32, max_length=64)


class ExportClientErrorRequest(BaseModel):

    device_uuid: str = Field(..., min_length=1, max_length=50)
    verification_token: str | None = Field(
        None,
        min_length=32,
        max_length=64,
        description="Token from /generate (desktop / phone-in-browser wizard)",
    )
    mobile_setup_id: str | None = Field(
        None,
        min_length=8,
        max_length=64,
        pattern=r"^[A-Za-z0-9_-]{8,64}$",
        description="Mobile setup session id (QR flow)",
    )
    stage: str = Field(
        default="pkcs12",
        max_length=32,
        pattern=r"^[A-Za-z0-9_-]{1,32}$",
        description="Export stage that failed",
    )
    error_name: str = Field(
        default="Error",
        max_length=64,
        pattern=r"^[A-Za-z0-9_.-]{1,64}$",
        description="Error class name reported by the browser",
    )
    error_message: str = Field(
        default="", max_length=500, description="Browser error message, truncated"
    )
    user_agent: str = Field(
        default="", max_length=300, description="navigator.userAgent, truncated"
    )


class TpmChallengeResponse(BaseModel):
    success: bool
    challenge: str


class TpmIssuedCertificateResponse(BaseModel):
    success: bool
    message: str
    certificate_pem: str
    device_uuid: str
    expires_at: str
    ca_chain_pem: str
    verification_token: str
    key_storage_method: str
    credential_id: str
    redirect_url: str


class RetiredScepProfileResponse(BaseModel):
    success: bool
    error: str
