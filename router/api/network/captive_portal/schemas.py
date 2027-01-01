from typing import Literal

from pydantic import BaseModel


class CaptiveHealthResponse(BaseModel):

    status: Literal["ok"] = "ok"


class CaptiveHealthDiagnostics(CaptiveHealthResponse):

    server: str
    port: int
    ca_available: bool
    static_mounted: bool
    static_probe_ok: bool
    asset_version: str
    css_inlined: bool
    static_dir: str


class CaptivePinVerified(BaseModel):

    success: Literal[True]
    message: str
    redirect_url: str
    setup_id: str
    session_token: str


class CaptivePinStatus(BaseModel):

    active: bool
    remaining_seconds: int | None = None
    validity_seconds: int | None = None
    setup_id: str | None = None
    message: str | None = None
    error: str | None = None


class CaptiveSessionToken(BaseModel):
    success: Literal[True]
    setup_id: str
    session_token: str


class CaptiveSetupUnavailable(BaseModel):
    success: Literal[False]
    message: str


class CaptiveQrResponse(BaseModel):
    success: Literal[True]
    wifi_qr: str
    ca_url: str
    setup_url: str


class CaptiveCleanupResponse(BaseModel):
    success: Literal[True]
    cleaned: int
    message: str


class CaptiveStatistics(BaseModel):

    pending_devices: int | None = None
    blocked_devices: int | None = None
    authorized_devices: int | None = None
    max_pending_devices: int | None = None
    authorization_timeout: int | None = None
    portal_url: str | None = None
