from __future__ import annotations

import hmac
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, SecretStr
from starlette.concurrency import run_in_threadpool

from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
    require_admin,
    require_update_admin_proof,
    verify_csrf_token_state_changing,
)
from api.auth.models import User
from api.core.config import get_config, router_hostname
from api.core.exceptions import (
    HTTPBadRequestError,
    HTTPInternalError,
    HTTPNotFoundError,
)
from api.i18n import _, get_current_language
from api.infrastructure.errors import ADMIN_RESPONSES
from api.infrastructure.errors.responses import media_response
from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger
from api.updates import (
    applier,
    candidate,
    compare,
    cve_correlator,
    installed_assessment,
    keyset,
    offline,
    runtime_sbom,
    sbom_local,
    state,
)
from api.updates.known_vulnerabilities import load_known_vulnerabilities
from api.updates.models import CveReport, ReleaseInventory, SbomComponent, UpdatePhase
from api.version import BACKEND_VERSION, FRONTEND_VERSION

logger = get_module_logger(__name__)

updates_router = APIRouter(tags=["system_updates"])

CVE_REPORT_FILENAME = state.CVE_REPORT_FILENAME


class VersionInfo(BaseModel):

    backend: str
    frontend: str
    alpine: str | None = None
    kernel: str | None = None


class PendingUpdate(BaseModel):

    version: str
    kind: str
    summary: str = ""
    reboot_required: bool = False
    requires_offline_update: bool = False
    staged: bool = False
    system_libraries_size: int | None = None
    offline_image_available: bool = False
    offline_image_size: int | None = None
    offline_tool_available: bool = False


class PackageTrackStatus(BaseModel):

    enabled: bool
    background: bool = False
    last_run_at: str | None = None
    last_result: str | None = None
    last_error: str | None = None
    changed: list[str] = Field(default_factory=list)
    available: list[str] = Field(default_factory=list)
    held_back: list[str] = Field(default_factory=list)
    stale_processes: list[str] = Field(default_factory=list)
    needs_attention: bool = False


class UpdateStatusResponse(BaseModel):

    enabled: bool
    rollback_available: bool = False
    rollback_version: str | None = None
    channel: str
    manifest_url: str
    enrollment: dict[str, str] = Field(default_factory=dict)
    phase: str
    phase_label: str
    in_flight: bool
    needs_attention: bool
    versions: VersionInfo
    pending: PendingUpdate | None = None
    auto_security: bool
    auto_feature: bool
    auto_reboot: bool
    window_start: str
    window_end: str
    last_check_at: str | None = None
    last_check_error: str | None = None
    last_success_at: str | None = None
    last_error: str | None = None
    reboot_required: bool = False
    pending_key_offer: bool = False
    packages: PackageTrackStatus | None = None
    target_version: str | None = None
    previous_version: str | None = None
    apply_started_at: str | None = None
    phase_since: str | None = None
    server_time: str
    scheduled_apply_at: str | None = None
    reboot_pending: bool = False
    reboot_at: str | None = None
    reboot_reason: str | None = None


class VulnerabilityRow(BaseModel):

    purl: str
    name: str
    version: str | None = None
    surface: str
    cve: str
    severity: str
    fixed_in: str | None = None
    urls: list[str] = Field(default_factory=list)


class AcceptedVulnerabilityRow(BaseModel):

    component: str
    version: str
    severity: str
    cves: list[str]
    reasons: list[str] = Field(default_factory=list)
    assessments: dict[str, str] = Field(default_factory=dict)


class VulnerabilitiesResponse(BaseModel):
    summary: dict
    findings: list[VulnerabilityRow]
    unmatchable: list[str] = Field(default_factory=list)
    unmatchable_reasons: dict[str, str] = Field(default_factory=dict)
    unmatchable_details: list[dict[str, str | None]] = Field(default_factory=list)
    suppressed: list[VulnerabilityRow] = Field(default_factory=list)
    report_generated: str | None = None
    report_age_days: int | None = None
    report_max_age_days: int
    report_stale: bool = False
    report_fetched_at: str | None = None
    report_error: str | None = None
    report_error_at: str | None = None
    report_error_kind: str | None = None
    accepted: list[AcceptedVulnerabilityRow] = Field(default_factory=list)


class SbomSummaryResponse(BaseModel):

    total: int
    by_surface: dict[str, int]
    unmatchable: int = Field(
        description="Legacy row count of components without a resolvable version; use versionless_components for distinct purls and the vulnerabilities endpoint for report coverage."
    )
    unique_components: int = 0
    versionless_components: int = 0
    runtime_kernel: str | None = None
    inventory_kernel: str | None = None
    kernel_inventory_matches: bool | None = None
    excluded_build_components: int = 0
    observation_error: str | None = None
    unverified_components: int = 0
    generated: str | None = None
    version: str | None = None
    source: str | None = None
    release_url: str | None = None


class ComponentRow(BaseModel):

    name: str
    version: str | None = None
    purl: str
    surface: str
    type: str
    resolvable: bool


class SbomComponentsResponse(BaseModel):

    total: int
    version: str | None = None
    generated: str | None = None
    components: list[ComponentRow]


class CveChangeRow(BaseModel):

    name: str
    purl: str
    cve: str
    severity: str
    fixed_in: str | None = None
    urls: list[str] = Field(default_factory=list)
    status: str = "affected"
    previous_status: str | None = None
    surfaces: list[str] = Field(default_factory=list)


class ComponentChangeRow(BaseModel):

    name: str
    surface: str
    purl: str
    old_version: str | None = None
    new_version: str | None = None


class VulnerabilityChanges(BaseModel):

    comparable: bool
    scope: str = "full_image"
    fixed: list[CveChangeRow] = Field(default_factory=list)
    introduced: list[CveChangeRow] = Field(default_factory=list)
    remaining: list[CveChangeRow] = Field(default_factory=list)
    reclassified: list[CveChangeRow] = Field(default_factory=list)
    system_fixed: list[CveChangeRow] = Field(default_factory=list)
    system_introduced: list[CveChangeRow] = Field(default_factory=list)


class ComponentChanges(BaseModel):
    comparable: bool
    added: list[ComponentChangeRow] = Field(default_factory=list)
    removed: list[ComponentChangeRow] = Field(default_factory=list)
    changed: list[ComponentChangeRow] = Field(default_factory=list)


class CompareResponse(BaseModel):

    available: bool
    installed_version: str
    candidate_version: str | None = None
    fetched_at: str | None = None
    installed_report: bool = False
    candidate_report: bool = False
    sbom_error: str = ""
    cve_error: str = ""
    vulnerabilities: VulnerabilityChanges
    components: ComponentChanges


class ActionResponse(BaseModel):
    success: bool = True
    message: str = ""
    correlation_id: str | None = None


class KeyRow(BaseModel):

    id: str
    fingerprint: str
    algorithm: str
    status: str
    not_before: str | None = None
    not_after: str | None = None
    is_anchor: bool = False


class PendingKeyOffer(BaseModel):

    fingerprints: list[str]
    sequence: int
    source_url: str
    fetched_at: str
    generated: str | None = None


class UpdateKeysResponse(BaseModel):
    trusted: list[KeyRow]
    source: str
    sequence: int
    keyset_generated: str | None = None
    pending: PendingKeyOffer | None = None


class ConfirmKeyRequest(BaseModel):

    fingerprint: str


def _staging_dir() -> str:
    return get_config().updates.STAGING_DIR


def _release_page_url(version: str | None) -> str | None:
    if not version:
        return None
    updates = get_config().updates
    site = (updates.SITE_URL or "").strip().rstrip("/")
    if not site:
        parsed = urlparse(updates.MANIFEST_URL)
        if not parsed.scheme or not parsed.netloc:
            return None
        site = f"{parsed.scheme}://{parsed.netloc}"
    return f"{site}/releases/{updates.CHANNEL}/{version}"


async def _observed_inventory(*, retain_history: bool = True):
    config = get_config().updates
    return await run_in_threadpool(
        runtime_sbom.observe_running_release,
        config.SBOM_PATH,
        config.STAGING_DIR,
        BACKEND_VERSION,
        retain_history=retain_history,
    )


async def _host_versions() -> VersionInfo:
    from api.monitoring.system_info import system_info_collector

    versions = await system_info_collector.get_versions()
    return VersionInfo(
        backend=BACKEND_VERSION,
        frontend=FRONTEND_VERSION,
        alpine=versions.get("alpine_version"),
        kernel=versions.get("kernel_version"),
    )


@updates_router.get(
    "/updates/status",
    response_model=UpdateStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Installed versions, pending update and apply phase",
)
async def get_update_status(
    _current_user: User = Depends(get_current_user_from_request),
) -> UpdateStatusResponse:
    cfg = get_config().updates
    current = state.load(_staging_dir())
    phase = current.phase_enum
    if phase.is_in_flight:
        local_rollback = {"available": False, "version": None}
    else:
        local_rollback = await run_in_threadpool(applier.rollback_status)

    pending = None
    if current.available_version and current.available_version != BACKEND_VERSION:
        try:
            staged = applier.bundle_path(
                _staging_dir(), current.available_version
            ).exists()
        except ValueError:
            staged = False
        offer = (
            offline.load_offer(_staging_dir())
            if current.requires_offline_update
            else None
        )
        if offer is not None and offer.version != current.available_version:
            offer = None
        pending = PendingUpdate(
            version=current.available_version,
            kind=current.available_kind or "feature",
            summary=current.available_summary or "",
            reboot_required=current.reboot_required,
            requires_offline_update=current.requires_offline_update,
            staged=staged,
            system_libraries_size=current.available_system_bytes,
            offline_image_available=bool(offer and offer.image),
            offline_image_size=offer.image.size if offer and offer.image else None,
            offline_tool_available=bool(offer and offer.tools),
        )

    return UpdateStatusResponse(
        rollback_available=local_rollback["available"] and not phase.is_in_flight,
        rollback_version=local_rollback["version"],
        enabled=cfg.ENABLED,
        channel=cfg.CHANNEL,
        manifest_url=cfg.MANIFEST_URL,
        enrollment=await run_in_threadpool(_enrollment_status),
        phase=current.phase,
        phase_label=applier.describe_phase(phase),
        in_flight=phase.is_in_flight,
        needs_attention=phase.needs_admin_attention,
        versions=await _host_versions(),
        pending=pending,
        auto_security=cfg.AUTO_SECURITY,
        auto_feature=cfg.AUTO_FEATURE,
        auto_reboot=cfg.AUTO_REBOOT,
        window_start=cfg.WINDOW_START,
        window_end=cfg.WINDOW_END,
        last_check_at=current.last_check_at or None,
        last_check_error=current.last_check_error or None,
        last_success_at=current.last_success_at or None,
        last_error=current.last_error or None,
        reboot_required=_package_reboot_pending(current),
        pending_key_offer=keyset.load_pending_offer(
            keyset.pending_offer_dir(Path(cfg.KEYSET_DIR), Path(cfg.STAGING_DIR))
        )
        is not None,
        packages=_package_track_status(current),
        target_version=current.target_version or None,
        previous_version=current.previous_version or None,
        apply_started_at=current.last_apply_at or None,
        phase_since=current.updated_at or None,
        server_time=datetime.now(UTC).isoformat(),
        scheduled_apply_at=current.scheduled_apply_at or None,
        **_reboot_status(),
    )


def _reboot_status() -> dict[str, object]:
    from api.updates import post_update_reboot

    request = post_update_reboot.read_request(post_update_reboot._flag_path())
    if request is None:
        return {"reboot_pending": False}
    pending = post_update_reboot.pending_reboot() or {}
    return {
        "reboot_pending": True,
        "reboot_at": pending.get("reboot_at"),
        "reboot_reason": request.get("reason") or None,
    }


_PACKAGE_ATTENTION_RESULTS = frozenset(
    {
        "rollback_failed",
        "rolled_back",
        "parse_error",
        "no_rollback_material",
        "upgrade_failed",
    }
)
_PACKAGE_BENIGN_RESULTS = frozenset(
    {"ok", "no_updates", "available", "offline", "disabled"}
)


def _package_needs_attention(result: str | None) -> bool:
    if not result:
        return False
    return result in _PACKAGE_ATTENTION_RESULTS or result not in _PACKAGE_BENIGN_RESULTS


def _package_track_status(current: state.UpdateState) -> PackageTrackStatus:
    from api.core.config import _get_system_value

    enabled = (
        str(_get_system_value("SECURITY_UPDATES_ENABLED", "true")).strip().lower()
        == "true"
    )
    background = (
        str(_get_system_value("APK_BACKGROUND_UPGRADE", "false")).strip().lower()
        == "true"
    )
    result = current.apk_last_result or None
    return PackageTrackStatus(
        enabled=enabled,
        background=enabled and background,
        last_run_at=current.apk_last_run_at or None,
        last_result=result,
        last_error=current.apk_last_error or None,
        changed=(current.apk_changed or "").split(),
        available=(current.apk_available or "").split(),
        held_back=(current.apk_held_back or "").split(),
        stale_processes=(
            (current.apk_stale_processes or "").split()
            if _package_reboot_pending(current)
            else []
        ),
        needs_attention=_package_needs_attention(result),
    )


def _package_reboot_pending(current: state.UpdateState) -> bool:
    if not current.apk_reboot_required:
        return False
    try:
        ran_at = datetime.fromisoformat(current.apk_last_run_at or "")
    except ValueError:
        return True
    try:
        import psutil

        booted_at = datetime.fromtimestamp(psutil.boot_time(), UTC)
    except Exception:  # noqa: BLE001
        return True
    if ran_at.tzinfo is None:
        ran_at = ran_at.replace(tzinfo=UTC)
    return booted_at < ran_at


def _materialise(keyset_dir: Path, entry) -> Path:
    import tempfile

    directory = Path(tempfile.mkdtemp(prefix="gadnet-key-offer-"))
    path = directory / f"{entry.id.split(':', 1)[-1][:16]}.pem"
    path.write_bytes(keyset.pem_from_der(entry.spki_der))
    return path


@updates_router.get(
    "/updates/keys",
    response_model=UpdateKeysResponse,
    responses=ADMIN_RESPONSES,
    summary="Release keys this device trusts, and any offer awaiting review",
)
async def get_update_keys(
    _current_user: User = Depends(get_current_user_from_request),
) -> UpdateKeysResponse:
    return await run_in_threadpool(read_update_keys)


def read_update_keys(*, require_valid: bool = False) -> UpdateKeysResponse:
    cfg = get_config().updates
    anchor = Path(cfg.PUBKEY_PATH)
    keyset_dir = Path(cfg.KEYSET_DIR)
    when = keyset.trustworthy_now(datetime.now(UTC), anchor)
    store = keyset.load_store(keyset_dir, anchor, now=when)

    rows = [
        KeyRow(
            id=key.id,
            fingerprint=keyset.format_fingerprint(key.id),
            algorithm=key.algorithm,
            status=key.status,
            not_before=key.not_before.isoformat() if key.not_before else None,
            not_after=key.not_after.isoformat() if key.not_after else None,
            is_anchor=key.is_anchor,
        )
        for key in store.keys
    ]

    offer = keyset.load_pending_offer(
        keyset.pending_offer_dir(keyset_dir, Path(cfg.STAGING_DIR)),
        require_valid=require_valid,
    )
    pending = (
        PendingKeyOffer(
            fingerprints=[keyset.format_fingerprint(f) for f in offer.fingerprints],
            sequence=offer.sequence,
            source_url=offer.source_url,
            fetched_at=offer.fetched_at,
            generated=offer.generated,
        )
        if offer is not None
        else None
    )

    return UpdateKeysResponse(
        trusted=rows,
        source="keyset" if store.sequence else "anchor",
        sequence=store.sequence,
        keyset_generated=store.generated,
        pending=pending,
    )


@updates_router.post(
    "/updates/keys/confirm",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Trust an offered release key set after comparing its fingerprint",
    dependencies=[Depends(rate_limit_dependency)],
)
async def confirm_update_key(
    body: ConfirmKeyRequest,
    current_user: User = Depends(require_update_admin_proof),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    cfg = get_config().updates
    anchor = Path(cfg.PUBKEY_PATH)
    keyset_dir = Path(cfg.KEYSET_DIR)

    pending_dir = keyset.pending_offer_dir(keyset_dir, Path(cfg.STAGING_DIR))
    offer = keyset.load_pending_offer(pending_dir)
    if offer is None:
        raise HTTPBadRequestError(
            detail=_("There is no release key waiting to be confirmed.")
        )

    wanted = keyset.parse_fingerprint(body.fingerprint)
    if not any(hmac.compare_digest(wanted, known) for known in offer.fingerprints):
        await audit_logger.log_security_event(
            event_type="update_key_trust_rejected",
            username=current_user.username,
            severity="high",
            details={"reason": "fingerprint mismatch", "sequence": offer.sequence},
        )
        raise HTTPBadRequestError(
            detail=_(
                "That fingerprint does not match the offered key. Check it "
                "again on the publisher's site - if it still differs, do not "
                "confirm."
            )
        )

    offered, parse_error = keyset.parse_keyset(offer.payload)
    if offered is None:
        raise HTTPBadRequestError(
            detail=_("The offered key set is malformed: %(parse_error)s")
            % {"parse_error": parse_error}
        )

    entry = keyset.entry_by_fingerprint(offered, wanted)
    if entry is None:
        raise HTTPBadRequestError(detail=_("That key is not in the offered set."))

    verified = await keyset.verify_with_any(
        offer.payload,
        offer.signature,
        [
            keyset.TrustedKey(
                id=entry.id,
                algorithm=entry.algorithm,
                path=_materialise(pending_dir, entry),
                status="current",
            )
        ],
    )
    if verified is None:
        await audit_logger.log_security_event(
            event_type="update_key_trust_rejected",
            username=current_user.username,
            severity="high",
            details={"reason": "offer does not verify under its own key"},
        )
        raise HTTPBadRequestError(
            detail=_(
                "The offered key set does not verify under the key you "
                "confirmed. Refusing it."
            )
        )

    store = keyset.load_store(keyset_dir, anchor)
    when = keyset.trustworthy_now(datetime.now(UTC), anchor)
    chained = await keyset.verify_with_any(
        offer.payload,
        offer.signature,
        store.candidates(when),
        max_keys=cfg.KEYSET_MAX_KEYS,
    )
    if chained is None:
        await audit_logger.log_security_event(
            event_type="update_key_trust_rejected",
            username=current_user.username,
            severity="critical",
            details={
                "reason": "unchained keyset requires root console confirmation",
                "key_id": entry.id,
                "sequence": offered.sequence,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_(
                "An unchained release key set cannot be installed from the web "
                "panel. Confirm it as root on the router console or SSH using "
                "/opt/gadnet/scripts/security/gadnet-release-key-rescue.sh."
            ),
        )

    decision = keyset.Decision(
        outcome=keyset.Outcome.ACCEPTED,
        keyset=offered,
        verified_by=chained.id,
    )
    try:
        await keyset.apply_decision(
            keyset_dir,
            decision,
            offer.payload,
            offer.signature,
            anchor,
            expected_sequence=store.sequence,
            pending_dir=pending_dir,
        )
    except keyset.KeysetPersistError as exc:
        raise HTTPInternalError(detail=str(exc)) from exc

    await audit_logger.log_security_event(
        event_type="update_key_trust_confirmed",
        username=current_user.username,
        severity="critical",
        details={
            "key_id": entry.id,
            "sequence": offered.sequence,
            "previous_sequence": store.sequence,
            "source_url": offer.source_url,
        },
    )
    return ActionResponse(
        success=True,
        message=_("The new release key is now trusted. Updates will resume."),
    )


@updates_router.post(
    "/updates/keys/reject",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Discard an offered release key set",
    dependencies=[Depends(rate_limit_dependency)],
)
async def reject_update_key(
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    cfg = get_config().updates
    pending_dir = keyset.pending_offer_dir(Path(cfg.KEYSET_DIR), Path(cfg.STAGING_DIR))
    offer = keyset.load_pending_offer(pending_dir)
    if offer is None:
        raise HTTPBadRequestError(
            detail=_("There is no release key waiting to be confirmed.")
        )
    await keyset.clear_pending_offer(pending_dir)
    await audit_logger.log_security_event(
        event_type="update_key_trust_rejected",
        username=current_user.username,
        severity="high",
        details={"reason": "operator declined", "sequence": offer.sequence},
    )
    return ActionResponse(
        success=True,
        message=_("The offered release key was discarded."),
    )


@updates_router.get(
    "/updates/vulnerabilities",
    response_model=VulnerabilitiesResponse,
    responses=ADMIN_RESPONSES,
    summary="Known vulnerabilities affecting the installed component set",
)
async def get_vulnerabilities(
    _current_user: User = Depends(get_current_user_from_request),
) -> VulnerabilitiesResponse:
    config = get_config().updates
    observation = await run_in_threadpool(
        installed_assessment.read_installed_assessment,
        config.STAGING_DIR,
        config.SBOM_PATH,
        BACKEND_VERSION,
        retain_history=True,
    )
    result = observation.result
    assessments = {
        (f.component.name, f.component.version, f.vulnerability.cve): (
            f.vulnerability.effective_status
        )
        for f in (*result.suppressed, *result.findings)
    }
    current = observation.update_state

    def _rows(findings: tuple[cve_correlator.Finding, ...]) -> list[VulnerabilityRow]:
        return [
            VulnerabilityRow(
                purl=f.component.purl,
                name=f.component.name,
                version=f.component.version,
                surface=f.component.surface,
                cve=f.vulnerability.cve,
                severity=f.vulnerability.severity,
                fixed_in=f.vulnerability.fixed_in,
                urls=f.vulnerability.urls,
            )
            for f in findings
        ]

    report_error = current.cve_report_error or None
    return VulnerabilitiesResponse(
        summary=cve_correlator.summarise(result),
        findings=_rows(result.findings),
        unmatchable=[c.purl for c in result.unknown],
        unmatchable_reasons=result.unknown_reasons,
        unmatchable_details=[
            {"purl": c.purl, "name": c.name, "version": c.version, "surface": c.surface}
            for c in result.unknown
        ],
        suppressed=_rows(result.suppressed),
        report_generated=result.report_generated,
        report_age_days=observation.age_days,
        report_max_age_days=observation.max_age_days,
        report_stale=observation.stale,
        report_fetched_at=current.cve_report_fetched_at or None,
        report_error=report_error,
        report_error_at=(current.cve_report_error_at or None) if report_error else None,
        report_error_kind=(
            (current.cve_report_error_kind or None) if report_error else None
        ),
        accepted=[
            AcceptedVulnerabilityRow(
                component=v.component,
                version=v.version,
                severity=v.severity,
                cves=list(v.cves),
                reasons=list(v.reasons),
                assessments={
                    cve: assessments[(v.component, v.version, cve)]
                    for cve in v.cves
                    if (v.component, v.version, cve) in assessments
                },
            )
            for v in load_known_vulnerabilities()
            if v.component not in observation.build_only_names
        ],
    )


@updates_router.get(
    "/updates/sbom/summary",
    response_model=SbomSummaryResponse,
    responses=ADMIN_RESPONSES,
    summary="Installed component counts, excluding unshipped build tooling",
)
async def get_sbom_summary(
    _current_user: User = Depends(get_current_user_from_request),
) -> SbomSummaryResponse:
    inventory = sbom_local.runtime_inventory(await _observed_inventory())
    import platform
    import re

    runtime_kernel = platform.release() if platform.system() == "Linux" else None
    inventory_kernel = next(
        (c.version for c in inventory.components if c.name == "linux-rpi"), None
    )

    package = re.fullmatch(r"(\d+\.\d+\.\d+)-r(\d+)", inventory_kernel or "")
    actual = runtime_kernel
    recorded = f"{package[1]}-{package[2]}-rpi" if package else None
    return SbomSummaryResponse(
        total=inventory.total,
        by_surface=inventory.by_surface,
        unmatchable=len(inventory.unversioned),
        unique_components=len({c.purl for c in inventory.components}),
        versionless_components=len({c.purl for c in inventory.unversioned}),
        runtime_kernel=runtime_kernel,
        inventory_kernel=inventory_kernel,
        kernel_inventory_matches=(actual == recorded) if actual and recorded else None,
        excluded_build_components=inventory.excluded_build_components,
        observation_error=inventory.observation_error,
        unverified_components=len(
            {c.purl for c in inventory.components if c.inventory_status == "unverified"}
        ),
        generated=inventory.generated,
        version=inventory.version,
        source=inventory.source_path or None,
        release_url=_release_page_url(inventory.version),
    )


@updates_router.get(
    "/updates/sbom/components",
    response_model=SbomComponentsResponse,
    responses=ADMIN_RESPONSES,
    summary="Installed inventory components, excluding unshipped build tooling",
)
async def get_sbom_components(
    _current_user: User = Depends(get_current_user_from_request),
) -> SbomComponentsResponse:
    inventory = sbom_local.runtime_inventory(await _observed_inventory())
    rows = sorted(
        (
            ComponentRow(
                name=c.name,
                version=c.version,
                purl=c.purl,
                surface=c.surface,
                type=c.type,
                resolvable=c.has_resolvable_version,
            )
            for c in inventory.components
        ),
        key=lambda r: (r.surface, r.name.lower(), r.version or ""),
    )
    return SbomComponentsResponse(
        total=len(rows),
        version=inventory.version,
        generated=inventory.generated,
        components=rows,
    )


@updates_router.get(
    "/updates/compare",
    response_model=CompareResponse,
    responses=ADMIN_RESPONSES,
    summary="What the offered release changes against the installed one",
)
async def get_update_comparison(
    _current_user: User = Depends(get_current_user_from_request),
) -> CompareResponse:
    return await read_update_comparison()


async def read_update_comparison(
    *, require_valid: bool = False, retain_history: bool = True
) -> CompareResponse:
    staging = _staging_dir()
    current = await run_in_threadpool(state.load, staging, require_valid=require_valid)
    offered = current.available_version
    status = await run_in_threadpool(candidate.load_status, staging)
    installed_report = await run_in_threadpool(
        installed_assessment.load_running_report, staging, BACKEND_VERSION
    )
    empty_vulns = VulnerabilityChanges(comparable=False)
    empty_components = ComponentChanges(comparable=False)

    if not offered or status is None or status.version != offered:
        return CompareResponse(
            available=False,
            installed_version=BACKEND_VERSION,
            candidate_version=offered,
            installed_report=installed_report is not None,
            vulnerabilities=empty_vulns,
            components=empty_components,
        )

    candidate_inventory = await run_in_threadpool(candidate.load_inventory, staging)
    candidate_report = await run_in_threadpool(candidate.load_report, staging)
    if candidate_inventory is not None and candidate_inventory.version != offered:
        candidate_inventory = None
    if candidate_report is not None and candidate_report.version != offered:
        candidate_report = None
    installed = await _observed_inventory(retain_history=retain_history)
    comparison = await run_in_threadpool(
        _format_update_comparison,
        status,
        current.requires_offline_update,
        installed.components,
        installed_report,
        candidate_inventory,
        candidate_report,
    )
    latest = await run_in_threadpool(state.load, staging, require_valid=require_valid)
    if (
        latest.available_version != offered
        or latest.requires_offline_update != current.requires_offline_update
        or await run_in_threadpool(candidate.load_status, staging) != status
    ):
        return CompareResponse(
            available=False,
            installed_version=BACKEND_VERSION,
            candidate_version=latest.available_version,
            installed_report=installed_report is not None,
            vulnerabilities=empty_vulns,
            components=empty_components,
        )
    return comparison


def _format_update_comparison(
    status: candidate.CandidateStatus,
    full_image: bool,
    installed_components: tuple[SbomComponent, ...],
    installed_report: CveReport | None,
    candidate_inventory: ReleaseInventory | None,
    candidate_report: CveReport | None,
) -> CompareResponse:
    offered_components = candidate_inventory.components if candidate_inventory else None
    vulns = compare.cve_delta(
        compare.report_for_inventory(installed_report, installed_components),
        compare.report_for_inventory(candidate_report, offered_components),
        surfaces=compare.surfaces_by_identity(installed_components, offered_components),
        delivered_surfaces=None if full_image else sbom_local.OTA_DELIVERED_SURFACES,
    )
    parts = compare.sbom_delta(installed_components, offered_components)

    def _cve_rows(changes: list[compare.CveChange]) -> list[CveChangeRow]:
        return [
            CveChangeRow(
                name=c.name,
                purl=c.purl,
                cve=c.cve,
                severity=c.severity,
                fixed_in=c.fixed_in,
                urls=list(c.urls),
                status=c.status,
                previous_status=c.previous_status,
                surfaces=list(c.surfaces),
            )
            for c in changes
        ]

    def _component_rows(
        changes: list[compare.ComponentChange],
    ) -> list[ComponentChangeRow]:
        return [
            ComponentChangeRow(
                name=c.name,
                surface=c.surface,
                purl=c.purl,
                old_version=c.old_version,
                new_version=c.new_version,
            )
            for c in changes
        ]

    return CompareResponse(
        available=True,
        installed_version=BACKEND_VERSION,
        candidate_version=status.version,
        fetched_at=status.fetched_at or None,
        installed_report=installed_report is not None,
        candidate_report=candidate_report is not None,
        sbom_error=status.sbom_error,
        cve_error=status.cve_error,
        vulnerabilities=VulnerabilityChanges(
            comparable=vulns.comparable,
            scope="update" if vulns.scoped else "full_image",
            fixed=_cve_rows(vulns.fixed),
            introduced=_cve_rows(vulns.introduced),
            remaining=_cve_rows(vulns.remaining),
            reclassified=_cve_rows(vulns.reclassified),
            system_fixed=_cve_rows(vulns.system_fixed),
            system_introduced=_cve_rows(vulns.system_introduced),
        ),
        components=ComponentChanges(
            comparable=parts.comparable,
            added=_component_rows(parts.added),
            removed=_component_rows(parts.removed),
            changed=_component_rows(parts.changed),
        ),
    )


def _enrollment_status() -> dict[str, str]:
    from api.updates.enrollment import status

    try:
        return status()
    except ValueError:
        return {"status": "invalid_configuration"}


class ConnectRequest(BaseModel):

    code: SecretStr | None = Field(default=None, max_length=64)


@updates_router.post(
    "/updates/connect",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Register this router with its configured update server",
    dependencies=[Depends(rate_limit_dependency)],
)
async def connect_update_server(
    body: ConnectRequest | None = None,
    current_user: User = Depends(require_admin),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    from api.updates.enrollment import connect

    if not get_config().updates.ENABLED:
        raise HTTPBadRequestError(detail=_("System updates are disabled."))
    if state.load(_staging_dir()).phase_enum.is_in_flight:
        raise HTTPBadRequestError(
            detail=_("An update is in progress. Try again when it finishes.")
        )
    code = body.code.get_secret_value().strip() if body and body.code else ""
    try:
        result = await connect(code or None)
    except Exception as exc:
        logger.warning("Update-server registration failed (%s)", type(exc).__name__)
        raise HTTPBadRequestError(
            detail=_(
                "Could not connect to the update server. Check the server address and internet connection."
            )
        ) from exc
    await audit_logger.log_event(
        "update_server_enrollment",
        severity="info",
        username=current_user.username,
        details={"status": result["status"], "fingerprint": result["fingerprint"]},
    )
    messages = {
        "approved": _("Router registered with the update server."),
        "pending": _("Registration is waiting for approval on the update server."),
        "rejected": _("Registration was rejected by the update server."),
    }
    message = messages[result["status"]]
    if result["status"] == "pending" and result.get("code_accepted") is False:
        message = _(
            "This access code is wrong, already used or expired. The router is still waiting for approval."
        )
    return ActionResponse(success=result["status"] == "approved", message=message)


@updates_router.post(
    "/updates/check",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Fetch and verify the manifest and CVE report now",
    dependencies=[Depends(rate_limit_dependency)],
)
async def check_for_updates(
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    from api.updates.checker import run_update_check

    cfg = get_config().updates
    if not cfg.ENABLED:
        raise HTTPBadRequestError(detail=_("System updates are disabled."))

    try:
        result = await run_update_check(triggered_by=current_user.username)
    except Exception as exc:
        logger.exception("Manual update check failed")
        raise HTTPInternalError(detail=_("Update check failed.")) from exc

    return ActionResponse(success=True, message=result)


@updates_router.post(
    "/updates/rollback",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(rate_limit_dependency)],
)
async def rollback_update(
    current_user: User = Depends(require_update_admin_proof),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    staging = _staging_dir()
    try:
        target = await run_in_threadpool(applier.preflight_rollback, staging)
    except applier.ApplyRefused as exc:
        raise HTTPBadRequestError(detail=str(exc)) from exc
    state.set_phase(
        staging,
        UpdatePhase.SCHEDULED,
        target_version=target,
        requested_by=current_user.username,
        last_apply_at=datetime.now(UTC).isoformat(),
        last_error="",
    )
    try:
        corr = await run_in_threadpool(applier.spawn, staging, track="rollback")
    except applier.ApplyRefused as exc:
        state.set_phase(staging, UpdatePhase.IDLE, last_error=str(exc))
        raise HTTPInternalError(detail=str(exc)) from exc
    await audit_logger.log_security_event(
        event_type="update_rollback_requested",
        username=current_user.username,
        severity="high",
        details={"target_version": target, "correlation_id": corr},
    )
    return ActionResponse(
        message=_("Rollback started. The admin interface will restart shortly."),
        correlation_id=corr,
    )


@updates_router.post(
    "/updates/apply",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Install the staged update now",
    dependencies=[Depends(rate_limit_dependency)],
)
async def apply_update(
    current_user: User = Depends(require_update_admin_proof),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    staging = _staging_dir()

    try:
        target = applier.preflight(staging)
    except applier.ApplyRefused as exc:
        raise HTTPBadRequestError(detail=str(exc)) from exc

    state.set_phase(
        staging,
        UpdatePhase.SCHEDULED,
        requested_by=current_user.username,
        last_apply_at=datetime.now(UTC).isoformat(),
        last_error="",
        scheduled_apply_at="",
        scheduled_target="",
    )

    from api.updates.checker import broadcast_state_changed

    try:
        corr = applier.spawn(staging, track="app")
    except applier.ApplyRefused as exc:
        state.set_phase(staging, UpdatePhase.PENDING_APPROVAL, last_error=str(exc))
        await broadcast_state_changed(
            UpdatePhase.PENDING_APPROVAL.value, last_error=str(exc)
        )
        raise HTTPInternalError(detail=str(exc)) from exc

    await broadcast_state_changed(UpdatePhase.SCHEDULED.value, correlation_id=corr)

    await audit_logger.log_security_event(
        event_type="update_apply_requested",
        username=current_user.username,
        severity="high",
        details={"target_version": target, "correlation_id": corr, "track": "app"},
    )

    return ActionResponse(
        success=True,
        message=_("Update started. The admin interface will restart shortly."),
        correlation_id=corr,
    )


@updates_router.get(
    "/updates/offline/guide",
    responses=ADMIN_RESPONSES
    | {200: media_response("Offline update guide.", text=("text/html",))}
    | {200: media_response("Offline update guide.", text=("text/html",))},
    summary="Download the offline (SD-card) update guide for the pending release",
    dependencies=[Depends(rate_limit_dependency)],
    response_class=Response,
)
async def download_offline_guide(
    current_user: User = Depends(get_current_user_from_request),
) -> Response:
    current = state.load(_staging_dir())
    offer = (
        offline.load_offer(_staging_dir()) if current.requires_offline_update else None
    )
    if offer is None or offer.version != current.available_version:
        raise HTTPNotFoundError(
            detail=_("No update waiting for the SD-card path. Check for updates first.")
        )
    html = await run_in_threadpool(
        offline.render_guide,
        offer,
        installed_version=BACKEND_VERSION,
        hostname=router_hostname(),
        language=get_current_language(),
    )
    await audit_logger.log_security_event(
        event_type="update_offline_guide_downloaded",
        username=current_user.username,
        severity="low",
        details={"target_version": offer.version},
    )
    return Response(
        content=html,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="gadnet-offline-update-{offer.version}.html"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _current_offer(*, require_valid: bool = False) -> offline.OfflineOffer | None:
    staging = _staging_dir()
    current = state.load(staging, require_valid=require_valid)
    if not current.requires_offline_update:
        return None
    offer = offline.load_offer(staging, require_valid=require_valid)
    if offer is None or offer.version != current.available_version:
        return None
    return offer


@updates_router.get(
    "/updates/offline/package",
    responses=ADMIN_RESPONSES,
    summary="State of the offline update package (image + Card Updater)",
)
async def offline_package_status(
    _current_user: User = Depends(get_current_user_from_request),
) -> dict:
    return await run_in_threadpool(read_offline_package_status)


def read_offline_package_status(*, require_valid: bool = False) -> dict:
    return offline.package_status(
        _staging_dir(),
        _current_offer(require_valid=require_valid),
        require_valid=require_valid,
    )


@updates_router.post(
    "/updates/offline/package",
    responses=ADMIN_RESPONSES,
    summary="Download the offline update package onto the router",
    dependencies=[Depends(rate_limit_dependency)],
)
async def prepare_offline_package(
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict:
    offer = _current_offer()
    if offer is None or offer.image is None:
        raise HTTPNotFoundError(
            detail=_("There is no SD-card image to prepare for this update.")
        )
    if not offline.start_preparation(_staging_dir(), offer):
        raise HTTPBadRequestError(detail=_("The package is already being prepared."))
    await audit_logger.log_security_event(
        event_type="update_offline_package_prepare",
        username=current_user.username,
        severity="low",
        details={"target_version": offer.version},
    )
    return offline.package_status(_staging_dir(), offer)


async def _stream_offline_file(
    build: Callable[..., offline.Download],
    platform: str,
    current_user: User,
    event_type: str,
) -> StreamingResponse:
    offer = _current_offer()
    if offer is None:
        raise HTTPNotFoundError(detail=_("No update waiting for the SD-card path."))
    try:
        dl = await run_in_threadpool(build, _staging_dir(), offer, platform)
    except (FileNotFoundError, OSError, ValueError) as exc:
        raise HTTPNotFoundError(detail=str(exc)) from exc
    await audit_logger.log_security_event(
        event_type=event_type,
        username=current_user.username,
        severity="low",
        details={"target_version": offer.version, "platform": platform},
    )
    return StreamingResponse(
        dl.chunks,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{dl.filename}"',
            "Content-Length": str(dl.size),
            "Content-Encoding": "identity",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@updates_router.get(
    "/updates/offline/package/{platform}",
    responses=ADMIN_RESPONSES
    | {
        200: media_response(
            "Offline update package.", binary=("application/octet-stream",)
        )
    }
    | {
        200: media_response(
            "Offline update package.", binary=("application/octet-stream",)
        )
    },
    summary="Download GADNET Card Updater with the offline package",
    response_class=Response,
)
async def download_offline_package(
    platform: str,
    current_user: User = Depends(get_current_user_from_request),
) -> StreamingResponse:
    return await _stream_offline_file(
        offline.package_download,
        platform,
        current_user,
        "update_offline_package_downloaded",
    )


@updates_router.get(
    "/updates/offline/program/{platform}",
    responses=ADMIN_RESPONSES
    | {
        200: media_response(
            "Offline update program.", binary=("application/octet-stream",)
        )
    }
    | {
        200: media_response(
            "Offline update program.", binary=("application/octet-stream",)
        )
    },
    summary="Download GADNET Card Updater alone (it then needs internet)",
    response_class=Response,
)
async def download_offline_program(
    platform: str,
    current_user: User = Depends(get_current_user_from_request),
) -> StreamingResponse:
    return await _stream_offline_file(
        offline.program_download,
        platform,
        current_user,
        "update_offline_program_downloaded",
    )


_SCHEDULE_HORIZON = timedelta(days=7)


class ScheduleRequest(BaseModel):

    at: datetime | None = None


@updates_router.post(
    "/updates/schedule",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Install the staged update later (a chosen time or the next window)",
    dependencies=[Depends(rate_limit_dependency)],
)
async def schedule_update(
    body: ScheduleRequest,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    staging = _staging_dir()
    try:
        target = applier.preflight(staging)
    except applier.ApplyRefused as exc:
        raise HTTPBadRequestError(detail=str(exc)) from exc

    from api.updates.checker import broadcast_state_changed

    if body.at is None:
        state.set_phase(
            staging,
            UpdatePhase.SCHEDULED,
            requested_by=current_user.username,
            last_error="",
            scheduled_apply_at="",
            scheduled_target="",
        )
        when = "window"
        message = _("The update will be installed in the next maintenance window.")
        phase = UpdatePhase.SCHEDULED
    else:
        if body.at.tzinfo is None:
            raise HTTPBadRequestError(detail=_("The time must include a time zone."))
        at = body.at.astimezone(UTC)
        now = datetime.now(UTC)
        if at <= now:
            raise HTTPBadRequestError(detail=_("Choose a time in the future."))
        if at > now + _SCHEDULE_HORIZON:
            raise HTTPBadRequestError(
                detail=_("Choose a time within the next seven days.")
            )
        state.set_phase(
            staging,
            UpdatePhase.PENDING_APPROVAL,
            requested_by=current_user.username,
            last_error="",
            scheduled_apply_at=at.isoformat(),
            scheduled_target=target,
        )
        when = at.isoformat()
        message = _("The update is scheduled.")
        phase = UpdatePhase.PENDING_APPROVAL

    await broadcast_state_changed(phase.value, scheduled_apply_at=when)
    await audit_logger.log_security_event(
        event_type="update_apply_scheduled",
        username=current_user.username,
        severity="medium",
        details={"target_version": target, "at": when},
    )
    return ActionResponse(success=True, message=message)


def _cancel_update_schedule(staging: str | Path) -> state.UpdateState:
    with applier.guard_schedule_transition(staging):
        current = state.load(staging)
        if current.phase_enum.is_in_flight:
            raise HTTPBadRequestError(
                detail=_("The update is already being installed.")
            )
        if (
            current.phase != UpdatePhase.SCHEDULED.value
            and not current.scheduled_apply_at
        ):
            raise HTTPBadRequestError(detail=_("No update is scheduled."))
        current.phase = UpdatePhase.PENDING_APPROVAL.value
        current.scheduled_apply_at = ""
        current.scheduled_target = ""
        if not state.save(staging, current):
            raise HTTPInternalError(detail=_("Could not save update state."))
        return current


@updates_router.post(
    "/updates/schedule/cancel",
    response_model=ActionResponse,
    responses=ADMIN_RESPONSES,
    summary="Cancel a scheduled install",
    dependencies=[Depends(rate_limit_dependency)],
)
async def cancel_scheduled_update(
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> ActionResponse:
    current = await run_in_threadpool(_cancel_update_schedule, _staging_dir())
    from api.updates.checker import broadcast_state_changed

    await broadcast_state_changed(UpdatePhase.PENDING_APPROVAL.value)
    await audit_logger.log_security_event(
        event_type="update_schedule_cancelled",
        username=current_user.username,
        severity="medium",
        details={"target_version": current.available_version},
    )
    return ActionResponse(success=True, message=_("The scheduled update is cancelled."))
