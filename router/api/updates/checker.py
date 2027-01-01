from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from api.core.config import get_config

from . import applier, candidate, keyset, offline, runtime_sbom, sbom_local, state
from .manifest import (
    MAX_SYSTEM_BYTES,
    FetchedDocument,
    UpdateClient,
    UpdateFetchError,
    UpdateSpaceError,
    UpdateVerificationError,
    _fsync_dir,
)
from .models import SIG_SUFFIX, CveReport, KeySet, Manifest, Release, UpdatePhase
from .planner import UpdatePlan, _parse_version, is_newer, plan
from .sbom_local import local_requirements_digest
from .state import UpdateState

if TYPE_CHECKING:
    from api.core.config import UpdateConfig

logger = logging.getLogger(__name__)

_UPDATE_TOPIC = "system-update"

CVE_REPORT_FILENAME = state.CVE_REPORT_FILENAME
_CHECK_LOCK = asyncio.Lock()


@dataclass(frozen=True)
class _CheckedUpdate:
    manifest: Manifest
    decision: UpdatePlan
    highest_seen: str | None
    generated_seen: str
    system_bytes: int | None = None


class _CheckSuperseded(Exception):
    pass


class _BundleSpaceError(UpdateSpaceError):
    def __init__(
        self, release: Release, failure: UpdateSpaceError, size: int | None = None
    ) -> None:
        super().__init__(
            str(failure),
            need_bytes=size if size is not None else release.artifact.size,
            free_bytes=failure.free_bytes,
            reserve_bytes=failure.reserve_bytes,
        )
        self.version = release.version


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _parse_seen(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return _as_utc(datetime.fromisoformat(value))
    except ValueError:
        logger.warning("Ignoring unparseable state watermark %r", value)
        return None


def _installed_version() -> str:
    from api.version import BACKEND_VERSION

    return BACKEND_VERSION


async def _notify(title: str, body: str, notification_type: str, **extra) -> None:
    try:
        from api.core.database import db
        from api.infrastructure.notifications.dispatch import notify_admins

        await notify_admins(
            db,
            notification_type=notification_type,
            title=title,
            body=body,
            **extra,
        )
    except Exception:
        logger.warning("Update notification could not be sent", exc_info=True)


async def _notify_refused(kind: str, detail: str) -> None:
    from api.infrastructure.notifications.dispatch import notify_admin_alert

    await notify_admin_alert(
        "update_refused",
        event_key=kind,
        title="Update refused",
        body=f"The router refused an update ({kind}): {detail}"[:600],
        severity="high",
        cooldown_seconds=86400,
        url="/admin/settings",
    )


async def _audit(event_type: str, severity: str, **details) -> None:
    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type=event_type,
            username="system",
            severity=severity,
            details=details,
        )
    except Exception:
        logger.debug("Audit event %s could not be recorded", event_type, exc_info=True)


async def _broadcast(event_type: str, data: dict) -> None:
    try:
        from api.admin.routes.websocket import broadcast

        await broadcast("system", event_type, data)
    except Exception:
        logger.debug("SSE broadcast for %s failed", event_type, exc_info=True)


async def _ensure_device_identity() -> None:
    try:
        from api.certificates import InternalCAManager
        from api.certificates.device_identity import ensure_device_identity

        result = await ensure_device_identity(InternalCAManager())
    except Exception:
        logger.warning(
            "Device identity could not be checked before the update fetch",
            exc_info=True,
        )
        return
    if result.get("action") == "issued":
        logger.info(
            "Device identity issued before update check: fleet=%s serial=%s",
            result.get("fleet_id"),
            result.get("hw_serial"),
        )
    for warning in result.get("warnings", []):
        logger.warning("Device identity: %s", warning)


async def _reject_frozen_manifest(
    manifest: Manifest,
    current: UpdateState,
    *,
    max_age_days: int,
    now: datetime,
) -> None:
    reason = manifest_refusal_reason(
        manifest, current, max_age_days=max_age_days, now=now
    )
    if reason is None:
        return
    await _audit("update_manifest_refused", "high", error=reason)
    await _notify_refused("release list", reason)
    raise UpdateVerificationError(reason)


def manifest_refusal_reason(
    manifest: Manifest,
    current: UpdateState,
    *,
    max_age_days: int,
    now: datetime,
) -> str | None:
    generated = _as_utc(manifest.generated)
    seen_at = _parse_seen(current.manifest_generated_seen)

    if seen_at is not None and generated < seen_at:
        return (
            f"manifest generated {generated.isoformat()} is older than the "
            f"{seen_at.isoformat()} this device already accepted - a replayed "
            f"manifest keeps this router on its current release"
        )
    if generated < now - timedelta(days=max_age_days):
        return (
            f"manifest generated {generated.isoformat()} is more than "
            f"{max_age_days} days old (UPDATE_MANIFEST_MAX_AGE_DAYS); the "
            f"publisher re-signs on every release, so this is a frozen or "
            f"replayed copy"
        )
    if current.highest_version_seen and not any(
        not is_newer(current.highest_version_seen, r.version) for r in manifest.releases
    ):
        return (
            f"manifest lists no release at or above {current.highest_version_seen}, "
            f"which this device has already been offered"
        )

    return None


def _advanced_watermarks(
    manifest: Manifest, current: UpdateState
) -> tuple[str | None, str]:
    highest = current.highest_version_seen or ""
    for release in manifest.releases:
        if not highest or _parse_version(release.version) > _parse_version(highest):
            highest = release.version

    seen_at = _parse_seen(current.manifest_generated_seen)
    generated = _as_utc(manifest.generated)
    newest = generated if seen_at is None or generated > seen_at else seen_at
    return (highest or None), newest.isoformat()


async def _reject_stale_cve_report(
    report: CveReport, *, installed: str, seen_at: datetime | None
) -> None:
    reason: str | None = None
    if report.version != installed:
        reason = (
            f"CVE report describes {report.version}, not the installed "
            f"{installed}; refusing to present it as this release's status"
        )
    else:
        generated = _as_utc(report.generated)
        if seen_at is not None and generated < seen_at:
            reason = (
                f"CVE report generated {generated.isoformat()} is older than the "
                f"{seen_at.isoformat()} already accepted for {installed}"
            )

    if reason is None:
        return

    await _audit("update_cve_report_refused", "medium", error=reason)
    await _notify_refused("vulnerability report", reason)
    raise UpdateVerificationError(reason)


async def broadcast_state_changed(phase: str, **extra: object) -> None:
    await _broadcast("update_state_changed", {"phase": phase, **extra})


async def _reconcile_keyset(client: UpdateClient, cfg) -> keyset.TrustStore:
    anchor = Path(cfg.PUBKEY_PATH)
    keyset_dir = Path(cfg.KEYSET_DIR)
    when = keyset.trustworthy_now(datetime.now(UTC), anchor)
    store = keyset.load_store(keyset_dir, anchor, now=when)

    if not cfg.KEYSET_ENABLED:
        return store

    try:
        doc = await client.fetch_keyset()
    except UpdateFetchError as exc:
        logger.debug("No key set published at %s: %s", cfg.MANIFEST_URL, exc)
        return store

    offered, parse_error = keyset.parse_keyset(doc.payload)

    verified_by = None
    if offered is not None and offered.sequence > store.sequence:
        verified_by = await keyset.verify_with_any(
            doc.payload,
            doc.signature,
            store.candidates(when),
            max_keys=cfg.KEYSET_MAX_KEYS,
        )

    decision = keyset.reconcile(
        store, offered, verified_by, when, parse_error=parse_error
    )

    staging_opt = getattr(cfg, "STAGING_DIR", None)
    pending_dir = keyset.pending_offer_dir(
        keyset_dir, Path(staging_opt) if staging_opt else None
    )
    if decision.outcome is keyset.Outcome.ACCEPTED:
        return await _persist_keyset(
            keyset_dir,
            anchor,
            when,
            store,
            decision,
            doc,
            pending_dir=pending_dir,
        )
    if decision.outcome is keyset.Outcome.UNTRUSTED_OFFER and offered is not None:
        await _handle_keyset_offer(
            pending_dir,
            cfg.KEYSET_ALLOW_RESCUE,
            doc,
            offered,
        )
    elif decision.outcome is keyset.Outcome.ROLLBACK_REFUSED:
        await _audit(
            "update_keyset_rollback_refused",
            "high",
            offered_sequence=offered.sequence if offered else None,
            stored_sequence=store.sequence,
        )
        await _notify_refused(
            "signing keys", "an older set of signing keys was offered"
        )
    elif decision.outcome is keyset.Outcome.SELF_REVOKING_REFUSED:
        await _audit(
            "update_keyset_self_revoking_refused",
            "critical",
            sequence=offered.sequence if offered else None,
        )
        await _notify_refused(
            "signing keys", "the offered keys would revoke the key that signed them"
        )
    elif decision.outcome is keyset.Outcome.MALFORMED:
        await _audit("update_keyset_malformed", "medium", error=decision.reason)

    return store


async def _persist_keyset(
    keyset_dir: Path,
    anchor: Path,
    when: datetime,
    previous: keyset.TrustStore,
    decision: keyset.Decision,
    doc: FetchedDocument,
    *,
    pending_dir: Path | None = None,
) -> keyset.TrustStore:
    try:
        store = await keyset.apply_decision(
            keyset_dir,
            decision,
            doc.payload,
            doc.signature,
            anchor,
            now=when,
            expected_sequence=previous.sequence,
            pending_dir=pending_dir,
        )
    except keyset.KeysetPersistError as exc:
        logger.error("Release key rotation could not be persisted: %s", exc)
        await _audit("update_keyset_persist_failed", "high", error=str(exc))
        return keyset.load_store(keyset_dir, anchor, now=when)
    await _audit(
        "update_keyset_accepted",
        "low",
        sequence=store.sequence,
        verified_by=decision.verified_by,
        added=list(decision.added),
        removed=list(decision.removed),
    )
    logger.info(
        "Release key set advanced to sequence %s (+%d/-%d keys)",
        store.sequence,
        len(decision.added),
        len(decision.removed),
    )
    return store


async def _handle_keyset_offer(
    keyset_dir: Path, allow_rescue: bool, doc: FetchedDocument, offered: KeySet
) -> None:
    saved = False
    if allow_rescue:
        try:
            await keyset.save_pending_offer(
                keyset_dir, doc.payload, doc.signature, doc.url, offered
            )
        except (OSError, RuntimeError) as exc:
            logger.warning("Release key offer could not be saved: %s", exc)
        else:
            saved = True
            await _broadcast("update_keyset_offer", {"sequence": offered.sequence})
    await _audit(
        "update_keyset_untrusted",
        "high",
        sequence=offered.sequence,
        url=doc.url,
        fingerprints=[k.id for k in offered.keys],
        rescue_offered=saved,
    )
    await _notify_refused(
        "signing keys", "the update server offered keys this router does not trust"
    )


async def run_update_check(*, triggered_by: str = "scheduler") -> str:
    cfg = get_config().updates
    if not cfg.ENABLED:
        return "System updates are disabled."
    if _CHECK_LOCK.locked():
        return "An update check is already in progress."
    async with _CHECK_LOCK:
        return await _run_update_check(cfg, triggered_by)


async def _run_update_check(cfg: UpdateConfig, triggered_by: str) -> str:
    staging = cfg.STAGING_DIR
    current = state.load(staging)
    if current.phase_enum.is_in_flight:
        return f"An update is in progress ({current.phase}); skipping the check."

    installed = _installed_version()
    now = datetime.now(UTC)
    stamp = now.isoformat()
    report_fields: dict[str, str] = {}
    try:
        await asyncio.to_thread(_observe_local_inventory, cfg, installed)
        await _ensure_device_identity()
        from api.updates.enrollment import retry_if_authorized

        await retry_if_authorized()
        checked = await _collect_update(
            cfg, installed, current, now, report_fields, triggered_by
        )
        with applier.guard_idle_applier():
            latest = _state_for_check_publication(staging, current)
            saved = _record_check_success(cfg, latest, stamp, checked, report_fields)
        if not saved:
            message = "the update check result could not be saved"
            await _audit("update_check_failed", "medium", error=message)
            return f"Update check failed: {message}"
    except (applier.ApplyRefused, _CheckSuperseded) as exc:
        return f"Update check skipped: {exc}"
    except (UpdateFetchError, UpdateVerificationError) as exc:
        message = str(exc)
        if isinstance(exc, UpdateVerificationError):
            staging_opt = getattr(cfg, "STAGING_DIR", None)
            offer = keyset.load_pending_offer(
                keyset.pending_offer_dir(
                    Path(cfg.KEYSET_DIR), Path(staging_opt) if staging_opt else None
                )
            )
            if offer is None and Path(cfg.KEYSET_DIR) != Path(cfg.STAGING_DIR):
                offer = keyset.load_pending_offer(Path(cfg.KEYSET_DIR))
            if offer is not None:
                message = (
                    f"{exc} A new release key set (sequence {offer.sequence}) is "
                    "waiting to be confirmed - the signing key appears to have "
                    "been rotated. Compare its fingerprint on the publisher's "
                    "site and confirm it under System updates."
                )
        return await _record_check_failure(
            staging,
            current,
            stamp,
            report_fields,
            message,
            space_failure=exc if isinstance(exc, _BundleSpaceError) else None,
        )
    except PermissionError as exc:
        message = (
            f"update storage is not writable: {exc.filename or staging}. "
            "An administrator must repair directory ownership for the GADNET service account."
        )
        logger.error("Update check cannot access its staging directory: %s", exc)
        return await _record_check_failure(
            staging, current, stamp, report_fields, message
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Update check failed unexpectedly")
        message = f"internal error during the check: {type(exc).__name__}: {exc}"
        return await _record_check_failure(
            staging, current, stamp, report_fields, message
        )

    return await _announce_update(checked.decision, installed, triggered_by)


def _observe_local_inventory(cfg: UpdateConfig, installed: str) -> None:
    inventory = sbom_local.load_running_inventory(
        cfg.SBOM_PATH, cfg.STAGING_DIR, installed
    )
    runtime_sbom.observe(inventory, cfg.STAGING_DIR)


def _state_for_check_publication(staging: str, initial: UpdateState) -> UpdateState:
    latest = state.load(staging)
    if latest.phase_enum.is_in_flight:
        raise _CheckSuperseded(f"an update is in progress ({latest.phase}).")
    if (
        latest.last_apply_at != initial.last_apply_at
        or latest.applied_tree_id != initial.applied_tree_id
        or latest.last_check_at != initial.last_check_at
        or (latest.phase != initial.phase and latest.phase_enum.needs_admin_attention)
    ):
        raise _CheckSuperseded("the local update state changed during the check.")
    return latest


async def _record_check_failure(
    staging: str,
    current: UpdateState,
    now: str,
    report_fields: dict[str, str],
    message: str,
    *,
    space_failure: _BundleSpaceError | None = None,
) -> str:
    try:
        with applier.guard_idle_applier():
            latest = _state_for_check_publication(staging, current)
            saved = state.save(
                staging,
                _with(
                    latest,
                    last_check_at=now,
                    last_check_error=message,
                    space_blocked_version=(
                        space_failure.version if space_failure else None
                    ),
                    space_blocked_bundle_bytes=(
                        space_failure.need_bytes if space_failure else None
                    ),
                    **report_fields,
                ),
            )
    except (applier.ApplyRefused, _CheckSuperseded) as exc:
        await _audit("update_check_failed", "medium", error=message)
        return f"Update check skipped: {exc}"
    if not saved:
        message += " The check failure could not be saved."
    await _audit("update_check_failed", "medium", error=message)
    return f"Update check failed: {message}"


async def _collect_update(
    cfg: UpdateConfig,
    installed: str,
    current: UpdateState,
    now_dt: datetime,
    report_fields: dict[str, str],
    triggered_by: str,
) -> _CheckedUpdate:
    staging = cfg.STAGING_DIR
    now = now_dt.isoformat()
    async with UpdateClient(
        manifest_url=cfg.MANIFEST_URL,
        pubkey_path=cfg.PUBKEY_PATH,
        allow_private_mirror=cfg.ALLOW_PRIVATE_MIRROR,
        device_cert_path=cfg.DEVICE_CERT_PATH,
        device_key_path=cfg.DEVICE_KEY_PATH,
        verify_when=keyset.trustworthy_now(datetime.now(UTC), Path(cfg.PUBKEY_PATH)),
        max_keys=cfg.KEYSET_MAX_KEYS,
        keyset_filename=cfg.KEYSET_FILENAME,
    ) as client:
        client.set_trust_store(await _reconcile_keyset(client, cfg))
        manifest = await client.fetch_manifest()
        await _reject_frozen_manifest(
            manifest, current, max_age_days=cfg.MANIFEST_MAX_AGE_DAYS, now=now_dt
        )
        highest_seen, generated_seen = _advanced_watermarks(manifest, current)
        await _refresh_cve_report(
            client, installed, current, staging, now, report_fields
        )
        local_lock = await asyncio.to_thread(local_requirements_digest)
        decision = plan(
            manifest,
            installed_version=installed,
            channel=cfg.CHANNEL,
            auto_security=cfg.AUTO_SECURITY,
            auto_feature=cfg.AUTO_FEATURE,
            local_requirements_sha256=local_lock,
        )
        await _refresh_installed_inventory(client, installed, staging)
        await _refresh_optional_artifacts(
            client, cfg, manifest, installed, triggered_by
        )
        if decision.release is not None:
            await _stage_candidate_evidence(
                client, decision.release.version, staging, now
            )
        else:
            candidate.clear(staging)

        system_bytes: int | None = None
        if (
            decision.release is not None
            and not decision.requires_offline
            and decision.phase in (UpdatePhase.SCHEDULED, UpdatePhase.PENDING_APPROVAL)
        ):
            if await _needs_system_payload(decision.release, local_lock):
                system_bytes = await _stage_system(
                    client, decision.release, staging, initial=current
                )
            await _stage_bundle(client, decision, staging, initial=current)
    return _CheckedUpdate(
        manifest, decision, highest_seen, generated_seen, system_bytes
    )


async def _refresh_cve_report(
    client: UpdateClient,
    installed: str,
    current: UpdateState,
    staging: str,
    now: str,
    report_fields: dict[str, str],
) -> None:
    try:
        fetched_report = await client.fetch_cve_report(installed)
        seen_at = _parse_seen(current.cve_report_generated_seen)
        cached = await asyncio.to_thread(state.load_cve_report, staging)
        if cached is not None and cached.version == installed:
            cached_at = _as_utc(cached.generated)
            if seen_at is None or cached_at > seen_at:
                seen_at = cached_at
                report_fields["cve_report_generated_seen"] = cached_at.isoformat()
        await _reject_stale_cve_report(
            fetched_report, installed=installed, seen_at=seen_at
        )
    except (UpdateFetchError, UpdateVerificationError) as exc:
        logger.warning("CVE report unavailable for %s: %s", installed, exc)
        not_published = getattr(exc, "status", None) == 404
        report_fields.update(
            {
                "cve_report_error": str(exc),
                "cve_report_error_at": now,
                "cve_report_error_kind": (
                    "not_published" if not_published else "fetch_failed"
                ),
            }
        )
        return

    report_fields["cve_report_generated_seen"] = _as_utc(
        fetched_report.generated
    ).isoformat()
    try:
        _store_report(staging, fetched_report)
    except OSError as exc:
        logger.warning("Could not store the CVE report: %s", exc)
        report_fields.update(
            cve_report_error=f"could not store the report: {exc}",
            cve_report_error_at=now,
        )
    else:
        report_fields.update(
            cve_report_fetched_at=now, cve_report_error="", cve_report_error_kind=""
        )


async def _refresh_optional_artifacts(
    client: UpdateClient,
    cfg: UpdateConfig,
    manifest: Manifest,
    installed: str,
    triggered_by: str,
) -> None:
    try:
        catalog = await client.fetch_policy_catalog(cfg.POLICY_CATALOG_FILENAME)
        from . import policy_catalog as _pc

        await _pc.accept_catalog(catalog, client.verified_by, triggered_by)
    except Exception as exc:  # noqa: BLE001
        logger.info("policy catalogue not refreshed this tick: %s", exc)

    try:
        from api.onboarding.client_apps import sync_client_apps

        await sync_client_apps(client, manifest, installed)
    except Exception as exc:  # noqa: BLE001
        logger.info("client apps not refreshed this tick: %s", exc)


def _record_check_success(
    cfg: UpdateConfig,
    current: UpdateState,
    now: str,
    checked: _CheckedUpdate,
    report_fields: dict[str, str],
) -> bool:
    staging = cfg.STAGING_DIR
    decision = checked.decision
    release = decision.release
    phase_value = decision.phase.value
    scheduled_at = current.scheduled_apply_at or ""
    scheduled_target = current.scheduled_target or ""
    same_release = release is not None and release.version == current.available_version
    if (
        same_release
        and current.phase == UpdatePhase.SCHEDULED.value
        and decision.phase is UpdatePhase.PENDING_APPROVAL
    ):
        phase_value = UpdatePhase.SCHEDULED.value
    if not (release is not None and scheduled_target == release.version):
        scheduled_at = scheduled_target = ""
    new_state = _with(
        current,
        phase=phase_value,
        scheduled_apply_at=scheduled_at,
        scheduled_target=scheduled_target,
        last_check_at=now,
        last_check_error="",
        last_success_at=now,
        available_version=release.version if release else None,
        available_bundle_bytes=(
            release.artifact.size if release and not decision.requires_offline else None
        ),
        available_system_bytes=checked.system_bytes,
        space_blocked_version=None,
        space_blocked_bundle_bytes=None,
        available_kind=release.kind if release else None,
        available_summary=decision.reason,
        target_version=release.version if release else None,
        reboot_required=bool(release and release.reboot_required),
        requires_offline_update=decision.requires_offline,
        highest_version_seen=checked.highest_seen,
        manifest_generated_seen=checked.generated_seen,
        **report_fields,
    )
    if not state.save(staging, new_state):
        return False
    try:
        applier.prune_bundles(staging, release.version if release else None)
    except OSError:
        logger.warning(
            "Could not prune bundles after publishing the update", exc_info=True
        )
    offline.save_offer(
        staging,
        (
            offline.offer_from_manifest(release, checked.manifest, cfg.MANIFEST_URL)
            if release is not None and decision.requires_offline
            else None
        ),
    )
    return True


async def _announce_update(
    decision: UpdatePlan, installed: str, triggered_by: str
) -> str:
    release = decision.release
    await _audit(
        "update_check_completed",
        "low",
        installed=installed,
        available=release.version if release else None,
        kind=release.kind if release else None,
        triggered_by=triggered_by,
    )

    if release is None:
        return decision.reason

    await _audit(
        "update_available",
        "high" if release.kind == "security" else "low",
        version=release.version,
        kind=release.kind,
        fixes=release.fixes,
    )
    await _broadcast(
        "update_available",
        {
            "version": release.version,
            "kind": release.kind,
            "auto_apply": decision.auto_apply,
        },
    )
    from api.core.config import get_faq_page_path
    from api.i18n import gettext as _

    await _notify(
        title=_("GADNET %(version)s available") % {"version": release.version},
        body=decision.reason,
        notification_type="update_available",
        version=release.version,
        kind=release.kind,
        url=f"{get_faq_page_path()}/{_UPDATE_TOPIC}",
        topic=_UPDATE_TOPIC,
    )

    return decision.reason


async def _needs_system_payload(release: Release, local_lock: str | None) -> bool:
    system = release.system
    if system is None:
        return False
    wanted = (release.requirements_sha256 or "").strip().lower()
    if wanted != (local_lock or "").strip().lower():
        return True
    required = [s for s in system.packages if s[:1].isalnum()]
    upgrades = [s[1:] for s in system.packages if s[:1] == "~" and s[1:2].isalnum()]
    try:
        if required and await _apk_satisfied(required) < _names(required):
            return True
        if not upgrades:
            return False
        installed = await _apk_satisfied(sorted(_names(upgrades)))
        return not installed <= await _apk_satisfied(upgrades)
    except OSError:
        logger.warning("Installed packages could not be read", exc_info=True)
        return True


def _names(specs: list[str]) -> set[str]:
    return {s.split(">=", 1)[0] for s in specs}


async def _apk_satisfied(specs: list[str]) -> set[str]:
    process = await asyncio.create_subprocess_exec(
        "apk",
        "info",
        "-e",
        *specs,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    out, _err = await process.communicate()
    return set(out.decode("utf-8", "replace").split())


async def _stage_system(
    client: UpdateClient, release: Release, staging: str, *, initial: UpdateState
) -> int:
    system = release.system
    assert system is not None
    if system.size > MAX_SYSTEM_BYTES:
        raise UpdateVerificationError(
            f"system payload {system.path} is {system.size} bytes, over the "
            f"{MAX_SYSTEM_BYTES} byte limit"
        )
    destination = applier.system_path(staging, release.version)
    if (
        destination.is_file()
        and await asyncio.to_thread(applier.file_digest, destination) == system.sha256
    ):
        return system.size

    await asyncio.to_thread(_prune_unused_bundles, staging, release.version, initial)
    await asyncio.to_thread(destination.parent.mkdir, parents=True, exist_ok=True)
    downloaded = destination.with_name(f".pending-{destination.name}")
    try:
        try:
            await client.download_artifact(
                system.path, system.sha256, system.size, downloaded
            )
        except UpdateSpaceError as exc:
            await _notify_no_space(release.version, exc)
            raise _BundleSpaceError(release, exc, system.size) from exc
        with applier.guard_idle_applier():
            _state_for_check_publication(staging, initial)
            downloaded.replace(destination)
            _fsync_dir(destination.parent)
    finally:
        downloaded.unlink(missing_ok=True)
    logger.info("Staged system libraries for %s", release.version)
    return system.size


async def _stage_bundle(
    client: UpdateClient,
    decision: UpdatePlan,
    staging: str,
    *,
    initial: UpdateState | None = None,
) -> None:
    release = decision.release
    assert release is not None
    initial = initial if initial is not None else state.load(staging)
    destination = applier.bundle_path(staging, release.version)
    signature = destination.with_name(destination.name + SIG_SUFFIX)
    digest = release.artifact.sha256.strip().lower()

    if (
        applier.verified_digest(staging, release.version) == digest
        and signature.is_file()
        and await asyncio.to_thread(applier.is_verified, staging, release.version)
    ):
        logger.debug("Bundle for %s already staged and verified", release.version)
        return

    await asyncio.to_thread(_prune_unused_bundles, staging, release.version, initial)
    downloaded = destination.with_name(f".pending-{destination.name}")
    downloaded_signature = downloaded.with_name(downloaded.name + SIG_SUFFIX)
    try:
        try:
            await client.download_bundle(release, downloaded)
        except UpdateSpaceError as exc:
            await _notify_no_space(release.version, exc)
            raise _BundleSpaceError(release, exc) from exc

        with applier.guard_idle_applier():
            _state_for_check_publication(staging, initial)
            applier.clear_verified(staging, release.version)
            downloaded_signature.replace(signature)
            downloaded.replace(destination)
            applier.mark_verified(staging, release.version, digest)
            _fsync_dir(destination.parent)
    finally:
        downloaded.unlink(missing_ok=True)
        downloaded_signature.unlink(missing_ok=True)
    logger.info("Staged verified bundle for %s", release.version)


def _prune_unused_bundles(
    staging: str, candidate_version: str, initial: UpdateState
) -> None:
    with applier.guard_idle_applier():
        latest = _state_for_check_publication(staging, initial)
        applier.prune_bundles(
            staging,
            candidate_version,
            referenced_versions=(latest.target_version, latest.available_version),
        )


async def _notify_no_space(version: str, exc: UpdateSpaceError) -> None:
    try:
        from api.i18n import gettext as _
        from api.infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "disk_space",
            event_key=f"update_download:{version}",
            title=_("Not enough space for update %(version)s") % {"version": version},
            body=str(exc),
            severity="medium",
            cooldown_seconds=86400,
            url="/admin/settings",
        )
    except Exception:  # noqa: BLE001
        logger.info("Low-space update alert not sent", exc_info=True)


async def _stage_candidate_evidence(
    client: UpdateClient, version: str, staging: str, now: str
) -> None:
    inventory = report = None
    sbom_error = cve_error = ""
    try:
        inventory = await client.fetch_sbom(version)
    except (UpdateFetchError, UpdateVerificationError) as exc:
        sbom_error = str(exc)
        logger.warning("Inventory for offered %s unavailable: %s", version, exc)
    try:
        fetched = await client.fetch_cve_report(version)
        if fetched.version != version:
            raise UpdateVerificationError(
                f"CVE report describes {fetched.version}, not the offered {version}"
            )
        report = fetched
    except (UpdateFetchError, UpdateVerificationError) as exc:
        cve_error = str(exc)
        logger.warning("CVE report for offered %s unavailable: %s", version, exc)
    try:
        candidate.store(
            staging,
            version=version,
            fetched_at=now,
            inventory=inventory,
            report=report,
            sbom_error=sbom_error,
            cve_error=cve_error,
        )
    except (OSError, ValueError):
        logger.warning("Could not store evidence for %s", version, exc_info=True)


async def _refresh_installed_inventory(
    client: UpdateClient, installed: str, staging: str
) -> None:
    if sbom_local.installed_inventory_version(staging) == installed:
        return
    try:
        inventory = await client.fetch_sbom(installed)
    except (UpdateFetchError, UpdateVerificationError) as exc:
        logger.warning("Inventory for installed %s unavailable: %s", installed, exc)
        return
    try:
        sbom_local.store_installed_inventory(staging, inventory)
    except OSError:
        logger.warning("Could not store inventory for %s", installed, exc_info=True)


def _store_report(staging: str, report: CveReport) -> None:
    from pathlib import Path

    path = Path(staging) / CVE_REPORT_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    tmp.replace(path)


def _with(base: UpdateState, **changes) -> UpdateState:
    data = base.to_dict()
    for key, value in changes.items():
        if key in data:
            data[key] = value
        else:
            logger.warning("Ignoring unknown update-state field %r", key)
    return UpdateState(**data)
