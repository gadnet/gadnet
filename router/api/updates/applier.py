from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from api.i18n import _

from .models import SIG_SUFFIX, UpdatePhase, validate_version
from .state import load as load_state

logger = logging.getLogger(__name__)

APPLIER_PATH = "/opt/gadnet/scripts/service/gadnet-update-apply.sh"
SETSID_PATH = "/usr/bin/setsid"
DOAS_PATH = "/usr/bin/doas"
APPLY_LOCK_PATH = "/var/run/gadnet/update.lock"

VERIFIED_SUFFIX = ".verified"
LEGACY_VERIFIED_MARKER = ".verified"

_DIGEST_CHUNK_BYTES = 256 * 1024

SPAWN_TIMEOUT_SECONDS = 15


class ApplyRefused(RuntimeError):

    def __init__(self, message: str, *, permanent: bool = False) -> None:
        super().__init__(message)
        self.permanent = permanent


def bundle_dir(staging_dir: str | Path) -> Path:
    return Path(staging_dir) / "bundle"


def bundle_path(staging_dir: str | Path, version: str) -> Path:
    checked = validate_version(version, field="target version")
    return bundle_dir(staging_dir) / f"api-{checked}.tar.gz"


def system_path(staging_dir: str | Path, version: str) -> Path:
    checked = validate_version(version, field="target version")
    return bundle_dir(staging_dir) / f"system-{checked}.tar.gz"


def verified_marker_path(staging_dir: str | Path, version: str) -> Path:
    return Path(str(bundle_path(staging_dir, version)) + VERIFIED_SUFFIX)


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_DIGEST_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mark_verified(staging_dir: str | Path, version: str, sha256: str) -> None:
    marker = verified_marker_path(staging_dir, version)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(f"{sha256.strip().lower()}\n", encoding="utf-8")


def clear_verified(staging_dir: str | Path, version: str) -> None:
    verified_marker_path(staging_dir, version).unlink(missing_ok=True)


def verified_digest(staging_dir: str | Path, version: str) -> str:
    try:
        recorded = (
            verified_marker_path(staging_dir, version)
            .read_text(encoding="utf-8")
            .strip()
            .lower()
        )
    except OSError:
        return ""
    return recorded if len(recorded) == 64 else ""


def is_verified(staging_dir: str | Path, version: str) -> bool:
    bundle = bundle_path(staging_dir, version)
    marker = verified_marker_path(staging_dir, version)
    try:
        if not (bundle.is_file() and marker.is_file()):
            return False
        recorded = marker.read_text(encoding="utf-8").strip().lower()
        if len(recorded) != 64:
            logger.warning("Verified marker %s does not carry a sha256", marker)
            return False
        return file_digest(bundle) == recorded
    except OSError:
        logger.warning("Verified marker %s could not be read", marker, exc_info=True)
        return False


def prune_bundles(
    staging_dir: str | Path,
    keep_version: str | None,
    *,
    referenced_versions: tuple[str | None, ...] = (),
) -> list[str]:
    directory = bundle_dir(staging_dir)
    if not directory.is_dir():
        return []

    keep: set[str] = set()
    for version in (keep_version, *referenced_versions):
        if not isinstance(version, str):
            continue
        try:
            bundle = bundle_path(staging_dir, version)
        except ValueError:
            if version == keep_version:
                raise
            continue
        keep.update(
            (
                bundle.name,
                bundle.name + SIG_SUFFIX,
                bundle.name + VERIFIED_SUFFIX,
                system_path(staging_dir, version).name,
            )
        )
    removed: list[str] = []
    for entry in sorted(directory.iterdir()):
        if entry.name in keep or not entry.is_file():
            continue
        try:
            entry.unlink()
        except OSError:
            logger.warning("Could not prune %s", entry, exc_info=True)
            continue
        removed.append(entry.name)

    if removed:
        logger.info("Pruned stale update artifacts: %s", ", ".join(removed))
    return removed


@contextmanager
def guard_schedule_transition(staging: str | Path) -> Iterator[None]:
    if os.name == "nt":
        yield
        return

    import fcntl

    try:
        descriptor = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        yield
        return
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


@contextmanager
def guard_idle_applier() -> Iterator[None]:
    try:
        lock = Path(APPLY_LOCK_PATH).open("rb")
    except FileNotFoundError:
        yield
        return
    except OSError as exc:
        raise ApplyRefused(f"Could not check the update lock: {exc}.") from exc

    with lock:
        import fcntl

        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ApplyRefused(
                _(
                    "The update lock is still held by another process. "
                    "The installation has not started. If the previous update "
                    "has finished, restart the router before trying again."
                )
            ) from exc
        except OSError as exc:
            raise ApplyRefused(f"Could not check the update lock: {exc}.") from exc
        yield


def _check_apply_lock() -> None:
    with guard_idle_applier():
        pass


def preflight(staging_dir: str | Path) -> str:
    state = load_state(staging_dir)

    if state.phase_enum.is_in_flight:
        raise ApplyRefused(f"An update is already in progress (phase: {state.phase}).")
    if not state.target_version:
        raise ApplyRefused("No update has been staged.", permanent=True)
    if state.requires_offline_update:
        raise ApplyRefused(
            "This release changes Python dependencies and cannot be applied "
            "over the network. Use the offline SD-card path.",
            permanent=True,
        )

    try:
        bundle = bundle_path(staging_dir, state.target_version)
    except ValueError as exc:
        raise ApplyRefused(f"The recorded target version is unusable: {exc}") from exc

    if not bundle.exists():
        raise ApplyRefused(f"The bundle for {state.target_version} is not staged.")
    if not is_verified(staging_dir, state.target_version):
        raise ApplyRefused(
            f"The bundle for {state.target_version} has not been verified."
        )
    if (
        state.available_system_bytes
        and state.available_version == state.target_version
        and not system_path(staging_dir, state.target_version).is_file()
    ):
        raise ApplyRefused(
            f"The system libraries for {state.target_version} are not downloaded."
        )

    _check_apply_lock()
    return state.target_version


def rollback_status(*, require_valid: bool = False) -> dict:
    unavailable = {"available": False, "version": None}
    try:
        if not Path(APPLIER_PATH).exists():
            raise FileNotFoundError("The update applier is unavailable")
        result = subprocess.run(  # noqa: S603
            [DOAS_PATH, APPLIER_PATH, "rollback-status"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        payload = json.loads(result.stdout)
        if (
            isinstance(payload, dict)
            and payload.get("available") is False
            and payload.get("version") is None
        ):
            return unavailable
        if (
            not isinstance(payload, dict)
            or payload.get("available") is not True
            or not isinstance(payload.get("version"), str)
        ):
            raise ValueError("Invalid local rollback status")
        version = validate_version(payload["version"], field="rollback version")
        return {"available": True, "version": version}
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        if require_valid:
            raise
        logger.debug("Local rollback status unavailable", exc_info=True)
        return unavailable


def rollback_phase_blocker(
    phase: UpdatePhase,
) -> Literal["in_flight", "scheduled", "recovery_required"] | None:
    if phase.is_in_flight:
        return "in_flight"
    if phase is UpdatePhase.SCHEDULED:
        return "scheduled"
    if phase is UpdatePhase.FAILED_UNRECOVERABLE:
        return "recovery_required"
    return None


def preflight_rollback(staging_dir: str | Path) -> str:
    blocker = rollback_phase_blocker(load_state(staging_dir).phase_enum)
    if blocker == "in_flight":
        raise ApplyRefused(_("An update or rollback is already running."))
    if blocker == "scheduled":
        raise ApplyRefused(
            _("An update is scheduled. Cancel or finish it before rolling back.")
        )
    if blocker == "recovery_required":
        raise ApplyRefused(
            _(
                "A previous update failed unrecoverably. Restore the router "
                "manually before rolling back."
            ),
            permanent=True,
        )
    _check_apply_lock()
    snapshot = rollback_status()
    if not snapshot["available"]:
        raise ApplyRefused(_("No local rollback copy is available for this release."))
    return snapshot["version"]


def spawn(
    staging_dir: str | Path,
    *,
    track: str = "app",
    correlation_id: str | None = None,
) -> str:
    if track not in ("app", "window", "rollback"):
        raise ValueError(f"unknown update track: {track!r}")

    corr = correlation_id or uuid.uuid4().hex

    if not Path(APPLIER_PATH).exists():
        raise ApplyRefused(
            "The update applier is not installed on this device.", permanent=True
        )

    doas = shutil.which("doas") or DOAS_PATH
    argv = [doas, SETSID_PATH, "-f", APPLIER_PATH, track]

    logger.info("Spawning update applier (track=%s corr=%s)", track, corr)

    try:
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as errors:
            process = (
                subprocess.Popen(  # noqa: S603
                    argv,
                    env={
                        "GADNET_CORRELATION_ID": corr,
                        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    },
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=errors,
                    start_new_session=True,
                )
            )
            returncode = process.wait(timeout=SPAWN_TIMEOUT_SECONDS)
            errors.seek(0)
            stderr_text = errors.read().strip()
    except subprocess.TimeoutExpired as exc:
        raise ApplyRefused(
            f"The update applier did not detach within {SPAWN_TIMEOUT_SECONDS}s."
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ApplyRefused(
            f"Could not start the update applier: {exc}. Check the doas permit "
            f"for {APPLIER_PATH}."
        ) from exc

    if returncode != 0:
        detail = stderr_text or f"exit status {returncode}"
        raise ApplyRefused(
            f"The update applier was refused: {detail}. Check the doas permit "
            f"for `{APPLIER_PATH} {track}`.",
            permanent=True,
        )

    return corr


def describe_phase(phase: UpdatePhase) -> str:
    return {
        UpdatePhase.IDLE: _("Idle"),
        UpdatePhase.VERIFIED: _("Update verified"),
        UpdatePhase.PENDING_APPROVAL: _("Waiting for approval"),
        UpdatePhase.SCHEDULED: _("Scheduled for the maintenance window"),
        UpdatePhase.APPLYING_SWAP: _("Installing files"),
        UpdatePhase.RESTARTING: _("Restarting the service"),
        UpdatePhase.PROBING: _("Checking the service came back"),
        UpdatePhase.AWAITING_COMMIT: _("Saving to persistent storage"),
        UpdatePhase.COMMITTED: _("Update complete"),
        UpdatePhase.ROLLING_BACK: _("Rolling back"),
        UpdatePhase.ROLLED_BACK: _("Rolled back after a failed update"),
        UpdatePhase.FAILED_UNRECOVERABLE: _("Update failed and could not be undone"),
    }.get(phase, phase.value)
