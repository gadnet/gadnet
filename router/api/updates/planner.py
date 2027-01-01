from __future__ import annotations

import logging
import platform
import sys
from dataclasses import dataclass
from datetime import datetime, time

from .models import Manifest, Release, ReleaseSystem, UpdatePhase

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class UpdatePlan:

    release: Release | None
    phase: UpdatePhase
    reason: str
    auto_apply: bool = False
    requires_offline: bool = False

    @property
    def has_update(self) -> bool:
        return self.release is not None


_VERSION_FIELDS = 4


def _leading_int(chunk: str) -> int:
    digits = ""
    for ch in chunk:
        if ch.isdigit():
            digits += ch
        else:
            break
    return int(digits) if digits else 0


def _label_int(chunk: str) -> int:
    digits = "".join(ch for ch in chunk if ch.isdigit())
    return int(digits) if digits else 0


def _parse_version(value: str) -> tuple[int, ...]:
    text = str(value).strip()
    head, _, pre = text.partition("-")

    parts = [_leading_int(chunk) for chunk in head.split(".")]
    parts = (parts + [0] * _VERSION_FIELDS)[:_VERSION_FIELDS]

    if not pre:
        return tuple(parts) + (1,)

    return tuple(parts) + (0,) + tuple(_label_int(c) for c in pre.split("."))


def is_newer(candidate: str, installed: str) -> bool:
    return _parse_version(candidate) > _parse_version(installed)


def in_maintenance_window(now: datetime, start: str, end: str) -> bool:

    def _as_time(value: str) -> time:
        hour, minute = value.split(":")
        return time(int(hour), int(minute))

    try:
        begin, finish = _as_time(start), _as_time(end)
    except (ValueError, AttributeError):
        logger.error(
            "Malformed maintenance window %r-%r; treating as closed", start, end
        )
        return False

    current = now.time()
    if begin <= finish:
        return begin <= current <= finish
    return current >= begin or current <= finish


def select_release(
    manifest: Manifest,
    *,
    installed_version: str,
    channel: str,
) -> Release | None:
    if manifest.channel != channel:
        logger.info(
            "Manifest channel %r does not match configured %r",
            manifest.channel,
            channel,
        )
        return None

    candidates = [
        r for r in manifest.releases if is_newer(r.version, installed_version)
    ]
    if not candidates:
        return None

    candidates.sort(key=lambda r: _parse_version(r.version), reverse=True)
    for release in candidates:
        if _reachable(release, installed_version):
            return release
        logger.warning(
            "Release %s requires at least %s but %s is installed; looking for "
            "an intermediate release",
            release.version,
            release.min_from,
            installed_version,
        )
    return None


def _reachable(release: Release, installed_version: str) -> bool:
    return not (release.min_from and is_newer(release.min_from, installed_version))


def _unreachable_newest(
    manifest: Manifest, *, installed_version: str, channel: str
) -> Release | None:
    if manifest.channel != channel:
        return None
    blocked = [
        r
        for r in manifest.releases
        if is_newer(r.version, installed_version)
        and not _reachable(r, installed_version)
    ]
    if not blocked:
        return None
    return max(blocked, key=lambda r: _parse_version(r.version))


SYSTEM_PAYLOAD_SCHEMA = 1


def _payload_refusal(system: ReleaseSystem) -> str | None:
    if system.schema_version != SYSTEM_PAYLOAD_SCHEMA:
        return "its library package has a format this router does not know"
    running = f"{sys.version_info.major}.{sys.version_info.minor}"
    if system.python != running:
        return f"it needs Python {system.python} and this router has {running}"
    if system.arch != platform.machine():
        return f"its libraries are built for {system.arch}"
    return None


def _dependency_guard(release: Release, local_sha256: str | None) -> str | None:
    offline = "Reflash or use the offline SD-card path."
    if not release.requirements_sha256:
        return (
            f"Release {release.version} does not declare the digest of its "
            "Python dependency lock, so it cannot be proven safe to apply "
            f"over the network. {offline}"
        )
    if not local_sha256:
        return (
            f"This router's Python dependency lock (requirements.lock) could "
            f"not be read, so release {release.version} cannot be proven to "
            f"match the installed dependencies. {offline}"
        )
    if release.requirements_sha256.strip().lower() != local_sha256.strip().lower():
        if release.system is None:
            return (
                f"Release {release.version} changes Python dependencies and "
                f"cannot be applied over the network. {offline}"
            )
        refusal = _payload_refusal(release.system)
        if refusal is not None:
            return (
                f"Release {release.version} cannot be applied over the "
                f"network: {refusal}. {offline}"
            )
    return None


def plan(
    manifest: Manifest,
    *,
    installed_version: str,
    channel: str,
    auto_security: bool,
    auto_feature: bool,
    local_requirements_sha256: str | None = None,
) -> UpdatePlan:
    release = select_release(
        manifest, installed_version=installed_version, channel=channel
    )
    if release is None:
        blocked = _unreachable_newest(
            manifest, installed_version=installed_version, channel=channel
        )
        if blocked is not None:
            return UpdatePlan(
                release=blocked,
                phase=UpdatePhase.PENDING_APPROVAL,
                reason=(
                    f"Release {blocked.version} can only be installed on "
                    f"{blocked.min_from} or newer, and this router runs "
                    f"{installed_version}. Reflash or use the offline "
                    "SD-card path."
                ),
                auto_apply=False,
                requires_offline=True,
            )
        return UpdatePlan(
            release=None, phase=UpdatePhase.IDLE, reason="Already up to date."
        )

    offline_reason = _dependency_guard(release, local_requirements_sha256)
    if offline_reason is not None:
        return UpdatePlan(
            release=release,
            phase=UpdatePhase.PENDING_APPROVAL,
            reason=offline_reason,
            auto_apply=False,
            requires_offline=True,
        )

    wants_auto = auto_security if release.kind == "security" else auto_feature
    if wants_auto:
        return UpdatePlan(
            release=release,
            phase=UpdatePhase.SCHEDULED,
            reason=(
                f"{release.kind.capitalize()} release {release.version} will be "
                "applied in the next maintenance window."
            ),
            auto_apply=True,
        )

    return UpdatePlan(
        release=release,
        phase=UpdatePhase.PENDING_APPROVAL,
        reason=f"Release {release.version} is available and awaiting approval.",
        auto_apply=False,
    )
