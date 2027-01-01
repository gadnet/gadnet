from __future__ import annotations

from datetime import UTC, datetime

import pytest

from api.updates.models import Manifest, UpdatePhase
from api.updates.planner import in_maintenance_window, is_newer, plan, select_release


def _manifest(*releases: dict, channel: str = "stable") -> Manifest:
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": datetime(2026, 8, 30, tzinfo=UTC).isoformat(),
            "channel": channel,
            "releases": list(releases),
        }
    )


LOCK = "e" * 64


def _release(version: str, kind: str = "security", **extra) -> dict:
    body = {
        "version": version,
        "released": "2026-08-30",
        "kind": kind,
        "artifact": {
            "path": f"artifacts/gadnet-api-{version}.tar.gz",
            "sha256": "a" * 64,
            "size": 100,
        },
        "requirements_sha256": LOCK,
    }
    body.update(extra)
    return body


@pytest.mark.parametrize(
    ("candidate", "installed", "expected"),
    [
        ("2.0.1", "2.0.0", True),
        ("2.0.0", "2.0.0", False),
        ("2.0.0", "2.0.1", False),
        ("2.0.10", "2.0.9", True),
        ("2.1.0", "2.0.99", True),
        ("2.1.0-rc1", "2.0.0", True),
        ("2.1.0-rc1", "2.1.0", False),
        ("2.1.0", "2.1.0-rc1", True),
        ("2.1.0-rc1", "2.0.9", True),
        ("2.1.0-rc2", "2.1.0-rc1", True),
        ("2.1.0-rc1", "2.1.0-rc2", False),
        ("2.1", "2.1.0", False),
        ("2.1.0", "2.1", False),
        ("2.1.0.1", "2.1.0", True),
    ],
)
def test_version_ordering(candidate: str, installed: str, expected: bool) -> None:
    assert is_newer(candidate, installed) is expected


def test_a_release_candidate_is_not_chosen_over_its_release() -> None:
    manifest = _manifest(_release("2.1.0-rc1"), _release("2.1.0"))
    chosen = select_release(manifest, installed_version="2.0.0", channel="stable")
    assert chosen is not None and chosen.version == "2.1.0"


def test_a_device_on_a_release_candidate_is_offered_the_release() -> None:
    manifest = _manifest(_release("2.1.0"))
    chosen = select_release(manifest, installed_version="2.1.0-rc1", channel="stable")
    assert chosen is not None and chosen.version == "2.1.0"


def test_a_device_on_the_release_is_not_offered_the_candidate() -> None:
    manifest = _manifest(_release("2.1.0-rc1"))
    assert select_release(manifest, installed_version="2.1.0", channel="stable") is None


def test_newest_release_wins() -> None:
    manifest = _manifest(_release("2.0.1"), _release("2.0.10"), _release("2.0.2"))
    chosen = select_release(manifest, installed_version="2.0.0", channel="stable")
    assert chosen is not None and chosen.version == "2.0.10"


def test_other_channel_is_ignored() -> None:
    manifest = _manifest(_release("9.9.9"), channel="beta")
    assert select_release(manifest, installed_version="2.0.0", channel="stable") is None


def test_min_from_blocks_a_jump_that_is_too_far() -> None:
    manifest = _manifest(_release("3.0.0", min_from="2.5.0"))
    assert select_release(manifest, installed_version="2.0.0", channel="stable") is None
    chosen = select_release(manifest, installed_version="2.5.0", channel="stable")
    assert chosen is not None and chosen.version == "3.0.0"


def test_min_from_takes_the_intermediate_hop() -> None:
    manifest = _manifest(_release("3.0.0", min_from="2.5.0"), _release("2.5.0"))
    chosen = select_release(manifest, installed_version="2.0.0", channel="stable")
    assert chosen is not None and chosen.version == "2.5.0"


def test_an_unreachable_release_is_not_reported_as_up_to_date() -> None:
    manifest = _manifest(_release("3.0.0", min_from="2.5.0"))
    decision = plan(
        manifest,
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
    )
    assert decision.release is not None and decision.release.version == "3.0.0"
    assert decision.requires_offline
    assert not decision.auto_apply
    assert "2.5.0 or newer" in decision.reason
    assert "up to date" not in decision.reason


def test_nothing_newer_is_still_up_to_date() -> None:
    manifest = _manifest(_release("2.0.0"))
    decision = plan(
        manifest,
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
    )
    assert decision.release is None
    assert decision.reason == "Already up to date."


def test_security_release_is_scheduled_automatically() -> None:
    result = plan(
        _manifest(_release("2.0.1", kind="security")),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=False,
        local_requirements_sha256=LOCK,
    )
    assert result.phase is UpdatePhase.SCHEDULED
    assert result.auto_apply is True


def test_feature_release_waits_for_approval() -> None:
    result = plan(
        _manifest(_release("2.1.0", kind="feature")),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=False,
        local_requirements_sha256=LOCK,
    )
    assert result.phase is UpdatePhase.PENDING_APPROVAL
    assert result.auto_apply is False


def test_security_auto_can_be_switched_off() -> None:
    result = plan(
        _manifest(_release("2.0.1", kind="security")),
        installed_version="2.0.0",
        channel="stable",
        auto_security=False,
        auto_feature=False,
        local_requirements_sha256=LOCK,
    )
    assert result.phase is UpdatePhase.PENDING_APPROVAL


def test_dependency_change_is_refused_over_the_network() -> None:
    result = plan(
        _manifest(_release("2.1.0", kind="security", requirements_sha256="b" * 64)),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
        local_requirements_sha256="c" * 64,
    )
    assert result.auto_apply is False
    assert result.phase is UpdatePhase.PENDING_APPROVAL
    assert "offline" in result.reason.lower()


def test_matching_requirements_digest_still_auto_applies() -> None:
    digest = "d" * 64
    result = plan(
        _manifest(_release("2.0.1", kind="security", requirements_sha256=digest)),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=False,
        local_requirements_sha256=digest,
    )
    assert result.auto_apply is True


def test_up_to_date_reports_idle() -> None:
    result = plan(
        _manifest(_release("2.0.0")),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
    )
    assert result.has_update is False
    assert result.phase is UpdatePhase.IDLE


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        ("03:20", True),
        ("03:10", True),
        ("03:50", True),
        ("03:09", False),
        ("04:00", False),
        ("12:00", False),
    ],
)
def test_maintenance_window(now: str, expected: bool) -> None:
    hour, minute = (int(x) for x in now.split(":"))
    moment = datetime(2026, 8, 30, hour, minute, tzinfo=UTC)
    assert in_maintenance_window(moment, "03:10", "03:50") is expected


def test_window_wrapping_past_midnight_is_not_permanently_closed() -> None:
    late = datetime(2026, 8, 30, 23, 45, tzinfo=UTC)
    early = datetime(2026, 8, 30, 0, 30, tzinfo=UTC)
    midday = datetime(2026, 8, 30, 12, 0, tzinfo=UTC)

    assert in_maintenance_window(late, "23:30", "01:00") is True
    assert in_maintenance_window(early, "23:30", "01:00") is True
    assert in_maintenance_window(midday, "23:30", "01:00") is False


def test_malformed_window_is_closed_not_open() -> None:
    moment = datetime(2026, 8, 30, 3, 20, tzinfo=UTC)
    assert in_maintenance_window(moment, "not-a-time", "03:50") is False


def test_a_release_without_a_lock_digest_is_not_ota_safe() -> None:
    release = _release("2.0.1", kind="security")
    del release["requirements_sha256"]
    result = plan(
        _manifest(release),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
        local_requirements_sha256=LOCK,
    )
    assert result.release is not None and result.release.version == "2.0.1"
    assert result.requires_offline is True
    assert result.auto_apply is False
    assert result.phase is UpdatePhase.PENDING_APPROVAL
    assert "does not declare" in result.reason


def test_an_unreadable_local_lock_is_not_ota_safe() -> None:
    result = plan(
        _manifest(_release("2.0.1", kind="security")),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=True,
        local_requirements_sha256=None,
    )
    assert result.requires_offline is True
    assert result.auto_apply is False
    assert "requirements.lock" in result.reason


def test_digest_comparison_ignores_case() -> None:
    result = plan(
        _manifest(_release("2.0.1", kind="security", requirements_sha256="AB" * 32)),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=False,
        local_requirements_sha256="ab" * 32,
    )
    assert result.requires_offline is False
    assert result.auto_apply is True


def test_local_digest_hashes_the_lock_not_requirements_txt(tmp_path) -> None:
    import hashlib

    from api.updates.sbom_local import local_requirements_digest

    lock = tmp_path / "requirements.lock"
    lock.write_bytes(b"fastapi==1 --hash=sha256:00\nstarlette==2 --hash=sha256:11\n")
    (tmp_path / "requirements.txt").write_bytes(b"fastapi==1\n")

    assert (
        local_requirements_digest((str(lock),))
        == hashlib.sha256(lock.read_bytes()).hexdigest()
    )
    assert local_requirements_digest((str(tmp_path / "absent.lock"),)) is None


def _system(**over) -> dict:
    import platform
    import sys

    return {
        "path": "system/gadnet-system-2.0.1.tar.gz",
        "sha256": "c" * 64,
        "size": 10,
        "schema_version": 1,
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "arch": platform.machine(),
        "packages": [],
        **over,
    }


@pytest.mark.parametrize(
    ("over", "offline"),
    [
        ({}, False),
        ({"unknown_later_field": 1}, False),
        ({"python": "3.1"}, True),
        ({"arch": "pdp11"}, True),
        ({"schema_version": 2}, True),
    ],
)
def test_a_release_that_brings_its_libraries_goes_over_the_network(
    over: dict, offline: bool
) -> None:
    release = _release("2.0.1", requirements_sha256="a" * 64, system=_system(**over))
    result = plan(
        _manifest(release),
        installed_version="2.0.0",
        channel="stable",
        auto_security=True,
        auto_feature=False,
        local_requirements_sha256="b" * 64,
    )
    assert result.requires_offline is offline
