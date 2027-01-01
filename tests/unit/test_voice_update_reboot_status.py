from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import psutil
import pytest

from api.admin.voice import update_reboot_status
from api.admin.voice.assistant_session import is_critical_request
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.updates import post_update_reboot, state

_ACTION = "get_update_reboot_status"


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy po aktualizacji potrzebny jest restart?",
        "Czy trzeba zrestartować router po aktualizacji?",
        "Kiedy będzie restart po aktualizacji?",
        "Does the router need a reboot after the update?",
        "Do I need to restart the router after the update?",
    ],
)
def test_complete_reboot_status_questions_are_safe_reads(prompt):
    assert not is_critical_request(prompt)
    assert quick_plan_request(prompt, "admin").operation == _ACTION


@pytest.mark.parametrize(
    "prompt",
    [
        "Zrestartuj router po aktualizacji",
        "Reboot the router after the update",
        "Does the router need a reboot after the update? Reboot now.",
    ],
)
def test_reboot_actions_still_hit_the_critical_guard(prompt):
    assert is_critical_request(prompt)


@pytest.fixture
def reboot_sources(tmp_path, monkeypatch):
    flag = tmp_path / "reboot-required"
    settings = SimpleNamespace(STAGING_DIR=tmp_path, AUTO_REBOOT=True)
    monkeypatch.setattr(
        update_reboot_status, "get_config", lambda: SimpleNamespace(updates=settings)
    )
    monkeypatch.setattr(post_update_reboot, "_flag_path", lambda: str(flag))
    monkeypatch.setattr(post_update_reboot, "_pending", None)
    return flag, settings


@pytest.mark.parametrize(
    ("phase", "auto", "stamp", "expected", "scheduled"),
    [
        ("idle", False, "2.1.0|packages", "manual", False),
        ("idle", True, "2.1.0|packages", "pending", True),
        ("idle", True, "2.0.0|packages", "pending", False),
        ("awaiting_commit", True, "2.1.0|packages", "awaiting_commit", False),
        ("rolled_back", True, "2.1.0|packages", "discarded", False),
    ],
)
async def test_application_reboot_requires_matching_live_announcement(
    monkeypatch, reboot_sources, phase, auto, stamp, expected, scheduled
):
    flag, settings = reboot_sources
    settings.AUTO_REBOOT = auto
    flag.write_text("reason=packages\n", encoding="ascii")
    assert state.save(
        settings.STAGING_DIR, state.UpdateState(phase=phase, target_version="2.1.0")
    )
    announced = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
    monkeypatch.setattr(
        post_update_reboot, "_pending", {"stamp": stamp, "reboot_at": announced}
    )
    reply = await read_status(_ACTION, "pl")
    assert reply.details == {
        "application_reboot_status": expected,
        "announced_reboot_at": announced if scheduled else None,
        "package_reboot_pending": False,
    }
    assert flag.exists()


async def test_marker_failure_and_package_reboot_are_reported_independently(
    monkeypatch, reboot_sources
):
    flag, settings = reboot_sources
    flag.write_bytes(b"reason=\xff")
    ran = datetime.now(UTC)
    assert state.save(
        settings.STAGING_DIR,
        state.UpdateState(apk_reboot_required=True, apk_last_run_at=ran.isoformat()),
    )
    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() - 300)
    reply = await read_status(_ACTION, "en")
    assert reply.success
    assert reply.details["application_reboot_status"] == "unavailable"
    assert reply.details["package_reboot_pending"] is True
    assert "Alpine package update record" in reply.message
    assert flag.exists()

    flag.unlink()
    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() + 300)
    reply = await read_status(_ACTION, "en")
    assert reply.details["application_reboot_status"] == "none"
    assert reply.details["package_reboot_pending"] is False
