from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import browser_posture_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.browser import posture, store

_ACTION = "get_browser_posture_requirements"


@pytest.mark.parametrize(
    "question",
    [
        "Czy urządzenie Mój Laptop wymaga raportu ochrony GADNET Browser?",
        "Sprawdź wymagania bezpieczeństwa GADNET Browser dla urządzenia Mój Laptop",
        "Does device Mój Laptop require a GADNET Browser security report?",
        "Check GADNET Browser security requirements for device Mój Laptop",
    ],
)
def test_posture_for_a_device_resolves_to_the_device_view(question):
    command = quick_plan_request(question, "admin")
    assert command is not None
    assert (command.operation, command.device_view, command.target) == (
        "get_device",
        "browser_posture",
        "Mój Laptop",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("language", ["pl", "en"])
async def test_device_assignment_agrees_with_panel_and_reads_again_after_change(
    monkeypatch, language
):
    from api.browser import routes

    mac = "02:00:00:00:00:AB"
    saved = {"devices": ["02-00-00-00-00-AB"], "users": ["unrelated-account"]}

    async def current(_keys):
        return [saved]

    confirmed = AsyncMock(side_effect=current)
    monkeypatch.setattr(posture.db, "mget_confirmed_records", confirmed)
    monkeypatch.setattr(posture.db, "get", AsyncMock(side_effect=lambda _: saved))
    for selected in (True, False):
        result = await browser_posture_status.device_browser_posture_snapshot(
            "Laptop", mac, language
        )
        panel = await routes.get_posture_requirement("device", mac)
        assert result["success"]
        assert result["data"] == {
            "required_for_device": selected,
            "max_report_age_seconds": panel["requirements"]["max_age_seconds"],
        }
        assert panel["required"] == selected
        assert "unrelated-account" not in result["message"]
        assert mac.lower() not in result["message"].lower()
        saved = {}
    assert confirmed.await_count == 2


@pytest.mark.asyncio
async def test_device_requirement_handles_unavailable_selection_and_invalid_mac(
    monkeypatch,
):
    read = AsyncMock(side_effect=OSError("internal source failure"))
    monkeypatch.setattr(posture.db, "mget_confirmed_records", read)
    snapshot = browser_posture_status.device_browser_posture_snapshot
    invalid = await snapshot("Laptop", "unknown", "en")
    assert not invalid["success"] and "MAC address" in invalid["message"]
    read.assert_not_awaited()
    unavailable = await snapshot("Laptop", "02:00:00:00:00:AB", "en")
    assert not unavailable["success"] and "unavailable" in unavailable["message"]
    assert "data" not in unavailable
    assert "internal source failure" not in unavailable["message"]


@pytest.mark.parametrize(
    "question",
    [
        "Jakie są wymagania bezpieczeństwa GADNET Browser?",
        "Sprawdź wymagania bezpieczeństwa urządzeń GADNET Browser",
        "Ile urządzeń ma wymaganą kontrolę bezpieczeństwa GADNET Browser?",
        "What are the GADNET Browser security requirements?",
        "Check Browser device security check requirements",
        "How many accounts require GADNET Browser security checks?",
    ],
)
def test_browser_posture_command(question):
    command = quick_plan_request(question, "admin")
    assert command is not None and command.operation == _ACTION


@pytest.mark.parametrize("language", ["pl", "en"])
@pytest.mark.asyncio
async def test_reports_distinct_saved_assignments_with_shared_criteria(
    monkeypatch, language
):
    read = AsyncMock(
        side_effect=[
            [
                {
                    "users": ["internal-account-id", "internal-account-id"],
                    "devices": ["AA-00-00-00-00-01", "aa:00:00:00:00:01"],
                }
            ],
            [None],
        ]
    )
    monkeypatch.setattr(posture.db, "mget_confirmed_records", read)
    monkeypatch.setattr(
        posture,
        "_get_system_value",
        lambda name, default: {
            "BROWSER_POSTURE_MAX_AGE_SECONDS": "360",
            "BROWSER_POSTURE_MIN_WINDOWS_BUILD": "26100",
            "BROWSER_POSTURE_MAX_ANDROID_PATCH_DAYS": "45",
            "BROWSER_POSTURE_REQUIRE_DISK_ENCRYPTION": "true",
        }.get(name, default),
    )
    result = await read_status(_ACTION, language)
    read.assert_awaited_once_with([posture.SELECTION_KEY])
    assert result.success
    assert result.details == {
        "requirements": posture.policy(),
        "configured_user_count": 1,
        "configured_device_count": 1,
    }
    assert result.message == result.speech_text
    assert all(value in result.message for value in ("26100", "360", "45"))
    assert "internal-account-id" not in result.message
    assert "aa:00:00:00:00:01" not in result.message.lower()
    empty = await read_status(_ACTION, language)
    assert empty.success
    assert empty.details["configured_user_count"] == 0
    assert empty.details["configured_device_count"] == 0
    assert read.await_count == 2


@pytest.mark.parametrize("source", ["error", "malformed"])
@pytest.mark.asyncio
async def test_unavailable_assignments_are_distinct_from_confirmed_empty(
    monkeypatch, source
):
    read = (
        AsyncMock(side_effect=OSError("internal source failure"))
        if source == "error"
        else AsyncMock(return_value=[{"devices": ["invalid"]}])
    )
    monkeypatch.setattr(posture.db, "mget_confirmed_records", read)
    result = await read_status(_ACTION, "en")
    assert not result.success
    assert set(result.details) == {"requirements"}
    assert "assignments are unavailable" in result.message
    assert "internal source failure" not in result.message


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Pokaż raporty ochrony GADNET Browser dla Oli", "Oli"),
        ("Czy GADNET Browser konta Ola spełnia wymagania bezpieczeństwa?", "Ola"),
        ("Show GADNET Browser security reports for Ola", "Ola"),
        ("Does Ola's GADNET Browser meet the security requirements?", "Ola"),
    ],
)
def test_account_posture_command(question, expected):
    command = quick_plan_request(question, "admin")
    assert command is not None
    assert command.operation == "get_account_browser_posture"
    assert command.target == expected


@pytest.mark.asyncio
async def test_account_report_status_uses_current_pairing_identity_and_freshness(
    monkeypatch,
):
    now = 1760000000
    monkeypatch.setattr(posture.time, "time", lambda: now)
    monkeypatch.setattr(posture, "_get_system_value", lambda _name, default: default)
    sessions = {
        key: {
            "session_id": key,
            "username": "ola",
            "user_uuid": "uuid-ola",
            "key_thumbprint": "current",
        }
        for key in (
            "pass",
            "fail",
            "stale",
            "changed",
            "missing",
            "revoked",
            "old-account",
        )
    }
    sessions["old-account"]["user_uuid"] = "previous-owner"
    reports = {
        key: {
            "session_id": key,
            "user_uuid": "uuid-ola",
            "key_thumbprint": "current",
            "received_at": now - 20,
            "report": {
                "platform": "windows",
                "app_version": "1.0",
                "os_version": "10.0",
                "defender_active": True,
                "firewall_enabled": key != "fail",
            },
        }
        for key in sessions
        if key != "missing"
    }
    reports["changed"]["key_thumbprint"] = "previous-key"
    reports["stale"]["received_at"] = now - 301
    values = {store._SESSION_PREFIX + key: row for key, row in sessions.items()}
    values[store._REVOKED_MARK_PREFIX + "revoked"] = {}
    values[posture.SELECTION_KEY] = {"users": ["uuid-ola"]}

    async def read_confirmed(keys):
        return [values.get(key) for key in keys]

    async def read_primary(keys):
        return [reports.get(key.removeprefix(posture.PREFIX)) for key in keys]

    storage = SimpleNamespace(
        smembers_confirmed=AsyncMock(return_value=set(sessions)),
        mget_confirmed_records=AsyncMock(side_effect=read_confirmed),
        mget_primary=AsyncMock(side_effect=read_primary),
    )
    monkeypatch.setattr(posture, "db", storage)
    monkeypatch.setattr(store, "db", storage)
    monkeypatch.setattr(
        browser_posture_status,
        "_read_account",
        AsyncMock(return_value={"uuid": "uuid-ola", "is_active": True}),
    )
    result = await browser_posture_status.account_browser_posture_snapshot("ola", "pl")
    assert result.success
    assert result.details == {
        "account_active": True,
        "required_for_account": True,
        "max_report_age_seconds": 300,
        "paired_browsers": 5,
        "report_counts": {"compliant": 1, "noncompliant": 1, "stale": 1, "unknown": 2},
    }
    assert storage.mget_primary.await_count == 1
    (keys,) = storage.mget_primary.await_args.args
    assert all(not key.endswith(("revoked", "old-account")) for key in keys)
    assert "previous-key" not in result.message

    storage.mget_primary.side_effect = OSError("private error")
    partial = await browser_posture_status.account_browser_posture_snapshot("ola", "en")
    assert partial.success and partial.details["required_for_account"]
    assert "report_counts" not in partial.details
    assert "could not be read" in partial.message
    assert "private error" not in partial.message
