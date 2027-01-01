import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, panel_guide, update_availability
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import RoutineCommand, RoutinePlan
from api.admin.voice.assistant_session import direct_request, informational_reply
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.updates import enrollment, state
from api.updates.manifest import UpdateVerificationError
from api.updates.models import Manifest, UpdatePhase

_ACTION = "get_update_availability"
_ONLINE_ACTION = "get_live_update_offer"


@pytest.fixture
def current_update(tmp_path, monkeypatch):
    settings = SimpleNamespace(
        STAGING_DIR=tmp_path, ENABLED=True, CHECK_INTERVAL_HOURS=6
    )
    monkeypatch.setattr(
        update_availability, "get_config", lambda: SimpleNamespace(updates=settings)
    )
    monkeypatch.setattr(update_availability, "BACKEND_VERSION", "2.0.10")
    return settings


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Czy jest dostępna jakaś aktualizacja?", _ACTION),
        ("Czy GADNET ma nowszą wersję?", _ACTION),
        ("Is there a new GADNET update?", _ACTION),
        ("Show GADNET update status", "get_update_status"),
    ],
)
def test_short_update_questions_select_the_requested_read(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Sprawdź teraz aktualizacje", "pl"),
        ("Check for updates now", "en"),
    ],
)
def test_manual_check_opens_the_update_panel(prompt, language):
    assert quick_plan_request(prompt, "admin") is None
    reply = panel_guide.answer(prompt, language)
    assert reply["details"]["navigation"]["path"] == "/admin/settings#updates-check-btn"
    assert not reply.get("requires_confirmation")


@pytest.fixture
def online_offer(current_update, monkeypatch):
    settings = current_update
    settings.MANIFEST_URL = "https://updates.example/manifest.json"
    settings.PUBKEY_PATH = settings.STAGING_DIR / "anchor.pem"
    settings.KEYSET_DIR = settings.STAGING_DIR / "keys"
    settings.DEVICE_CERT_PATH = settings.STAGING_DIR / "device.pem"
    settings.DEVICE_KEY_PATH = settings.STAGING_DIR / "device-key.pem"
    settings.ALLOW_PRIVATE_MIRROR = False
    settings.KEYSET_MAX_KEYS = 4
    settings.KEYSET_FILENAME = "keyset.json"
    settings.MANIFEST_MAX_AGE_DAYS = 90
    settings.CHANNEL = "stable"
    client = AsyncMock()
    client.__aenter__.return_value = client
    factory = MagicMock(return_value=client)
    monkeypatch.setattr(update_availability, "UpdateClient", factory)
    monkeypatch.setattr(
        update_availability.keyset, "trustworthy_now", lambda now, anchor: now
    )
    store = object()
    monkeypatch.setattr(update_availability.keyset, "load_store", lambda *a, **k: store)
    monkeypatch.setattr(
        update_availability, "local_requirements_digest", lambda: "b" * 64
    )
    now = datetime.now(UTC)
    client.fetch_manifest.return_value = Manifest.model_validate(
        {
            "schema": 1,
            "generated": now.isoformat(),
            "channel": "stable",
            "releases": [
                {
                    "version": "2.0.11",
                    "released": now.date().isoformat(),
                    "kind": "security",
                    "artifact": {"path": "bundle.tgz", "sha256": "a" * 64, "size": 20},
                    "requirements_sha256": "c" * 64,
                }
            ],
        }
    )
    return settings, client, factory, store


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Sprawdź ofertę aktualizacji online", "pl"),
        ("Check the update catalog online", "en"),
    ],
)
async def test_live_offer_uses_trusted_manifest_and_leaves_update_state_untouched(
    online_offer, prompt, language
):
    settings, client, factory, store = online_offer
    conversation = uuid4()
    assert informational_reply(prompt, "admin", conversation, language) is None
    command = direct_request(prompt, "admin", conversation)
    assert command.operation == _ONLINE_ACTION
    assert state.save(
        settings.STAGING_DIR, state.UpdateState(last_check_at="unchanged")
    )
    before = state.load(settings.STAGING_DIR).to_dict()
    files = set(settings.STAGING_DIR.iterdir())
    offered = await read_status(command.operation, language)
    assert offered.success and offered.details["status"] == "verified"
    assert offered.details["available_version"] == "2.0.11"
    assert offered.details["requires_offline"] is True
    assert offered.details["checked_at"].endswith("+00:00")
    assert state.load(settings.STAGING_DIR).to_dict() == before
    assert set(settings.STAGING_DIR.iterdir()) == files
    client.fetch_manifest.assert_awaited_once_with()
    assert factory.call_args.kwargs["trust_store"] is store
    client.download_artifact.assert_not_awaited()
    client.fetch_keyset.assert_not_awaited()
    assert "updates.example" not in offered.model_dump_json()


@pytest.mark.parametrize(
    "reason", ["disabled", "running", "stale", "bad_signature", "key_change"]
)
async def test_live_offer_reports_unavailability_without_falling_back(
    online_offer, monkeypatch, reason
):
    settings, client, factory, store = online_offer
    current = state.UpdateState()
    if reason == "disabled":
        settings.ENABLED = False
    elif reason == "running":
        current.phase = UpdatePhase.APPLYING_SWAP.value
    elif reason == "stale":
        current.manifest_generated_seen = (
            datetime.now(UTC) + timedelta(days=1)
        ).isoformat()
    elif reason == "bad_signature":
        client.fetch_manifest.side_effect = UpdateVerificationError("private URL")
    else:
        stores = iter((store, object()))
        monkeypatch.setattr(
            update_availability.keyset, "load_store", lambda *a, **k: next(stores)
        )
    assert state.save(settings.STAGING_DIR, current)
    result = await read_status(_ONLINE_ACTION, "pl")
    assert not result.success and "available_version" not in result.details
    assert "private" not in result.model_dump_json()
    if reason in {"disabled", "running"}:
        factory.assert_not_called()
    else:
        client.fetch_manifest.assert_awaited_once()


async def test_live_offer_does_not_run_on_model_inference(online_offer, monkeypatch):
    _settings, _client, factory, _store = online_offer
    inferred = RoutinePlan(steps=[RoutineCommand(operation=_ONLINE_ACTION)])
    monkeypatch.setattr(
        assistant_session,
        "_interpret_plan",
        AsyncMock(return_value=(Inventory(), inferred, True)),
    )
    result = await assistant_session.plan(
        None,
        "Tell me about GADNET releases",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "en",
    )
    assert result["needs_clarification"]
    factory.assert_not_called()


@pytest.mark.parametrize(
    ("version", "expected"),
    [("2.0.9", None), ("2.0.10-rc1", None), ("2.0.11", "2.0.11"), (None, None)],
)
async def test_recent_offer_is_compared_to_the_installed_version(
    current_update, version, expected
):
    stamp = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    assert state.save(
        current_update.STAGING_DIR,
        state.UpdateState(
            last_check_at=stamp,
            last_success_at=stamp,
            available_version=version,
            requires_offline_update=True,
        ),
    )
    reply = await read_status(_ACTION, "en")
    assert reply.success
    assert reply.details["freshness"] == "recent"
    assert reply.details["age_seconds"] >= 299
    assert reply.details["available_version"] == expected
    assert ("offline update" in reply.message) is (expected is not None)
    assert ("no compatible update" in reply.message) is (expected is None)


async def test_latest_failure_preserves_the_previous_offer_and_reports_space_refusal(
    current_update,
):
    now = datetime.now(UTC)
    previous = (now - timedelta(hours=1)).isoformat()
    latest = (now - timedelta(minutes=5)).isoformat()
    current = state.UpdateState(
        last_check_at=previous,
        last_success_at=previous,
        available_version="2.1.0",
    )
    assert state.save(current_update.STAGING_DIR, current)
    assert (await read_status(_ACTION, "pl")).details["freshness"] == "recent"

    current.last_check_at = latest
    current.last_check_error = "private service location"
    current.space_blocked_version = "2.2.0"
    assert state.save(current_update.STAGING_DIR, current)
    reply = await read_status(_ACTION, "pl")
    assert reply.success
    assert reply.details["freshness"] == "historical"
    assert reply.details["last_check_failed"] is True
    assert reply.details["available_version"] == "2.1.0"
    assert reply.details["space_blocked_version"] == "2.2.0"
    assert "zabrakło miejsca" in reply.message
    assert "private" not in reply.model_dump_json()


@pytest.mark.parametrize(
    ("hours_old", "version", "enabled", "expected"),
    [
        (7, "2.1.0", True, "historical"),
        (1, "2.1.0", False, "historical"),
        (-1, "2.1.0", True, "unavailable"),
        (1, "private/uri", True, "unavailable"),
    ],
)
async def test_availability_marks_stale_disabled_clock_and_malformed_evidence(
    current_update, hours_old, version, enabled, expected
):
    current_update.ENABLED = enabled
    stamp = (datetime.now(UTC) - timedelta(hours=hours_old)).isoformat()
    assert state.save(
        current_update.STAGING_DIR,
        state.UpdateState(
            last_check_at=stamp, last_success_at=stamp, available_version=version
        ),
    )
    reply = await read_status(_ACTION, "en")
    assert reply.details["freshness"] == expected
    assert reply.success is (expected != "unavailable")
    assert "private" not in reply.model_dump_json()


@pytest.fixture
def registration_settings(current_update, monkeypatch):
    cfg = current_update
    cfg.ENROLLMENT_ENABLED = True
    cfg.MANIFEST_URL = "https://updates.example/manifest.json"
    monkeypatch.setattr(enrollment, "get_config", lambda: SimpleNamespace(updates=cfg))
    return cfg


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Czy router jest zarejestrowany na serwerze aktualizacji?", "pl"),
        ("Sprawdź rejestrację na serwerze aktualizacji", "pl"),
        ("Is the router registered with the update server?", "en"),
        ("Show update server enrollment status", "en"),
    ],
)
def test_registration_questions_select_a_read_before_panel_navigation(prompt, language):
    conversation = uuid4()
    assert informational_reply(prompt, "admin", conversation, language) is None
    command = direct_request(prompt, "admin", conversation)
    assert command.operation == "get_update_server_registration"


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_registration_reads_fresh_local_record_without_identifiers(
    registration_settings, language
):
    action = "get_update_server_registration"
    assert (await read_status(action, language)).details[
        "recorded_status"
    ] == "disconnected"
    path = registration_settings.STAGING_DIR / "device-enrollment.json"
    record = {
        "status": "pending",
        "server_url": enrollment.enrollment_url(),
        "fingerprint": "private-device-fingerprint",
    }
    for status in ("pending", "approved", "rejected", "error"):
        path.write_text(json.dumps({**record, "status": status}))
        reply = await read_status(action, language)
        assert reply.success
        assert reply.details["recorded_status"] == status
        assert reply.details["record_written_at"].endswith("+00:00")
        assert "updates.example" not in repr(reply)
        assert "private-device-fingerprint" not in repr(reply)
    registration_settings.ENROLLMENT_ENABLED = False
    assert (await read_status(action, language)).details[
        "registration_enabled"
    ] is False
    registration_settings.MANIFEST_URL = "https://another.example/manifest.json"
    changed = await read_status(action, language)
    assert changed.details["recorded_status"] == "disconnected"
    assert changed.details["record_written_at"] is None


@pytest.mark.parametrize("content", ["{bad json", "[]", "x" * 16385])
async def test_registration_read_distinguishes_unavailable_record_and_invalid_config(
    registration_settings, content
):
    action = "get_update_server_registration"
    path = registration_settings.STAGING_DIR / "device-enrollment.json"
    path.write_text(content)
    unreadable = await read_status(action, "en")
    assert not unreadable.success
    assert unreadable.details["recorded_status"] == "unavailable"
    assert enrollment.status()["status"] == "disconnected"
    registration_settings.MANIFEST_URL = "http://updates.example/manifest.json"
    invalid = await read_status(action, "en")
    assert invalid.details["recorded_status"] == "invalid_configuration"
