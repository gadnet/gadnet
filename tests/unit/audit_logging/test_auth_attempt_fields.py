from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from api.auth.models import AuthAttempt


def _attempt(**overrides) -> AuthAttempt:
    fields = {
        "username": "admin",
        "ip_address": "192.0.2.10",
        "auth_method": "webauthn",
        "success": True,
    }
    fields.update(overrides)
    return AuthAttempt(**fields)


def test_additional_context_round_trips() -> None:
    attempt = _attempt(additional_context={"aal": "AAL2"})

    assert attempt.model_dump()["additional_context"] == {"aal": "AAL2"}


def test_user_uuid_round_trips() -> None:
    attempt = _attempt(user_uuid="uuid-1234")

    assert attempt.model_dump()["user_uuid"] == "uuid-1234"


def test_user_agent_round_trips() -> None:
    attempt = _attempt(user_agent="curl/8.5.0")

    assert attempt.model_dump()["user_agent"] == "curl/8.5.0"


def test_unknown_field_now_raises_instead_of_vanishing() -> None:
    with pytest.raises(ValidationError):
        _attempt(additonal_context={"typo": True})


@pytest.mark.asyncio
@pytest.mark.parametrize("large_context", [False, True])
async def test_log_auth_attempt_persists_context_and_uuid(
    monkeypatch, caplog, large_context
) -> None:
    from api.infrastructure.logging import audit_logger as module

    written: dict = {}

    class _FakeDB:
        async def set(self, key, value, expire=None):
            written["key"] = key
            written["value"] = value
            return True

        async def get_user_safe(self, username):
            return {"uuid": "uuid-from-store"}

    monkeypatch.setattr(module, "_get_db", lambda: _FakeDB())
    monkeypatch.setattr(module, "_index_audit_event", _noop_index)
    monkeypatch.setattr(module, "_get_user_agent", lambda: "Mozilla/5.0 (Test)")

    monkeypatch.setattr(
        module,
        "_get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(STRUCTURED_LOGGING_ENABLED=True)
        ),
    )
    caplog.set_level("INFO", logger="security.auth")
    context = {"payload": "x" * 6000} if large_context else {"attempts_in_window": 3}

    await module.audit_logger.log_auth_attempt(
        username="admin",
        success=False,
        ip_address="192.0.2.11",
        method="password",
        failure_reason="invalid_password",
        additional_context=context,
    )

    payload = written["value"]
    assert written["key"].startswith("auth_attempt:")
    structured_log = next(
        r.message for r in caplog.records if r.name == "security.auth"
    )
    recorded_context = payload["additional_context"]
    assert json.loads(structured_log)["additional_context"] == recorded_context
    if large_context:
        assert recorded_context["_truncated"]
        assert len(structured_log) < 2000
    else:
        assert recorded_context == context
    assert payload["user_uuid"] == "uuid-from-store"
    assert payload["user_agent"] == "Mozilla/5.0 (Test)"
    assert payload["failure_reason"] == "invalid_password"


async def _noop_index(*args, **kwargs) -> None:
    return None
