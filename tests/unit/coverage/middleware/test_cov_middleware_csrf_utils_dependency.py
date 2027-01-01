from __future__ import annotations

import json
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_middleware_helpers import FakeDb, RaisingDb
from fastapi import HTTPException, Request

from api.infrastructure.middleware.csrf import dependency as dep
from api.infrastructure.middleware.csrf.utils import CSRFTokenManager as M


@pytest.fixture
def db(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    monkeypatch.setattr(M, "_add_security_delay", AsyncMock())
    return fake


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


async def test_generate_token_stores_metadata(db):
    token = await M.generate_token(
        "10.0.0.1", user_agent="UA", portal_type="http", additional_entropy=b"xy"
    )
    data = db.store[f"csrf_token:{token}"]
    assert data["client_ip"] == "10.0.0.1"
    assert data["portal_type"] == "http"
    assert data["user_agent_hash"] == M._hash_user_agent("UA")
    assert data["entropy_quality"] == 32 + 8 + 8 + 2
    assert db.expires[f"csrf_token:{token}"] == M.TOKEN_LIFETIME
    assert db.store["csrf_rate_limit:10.0.0.1"] == 1


async def test_generate_token_without_redis_and_on_store_error(db, monkeypatch):
    token = await M.generate_token("10.0.0.1", store_in_redis=False)
    assert len(token) == M.TOKEN_LENGTH
    assert db.store == {}
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    assert len(await M.generate_token("10.0.0.1")) == M.TOKEN_LENGTH


async def test_generate_token_over_rate_limit_is_not_stored(db, audit):
    db.store["csrf_rate_limit:10.0.0.9"] = M.RATE_LIMIT_MAX
    token = await M.generate_token("10.0.0.9")
    assert f"csrf_token:{token}" not in db.store


async def test_rate_limit_violation_is_audited(db, audit):
    db.store["csrf_rate_limit:10.0.0.9"] = M.RATE_LIMIT_MAX
    assert await M._check_rate_limit("10.0.0.9") is False
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "csrf_rate_limit_exceeded"
    assert kwargs["ip_address"] == "10.0.0.9"
    audit.log_security_event.side_effect = RuntimeError("audit down")
    assert await M._check_rate_limit("10.0.0.9") is False


async def test_validate_token_success_and_failures(db):
    token = await M.generate_token("10.0.0.1")
    assert await M.validate_token(token, token) == (True, "")
    other = "Z" + token[1:] if token[0] != "Z" else "Y" + token[1:]
    assert await M.validate_token(token, other) == (False, "Token mismatch")
    assert await M.validate_token("", "") == (False, "Token missing or empty")
    assert await M.validate_token("abc", "abc") == (
        False,
        "Token not found in store",
    )
    assert await M.validate_token("abc", "abc", check_redis=False) == (True, "")


async def test_validate_token_rejects_cookie_with_extra_suffix(db):
    token = await M.generate_token("10.0.0.1")
    assert await M.validate_token(token, token + "x") == (False, "Token mismatch")


async def test_validate_token_expired_is_deleted(db):
    db.store["csrf_token:old"] = {"created_at": time.time() - 10_000}
    assert await M.validate_token("old", "old") == (False, "Token expired")
    assert "csrf_token:old" not in db.store


async def test_validate_token_expired_delete_failure_still_rejects(db):
    db.store["csrf_token:old"] = {"created_at": 0}
    db.delete = AsyncMock(side_effect=ConnectionError("down"))
    assert await M.validate_token("old", "old") == (False, "Token expired")


async def test_validate_token_redis_down_is_503(monkeypatch):
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    monkeypatch.setattr(M, "_add_security_delay", AsyncMock())
    with pytest.raises(HTTPException) as exc:
        await M.validate_token("a", "a")
    assert exc.value.status_code == 503


async def test_security_delay_sleeps_between_1_and_6_ms():
    with patch("asyncio.sleep", AsyncMock()) as sleep:
        await M._add_security_delay()
    delay = sleep.await_args.args[0]
    assert 0.001 <= delay <= 0.006


async def test_revoke_token(db):
    db.store["csrf_token:t1"] = {"created_at": time.time()}
    assert await M.revoke_token("t1") is True
    assert "csrf_token:t1" not in db.store
    assert await M.revoke_token("t1") is False


@pytest.mark.parametrize(
    ("data", "ip", "expected"),
    [
        ({"client_ip": "1.1.1.1", "portal_type": "http"}, "1.1.1.1", True),
        ({"client_ip": "1.1.1.1", "portal_type": "https"}, "1.1.1.1", False),
        ({"client_ip": "2.2.2.2", "portal_type": "http"}, "1.1.1.1", False),
        (
            {"client_ip": "1.1.1.1", "portal_type": "http", "created_at": 0},
            "1.1.1.1",
            False,
        ),
        ("not-a-dict", "1.1.1.1", False),
        (None, "1.1.1.1", False),
    ],
)
async def test_https_transition(db, data, ip, expected):
    if data is not None:
        if isinstance(data, dict):
            data = {"created_at": time.time(), **data}
        db.store["csrf_token:tk"] = data
    assert await M.is_token_valid_for_https_transition("tk", ip) is expected


async def test_https_transition_empty_token(db):
    assert await M.is_token_valid_for_https_transition("", "1.1.1.1") is False


def test_normalize_and_hash():
    assert M._normalize_token("") == "0" * M.TOKEN_LENGTH
    assert M._normalize_token("ab") == "ab" + "0" * (M.TOKEN_LENGTH - 2)
    assert M._normalize_token("x" * 50) == "x" * M.TOKEN_LENGTH
    assert M._hash_user_agent("") == "unknown"
    assert len(M._hash_user_agent("Mozilla")) == 16


def _request(cookies=None, headers=None, body=b""):
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if cookies:
        raw.append(
            (b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode())
        )
    sent = {"done": False}

    async def receive():
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {"type": "http.request", "body": body, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/thing",
        "headers": raw,
        "query_string": b"",
        "client": ("10.1.1.1", 1),
    }
    return Request(scope, receive)


COOKIE = "__Host-csrf_token"


async def test_protector_optional_skips():
    assert await dep.optional_csrf(_request(), None) is True


async def test_protector_header_token_valid(db):
    db.store["csrf_token:tok"] = {"created_at": time.time()}
    assert await dep.require_csrf(_request({COOKIE: "tok"}), "tok") is True


@pytest.mark.parametrize(
    "content_type", ["application/json", "Application/Example+JSON"]
)
async def test_protector_reads_token_from_json_body(db, content_type):
    db.store["csrf_token:tok"] = "legacy-string"
    req = _request(
        {COOKIE: "tok"},
        {"content-type": content_type},
        json.dumps({"csrf_token": "tok"}).encode(),
    )
    assert await dep.require_csrf(req, None) is True


@pytest.mark.parametrize("body", [b"{bad", b"[]", b'{"csrf_token":42}'])
async def test_protector_bad_json_body_is_missing_token(db, body):
    req = _request({COOKIE: "tok"}, {"content-type": "application/json"}, body)
    with pytest.raises(HTTPException) as exc:
        await dep.require_csrf(req, None)
    assert exc.value.status_code == 403


async def test_protector_missing_cookie(db):
    with pytest.raises(HTTPException) as exc:
        await dep.require_csrf(_request(), "tok")
    assert exc.value.status_code == 403


async def test_protector_mismatch_is_audited(db, audit):
    with pytest.raises(HTTPException) as exc:
        await dep.require_csrf(
            _request({COOKIE: "a"}, {"referer": "https://example.test/?state=fixture"}),
            "b",
        )
    assert exc.value.status_code == 403
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "csrf_dependency_violation"
    assert kwargs["details"]["path"] == "/api/thing"
    assert "referer" not in kwargs["details"]


async def test_protector_mismatch_audit_failure_still_403(db, audit):
    audit.log_security_event.side_effect = RuntimeError("down")
    with pytest.raises(HTTPException):
        await dep.require_csrf(_request({COOKIE: "a"}), "b")


async def test_protector_token_not_in_store(db):
    with pytest.raises(HTTPException) as exc:
        await dep.require_csrf(_request({COOKIE: "t"}), "t")
    assert exc.value.status_code == 403


async def test_protector_expired_token_is_deleted(db):
    db.store["csrf_token:t"] = {"created_at": 0}
    with pytest.raises(HTTPException):
        await dep.require_csrf(_request({COOKIE: "t"}), "t")
    assert "csrf_token:t" not in db.store


async def test_protector_config_unavailable_uses_one_hour(db, monkeypatch):
    def _no_config():
        raise RuntimeError("not ready")

    monkeypatch.setattr("api.core.config.get_config", _no_config)
    db.store["csrf_token:t"] = {"created_at": time.time() - 1800}
    assert await dep.require_csrf(_request({COOKIE: "t"}), "t") is True
    db.store["csrf_token:t"] = {"created_at": time.time() - 4000}
    with pytest.raises(HTTPException):
        await dep.require_csrf(_request({COOKIE: "t"}), "t")
