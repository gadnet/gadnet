from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.credentials as cr
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


def _cred(cid="cred-1234567890abcdef-xyz", primary=False):
    return SimpleNamespace(
        credential_id=cid,
        device_name="Phone",
        device_type="platform",
        created_at="2026-01-01",
        last_used=None,
        is_primary=primary,
        is_active=True,
        transports=["internal"],
        backup_eligible=True,
        backup_state=False,
        public_key=b"secret-key-material",
    )


class FakeCredentialManager:
    def __init__(self):
        self.by_user = {
            "admin": [_cred(primary=True)],
            "kid": [_cred("kid-cred")],
            "bob": [],
        }
        self.error: Exception | None = None
        self.removed = True
        self.calls = []

    def _maybe(self):
        if self.error is not None:
            raise self.error

    async def list_credentials(self, username):
        self._maybe()
        return list(self.by_user.get(username, []))

    async def remove_credential(self, username, credential_id, require_min_credentials):
        self._maybe()
        self.calls.append(("remove", credential_id, require_min_credentials))
        return self.removed

    async def set_primary(self, username, credential_id):
        self._maybe()
        self.calls.append(("primary", credential_id))

    async def update_credential(self, username, credential_id, device_name):
        self._maybe()
        self.calls.append(("update", device_name))


@pytest.fixture
def env(monkeypatch):
    mgr = FakeCredentialManager()
    monkeypatch.setattr(cr, "credential_manager", mgr)
    rows = [
        {"username": "admin", "credential_count": 1},
        {
            "username": "kid",
            "credential_count": 1,
            "full_name": "Kid",
            "roles": ["user"],
        },
        {"username": "bob", "credential_count": 2},
        {"username": "zed", "credential_count": 0},
        {"username": None},
    ]

    async def fetch_all():
        return rows

    monkeypatch.setattr(
        module("api.admin.routes.users"), "_fetch_all_users_batch", fetch_all
    )
    statuses: list = []

    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(cr.redis_rate_limiter, "check_rate_limit", check)
    audit = patch_audit(monkeypatch)
    return SimpleNamespace(
        mgr=mgr, rows=rows, statuses=statuses, audit=audit, u=admin_user()
    )


async def test_list_credentials_includes_other_accounts(env):
    out = await cr.list_credentials(current_user=env.u)
    assert out["total_count"] == 1
    assert "public_key" not in out["credentials"][0]
    assert [a["username"] for a in out["other_accounts"]] == ["kid"]
    assert out["other_accounts"][0]["display_name"] == "Kid"
    assert out["other_accounts"][0]["is_admin"] is False


async def test_other_accounts_failure_is_empty(env, monkeypatch):
    async def broken():
        raise RuntimeError("redis")

    monkeypatch.setattr(
        module("api.admin.routes.users"), "_fetch_all_users_batch", broken
    )
    assert await cr._other_accounts_passkeys("admin") == []


async def test_list_credentials_failure(env):
    env.mgr.error = RuntimeError("down")
    with pytest.raises(HTTPException) as exc:
        await cr.list_credentials(current_user=env.u)
    assert exc.value.status_code == 500


async def test_add_credential_is_refused(env):
    with pytest.raises(HTTPException) as exc:
        await cr.add_credential(request=SimpleNamespace(), current_user=env.u)
    assert exc.value.status_code == 422


REQ = SimpleNamespace(credential_id="cred-1", device_name="Laptop")


@pytest.mark.parametrize(
    "func", [cr.remove_credential, cr.set_primary_credential, cr.update_credential]
)
async def test_mutations_success_and_errors(env, func):
    out = await func(request=REQ, current_user=env.u)
    assert out["success"] is True
    assert env.mgr.calls
    env.mgr.error = ValueError("last credential")
    with pytest.raises(HTTPException) as exc:
        await func(request=REQ, current_user=env.u)
    assert exc.value.status_code == 422
    env.mgr.error = RuntimeError("redis")
    with pytest.raises(HTTPException) as exc:
        await func(request=REQ, current_user=env.u)
    assert exc.value.status_code == 500
    env.mgr.error = None
    env.statuses.append((RateLimitStatus.LIMITED, {"reset_at": time.time() + 20}))
    with pytest.raises(HTTPException) as exc:
        await func(request=REQ, current_user=env.u)
    assert exc.value.status_code == 429


async def test_remove_credential_not_found(env):
    env.mgr.removed = False
    with pytest.raises(HTTPException) as exc:
        await cr.remove_credential(request=REQ, current_user=env.u)
    assert exc.value.status_code == 404
    assert env.mgr.calls[-1] == ("remove", "cred-1", True)
