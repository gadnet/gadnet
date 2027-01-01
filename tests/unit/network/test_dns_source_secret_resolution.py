import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, quote_plus, urlsplit

import pytest

from api.core.db_utils.constants import CRITICAL_KEY_PREFIXES, SYSTEM_USER_CONTEXT
from api.core.exceptions import NetworkError, ValidationError
from api.infrastructure.security import secrets_manager as vault
from api.network.dns_filter import manager as manager_module
from api.network.dns_filter.models import DNSListSource


@pytest.fixture
def store(monkeypatch):
    rows = {}
    fake = SimpleNamespace(
        get=AsyncMock(side_effect=lambda k: rows.get(k)),
        set=AsyncMock(),
        delete=AsyncMock(),
    )

    async def put(key, value):
        rows[key] = value
        return True

    async def delete(key):
        return rows.pop(key, None) is not None

    fake.set.side_effect = put
    fake.delete.side_effect = delete
    monkeypatch.setattr(vault, "db", fake)
    return rows, fake


async def test_real_crypto_roundtrip_sensitive_namespace_and_rotation(store):
    rows, _ = store
    obj = vault.SecretsManager()
    assert await obj.set_secret(
        "feed-one", "synthetic+token&key=two", user_context=SYSTEM_USER_CONTEXT
    )
    assert "synthetic+token" not in json.dumps(rows) and "feed-one" not in json.dumps(
        rows
    )
    assert all(
        any(k.startswith(prefix) for prefix in CRITICAL_KEY_PREFIXES) for k in rows
    )
    assert await obj.get_secret("feed-one") == "synthetic+token&key=two"
    assert await obj.set_secret(
        "feed-one", "rotated-token", user_context=SYSTEM_USER_CONTEXT
    )
    assert await obj.get_secret("feed-one") == "rotated-token"
    assert await obj.delete_secret("feed-one", user_context=SYSTEM_USER_CONTEXT)
    assert await obj.get_secret("feed-one") is None


@pytest.mark.parametrize(
    "reference", ["", "../key", "api_key:other", "with\nline", "a" * 129]
)
async def test_reference_cannot_address_another_secret_family(store, reference):
    _, fake = store
    with pytest.raises(ValueError, match="reference"):
        await vault.secrets_manager.get_secret(reference)
    fake.get.assert_not_awaited()


@pytest.mark.parametrize(
    "context",
    [
        {},
        {"username": "operator", "roles": ["admin"]},
        {"username": "operator", "roles": "admin", "is_super_admin": True},
        {"username": "operator", "roles": ["admin"], "is_super_admin": "yes"},
    ],
)
async def test_mutation_requires_explicit_superadmin_context(store, context):
    _, fake = store
    with pytest.raises(PermissionError):
        await vault.secrets_manager.set_secret("feed", "dummy", user_context=context)
    with pytest.raises(PermissionError):
        await vault.secrets_manager.delete_secret("feed", user_context=context)
    fake.set.assert_not_awaited()
    fake.delete.assert_not_awaited()


@pytest.mark.parametrize("value", ["", "   ", "line\nbreak", "null\0value", "a" * 8193])
async def test_invalid_secret_is_rejected_before_write(store, value):
    _, fake = store
    with pytest.raises(ValueError):
        await vault.secrets_manager.set_secret(
            "feed", value, user_context=SYSTEM_USER_CONTEXT
        )
    fake.set.assert_not_awaited()


async def test_swapped_ciphertext_and_plaintext_are_never_accepted(store):
    rows, _ = store
    assert await vault.secrets_manager.set_secret(
        "a", "dummy-token", user_context=SYSTEM_USER_CONTEXT
    )
    rows[vault._key("b")] = rows[vault._key("a")]
    with pytest.raises(ValueError, match="unavailable"):
        await vault.secrets_manager.get_secret("b")
    rows[vault._key("a")] = json.dumps(
        {"version": 1, "reference": "a", "secret": "plaintext"}
    )
    with pytest.raises(ValueError, match="unavailable"):
        await vault.secrets_manager.get_secret("a")


async def test_encryption_disabled_and_false_write_fail_closed(store, monkeypatch):
    _, fake = store
    original_get_config = vault.get_config
    monkeypatch.setattr(
        vault,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=False)),
    )
    with pytest.raises(ValueError, match="encryption required"):
        await vault.secrets_manager.set_secret(
            "a", "dummy", user_context=SYSTEM_USER_CONTEXT
        )
    with pytest.raises(ValueError, match="encryption required"):
        await vault.secrets_manager.get_secret("a")
    fake.set.assert_not_awaited()
    fake.get.assert_not_awaited()
    monkeypatch.setattr(vault, "get_config", original_get_config)
    fake.set.side_effect = None
    fake.set.return_value = False
    assert not await vault.secrets_manager.set_secret(
        "a", "dummy", user_context=SYSTEM_USER_CONTEXT
    )


@pytest.mark.parametrize("scheme", ["header", "query"])
@pytest.mark.parametrize("reference", [None, "missing"])
async def test_missing_credential_never_sends_unauthenticated_http(
    monkeypatch, scheme, reference
):
    monkeypatch.setattr(
        vault.secrets_manager, "get_secret", AsyncMock(return_value=None)
    )
    manager = manager_module.DNSFilterManager()
    manager._http_session = SimpleNamespace(get=AsyncMock())
    source = DNSListSource(
        name="fixture",
        url="https://feed.example/list",
        auth_scheme=scheme,
        api_key_secret_ref=reference,
    )
    with pytest.raises(ValidationError):
        await manager._fetch_plain_feed(source)
    manager._http_session.get.assert_not_called()


async def test_query_secret_is_encoded_and_request_errors_do_not_escape_or_log(
    monkeypatch, caplog
):
    secret = "synthetic+token&key=other"
    monkeypatch.setattr(
        vault.secrets_manager, "get_secret", AsyncMock(return_value=secret)
    )
    manager = manager_module.DNSFilterManager()
    seen = []

    def fail(url, **kwargs):
        seen.append((url, kwargs))
        raise RuntimeError(url + " " + secret)

    manager._http_session = SimpleNamespace(get=fail)
    source = DNSListSource(
        name="fixture",
        url="https://feed.example/list?x=1&key=old",
        auth_scheme="query",
        api_key_secret_ref="ref",
    )
    with pytest.raises(NetworkError) as error:
        await manager._fetch_plain_feed(source)
    assert parse_qs(urlsplit(seen[0][0]).query) == {"x": ["1"], "key": [secret]}
    assert seen[0][1]["allow_redirects"] is False
    assert source.url.endswith("key=old")
    assert secret not in str(error.value) + caplog.text
    assert quote_plus(secret) not in str(error.value) + caplog.text


async def test_resolution_errors_do_not_log_reference_or_underlying_secret(
    monkeypatch, caplog
):
    secret = "synthetic-sensitive-error"
    monkeypatch.setattr(
        vault.secrets_manager, "get_secret", AsyncMock(side_effect=RuntimeError(secret))
    )
    source = DNSListSource(
        name="fixture",
        url="https://feed.example/list",
        auth_scheme="header",
        api_key_secret_ref=secret,
    )
    with pytest.raises(ValidationError) as error:
        await manager_module.DNSFilterManager()._resolve_source_secret(source)
    assert secret not in str(error.value) + caplog.text
