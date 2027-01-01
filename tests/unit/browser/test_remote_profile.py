import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from tests.unit.browser.test_remote_routes import (
    BASE,
    Key,
    _call,
    _paired,
    _remote_token,
    db,
    remote_client,
)

from api.browser import profile_code, routes, store

PREFIX = "/browser/remote/profile"
VERIFIER = "v" * 48
CODE = "83649172"


@pytest.fixture
def manager():
    manager = SimpleNamespace(
        generate_authentication_options=AsyncMock(
            return_value={
                "rpId": "gadnet.lan",
                "challenge": "challenge",
                "allowCredentials": [],
                "userVerification": "required",
            }
        ),
        verify_authentication=AsyncMock(
            return_value=(
                True,
                SimpleNamespace(username="kid", uuid="u-kid", is_active=True),
            )
        ),
    )
    with (
        patch.object(routes, "is_admin_configured", AsyncMock(return_value=True)),
        patch.object(routes, "_limited", AsyncMock(return_value=False)),
        patch.object(routes, "_webauthn_manager", return_value=manager),
        patch("api.auth.schemas.WebAuthnAuthenticationResponse", lambda **kw: kw),
    ):
        yield manager


def ceremony(client, key, token, nonce, *, purpose="unlocked"):
    def call(path, body):
        return _call(client, key, token, nonce, "POST", PREFIX + path, json=body)[0]

    started = call("/native/challenge", {"username": "kid", "mode": "platform"})
    assert started.status_code == 200, started.text
    assert started.json()["nativePasskeys"] == 1
    return call(
        "/native/complete",
        {
            "credential": {"id": "key"},
            "redirect_uri": f"gadnet-browser://{purpose}/abcdefghijklmnop",
            "code_challenge": store.pkce_challenge(VERIFIER),
        },
    )


def test_remote_profile_reopens_after_passkey_code_and_pkce_without_new_pairing(
    remote_client, db, manager
):
    key = Key()
    session = asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    verified = ceremony(remote_client, key, token, nonce)
    assert verified.status_code == 200, verified.text
    approval = verified.json()["confirm"]["approval"]

    def call(path, body):
        return _call(
            remote_client, key, token, nonce, "POST", PREFIX + path, json=body
        )[0]

    granted = call(
        "/approve",
        {"approval": approval, "new_profile_code": CODE, "repeat_profile_code": CODE},
    )
    assert granted.status_code == 200, granted.text
    code = parse_qs(urlsplit(granted.json()["redirect"]).query)["code"][0]
    wrong = call("/unlock", {"code": code, "code_verifier": "x" * 48})
    assert wrong.status_code == 403
    opened = call("/unlock", {"code": code, "code_verifier": VERIFIER})
    assert opened.status_code == 200, opened.text
    assert opened.json()["vault_key"]
    assert call("/unlock", {"code": code, "code_verifier": VERIFIER}).status_code == 403
    assert len(db.sets["browser:sessions_by_user:kid"]) == 1
    assert asyncio.run(store.get_session(session["session_id"]))["revoked"] is False


def test_profile_steps_reject_other_app_same_account_and_wrong_code(
    remote_client, db, manager
):
    key, other = Key(), Key()
    asyncio.run(_paired(key))
    asyncio.run(_paired(other))
    token, nonce = _remote_token(remote_client, key)
    other_token, other_nonce = _remote_token(remote_client, other)
    asyncio.run(profile_code.set_code(db, "kid", CODE))
    verified = ceremony(remote_client, key, token, nonce)
    approval = verified.json()["confirm"]["approval"]
    foreign, _ = _call(
        remote_client,
        other,
        other_token,
        other_nonce,
        "POST",
        PREFIX + "/approve",
        json={"approval": approval, "profile_code": CODE},
    )
    assert foreign.status_code == 403 and foreign.json()["detail"] == "wrong_app_key"
    wrong, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/approve",
        json={"approval": approval, "profile_code": "00000000"},
    )
    assert wrong.status_code == 403 and wrong.json()["error"] == "profile_code_invalid"
    granted, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/approve",
        json={"approval": approval, "profile_code": CODE},
    )
    code = parse_qs(urlsplit(granted.json()["redirect"]).query)["code"][0]
    foreign, _ = _call(
        remote_client,
        other,
        other_token,
        other_nonce,
        "POST",
        PREFIX + "/unlock",
        json={"code": code, "code_verifier": VERIFIER},
    )
    assert foreign.status_code == 403 and foreign.json()["detail"] == "wrong_app_key"
    opened, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/unlock",
        json={"code": code, "code_verifier": VERIFIER},
    )
    assert opened.status_code == 200
    verified = ceremony(remote_client, key, token, nonce)
    cancelled, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/cancel",
        json={"approval": verified.json()["confirm"]["approval"]},
    )
    assert cancelled.status_code == 200
    after_cancel, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/approve",
        json={"approval": verified.json()["confirm"]["approval"], "profile_code": CODE},
    )
    assert after_cancel.status_code == 400
    manager.verify_authentication.return_value = (
        True,
        SimpleNamespace(username="mum", uuid="u-mum", is_active=True),
    )
    rejected = ceremony(remote_client, key, token, nonce)
    assert rejected.status_code == 401 and rejected.json()["error"] == "other_person"


def test_remote_profile_cannot_pair_or_use_guardian_codes(remote_client, db, manager):
    key = Key()
    asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    assert (
        ceremony(remote_client, key, token, nonce, purpose="paired").status_code == 400
    )
    denied, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/unlock",
        json={"enrol_code": CODE},
    )
    assert denied.status_code == 400
    verified = ceremony(remote_client, key, token, nonce)
    granted, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/approve",
        json={
            "approval": verified.json()["confirm"]["approval"],
            "new_profile_code": CODE,
            "repeat_profile_code": CODE,
        },
    )
    code = parse_qs(urlsplit(granted.json()["redirect"]).query)["code"][0]
    with pytest.raises(store.PairingRefused, match="invalid_remote_profile_request"):
        asyncio.run(
            store.redeem_pair_code(
                code=code, code_verifier=VERIFIER, app_public_key_jwk=key.jwk, ip=None
            )
        )
    assert remote_client.post("/browser/pair/redeem").status_code == 404


def test_profile_requires_live_app_and_enabled_transport(remote_client, db):
    assert (
        remote_client.post(
            PREFIX + "/native/challenge", json={"username": "kid"}
        ).status_code
        == 401
    )
    key = Key()
    session = asyncio.run(_paired(key))
    token, nonce = _remote_token(remote_client, key)
    db.kv["browser:remote:settings"]["requested_enabled"] = False
    result, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/native/challenge",
        json={"username": "kid"},
    )
    assert result.status_code == 403
    db.kv["browser:remote:settings"]["requested_enabled"] = True
    asyncio.run(store.revoke_session(session["session_id"]))
    result, _ = _call(
        remote_client,
        key,
        token,
        nonce,
        "POST",
        PREFIX + "/native/challenge",
        json={"username": "kid"},
    )
    assert result.status_code == 401


@pytest.mark.asyncio
async def test_locked_windows_profile_through_real_relay_tls_and_native_client(
    db, manager
):
    import hashlib
    import importlib.util
    import json
    import os
    import socket
    import sys
    from pathlib import Path

    import aiohttp
    import uvicorn
    from aiohttp.test_utils import TestServer
    from cryptography.hazmat.primitives import serialization

    from api.browser import remote_connector

    browser = Path(
        os.environ.get("GADNET_BROWSER_CHECKOUT")
        or Path(__file__).resolve().parents[3].parent / "gadnet-browser"
    )
    if not browser.is_dir():
        pytest.skip("Sibling browser checkout required")
    fixtures = browser / "desktop/test/fixtures"
    relay_dir = Path(__file__).resolve().parents[3] / "services/browser-relay"
    if not relay_dir.is_dir():
        pytest.skip("needs services/, absent from the published tree")
    spec = importlib.util.spec_from_file_location(
        "profile_test_relay", relay_dir / "server.py"
    )
    relay_module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = relay_module
    had_events = "events" in sys.modules
    sys.path.insert(0, str(relay_dir))
    try:
        spec.loader.exec_module(relay_module)
    finally:
        sys.path.remove(str(relay_dir))
        if not had_events:
            sys.modules.pop("events", None)
    key = Key()
    await _paired(key)
    manager.generate_authentication_options.return_value = {
        "rpId": "localhost",
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": [],
        "userVerification": "required",
    }
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(64)
    sock.setblocking(False)
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            remote_connector.remote_app(),
            lifespan="off",
            access_log=False,
            log_level="critical",
            proxy_headers=False,
            ssl_certfile=str(fixtures / "server.pem"),
            ssl_keyfile=str(fixtures / "server.key"),
            ws_per_message_deflate=False,
        )
    )
    server_task = asyncio.create_task(server.serve(sockets=[sock]))
    channel, client_secret, connector_secret = (
        "household_profile_testing",
        "c" * 48,
        "s" * 48,
    )
    channels = {
        channel: {
            "client": hashlib.sha256(client_secret.encode()).hexdigest(),
            "connector": hashlib.sha256(connector_secret.encode()).hexdigest(),
        }
    }
    active = set()
    try:
        async with asyncio.timeout(30):
            while not server.started:
                if server_task.done():
                    await server_task
                await asyncio.sleep(0.01)
            async with TestServer(
                relay_module.create_app(channels)
            ) as relay, aiohttp.ClientSession() as client:
                base = str(relay.make_url("/v1")).rstrip("/")
                control = await client.ws_connect(
                    base + "/connector/" + channel,
                    headers={"Authorization": "Bearer " + connector_secret},
                )

                async def connect():
                    async for message in control:
                        task = asyncio.create_task(
                            remote_connector.bridge(
                                client,
                                base,
                                {
                                    "channel": channel,
                                    "connector_secret": connector_secret,
                                },
                                json.loads(message.data)["connection"],
                                port,
                            )
                        )
                        active.add(task)
                        task.add_done_callback(active.discard)

                connector = asyncio.create_task(connect())
                env = os.environ.copy()
                env["GADNET_PROFILE_TEST_KEY"] = key.private.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ).decode()
                process = await asyncio.create_subprocess_exec(
                    "node",
                    str(browser / "desktop/test/remote-profile-e2e.cjs"),
                    base.replace("http:", "ws:"),
                    str(fixtures),
                    channel,
                    client_secret,
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout, stderr = await process.communicate()
                    assert process.returncode == 0, stderr.decode() + stdout.decode()
                    assert b"locked profile reopened" in stdout
                    assert len(db.sets["browser:sessions_by_user:kid"]) == 1
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                    connector.cancel()
                    for task in list(active):
                        task.cancel()
                    await asyncio.gather(connector, *active, return_exceptions=True)
    finally:
        server.should_exit = True
        await server_task
