from __future__ import annotations

import base64
import datetime as dt
import json
from types import SimpleNamespace

import pytest
from _cov_certificates_helpers import make_ca, make_leaf, pem
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from api.certificates import acme_client as acme
from api.core.exceptions import SecurityError

DIRECTORY = {
    "newNonce": "https://acme.test/nonce",
    "newAccount": "https://acme.test/acct",
    "newOrder": "https://acme.test/order",
}


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class _Resp:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    async def read(self):
        return self._body

    async def json(self):
        return json.loads(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class FakeACME:

    def __init__(self):
        self.routes: dict[tuple[str, str], list[_Resp]] = {}
        self.posts: list[dict] = []
        self.nonce_counter = 0

    def add(self, method, url, status, headers=None, body=b""):
        self.routes.setdefault((method, url), []).append(_Resp(status, headers, body))

    def _take(self, method, url):
        queue = self.routes.get((method, url))
        if not queue:
            raise AssertionError(f"unexpected {method} {url}")
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def __call__(self, connector=None, connector_owner=True, timeout=None):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def get(self, url):
        return self._take("GET", url)

    def head(self, url):
        self.nonce_counter += 1
        resp = self._take("HEAD", url)
        return resp

    def post(self, url, json=None, headers=None):
        self.posts.append({"url": url, "jws": json, "headers": headers})
        return self._take("POST", url)


@pytest.fixture
def server(monkeypatch, tmp_path):
    fake = FakeACME()
    fake.add("GET", acme.ACMEClient.LETSENCRYPT_STAGING, 200, body=DIRECTORY)
    fake.add("HEAD", DIRECTORY["newNonce"], 200, {"Replay-Nonce": "n-head"})
    monkeypatch.setattr(acme.aiohttp, "ClientSession", fake)
    monkeypatch.setattr(
        acme, "make_hardened_aiohttp_connector", lambda: SimpleNamespace(closed=False)
    )
    monkeypatch.setattr(
        acme,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(CERT_DIR=str(tmp_path / "c"))),
    )
    sleeps: list[float] = []

    async def fake_sleep(delay, *a, **k):
        sleeps.append(delay)

    monkeypatch.setattr(acme.asyncio, "sleep", fake_sleep)
    fake.sleeps = sleeps
    return fake


@pytest.fixture
def client(server, tmp_path):
    c = acme.ACMEClient(staging=True)
    c.challenge_dir = tmp_path / "challenge"
    return c


def _write_key(client, key):
    client.account_key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _decode_jws(jws):
    protected = json.loads(_b64d(jws["protected"]))
    payload = json.loads(_b64d(jws["payload"])) if jws["payload"] else None
    return protected, payload


async def test_initialize_loads_directory_and_account(client, server):
    assert await client.initialize() is True
    assert client.nonce_url == DIRECTORY["newNonce"]
    assert client.account is None
    client.account_key_path.write_text("k")
    client.account_info_path.write_text(
        json.dumps(
            {
                "account_url": "https://acme.test/acct/1",
                "contact_email": "a@b.c",
                "terms_agreed": True,
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        )
    )
    assert await client.initialize() is True
    assert client.account.account_url == "https://acme.test/acct/1"
    client.account_info_path.write_text("{bad")
    assert await client._load_account() is False
    client.account_info_path.unlink()
    assert await client._load_account() is False


async def test_initialize_fails_on_directory_error(server, tmp_path):
    server.routes[("GET", acme.ACMEClient.LETSENCRYPT_PRODUCTION)] = [_Resp(500)]
    c = acme.ACMEClient(staging=False)
    assert c.acme_url == acme.ACMEClient.LETSENCRYPT_PRODUCTION
    assert await c.initialize() is False


async def test_nonce_cache_and_missing_nonce(client, server):
    client.nonce_url = DIRECTORY["newNonce"]
    client.nonces = ["cached"]
    assert await client._get_nonce() == "cached"
    assert await client._get_nonce() == "n-head"
    server.routes[("HEAD", DIRECTORY["newNonce"])] = [_Resp(200, {})]
    with pytest.raises(SecurityError):
        await client._get_nonce()


async def test_close_and_connector_reuse(client):
    conn = client._get_shared_connector()
    assert client._get_shared_connector() is conn
    closed = {}

    class Conn:
        closed = False

        async def close(self):
            closed["yes"] = True

    client._shared_connector = Conn()
    await client.close()
    assert closed == {"yes": True} and client._shared_connector is None
    await client.close()


def test_retry_after_delay():
    f = acme.ACMEClient._retry_after_delay
    assert f({}, 2.0) == 2.0
    assert f({"Retry-After": "bad"}, 2.0) == 2.0
    assert f({"Retry-After": "1"}, 2.0) == 2.0
    assert f({"Retry-After": "30"}, 2.0) == 30.0
    assert f({"Retry-After": "999"}, 2.0) == 999.0


def test_account_jwk_shapes(client):
    ec_key = ec.generate_private_key(ec.SECP256R1())
    jwk = client._account_jwk(ec_key)
    assert list(jwk) == ["crv", "kty", "x", "y"] and jwk["kty"] == "EC"
    assert len(_b64d(jwk["x"])) == 32
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rjwk = client._account_jwk(rsa_key)
    assert rjwk["kty"] == "RSA" and _b64d(rjwk["e"]) == b"\x01\x00\x01"
    with pytest.raises(SecurityError):
        client._account_jwk(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(SecurityError):
        client._account_jwk(ed25519.Ed25519PrivateKey.generate())


async def test_jws_sign_es256_and_rs256(client, server):
    client.nonce_url = DIRECTORY["newNonce"]
    key = ec.generate_private_key(ec.SECP256R1())
    _write_key(client, key)
    jws = await client._jws_sign({"a": 1}, "https://acme.test/x")
    protected, payload = _decode_jws(jws)
    assert protected["alg"] == "ES256" and protected["jwk"]["crv"] == "P-256"
    assert payload == {"a": 1}
    sig = _b64d(jws["signature"])
    der = encode_dss_signature(
        int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    )
    key.public_key().verify(
        der,
        f"{jws['protected']}.{jws['payload']}".encode(),
        ec.ECDSA(hashes.SHA256()),
    )

    rkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write_key(client, rkey)
    jws = await client._jws_sign(None, "https://acme.test/y", kid="kid-1")
    protected, payload = _decode_jws(jws)
    assert protected["alg"] == "RS256" and protected["kid"] == "kid-1"
    assert jws["payload"] == "" and payload is None

    _write_key(client, ed25519.Ed25519PrivateKey.generate())
    with pytest.raises(SecurityError):
        await client._jws_sign({}, "u")


@pytest.fixture
async def ready_client(client):
    await client.initialize()
    _write_key(client, ec.generate_private_key(ec.SECP256R1()))
    return client


async def test_acme_post_retry_after_and_bad_nonce(ready_client, server):
    url = "https://acme.test/thing"
    server.add("POST", url, 503, {"Retry-After": "7", "Replay-Nonce": "n1"})
    server.add("POST", url, 200, {"Replay-Nonce": "n2"}, {"ok": 1})
    status, headers, body = await ready_client._acme_post(url, {"x": 1})
    assert status == 200 and json.loads(body) == {"ok": 1}
    assert server.sleeps == [7.0]
    assert server.posts[-1]["headers"]["Content-Type"] == "application/jose+json"
    assert ready_client.nonces == ["n2"]

    url2 = "https://acme.test/nonce-bad"
    server.add("POST", url2, 400, {}, {"type": "urn:ietf:params:acme:error:badNonce"})
    server.add("POST", url2, 200, {}, {"ok": 2})
    status, _, body = await ready_client._acme_post(url2, None)
    assert status == 200 and json.loads(body) == {"ok": 2}

    url3 = "https://acme.test/other"
    server.add("POST", url3, 429, {"Retry-After": "soon"}, b"not json")
    status, _, _ = await ready_client._acme_post(url3, None)
    assert status == 429


async def test_eab_binding(ready_client, tmp_path, monkeypatch):
    values = {"ACME_EAB_KID": "", "ACME_EAB_HMAC_KEY_PATH": ""}
    monkeypatch.setattr(acme, "_get_system_value", lambda k, d="": values.get(k, d))
    assert await ready_client._build_external_account_binding({}, "u") is None
    values["ACME_EAB_KID"] = "kid-9"
    values["ACME_EAB_HMAC_KEY_PATH"] = str(tmp_path / "missing")
    with pytest.raises(SecurityError, match="does not exist"):
        await ready_client._build_external_account_binding({}, "u")
    keyfile = tmp_path / "eab.key"
    keyfile.write_bytes(b"!!!notbase64")
    values["ACME_EAB_HMAC_KEY_PATH"] = str(keyfile)
    with pytest.raises(SecurityError, match="base64url"):
        await ready_client._build_external_account_binding({}, "u")
    keyfile.write_bytes(base64.urlsafe_b64encode(b"secret-key").rstrip(b"="))
    eab = await ready_client._build_external_account_binding({"k": "v"}, "u")
    protected = json.loads(_b64d(eab["protected"]))
    assert protected == {"alg": "HS256", "kid": "kid-9", "url": "u"}
    import hashlib
    import hmac as _hmac

    expected = _hmac.new(
        b"secret-key",
        f"{eab['protected']}.{eab['payload']}".encode(),
        hashlib.sha256,
    ).digest()
    assert _b64d(eab["signature"]) == expected
    keyfile.unlink()
    keyfile.mkdir()
    with pytest.raises(SecurityError, match="Failed to read"):
        await ready_client._build_external_account_binding({}, "u")


async def test_register_account_generates_es256_key(client, server, monkeypatch):
    await client.initialize()
    monkeypatch.setattr(acme, "_get_system_value", lambda k, d="": "")
    server.add(
        "POST", DIRECTORY["newAccount"], 201, {"Location": "https://acme.test/acct/7"}
    )
    assert await client.register_account("ops@example.org") is True
    key = serialization.load_pem_private_key(client.account_key_path.read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    info = json.loads(client.account_info_path.read_text())
    assert info["account_url"] == "https://acme.test/acct/7" and info["staging"]
    protected, payload = _decode_jws(server.posts[-1]["jws"])
    assert payload["contact"] == ["mailto:ops@example.org"]
    assert "jwk" in protected


async def test_register_account_failures(ready_client, server, monkeypatch):
    monkeypatch.setattr(acme, "_get_system_value", lambda k, d="": "")
    server.add("POST", DIRECTORY["newAccount"], 403, {}, b"denied")
    assert await ready_client.register_account("a@b.c") is False
    server.routes[("POST", DIRECTORY["newAccount"])] = [_Resp(201, {})]
    assert await ready_client.register_account("a@b.c") is False


async def test_register_attaches_eab(ready_client, server, monkeypatch, tmp_path):
    keyfile = tmp_path / "eab"
    keyfile.write_bytes(base64.urlsafe_b64encode(b"k").rstrip(b"="))
    values = {"ACME_EAB_KID": "kid", "ACME_EAB_HMAC_KEY_PATH": str(keyfile)}
    monkeypatch.setattr(acme, "_get_system_value", lambda k, d="": values.get(k, d))
    server.add("POST", DIRECTORY["newAccount"], 200, {"Location": "https://a/1"})
    assert await ready_client.register_account("a@b.c") is True
    _, payload = _decode_jws(server.posts[-1]["jws"])
    assert "externalAccountBinding" in payload


def _account(client):
    client.account = acme.ACMEAccount(
        account_url="https://acme.test/acct/1",
        account_key_path=client.account_key_path,
        contact_email="a@b.c",
        terms_agreed=True,
        created_at=dt.datetime.now(dt.UTC),
    )


def _script_full_order(server, cert_pem: str, *, with_cert_url=True):
    server.add(
        "POST",
        DIRECTORY["newOrder"],
        201,
        {"Location": "https://acme.test/order/1"},
        {
            "status": "pending",
            "authorizations": ["https://acme.test/authz/1"],
            "finalize": "https://acme.test/finalize/1",
            "expires": "2026-12-01T00:00:00Z",
        },
    )
    server.add(
        "POST",
        "https://acme.test/authz/1",
        200,
        {},
        {
            "identifier": {"value": "router.example.org"},
            "challenges": [
                {"type": "dns-01", "url": "x", "token": "t0"},
                {"type": "http-01", "url": "https://acme.test/chall/1", "token": "tok"},
            ],
        },
    )
    server.add("POST", "https://acme.test/chall/1", 200, {"Retry-After": "3"}, {})
    server.add("POST", "https://acme.test/chall/1", 200, {}, {"status": "pending"})
    server.add("POST", "https://acme.test/chall/1", 200, {}, {"status": "valid"})
    server.add(
        "POST",
        "https://acme.test/order/1",
        200,
        {},
        {
            "status": "ready",
            "authorizations": [],
            "finalize": "https://acme.test/finalize/1",
            "certificate": "https://acme.test/cert/1",
        },
    )
    server.add(
        "POST",
        "https://acme.test/finalize/1",
        200,
        {},
        {"certificate": "https://acme.test/cert/1"} if with_cert_url else {},
    )
    server.add("POST", "https://acme.test/cert/1", 200, {}, cert_pem.encode())


async def test_request_certificate_full_flow(ready_client, server):
    _account(ready_client)
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key, san=["router.example.org"], client=False)
    _script_full_order(server, pem(leaf).decode())
    path = await ready_client.request_certificate(["router.example.org"])
    assert path is not None
    assert open(path).read() == pem(leaf).decode()
    key_file = path.replace(".crt", ".key")
    assert serialization.load_pem_private_key(open(key_file, "rb").read(), None)
    assert not (ready_client.challenge_dir / "tok").exists()
    assert 3.0 in server.sleeps
    _, payload = _decode_jws(
        [p for p in server.posts if p["url"].endswith("finalize/1")][0]["jws"]
    )
    assert "csr" in payload


async def test_request_certificate_polls_for_cert_url(ready_client, server):
    _account(ready_client)
    _script_full_order(server, "PEM", with_cert_url=False)
    assert await ready_client.request_certificate(["router.example.org"]) is not None


async def test_request_certificate_guards(client, ready_client, server):
    assert await client.request_certificate(["a"]) is None
    _account(ready_client)
    server.add("POST", DIRECTORY["newOrder"], 400, {}, b"rejected")
    assert await ready_client.request_certificate(["a"]) is None


async def test_authorization_failures(ready_client, server):
    _account(ready_client)
    auth = "https://acme.test/authz/x"
    server.add("POST", auth, 500)
    assert (
        await ready_client._complete_authorization(auth, acme.ACMEChallengeType.HTTP_01)
        is False
    )
    server.routes[("POST", auth)] = [
        _Resp(200, {}, {"identifier": {"value": "d"}, "challenges": []})
    ]
    assert (
        await ready_client._complete_authorization(auth, acme.ACMEChallengeType.HTTP_01)
        is False
    )


async def test_http01_outcomes(ready_client, server):
    _account(ready_client)
    chall = {"token": "t1", "url": "https://acme.test/c/1"}
    server.add("POST", chall["url"], 400)
    assert await ready_client._complete_http01_challenge("d", chall) is False
    server.routes[("POST", chall["url"])] = [
        _Resp(200, {}, {}),
        _Resp(200, {}, {"status": "invalid", "error": "dns"}),
    ]
    assert await ready_client._complete_http01_challenge("d", chall) is False
    server.routes[("POST", chall["url"])] = [
        _Resp(200, {}, {}),
        _Resp(200, {}, {"status": "pending"}),
    ]
    assert await ready_client._complete_http01_challenge("d", chall) is False
    key_auth = (ready_client.challenge_dir / "t1").read_text()
    assert key_auth.startswith("t1.")


async def test_wait_for_order(ready_client, server, monkeypatch):
    _account(ready_client)
    url = "https://acme.test/order/9"
    server.add("POST", url, 200, {}, {"status": "invalid"})
    assert await ready_client._wait_for_order_ready(url) is None
    server.routes[("POST", url)] = [_Resp(500)]
    assert await ready_client._wait_for_order_ready(url) is None
    server.routes[("POST", url)] = [
        _Resp(200, {}, {"status": "processing", "authorizations": [], "finalize": "f"})
    ]
    assert await ready_client._wait_for_order_ready(url, timeout=0) is None


async def test_finalize_failures(ready_client, server):
    _account(ready_client)
    order = acme.ACMEOrder(
        order_url="https://acme.test/order/2",
        status=acme.ACMEOrderStatus.READY,
        domains=["a"],
        authorizations=[],
        finalize_url="https://acme.test/fin/2",
    )
    server.add("POST", order.finalize_url, 500)
    assert await ready_client._finalize_order(order, ["a.example"]) is None
    server.routes[("POST", order.finalize_url)] = [
        _Resp(200, {}, {"certificate": "https://acme.test/cert/2"})
    ]
    server.add("POST", "https://acme.test/cert/2", 404)
    assert await ready_client._finalize_order(order, ["a.example"]) is None


async def test_check_renewal_needed(client, tmp_path):
    ca_cert, ca_key = make_ca()
    soon, _ = make_leaf(ca_cert, ca_key, days=5)
    later, _ = make_leaf(ca_cert, ca_key, days=90)
    p1, p2 = tmp_path / "soon.pem", tmp_path / "later.pem"
    p1.write_bytes(pem(soon))
    p2.write_bytes(pem(later))
    assert await client.check_renewal_needed(str(p1)) is True
    assert await client.check_renewal_needed(str(p2)) is False
    assert await client.check_renewal_needed(str(tmp_path / "none")) is False
