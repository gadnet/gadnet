from __future__ import annotations

import asyncio
import datetime as dt
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_certificates_helpers import make_ca, make_ec_key, make_leaf, now
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from api.certificates import revocation as rv


@pytest.fixture
def chain():
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key)
    return ca_cert, ca_key, leaf


def _crl(
    ca_cert,
    ca_key,
    serials=(),
    next_days=1,
    aki_key=None,
    issuer=None,
    *,
    this_update=None,
    extension=None,
):
    b = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer or ca_cert.subject)
        .last_update(this_update or now() - dt.timedelta(days=max(1, 1 - next_days)))
        .next_update(now() + dt.timedelta(days=next_days))
    )
    if aki_key is not False:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (aki_key or ca_key).public_key()
            ),
            False,
        )
    if extension is not None:
        b = b.add_extension(extension, critical=True)
    for s in serials:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(s)
            .revocation_date(now() - dt.timedelta(hours=1))
            .build()
        )
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _ocsp(
    leaf,
    ca_cert,
    ca_key,
    status=ocsp.OCSPCertStatus.GOOD,
    nonce=None,
    responder=None,
    responder_key=None,
    *,
    this_update=None,
    next_update=None,
    cert_id_issuer=None,
):
    b = ocsp.OCSPResponseBuilder().add_response(
        cert=leaf,
        issuer=cert_id_issuer or ca_cert,
        algorithm=hashes.SHA256(),
        cert_status=status,
        this_update=this_update or now() - dt.timedelta(minutes=1),
        next_update=next_update or now() + dt.timedelta(hours=1),
        revocation_time=(now() if status == ocsp.OCSPCertStatus.REVOKED else None),
        revocation_reason=None,
    )
    signer_cert, signer_key = ca_cert, ca_key
    if responder is not None:
        b = b.certificates([responder])
        signer_cert, signer_key = responder, responder_key
    b = b.responder_id(ocsp.OCSPResponderEncoding.HASH, signer_cert)
    if nonce is not None:
        b = b.add_extension(x509.OCSPNonce(nonce), False)
    return b.sign(signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


async def test_local_list_rejects(tmp_path, chain):
    _, _, leaf = chain
    rl = tmp_path / "revoked.txt"
    rl.write_text(f"1\n{leaf.serial_number}\n")
    checker = rv.RevocationChecker(revocation_list_file=str(rl))
    assert await checker.check_certificate_revocation(leaf) is False
    assert await checker.check_local_revocation_list("2") is False
    assert (
        await rv.RevocationChecker(
            revocation_list_file=str(tmp_path / "none")
        ).check_local_revocation_list("1")
        is False
    )
    assert await rv.RevocationChecker().check_local_revocation_list("1") is False
    rl.unlink()
    rl.mkdir()
    assert await checker.check_local_revocation_list("1") is False


async def test_no_source_fail_secure_and_opt_in(chain):
    _, _, leaf = chain
    lookup = AsyncMock(side_effect=RuntimeError("redis"))
    checker = rv.RevocationChecker(issuer_status_lookup=lookup)
    assert await checker.check_issuer_status("1") is None
    assert await checker.check_certificate_revocation(leaf) is False
    opt_in = rv.RevocationChecker(allow_no_revocation_source=True)
    assert await opt_in.check_certificate_revocation(leaf) is True


async def test_crl_and_ocsp_outcomes(chain, monkeypatch):
    _, _, leaf = chain
    checker = rv.RevocationChecker(crl_url="http://c", ocsp_url="http://o")
    monkeypatch.setattr(checker, "check_crl_revocation", AsyncMock(return_value=True))
    monkeypatch.setattr(checker, "check_ocsp_revocation", AsyncMock(return_value=True))
    assert await checker.check_certificate_revocation(leaf) is True
    checker.check_ocsp_revocation = AsyncMock(return_value=False)
    assert await checker.check_certificate_revocation(leaf) is False
    checker.check_crl_revocation = AsyncMock(return_value=False)
    assert await checker.check_certificate_revocation(leaf) is False


async def test_check_errors_respect_failure_policy(chain):
    _, _, leaf = chain
    strict = rv.RevocationChecker(crl_url="http://c")
    strict.check_crl_revocation = AsyncMock(side_effect=RuntimeError("x"))
    assert await strict.check_certificate_revocation(leaf) is False
    strict_ocsp = rv.RevocationChecker(ocsp_url="http://o")
    strict_ocsp.check_ocsp_revocation = AsyncMock(side_effect=RuntimeError("x"))
    assert await strict_ocsp.check_certificate_revocation(leaf) is False

    lenient = rv.RevocationChecker(
        crl_url="http://c", ocsp_url="http://o", allow_revocation_check_failure=True
    )
    lenient.check_crl_revocation = AsyncMock(side_effect=RuntimeError("x"))
    lenient.check_ocsp_revocation = AsyncMock(side_effect=RuntimeError("y"))
    assert await lenient.check_certificate_revocation(leaf) is False


async def test_top_level_error_is_fail_secure(chain, monkeypatch):
    _, _, leaf = chain
    checker = rv.RevocationChecker()
    monkeypatch.setattr(
        checker, "check_local_revocation_list", AsyncMock(side_effect=OSError("io"))
    )
    assert await checker.check_certificate_revocation(leaf) is False


def test_validate_crl_content(chain):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker(ca_cert_loader=lambda: ca_cert)
    assert checker.validate_crl_content(_crl(ca_cert, ca_key), leaf) is True
    assert (
        checker.validate_crl_content(_crl(ca_cert, ca_key, [leaf.serial_number]), leaf)
        is False
    )
    assert checker.validate_crl_content(_crl(ca_cert, ca_key, next_days=-1), leaf) is (
        False
    )
    assert checker.validate_crl_content(b"garbage", leaf) is False
    assert checker.validate_crl_content(_crl(ca_cert, ca_key, aki_key=False), leaf)


def test_validate_crl_rejects_wrong_signer_and_issuer(chain):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker(ca_cert_loader=lambda: ca_cert)
    other_key = make_ec_key()
    assert (
        checker.validate_crl_content(_crl(ca_cert, ca_key, aki_key=other_key), leaf)
        is False
    )
    assert (
        checker.validate_crl_content(_crl(ca_cert, other_key, aki_key=False), leaf)
        is False
    )
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other")])
    assert (
        checker.validate_crl_content(_crl(ca_cert, ca_key, issuer=other_name), leaf)
        is False
    )
    assert rv.RevocationChecker().validate_crl_content(_crl(ca_cert, ca_key), leaf) is (
        False
    )
    assert (
        rv.RevocationChecker(ca_cert_loader=lambda: None).validate_crl_content(
            _crl(ca_cert, ca_key), leaf
        )
        is False
    )


def test_crl_aki_needs_ca_ski():
    key = make_ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NoSKI")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    crl = x509.load_der_x509_crl(_crl(ca, key))
    assert rv.RevocationChecker._validate_crl_aki_against_issuer(crl, ca) is False
    assert rv.RevocationChecker._validate_crl_aki_against_issuer(None, ca) is False


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self._body = body
        self.content = self

    async def readexactly(self, count):
        if len(self._body) < count:
            raise asyncio.IncompleteReadError(self._body, count)
        return self._body[:count]

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _Session:
    last_post: dict = {}

    def __init__(self, status, body):
        self.status, self.body = status, body

    def __call__(self, connector=None):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def get(self, url, timeout=None, *, allow_redirects):
        assert allow_redirects is False
        return _Resp(self.status, self.body)

    def post(self, url, data=None, headers=None, timeout=None, *, allow_redirects):
        assert allow_redirects is False
        _Session.last_post = {"url": url, "data": data, "headers": headers}
        return _Resp(self.status, self.body(data) if callable(self.body) else self.body)


@pytest.fixture
def net(monkeypatch):
    monkeypatch.setattr(rv, "validate_and_pin", lambda url: object())
    monkeypatch.setattr(rv, "make_pinned_aiohttp_connector", lambda p: None)

    def install(status, body):
        monkeypatch.setattr(rv.aiohttp, "ClientSession", _Session(status, body))

    return install


async def test_check_crl_revocation_network(chain, net, monkeypatch):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker(crl_url="http://crl", ca_cert_loader=lambda: ca_cert)
    net(200, _crl(ca_cert, ca_key))
    assert await checker.check_crl_revocation(leaf) is True
    net(200, _crl(ca_cert, ca_key, [leaf.serial_number]))
    assert await checker.check_crl_revocation(leaf) is False
    net(503, b"")
    assert await checker.check_crl_revocation(leaf) is False
    monkeypatch.setattr(rv, "validate_and_pin", lambda url: None)
    assert await checker.check_crl_revocation(leaf) is False
    monkeypatch.setattr(
        rv, "validate_and_pin", MagicMock(side_effect=RuntimeError("dns"))
    )
    assert await checker.check_crl_revocation(leaf) is False


async def test_check_ocsp_revocation_network(chain, net, monkeypatch):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker(
        ocsp_url="http://ocsp", ca_cert_loader=lambda: ca_cert
    )

    def respond(request_der):
        req = ocsp.load_der_ocsp_request(request_der)
        nonce = req.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
        assert len(nonce) == 32
        return _ocsp(leaf, ca_cert, ca_key, nonce=nonce)

    net(200, respond)
    assert await checker.check_ocsp_revocation(leaf) is True
    assert _Session.last_post["headers"]["Content-Type"] == "application/ocsp-request"
    net(200, _ocsp(leaf, ca_cert, ca_key, nonce=b"0" * 16))
    assert await checker.check_ocsp_revocation(leaf) is False
    net(200, _ocsp(leaf, ca_cert, ca_key))
    assert await checker.check_ocsp_revocation(leaf) is False
    net(500, b"")
    assert await checker.check_ocsp_revocation(leaf) is False
    no_ca = rv.RevocationChecker(ocsp_url="http://ocsp")
    assert await no_ca.check_ocsp_revocation(leaf) is False
    monkeypatch.setattr(rv, "validate_and_pin", lambda url: None)
    assert await checker.check_ocsp_revocation(leaf) is False


def test_validate_ocsp_statuses(chain):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker(ca_cert_loader=lambda: ca_cert)
    assert checker.validate_ocsp_response(_ocsp(leaf, ca_cert, ca_key), leaf) is True
    revoked = _ocsp(leaf, ca_cert, ca_key, status=ocsp.OCSPCertStatus.REVOKED)
    assert checker.validate_ocsp_response(revoked, leaf) is False
    unknown = _ocsp(leaf, ca_cert, ca_key, status=ocsp.OCSPCertStatus.UNKNOWN)
    assert checker.validate_ocsp_response(unknown, leaf) is False
    other_leaf, _ = make_leaf(ca_cert, ca_key)
    assert (
        checker.validate_ocsp_response(_ocsp(leaf, ca_cert, ca_key), other_leaf)
        is False
    )
    unauthorized = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.UNAUTHORIZED
    ).public_bytes(serialization.Encoding.DER)
    assert checker.validate_ocsp_response(unauthorized, leaf) is False
    assert checker.validate_ocsp_response(b"junk", leaf) is False
    assert (
        rv.RevocationChecker().validate_ocsp_response(
            _ocsp(leaf, ca_cert, ca_key), leaf
        )
        is False
    )


def test_validate_ocsp_nonce_and_forged_signature(chain):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker()
    data = _ocsp(leaf, ca_cert, ca_key, nonce=b"a" * 16)
    assert (
        checker.validate_ocsp_response(
            data, leaf, ca_cert=ca_cert, expected_nonce=b"a" * 16
        )
        is True
    )
    assert (
        checker.validate_ocsp_response(
            data, leaf, ca_cert=ca_cert, expected_nonce=b"b" * 16
        )
        is False
    )
    fake_ca, fake_key = make_ca(cn="Test Root CA")
    forged = _ocsp(leaf, fake_ca, fake_key)
    assert checker.validate_ocsp_response(forged, leaf, ca_cert=ca_cert) is False


def _responder(ca_cert, ca_key, eku=True, signer_key=None, *, expired=False):
    key = make_ec_key()
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCSP")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - dt.timedelta(days=2))
        .not_valid_after(now() + dt.timedelta(days=-1 if expired else 1))
    )
    if eku:
        b = b.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), False
        )
    return b.sign(signer_key or ca_key, hashes.SHA256()), key


def test_delegated_responder_signature(chain):
    ca_cert, ca_key, leaf = chain
    checker = rv.RevocationChecker()
    resp_cert, resp_key = _responder(ca_cert, ca_key)
    good = _ocsp(leaf, ca_cert, ca_key, responder=resp_cert, responder_key=resp_key)
    assert checker.validate_ocsp_response(good, leaf, ca_cert=ca_cert) is True

    no_eku_cert, no_eku_key = _responder(ca_cert, ca_key, eku=False)
    bad = _ocsp(leaf, ca_cert, ca_key, responder=no_eku_cert, responder_key=no_eku_key)
    assert checker.validate_ocsp_response(bad, leaf, ca_cert=ca_cert) is False

    rogue_cert, rogue_key = _responder(ca_cert, ca_key, signer_key=make_ec_key())
    rogue = _ocsp(leaf, ca_cert, ca_key, responder=rogue_cert, responder_key=rogue_key)
    assert checker.validate_ocsp_response(rogue, leaf, ca_cert=ca_cert) is False

    wrong_eku_key = make_ec_key()
    wrong_eku = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "W")]))
        .issuer_name(ca_cert.subject)
        .public_key(wrong_eku_key.public_key())
        .serial_number(5)
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=1))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca_key, hashes.SHA256())
    )
    data = _ocsp(
        leaf, ca_cert, ca_key, responder=wrong_eku, responder_key=wrong_eku_key
    )
    assert checker.validate_ocsp_response(data, leaf, ca_cert=ca_cert) is False


def test_rsa_ca_and_unsupported_keys():
    rkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_cert, ca_key = make_ca(key=rkey)
    leaf, _ = make_leaf(ca_cert, ca_key)
    checker = rv.RevocationChecker()
    assert (
        checker.validate_ocsp_response(
            _ocsp(leaf, ca_cert, ca_key), leaf, ca_cert=ca_cert
        )
        is True
    )
    resp_cert, resp_key = _responder(ca_cert, ca_key)
    delegated = _ocsp(
        leaf, ca_cert, ca_key, responder=resp_cert, responder_key=resp_key
    )
    assert checker.validate_ocsp_response(delegated, leaf, ca_cert=ca_cert) is True

    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ED")])
    ed_ca = (
        x509.CertificateBuilder()
        .subject_name(ed_name)
        .issuer_name(ed_name)
        .public_key(ed_key.public_key())
        .serial_number(9)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(ed_key, None)
    )
    ec_ca, ec_key = make_ca()
    ec_leaf, _ = make_leaf(ec_ca, ec_key)
    resp = ocsp.load_der_ocsp_response(_ocsp(ec_leaf, ec_ca, ec_key))
    assert rv.RevocationChecker._verify_ocsp_response_signature(resp, ed_ca) is False


def test_future_or_out_of_scope_crl_is_rejected(chain):
    issuer, key, leaf = chain
    checker = rv.RevocationChecker()
    root, _ = make_ca(cn="Other trust anchor")
    valid = _crl(issuer, key)
    assert checker.validate_crl_content(valid, leaf, issuer=issuer)
    assert not checker.validate_crl_content(valid, leaf, issuer=root)
    scoped = x509.IssuingDistributionPoint(
        full_name=[x509.UniformResourceIdentifier("https://example.test/other.crl")],
        relative_name=None,
        only_contains_user_certs=False,
        only_contains_ca_certs=False,
        only_some_reasons=None,
        indirect_crl=False,
        only_contains_attribute_certs=False,
    )
    for der in (
        _crl(issuer, key, this_update=now() + dt.timedelta(hours=1)),
        _crl(issuer, key, extension=scoped),
        _crl(issuer, key, extension=x509.DeltaCRLIndicator(1)),
    ):
        assert not checker.validate_crl_content(der, leaf, issuer=issuer)


def test_ocsp_rejects_mismatched_issuer_stale_status_and_expired_delegate(chain):
    issuer, key, leaf = chain
    other_issuer, _ = make_ca(cn="Other issuer")
    delegate, delegate_key = _responder(issuer, key, expired=True)
    checker = rv.RevocationChecker()
    for der in (
        _ocsp(leaf, issuer, key, cert_id_issuer=other_issuer),
        _ocsp(
            leaf,
            issuer,
            key,
            this_update=now() - dt.timedelta(hours=2),
            next_update=now() - dt.timedelta(hours=1),
        ),
        _ocsp(leaf, issuer, key, responder=delegate, responder_key=delegate_key),
    ):
        assert not checker.validate_ocsp_response(der, leaf, ca_cert=issuer)
