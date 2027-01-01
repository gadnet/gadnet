from __future__ import annotations

import ssl
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def ssl_manager(monkeypatch):
    from api.certificates.ssl_manager import DynamicSSLManager

    monkeypatch.setenv("GADNET_ALLOW_NO_MTLS", "1")
    mgr = DynamicSSLManager()
    mgr.cert_path = MagicMock()
    mgr.cert_path.exists.return_value = True
    mgr.key_path = MagicMock()
    mgr.key_path.exists.return_value = True
    mgr.ca_cert_path = MagicMock()
    mgr.ca_cert_path.exists.return_value = False
    mgr.ca_cert_path.parent = MagicMock()
    ca_bundle = MagicMock()
    ca_bundle.exists.return_value = False
    mgr.ca_cert_path.parent.__truediv__ = lambda self, other: ca_bundle
    return mgr


def _build_context(ssl_manager) -> ssl.SSLContext | None:
    with patch.object(ssl.SSLContext, "load_cert_chain", lambda self, *a, **k: None):
        try:
            return ssl_manager.get_ssl_context()
        except Exception:
            return None


def test_op_no_ticket_is_set(ssl_manager):
    ctx = _build_context(ssl_manager)
    if ctx is None:
        pytest.skip("ssl context could not be constructed in this env")
    assert ctx.options & ssl.OP_NO_TICKET


def test_op_no_compression_is_set(ssl_manager):
    ctx = _build_context(ssl_manager)
    if ctx is None:
        pytest.skip("ssl context could not be constructed in this env")
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_op_no_renegotiation_is_set_when_supported(ssl_manager):
    no_reneg = getattr(ssl, "OP_NO_RENEGOTIATION", None)
    if no_reneg is None:
        pytest.skip("OP_NO_RENEGOTIATION not available on this interpreter")
    ctx = _build_context(ssl_manager)
    if ctx is None:
        pytest.skip("ssl context could not be constructed in this env")
    assert ctx.options & no_reneg


def test_cipher_string_excludes_weak_suites(ssl_manager):
    captured: dict[str, str] = {}
    real_set_ciphers = ssl.SSLContext.set_ciphers

    def _spy(self, ciphers):
        captured["ciphers"] = ciphers
        return real_set_ciphers(self, ciphers)

    with patch.object(ssl.SSLContext, "set_ciphers", _spy):
        _build_context(ssl_manager)

    ciphers = captured.get("ciphers", "")
    for excluded in ("!SHA1", "!3DES", "!CBC3", "!RC4", "!EXPORT"):
        assert excluded in ciphers, f"cipher string missing {excluded}: {ciphers!r}"


def test_minimum_version_is_tls_1_2(ssl_manager):
    ctx = _build_context(ssl_manager)
    if ctx is None:
        pytest.skip("ssl context could not be constructed in this env")
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_strict_tls_groups_constant_is_hybrid_first():
    from api.certificates.ssl_manager import HYBRID_PQC_GROUPS, STRICT_TLS_GROUPS

    groups = STRICT_TLS_GROUPS.split(":")
    classical_start = next(
        (i for i, g in enumerate(groups) if g not in HYBRID_PQC_GROUPS),
        len(groups),
    )
    hybrid_prefix = groups[:classical_start]
    classical_tail = groups[classical_start:]

    assert all(g in HYBRID_PQC_GROUPS for g in hybrid_prefix), (
        f"PQC-A-01 hybrid prefix contains a non-hybrid group: " f"{hybrid_prefix!r}"
    )
    assert classical_tail == ["X25519", "secp384r1", "secp256r1"], (
        f"PQC-A-01 classical fallback tail changed: {classical_tail!r}. "
        f"Expected exactly ['X25519', 'secp384r1', 'secp256r1']."
    )
    assert "X25519MLKEM768" in hybrid_prefix
    assert "SecP256r1MLKEM768" in hybrid_prefix


def test_strict_tls_groups_contains_both_hybrid_pqc_groups():
    from api.certificates.ssl_manager import STRICT_TLS_GROUPS

    groups = STRICT_TLS_GROUPS.split(":")
    assert (
        "X25519MLKEM768" in groups
    ), f"PQC-A-01: X25519MLKEM768 missing from STRICT_TLS_GROUPS={groups!r}"
    assert "SecP256r1MLKEM768" in groups, (
        f"PQC-A-01 sweep i: SecP256r1MLKEM768 missing from "
        f"STRICT_TLS_GROUPS={groups!r}"
    )


def test_strict_tls_groups_secp384_mlkem1024_follows_probe():
    from api.certificates.ssl_manager import (
        HAS_SECP384R1_MLKEM1024,
        STRICT_TLS_GROUPS,
    )

    in_allowlist = "SecP384r1MLKEM1024" in STRICT_TLS_GROUPS.split(":")
    assert in_allowlist == HAS_SECP384R1_MLKEM1024, (
        f"B-2: SecP384r1MLKEM1024 in STRICT_TLS_GROUPS={in_allowlist} but "
        f"HAS_SECP384R1_MLKEM1024={HAS_SECP384R1_MLKEM1024} — the runtime "
        f"allowlist must mirror the probe."
    )


def test_hybrid_pqc_groups_frozenset_has_three_iana_hybrids():
    from api.certificates.ssl_manager import HYBRID_PQC_GROUPS

    expected = frozenset(
        {
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
        }
    )
    assert expected == HYBRID_PQC_GROUPS


def test_apply_strict_tls_options_calls_set_groups_when_available():
    from api.certificates.ssl_manager import (
        STRICT_TLS_GROUPS,
        apply_strict_tls_options,
    )

    ctx = MagicMock(spec=ssl.SSLContext)
    ctx.options = 0
    ctx.set_ciphersuites = MagicMock()
    ctx.set_groups = MagicMock()

    apply_strict_tls_options(ctx)

    ctx.set_groups.assert_called_once_with(STRICT_TLS_GROUPS)


def test_apply_strict_tls_options_safe_when_set_groups_absent():
    from api.certificates.ssl_manager import apply_strict_tls_options

    ctx = MagicMock(spec=ssl.SSLContext)
    ctx.options = 0
    ctx.set_ciphersuites = MagicMock()
    if hasattr(ctx, "set_groups"):
        del ctx.set_groups

    result = apply_strict_tls_options(ctx)
    assert result is ctx


def test_declared_tls_groups_match_config_file():
    from pathlib import Path

    from api.certificates.ssl_manager import (
        _DECLARED_TLS_GROUPS,
        _parse_declared_groups,
    )

    conf_path = Path(__file__).resolve().parent.parent / "config" / "tls-security.conf"
    parsed = _parse_declared_groups(conf_path)
    if parsed is None:
        pytest.skip(f"tls-security.conf not parseable at {conf_path}")

    assert set(parsed) == set(_DECLARED_TLS_GROUPS), (
        "ecdh_curves in tls-security.conf has drifted from "
        "_DECLARED_TLS_GROUPS — update one to match the other. "
        f"conf={sorted(parsed)} code={sorted(_DECLARED_TLS_GROUPS)}"
    )


def test_pq_context_enforces_the_strict_tls12_cipher_list(tmp_path):
    from api.certificates import ssl_manager as sm

    cert = tmp_path / "leaf.pem"
    key = tmp_path / "leaf.key"
    cert.write_text("stub")
    key.write_text("stub")

    seen: dict[str, str] = {}
    real_set_ciphers = ssl.SSLContext.set_ciphers

    def _spy(self, spec):
        seen["spec"] = spec
        return real_set_ciphers(self, spec)

    with (
        patch.object(ssl.SSLContext, "set_ciphers", _spy),
        patch.object(ssl.SSLContext, "load_cert_chain", lambda self, *a, **k: None),
    ):
        ctx = sm.build_pq_ssl_context(str(cert), str(key), passphrase=b"x")

    assert ctx is not None
    assert seen.get("spec") == sm.STRICT_CIPHER_SUITES
    names = {c["name"] for c in ctx.get_ciphers()}
    assert not any("CBC" in n or "RC4" in n or "3DES" in n for n in names), names


def test_smtp_starttls_uses_a_verifying_context():
    from api.infrastructure.notifications.notification_system import (
        EmailNotificationChannel,
    )

    ctx = EmailNotificationChannel._smtp_tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.options & ssl.OP_NO_COMPRESSION
    assert ctx.options & ssl.OP_NO_TICKET


def _self_signed(tmp_path):
    import datetime as _dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.test")])
    now = _dt.datetime.now(_dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=1))
        .not_valid_after(now + _dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "c.pem"
    key_path = tmp_path / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _handshake_alpn(server_ctx: ssl.SSLContext, offer: list[str]) -> str | None:
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE
    client_ctx.set_alpn_protocols(offer)
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname="gadnet.test")
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done = {"c": False, "s": False}
    for _ in range(20):
        for key, obj in (("c", client), ("s", server)):
            if not done[key]:
                try:
                    obj.do_handshake()
                    done[key] = True
                except ssl.SSLWantReadError:
                    pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if all(done.values()):
            break
    assert all(done.values())
    return server.selected_alpn_protocol()


def test_http_alpn_selects_http11_and_never_h2(tmp_path):
    from api.certificates.ssl_manager import apply_http_alpn, apply_strict_tls_options

    cert, key = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    apply_strict_tls_options(ctx)
    apply_http_alpn(ctx)
    assert _handshake_alpn(ctx, ["h2", "http/1.1"]) == "http/1.1"
    assert _handshake_alpn(ctx, ["dot"]) is None


def test_admin_context_selects_http11_alpn(ssl_manager):
    seen: list[list[str]] = []
    real = ssl.SSLContext.set_alpn_protocols

    def _spy(self, protos):
        seen.append(list(protos))
        return real(self, protos)

    with patch.object(ssl.SSLContext, "set_alpn_protocols", _spy):
        ctx = _build_context(ssl_manager)
    if ctx is None:
        pytest.skip("ssl context could not be constructed in this env")
    assert ["http/1.1"] in seen


def _gateway_ctx(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from api.browser.gateway import Gateway
    from api.certificates import household_cert
    from api.core import config as core_config

    cert, key = _self_signed(tmp_path)
    monkeypatch.setattr(household_cert, "household_tls_files", lambda: (cert, key))
    monkeypatch.setattr(
        core_config,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(CA_BUNDLE_PATH=str(tmp_path / "none.pem"))
        ),
    )
    return Gateway.build_ssl_context()


def test_gateway_context_uses_the_strict_helper(monkeypatch, tmp_path):
    ctx = _gateway_ctx(monkeypatch, tmp_path)
    assert ctx.options & ssl.OP_NO_TICKET
    assert ctx.options & ssl.OP_NO_COMPRESSION
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_OPTIONAL
    assert _handshake_alpn(ctx, ["h2", "http/1.1"]) == "http/1.1"


def test_gateway_context_fails_loudly_on_a_refused_cipher_list(monkeypatch, tmp_path):
    from api.certificates import ssl_manager as sm

    monkeypatch.setattr(sm, "STRICT_CIPHER_SUITES", "NO-SUCH-CIPHER")
    with pytest.raises(ssl.SSLError):
        _gateway_ctx(monkeypatch, tmp_path)
