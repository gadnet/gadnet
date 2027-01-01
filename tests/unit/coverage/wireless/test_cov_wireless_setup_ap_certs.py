from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from _cov_wireless_helpers import build_setup_manager
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

sa = importlib.import_module("api.network.wireless.setup_ap")
SA = "api.network.wireless.setup_ap"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, key, issuer_key, *, ca: bool) -> x509.Certificate:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(issuer_key, hashes.SHA256())
    )


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def ca(tmp_path):
    from api.certificates.internal_ca import InternalCAManager

    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    root_key = ec.generate_private_key(ec.SECP384R1())
    int_key = ec.generate_private_key(ec.SECP384R1())
    root = _cert(_name("Test Root"), _name("Test Root"), root_key, root_key, ca=True)
    inter = _cert(_name("Test Intermediate"), root.subject, int_key, root_key, ca=True)
    (ca_dir / "root_ca.crt").write_bytes(_pem(root))
    (ca_dir / "intermediate_ca.crt").write_bytes(_pem(inter))
    (ca_dir / "intermediate_ca.key").write_bytes(
        int_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    manager = InternalCAManager()
    manager.ca_dir = ca_dir
    manager.root_ca_cert = ca_dir / "root_ca.crt"
    manager.root_ca_key = ca_dir / "root_ca.key"
    manager.intermediate_ca_cert = ca_dir / "intermediate_ca.crt"
    manager.intermediate_ca_key = ca_dir / "intermediate_ca.key"
    manager.cert_db = ca_dir / "certificates.json"
    manager._load_private_key_with_migration = lambda path: (  # type: ignore[method-assign]
        serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    )
    manager._record_issued_certificate = lambda serial, info: None  # type: ignore[method-assign]

    async def infrastructure_ready():
        return {"success": True}

    manager.ensure_ca_infrastructure = infrastructure_ready  # type: ignore[method-assign]
    return SimpleNamespace(manager=manager, root=root, inter=inter, int_key=int_key)


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    m = build_setup_manager(tmp_path, monkeypatch)
    monkeypatch.setattr(sa, "router_server_san_domains", lambda: ["gadnet.lan"])
    return m


class _Overlay:

    def __init__(self, base, **overrides):
        self._base = base
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._base, name)


def _config(tmp_path, rp_id="gadnet.lan"):
    from api.core.config import get_config

    real = get_config()
    return _Overlay(
        real,
        security=_Overlay(
            real.security,
            SERVER_CERT_PATH=str(tmp_path / "server.pem"),
            SERVER_KEY_PATH=str(tmp_path / "server.key"),
        ),
        network=_Overlay(
            real.network, ROUTER_IP="192.168.1.1", SETUP_AP_IP="192.168.100.1"
        ),
        pwa=_Overlay(real.pwa, RP_ID=rp_id),
    )


async def _disk_write(path, data, **_kw):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(data if isinstance(data, bytes) else data.encode())


async def _disk_read(path, **_kw):
    return Path(path).read_bytes()


async def test_setup_ap_certificate_is_signed_and_written(mgr, ca, tmp_path):
    regen = AsyncMock(return_value=True)
    persist = AsyncMock(return_value=True)
    with (
        patch(f"{SA}.get_internal_ca_manager", return_value=ca.manager),
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", _disk_write),
        patch(f"{SA}.priv_read_async", _disk_read),
        patch.object(mgr, "_detect_lan_ip", AsyncMock(return_value="10.0.0.5")),
        patch.object(mgr, "_regenerate_server_cert_if_self_signed", regen),
        patch.object(mgr, "_persist_ca_to_lbu", persist),
    ):
        assert await mgr._generate_setup_ap_certificate() is True
    leaf = x509.load_pem_x509_certificate(mgr.setup_ap_cert_path.read_bytes())
    assert leaf.issuer == ca.inter.subject
    assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "setup.gadnet.lan"
    )
    sans = leaf.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value
    ips = {str(ip) for ip in sans.get_values_for_type(x509.IPAddress)}
    assert {"192.168.1.1", "192.168.100.1", "10.0.0.5"} <= ips
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days <= 8
    assert b"PRIVATE KEY" in mgr.setup_ap_key_path.read_bytes()
    regen.assert_awaited_once_with(ca.manager)
    persist.assert_awaited_once()


async def test_setup_ap_certificate_chain_check_variants(mgr, ca, tmp_path):
    reads = [
        AsyncMock(side_effect=OSError("unreadable")),
        AsyncMock(
            return_value=b"-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----\n"
        ),
    ]
    for read in reads:
        with (
            patch(f"{SA}.get_internal_ca_manager", return_value=ca.manager),
            patch("api.core.config.get_config", return_value=_config(tmp_path)),
            patch(f"{SA}.priv_write_async", _disk_write),
            patch(f"{SA}.priv_read_async", read),
            patch.object(mgr, "_detect_lan_ip", AsyncMock(return_value=None)),
            patch.object(mgr, "_regenerate_server_cert_if_self_signed", AsyncMock()),
            patch.object(mgr, "_persist_ca_to_lbu", AsyncMock()),
        ):
            assert await mgr._generate_setup_ap_certificate() is True
        read.assert_awaited_once()


async def test_setup_ap_certificate_falls_back(mgr, ca, tmp_path):
    fallback = AsyncMock(return_value=False)
    bad_manager = SimpleNamespace(
        ca_dir=tmp_path,
        root_ca_cert=tmp_path / "r",
        root_ca_key=tmp_path / "rk",
        intermediate_ca_cert=tmp_path / "i",
        intermediate_ca_key=tmp_path / "ik",
    )
    with (
        patch(f"{SA}.get_internal_ca_manager", return_value=bad_manager),
        patch.object(mgr, "_fallback_to_main_certificate", fallback),
    ):
        assert await mgr._generate_setup_ap_certificate() is False
    fallback.assert_awaited_once()

    fallback.reset_mock()
    with (
        patch(f"{SA}.get_internal_ca_manager", return_value=ca.manager),
        patch(
            "api.core.config.get_config", return_value=_config(tmp_path, "bad host!")
        ),
        patch.object(mgr, "_detect_lan_ip", AsyncMock(return_value=None)),
        patch.object(mgr, "_fallback_to_main_certificate", fallback),
    ):
        assert await mgr._generate_setup_ap_certificate() is False
    fallback.assert_awaited_once()
    assert not mgr.setup_ap_cert_path.exists()

    fallback.reset_mock()
    with (
        patch(f"{SA}.get_internal_ca_manager", side_effect=RuntimeError("no CA")),
        patch.object(mgr, "_fallback_to_main_certificate", fallback),
    ):
        assert await mgr._generate_setup_ap_certificate() is False
    fallback.assert_awaited_once()


async def test_server_pem_generated_when_missing(mgr, ca, tmp_path):
    with (
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", _disk_write),
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is True
    leaf = x509.load_pem_x509_certificate((tmp_path / "server.pem").read_bytes())
    assert leaf.issuer == ca.inter.subject
    assert (tmp_path / "server.key").exists()


async def test_server_pem_self_signed_is_replaced(mgr, ca, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "server.pem").write_bytes(
        _pem(_cert(_name("gadnet"), _name("gadnet"), key, key, ca=False))
    )
    with (
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", _disk_write),
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is True
    leaf = x509.load_pem_x509_certificate((tmp_path / "server.pem").read_bytes())
    assert leaf.issuer == ca.inter.subject


@pytest.mark.parametrize("chain_ok", [True, False])
async def test_server_pem_ca_signed_checks_current_chain(mgr, ca, tmp_path, chain_ok):
    key = ec.generate_private_key(ec.SECP256R1())
    old = _cert(_name("gadnet"), ca.inter.subject, key, ca.int_key, ca=False)
    (tmp_path / "server.pem").write_bytes(_pem(old))
    write = AsyncMock(side_effect=_disk_write)
    with (
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", write),
        patch(
            "api.certificates.manager.chain_matches_current_ca",
            return_value=(chain_ok, "" if chain_ok else "issuer key mismatch"),
        ),
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is True
    assert write.await_count == (0 if chain_ok else 2)


async def test_server_pem_failures(mgr, ca, tmp_path):
    with patch(
        "api.core.config.get_config", return_value=_config(tmp_path, "bad host!")
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is False
    with (
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", AsyncMock(side_effect=OSError("ro"))),
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is False
    with (
        patch("api.core.config.get_config", return_value=_config(tmp_path)),
        patch(f"{SA}.priv_write_async", AsyncMock(side_effect=[None, OSError("ro")])),
    ):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is False
    (tmp_path / "server.pem").write_text("not a certificate")
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._regenerate_server_cert_if_self_signed(ca.manager) is False


@pytest.mark.parametrize(
    "outcome, expected", [(True, True), (False, False), (RuntimeError("x"), False)]
)
async def test_persist_ca_to_lbu(mgr, outcome, expected):
    target = "api.infrastructure.system.lbu_debounce.request_startup_lbu_commit"
    kwargs = (
        {"side_effect": outcome}
        if isinstance(outcome, BaseException)
        else {"return_value": outcome}
    )
    with patch(target, **kwargs) as request:
        assert await mgr._persist_ca_to_lbu() is expected
    request.assert_called_once_with("Setup AP CA infrastructure")


@pytest.fixture
def priv_ops():
    copy = AsyncMock()
    chmod = AsyncMock()
    chown = AsyncMock()
    with (
        patch(f"{SA}.priv_copy_async", copy),
        patch(f"{SA}.priv_chmod_async", chmod),
        patch(f"{SA}.priv_chown_async", chown),
    ):
        yield copy, chmod, chown


async def test_fallback_missing_main_cert(mgr, tmp_path, priv_ops):
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is False
    priv_ops[0].assert_not_awaited()


async def test_fallback_refuses_self_signed_and_short_chain(
    mgr, ca, tmp_path, priv_ops
):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "server.key").write_text("k")
    (tmp_path / "server.pem").write_bytes(
        _pem(_cert(_name("gadnet"), _name("gadnet"), key, key, ca=False))
    )
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is False
    leaf = _cert(_name("gadnet"), ca.inter.subject, key, ca.int_key, ca=False)
    (tmp_path / "server.pem").write_bytes(_pem(leaf))
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is False
    priv_ops[0].assert_not_awaited()


async def test_fallback_copies_full_chain(mgr, ca, tmp_path, priv_ops):
    copy, chmod, chown = priv_ops
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = _cert(_name("gadnet"), ca.inter.subject, key, ca.int_key, ca=False)
    (tmp_path / "server.key").write_text("k")
    (tmp_path / "server.pem").write_bytes(_pem(leaf) + _pem(ca.inter))
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is True
    assert [c.args[:2] for c in copy.await_args_list] == [
        (str(tmp_path / "server.pem"), str(mgr.setup_ap_cert_path)),
        (str(tmp_path / "server.key"), str(mgr.setup_ap_key_path)),
    ]
    assert [c.args[0] for c in chmod.await_args_list] == ["644", "640"]
    assert chown.await_count == 2


async def test_fallback_unparsable_cert_and_copy_error(mgr, tmp_path, priv_ops):
    copy = priv_ops[0]
    (tmp_path / "server.key").write_text("k")
    (tmp_path / "server.pem").write_text("garbage")
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is True
    copy.side_effect = OSError("denied")
    with patch("api.core.config.get_config", return_value=_config(tmp_path)):
        assert await mgr._fallback_to_main_certificate() is False
