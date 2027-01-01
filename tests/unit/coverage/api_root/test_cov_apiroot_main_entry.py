from __future__ import annotations

import atexit
import datetime as dt
import logging
import ssl
import threading
import types

import pytest
import uvicorn
import uvicorn.config as uv_config
from _cov_api_root_helpers import import_main
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import api.certificates.manager as cert_manager_mod
import api.core.config as core_config
from api.certificates import mtls_mode, ssl_manager
from api.infrastructure.middleware import access_log


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    return import_main(tmp_path_factory.mktemp("main_import"))


def _cert(subject, issuer_name, key, issuer_key, *, ca):
    now = dt.datetime.now(dt.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
    )
    if ca is not None:
        b = b.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    return b.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki():
    root_k, inter_k, leaf_k, other_k = (
        ec.generate_private_key(ec.SECP256R1()) for _ in range(4)
    )
    root = _cert("root", "root", root_k, root_k, ca=True)
    inter = _cert("inter", "root", inter_k, root_k, ca=True)
    leaf = _cert("leaf", "inter", leaf_k, inter_k, ca=None)
    other_root = _cert("other", "other", other_k, other_k, ca=True)
    stray_leaf = _cert("stray", "other", leaf_k, other_k, ca=False)

    def pem(c):
        return c.public_bytes(serialization.Encoding.PEM)

    return types.SimpleNamespace(
        root=pem(root),
        inter=pem(inter),
        leaf=pem(leaf),
        other_root=pem(other_root),
        stray_leaf=pem(stray_leaf),
    )


@pytest.fixture
def boot(m, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(m, "EMERGENCY_LOG", str(tmp_path / "startup.log"))
    st = types.SimpleNamespace(calls=[], uvicorn=None, atexit=[], ensured=[])
    st.bundle = tmp_path / "ca-bundle.pem"
    st.cfg = types.SimpleNamespace(
        debug_mode=False,
        security=types.SimpleNamespace(CA_BUNDLE_PATH=str(st.bundle)),
        network=types.SimpleNamespace(API_HOST="0.0.0.0"),
        logging=types.SimpleNamespace(LOG_LEVEL="INFO"),
    )
    monkeypatch.setattr(m, "config", st.cfg)

    for name in (
        "check_directories",
        "detect_raspberry_pi",
        "check_redis_system_requirements",
        "validate_startup_environment",
        "run_preflight_diagnostics",
    ):
        monkeypatch.setattr(m, name, lambda *a, _n=name, **k: st.calls.append(_n))

    st.port_free = True
    monkeypatch.setattr(
        m,
        "check_port_available",
        lambda port, name: (st.calls.append(("port", port)), st.port_free)[1],
    )
    st.services = {
        "success": True,
        "redis": {"status": "healthy", "available": True},
        "file_backend": {"status": "healthy", "available": True},
    }
    st.cert_available = True
    st.setup_ap = False

    async def _startup():
        st.calls.append("async_startup")
        return st.cert_available, st.services, st.setup_ap, True

    monkeypatch.setattr(m, "async_startup", _startup)
    monkeypatch.setattr(m, "ensure_ca_bundle_sync", lambda: st.ensured.append(1))

    st.decision = mtls_mode.MtlsDecision(False, "auto:passkey-admin")
    st.override = None
    st.set_decisions = []
    monkeypatch.setattr(mtls_mode, "decision", lambda: st.decision)
    monkeypatch.setattr(mtls_mode, "read_override", lambda debug: st.override)
    monkeypatch.setattr(mtls_mode, "set_decision", st.set_decisions.append)

    st.cert_path = tmp_path / "server.pem"
    st.key_path = tmp_path / "server.key"
    monkeypatch.setattr(
        cert_manager_mod,
        "certificate_manager",
        types.SimpleNamespace(cert_path=str(st.cert_path), key_path=str(st.key_path)),
    )

    def _run(**kw):
        st.uvicorn = kw

    monkeypatch.setattr(uvicorn, "run", _run)
    monkeypatch.setattr(atexit, "register", st.atexit.append)
    monkeypatch.setattr(
        access_log,
        "install_uvicorn_access_redaction",
        lambda: st.calls.append("redaction"),
    )
    st.orig_ctx_calls = []

    def _orig_ctx(*a, **k):
        st.orig_ctx_calls.append((a, k))
        return ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    monkeypatch.setattr(uv_config, "create_ssl_context", _orig_ctx)
    st.ssl_calls = []
    monkeypatch.setattr(
        ssl_manager,
        "apply_strict_tls_options",
        lambda ctx: st.ssl_calls.append("strict"),
    )
    monkeypatch.setattr(
        ssl_manager,
        "validate_tls_posture_against_declared",
        lambda ctx: st.ssl_calls.append("posture"),
    )
    monkeypatch.setattr(
        ssl_manager,
        "apply_ocsp_stapling",
        lambda ctx, path: st.ssl_calls.append(("ocsp", path)),
    )
    return st


def _text(caplog):
    return "\n".join(r.getMessage() for r in caplog.records)


def test_happy_path_launches_single_worker_tls_server(m, boot, pki):
    boot.cert_path.write_bytes(pki.leaf + pki.inter)

    m.main()

    cfg = boot.uvicorn
    assert cfg is not None
    assert boot.calls[:7] == [
        "check_directories",
        "detect_raspberry_pi",
        "check_redis_system_requirements",
        ("port", 8443),
        "validate_startup_environment",
        "async_startup",
        "run_preflight_diagnostics",
    ]
    assert cfg["app"] == "api.main:app"
    assert cfg["workers"] == 1
    assert cfg["port"] == 8443
    assert cfg["ssl_certfile"] == str(boot.cert_path)
    assert cfg["ssl_keyfile"] == str(boot.key_path)
    assert cfg["ssl_cert_reqs"] == 0
    assert "ssl_ca_certs" not in cfg
    assert cfg["ssl_ciphers"] == ssl_manager.STRICT_CIPHER_SUITES
    assert cfg["reload"] is False
    assert cfg["log_level"] == "info"
    assert "redaction" in boot.calls
    assert boot.ensured == [1]
    assert len(boot.atexit) == 1


def test_port_in_use_exits_before_validation(m, boot):
    boot.port_free = False
    with pytest.raises(SystemExit) as info:
        m.main()
    assert info.value.code == 1
    assert "validate_startup_environment" not in boot.calls
    assert boot.uvicorn is None


def test_degraded_mode_with_file_backend_still_starts(m, boot, caplog):
    boot.services = {
        "success": False,
        "redis": {"status": "unavailable", "available": False},
        "file_backend": {"status": "healthy", "available": True},
    }
    caplog.set_level(logging.WARNING)
    m.main()
    assert boot.uvicorn is not None
    assert "DEGRADED MODE" in _text(caplog)


def test_no_storage_at_all_exits(m, boot):
    boot.services = {
        "success": False,
        "redis": {"status": "unavailable", "available": False},
        "file_backend": {"status": "error", "available": False},
    }
    with pytest.raises(SystemExit) as info:
        m.main()
    assert info.value.code == 1
    assert boot.uvicorn is None


def test_multiple_workers_are_refused_before_server_launch(m, boot, monkeypatch):
    build_config = m._build_uvicorn_config

    def multiple_workers(*args, **kwargs):
        server_config = build_config(*args, **kwargs)
        server_config["workers"] = 2
        return server_config

    monkeypatch.setattr(m, "_build_uvicorn_config", multiple_workers)

    with pytest.raises(SystemExit) as failure:
        m.main()

    assert failure.value.code == 1
    assert boot.uvicorn is None
    assert uv_config.create_ssl_context.__name__ == "_orig_ctx"


def test_mtls_with_bundle_requests_client_cert(m, boot):
    boot.decision = mtls_mode.MtlsDecision(True, "auto:certificate-admin")
    boot.bundle.write_text("bundle", encoding="utf-8")
    boot.setup_ap = True

    m.main()

    assert boot.uvicorn["ssl_cert_reqs"] == 1
    assert boot.uvicorn["ssl_ca_certs"] == str(boot.bundle)
    assert boot.ensured == []


@pytest.mark.parametrize("override_value", [None, "0", "false", "yes", ""])
def test_mtls_without_bundle_fails_closed(m, boot, capsys, monkeypatch, override_value):
    if override_value is None:
        monkeypatch.delenv("GADNET_ALLOW_NO_MTLS", raising=False)
    else:
        monkeypatch.setenv("GADNET_ALLOW_NO_MTLS", override_value)
    boot.decision = mtls_mode.MtlsDecision(True, "override:on")
    with pytest.raises(SystemExit) as info:
        m.main()
    assert info.value.code == 1
    assert boot.uvicorn is None
    assert "refusing to disable mTLS silently" in capsys.readouterr().err


@pytest.mark.parametrize("override_value", ["1", "true", "TRUE"])
def test_mtls_without_bundle_explicit_opt_out(m, boot, monkeypatch, override_value):
    boot.decision = mtls_mode.MtlsDecision(True, "override:on")
    monkeypatch.setenv("GADNET_ALLOW_NO_MTLS", override_value)
    m.main()
    assert boot.uvicorn["ssl_cert_reqs"] == 0
    assert "ssl_ca_certs" not in boot.uvicorn


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        (True, mtls_mode.MtlsDecision(True, "override:on")),
        (None, mtls_mode.MtlsDecision(False, "undecided:off")),
    ],
)
def test_undecided_mtls_reads_override_file(m, boot, override, expected):
    boot.decision = None
    boot.override = override
    boot.bundle.write_text("b", encoding="utf-8")
    m.main()
    assert boot.set_decisions == [expected]
    assert boot.uvicorn["ssl_cert_reqs"] == (1 if override else 0)


def test_debug_without_certs_serves_plain_http_on_8080(m, boot):
    boot.cfg.debug_mode = True
    boot.cert_available = False

    m.main()

    cfg = boot.uvicorn
    assert cfg["port"] == 8080
    assert "ssl_keyfile" not in cfg and "ssl_certfile" not in cfg
    assert uv_config.create_ssl_context.__name__ == "_orig_ctx"
    assert boot.ensured == []


def test_production_without_certs_refuses(m, boot):
    boot.cert_available = False
    with pytest.raises(SystemExit):
        m.main()
    assert boot.uvicorn is None


def test_wrapped_ssl_context_is_hardened(m, boot, monkeypatch):
    monkeypatch.setattr(
        core_config,
        "get_config",
        lambda: types.SimpleNamespace(
            security=types.SimpleNamespace(PQ_LISTENER_ENABLED=False)
        ),
    )
    m.main()

    ctx = uv_config.create_ssl_context("cert", "key")

    assert boot.orig_ctx_calls == [(("cert", "key"), {})]
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert boot.ssl_calls == ["strict", "posture", ("ocsp", str(boot.cert_path))]


def _pq_config(**kw):
    sec = types.SimpleNamespace(
        PQ_LISTENER_ENABLED=True,
        CA_PQ_SERVER_CERT_PATH="pq.crt",
        CA_PQ_SERVER_KEY_PATH="pq.key",
        CA_PQ_SERVER_HOSTNAME="admin-pq.gadnet",
    )
    sec.__dict__.update(kw)
    return types.SimpleNamespace(security=sec)


@pytest.fixture
def pq(monkeypatch):
    from api.certificates import internal_ca

    st = types.SimpleNamespace(pq_ctx=object(), installed=None, built=None)

    class _CA:
        def _get_or_create_key_passphrase(self):
            return b"pw"

    monkeypatch.setattr(internal_ca, "InternalCAManager", _CA)
    monkeypatch.setattr(core_config, "get_config", _pq_config)

    def _build(**kw):
        st.built = kw
        if isinstance(st.pq_ctx, Exception):
            raise st.pq_ctx
        return st.pq_ctx

    monkeypatch.setattr(ssl_manager, "build_pq_ssl_context", _build)
    monkeypatch.setattr(
        ssl_manager,
        "install_pq_sni_callback",
        lambda **kw: setattr(st, "installed", kw),
    )
    monkeypatch.setattr(ssl_manager, "get_pq_ssl_build_error", lambda: "leaf missing")
    return st


def test_pq_listener_installs_sni_dispatch(m, boot, pq):
    m.main()
    ctx = uv_config.create_ssl_context()

    assert pq.built == {
        "cert_path": "pq.crt",
        "key_path": "pq.key",
        "passphrase": b"pw",
    }
    assert pq.installed["classical_ctx"] is ctx
    assert pq.installed["pq_ctx"] is pq.pq_ctx
    assert pq.installed["pq_hostnames"] == frozenset({"admin-pq.gadnet"})


def test_pq_listener_missing_leaf_keeps_classical_chain(m, boot, pq, caplog):
    pq.pq_ctx = None
    caplog.set_level(logging.ERROR)
    m.main()
    ctx = uv_config.create_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert pq.installed is None
    assert "leaf missing" in _text(caplog)


def test_pq_listener_build_error_is_not_fatal(m, boot, pq, caplog):
    pq.pq_ctx = RuntimeError("bad passphrase")
    caplog.set_level(logging.WARNING)
    m.main()
    ctx = uv_config.create_ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert "classical chain serving alone" in _text(caplog)


def test_chain_verified_against_root(m, boot, pki, tmp_path, caplog):
    boot.cert_path.write_bytes(pki.leaf + pki.inter)
    (tmp_path / "config" / "ca").mkdir(parents=True)
    (tmp_path / "config" / "ca" / "root_ca.crt").write_bytes(pki.root)
    caplog.set_level(logging.INFO)

    m.main()

    text = _text(caplog)
    assert "Certificates in chain: 2" in text
    assert "Chain[0]: [Server] CN=leaf" in text
    assert "Chain[1]: [CA] CN=inter" in text
    assert "Server cert verified by Intermediate CA" in text
    assert "Intermediate CA verified by Root CA" in text


def test_chain_signature_failures_are_reported(m, boot, pki, tmp_path, caplog):
    boot.cert_path.write_bytes(pki.stray_leaf + pki.inter)
    (tmp_path / "config" / "ca").mkdir(parents=True)
    (tmp_path / "config" / "ca" / "root_ca.crt").write_bytes(pki.other_root)
    caplog.set_level(logging.INFO)

    m.main()

    text = _text(caplog)
    assert "Server cert NOT signed by Intermediate CA" in text
    assert "Intermediate CA NOT signed by Root CA" in text
    assert boot.uvicorn is not None


def test_single_cert_warns_missing_intermediate_and_bad_blocks(m, boot, pki, caplog):
    junk = b"-----BEGIN CERTIFICATE-----\nnotbase64\n-----END CERTIFICATE-----\n"
    boot.cert_path.write_bytes(pki.leaf + junk)
    caplog.set_level(logging.INFO)

    m.main()

    text = _text(caplog)
    assert "Parse error" in text
    assert "Root CA not found" in text or "Chain[0]" in text


def test_only_leaf_warns_intermediate_missing(m, boot, pki, caplog):
    boot.cert_path.write_bytes(pki.leaf)
    caplog.set_level(logging.WARNING)
    m.main()
    assert "Intermediate CA may be MISSING" in _text(caplog)


def test_chain_two_certs_without_root_file(m, boot, pki, caplog):
    boot.cert_path.write_bytes(pki.leaf + pki.inter)
    caplog.set_level(logging.WARNING)
    m.main()
    assert "Root CA not found" in _text(caplog)


def test_missing_cert_file_is_only_a_warning(m, boot, caplog):
    caplog.set_level(logging.WARNING)
    m.main()
    assert "Certificate file not found" in _text(caplog)
    assert boot.uvicorn is not None


def test_unreadable_cert_file_is_only_a_warning(m, boot, caplog):
    boot.cert_path.mkdir()
    caplog.set_level(logging.WARNING)
    m.main()
    assert "SSL chain validation error" in _text(caplog)
    assert boot.uvicorn is not None


def _in_thread(fn):
    errors = []

    def _target():
        try:
            fn()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t = threading.Thread(target=_target)
    t.start()
    t.join(5)
    assert not t.is_alive()
    if errors:
        raise errors[0]


def test_exit_callback_marks_first_boot(m, boot, monkeypatch):
    from api.startup import first_boot

    marks = []
    monkeypatch.setattr(first_boot, "mark_first_boot_complete", marks.append)
    m.main()
    (on_exit,) = boot.atexit
    _in_thread(on_exit)
    assert marks == [{"startup_completed": "true"}]


def test_exit_callback_survives_first_boot_marker_error(m, boot, monkeypatch, caplog):
    from api.startup import first_boot

    def _mark(meta):
        raise FileExistsError("marker")

    monkeypatch.setattr(first_boot, "mark_first_boot_complete", _mark)
    caplog.set_level(logging.DEBUG)
    m.main()
    (on_exit,) = boot.atexit
    _in_thread(on_exit)
    assert "First boot marker could not be written: marker" in _text(caplog)
