from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cov_routes_helpers import FakeCAManager, TestPKI
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.registration.mdm_profile  # noqa: F401
import api.routes.pki as pki_mod
from api.auth.dependencies import require_admin


def _expected_fp_header(pki: TestPKI) -> str:
    der = pki.root_cert.public_bytes(serialization.Encoding.DER)
    return "sha256:" + hashlib.sha256(der).hexdigest()


@pytest.mark.parametrize(
    ("path", "media", "filename", "disposition"),
    [
        ("/root_ca.crt", "application/x-pem-file", "gadnet-root-ca.crt", "inline"),
        ("/ca.pem", "application/x-pem-file", "gadnet-root-ca.pem", "attachment"),
        ("/ca.crt", "application/x-x509-ca-cert", "gadnet-root-ca.crt", "attachment"),
    ],
)
def test_root_ca_pem_downloads_carry_integrity_header(
    env, path, media, filename, disposition
):
    resp = env.client.get(path)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith(media)
    assert resp.content == env.pki.pem(env.pki.root_cert)
    assert resp.headers["content-disposition"] == f"{disposition}; filename={filename}"
    assert resp.headers["x-ca-fingerprint"] == _expected_fp_header(env.pki)
    assert resp.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(
    "path", ["/root_ca.crt", "/ca.pem", "/ca.crt", "/ca.der", "/ca.mobileconfig"]
)
def test_root_ca_downloads_404_when_root_missing(env, path):
    (env.pki.ca_dir / "root_ca.crt").unlink()
    assert env.client.get(path).status_code == 404


def test_ca_der_serves_der_of_the_root(env):
    resp = env.client.get("/ca.der")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pkix-cert"
    assert resp.content == env.pki.root_cert.public_bytes(serialization.Encoding.DER)
    assert resp.headers["x-ca-fingerprint"] == _expected_fp_header(env.pki)


def test_ca_der_still_serves_a_non_self_signed_file_but_as_found(env):
    (env.pki.ca_dir / "root_ca.crt").write_bytes(env.pki.pem(env.pki.int_cert))
    resp = env.client.get("/ca.der")
    assert resp.status_code == 200
    assert resp.content == env.pki.int_cert.public_bytes(serialization.Encoding.DER)


def test_ca_der_garbage_file_is_500_and_fingerprint_header_absent(env):
    (env.pki.ca_dir / "root_ca.crt").write_bytes(b"not a cert")
    assert env.client.get("/ca.der").status_code == 500
    resp = env.client.get("/ca.pem")
    assert resp.status_code == 200
    assert "x-ca-fingerprint" not in resp.headers


def test_intermediate_download_and_missing(env):
    resp = env.client.get("/intermediate_ca.crt")
    assert resp.status_code == 200
    assert resp.content == env.pki.pem(env.pki.int_cert)
    assert "x-ca-fingerprint" not in resp.headers
    (env.pki.ca_dir / "intermediate_ca.crt").unlink()
    assert env.client.get("/intermediate_ca.crt").status_code == 404


def test_ca_chain_orders_intermediate_before_root(env):
    resp = env.client.get("/ca-chain.pem")
    assert resp.status_code == 200
    body = resp.content.replace(b"\r\n", b"\n")
    assert body == (env.pki.pem(env.pki.int_cert) + env.pki.pem(env.pki.root_cert))
    (env.pki.ca_dir / "intermediate_ca.crt").unlink()
    assert env.client.get("/ca-chain.pem").status_code == 404


def test_mobileconfig_embeds_the_root(env, monkeypatch):
    import api.registration.mdm_profile as mdm

    seen = {}

    def fake_profile(root_ca_pem, organization, display_name):
        seen.update(pem=root_ca_pem, org=organization, name=display_name)
        return b"<plist>profile</plist>"

    monkeypatch.setattr(mdm, "generate_root_ca_profile", fake_profile)
    resp = env.client.get("/ca.mobileconfig")
    assert resp.status_code == 200
    assert resp.content == b"<plist>profile</plist>"
    assert resp.headers["content-type"] == "application/x-apple-aspen-config"
    assert resp.headers["cache-control"] == "no-cache"
    assert "BEGIN CERTIFICATE" in seen["pem"]
    assert seen["org"] == "gadnet.pl"


def test_mobileconfig_generator_failure_is_500(env, monkeypatch):
    import api.registration.mdm_profile as mdm

    def boom(**_):
        raise ValueError("plist")

    monkeypatch.setattr(mdm, "generate_root_ca_profile", boom)
    assert env.client.get("/ca.mobileconfig").status_code == 500


def test_mobileconfig_real_generator_produces_a_profile(env):
    resp = env.client.get("/ca.mobileconfig")
    assert resp.status_code == 200
    assert b"PayloadContent" in resp.content or len(resp.content) > 100


def test_compute_root_ca_fingerprint_formats_colon_pairs(env):
    fp = pki_mod.compute_root_ca_fingerprint()
    der = env.pki.root_cert.public_bytes(serialization.Encoding.DER)
    hexd = hashlib.sha256(der).hexdigest().upper()
    assert fp.replace(":", "") == hexd
    assert fp.count(":") == 31


def test_compute_root_ca_fingerprint_missing_and_explicit_path(env, tmp_path):
    assert pki_mod.compute_root_ca_fingerprint(tmp_path / "nope.crt") == ""
    other = tmp_path / "other.crt"
    other.write_bytes(env.pki.pem(env.pki.int_cert))
    der = env.pki.int_cert.public_bytes(serialization.Encoding.DER)
    assert pki_mod.compute_root_ca_fingerprint(other).replace(":", "") == (
        hashlib.sha256(der).hexdigest().upper()
    )


@pytest.mark.parametrize(
    ("path", "name", "issuer"),
    [
        ("/root_ca.crl", "root_ca.crl", "root"),
        ("/intermediate_ca.crl", "intermediate_ca.crl", "intermediate"),
    ],
)
def test_crl_served_with_capped_cache_control(env, path, name, issuer):
    env.pki.write_crl(name, issuer=issuer, next_update_hours=48)
    resp = env.client.get(path)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pkix-crl"
    assert resp.headers["cache-control"] == "public, max-age=3600, must-revalidate"
    assert env.manager.crl_calls == []


@pytest.mark.parametrize(
    ("path", "issuer"),
    [("/root_ca.crl", "root"), ("/intermediate_ca.crl", "intermediate")],
)
def test_missing_crl_is_generated_on_demand(env, path, issuer):
    resp = env.client.get(path)
    assert resp.status_code == 200
    assert env.manager.crl_calls == [issuer]
    x509.load_der_x509_crl(resp.content)


@pytest.mark.parametrize("path", ["/root_ca.crl", "/intermediate_ca.crl"])
def test_crl_generation_failure_is_503(env, monkeypatch, path):
    async def boom(ca_type):
        raise RuntimeError("no key")

    monkeypatch.setattr(env.manager, "generate_crl", boom)
    assert env.client.get(path).status_code == 503


@pytest.mark.parametrize("path", ["/root_ca.crl", "/intermediate_ca.crl"])
def test_crl_generator_that_writes_nothing_is_404(env, monkeypatch, path):
    async def noop(ca_type):
        return None

    monkeypatch.setattr(env.manager, "generate_crl", noop)
    assert env.client.get(path).status_code == 404


def test_crl_cache_control_variants(env, tmp_path):
    soon = env.pki.write_crl("soon.crl", next_update_hours=0.1)
    value = pki_mod._crl_cache_control_for(soon)
    max_age = int(value.split("max-age=")[1].split(",")[0])
    assert 0 < max_age <= 360
    stale = env.pki.write_crl("stale.crl", next_update_hours=-2)
    assert pki_mod._crl_cache_control_for(stale) == "public, max-age=0, must-revalidate"
    junk = tmp_path / "junk.crl"
    junk.write_bytes(b"junk")
    assert (
        pki_mod._crl_cache_control_for(junk) == "public, max-age=300, must-revalidate"
    )


def test_crl_cache_control_without_next_update(env, monkeypatch, tmp_path):
    path = tmp_path / "x.crl"
    path.write_bytes(b"x")
    monkeypatch.setattr(
        pki_mod.x509,
        "load_der_x509_crl",
        lambda data: SimpleNamespace(next_update_utc=None),
    )
    assert (
        pki_mod._crl_cache_control_for(path) == "public, max-age=300, must-revalidate"
    )


def test_pq_crls_and_certificates(env, tmp_path):
    for path in (
        "/crl/intermediate-pq.crl",
        "/crl/root-pq.crl",
        "/pq/root_ca.crt",
        "/pq/intermediate_ca.crt",
    ):
        assert env.client.get(path).status_code == 404, path

    pq = tmp_path / "pq"
    pq.mkdir()
    crl_der = env.pki.crl("root").public_bytes(serialization.Encoding.DER)
    (pq / "intermediate-pq.crl").write_bytes(crl_der)
    (pq / "root-pq.crl").write_bytes(crl_der)
    (pq / "root.crt").write_bytes(b"PQROOT")
    (pq / "int.crt").write_bytes(b"PQINT")

    r = env.client.get("/crl/intermediate-pq.crl")
    assert r.status_code == 200 and r.content == crl_der
    assert r.headers["content-disposition"] == "inline; filename=intermediate-pq.crl"
    r = env.client.get("/crl/root-pq.crl")
    assert r.status_code == 200 and r.content == crl_der
    r = env.client.get("/pq/root_ca.crt")
    assert r.status_code == 200 and r.content == b"PQROOT"
    r = env.client.get("/pq/intermediate_ca.crt")
    assert r.status_code == 200 and r.content == b"PQINT"


def test_selftest_reports_matching_chain(env, monkeypatch, tmp_path):
    import api.certificates.manager as mgr

    env.pki.write_server_chain(Path(env.sec.SERVER_CERT_PATH))
    monkeypatch.setattr(mgr, "chain_matches_current_ca", lambda p: (True, ""))
    body = env.client.get("/selftest").json()
    assert body["valid"] is True
    assert body["reason"] == "served chain validates against the CA on disk"
    assert body["served_certificates_in_file"] == 2
    assert body["served_includes_intermediate"] is True
    assert body["served_leaf"]["san_dns"] == ["admin.gadnet.lan"]
    assert body["served_leaf"]["san_ip"] == ["192.168.1.1"]
    assert body["root"]["san_dns"] == []
    nc = body["intermediate"]["name_constraints"]
    assert nc == {
        "present": True,
        "permitted_dns": ["gadnet.lan"],
        "permitted_ip": ["192.168.0.0/16"],
    }
    assert body["distributed_root_matches_signing_root"] is True
    assert "hint" not in body


def test_selftest_reports_broken_chain_with_hint(env, monkeypatch, tmp_path):
    import api.certificates.manager as mgr

    pki2 = TestPKI(tmp_path / "other", name_constraints=False)
    pki2.write()
    pki2.write_server_chain(Path(env.sec.SERVER_CERT_PATH), with_intermediate=False)
    env.sec.CA_CERT_PATH = str(pki2.ca_dir / "root_ca.crt")
    (env.pki.ca_dir / "intermediate_ca.crt").write_bytes(env.pki.pem(pki2.int_cert))
    monkeypatch.setattr(
        mgr, "chain_matches_current_ca", lambda p: (False, "issuer mismatch")
    )
    body = env.client.get("/selftest").json()
    assert body["valid"] is False
    assert body["reason"] == "issuer mismatch"
    assert body["served_includes_intermediate"] is False
    assert body["distributed_root_matches_signing_root"] is False
    assert body["intermediate"]["name_constraints"] == {"present": False}
    assert "Reissue the server certificate" in body["hint"]


def test_selftest_with_nothing_on_disk(env, monkeypatch):
    import api.certificates.manager as mgr

    for f in env.pki.ca_dir.iterdir():
        f.unlink()
    monkeypatch.setattr(mgr, "chain_matches_current_ca", lambda p: (False, "missing"))
    body = env.client.get("/selftest").json()
    assert body["served_certificates_in_file"] == 0
    assert "root" not in body and "intermediate" not in body
    assert "served_leaf" not in body
    assert body["distributed_root_matches_signing_root"] is False


def test_health_all_present_is_healthy(env):
    env.pki.write_crl("root_ca.crl", "root", next_update_hours=72)
    env.pki.write_crl("intermediate_ca.crl", "intermediate", next_update_hours=72)
    body = env.client.get("/health").json()
    assert body["status"] == "healthy"
    c = body["components"]
    assert c["root_ca"]["status"] == "healthy"
    assert c["root_ca"]["expires_in_days"] > 3000
    assert c["intermediate_ca"]["status"] == "healthy"
    assert c["root_ca.crl"]["status"] == "healthy"
    assert c["intermediate_ca.crl"]["next_update_hours"] > 70


def test_health_warns_on_near_expiry_and_stale_crl(tmp_path, env):
    near = TestPKI(env.pki.ca_dir, root_days=10, intermediate_days=10)
    near.write()
    near.write_crl("root_ca.crl", "root", next_update_hours=2)
    body = env.client.get("/health").json()
    assert body["components"]["root_ca"]["status"] == "warning"
    assert body["components"]["intermediate_ca"]["status"] == "warning"
    assert body["components"]["root_ca.crl"]["status"] == "warning"
    assert body["components"]["intermediate_ca.crl"] == {"status": "missing"}
    assert body["status"] == "healthy"


def test_health_missing_ca_is_unhealthy(env):
    (env.pki.ca_dir / "root_ca.crt").unlink()
    (env.pki.ca_dir / "intermediate_ca.crt").unlink()
    body = env.client.get("/health").json()
    assert body["status"] == "unhealthy"
    assert body["components"]["root_ca"] == {"status": "missing"}
    assert body["components"]["intermediate_ca"] == {"status": "missing"}


def test_health_unparseable_files_degrade_without_leaking_errors(env):
    (env.pki.ca_dir / "root_ca.crt").write_bytes(b"garbage /secret/path")
    (env.pki.ca_dir / "intermediate_ca.crt").write_bytes(b"garbage")
    (env.pki.ca_dir / "root_ca.crl").write_bytes(b"garbage")
    resp = env.client.get("/health")
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["components"]["root_ca"] == {"status": "error"}
    assert body["components"]["intermediate_ca"] == {"status": "error"}
    assert body["components"]["root_ca.crl"] == {"status": "error"}
    assert "secret" not in resp.text


@pytest.mark.parametrize("path", ["/debug/chain", "/debug/installed-ca"])
def test_debug_routes_refuse_an_anonymous_caller(env, path):
    resp = env.client.get(path)
    assert resp.status_code == 401


@pytest.fixture
def admin_env(env, monkeypatch, tmp_path):
    monkeypatch.setattr(pki_mod, "_SETUP_AP_CHAIN_PATH", tmp_path / "setup-ap.pem")
    env.app.dependency_overrides[require_admin] = lambda: SimpleNamespace(
        username="admin", roles=["admin"]
    )
    yield env
    env.app.dependency_overrides.clear()


class _FakeCertManager:
    result = True

    def _verify_chain_with_policybuilder(self, **kw):
        type(self).last = kw
        return type(self).result


def test_debug_chain_complete_chain_validates(admin_env, monkeypatch):
    import api.certificates.manager as mgr

    monkeypatch.setattr(mgr, "CertificateManager", _FakeCertManager)
    _FakeCertManager.result = True
    admin_env.pki.write_server_chain(Path(admin_env.sec.SERVER_CERT_PATH))
    parse_counts = []
    load_certificate = x509.load_pem_x509_certificate

    def count_parse(pem):
        cert = load_certificate(pem)
        parse_counts.append(cert.serial_number)
        return cert

    monkeypatch.setattr(x509, "load_pem_x509_certificate", count_parse)
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "ok"
    assert body["active_certificate"] == "server"
    assert body["chain_length"] == 2
    assert body["certificates"][0]["is_ca"] is False
    assert body["certificates"][0]["san_count"] == 2
    assert body["certificates"][1]["type"] == "CA Certificate"
    assert body["quick_check"]["chain_complete"] is True
    assert body["path_validation"]["performed"] is True
    assert body["path_validation"]["valid"] is True
    assert body["path_validation"]["leaf_cn"] == "admin.gadnet.lan"
    assert _FakeCertManager.last["cn"] == "admin.gadnet.lan"
    assert parse_counts.count(admin_env.pki.leaf_cert.serial_number) == 1
    assert len(parse_counts) == 4


def test_debug_chain_path_validation_failure_is_reported(admin_env, monkeypatch):
    import api.certificates.manager as mgr

    monkeypatch.setattr(mgr, "CertificateManager", _FakeCertManager)
    _FakeCertManager.result = False
    admin_env.pki.write_server_chain(Path(admin_env.sec.SERVER_CERT_PATH))
    body = admin_env.client.get("/debug/chain").json()
    assert body["path_validation"]["valid"] is False
    assert any("Path validation FAILED" in w for w in body["warnings"])


def test_debug_chain_prefers_setup_ap_certificate(admin_env):
    admin_env.pki.write_server_chain(Path(admin_env.sec.SERVER_CERT_PATH))
    admin_env.pki.write_server_chain(
        pki_mod._SETUP_AP_CHAIN_PATH, with_intermediate=False
    )

    body = admin_env.client.get("/debug/chain").json()

    assert body["active_certificate"] == "setup-ap (Setup AP mode)"
    assert body["chain_length"] == 1


def test_debug_chain_single_cert_warns_missing_intermediate(admin_env, monkeypatch):
    import api.certificates.manager as mgr

    monkeypatch.setattr(mgr, "CertificateManager", _FakeCertManager)
    _FakeCertManager.result = True
    admin_env.pki.write_server_chain(
        Path(admin_env.sec.SERVER_CERT_PATH), with_intermediate=False
    )
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "warning"
    assert "fix_required" in body
    assert body["quick_check"]["recommended_action"] == "Check warnings above"
    assert body["path_validation"]["intermediate_in_chain"] is False
    assert body["path_validation"]["intermediate_present_on_disk"] is True


def test_debug_chain_ca_first_is_wrong_order(admin_env):
    p = Path(admin_env.sec.SERVER_CERT_PATH)
    p.write_bytes(
        admin_env.pki.pem(admin_env.pki.int_cert)
        + admin_env.pki.pem(admin_env.pki.root_cert)
    )
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "warning"
    assert any("Chain order incorrect" in w for w in body["warnings"])
    assert body["path_validation"] == {
        "performed": False,
        "reason": "missing_root_or_leaf",
    }


def test_debug_chain_two_leaves_no_ca(admin_env, monkeypatch):
    import api.certificates.manager as mgr

    monkeypatch.setattr(mgr, "CertificateManager", _FakeCertManager)
    leaf = admin_env.pki.pem(admin_env.pki.leaf_cert)
    Path(admin_env.sec.SERVER_CERT_PATH).write_bytes(leaf + leaf)
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "warning"
    assert "No CA certificate found in chain" in body["warnings"]


def test_debug_chain_unparseable_block_and_empty_file(admin_env):
    p = Path(admin_env.sec.SERVER_CERT_PATH)
    p.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "error"
    assert "Failed to parse certificate block 0" in body["warnings"]
    assert "No certificates found in chain file" in body["errors"]


def test_debug_chain_without_any_certificate_file(admin_env):
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "error"
    assert body["errors"] == ["No certificate file found"]


def test_debug_chain_path_validation_exception_is_contained(admin_env, monkeypatch):
    import api.certificates.manager as mgr

    class Boom:
        def _verify_chain_with_policybuilder(self, **kw):
            raise RuntimeError("policy")

    monkeypatch.setattr(mgr, "CertificateManager", Boom)
    admin_env.pki.write_server_chain(Path(admin_env.sec.SERVER_CERT_PATH))
    body = admin_env.client.get("/debug/chain").json()
    assert body["path_validation"] == {
        "performed": False,
        "error": "path_validation_failed",
    }
    assert "Path validation could not run" in body["warnings"]


def test_debug_chain_unreadable_file_reports_error(admin_env, monkeypatch):
    Path(admin_env.sec.SERVER_CERT_PATH).mkdir()
    body = admin_env.client.get("/debug/chain").json()
    assert body["status"] == "error"
    assert body["errors"] == ["Chain validation error"]


def test_debug_installed_ca(admin_env):
    body = admin_env.client.get("/debug/installed-ca").json()
    assert body["status"] == "ok"
    assert body["root_ca"]["subject"] == "CN=GADNET Test Root CA"
    assert body["download_urls"]["der"].startswith("/pki/ca.der")
    (admin_env.pki.ca_dir / "root_ca.crt").write_bytes(b"junk")
    assert admin_env.client.get("/debug/installed-ca").status_code == 500
    (admin_env.pki.ca_dir / "root_ca.crt").unlink()
    assert admin_env.client.get("/debug/installed-ca").status_code == 404


def test_ocsp_next_update_policy():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    f = pki_mod._ocsp_next_update_for
    assert f(None, now) == now + timedelta(minutes=5)
    assert f({"certificate_type": "admin"}, now) == now + timedelta(minutes=5)
    assert f({"certificate_type": "csr_signed"}, now) == now + timedelta(hours=1)
    assert f({"certificate_type": "mystery"}, now) == now + timedelta(hours=1)
    assert f({"certificate_type": None}, now) == now + timedelta(hours=1)
    assert f({"certificate_type": "admin", "status": "Revoked"}, now) == now + (
        timedelta(hours=24)
    )


def test_intermediate_key_cache_is_mtime_keyed(env):
    key_path = env.pki.ca_dir / "intermediate_ca.key"
    k1 = pki_mod._get_intermediate_key_cached(env.manager, key_path)
    k2 = pki_mod._get_intermediate_key_cached(env.manager, key_path)
    assert k1 is k2
    assert env.manager.load_calls == 1
    import os

    st = key_path.stat()
    os.utime(key_path, (st.st_atime, st.st_mtime + 10))
    k3 = pki_mod._get_intermediate_key_cached(env.manager, key_path)
    assert k3 is not k1
    assert env.manager.load_calls == 2
    pki_mod.clear_intermediate_key_cache()
    pki_mod._get_intermediate_key_cached(env.manager, key_path)
    assert env.manager.load_calls == 3


def test_intermediate_key_cache_stat_failure_falls_through(env, tmp_path):
    with pytest.raises(FileNotFoundError):
        pki_mod._get_intermediate_key_cached(env.manager, tmp_path / "absent.key")
    assert env.manager.load_calls == 1
