from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
KNOBS = (
    "PKI_FQDN",
    "CRL_VALIDITY_DAYS",
    "CRL_REFRESH_HOURS",
    "OCSP_ENABLED",
    "CRL_CHECK_ENABLED",
    "MAX_CERT_LEDGER_SIZE_KB",
    "CERT_LEDGER_RETENTION_DAYS",
    "INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES",
    "INTERMEDIATE_CA_PERMITTED_IP_NETWORKS",
)


def test_system_conf_declares_every_pki_knob() -> None:
    conf = (REPO / "config/system.conf").read_text(encoding="utf-8")
    missing = [k for k in KNOBS if f"export {k}=" not in conf]
    assert missing == []


def test_pki_fqdn_defaults_to_pki_under_gadnet_hostname(monkeypatch) -> None:
    from api.core import config as cfg

    monkeypatch.delenv("ZT_PKI_FQDN", raising=False)
    sec = cfg.SecurityConfig()
    hostname = cfg._get_system_value("GADNET_HOSTNAME", "gadnet.local")
    configured = str(cfg._get_system_value("PKI_FQDN", "")).strip()
    expected = configured or f"pki.{hostname}"
    assert expected == sec.PKI_FQDN
    assert f"http://{expected}/pki" == sec.PKI_BASE_URL


def test_env_override_still_wins_for_developers(monkeypatch) -> None:
    from api.core import config as cfg

    monkeypatch.setenv("ZT_PKI_FQDN", "pki.dev.test")
    sec = cfg.SecurityConfig()
    assert sec.PKI_FQDN == "pki.dev.test"
    assert sec.PKI_BASE_URL == "http://pki.dev.test/pki"


def test_crl_and_ocsp_knobs_resolve_from_system_conf(monkeypatch) -> None:
    from api.core import config as cfg

    monkeypatch.delenv("ZT_OCSP_ENABLED", raising=False)
    monkeypatch.delenv("ZT_CRL_CHECK_ENABLED", raising=False)
    sec = cfg.SecurityConfig()
    assert cfg._get_system_value("CRL_VALIDITY_DAYS", 1, int) == sec.CRL_VALIDITY_DAYS
    assert cfg._get_system_value("CRL_REFRESH_HOURS", 12, int) == sec.CRL_REFRESH_HOURS
    assert sec.CRL_REFRESH_HOURS * 2 <= sec.CRL_VALIDITY_DAYS * 24
    assert sec.OCSP_ENABLED is True
    assert sec.CRL_CHECK_ENABLED is True
    assert sec.MAX_CERT_LEDGER_SIZE > sec.MAX_CERT_FILE_SIZE
    assert sec.CERT_LEDGER_RETENTION_DAYS >= 0
    assert isinstance(sec.INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES, list)
