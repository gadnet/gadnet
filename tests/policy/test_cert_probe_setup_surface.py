from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_system_conf_declares_the_probe_port_once():
    conf = _read("config/system.conf")
    assert conf.count('export CERT_PROBE_PORT="') == 1


def test_iptables_base_opens_the_probe_port_only_before_an_admin_exists():
    script = _read("router/system/init.d/iptables-base")
    assert "\r" not in script
    assert 'CERT_PROBE_PORT="${CERT_PROBE_PORT:-8444}"' in script
    stage1 = re.search(
        r'_ibn4 \$I v4in_008 "iifname \$L tcp dport \$\(nft_portset "80,8443,\$probe"\)" accept',
        script,
    )
    assert stage1, "Stage 1 br-lan accept must include $probe"
    post_admin = re.search(
        r'_ibn4 \$I v4in_008p "iifname \$L tcp dport \{ 80, 8443 \} \$portal_src" accept',
        script,
    )
    assert post_admin, "post-admin portal accept must stay 80,8443 only"
    assert "8444" not in script.replace("${CERT_PROBE_PORT:-8444}", "")


def test_setup_ap_opens_and_removes_the_same_port_list():
    src = _read("router/api/network/wireless/setup_ap.py")
    assert "_setup_lan_input_ports()" in src
    from api.network.wireless.setup_ap_nft import iface_rules

    rules = iface_rules("wlan0", "192.168.99.1", 8444)
    assert any(
        "tcp dport 8444 counter accept" in r and "gadnet:setup_ap:cert_probe" in r
        for r in rules["input"]
    )


def test_wizard_download_step_no_longer_calls_the_p12_a_backup():
    html = _read("router/api/templates/setup_certificate.html")
    for gone in (
        "Save Backup Key",
        "saved in this browser",
        "Download a backup file below",
        "will persist even after clearing browser cache",
    ):
        assert gone not in html, gone
    assert 'id="p12-installed-ack"' in html
    assert 'id="verify-install-btn" disabled' in html
    assert 'id="regenerate-cert-btn"' in html
    assert 'id="cert-probe-port"' in html
    assert "data-msg-keystore-not-installed=" in html


def test_install_guide_leads_with_the_phone_tabs():
    partial = _read(
        "router/api/templates/partials/client_cert_install_instructions.html"
    )
    android = partial.index('data-platform="android"')
    ios = partial.index('data-platform="ios"')
    windows = partial.index('data-platform="windows"')
    assert android < ios < windows
    assert "VPN &amp; app user certificate" in partial
    assert "Wi-Fi certificate" in partial


def test_wizard_js_has_no_indexeddb_key_store_and_probes_before_verifying():
    js = _read("router/api/static/js/setup-certificate.js")
    assert "KeyStorage" not in js
    assert "async function probeTlsCertificate()" in js
    assert "requestBody.tls_probe = probe" in js
    assert "data.keystore_verified === false" in js
    assert "responseData.error === 'certificate_not_verified'" in js
    assert "supersede: supersedeProof || undefined" in js


def test_certificate_required_page_explains_the_missing_chooser():
    html = _read("router/api/templates/verify_pin.html")
    assert "If no certificate chooser appeared" in html
    assert "mtls_enabled" in html
