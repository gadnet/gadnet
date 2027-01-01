from __future__ import annotations


def test_pq_leaf_ext_conf_emits_san_and_drops_key_encipherment():
    from api.certificates.internal_ca import InternalCAManager

    conf = InternalCAManager._pq_leaf_ext_conf(
        "http://crl",
        "http://ocsp",
        "http://ca",
        ["DNS:admin-pq.gadnet", "DNS:gadnet.local", "IP:192.168.1.1"],
    )
    assert (
        "subjectAltName = DNS:admin-pq.gadnet, DNS:gadnet.local, IP:192.168.1.1" in conf
    )
    assert "keyUsage = critical, digitalSignature\n" in conf
    assert "keyEncipherment" not in conf


def test_pq_leaf_ext_conf_without_sans_omits_san_line():
    from api.certificates.internal_ca import InternalCAManager

    conf = InternalCAManager._pq_leaf_ext_conf(
        "http://crl", "http://ocsp", "http://ca", []
    )
    assert "subjectAltName" not in conf


def test_openssl_index_time_formats_iso_and_falls_back():
    from api.certificates.openssl_cli import _to_openssl_index_time

    assert _to_openssl_index_time("2026-06-21T12:34:56Z") == "260621123456Z"
    assert _to_openssl_index_time("2026-06-21T12:34:56+00:00") == "260621123456Z"
    assert _to_openssl_index_time(None) == "200001010000Z"
    assert _to_openssl_index_time("not-a-date") == "200001010000Z"
