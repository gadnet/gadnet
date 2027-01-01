from __future__ import annotations

from api.devices.device_fingerprint import compute_dhcp_fingerprint


def test_client_id_wins_and_is_stable():
    fp_a = compute_dhcp_fingerprint(
        mac="AA:BB:CC:DD:EE:01", client_id="duid-00010203abcd", hostname="iPhone"
    )
    fp_b = compute_dhcp_fingerprint(
        mac="F6:4D:59:11:22:33", client_id="duid-00010203abcd", hostname="phone"
    )
    assert fp_a and fp_a == fp_b


def test_client_id_that_echoes_mac_is_rejected():
    mac = "F6:4D:59:11:22:33"
    fp_echo = compute_dhcp_fingerprint(
        mac=mac, client_id="01:F6:4D:59:11:22:33", hostname="Michals-iPhone"
    )
    fp_composite = compute_dhcp_fingerprint(mac=mac, hostname="Michals-iPhone")
    assert fp_echo == fp_composite


def test_composite_falls_back_to_hostname_and_vendor():
    fp = compute_dhcp_fingerprint(
        mac="F6:4D:59:11:22:33",
        hostname="Michals-iPhone",
        vendor_class="Apple",
    )
    assert fp is not None
    fp2 = compute_dhcp_fingerprint(
        mac="02:00:00:00:00:99",
        hostname="Michals-iPhone",
        vendor_class="Apple",
    )
    assert fp == fp2


def test_identical_signals_produce_identical_hash():
    kwargs = {"mac": "F6:4D:59:11:22:33", "hostname": "desk-pc", "vendor_class": "x"}
    assert compute_dhcp_fingerprint(**kwargs) == compute_dhcp_fingerprint(**kwargs)


def test_no_usable_signal_returns_none():
    assert compute_dhcp_fingerprint(mac="F6:4D:59:11:22:33") is None
    assert (
        compute_dhcp_fingerprint(mac="F6:4D:59:11:22:33", hostname="android-1a2b")
        is None
    )
    assert (
        compute_dhcp_fingerprint(mac="F6:4D:59:11:22:33", hostname="localhost") is None
    )


def test_nic_vendor_alone_is_too_coarse():
    assert compute_dhcp_fingerprint(mac="F6:4D:59:11:22:33", nic_vendor="Apple") is None


def test_raw_values_are_not_present_in_hash():
    fp = compute_dhcp_fingerprint(
        mac="F6:4D:59:11:22:33", client_id="secret-client-id-value"
    )
    assert fp is not None
    assert "secret-client-id-value" not in fp
    assert len(fp) == 64


def test_different_devices_get_different_fingerprints():
    fp1 = compute_dhcp_fingerprint(mac="A", hostname="alice-laptop")
    fp2 = compute_dhcp_fingerprint(mac="B", hostname="bob-laptop")
    assert fp1 and fp2 and fp1 != fp2
