from __future__ import annotations

import pytest

from api.network.infrastructure import lease_lookup

_LEASE_LINE = "1789000000 08:be:ac:00:53:87 192.168.1.76 admin-device *"


@pytest.fixture
def lease_dir(tmp_path, monkeypatch):

    async def _fake_priv_read(path, *, timeout=None):
        from pathlib import Path

        return Path(path).read_bytes()

    monkeypatch.setattr(
        "api.infrastructure.system.privileged.priv_read_async", _fake_priv_read
    )
    return tmp_path


def _point_at(monkeypatch, *paths):
    monkeypatch.setattr(
        lease_lookup, "lease_file_candidates", lambda: tuple(str(p) for p in paths)
    )


def test_default_candidates_cover_both_files_dnsmasq_writes():
    candidates = lease_lookup.lease_file_candidates()
    assert "/var/lib/dhcp/dhcpd.leases" in candidates
    assert "/var/lib/dhcp/dhcpd-gadnet-setup.leases" in candidates


def test_default_candidates_do_not_lead_with_the_path_nothing_writes():
    candidates = lease_lookup.lease_file_candidates()
    assert candidates[0] != "/var/lib/misc/dnsmasq.leases"
    assert len(candidates) > 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "filename",
    ["dhcpd.leases", "dhcpd-gadnet-setup.leases", "dnsmasq.leases"],
)
async def test_resolves_from_any_configured_lease_file(
    lease_dir, monkeypatch, filename
):
    present = lease_dir / filename
    present.write_text(_LEASE_LINE + "\n", encoding="utf-8")
    _point_at(
        monkeypatch,
        lease_dir / "dhcpd.leases",
        lease_dir / "dhcpd-gadnet-setup.leases",
        lease_dir / "dnsmasq.leases",
    )

    mac = await lease_lookup.resolve_mac_from_ip("192.168.1.76")
    assert mac == "08:be:ac:00:53:87"


@pytest.mark.asyncio
async def test_finalize_window_only_the_setup_instance_file_exists(
    lease_dir, monkeypatch
):
    setup_file = lease_dir / "dhcpd-gadnet-setup.leases"
    setup_file.write_text(_LEASE_LINE + "\n", encoding="utf-8")
    main_file = lease_dir / "dhcpd.leases"
    assert not main_file.exists()

    _point_at(monkeypatch, main_file, setup_file)

    assert await lease_lookup.resolve_mac_from_ip("192.168.1.76") == (
        "08:be:ac:00:53:87"
    )


@pytest.mark.asyncio
async def test_main_instance_wins_over_a_stale_setup_lease(lease_dir, monkeypatch):
    main_file = lease_dir / "dhcpd.leases"
    main_file.write_text(
        "1789000000 aa:aa:aa:aa:aa:aa 192.168.1.76 admin-device *\n", encoding="utf-8"
    )
    setup_file = lease_dir / "dhcpd-gadnet-setup.leases"
    setup_file.write_text(_LEASE_LINE + "\n", encoding="utf-8")

    _point_at(monkeypatch, main_file, setup_file)

    assert await lease_lookup.resolve_mac_from_ip("192.168.1.76") == "aa:aa:aa:aa:aa:aa"


@pytest.mark.asyncio
async def test_miss_names_the_paths_it_probed(lease_dir, monkeypatch, caplog):
    present = lease_dir / "dhcpd.leases"
    present.write_text(_LEASE_LINE + "\n", encoding="utf-8")
    absent = lease_dir / "dhcpd-gadnet-setup.leases"
    _point_at(monkeypatch, present, absent)

    with caplog.at_level("INFO"):
        assert await lease_lookup.resolve_mac_from_ip("192.168.1.99") is None

    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "192.168.1.99" in logged

    def _named(path) -> bool:
        return str(path) in logged or repr(str(path)) in logged

    assert _named(present), "the log must name the file it actually read"
    assert _named(absent), "the log must name the file it could not read"


@pytest.mark.asyncio
async def test_loopback_and_unknown_short_circuit(lease_dir, monkeypatch):
    _point_at(monkeypatch, lease_dir / "dhcpd.leases")
    for ip in ("", "unknown", "127.0.0.1", "::1"):
        assert await lease_lookup.resolve_mac_from_ip(ip) is None


@pytest.mark.asyncio
async def test_resolve_ips_for_mac_merges_across_files(lease_dir, monkeypatch):
    a = lease_dir / "dhcpd.leases"
    a.write_text(_LEASE_LINE + "\n", encoding="utf-8")
    b = lease_dir / "dhcpd-gadnet-setup.leases"
    b.write_text(
        "1789000000 08:BE:AC:00:53:87 192.168.1.7 admin-device *\n", encoding="utf-8"
    )
    _point_at(monkeypatch, a, b)

    ips = await lease_lookup.resolve_ips_for_mac("08:be:ac:00:53:87")
    assert ips == ["192.168.1.76", "192.168.1.7"]
