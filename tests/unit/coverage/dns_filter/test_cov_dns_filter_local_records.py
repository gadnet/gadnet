import importlib
from ipaddress import IPv4Address
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import fake_db  # noqa: F401

from api.core.config import SYSTEM_CONFIG

lr = importlib.import_module("api.network.dns_filter.local_records")
lm = importlib.import_module("api.network.dns_filter.local_records_models")


@pytest.fixture
def mgr(fake_db, tmp_path, monkeypatch):  # noqa: F811
    conf = tmp_path / "local.conf"
    monkeypatch.setattr(lr, "LOCAL_RECORDS_CONF", str(conf))

    async def _write(path, content, **kw):
        Path(path).write_text(content, newline="\n")
        return True

    monkeypatch.setattr(lr, "atomic_write", _write)
    monkeypatch.setattr(lr, "reload_unbound", AsyncMock(return_value=True))
    m = lr.LocalDnsManager()
    m.db, m.conf = fake_db, conf
    return m


def _record(domain="nas.lan", ip="192.168.1.50", **kw):
    return lm.LocalDnsRecord(domain=domain, ip=ip, created_by="admin", **kw)


async def test_crud_and_indexes(mgr):
    rec = _record(cert_serial=42, record_id="a0000000-0000-4000-8000-0000000000aa")
    await mgr.add_record(rec)
    assert (await mgr.get_by_domain("NAS.lan")).record_id == rec.record_id
    assert (await mgr.get_by_ip(IPv4Address("192.168.1.50"))).record_id == rec.record_id
    assert (await mgr.get_by_serial(42)).record_id == rec.record_id
    assert await mgr.get_by_serial(7) is None
    with pytest.raises(ValueError, match="already in use"):
        await mgr.add_record(_record())
    with pytest.raises(ValueError, match="already used"):
        await mgr.add_record(_record(domain="other.lan"))
    rec.auto_renew = False
    await mgr.update_record(rec)
    assert (await mgr.get_record(rec.record_id)).auto_renew is False
    with pytest.raises(ValueError, match="immutable"):
        await mgr.update_record(
            _record(domain="moved.lan").model_copy(update={"record_id": rec.record_id})
        )
    with pytest.raises(ValueError, match="does not exist"):
        await mgr.update_record(_record(domain="ghost.lan"))
    assert await mgr.delete_record(rec.record_id) is True
    assert await mgr.delete_record(rec.record_id) is False
    assert await mgr.get_by_domain("nas.lan") is None


async def test_corrupt_rows_and_bad_indexes(mgr):
    mgr.db.store["dns:local_record:bad"] = {"domain": "x"}
    assert await mgr.get_record("bad") is None
    mgr.db.store["dns:local_record:by_domain:nas.lan"] = {"nope": 1}
    assert await mgr.get_by_domain("nas.lan") is None
    mgr.db.store["dns:local_record:by_ip:10.0.0.1"] = "junk"
    assert await mgr.get_by_ip(IPv4Address("10.0.0.1")) is None


async def test_zone_file_rendering(mgr, monkeypatch):
    await mgr.regenerate_unbound_zone_file()
    assert "none configured" in mgr.conf.read_text()
    await mgr.add_record(_record(record_id="a0000000-0000-4000-8000-000000000001"))
    await mgr.add_record(
        _record(
            domain="cam.lan",
            ip="192.168.1.51",
            status="revoked",
            record_id="a0000000-0000-4000-8000-000000000002",
        )
    )
    assert await mgr.reload() is True
    text = mgr.conf.read_text()
    assert 'local-data: "nas.lan. IN A 192.168.1.50"' in text
    assert 'local-data: "nas.lan. 300 IN SOA localhost. nobody.invalid.' in text
    assert text.count('local-zone: "nas.lan." static') == 1
    assert "cam.lan" not in text
    monkeypatch.setattr(lr, "_local_dns_manager", None)
    assert lr.get_local_dns_manager() is lr.get_local_dns_manager()


async def test_record_with_id_starting_with_b_is_listed(mgr):
    rec = _record(record_id="b0000000-0000-4000-8000-000000000001")
    await mgr.add_record(rec)
    assert [r.record_id for r in await mgr.list_records()] == [rec.record_id]


async def test_render_skips_malformed_rows(mgr, monkeypatch):
    good = _record()
    weird = _record(domain="odd.lan", ip="192.168.1.60")
    monkeypatch.setattr(
        mgr,
        "list_records",
        AsyncMock(
            return_value=[
                good,
                weird.model_copy(update={"domain": "Bad Domain"}),
                weird.model_copy(update={"ip": "not-an-ip"}),
            ]
        ),
    )
    await mgr.regenerate_unbound_zone_file()
    text = mgr.conf.read_text()
    assert "nas.lan" in text and "Bad Domain" not in text and "not-an-ip" not in text


def test_local_domain_validation(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    assert lm._validate_local_domain("Printer.Home.Arpa.") == "printer.home.arpa"
    assert lm._validate_local_domain("nas.gadnet.local") == "nas.gadnet.local"
    for bad, msg in (
        (" ", "cannot be empty"),
        ("a" * 254, "too long"),
        ("bad_name!.lan", "Invalid domain"),
        ("nas", "Single-label"),
        ("admin.gadnet.lan", "reserved"),
        ("nas.com", "not allowed"),
    ):
        with pytest.raises(ValueError, match=msg):
            lm._validate_local_domain(bad)
    assert lm.is_reserved_router_hostname("") is False
    assert lm.is_reserved_router_hostname("*.gadnet.lan") is True
    assert lm.is_reserved_router_hostname("*.other.lan") is False
    assert lm._validate_extra_san("box.lan") == "box.lan"


@pytest.mark.parametrize("operation", ["add", "update", "delete"])
async def test_local_record_mutation_refuses_unavailable_durable_store(mgr, operation):
    rec = _record()
    await mgr.add_record(rec)
    before = {key: dict(value) for key, value in mgr.db.store.items()}
    mgr.db.redis_ok = False
    with pytest.raises(RuntimeError, match="not confirmed"):
        if operation == "add":
            await mgr.add_record(_record(domain="other.lan", ip="192.168.1.51"))
        elif operation == "update":
            rec.auto_renew = False
            await mgr.update_record(rec)
        else:
            await mgr.delete_record(rec.record_id)
    assert mgr.db.store == before


async def test_attach_and_move_address_preserves_certificate_and_restores_on_failure(
    mgr, monkeypatch
):
    first, second = IPv4Address("192.168.1.50"), IPv4Address("192.168.1.51")
    rec = _record(ip=None, cert_serial=42)
    await mgr.add_record(rec)
    await mgr.add_record(_record(domain="other.lan", ip=None))
    assert "dns:local_record:by_ip:None" not in mgr.db.store
    await mgr.change_address(rec, first)
    current = await mgr.get_by_ip(first)
    assert current.cert_serial == 42
    await mgr.change_address(current, second)
    assert await mgr.get_by_ip(first) is None
    assert (await mgr.get_by_ip(second)).record_id == rec.record_id
    assert "192.168.1.51" in mgr.conf.read_text()
    with pytest.raises(ValueError):
        await mgr.change_address(current, first)
    taken = _record(domain="camera.lan", ip=str(first))
    await mgr.add_record(taken)
    current = await mgr.get_by_ip(second)
    with pytest.raises(ValueError):
        await mgr.change_address(current, first)
    monkeypatch.setattr(lr, "reload_unbound", AsyncMock(side_effect=[False, True]))
    with pytest.raises(RuntimeError, match="activation"):
        await mgr.change_address(current, IPv4Address("192.168.1.52"))
    assert (await mgr.get_by_ip(second)).cert_serial == 42
    assert await mgr.get_by_ip(IPv4Address("192.168.1.52")) is None
    assert "192.168.1.52" not in mgr.conf.read_text()
