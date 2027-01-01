import importlib
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

rg = importlib.import_module("api.network.dns_filter.rpz_generator")


@pytest.fixture
def gen(tmp_path, monkeypatch):
    async def _write(path, content, **kw):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(content, newline="\n")
        return True

    monkeypatch.setattr(rg, "_atomic_write", _write)
    chown = AsyncMock()
    monkeypatch.setattr(rg, "priv_chown_async", chown)
    remove = AsyncMock()
    monkeypatch.setattr(rg, "priv_remove_async", remove)
    monkeypatch.setattr(rg, "UNBOUND_RPZ_CONF", str(tmp_path / "legacy.conf"))
    g = rg.RPZGenerator(str(tmp_path / "rpz"), ttl=60)
    g.chown, g.remove, g.tmp = chown, remove, tmp_path
    return g


async def test_initialize(gen, tmp_path):
    gen.chown.side_effect = PermissionError("doas")
    assert await gen.initialize() is True
    assert gen.rpz_directory.is_dir()
    (tmp_path / "blocker").write_text("file")
    bad = rg.RPZGenerator(str(tmp_path / "blocker" / "rpz"))
    assert await bad.initialize() is False


async def test_initialize_permission_denied(gen, monkeypatch):
    def _mkdir(*a, **k):
        raise PermissionError("root owned")

    monkeypatch.setattr(type(gen.rpz_directory), "mkdir", _mkdir)
    assert await gen.initialize() is False


async def test_generate_zone_and_count(gen):
    path = await gen.generate_zone_rpz(
        "trusted", {"a.example", "b.example", "bad entry"}, {"b.example"}
    )
    text = Path(path).read_text()
    assert "$TTL 60" in text and "a.example CNAME ." in text
    assert "b.example" not in text.split("; Blocked domains")[1]
    assert "; Rejected (D-COND-02 injection guard): 1" in text
    assert gen.rpz_exists("trusted")
    assert await gen.get_zone_domain_count("trusted") == 1
    assert await gen.get_zone_domain_count("missing") == 0
    assert await gen.generate_zone_rpz("../etc", {"x.example"}) is None
    gen.chown.side_effect = PermissionError("doas")
    assert (await gen.generate_empty_rpz("guest")).endswith("guest.rpz")


async def test_generate_failure_and_count_error(gen, monkeypatch):
    async def _fail(path, content, **kw):
        raise OSError("disk")

    monkeypatch.setattr(rg, "_atomic_write", _fail)
    assert await gen.generate_zone_rpz("z", {"a.example"}) is None
    assert await gen.update_unbound_config(["z"]) is False
    gen.rpz_directory.mkdir(parents=True)
    (gen.rpz_directory / "z.rpz").mkdir()
    assert gen._count_domains_sync("z") == 0


async def test_remove_and_config(gen, monkeypatch):
    assert await gen.remove_zone_rpz("none") is True
    gen.rpz_directory.mkdir(parents=True)
    (gen.rpz_directory / "z.rpz").write_text("x")
    assert await gen.remove_zone_rpz("z") is True
    gen.remove.assert_awaited_once()
    gen.remove.side_effect = OSError("denied")
    assert await gen.remove_zone_rpz("z") is False
    assert await gen.update_unbound_config(["b", "a"]) is True
    conf = Path(rg.UNBOUND_RPZ_CONF).read_text()
    assert conf.index('"a.rpz"') < conf.index('"b.rpz"')
    monkeypatch.setattr(rg, "_reload_unbound", AsyncMock(return_value=True))
    assert await gen.reload_unbound() is True
