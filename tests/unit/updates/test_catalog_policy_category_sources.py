from __future__ import annotations

import io
import tarfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter.ut1_parser import parse_ut1_archive
from api.updates.models import CatalogPolicy

UT1_HATE = "https://dsi.ut-capitole.fr/blacklists/download/agressif.tar.gz"
SB_PORN = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"


def _preset(**extra) -> CatalogPolicy:
    return CatalogPolicy(
        id="family-safe",
        name="Family safe",
        category_rules=[{"category": "violence", "action": "block"}],
        category_sources=[
            {
                "category": "violence",
                "name": "UT1 agressif",
                "url": UT1_HATE,
                "format": "ut1",
            },
            {
                "category": "adult",
                "name": "StevenBlack porn-only",
                "url": SB_PORN,
                "format": "hosts",
            },
            {
                "category": "no-such-category",
                "name": "x",
                "url": "https://example.org/x",
            },
        ],
        **extra,
    )


def test_an_older_preset_without_lists_still_parses():
    assert CatalogPolicy(id="plain-policy", name="P").category_sources == []


def test_a_list_must_be_https():
    with pytest.raises(ValueError):
        CatalogPolicy(
            id="plain-policy",
            name="P",
            category_sources=[
                {"category": "adult", "name": "x", "url": "http://a.example/x"}
            ],
        )


def _fake_store(monkeypatch):
    from api.updates import policy_catalog as pc

    store: dict = {}
    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=lambda k: store.get(k))
    fake_db.set = AsyncMock(side_effect=lambda k, v, **_: store.__setitem__(k, v))
    monkeypatch.setattr(pc, "db", fake_db)
    return pc, store


@pytest.mark.asyncio
async def test_installing_adds_the_lists_and_uninstalling_removes_only_its_own(
    monkeypatch,
):
    pc, store = _fake_store(monkeypatch)
    admin_owned = MagicMock(source_url=SB_PORN)
    created = []

    async def _create(request):
        created.append(request)
        return MagicMock(source_id=f"cs-{len(created)}")

    async def _list(category=None):
        return [admin_owned] if category.value == "adult" else []

    cm = MagicMock(
        create_policy=AsyncMock(return_value=MagicMock(policy_id="pol-1")),
        create_category_source=AsyncMock(side_effect=_create),
        list_category_sources=AsyncMock(side_effect=_list),
        delete_policy=AsyncMock(),
        delete_category_source=AsyncMock(),
        get_policy=AsyncMock(return_value=None),
    )
    with patch("api.network.dns_filter.category_manager.category_manager", cm):
        await pc.install_policy(_preset(), installed_by="admin")
        assert [r.source_url for r in created] == [UT1_HATE]
        assert created[0].category.value == "violence"
        assert created[0].source_format.value == "ut1"

        assert await pc.uninstall("family-safe", removed_by="admin")
    cm.delete_category_source.assert_awaited_once_with("cs-1")


def _ut1_archive(members: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(f"blacklists/{name}/domains")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_a_full_ut1_archive_feeds_violence_from_agressif_only():
    archive = _ut1_archive({"agressif": "hate.example\n", "adult": "porn.example\n"})
    result = parse_ut1_archive(archive, {"violence"})
    assert result == {"violence": ["hate.example"]}


def test_the_mf_gambling_register_is_read_as_bare_lowercase_domains():
    from api.network.dns_filter.category_manager import parse_mf_register

    xml = """<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE Rejestr [<!ENTITY x "evil.example">]>
<Rejestr xmlns="http://www.hazard.mf.gov.pl/2017/03/21/">
  <PozycjaRejestru Lp="2"><AdresDomeny>www.rabOna-7681.com</AdresDomeny></PozycjaRejestru>
  <PozycjaRejestru Lp="3"><AdresDomeny>m.rabona-7681.com</AdresDomeny></PozycjaRejestru>
  <PozycjaRejestru Lp="4"><AdresDomeny> totaIcasino.nl </AdresDomeny></PozycjaRejestru>
  <PozycjaRejestru Lp="5"><AdresDomeny>&x;</AdresDomeny></PozycjaRejestru>
</Rejestr>"""
    assert parse_mf_register(xml) == ["rabona-7681.com", "totaicasino.nl"]


def test_a_list_in_a_format_this_router_lacks_is_skipped_not_fatal():
    policy = CatalogPolicy(
        id="family-safe",
        name="Family safe",
        category_sources=[
            {
                "category": "gambling",
                "name": "future",
                "url": "https://a.example/x",
                "format": "future_fmt",
            }
        ],
    )
    assert policy.category_sources[0].format == "future_fmt"
