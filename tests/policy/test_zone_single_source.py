import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
JS = ROOT / "router/api" / "static" / "js"
HARNESS = Path(__file__).with_name("zone_vocabulary_harness.js")


def test_canonical_zone_id_maps_legacy_spellings():
    from api.network.zones.models import DEFAULT_ZONE_ID, canonical_zone_id

    assert DEFAULT_ZONE_ID == "isolation"
    assert canonical_zone_id("isolated") == "isolation"
    assert canonical_zone_id("quarantine") == "isolation"
    assert canonical_zone_id(None) == "isolation"
    assert canonical_zone_id(" Guest ") == "guest"


def test_config_store_defaults_are_keyed_by_real_zone_ids():
    from api.infrastructure.configuration.config_store import (
        DEFAULT_ZONE_COLORS,
        DEFAULT_ZONE_LABELS,
    )
    from api.network.zones.models import ZoneType

    real = {z.value for z in ZoneType} | {"default"}
    assert set(DEFAULT_ZONE_COLORS) <= real
    assert set(DEFAULT_ZONE_LABELS) <= real
    assert "isolation" in DEFAULT_ZONE_COLORS and "isolation" in DEFAULT_ZONE_LABELS
    assert "isolated" not in DEFAULT_ZONE_COLORS


@pytest.mark.asyncio
async def test_get_zone_color_resolves_alias_and_legacy_store(monkeypatch):
    from api.infrastructure.configuration import config_store as cs

    store = cs.ConfigStore()
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value={"isolated": "#111111", "default": "#999999"})
    monkeypatch.setattr(store, "_get_db", AsyncMock(return_value=fake_db))

    assert await store.get_zone_color("isolation") == "#111111"
    assert await store.get_zone_color("isolated") == "#111111"
    assert await store.get_zone_color("quarantine") == "#111111"
    assert await store.get_zone_color("dmz") == "#999999"


@pytest.mark.asyncio
async def test_zone_labels_come_from_zone_manager(monkeypatch):
    from api.infrastructure.configuration import config_store as cs

    store = cs.ConfigStore()
    z1 = MagicMock(zone_id="isolation", zone_name="Kwarantanna")
    z2 = MagicMock(zone_id="guest", zone_name="Goście")
    with patch(
        "api.network.zones.manager.zone_manager.list_zones",
        AsyncMock(return_value=[z1, z2]),
    ):
        labels = await store.get_zone_labels()
        assert labels == {"isolation": "Kwarantanna", "guest": "Goście"}
        assert await store.get_zone_label("isolated") == "Kwarantanna"


@pytest.mark.asyncio
async def test_effective_policy_carries_policy_names():
    from api.network.dns_filter.category_manager import CategoryManager
    from api.network.dns_filter.models import (
        CategoryAction,
        CategoryRule,
        DomainCategory,
        DomainFilterPolicy,
        PolicyAssignment,
        PolicyAssignmentScope,
    )

    mgr = CategoryManager()
    zone_a = PolicyAssignment(
        policy_id="zp",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="guest",
        excluded_device_uuids=["dev-x"],
    )
    pol = DomainFilterPolicy(
        policy_id="zp",
        name="Guest policy",
        category_rules=[
            CategoryRule(category=DomainCategory.GAMES, action=CategoryAction.BLOCK)
        ],
    )

    async def _find(scope, zone_id, device_uuid, username):
        return zone_a if scope == PolicyAssignmentScope.ZONE else None

    with patch.object(
        mgr, "_find_assignment_for_target", side_effect=_find
    ), patch.object(
        mgr, "get_policy", side_effect=lambda pid: pol if pid == "zp" else None
    ):
        applied = await mgr.resolve_effective_policy(
            zone_id="guest", device_uuid="dev-y"
        )
        exempt = await mgr.resolve_effective_policy(
            zone_id="guest", device_uuid="dev-x"
        )

    assert applied.policy_names == {"zp": "Guest policy"}
    assert exempt.exempted_from == ["zp"]
    assert exempt.policy_names == {"zp": "Guest policy"}


@pytest.mark.asyncio
async def test_effective_policy_route_completes_device_context():
    from api.admin.routes import dns_categories as routes

    record = {"mac_address": "aa:bb:cc:dd:ee:ff"}
    with patch.object(routes, "db") as fake_db, patch.object(
        routes.zone_manager, "get_device_zone", AsyncMock(return_value="guest")
    ), patch(
        "api.devices.ownership.device_ownership_manager.get_device_owner",
        AsyncMock(return_value=("alice", "u-1")),
    ):
        fake_db.get = AsyncMock(return_value=record)
        zone_id, username = await routes._complete_device_context("DEV-1", None, None)
    assert (zone_id, username) == ("guest", "alice")


@pytest.mark.skipif(shutil.which("node") is None, reason="node required")
def test_config_options_zone_helpers_execute():
    result = subprocess.run(
        ["node", str(HARNESS), str(JS / "config-options.js")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    data = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in data, data
    c = data["cases"]
    assert c["default_zone"] == "isolation"
    assert c["canonical_isolated"] == "isolation"
    assert c["canonical_quarantine"] == "isolation"
    assert c["canonical_null"] == "isolation"
    assert c["canonical_mixed_case"] == "trusted"
    assert c["is_isolation_isolated"] is True
    assert c["is_isolation_isolation"] is True
    assert c["is_isolation_guest"] is False
    assert c["color_uncached_isolated"] == "#ef4444"
    assert c["tone_isolation"] == "red" and c["tone_unknown"] == "gray"
    assert c["css_key_isolation"] == "isolated" and c["css_key_guest"] == "guest"
    assert c["label_cached_isolated_alias"] == "Kwarantanna"
    assert c["color_cached_isolation"] == "#abcdef"


def test_no_page_compares_zone_to_legacy_literal():
    offenders = []
    for path in JS.glob("*.js"):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"zone\s*[!=]==\s*['\"]isolated['\"]", text):
            offenders.append(f"{path.name}:{text[: m.start()].count(chr(10)) + 1}")
    assert not offenders, offenders


def test_shared_policy_summary_is_the_only_policy_renderer():
    for name in ("devices-actions.js", "zone-manager.js", "users-access.js"):
        text = (JS / name).read_text(encoding="utf-8")
        assert "PolicySummary.mount(" in text.replace("?.", "."), name
        assert "effective-policy" not in text, name
    core = (JS / "core" / "policy-summary.js").read_text(encoding="utf-8")
    assert "/dns-filter/effective-policy" in core
    base = (ROOT / "router/api" / "templates" / "base.html").read_text(encoding="utf-8")
    assert "core/policy-summary.js" in base
