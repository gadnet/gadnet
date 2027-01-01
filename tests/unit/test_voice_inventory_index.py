from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.assistant_context import (
    Clarification,
    Inventory,
    complete_read_inventory,
    load_inventory,
)


def test_aliases_and_word_intersections_do_not_mix_unrelated_fields():
    inventory = Inventory(
        devices=[
            {
                "id": "first",
                "name": "Home",
                "hostname": "Phone",
                "ip": "192.0.2.1",
                "mac": "aa:bb:cc:dd:ee:ff",
            },
            {"id": "second", "name": "Home Phone", "hostname": "Pixel"},
        ]
    )
    assert inventory.resolve("device", "192.0.2.1", {})["id"] == "first"
    assert inventory.resolve("device", "AA-BB-CC-DD-EE-FF", {})["id"] == "first"
    assert inventory.resolve("device", "Home Phone", {})["id"] == "second"
    inventory.devices.append({"id": "third", "name": "HOME PHONE"})
    with pytest.raises(Clarification, match="Choose"):
        inventory.resolve("device", "Home Phone", {})


def test_newly_proposed_user_is_visible_after_the_index_has_been_used():
    inventory = Inventory(users=[{"id": "first", "name": "First"}])
    assert inventory.resolve("user", "first", {})["id"] == "first"
    inventory.users.append({"id": "second", "name": "Second"})
    assert inventory.resolve("user", "second", {})["name"] == "Second"


@pytest.mark.parametrize(
    ("name", "query"),
    [
        ("Ola Nowak", "Oli"),
        ("Ola Nowak", "Oli Nowak"),
        ("Ola Kowalska", "Oli Kowalskiej"),
        ("Michał Kowalski", "Michała Kowalskiego"),
        ("Marek Nowak", "Marka Nowaka"),
        ("Alicja Nowak", "Alicji"),
        ("Maja Nowak", "Mai"),
        ("Maria Nowak", "Marii"),
    ],
)
def test_read_only_account_inflection(name, query):
    inventory = Inventory(users=[{"id": "member", "name": name}])
    assert (
        inventory.resolve("user", query, {}, allow_account_inflection=True)["id"]
        == "member"
    )
    with pytest.raises(Clarification, match="Not found"):
        inventory.resolve("user", query, {})


def test_account_inflections_respect_ambiguity_and_exact_names():
    inventory = Inventory(
        users=[
            {"id": "one", "name": "Ola Nowak"},
            {"id": "two", "name": "Ola Kowalska"},
        ]
    )
    with pytest.raises(Clarification, match="Choose: Ola Nowak, Ola Kowalska"):
        inventory.resolve("user", "Oli", {}, allow_account_inflection=True)
    with pytest.raises(Clarification, match="Not found"):
        inventory.resolve(
            "user", "Oli Nowak Kowalskiej", {}, allow_account_inflection=True
        )
    inventory.users.append({"id": "oli", "name": "Olivier"})
    assert (
        inventory.resolve("user", "Oli", {}, allow_account_inflection=True)["id"]
        == "oli"
    )


def test_reused_index_returns_fresh_rows_and_invalidates_changed_addresses():
    old_row = {"id": "phone", "name": "Pixel", "ip": "192.0.2.1", "owner": "alex"}
    Inventory(devices=[old_row]).resolve("device", "phone", {})
    fresh = dict(old_row)
    assert Inventory(devices=[fresh]).resolve("device", "phone", {}) is fresh
    changed = {**fresh, "ip": "192.0.2.2", "owner": "jane"}
    current = Inventory(devices=[changed])
    assert current.resolve("device", "192.0.2.2", {}) is changed
    with pytest.raises(Clarification):
        current.resolve("device", "192.0.2.1", {})


def test_explicit_address_marks_the_requested_record_without_scanning_names():
    inventory = Inventory(
        devices=[
            {"id": "other", "name": "Laptop", "ip": "192.0.2.1"},
            {"id": "own", "name": "Pixel", "owner": "alex", "type": "phone"},
        ]
    )
    context = inventory.model_context(
        "Which zone contains 192.0.2.1?", {"device": "own"}, requester="alex"
    )
    assert context["devices"][0]["id"] == "other"
    assert context["devices"][0]["requested"] is True


def test_context_does_not_pad_owner_matches_with_unrelated_devices():
    inventory = Inventory(
        devices=[
            {
                "id": f"laptop{number}",
                "name": f"Laptop {number}",
                "owner": "other",
                "type": "laptop",
            }
            for number in range(100)
        ]
        + [{"id": "mine", "name": "Pixel", "owner": "alex", "type": "phone"}]
    )
    context = inventory.model_context("Where is my phone?", {}, requester="alex")
    assert [row["id"] for row in context["devices"]] == ["mine"]
    assert context["counts"]["devices"] == 101
    assert context["inventory_is_partial"] is True


@pytest.mark.asyncio
async def test_read_snapshot_avoids_unrelated_stores_and_lazily_loads_accounts(
    monkeypatch,
):
    from api.admin.routes import devices, users
    from api.auth.roles.store import role_store
    from api.devices.manager import device_manager
    from api.network.dns_filter.category_manager import category_manager
    from api.network.internet_access import service
    from api.network.zones.manager import zone_manager

    monkeypatch.setattr(
        device_manager,
        "get_all_devices",
        AsyncMock(
            return_value=[
                {"uuid": "phone", "mac_address": "02:00:00:00:00:01", "name": "Pixel"}
            ]
        ),
    )
    monkeypatch.setattr(
        zone_manager,
        "list_zones",
        AsyncMock(return_value=[SimpleNamespace(zone_id="trusted", name="Trusted")]),
    )
    monkeypatch.setattr(
        devices,
        "_with_owners",
        AsyncMock(side_effect=lambda rows: [{**row, "owner": "alex"} for row in rows]),
    )
    accounts = AsyncMock(
        return_value=[{"username": "alex", "display_name": "Alex", "roles": ["user"]}]
    )
    monkeypatch.setattr(users, "_fetch_all_users_batch", accounts)
    policies = AsyncMock(side_effect=AssertionError("Unrelated DNS policy lookup"))
    internet = AsyncMock(side_effect=AssertionError("Unrelated internet rule lookup"))
    roles = AsyncMock(side_effect=AssertionError("Unrelated role lookup"))
    monkeypatch.setattr(category_manager, "list_policies", policies)
    monkeypatch.setattr(service, "load_policy", internet)
    monkeypatch.setattr(role_store, "list_roles", roles)
    inventory = await load_inventory(read_only=True)
    assert inventory.devices[0]["owner"] == "alex"
    assert inventory.zones[0]["id"] == "trusted"
    await complete_read_inventory(inventory, {"get_device"})
    accounts.assert_not_awaited()
    await complete_read_inventory(inventory, {"list_users"})
    await complete_read_inventory(inventory, {"list_users"})
    accounts.assert_awaited_once()
    assert inventory.users[0]["id"] == "alex"
    policies.assert_not_awaited()
    internet.assert_not_awaited()
    roles.assert_not_awaited()
