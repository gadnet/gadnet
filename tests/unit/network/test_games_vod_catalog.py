import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from api.admin.routes import internet_access as routes
from api.core.exceptions import HTTPValidationError
from api.network.internet_access import catalog as catalog_module
from api.network.internet_access.catalog import (
    catalog,
    choices,
    profile_id,
    selected_profiles,
    validate_services,
)
from api.network.internet_access.enforce import ProfileIndex
from api.network.internet_access.models import (
    InternetPolicy,
    InternetRule,
    InternetRuleInput,
)
from api.network.internet_access.planner import build_plan

MAC = "aa:bb:cc:dd:ee:01"


def device_rule(mac=MAC, **overrides):
    return InternetRule(
        **{
            "scope": "device",
            "target": mac,
            "mode": "games_vod",
            "services": ["netflix"],
            **overrides,
        }
    )


def test_catalog_has_distinct_services_and_source_records_without_shared_cloud_roots():
    doc = catalog()
    items = doc["services"]
    ids = {item["id"] for item in items}
    assert len(items) == len(ids)
    assert {
        "xbox",
        "steam",
        "playstation",
        "netflix",
        "skyshowtime",
        "player",
        "polsatboxgo",
    } <= ids
    assert sum(s["category"] == "gaming" for s in items) >= 16
    assert sum(s["category"] == "vod" for s in items) >= 32
    for service in items:
        assert service["sources"] and all(
            url.startswith("https://") for url in service["sources"]
        )
        assert not set(service["domains"]) & catalog_module._SHARED_ROOTS
        assert set(service.get("requires", [])) <= ids
    assert len({profile_id(sid) for sid in ids}) == len(ids)


def test_services_are_validated_and_system_dependencies_are_not_selectable():
    assert validate_services(["steam", "netflix", "steam"]) == ["steam", "netflix"]
    for bad in (["does-not-exist"], ["system-time"], ["https://example.com"]):
        with pytest.raises(ValueError):
            validate_services(bad)
    with pytest.raises(ValidationError):
        device_rule(services=["../netflix"])


def test_every_catalog_entry_can_be_compiled_into_valid_firewall_profiles():
    services = [item["id"] for item in choices()["services"]]
    plan = build_plan(
        InternetPolicy(rules=[device_rule(services=services)]), datetime.now(UTC)
    )
    assert len(plan.profiles) == 51
    assert len(plan.devices[MAC].profiles) == 51
    assert plan.devices[MAC].mode == "allowlist"


def test_selection_with_no_manual_profile_is_persisted_as_ids_only():
    rule = device_rule(services=["netflix", "netflix"])
    policy = InternetPolicy(rules=[rule])
    stored = policy.model_dump(mode="json")
    assert stored["profiles"] == []
    assert stored["rules"][0]["services"] == ["netflix"]
    assert "nflxvideo.net" not in json.dumps(stored)
    assert device_rule(mode="block_all").services == []


def test_only_selected_destinations_and_network_dependencies_are_allowed():
    plan = build_plan(InternetPolicy(rules=[device_rule()]), datetime.now(UTC))
    assert set(plan.profiles) == {
        profile_id(sid) for sid in ("netflix", "system-time", "system-connectivity")
    }
    index = ProfileIndex(plan.profiles)
    rule = plan.devices[MAC]
    assert index.allows(rule, host="video.nflxvideo.net", port=443)
    assert index.allows(rule, host="time.google.com", port=123)
    assert not index.allows(rule, host="time.google.com", port=443)
    assert not index.allows(rule, host="youtube.com", port=443)
    assert not index.allows(rule, host="arbitrary.cloudfront.net", port=443)
    assert not index.allows(rule, host="netflix.com.evil.example", port=443)


def test_many_devices_share_one_set_pair_per_service_and_parse_profiles_once():
    rules = [device_rule(mac=f"aa:bb:cc:dd:ee:{i:02x}") for i in range(1, 51)]
    with patch.object(
        catalog_module, "selected_profiles", wraps=selected_profiles
    ) as generate:
        plan = build_plan(InternetPolicy(rules=rules), datetime.now(UTC))
    generate.assert_called_once_with(["netflix"])
    assert len(plan.devices) == 50 and len(plan.profiles) == 3
    assert len({r.profiles for r in plan.devices.values()}) == 1


def test_unknown_or_missing_catalog_keeps_an_empty_restrictive_allowlist():
    policy = InternetPolicy(rules=[device_rule(services=["retired-service"])])
    plan = build_plan(policy, datetime.now(UTC))
    assert plan.devices[MAC].mode == "allowlist"
    assert plan.devices[MAC].profiles == ()
    with patch.object(
        catalog_module, "selected_profiles", side_effect=OSError("missing")
    ):
        plan = build_plan(InternetPolicy(rules=[device_rule()]), datetime.now(UTC))
    assert plan.devices[MAC].mode == "allowlist" and plan.devices[MAC].profiles == ()


def test_public_choices_do_not_send_full_domain_lists_to_the_browser():
    public = choices()
    assert len(public["services"]) == 48
    assert all(
        "domains" not in item and "ports" not in item for item in public["services"]
    )
    assert public["profile_names"][profile_id("netflix")] == "Netflix"


def test_catalog_is_cached_and_reloads_after_file_change(tmp_path, monkeypatch):
    path = tmp_path / "catalog.json"
    doc = json.loads(catalog_module.CATALOG_PATH.read_text())
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(catalog_module, "CATALOG_PATH", path)
    catalog_module._read_catalog.cache_clear()
    assert catalog() is catalog()
    first = catalog()
    doc["version"] = "updated-catalog-version"
    path.write_text(json.dumps(doc))
    assert catalog() is not first
    assert catalog()["version"] == "updated-catalog-version"
    catalog_module._read_catalog.cache_clear()


async def test_api_rejects_unknown_service_before_writing_policy():
    with patch.object(routes.service, "upsert_rule", AsyncMock()) as save:
        with pytest.raises(HTTPValidationError):
            await routes.put_internet_rule(
                InternetRuleInput(
                    scope="device", target=MAC, mode="games_vod", services=["missing"]
                ),
                current_user=None,
            )
        save.assert_not_awaited()


async def test_api_saves_catalog_services_without_creating_manual_profiles():
    saved = InternetPolicy(rules=[device_rule()])
    with (
        patch.object(
            routes.service, "upsert_rule", AsyncMock(return_value=saved)
        ) as save,
        patch.object(routes.service, "reconcile", AsyncMock(return_value="applied")),
        patch.object(routes.service, "status", AsyncMock(return_value={})),
        patch.object(routes.audit_logger, "log_security_event", AsyncMock()),
    ):
        response = await routes.put_internet_rule(
            InternetRuleInput(
                scope="device", target=MAC, mode="games_vod", services=["netflix"]
            ),
            current_user=SimpleNamespace(username="parent"),
        )
    assert response["applied"] is True
    assert response["rule"]["profiles"] == []
    assert response["rule"]["services"] == ["netflix"]
    assert save.await_args.args[0].services == ["netflix"]
