from fnmatch import fnmatchcase
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter import _storage


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Ile mam kategorii DNS?", "get_dns_category_statistics"),
        (
            "Ile wpisów domenowych na listach kategorii DNS?",
            "get_dns_category_statistics",
        ),
        ("How many DNS category sources do we have?", "get_dns_category_statistics"),
        ("Ile mam polityk DNS?", "get_dns_policy_statistics"),
        ("How many DNS policy templates are there?", "get_dns_policy_statistics"),
        ("How many DNS policy assignments are there?", "get_dns_policy_statistics"),
        ("List DNS policies", "list_policies"),
    ],
)
def test_catalog_statistics_intents(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        ("Jakie są kategorie DNS?", "get_dns_categories", None),
        ("List available DNS categories", "get_dns_categories", None),
        ("Pokaż źródła kategorii DNS", "get_dns_category_sources", None),
        ("Show DNS category sources", "get_dns_category_sources", None),
        ("Źródła kategorii DNS Hazard", "get_dns_category_sources", "Hazard"),
        ("Sources for DNS category Gambling", "get_dns_category_sources", "Gambling"),
        ("Co zawiera kategoria DNS Hazard?", "get_dns_category_detail", "Hazard"),
        (
            "Show details for the DNS category Gambling",
            "get_dns_category_detail",
            "Gambling",
        ),
        (
            "Szczegóły źródła kategorii DNS «CERT»",
            "get_dns_category_source_detail",
            "CERT",
        ),
        (
            "Show details for the DNS category source «CERT»",
            "get_dns_category_source_detail",
            "CERT",
        ),
        ("Jakie mam subskrypcje DNS?", "get_dns_subscribed_sources", None),
        ("Show DNS subscriptions", "get_dns_subscribed_sources", None),
        ("Stan subskrypcji DNS «CERT»", "get_dns_subscribed_source_detail", "CERT"),
        (
            "Dlaczego subskrypcja DNS «CERT» się nie odświeża?",
            "get_dns_subscribed_source_detail",
            "CERT",
        ),
        (
            "Why didn't the DNS subscription «CERT» refresh?",
            "get_dns_subscribed_source_detail",
            "CERT",
        ),
        (
            "Status of the DNS subscription «CERT»",
            "get_dns_subscribed_source_detail",
            "CERT",
        ),
    ],
)
def test_category_read_intents(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)


def test_unquoted_category_does_not_consume_the_next_command():
    plan = quick_plan_request(
        "Co zawiera kategoria DNS Hazard; Jaki jest adres WAN?", "admin"
    )
    assert [(step.operation, step.target) for step in plan.steps] == [
        ("get_dns_category_detail", "Hazard"),
        ("get_wan_address", None),
    ]


@pytest.mark.parametrize(
    ("prompt", "operation", "target"),
    [
        (
            "Szczegóły polityki DNS «Rodzina i dom»",
            "get_dns_policy_detail",
            "Rodzina i dom",
        ),
        ("Show details for the DNS policy «Family»", "get_dns_policy_detail", "Family"),
        ("Pokaż przypisania polityk DNS", "get_dns_policy_assignments", None),
        (
            "Show assignments for the DNS policy «Family»",
            "get_dns_policy_assignments",
            "Family",
        ),
        (
            "Pokaż przypisania polityki DNS Rodzina",
            "get_dns_policy_assignments",
            "Rodzina",
        ),
        (
            "Pokaż przypisania polityk DNS do stref",
            "get_dns_policy_scope_assignments",
            "zone",
        ),
        (
            "Show DNS policy assignments for all clients",
            "get_dns_policy_scope_assignments",
            "all",
        ),
    ],
)
def test_policy_read_intents(prompt, operation, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (operation, target)


@pytest.fixture
def primary_catalog(monkeypatch):
    records = {
        "dns:category_source:one": {
            "source_id": "one",
            "category": "malware",
            "name": "Private source label",
            "source_url": "https://example.test/one",
            "domain_count": 10,
        },
        "dns:category_source:two": {
            "source_id": "two",
            "category": "malware",
            "name": "Disabled feed",
            "source_url": "https://example.test/two",
            "enabled": False,
            "domain_count": 100,
        },
        "dns:policy:one": {"policy_id": "one", "name": "Policy"},
        "dns:policy:template": {
            "policy_id": "template",
            "name": "Template",
            "is_template": True,
        },
        "dns:policy_assignment:role": {
            "assignment_id": "role",
            "policy_id": "one",
            "scope": "role",
            "role": "private-role",
        },
        "dns:policy_assignment:all": {
            "assignment_id": "all",
            "policy_id": "one",
            "scope": "all",
            "enabled": False,
        },
    }

    async def scan(*, cursor, match, count):
        assert count == 500
        keys = [key for key in records if fnmatchcase(key, match)]
        if cursor == 0:
            return (1, keys)
        return (0, keys[:1])

    backend = SimpleNamespace(
        scan_primary=AsyncMock(side_effect=scan),
        mget_primary=AsyncMock(
            side_effect=lambda keys: [records.get(key) for key in keys]
        ),
        absence_confirmed_primary=AsyncMock(side_effect=lambda key: key not in records),
        scan=AsyncMock(side_effect=AssertionError("non-primary scan")),
        mget=AsyncMock(side_effect=AssertionError("non-primary read")),
    )
    monkeypatch.setattr(_storage, "db", backend)
    monkeypatch.setattr(
        import_module("api.network.dns_filter.category_manager"), "db", backend
    )
    return records, backend


async def test_dns_subscription_views_read_primary_only_and_hide_provider_secrets(
    primary_catalog, monkeypatch
):
    records, backend = primary_catalog
    monkeypatch.setattr(import_module("api.network.dns_filter.manager"), "db", backend)
    source_id = "00000000-0000-4000-8000-000000000001"
    key = DatabaseKeys.dns_list_source_key(source_id)
    records[key] = {
        "source_id": source_id,
        "name": "Office list",
        "url": "https://provider.example/list?credential=private-token",
        "last_error": "remote error with private-token",
        "last_error_code": "checksum",
        "last_refresh": "2026-03-01T10:00:00+00:00",
        "last_attempt": "2026-03-01T11:00:00+00:00",
        "domain_count": 250,
        "api_key_secret_ref": "primary-provider-private-reference",
        "status": "error",
    }
    original_detail = await read_status(
        "get_dns_subscribed_source_detail", "en", target=source_id
    )
    assert original_detail.success
    backend.scan_primary.assert_not_awaited()
    backend.mget_primary.assert_awaited_once_with([key])
    assert original_detail.details["last_refresh"].startswith("2026-03-01T10:")
    assert original_detail.details["last_attempt"].startswith("2026-03-01T11:")
    assert original_detail.details["last_recorded_entries"] == 250
    assert "checksum did not match" in original_detail.message

    listed = await read_status("get_dns_subscribed_sources", "pl")
    assert listed.success and listed.details["total"] == 1
    assert listed.details["with_refresh_error"] == 1
    assert listed.details["preview"][0]["name"] == "Office list"
    assert all(
        secret not in (listed.model_dump_json() + original_detail.model_dump_json())
        for secret in (
            "https://",
            "private-token",
            "primary-provider-private-reference",
        )
    )

    records[key]["last_attempt"] = "2026-03-01T12:00:00+00:00"
    by_name = await read_status(
        "get_dns_subscribed_source_detail", "en", target="Office list"
    )
    assert by_name.details["last_attempt"].startswith("2026-03-01T12:")
    other_id = "00000000-0000-4000-8000-000000000002"
    other = DatabaseKeys.dns_list_source_key(other_id)
    records[other] = {**records[key], "source_id": other_id, "name": "OFFICE LIST"}
    ambiguous = await read_status(
        "get_dns_subscribed_source_detail", "en", target="Office list"
    )
    assert not ambiguous.success and "Several subscriptions" in ambiguous.message
    records[other] = {"name": "Broken subscription"}
    unavailable = await read_status("get_dns_subscribed_sources", "en")
    assert not unavailable.success and unavailable.details == {}
    del records[key], records[other]
    empty = await read_status("get_dns_subscribed_sources", "en")
    assert empty.success and empty.details["total"] == 0
    backend.scan.assert_not_awaited()
    backend.mget.assert_not_awaited()


async def test_dns_category_catalog_and_sources_use_primary_metadata(primary_catalog):
    _, backend = primary_catalog
    result = await read_status("get_dns_categories", "pl")
    assert result.success and result.details["total"] == len(
        result.details["categories"]
    )
    malware = next(
        row for row in result.details["categories"] if row["id"] == "malware"
    )
    assert malware["name"] == "Złośliwe oprogramowanie"
    assert (malware["last_recorded_entries"], malware["enabled_sources"]) == (10, 1)
    sources = await read_status("get_dns_category_sources", "en", target="Malware")
    assert (
        sources.success
        and sources.details["total"] == 2
        and sources.details["enabled"] == 1
    )
    assert "https://" not in sources.model_dump_json()
    empty = await read_status("get_dns_category_sources", "pl", target="Hazard")
    assert empty.success and empty.details["total"] == 0
    assert backend.mget.await_count == 0


async def test_dns_category_details_deduplicate_enabled_saved_domains(primary_catalog):
    records, backend = primary_catalog
    records["dns:category_source:three"] = {
        **records["dns:category_source:one"],
        "source_id": "three",
        "name": "Third feed",
    }
    key = DatabaseKeys.dns_category_domains_key
    records[key("malware", "one")] = ["first.example", "shared.example"]
    records[key("malware", "three")] = ["last.example", "shared.example"]
    records[key("malware", "two")] = ["excluded.example"]
    result = await read_status("get_dns_category_detail", "en", target="Malware")
    assert result.success and result.details["unique_domains"] == 3
    assert set(result.details["sample_domains"]) == {
        "first.example",
        "last.example",
        "shared.example",
    }
    assert backend.scan_primary.await_count == 2
    assert backend.mget_primary.await_args.args == (
        [key("malware", "one"), key("malware", "three")],
    )
    del records[key("malware", "three")]
    partial = await read_status("get_dns_category_detail", "en", target="Malware")
    assert partial.success and "unique_domains" not in partial.details
    assert "domain set is unavailable" in partial.message


async def test_dns_source_detail_reports_failure_flag_without_url_or_raw_error(
    primary_catalog,
):
    records, _ = primary_catalog
    row = records["dns:category_source:one"]
    row["last_error"] = "private URL and remote error"
    row["last_refresh"] = "2026-03-01T10:00:00+00:00"
    result = await read_status(
        "get_dns_category_source_detail", "en", target="private source label"
    )
    assert result.success and result.details["last_refresh_error"]
    assert result.details["last_refresh"].startswith("2026-03-01T10:00")
    assert "private URL" not in result.model_dump_json()
    assert "https://" not in result.model_dump_json()
    unknown = await read_status(
        "get_dns_category_source_detail", "en", target="Missing"
    )
    assert not unknown.success and "No saved source" in unknown.message
    records["dns:category_source:two"]["name"] = row["name"].upper()
    ambiguous = await read_status(
        "get_dns_category_source_detail", "en", target=row["name"]
    )
    assert not ambiguous.success and "Several sources" in ambiguous.message


async def test_categories_count_stored_entries_on_each_read(primary_catalog):
    records, backend = primary_catalog
    result = await read_status("get_dns_category_statistics", "pl")
    assert result.success
    assert result.details["categories_in_catalog"] > 1
    assert result.details["categories_with_sources"] == 1
    assert result.details["sources"] == 2
    assert result.details["enabled_sources"] == 1
    assert result.details["last_recorded_domain_entries"] == 10
    assert "Private source label" not in result.model_dump_json()
    records["dns:category_source:one"]["domain_count"] = 20
    result = await read_status("get_dns_category_statistics", "en")
    assert result.details["last_recorded_domain_entries"] == 20
    assert backend.scan_primary.await_count == 4
    assert {call.kwargs["match"] for call in backend.scan_primary.await_args_list} == {
        "dns:category_source:*"
    }
    backend.mget.assert_not_awaited()


async def test_policy_counts_distinguish_all_scopes_and_templates(primary_catalog):
    _, backend = primary_catalog
    result = await read_status("get_dns_policy_statistics", "en")
    assert result.success
    assert result.details == {
        "total_policies": 2,
        "template_policies": 1,
        "zone_assignments": 0,
        "device_assignments": 0,
        "user_assignments": 0,
        "role_assignments": 1,
        "global_assignments": 1,
    }
    assert "private-role" not in result.model_dump_json()
    assert "disabled records" in result.message
    assert {call.kwargs["match"] for call in backend.scan_primary.await_args_list} == {
        "dns:policy:*",
        "dns:policy_assignment:*",
    }


async def test_named_dns_policy_reports_saved_detail_by_name_and_id(primary_catalog):
    records, _ = primary_catalog
    records["dns:policy:one"].update(
        allow_user_override=False,
        safe_search=True,
        custom_blacklist=["private.example"],
        category_rules=[
            {
                "category": "gambling",
                "action": "block",
                "schedule": {"monday": ["09:00-17:00"]},
            },
            {"category": "news", "action": "allow"},
        ],
    )
    named = await read_status("get_dns_policy_detail", "pl", target="policy")
    exact = await read_status("get_dns_policy_detail", "en", target="one")
    assert named.success and exact.success and named.details == exact.details
    assert named.details["by_action"] == {"block": 1, "allow": 1}
    assert named.details["scheduled_rules"] == 1
    assert named.details["rule_preview"][0]["schedule"]["monday"]
    assert named.details["safe_search"] and not named.details["allow_user_override"]
    assert "private.example" not in named.model_dump_json()
    records["dns:policy:template"]["name"] = "POLICY"
    duplicate = await read_status("get_dns_policy_detail", "en", target="Policy")
    assert not duplicate.success and "Several DNS policies" in duplicate.message


async def test_dns_policy_assignments_can_filter_by_policy_and_scope(primary_catalog):
    records, _ = primary_catalog
    records["dns:policy_assignment:zone"] = {
        "assignment_id": "zone",
        "policy_id": "template",
        "scope": "zone",
        "zone_id": "guest",
        "excluded_usernames": ["private-account"],
    }
    all_rows = await read_status("get_dns_policy_assignments", "en")
    assert all_rows.success and all_rows.details["total"] == 3
    assert all_rows.details["enabled"] == 2
    assert all_rows.details["by_scope"]["all"] == {"enabled": 0, "disabled": 1}
    assert "private-account" not in all_rows.model_dump_json()
    named = await read_status("get_dns_policy_assignments", "pl", target="Policy")
    assert named.success and named.details["total"] == 2
    assert named.details["policy"] == "Policy"
    scoped = await read_status("get_dns_policy_scope_assignments", "en", target="zone")
    assert scoped.success and scoped.details["total"] == 1
    assert scoped.details["preview"][0]["excluded_accounts"] == 1
    assert scoped.details["preview"][0]["target"] == "guest"
    empty = await read_status("get_dns_policy_scope_assignments", "en", target="device")
    assert empty.success and empty.details["total"] == 0


async def test_dns_policy_assignments_refuse_partial_assignment_reads(primary_catalog):
    _, backend = primary_catalog
    backend.mget_primary.side_effect = lambda keys: [None] * len(keys)
    result = await read_status("get_dns_policy_assignments", "en")
    assert not result.success and not result.details
    assert "unavailable" in result.message


@pytest.mark.parametrize(
    "operation", ["get_dns_category_statistics", "get_dns_policy_statistics"]
)
async def test_incomplete_redis_read_is_not_reported_as_empty(
    primary_catalog, operation
):
    _, backend = primary_catalog
    backend.mget_primary.side_effect = lambda keys: [None] * len(keys)
    result = await read_status(operation, "en")
    assert not result.success and not result.details
    assert "unavailable" in result.message
