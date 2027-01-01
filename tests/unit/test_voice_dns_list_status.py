import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.assistant_actions import execute, prepare
from api.admin.voice.assistant_context import Clarification, Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dns_list_status import scoped_dns_lists_snapshot
from api.admin.voice.panel_guide import answer
from api.admin.voice.status_reads import read_status
from api.browser import filter_lists
from api.core.database import db
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter import _storage
from api.network.dns_filter.manager import dns_filter_manager
from api.network.dns_filter.models import CustomDomainList, CustomListAssignment


@pytest.mark.asyncio
async def test_live_audit_detects_changed_preview_and_identity_with_equal_counts(
    monkeypatch,
):
    from scripts.audit.voice_coverage import (
        _check_dns_scope_data,
        _dns_audit_reference,
        _DnsAuditSubject,
    )

    subject = _DnsAuditSubject("zone", "family", "Family")
    rows = [
        CustomListAssignment(
            list_id="zone-list", scope="zone", zone_id="family", action="allow"
        ),
        CustomListAssignment(
            list_id="role-list", scope="role", role="family", action="allow"
        ),
    ]
    read = AsyncMock(return_value=[{"name": "  Family   allowlist  "}])
    monkeypatch.setattr(db, "mget_primary", read)
    evidence = await _dns_audit_reference(subject, rows)
    read.assert_awaited_once_with([DatabaseKeys.dns_custom_list_key("zone-list")])
    assert evidence["total"] == 1
    assert evidence["preview"][0]["name"] == "Family allowlist"

    def reply(data):
        return {"success": True, "details": {"results": [{"data": data}]}}

    _check_dns_scope_data(reply(evidence), evidence, "zone")
    with pytest.raises(ValueError, match=r"evidence differs \(scope\)"):
        _check_dns_scope_data(reply({**evidence, "scope": "role"}), evidence, "zone")
    wrong_preview = [{**evidence["preview"][0], "name": "Role allowlist"}]
    with pytest.raises(ValueError, match=r"evidence differs \(preview\)"):
        _check_dns_scope_data(
            reply({**evidence, "preview": wrong_preview}), evidence, "zone"
        )
    with pytest.raises(ValueError, match=r"evidence differs \(total\)"):
        _check_dns_scope_data(reply({**evidence, "total": True}), evidence, "zone")


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Jakie mam nazwane listy DNS?", "get_dns_named_lists"),
        ("Show named DNS lists", "get_dns_named_lists"),
        ("Ile mam przypisań list DNS?", "get_dns_list_assignments"),
        ("Show DNS list assignments by scope", "get_dns_list_assignments"),
        ("Pokaż listy filtrów GADNET Browser", "get_browser_filter_catalog"),
        ("Show GADNET Browser filter lists", "get_browser_filter_catalog"),
        ("Jakie filtry pobrał GADNET Browser?", "get_browser_filter_catalog"),
        (
            "Which GADNET Browser filter lists are downloaded?",
            "get_browser_filter_catalog",
        ),
    ],
)
def test_dns_list_read_intents(prompt, operation):
    command = quick_plan_request(prompt, "admin")
    assert command is not None and command.operation == operation


async def test_browser_filter_catalog_distinguishes_index_and_local_file(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(filter_lists, "lists_dir", lambda: tmp_path)
    index = tmp_path / "index.json"
    empty = await read_status("get_browser_filter_catalog", "en")
    assert empty.success and empty.details["cache_available"]
    assert empty.details["local_copy_count"] == 0

    record = {"sha256": "a" * 64, "size": 20}
    index.write_text(
        json.dumps(
            {"easylist": record, "easyprivacy": record, "ubo-resources": record}
        ),
        encoding="utf-8",
    )
    (tmp_path / "easylist.txt").write_text("private rule data", encoding="utf-8")
    (tmp_path / "ubo-resources.txt").write_text("private helper", encoding="utf-8")
    populated = await read_status("get_browser_filter_catalog", "pl")
    rows = {row["id"]: row for row in populated.details["lists"]}
    assert populated.success and populated.details["local_copy_count"] == 1
    assert rows["easylist"]["has_local_copy"] is True
    assert rows["easyprivacy"]["has_local_copy"] is False
    assert "ubo-resources" not in rows
    assert "private" not in populated.model_dump_json()
    assert "easylist" in populated.message and "easylist" not in populated.speech_text

    index.write_text('{"easylist": "private malformed record"}', encoding="utf-8")
    unknown = await read_status("get_browser_filter_catalog", "en")
    assert unknown.success and not unknown.details["cache_available"]
    assert unknown.details["local_copy_count"] is None
    assert all(row["has_local_copy"] is None for row in unknown.details["lists"])
    assert "could not be read" in unknown.message and "private" not in unknown.message


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie są ustawienia filtrów GADNET Browser?", "pl"),
        ("Where are GADNET Browser filter settings?", "en"),
    ],
)
def test_browser_filter_catalog_settings_guide(prompt, language):
    assert (
        answer(prompt, language)["details"]["navigation"]["path"]
        == "/admin/dns-filter#zones"
    )


@pytest.mark.parametrize(
    ("prompt", "name"),
    [
        ("Co jest na liście DNS «Szkoła i dom»?", "Szkoła i dom"),
        ("Pokaz szczegoly listy DNS Szkoła", "Szkoła"),
        ("Co zawiera lista DNS Szkoła?", "Szkoła"),
        ("What is on the DNS list «Home and School»?", "Home and School"),
        ("Show entries in DNS list School", "School"),
        ("Show DNS list School", "School"),
    ],
)
def test_named_list_detail_intent(prompt, name):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_dns_named_list_detail", name)


def test_named_list_detail_does_not_consume_a_following_wan_read():
    plan = quick_plan_request(
        "Co jest na liście DNS «Szkoła i dom», a następnie jaki jest adres WAN?",
        "admin",
    )
    assert [(step.operation, step.target) for step in plan.steps] == [
        ("get_dns_named_list_detail", "Szkoła i dom"),
        ("get_wan_address", None),
    ]


def test_named_list_detail_does_not_consume_a_second_quoted_target():
    plan = quick_plan_request(
        "Co jest na liście DNS «Szkoła» i Utwórz użytkownika «Nowa Osoba»", "admin"
    )
    assert [step.operation for step in plan.steps] == [
        "get_dns_named_list_detail",
        "create_user",
    ]
    assert plan.steps[0].target == "Szkoła"


@pytest.mark.asyncio
async def test_named_list_detail_reads_primary_entries_and_bounds_preview(monkeypatch):
    row = CustomDomainList(
        name="Szkoła Jan  Kowalski",
        list_type="whitelist",
        entry_type="keyword",
        domain_count=9,
    )
    raw = row.model_dump(mode="json")
    catalog = AsyncMock(return_value=[row])
    entries = [f"word {i}" for i in range(9)]
    redis_read = AsyncMock(return_value=[raw, entries])
    monkeypatch.setattr(dns_filter_manager, "list_custom_lists", catalog)
    monkeypatch.setattr(db, "mget_primary", redis_read)
    result = await read_status(
        "get_dns_named_list_detail", "pl", target="szkoła jan kowalski"
    )
    catalog.assert_awaited_once_with(primary_only=True)
    redis_read.assert_awaited_once_with(
        [
            DatabaseKeys.dns_custom_list_key(row.list_id),
            DatabaseKeys.dns_custom_list_domains_key(row.list_id),
        ]
    )
    assert result.success and result.details["preview_limited"]
    assert result.details["preview"] == entries[:8]
    assert result.details["entry_type"] == "keyword"
    assert result.details["default_action"] == "allow"
    assert "słowa kluczowe" in result.message and "word 8" not in result.message


@pytest.mark.asyncio
async def test_named_list_detail_requires_id_for_duplicate_names(monkeypatch):
    rows = [
        CustomDomainList(name=name, list_type="blacklist") for name in ("Home", "HOME")
    ]
    catalog = AsyncMock(return_value=rows)
    read = AsyncMock(return_value=[rows[1].model_dump(mode="json"), []])
    monkeypatch.setattr(dns_filter_manager, "list_custom_lists", catalog)
    monkeypatch.setattr(db, "mget_primary", read)
    ambiguous = await read_status("get_dns_named_list_detail", "en", target="Home")
    assert not ambiguous.success
    assert len(ambiguous.details["choices"]) == 2
    read.assert_not_awaited()
    exact = await read_status("get_dns_named_list_detail", "en", target=rows[1].list_id)
    catalog.assert_awaited_once_with(primary_only=True)
    assert exact.success and exact.details["name"] == "HOME"
    assert exact.details["entry_count"] == 0


@pytest.mark.asyncio
async def test_named_list_detail_distinguishes_unavailable_and_not_found(monkeypatch):
    row = CustomDomainList(name="Home", list_type="blacklist", domain_count=2)
    catalog = AsyncMock(side_effect=[[], [row], OSError("private DB failure")])
    read = AsyncMock(return_value=[row.model_dump(mode="json"), None])
    monkeypatch.setattr(dns_filter_manager, "list_custom_lists", catalog)
    monkeypatch.setattr(db, "mget_primary", read)
    missing, partial, failed = [
        await read_status("get_dns_named_list_detail", "en", target="Home")
        for _ in range(3)
    ]
    assert not any(result.success for result in (missing, partial, failed))
    assert "No saved DNS list" in missing.message
    assert partial.message == failed.message and "unavailable" in failed.message
    assert "private DB failure" not in failed.message
    read.assert_awaited_once()


@pytest.mark.asyncio
async def test_primary_named_list_reads_legacy_inline_entries(monkeypatch):
    row = CustomDomainList(name="Home", list_type="blacklist")
    data = row.model_dump(mode="json", exclude={"domain_count"})
    data["domains"] = ["example.test"]
    monkeypatch.setattr(db, "mget_primary", AsyncMock(return_value=[data, None]))
    monkeypatch.setattr(db, "absence_confirmed_primary", AsyncMock(return_value=True))
    result = await read_status("get_dns_named_list_detail", "en", target=row.list_id)
    assert result.success and result.details["entry_count"] == 1
    assert result.details["preview"] == ["example.test"]


@pytest.mark.asyncio
async def test_primary_named_list_does_not_count_an_unreadable_key_as_empty(
    monkeypatch,
):
    row = CustomDomainList(name="Home", list_type="blacklist")
    monkeypatch.setattr(
        db, "mget_primary", AsyncMock(return_value=[row.model_dump(mode="json"), None])
    )
    absent = AsyncMock(return_value=False)
    monkeypatch.setattr(db, "absence_confirmed_primary", absent)
    result = await read_status("get_dns_named_list_detail", "en", target=row.list_id)
    assert not result.success and "unavailable" in result.message
    absent.assert_awaited_once_with(
        DatabaseKeys.dns_custom_list_domains_key(row.list_id)
    )


@pytest.mark.parametrize(
    ("prompt", "scope", "name"),
    [
        ("Jakie listy DNS ma strefa Goście?", "zone", "Goście"),
        ("What DNS lists are assigned to the zone Guest?", "zone", "Guest"),
        ("Pokaz przypisania list DNS dla urzadzenia Laptop", "device", "Laptop"),
        ("Show DNS lists for device «Family Tablet»", "device", "Family Tablet"),
        ("Jakie listy DNS ma konto Ani?", "user", "Ani"),
        ("Check DNS lists for account Anna", "user", "Anna"),
        ("Pokaż przypisania list DNS dla roli Dzieci", "role", "Dzieci"),
        ("What DNS lists are assigned to role Children?", "role", "Children"),
        (
            "Które listy DNS przypisano bezpośrednio w strefie gościnnej?",
            "zone",
            "gościnnej",
        ),
        ("Which DNS lists were assigned directly to the Guest zone?", "zone", "Guest"),
        ("Jakie listy DNS zapisano dla roli Rodziny?", "role", "Rodziny"),
        ("Which DNS lists have been saved for the Family role?", "role", "Family"),
        ("What DNS lists are saved on the «Tablet» device?", "device", "Tablet"),
        ("Jakie listy DNS są zapisane na koncie Ani?", "user", "Ani"),
        (
            "Which DNS lists were configured for the account «Anna Role»?",
            "user",
            "Anna Role",
        ),
        (
            "Which DNS lists were configured for the «Anna Role» account?",
            "user",
            "Anna Role",
        ),
    ],
)
def test_scoped_intent(prompt, scope, name):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.scope, command.target) == (
        "get_scoped_dns_list_assignments",
        scope,
        name,
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "Which effective DNS lists are inherited by the Guest zone?",
        "Which DNS lists were assigned directly to the Guest?",
        "Which DNS lists are saved for the role Family device?",
        "Które listy DNS są faktycznie stosowane dla roli Rodziny?",
    ],
)
def test_scoped_saved_assignment_parser_leaves_ambiguous_intent_for_planner(prompt):
    from api.admin.voice.intent import quick_read_request

    assert quick_read_request(prompt, "admin") is None


@pytest.mark.asyncio
async def test_scoped_saved_assignment_resolves_inflected_role_and_preserves_ambiguity():
    command = quick_plan_request("Jakie listy DNS zapisano dla roli Rodziny?", "admin")
    assert command is not None
    operator = SimpleNamespace(username="admin")
    unique = Inventory(roles=[{"id": "family", "name": "Rodzina"}])
    step = await prepare(command, unique, {}, None, operator)
    assert step.params["scope"] == "role"
    assert step.params["target"] == "family"
    ambiguous = Inventory(roles=[*unique.roles, {"id": "other", "name": "Rodzina"}])
    with pytest.raises(Clarification, match="Choose"):
        await prepare(command, ambiguous, {}, None, operator)


@pytest.mark.asyncio
async def test_scoped_account_read_uses_resolved_username_and_primary_redis(
    monkeypatch,
):
    account = {"id": "anna", "name": "Ania"}
    row = CustomListAssignment(
        list_id="one", scope="user", username="anna", action="allow"
    )
    reads = AsyncMock(return_value=[row])
    labels = AsyncMock(return_value=[{"name": " School channels "}])
    monkeypatch.setattr(dns_filter_manager, "list_assignments", reads)
    monkeypatch.setattr(db, "mget_primary", labels)
    command = quick_plan_request("Jakie listy DNS ma konto Ani?", "admin")
    user = SimpleNamespace(username="admin")
    inventory = Inventory(users=[account])
    step = await prepare(command, inventory, {}, None, user, language="pl")
    result = await execute(step, inventory, None, user, language="pl")
    reads.assert_awaited_once_with("user", "anna", primary_only=True)
    labels.assert_awaited_once_with([DatabaseKeys.dns_custom_list_key("one")])
    assert result["success"]
    assert "School channels (włączone)" in result["message"]
    assert result["data"]["preview"][0]["action"] == "allow"
    assert "username" not in result["data"] and "target" not in result["data"]


@pytest.mark.asyncio
async def test_scoped_device_matches_uuid_and_mac_with_one_scan(monkeypatch):
    uuid = "00000000-0000-4000-8000-000000000001"
    mac = "02:00:00:00:00:01"
    rows = [
        CustomListAssignment(
            list_id="one", scope="device", device_uuid=uuid, action="allow"
        ),
        CustomListAssignment(
            source_id="feed",
            scope="device",
            device_uuid=mac,
            action="block",
            enabled=False,
        ),
        CustomListAssignment(
            list_id="two",
            scope="device",
            device_uuid="02:00:00:00:00:02",
            action="block",
        ),
    ]
    reads = AsyncMock(return_value=rows)
    labels = AsyncMock(return_value=[{"name": "Named list"}, None])
    monkeypatch.setattr(dns_filter_manager, "list_assignments", reads)
    monkeypatch.setattr(db, "mget_primary", labels)
    result = await scoped_dns_lists_snapshot(
        "Laptop", "device", uuid, "en", mac=mac.upper()
    )
    reads.assert_awaited_once_with("device", primary_only=True)
    assert result.success and result.details["total"] == 2
    assert result.details["disabled"] == 1
    assert result.details["preview"][1]["kind"] == "feed"
    assert not result.details["names_available"]
    assert "Named list (enabled)" in result.message and "unavailable" in result.message


@pytest.mark.asyncio
async def test_scoped_read_distinguishes_empty_from_failure(monkeypatch):
    rows = AsyncMock(side_effect=[[], OSError("private DB failure")])
    labels = AsyncMock()
    monkeypatch.setattr(dns_filter_manager, "list_assignments", rows)
    monkeypatch.setattr(db, "mget_primary", labels)
    empty = await scoped_dns_lists_snapshot("Guest", "zone", "guest", "en")
    failed = await scoped_dns_lists_snapshot("Children", "role", "children", "en")
    assert empty.success and empty.details["total"] == 0
    assert not failed.success and "unavailable" in failed.message
    assert "private DB failure" not in failed.message
    labels.assert_not_awaited()


@pytest.mark.asyncio
async def test_scoped_device_asks_when_device_name_is_ambiguous():
    command = quick_plan_request("Show DNS lists for device Laptop", "admin")
    inventory = Inventory(
        devices=[
            {
                "id": f"02:00:00:00:00:0{i}",
                "mac": f"02:00:00:00:00:0{i}",
                "name": "Laptop",
            }
            for i in (1, 2)
        ]
    )
    with pytest.raises(Clarification):
        await prepare(command, inventory, {}, None, SimpleNamespace(username="admin"))


@pytest.mark.parametrize(
    ("language", "prompt", "fragment"),
    [
        ("pl", "Gdzie dodam nazwaną listę DNS?", "subtab-named-lists"),
        ("en", "Where can I create a named DNS list?", "subtab-named-lists"),
        ("pl", "Gdzie zmienię przypisanie listy DNS?", "subtab-assignments"),
        ("en", "Where can I manage DNS list assignments?", "subtab-assignments"),
    ],
)
def test_dns_list_manage_intents_link_to_the_panel(language, prompt, fragment):
    result = answer(prompt, language)
    assert result is not None
    assert result["details"]["navigation"]["path"] == f"/admin/dns-filter#{fragment}"


@pytest.mark.asyncio
async def test_named_list_summary_reports_types_and_bounds_preview(monkeypatch):
    rows = [
        CustomDomainList(name=f"List {index}", list_type="blacklist")
        for index in range(8)
    ]
    rows.insert(
        0,
        CustomDomainList(
            name="Allowed channels", list_type="whitelist", entry_type="youtube_channel"
        ),
    )
    read = AsyncMock(return_value=rows)
    monkeypatch.setattr(dns_filter_manager, "list_custom_lists", read)
    result = await read_status("get_dns_named_lists", "en")
    read.assert_awaited_once_with(primary_only=True)
    assert result.success
    assert result.details["total"] == 9
    assert result.details["by_entry_type"] == {"domain": 8, "youtube_channel": 1}
    assert result.details["browser_entry_lists"] == 1
    assert result.details["default_allow"] == 1
    assert result.details["preview_limited"]
    assert len(result.details["preview"]) == 8
    assert "Allowed channels" in result.message and "List 7" not in result.message


@pytest.mark.asyncio
async def test_assignment_summary_distinguishes_scopes_sources_and_failures(
    monkeypatch,
):
    rows = [
        CustomListAssignment(
            list_id="named", scope="zone", zone_id="guest", action="allow"
        ),
        CustomListAssignment(
            source_id="feed",
            scope="role",
            role="children",
            action="block",
            enabled=False,
        ),
    ]
    read = AsyncMock(side_effect=[rows, [], OSError("private DB error")])
    monkeypatch.setattr(dns_filter_manager, "list_assignments", read)
    result = await read_status("get_dns_list_assignments", "pl")
    read.assert_awaited_once_with(primary_only=True)
    assert result.success and result.details["total"] == 2
    assert result.details["source_assignments"] == 1
    assert result.details["named_list_assignments"] == 1
    assert result.details["by_scope"]["zone"] == {"enabled": 1, "disabled": 0}
    assert result.details["by_scope"]["role"] == {"enabled": 0, "disabled": 1}
    empty = await read_status("get_dns_list_assignments", "en")
    assert empty.success and empty.details["total"] == 0
    failed = await read_status("get_dns_list_assignments", "en")
    assert not failed.success and not failed.details
    assert "unavailable" in failed.message and "private DB error" not in failed.message


@pytest.mark.asyncio
async def test_confirmed_catalog_scan_counts_repeated_keys_once(monkeypatch):
    key = "dns:custom_list:one"
    scan = AsyncMock(side_effect=[(9, [key, key]), (0, [key])])
    read = AsyncMock(
        return_value=[{"list_id": "one", "name": "One", "list_type": "blacklist"}]
    )
    monkeypatch.setattr(_storage.db, "scan_primary", scan)
    monkeypatch.setattr(_storage.db, "mget_primary", read)
    result = await dns_filter_manager.list_custom_lists(primary_only=True)
    assert [row.list_id for row in result] == ["one"]
    read.assert_awaited_once_with([key])
