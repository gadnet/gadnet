from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.voice import device_dns
from api.certificates.network.ip_binding import cert_ip_binding_manager
from api.devices.ownership import device_ownership_manager
from api.network.dns_filter.category_manager import category_manager, db
from api.network.dns_filter.models import DomainFilterPolicy, PolicyAssignment
from api.network.zones import manager


@pytest.mark.parametrize(
    ("language", "question"),
    [("pl", "Czy to przez DNS?"), ("en", "Is DNS the cause?")],
)
async def test_dns_cause_followup_with_a_domain_reads_the_request_peer(
    monkeypatch, language, question
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.routes import voice
    from api.admin.voice import assistant_session, status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    identifier = uuid4()
    admin, request = _fixture_admin_request(sid="dns-cause")
    reader = AsyncMock(
        return_value=ExecutionResult(
            action="get_client_dns_decision",
            success=False,
            message="No confirmed decision",
            speech_text="No confirmed decision",
            details={"domain": "example.org", "status": "no_record"},
        )
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(status_reads, "client_dns_observation", reader)

    async def ask(prompt, conversation=identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request,
            admin,
        )

    async with voice._voice_job:
        assert (await ask(question))["needs_clarification"]
        reader.assert_not_awaited()
        for reply in (await ask("EXAMPLE.ORG."), await ask(question)):
            assert reply["message"] == "No confirmed decision"
            assert not reply["success"] and not reply.get("confirmation_token")
        assert (await ask(question, uuid4()))["needs_clarification"]

    assert reader.await_count == 2
    reader.assert_awaited_with(request, "example.org", language)


@pytest.mark.parametrize("case", ["block", "passthru", "no_record", "unavailable"])
async def test_dns_observation_reads_the_recent_exact_rpz_decision(
    tmp_path, monkeypatch, case
):
    from api.admin.voice.status_reads import read_status

    dns_query_monitor = import_module("api.network.dns_filter.dns_query_monitor")
    now = 1_800_000_000
    log = tmp_path / "front.log"
    monkeypatch.setattr(dns_query_monitor, "_default_log_path", lambda: str(log))
    monkeypatch.setattr(dns_query_monitor, "_time", SimpleNamespace(time=lambda: now))
    action = "passthru" if case == "passthru" else "nxdomain"

    def line(at, ip, domain, name="nxdomain"):
        return f"[{at}] unbound[1:0] info: rpz: applied [private-rule] *.example.com. {name} {ip}@50000 {domain}. AAAA IN"

    records = [
        "truncated rotated prefix",
        line(now - 301, "192.168.10.9", "example.com"),
        line(now - 2, "192.168.10.10", "example.com"),
        line(now - 3, "192.168.10.9", "sub.example.com"),
        line(now + 1, "192.168.10.9", "example.com"),
    ]
    if case in {"block", "passthru"}:
        records.extend(
            [
                line(now - 6, "192.168.10.9", "example.com", action),
                line(now - 8, "192.168.10.9", "example.com"),
            ]
        )
    if case != "unavailable":
        log.write_text(
            "\n".join([*records, line(now, "192.168.10.9", "example.com")]),
            encoding="utf-8",
        )
    request = Request(
        {
            "type": "http",
            "client": ("192.168.10.9", 0),
            "headers": [(b"x-forwarded-for", b"192.168.10.10")],
        }
    )
    result = await read_status(
        "get_client_dns_decision", "pl", request=request, target="Example.COM."
    )

    assert result.success is (case in {"block", "passthru"})
    assert (
        result.details["status"]
        == {
            "block": "observed",
            "passthru": "observed",
            "no_record": "no_record",
            "unavailable": "unavailable",
        }[case]
    )
    assert result.details["domain"] == "example.com"
    assert result.details["window_minutes"] == 5
    assert "private-rule" not in result.model_dump_json()
    assert "192.168.10." not in result.model_dump_json()
    if result.success:
        assert result.details["action"] == action
        assert result.details["blocked"] is (case == "block")
        assert result.details["query_type"] == "AAAA"
    else:
        assert "blocked" not in result.details


@pytest.mark.parametrize(
    "case", ["match", "new_lease", "changed_lease", "missing_lease"]
)
async def test_named_dns_observation_only_uses_the_confirmed_lease(
    tmp_path, monkeypatch, case
):
    from api.admin.voice.device_network_state import DnsLeaseEvidence

    monitor = import_module("api.network.dns_filter.dns_query_monitor")
    now = 1_800_000_000
    address = "192.168.10.9"
    log = tmp_path / "front.log"
    log.write_text(
        f"[{now - 3}] unbound[1:0] info: rpz: applied [private-rule] example.com. nxdomain {address}@50000 example.com. A IN\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(monitor, "_default_log_path", lambda: str(log))
    monkeypatch.setattr(monitor, "_time", SimpleNamespace(time=lambda: now))
    start = now - (3 if case == "new_lease" else 15)
    lease = DnsLeaseEvidence(address, start, "confirmed")
    after_read = (
        lease._replace(revision="changed") if case == "changed_lease" else lease
    )
    read = AsyncMock(
        side_effect=[lease, after_read] if case != "missing_lease" else [None]
    )
    monkeypatch.setattr(device_dns, "dns_lease_evidence", read)

    result = await device_dns.named_device_dns_observation(
        "Laptop", "02:00:00:00:00:09", "example.com", "en"
    )

    assert result["success"] is (case == "match")
    assert result["message"].startswith("Laptop.")
    if case == "match":
        assert result["data"]["blocked"] is True
        assert result["data"]["basis"] == "dns_policy_log_for_confirmed_dhcp_address"
    elif case == "new_lease":
        assert result["data"]["status"] == "no_record"
    else:
        assert "data" not in result
    assert address not in str(result) and "private-rule" not in str(result)


@pytest.mark.parametrize(
    ("label", "action", "expected"),
    [
        ("gadnet-conditional-always", "nxdomain", "conditional_block_observed"),
        ("gadnet-conditional-test-zone", "drop", "conditional_block_observed"),
        ("gadnet-rpz-test-zone", "nxdomain", "different_source"),
        ("unknown-label", "nxdomain", "unattributed_block"),
        ("gadnet-conditional-test-zone", "passthru", "non_blocking_decision"),
    ],
)
async def test_conditional_verdict_uses_latest_log_entry_and_current_dhcp_lease(
    tmp_path, monkeypatch, label, action, expected
):
    from api.admin.voice.device_network_state import DnsLeaseEvidence
    from api.admin.voice.status_reads import read_status

    monitor = import_module("api.network.dns_filter.dns_query_monitor")
    now = 1_800_000_000
    address = "192.0.2.9"
    log = tmp_path / "front.log"

    def row(at, rule, operation, client):
        return f"[{at}] unbound[1:0] info: rpz: applied [{rule}] *.example.com. {operation} {client}@50000 sub.example.com. A IN\n"

    log.write_text(
        row(now - 8, "gadnet-conditional-always", "nxdomain", address)
        + row(now - 3, label, action, address)
        + row(now - 2, "gadnet-conditional-always", "nxdomain", "192.0.2.10"),
        encoding="utf-8",
    )
    monkeypatch.setattr(monitor, "_default_log_path", lambda: str(log))
    monkeypatch.setattr(monitor, "_time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        device_dns,
        "dns_lease_evidence",
        AsyncMock(return_value=DnsLeaseEvidence(address, now - 7, "same")),
    )
    request = Request({"type": "http", "client": (address, 0), "headers": []})
    client = await read_status(
        "get_client_dns_conditional_decision",
        "pl",
        request=request,
        target="sub.example.com",
    )
    device = await device_dns.named_device_dns_observation(
        "Laptop", "02:00:00:00:00:09", "sub.example.com", "en", conditional=True
    )
    assert client.action == "get_client_dns_conditional_decision"
    assert client.success and device["success"]
    assert (
        client.details["conditional_verdict"]
        == device["data"]["conditional_verdict"]
        == expected
    )
    assert client.details["action"] == action
    assert not any(private in str(device) for private in (address, label))


@pytest.mark.parametrize(
    "prompt",
    [
        'Czy reguła warunkowa DNS zablokowała example.com na urządzeniu "Laptop i Tablet"?',
        'Did a conditional DNS rule block example.com on device "Laptop i Tablet"?',
        'Czy reguły warunkowe DNS blokują example.com na urządzeniu "Laptop i Tablet"?',
        'Does the conditional DNS rule block example.com on device "Laptop i Tablet"?',
    ],
)
def test_conditional_dns_questions_use_the_observation_operation(prompt):
    from api.admin.voice.command_intent import quick_plan_request
    from api.admin.voice.intent import device_diagnostic_followup, dns_followup_request

    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view, command.name) == (
        "get_device",
        "Laptop i Tablet",
        "dns_conditional_observation",
        "example.com",
    )
    assert dns_followup_request("Czy to była reguła warunkowa?", None) is None
    followup = dns_followup_request("Was it a conditional rule?", "example.com")
    assert (
        followup is not None
        and followup.operation == "get_client_dns_conditional_decision"
    )
    device_followup = device_diagnostic_followup("A reguła warunkowa?")
    assert device_followup is not None and device_followup.use_previous_domain
    assert device_followup.view == "dns_conditional_observation"


@pytest.mark.parametrize(
    "prompt",
    [
        'Czy router zablokował example.com na urządzeniu "Laptop i Tablet"?',
        'Did the router block example.com on device "Laptop i Tablet"?',
        'Dlaczego router zablokował example.com na urządzeniu "Laptop i Tablet"?',
        'Why did the router block example.com on device "Laptop i Tablet"?',
    ],
)
def test_named_dns_question_preserves_a_quoted_device_name(prompt):
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view, command.name) == (
        "get_device",
        "Laptop i Tablet",
        "dns_observation",
        "example.com",
    )


@pytest.mark.parametrize(
    "prompt", ["Dlaczego zablokowano example.com?", "Why was example.com blocked?"]
)
def test_short_dns_reason_question_keeps_the_domain(prompt):
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (
        "get_client_dns_decision",
        "example.com",
    )


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        (
            "gadnet-advertising",
            {"policy_source": "category", "category": "advertising"},
        ),
        ("gadnet-conditional-private", {"policy_source": "conditional"}),
        ("gadnet-user-private-allow", {"policy_source": "user"}),
        ("gadnet-src--private", {"policy_source": "subscribed_list"}),
        ("gadnet-safesearch", {"policy_source": "safesearch"}),
        ("gadnet-unrecognized-private", {}),
        ("gadnet-zone-private\u001b[31m", {}),
        (None, {}),
    ],
)
def test_rpz_source_returns_only_known_safe_metadata(label, expected):
    data, message = device_dns._rpz_source(label, "en")
    assert data == expected
    assert "private" not in str(message)


@pytest.mark.parametrize(
    ("prompt", "device"),
    [
        ("Czy domena example.com byłaby zablokowana?", None),
        ("Would the DNS filter block example.com on my device?", None),
        (
            'Czy router zablokowałby example.com na urządzeniu "Laptop i Tablet"?',
            "Laptop i Tablet",
        ),
        ("Would example.com be blocked on device Laptop?", "Laptop"),
    ],
)
def test_preview_questions_keep_domain_and_device_separate(prompt, device):
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    if device:
        assert (
            command.operation,
            command.target,
            command.device_view,
            command.name,
        ) == ("get_device", device, "dns_preview", "example.com")
    else:
        assert (command.operation, command.target) == (
            "get_client_dns_preview",
            "example.com",
        )


@pytest.mark.parametrize(
    ("address", "device_key", "failed", "action", "source"),
    [
        ("192.0.2.21", None, False, "block", "zone"),
        ("192.0.2.22", None, False, "allow_list", "device"),
        (None, "02:00:00:00:00:09", False, "allow_list", "device"),
        ("192.0.2.23", None, False, "block", "role"),
        ("192.0.2.24", None, False, "no_matching_rule", None),
        ("198.51.100.10", None, False, None, None),
        ("192.0.2.21", None, True, None, None),
    ],
)
async def test_dns_preview_uses_renderer_identity_and_never_treats_failure_as_allow(
    monkeypatch, address, device_key, failed, action, source
):
    from api.admin.voice.dns_preview import dns_preview
    from api.auth.roles.store import role_store
    from api.browser import policy_generation
    from api.network.dns_filter import domain_lookup
    from api.network.dns_filter.unbound_config_generator import ScopedDomainList

    zones = {"lab": ["192.0.2.16/29"], "other": ["192.0.2.24/29"]}
    equipment = {"02:00:00:00:00:09": "192.0.2.22"}
    people = {"member": ["192.0.2.23"]}
    read_map = AsyncMock(return_value=(zones, equipment, people))
    monkeypatch.setattr(category_manager, "_build_zone_inputs", read_map)
    role_lookup = AsyncMock(side_effect=lambda names: {"child": names} if names else {})
    monkeypatch.setattr(role_store, "dns_members_by_role", role_lookup)
    lists = [
        ScopedDomainList(
            name="private-zone",
            tag="zone",
            scope="zone",
            targets=["lab"],
            blacklist={"example.com"},
        ),
        ScopedDomainList(
            name="private-device",
            tag="device",
            scope="device",
            targets=list(equipment),
            whitelist={"sub.example.com"},
        ),
        ScopedDomainList(
            name="private-role",
            tag="role",
            scope="role",
            targets=["child"],
            blacklist={"example.com"},
        ),
    ]
    read_lists = AsyncMock(
        side_effect=OSError("private Redis failure") if failed else None,
        return_value=(lists, [], []),
    )
    monkeypatch.setattr(domain_lookup, "load_scoped_inputs", read_lists)
    monkeypatch.setattr(policy_generation, "read", AsyncMock(return_value=None))
    request = (
        Request({"type": "http", "client": (address, 0), "headers": []})
        if address
        else None
    )

    result = await dns_preview(
        "en", "SUB.EXAMPLE.COM.", request=request, device_key=device_key
    )

    assert result.success == (action is not None)
    assert result.details.get("action") == action
    assert result.details.get("policy_source") == source
    assert result.details["basis"] == "configured_dns_policy"
    assert "private" not in result.model_dump_json()
    read_map.assert_awaited_once_with(require_zones=True, confirm_topology=True)
    if address == "198.51.100.10":
        read_lists.assert_not_awaited()
    else:
        read_lists.assert_awaited_once_with(require_complete=True)
        role_lookup.assert_awaited_once_with({"member"} if source == "role" else set())


async def test_dns_preview_discloses_matching_suffix_and_public_feed_name(monkeypatch):
    from api.admin.voice.dns_preview import dns_preview
    from api.network.dns_filter import domain_lookup
    from api.network.dns_filter.models import DomainLookupResult

    record = DomainLookupResult(
        domain="sub.example.com",
        blocked=True,
        whitelisted=False,
        source="source:private-id",
        matched_entry="example.com",
        matched_source_name="Example Feed\n",
    )
    monkeypatch.setattr(
        domain_lookup, "preview_domain_for_client", AsyncMock(return_value=record)
    )
    result = await dns_preview("en", "sub.example.com")
    assert result.details["matched_entry"] == "example.com"
    assert result.details["matched_list"] == "Example Feed"
    assert "private-id" not in result.model_dump_json()
    assert "matched_source_name" not in record.model_dump()


async def test_dns_preview_reloads_cached_lists_on_generation_change_and_expiry(
    monkeypatch,
):
    from api.browser import policy_generation
    from api.network.dns_filter import domain_lookup

    version = [1]
    clock = [100.0]
    read = AsyncMock(side_effect=lambda **_options: version[0])
    load = AsyncMock(side_effect=[([], [], []), ([], [], []), ([], [], [])])
    monkeypatch.setattr(policy_generation, "read", read)
    monkeypatch.setattr(domain_lookup, "load_scoped_inputs", load)
    monkeypatch.setattr(
        domain_lookup, "time", SimpleNamespace(monotonic=lambda: clock[0])
    )

    first = await domain_lookup._preview_scoped_inputs()
    assert await domain_lookup._preview_scoped_inputs() is first
    load.assert_awaited_once_with(require_complete=True)

    version[0] += 1
    second = await domain_lookup._preview_scoped_inputs()
    assert second is not first
    clock[0] += 15
    assert await domain_lookup._preview_scoped_inputs() is not second
    assert load.await_count == 3
    assert all(call.kwargs == {"primary_only": True} for call in read.await_args_list)


async def test_dns_preview_loads_policy_and_resolves_client_concurrently(monkeypatch):
    import asyncio

    from api.auth.roles.store import role_store
    from api.network.dns_filter import domain_lookup
    from api.network.dns_filter.category_manager import category_manager

    policy_started = asyncio.Event()
    client_started = asyncio.Event()

    async def read_clients(*, require_zones, confirm_topology):
        assert require_zones and confirm_topology
        client_started.set()
        await policy_started.wait()
        return {"guest": ["192.168.10.0/24"]}, {}, {}

    async def read_policy():
        policy_started.set()
        await client_started.wait()
        return [], [], []

    monkeypatch.setattr(category_manager, "_build_zone_inputs", read_clients)
    monkeypatch.setattr(domain_lookup, "_preview_scoped_inputs", read_policy)
    monkeypatch.setattr(role_store, "dns_members_by_role", AsyncMock(return_value={}))
    result = await asyncio.wait_for(
        domain_lookup.preview_domain_for_client(
            "example.com", client_ip="192.168.10.9"
        ),
        timeout=1,
    )
    assert result.domain == "example.com" and not result.blocked


async def test_dns_preview_cancels_policy_load_when_device_cannot_be_resolved(
    monkeypatch,
):
    import asyncio

    from api.network.dns_filter import domain_lookup
    from api.network.dns_filter.category_manager import category_manager

    policy_started = asyncio.Event()
    policy_finished = asyncio.Event()

    async def read_clients(*, require_zones, confirm_topology):
        assert require_zones and confirm_topology
        await policy_started.wait()
        return {}, {}, {}

    async def read_policy():
        policy_started.set()
        try:
            await asyncio.Future()
        finally:
            policy_finished.set()

    monkeypatch.setattr(category_manager, "_build_zone_inputs", read_clients)
    monkeypatch.setattr(domain_lookup, "_preview_scoped_inputs", read_policy)
    result = await asyncio.wait_for(
        domain_lookup.preview_domain_for_client(
            "example.com", device_key="02:00:00:00:00:01"
        ),
        timeout=1,
    )
    assert result is None
    assert policy_finished.is_set()


async def test_dns_preview_does_not_reuse_unverified_lists(monkeypatch):
    from api.browser import policy_generation
    from api.network.dns_filter import domain_lookup

    read = AsyncMock(side_effect=[0, 0, None, 1, 2])
    snapshots = [([], [], []), ([], [], []), ([], [], [])]
    load = AsyncMock(side_effect=snapshots)
    monkeypatch.setattr(policy_generation, "read", read)
    monkeypatch.setattr(domain_lookup, "load_scoped_inputs", load)

    assert await domain_lookup._preview_scoped_inputs() is snapshots[0]
    assert await domain_lookup._preview_scoped_inputs() is snapshots[1]
    with pytest.raises(RuntimeError, match="changed during the preview"):
        await domain_lookup._preview_scoped_inputs()
    assert load.await_count == 3


@pytest.mark.parametrize("lookup_error", [False, True])
async def test_dns_answer_projects_only_policy_names_and_counts(
    monkeypatch, lookup_error
):
    async def resolve(*args):
        if lookup_error:
            raise RuntimeError("private storage failure")
        policy = await category_manager.resolve_effective_policy()
        policy.blacklist_domains = ["private.example"]
        return policy

    monkeypatch.setattr(
        category_manager, "list_policy_assignments", AsyncMock(return_value=[])
    )
    monkeypatch.setattr(device_dns, "_device_dns_policy", resolve)
    reply = await device_dns.device_dns_snapshot("Laptop", "device", "mac", "pl")
    assert reply["success"] is not lookup_error
    assert "private" not in str(reply)
    if not lookup_error:
        assert reply["data"]["blocked_categories_by_scope"]["system"] == 3
        assert reply["data"]["domain_blocklist_count"] == 1


async def test_dns_answer_looks_up_certificate_alias_and_owner(monkeypatch):
    mac = "02:aa:00:00:00:01"
    uuid = "00000000-0000-0000-0000-000000000001"
    assignment = AsyncMock(
        return_value=(
            {"zone_id": "trusted", "certificate_serial": "cert-serial"},
            "key",
        )
    )
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(
            is_initialized=True,
            device_service=SimpleNamespace(_resolve_assignment=assignment),
        ),
    )
    owner = AsyncMock(return_value={mac: "owner"})
    cert = AsyncMock(return_value={"cert-serial": uuid})
    resolve = AsyncMock()
    monkeypatch.setattr(device_ownership_manager, "get_device_owner_usernames", owner)
    monkeypatch.setattr(cert_ip_binding_manager, "get_device_uuids_for_certs", cert)
    monkeypatch.setattr(category_manager, "resolve_effective_policy", resolve)
    await device_dns._device_dns_policy(mac, mac)
    owner.assert_awaited_once_with([mac], require_complete=True)
    cert.assert_awaited_once_with(["cert-serial"], require_complete=True)
    resolve.assert_awaited_once_with(
        zone_id="trusted",
        device_uuid=uuid,
        username="owner",
        require_complete=True,
        device_alias=mac,
    )


async def test_strict_dns_policy_reads_assignments_once_and_matches_mac_alias(
    monkeypatch,
):
    mac = "02:AA:00:00:00:01".lower()
    policy = DomainFilterPolicy(name="Family", custom_blacklist=["private.example"])
    assignment = PolicyAssignment(
        policy_id=policy.policy_id, scope="device", device_uuid=mac
    )
    assignments = AsyncMock(return_value=[assignment])
    read = AsyncMock(return_value=[policy.model_dump(mode="json")])
    monkeypatch.setattr(category_manager, "list_policy_assignments", assignments)
    monkeypatch.setattr(db, "mget_confirmed_records", read)
    result = await category_manager.resolve_effective_policy(
        zone_id="trusted",
        device_uuid="00000000-0000-0000-0000-000000000001",
        device_alias=mac,
        require_complete=True,
    )
    assignments.assert_awaited_once_with(require_complete=True)
    read.assert_awaited_once()
    assert result.policies_applied == [policy.policy_id]
    uuid = "00000000-0000-0000-0000-000000000001"
    assignments.return_value = [
        assignment,
        PolicyAssignment(policy_id="other-policy", scope="device", device_uuid=uuid),
    ]
    with pytest.raises(ValueError, match="Multiple DNS assignments"):
        await category_manager.resolve_effective_policy(
            device_uuid=uuid, device_alias=mac, require_complete=True
        )
    read.return_value = [None]
    with pytest.raises(ValueError, match="Assigned DNS policy unavailable"):
        await category_manager.resolve_effective_policy(
            device_uuid=mac, require_complete=True
        )
