import asyncio
import json
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.admin.routes import maintenance
from api.admin.voice import connectivity_status, status_reads
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.monitoring.dashboard_health import dashboard_health_checker
from api.network.zones.manager import zone_manager


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_bridge_overview_compares_live_links_with_the_monitor_selection(
    monkeypatch, language
):
    lan = {
        "ifname": "br-lan",
        "linkinfo": {"info_kind": "bridge"},
        "flags": ["UP", "LOWER_UP"],
    }
    guest = {
        "ifname": "br-guest",
        "linkinfo": {"info_kind": "bridge"},
        "flags": ["UP"],
    }
    unknown = {"ifname": "br-iot", "linkinfo": {"info_kind": "bridge"}}
    member = {"ifname": "eth0", "master": "br-lan", "flags": ["UP"]}
    links = AsyncMock(
        side_effect=[
            [lan, guest, unknown, member],
            [{**lan, "flags": []}, member],
            OSError("private command error"),
            [lan, member],
        ]
    )
    selection = AsyncMock(
        side_effect=[
            (["br-lan", "br-guest"], "saved"),
            OSError("private Redis error"),
            (["br-lan"], "default"),
        ]
    )
    monkeypatch.setattr(connectivity_status, "read_command_json_rows", links)
    monkeypatch.setattr(dashboard_health_checker, "read_bridge_selection", selection)

    before = await status_reads.read_status("get_bridge_health", language)
    assert before.details == {
        "basis": "kernel_link_inventory",
        "bridges": [
            {"bridge": "br-guest", "admin_up": True, "carrier": False},
            {"bridge": "br-iot", "admin_up": None, "carrier": None},
            {"bridge": "br-lan", "admin_up": True, "carrier": True},
        ],
        "total_bridges": 3,
        "monitored_bridges": ["br-lan", "br-guest"],
        "bridge_selection_source": "saved",
        "absent_monitored_bridges": [],
    }
    after = await status_reads.read_status("get_bridge_health", language)
    assert after.success and after.details == {
        "basis": "kernel_link_inventory",
        "total_bridges": 1,
        "bridges": [{"bridge": "br-lan", "admin_up": False, "carrier": None}],
    }
    unavailable = await status_reads.read_status("get_bridge_health", language)
    assert not unavailable.success and not unavailable.details
    named = await status_reads.read_status(
        "get_bridge_health", language, target="br-lan"
    )
    assert named.success and named.details["members"] == ["eth0"]
    assert "private" not in after.model_dump_json() + unavailable.model_dump_json()
    assert links.await_count == 4 and selection.await_count == 3


async def test_bridge_overview_reports_absent_monitored_bridges(monkeypatch):
    monkeypatch.setattr(
        dashboard_health_checker,
        "read_bridge_selection",
        AsyncMock(return_value=(["br-lan"], "saved")),
    )
    monkeypatch.setattr(
        connectivity_status,
        "read_command_json_rows",
        AsyncMock(return_value=[{"ifname": "lo"}]),
    )
    overview = await status_reads.read_status("get_bridge_health", "en")
    assert overview.success and overview.details["total_bridges"] == 0
    assert overview.details["absent_monitored_bridges"] == ["br-lan"]
    assert "absent from the kernel — br-lan" in overview.message


@pytest.mark.parametrize("operation", ["get_zone_labels", "get_zone_statistics"])
def test_zone_inventory_examples(operation):
    for example in READ_EXAMPLES[operation]:
        intent = quick_plan_request(example, "admin")
        assert intent is not None and intent.operation == operation


async def test_zone_inventory_answers_distinguish_zero_and_unavailable(monkeypatch):
    zones = AsyncMock(
        return_value=[SimpleNamespace(zone_id="trusted", zone_name="Dom")]
    )
    stats = AsyncMock(
        return_value={
            "total_zones": 2,
            "active_zones": 1,
            "total_devices": None,
            "zones_by_type": {"trusted": 1, "guest": 1},
            "zone_details": {
                "trusted": {"name": "Dom", "device_count": 0, "subnet": "192.0.2.0/24"},
                "guest": {"name": "Goście", "device_count": None},
            },
        }
    )
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", zones)
    monkeypatch.setattr(zone_manager, "get_zone_statistics", stats)
    labels = await status_reads.read_status("get_zone_labels", "pl")
    assert labels.success and labels.details == {
        "zone_count": 1,
        "labels_preview": {"trusted": "Dom"},
    }
    zones.assert_awaited_once_with()
    answer = await status_reads.read_status("get_zone_statistics", "en")
    assert answer.success and answer.details["total_devices"] is None
    assert answer.details["unconfirmed_zone_counters"] == 1
    assert answer.details["zone_counts_preview"]["trusted"]["device_count"] == 0
    assert "192.0.2." not in repr(answer)
    stats.assert_awaited_once_with(primary_only=True)
    stats.return_value = {}
    assert not (await status_reads.read_status("get_zone_statistics", "pl")).success


@pytest.mark.asyncio
async def test_backup_snapshot_distinguishes_backup_and_restore_outcomes(
    tmp_path, monkeypatch
):
    (tmp_path / "nightly.json").write_text(
        json.dumps({"ok": True, "at": 1_700_000_000, "detail": "/private/path"}),
        encoding="utf-8",
    )
    (tmp_path / "restore-test.json").write_text(
        json.dumps({"ok": False, "at": 1_700_000_010, "detail": "private error"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        maintenance,
        "_get_system_value",
        lambda key, default="": tmp_path if key == "BACKUP_STATUS_DIR" else default,
    )
    monkeypatch.setattr(maintenance, "_backup_error", "private run error")

    result = await status_reads.backup_snapshot("pl")

    assert result.success
    assert result.details == {
        "last_backup": {
            "status": "passed",
            "completed_at": "2023-11-14T22:13:20+00:00",
        },
        "offsite_restore_test": {
            "status": "failed",
            "completed_at": "2023-11-14T22:13:30+00:00",
        },
        "running": False,
        "run_failed_or_interrupted": True,
        "progress": None,
    }
    assert "private" not in result.model_dump_json()
    assert "przerwanie" in result.message


@pytest.mark.parametrize(
    ("mode", "load", "date", "expected_date"),
    [
        ("signed", "loaded", "2023-11-14T20:00:00Z", "2023-11-14T20:00:00+00:00"),
        (
            "integrity_only",
            "failed",
            "2023-11-14T20:00:00Z",
            "2023-11-14T20:00:00+00:00",
        ),
        ("signed", "loaded", "2100-01-01T00:00:00Z", None),
        ("failed", "not_checked", "2023-11-14T20:00:00Z", None),
    ],
)
async def test_backup_snapshot_reports_recorded_restore_checks(
    tmp_path, monkeypatch, mode, load, date, expected_date
):
    (tmp_path / "restore-test.json").write_text(
        json.dumps(
            {
                "at": 1_700_000_000,
                "ok": load == "loaded",
                "manifest_verification": mode,
                "sandbox_redis": load,
                "snapshot_iso": date,
                "detail": "private storage path",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(maintenance, "_get_system_value", lambda *_: tmp_path)
    monkeypatch.setattr(maintenance, "_backup_error", None)
    result = await status_reads.backup_snapshot("en")

    evidence = result.details["offsite_restore_test"]
    assert (
        evidence["manifest_verification"] == mode and evidence["sandbox_redis"] == load
    )
    assert evidence.get("snapshot_at") == expected_date
    assert "private" not in result.model_dump_json()
    if mode == "integrity_only":
        assert "signature unchecked" in result.message


@pytest.mark.parametrize("s3_setting", ["", "private account"])
async def test_offsite_backup_retains_previous_success_after_failed_attempt(
    tmp_path, monkeypatch, s3_setting
):
    from api.admin.routes import backup_config

    system_conf = tmp_path / "system.conf"
    system_conf.write_text(
        f'AUDIT_BACKUP_DESTINATION="private host"\nAUDIT_BACKUP_S3_REMOTE="{s3_setting}"\n'
    )
    monkeypatch.setattr(backup_config, "_SYSTEM_CONF_PATH", system_conf)
    monkeypatch.setattr(maintenance, "_get_system_value", lambda *_: tmp_path)
    for job, ok, at in (
        ("offsite-ssh", False, 1_700_000_010),
        ("offsite-ssh-success", True, 1_700_000_000),
        ("offsite-s3", True, 9_000_000_000),
    ):
        (tmp_path / f"{job}.json").write_text(
            json.dumps({"ok": ok, "at": at, "detail": "private path"}), encoding="utf-8"
        )

    result = await status_reads.offsite_backup_snapshot("en")

    assert result.success
    assert result.details["destinations"]["ssh"] == {
        "configured": True,
        "last_attempt": {
            "status": "failed",
            "completed_at": "2023-11-14T22:13:30+00:00",
        },
        "last_success_at": "2023-11-14T22:13:20+00:00",
    }
    assert result.details["destinations"]["s3"] == (
        {
            "configured": True,
            "last_attempt": {"status": "not_reported"},
            "last_success_at": None,
        }
        if s3_setting
        else {"configured": False}
    )
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    "latest_case",
    [
        "legacy_signed",
        "failed",
        "unsigned",
        "future",
        "corrupt",
        "corrupt_with_checkpoint",
        "missing",
    ],
)
async def test_verified_recovery_point_uses_only_valid_signed_rehearsals(
    tmp_path, monkeypatch, latest_case
):
    from api.admin.routes import backup_config

    system_conf = tmp_path / "system.conf"
    system_conf.write_text('AUDIT_BACKUP_S3_REMOTE="private storage endpoint"\n')
    monkeypatch.setattr(backup_config, "_SYSTEM_CONF_PATH", system_conf)
    monkeypatch.setattr(maintenance, "_get_system_value", lambda *_: tmp_path)
    monkeypatch.setattr(
        status_reads, "time", SimpleNamespace(time=lambda: 1_700_000_100)
    )
    checkpoint = {
        "ok": True,
        "at": 1_700_000_000,
        "manifest_verification": "signed",
        "sandbox_redis": "loaded",
        "snapshot_iso": "2023-11-14T20:00:00Z",
        "detail": "private storage path",
    }
    if latest_case in {"failed", "unsigned", "future", "corrupt_with_checkpoint"}:
        (tmp_path / "restore-test-verified.json").write_text(json.dumps(checkpoint))
    latest = {
        **checkpoint,
        "at": 1_700_000_010,
        "snapshot_iso": "2023-11-14T22:00:00Z",
    }
    if latest_case == "failed":
        latest["ok"] = False
    elif latest_case == "unsigned":
        latest["manifest_verification"] = "integrity_only"
    elif latest_case == "future":
        latest["at"] = 9_000_000_000
    if latest_case != "missing":
        (tmp_path / "restore-test.json").write_text(
            "{" if latest_case.startswith("corrupt") else json.dumps(latest)
        )

    answer = await status_reads.read_status("get_verified_recovery_point", "en")

    assert answer.success is (latest_case != "corrupt")
    assert "private" not in answer.model_dump_json()
    if latest_case == "corrupt":
        assert "unavailable" in answer.message
        assert answer.details["unavailable_records"] == ["latest"]
    elif latest_case == "missing":
        assert answer.details["verified_recovery_point"] is None
        assert answer.details["verified_snapshot_age_seconds"] is None
    elif latest_case == "legacy_signed":
        assert answer.details["verified_snapshot_age_seconds"] == 900
        assert (
            answer.details["verified_recovery_point"]["snapshot_at"]
            == "2023-11-14T22:00:00+00:00"
        )
    else:
        assert answer.details["verified_snapshot_age_seconds"] == 8_100
        assert answer.details["verified_recovery_point"] == {
            "tested_at": "2023-11-14T22:13:20+00:00",
            "snapshot_at": "2023-11-14T20:00:00+00:00",
        }
        assert (
            answer.details["latest_test"]["status"]
            == {
                "failed": "failed",
                "unsigned": "passed",
                "future": "not_reported",
                "corrupt_with_checkpoint": "not_reported",
            }[latest_case]
        )
        if latest_case == "corrupt_with_checkpoint":
            assert answer.details["unavailable_records"] == ["latest"]
            assert "latest restore test record is unavailable" in answer.message


@pytest.mark.parametrize(
    ("latest", "success", "errors"),
    [
        ('{"ok": false, "at": 1700000010}', True, ["verified"]),
        ("{", False, ["latest", "verified"]),
    ],
)
async def test_unreadable_verified_checkpoint_keeps_the_latest_test_separate(
    tmp_path, monkeypatch, latest, success, errors
):
    monkeypatch.setattr(maintenance, "_backup_status_directory", lambda: str(tmp_path))
    monkeypatch.setattr(
        maintenance, "scheduled_backup_configuration", lambda: {"s3": True}
    )
    (tmp_path / "restore-test.json").write_text(latest)
    (tmp_path / "restore-test-verified.json").write_text("null")

    answer = await status_reads.verified_recovery_point_snapshot("pl")

    assert answer.success is success
    assert answer.details["unavailable_records"] == errors
    assert answer.details["verified_recovery_point"] is None
    assert answer.details["latest_test"]["status"] == (
        "failed" if success else "not_reported"
    )
    assert "Zachowany zapis zweryfikowanego testu jest niedostępny." in answer.message


async def test_recovery_objectives_read_fresh_snapshot_age_without_inventing_targets(
    monkeypatch,
):
    now = 1_700_000_000
    monkeypatch.setattr(status_reads, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        maintenance,
        "restore_rehearsal_status",
        lambda: {
            "s3_configured": True,
            "latest": None,
            "verified": {
                "at": 1_699_999_900,
                "ok": True,
                "manifest_verification": "signed",
                "sandbox_redis": "loaded",
                "snapshot_iso": "2023-11-14T20:00:00Z",
            },
        },
    )

    answer = await status_reads.read_status("get_recovery_objectives", "pl")
    assert answer.success
    assert answer.action == "get_recovery_objectives"
    assert "Brak pomiaru czasu przywrócenia całego routera" in answer.message
    assert answer.details["verified_snapshot_age_seconds"] == 8_000
    assert answer.details["rpo_target_seconds"] is None
    assert answer.details["rto_target_seconds"] is None
    assert answer.details["full_recovery_duration_seconds"] is None

    now += 1_800
    answer = await status_reads.read_status("get_recovery_objectives", "en")
    assert "full router recovery duration is unavailable" in answer.message
    assert answer.details["verified_snapshot_age_seconds"] == 9_800


@pytest.mark.parametrize(
    ("running", "phase", "completed", "expected"),
    [
        (True, "database", 4, {"phase": "database", "completed": 4, "total": 8}),
        (False, "database", 4, None),
        (True, "private phase", 4, None),
        (True, "database", True, None),
        (True, "database", 9, None),
    ],
)
async def test_backup_progress_projects_only_current_valid_stage(
    monkeypatch, running, phase, completed, expected
):
    monkeypatch.setattr(
        maintenance,
        "backup_status",
        AsyncMock(
            return_value={
                "running": running,
                "progress": {
                    "running": True,
                    "phase": phase,
                    "completed": completed,
                    "total": 8,
                    "detail": "private path",
                    "pid": 1234,
                },
            }
        ),
    )
    result = await status_reads.backup_snapshot("en")
    assert result.details["progress"] == expected
    assert ("Completed 4 of 8 stages" in result.message) is (expected is not None)
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Na jakim etapie jest kopia zapasowa?", "get_backup_status"),
        ("Show backup progress", "get_backup_status"),
        ("Jak stara jest ostatnia sprawdzona kopia?", "get_verified_recovery_point"),
        ("How old is the latest verified backup?", "get_verified_recovery_point"),
        ("Jakie mam RPO i RTO?", "get_recovery_objectives"),
        ("What are my RPO and RTO?", "get_recovery_objectives"),
    ],
)
def test_recovery_questions_select_the_router_read(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.asyncio
@pytest.mark.parametrize("running", [False, True])
async def test_backup_without_reports_does_not_infer_success(
    tmp_path, monkeypatch, running
):
    monkeypatch.setattr(maintenance, "_get_system_value", lambda *_: tmp_path)
    monkeypatch.setattr(maintenance, "_backup_error", None)
    monkeypatch.setattr(
        maintenance,
        "_backup_task",
        SimpleNamespace(done=lambda: False) if running else None,
    )

    result = await status_reads.backup_snapshot("en")

    assert result.success is running
    assert result.details["last_backup"] == {"status": "not_reported"}
    assert result.details["offsite_restore_test"] == {"status": "not_reported"}
    assert ("A backup is running" in result.message) is running


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("household", "expected"), [(None, "not_reported"), (1_800_000_000, "not_expired")]
)
async def test_certificate_expiry_reports_missing_and_expired(
    household, expected, monkeypatch
):
    monkeypatch.setattr(
        maintenance,
        "listener_certificate_status",
        Mock(
            return_value={"expires": {"server": 1_700_000_000, "household": household}}
        ),
    )
    monkeypatch.setattr(
        status_reads, "time", SimpleNamespace(time=lambda: 1_700_000_000)
    )

    result = await status_reads.certificate_expiry_snapshot("en")

    assert result.success
    records = result.details["certificate_expiry"]
    assert records["server"]["status"] == "expired"
    assert records["household"]["status"] == expected


def test_status_read_can_be_combined_with_a_confirmed_change():
    plan = quick_plan_request(
        'Sprawdź stan kopii zapasowej i zablokuj urządzenie "Laptop"', "admin"
    )
    assert [step.operation for step in plan.steps] == [
        "get_backup_status",
        "block_device",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [True, False])
async def test_ca_expiry_reports_observed_dates_or_absence(monkeypatch, available):
    read = Mock(return_value={"root": 1_800_000_000, "intermediate": 1_600_000_000})
    if not available:
        read.side_effect = RuntimeError("private file system error")
    monkeypatch.setattr(maintenance, "internal_ca_expiry", read)
    monkeypatch.setattr(
        status_reads, "time", SimpleNamespace(time=lambda: 1_700_000_000)
    )

    result = await status_reads.read_status("get_ca_certificate_expiry", "pl")

    assert result.success is available
    records = result.details["certificate_expiry"]
    assert records["root"]["status"] == ("not_expired" if available else "not_reported")
    assert records["intermediate"]["status"] == (
        "expired" if available else "not_reported"
    )
    assert "private" not in result.model_dump_json()
    assert "CA" in result.message and "HTTPS" not in result.message


@pytest.mark.asyncio
async def test_pq_expiry_distinguishes_files_and_reports_partial_observation(
    monkeypatch,
):
    monkeypatch.setattr(
        maintenance,
        "pq_certificate_expiry",
        Mock(
            return_value={
                "root": 1_800_000_000,
                "intermediate": None,
                "server": 1_600_000_000,
            }
        ),
    )
    monkeypatch.setattr(
        status_reads, "time", SimpleNamespace(time=lambda: 1_700_000_000)
    )
    result = await status_reads.read_status("get_pq_certificate_expiry", "en")
    assert result.success
    assert {
        key: record["status"]
        for key, record in result.details["certificate_expiry"].items()
    } == {
        "root": "not_expired",
        "intermediate": "not_reported",
        "server": "expired",
    }
    assert "stored on the router" in result.message


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("matches", "phrase"),
    [(True, "jest zgodny"), (False, "różni się"), (None, "Brak danych")],
)
async def test_root_ca_comparison_distinguishes_mismatch_from_unavailable(
    monkeypatch, matches, phrase
):
    monkeypatch.setattr(
        maintenance,
        "captive_portal_root_matches_signing_ca",
        Mock(return_value=matches),
    )
    result = await status_reads.read_status("get_distributed_ca_status", "pl")
    assert result.success is (matches is not None)
    assert result.details == {"setup_download_matches_signing_root": matches}
    assert phrase in result.message


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("authenticated", "authenticated"),
        ("without_ad", "not_authenticated"),
        ("no_answer", "not_authenticated"),
        ("servfail", "resolver_error"),
        ("wrong_id", "unavailable"),
        ("wrong_question", "unavailable"),
        ("incomplete", "unavailable"),
    ],
)
async def test_dnssec_runtime_checks_the_live_root_dnskey_reply(
    monkeypatch, mode, expected
):
    from api.network.dns_filter import dnssec_probe

    requests = []

    async def respond(reader, writer):
        try:
            (size,) = struct.unpack("!H", await reader.readexactly(2))
            query = await reader.readexactly(size)
            requests.append(query)
            identifier = int.from_bytes(query[:2], "big")
            flags = {"without_ad": 0x8180, "servfail": 0x8182}.get(mode, 0x81A0)
            question = query[12:]
            if mode == "wrong_question":
                question = b"\0\0\1\0\1"
            if mode == "wrong_id":
                identifier ^= 1
            answer = b""
            if mode not in {"no_answer", "servfail"}:
                rdata = b"\x01\x01\x03\x08test"
                answer = (
                    b"\xc0\x0c" + struct.pack("!HHIH", 48, 1, 60, len(rdata)) + rdata
                )
            response = (
                struct.pack("!6H", identifier, flags, 1, bool(answer), 0, 0)
                + question
                + answer
            )
            writer.write(
                struct.pack("!H", len(response))
                + (response[:4] if mode == "incomplete" else response)
            )
            await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(
            dnssec_probe,
            "get_config",
            lambda: SimpleNamespace(dns=SimpleNamespace(UNBOUND_RESOLVER_PORT=port)),
        )
        result = await status_reads.read_status("get_dnssec_runtime", "en")
    assert len(requests) == 1
    assert struct.unpack_from("!5H", requests[0], 2) == (0x0120, 1, 0, 0, 0)
    assert requests[0][12:] == b"\0\0\x30\0\1"
    assert result.success is (expected != "unavailable")
    if result.success:
        assert result.details["status"] == expected
        assert result.details["rcode"] == (2 if mode == "servfail" else 0)


@pytest.mark.parametrize(
    ("checked", "unchecked", "expected"),
    [
        ((2, 0x8182, False), (0, 0x8190, True), "rejected"),
        ((0, 0x8180, True), (0, 0x8190, True), "answered"),
        ((2, 0x8182, False), (2, 0x8192, False), "inconclusive"),
        ((2, 0x8182, False), None, "inconclusive"),
        ((2, 0x8182, False), (0, 0x81B0, True), "inconclusive"),
        ((0, 0x81A0, True), (0, 0x8190, True), "inconclusive"),
    ],
)
async def test_dnssec_rejection_needs_a_matched_control_response(
    monkeypatch, checked, unchecked, expected
):
    from api.network.dns_filter import dnssec_probe

    calls = []

    async def query(question, *, checking_disabled=False, endpoint=None):
        assert endpoint is None
        assert question == b"\x0ddnssec-failed\x03org\0\0\1\0\1"
        calls.append(checking_disabled)
        row = unchecked if checking_disabled else checked
        return dnssec_probe._DnsReply(*row) if row is not None else None

    monkeypatch.setattr(dnssec_probe, "_query_local_dns", query)
    result = await status_reads.read_status("get_dnssec_rejection", "pl")
    assert sorted(calls) == [False, True]
    assert result.success is (expected != "inconclusive")
    if result.success:
        assert result.details["status"] == expected


@pytest.mark.parametrize("separate_ports", [True, False])
async def test_dnssec_path_reports_the_two_local_dns_services_separately(
    monkeypatch, separate_ports
):
    from api.network.dns_filter import dnssec_probe

    requests = {"resolver": [], "front": []}

    async def reply(reader, writer, service):
        try:
            (size,) = struct.unpack("!H", await reader.readexactly(2))
            query = await reader.readexactly(size)
            identifier, request_flags = struct.unpack_from("!HH", query)
            question = query[12:]
            requests[service].append((question, request_flags))
            unchecked = bool(request_flags & 0x0010)
            if question == dnssec_probe._ROOT_DNSKEY_QUESTION:
                flags = 0x81A0 if service == "resolver" else 0x8180
                rdata = b"\x01\x01\x03\x08test"
                rtype = 48
            else:
                rtype = 1
                if unchecked or service == "front":
                    flags = 0x8190 if unchecked else 0x8180
                    rdata = b"\xc0\x00\x02\x01"
                else:
                    flags = 0x8182
                    rdata = b""
            answer = (
                b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
                if rdata
                else b""
            )
            response = (
                struct.pack("!6H", identifier, flags, 1, bool(answer), 0, 0)
                + question
                + answer
            )
            writer.write(struct.pack("!H", len(response)) + response)
            await writer.drain()
        finally:
            writer.close()

    async def resolver_reply(reader, writer):
        await reply(reader, writer, "resolver")

    async def front_reply(reader, writer):
        await reply(reader, writer, "front")

    async with (
        await asyncio.start_server(resolver_reply, "127.0.0.1", 0) as resolver,
        await asyncio.start_server(front_reply, "127.0.0.1", 0) as front,
    ):
        resolver_port = resolver.sockets[0].getsockname()[1]
        front_port = (
            front.sockets[0].getsockname()[1] if separate_ports else resolver_port
        )
        monkeypatch.setattr(
            dnssec_probe,
            "get_config",
            lambda: SimpleNamespace(
                dns=SimpleNamespace(UNBOUND_RESOLVER_PORT=resolver_port)
            ),
        )
        monkeypatch.setattr(
            dnssec_probe,
            "_get_system_value",
            lambda key, *_: {"UNBOUND_HOST": "127.0.0.1", "UNBOUND_PORT": front_port}[
                key
            ],
        )
        result = await status_reads.read_status("get_dnssec_path", "pl")
    assert result.success
    assert result.details["resolver"] == {
        "authentication": "authenticated",
        "rejection": "rejected",
        "rcode": 0,
    }
    assert result.details["policy_front"] == (
        {"authentication": "not_authenticated", "rejection": "answered", "rcode": 0}
        if separate_ports
        else {
            "authentication": "unavailable",
            "rejection": "inconclusive",
            "rcode": None,
        }
    )
    expected_requests = [
        (dnssec_probe._ROOT_DNSKEY_QUESTION, 0x0120),
        (dnssec_probe._BOGUS_A_QUESTION, 0x0120),
        (dnssec_probe._BOGUS_A_QUESTION, 0x0130),
    ]
    assert sorted(requests["resolver"]) == sorted(expected_requests)
    assert sorted(requests["front"]) == (
        sorted(expected_requests) if separate_ports else []
    )
