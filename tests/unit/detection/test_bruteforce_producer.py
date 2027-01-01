from __future__ import annotations

import pytest

from api.detection.auth_failures import (
    AuditFailureReader,
    audit_row_event,
    ssh_failure_event,
)
from api.detection.tier1 import FastPreFilter
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)

SSHD = "Sep 30 12:00:00 gadnet authpriv.info sshd[{pid}]: {msg}"


@pytest.mark.parametrize(
    ("msg", "ip"),
    [
        ("Failed password for root from 192.168.1.50 port 50022 ssh2", "192.168.1.50"),
        ("Failed publickey for admin from 10.0.0.9 port 1 ssh2", "10.0.0.9"),
        ("Invalid user oracle from 192.168.1.51 port 40000", "192.168.1.51"),
    ],
)
def test_sshd_failures_become_events(msg, ip):
    event = ssh_failure_event(SSHD.format(pid=77, msg=msg))
    assert event["event_type"] == "failed_login"
    assert event["source_ip"] == ip and event["channel"] == "ssh"


def test_an_invalid_user_attempt_is_counted_once():
    lines = [
        SSHD.format(pid=5, msg="Invalid user bob from 192.168.1.52 port 1"),
        SSHD.format(
            pid=5,
            msg="Failed password for invalid user bob from 192.168.1.52 port 1 ssh2",
        ),
    ]
    assert len([e for e in map(ssh_failure_event, lines) if e]) == 1


def test_success_and_foreign_lines_are_ignored():
    assert (
        ssh_failure_event(
            SSHD.format(
                pid=1, msg="Accepted publickey for admin from 1.2.3.4 port 2 ssh2"
            )
        )
        is None
    )
    assert ssh_failure_event("kernel: GADNET_PSCAN:SRC=1.2.3.4") is None


def test_audit_rows_filter_to_failures_with_a_source():
    assert (
        audit_row_event(
            AUDIT_INDEX_AUTH,
            {
                "success": False,
                "ip_address": "192.168.1.60",
                "auth_method": "webauthn",
                "username": "kid",
            },
        )["channel"]
        == "webauthn"
    )
    assert (
        audit_row_event(
            AUDIT_INDEX_AUTH, {"success": True, "ip_address": "192.168.1.60"}
        )
        is None
    )
    assert (
        audit_row_event(AUDIT_INDEX_AUTH, {"success": False, "ip_address": ""}) is None
    )
    assert (
        audit_row_event(
            AUDIT_INDEX_SECURITY,
            {"event_type": "certificate_pin_failed", "ip_address": "192.168.1.61"},
        )["channel"]
        == "certificate_pin_failed"
    )
    assert (
        audit_row_event(
            AUDIT_INDEX_SECURITY,
            {"event_type": "firewall_rule_added", "ip_address": "192.168.1.61"},
        )
        is None
    )


class _Db:

    def __init__(self):
        self.z: dict[str, dict[str, int]] = {
            AUDIT_INDEX_AUTH: {},
            AUDIT_INDEX_SECURITY: {},
        }
        self.kv: dict[str, dict] = {}

    def add(self, index, key, score, row):
        self.z[index][key] = score
        self.kv[key] = row

    async def zrevrangebyscore(self, key, max_score, min_score):
        members = self.z.get(key, {})
        hits = [m for m, s in members.items() if min_score <= s <= max_score]
        return sorted(hits, key=lambda m: members[m], reverse=True)

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]


@pytest.mark.asyncio
async def test_reader_starts_now_reads_each_row_once_and_trails_the_clock():
    now = {"ns": 1_000_000_000_000}
    reader = AuditFailureReader(clock_ns=lambda: now["ns"])
    db = _Db()
    db.add(
        AUDIT_INDEX_AUTH,
        "auth_attempt:old",
        now["ns"] - 10**10,
        {"success": False, "ip_address": "192.168.1.70"},
    )
    assert await reader.poll(db) == []
    now["ns"] += 5 * 10**9
    fresh = now["ns"] - 4 * 10**9
    too_new = now["ns"] - 10**9
    db.add(
        AUDIT_INDEX_AUTH,
        "auth_attempt:a",
        fresh,
        {"success": False, "ip_address": "192.168.1.71"},
    )
    db.add(
        AUDIT_INDEX_AUTH,
        "auth_attempt:b",
        too_new,
        {"success": False, "ip_address": "192.168.1.72"},
    )
    first = await reader.poll(db)
    assert [e["source_ip"] for e in first] == ["192.168.1.71"]
    now["ns"] += 5 * 10**9
    second = await reader.poll(db)
    assert [e["source_ip"] for e in second] == ["192.168.1.72"]
    assert await reader.poll(db) == []


def test_ten_failures_fire_the_real_tier1_brute_force_rule():
    tier1 = FastPreFilter()
    line = SSHD.format(
        pid=9, msg="Failed password for root from 192.168.1.80 port 1 ssh2"
    )
    results = [tier1.classify(ssh_failure_event(line)) for _ in range(10)]
    assert results[-1][0] == "critical"
    assert results[-1][1].rule == "brute_force"
    assert results[0][0] != "critical"
