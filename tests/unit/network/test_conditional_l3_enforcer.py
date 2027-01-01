from __future__ import annotations

from unittest.mock import patch

import pytest

from api.network.dns_filter.conditional_l3_enforcer import (
    build_chain_name,
    flush_conntrack,
)


class TestBuildChainName:
    def test_uses_first_8_hex_of_activation_id(self):
        activation_id = "b78fa606-10a4-4d8c-aecc-a7038bc6307e"
        chain = build_chain_name("GADNET_COND_BLOCK_", activation_id)
        assert chain == "GADNET_COND_BLOCK_b78fa606"
        assert len(chain) <= 28

    def test_handles_already_hex_string(self):
        chain = build_chain_name("PFX_", "abcdef0123456789")
        assert chain == "PFX_abcdef01"


class TestFailLoudOnEmptySource:
    pass


class TestInstallPortBlock:
    pass


class TestFlushConntrack:
    @pytest.mark.asyncio
    async def test_issues_one_delete_per_src_dst_pair_per_family(self):
        cmds: list[list[str]] = []

        async def fake_run(cmd, timeout=5.0):
            cmds.append(list(cmd))
            return (0, b"", b"")

        with patch(
            "api.network.dns_filter.conditional_l3_enforcer.run_command_with_timeout",
            side_effect=fake_run,
        ):
            await flush_conntrack(
                src_cidrs_v4=["192.168.1.0/24"],
                src_cidrs_v6=["fd00::/64"],
                dst_ips_v4=["1.2.3.4", "5.6.7.8"],
                dst_ips_v6=["::1"],
            )

        v4 = [c for c in cmds if "ipv4" in c]
        v6 = [c for c in cmds if "ipv6" in c]
        assert len(v4) == 2
        assert len(v6) == 1
        assert all(c[0] == "doas" for c in cmds)
        assert all(c[1] == "/usr/sbin/conntrack" for c in cmds)

    @pytest.mark.asyncio
    async def test_swallows_missing_binary(self):
        async def fake_run(cmd, timeout=5.0):
            raise FileNotFoundError("conntrack not installed")

        with patch(
            "api.network.dns_filter.conditional_l3_enforcer.run_command_with_timeout",
            side_effect=fake_run,
        ):
            await flush_conntrack(["10.0.0.0/8"], [], ["1.1.1.1"], [])


class TestActivationModelBackcompat:
    def test_legacy_serialized_row_validates(self):
        from datetime import UTC, datetime, timedelta

        from api.network.dns_filter.models import ConditionalActivation

        now = datetime.now(UTC)
        legacy = {
            "activation_id": "abcdef00-1111-2222-3333-444444444444",
            "rule_id": "r1",
            "rule_name": "test",
            "zone_id": "default",
            "source_ip": "192.168.1.6",
            "trigger_domain": "mbank.pl",
            "activated_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=15)).isoformat(),
            "status": "active",
        }
        loaded = ConditionalActivation.model_validate(legacy)
        assert loaded.iptables_chain is None
        assert loaded.blocked_ips_v4 == []
        assert loaded.blocked_ips_v6 == []

    def test_new_row_round_trips(self):
        from datetime import UTC, datetime, timedelta

        from api.network.dns_filter.models import ConditionalActivation

        now = datetime.now(UTC)
        a = ConditionalActivation(
            rule_id="r1",
            rule_name="test",
            zone_id="default",
            source_ip="192.168.1.6",
            trigger_domain="mbank.pl",
            activated_at=now,
            expires_at=now + timedelta(minutes=15),
            iptables_chain="GADNET_COND_BLOCK_b78fa606",
            blocked_ips_v4=["212.77.98.9"],
            blocked_ips_v6=["2606:4700::1"],
        )
        as_dict = a.model_dump(mode="json")
        loaded = ConditionalActivation.model_validate(as_dict)
        assert loaded.iptables_chain == "GADNET_COND_BLOCK_b78fa606"
        assert loaded.blocked_ips_v4 == ["212.77.98.9"]
        assert loaded.blocked_ips_v6 == ["2606:4700::1"]
