from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from api.network.zones.services.firewall_service import FirewallService


class _StatefulForward:

    def __init__(self, rules: list[str]) -> None:
        self.rules = list(rules)
        self.calls: list[list[str]] = []
        self.fail_operation: str | None = None

    async def __call__(self, cmd, ignore_errors=False, **_kw):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[0] == "iptables-restore":
            return self._move_from_restore(Path(cmd[-1]))
        if cmd[1] == self.fail_operation:
            return 4, "", "command refused"
        if cmd[:2] == ["iptables", "-L"] and cmd[2] != "FORWARD":
            return 0, "", ""
        if cmd[:3] == ["iptables", "-L", "FORWARD"]:
            body = "".join(
                f"{n}    {r.rsplit('-j ', 1)[-1]} all\n"
                for n, r in enumerate(self.rules, 1)
            )
            return 0, "Chain FORWARD (policy DROP)\nnum  target\n" + body, ""
        if cmd[:3] == ["iptables", "-S", "FORWARD"]:
            return (
                0,
                "-P FORWARD DROP\n" + "".join(f"-A FORWARD {r}\n" for r in self.rules),
                "",
            )
        spec = " ".join(cmd[3:])
        if cmd[:3] == ["iptables", "-C", "FORWARD"]:
            return (0 if spec in self.rules else 1), "", ""
        if cmd[:3] == ["iptables", "-I", "FORWARD"]:
            rest = cmd[3:]
            pos = 1
            if rest and rest[0].isdigit():
                pos = int(rest.pop(0))
            self.rules.insert(pos - 1, " ".join(rest))
            return 0, "", ""
        return 0, "", ""

    def _move_from_restore(self, path: Path) -> tuple[int, str, str]:
        section, delete, insert, commit = path.read_text().splitlines()
        assert (section, commit) == ("*filter", "COMMIT")
        assert delete.startswith("-D FORWARD ")
        assert insert.startswith("-I FORWARD ")
        _, _, position, spec = insert.split(maxsplit=3)
        assert spec == delete.removeprefix("-D FORWARD ")
        updated = self.rules.copy()
        updated.remove(spec)
        if self.fail_operation == "restore":
            return 4, "", "commit rejected"
        updated.insert(int(position) - 1, spec)
        self.rules = updated
        return 0, "", ""


def _vlan_zone(zone_id: str):
    from types import SimpleNamespace

    return SimpleNamespace(
        zone_id=zone_id,
        bridge_name=f"br-{zone_id}",
        flat_mode_ip_start=None,
        flat_mode_ip_end=None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["-S", "-C", "restore"])
async def test_iptables_reconcile_leaves_jump_alone_after_command_failure(operation):
    initial_rules = [
        "-o br-guest -j ZONE_GUEST",
        "-i br-admin -j ZONE_ADMIN",
        "-o br-admin -j ZONE_ADMIN",
        "-j LOG_FORWARD_DROP",
    ]
    fwd = _StatefulForward(initial_rules)
    fwd.fail_operation = operation
    fs = FirewallService(zones_dict={})
    fs._reconcile_auxiliary_forward_jumps = AsyncMock(return_value=0)
    with (
        patch(
            "api.network.zones.services.firewall_service._execute_validated_command",
            new=fwd,
        ),
    ):
        assert (
            await fs.reconcile_forward_jumps([_vlan_zone("admin")], flat_mode=False)
            == 0
        )
    assert fwd.rules == initial_rules
    assert not any(call[1] == "-I" for call in fwd.calls)
