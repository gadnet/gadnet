from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOAS = REPO / "scripts" / "deployment" / "doas.conf"
RULE = re.compile(
    r"^permit\s+(?:setenv\s+\{[^}]*\}\s+|\w+\s+)*?(?P<user>[\w-]+)\s+as\s+root"
    r"\s+cmd\s+(?P<cmd>\S+)(?:\s+args(?P<args>.*))?$"
)

NO_BROAD_PERMIT = {
    "ip",
    "hostapd",
    "hostapd_cli",
    "wpa_supplicant",
    "wpa_cli",
    "unbound",
    "dnsmasq",
    "ethtool",
    "nmap",
    "tc",
    "unbound-control",
    "unbound-checkconf",
}
NO_PERMIT_AT_ALL = NO_BROAD_PERMIT - {"dnsmasq"}


def _rules() -> list[tuple[int, str, str | None]]:
    out = []
    for n, line in enumerate(DOAS.read_text(encoding="utf-8").splitlines(), 1):
        m = RULE.match(line.strip())
        if m:
            out.append((n, m.group("cmd"), m.group("args")))
    return out


def test_parser_sees_the_permits() -> None:
    assert len(_rules()) > 50


def test_no_args_less_permit_for_root_shell_binaries() -> None:
    bad = [
        f"doas.conf:{n} {cmd}"
        for n, cmd, args in _rules()
        if cmd.rsplit("/", 1)[-1] in NO_BROAD_PERMIT and not (args or "").strip()
    ]
    assert not bad, bad


def test_wrapped_and_unused_binaries_have_no_permit() -> None:
    bad = [
        f"doas.conf:{n} {cmd}"
        for n, cmd, _args in _rules()
        if cmd.rsplit("/", 1)[-1] in NO_PERMIT_AT_ALL
    ]
    assert not bad, bad


def test_dnsmasq_has_no_permit_not_even_test() -> None:
    dnsmasq = sorted(
        {
            (args or "").strip()
            for _n, cmd, args in _rules()
            if cmd == "/usr/sbin/dnsmasq"
        }
    )
    assert dnsmasq == []


def test_split_uid_least_privilege() -> None:
    user_rules: dict[str, list[tuple[int, str, str | None]]] = {}
    for n, line in enumerate(DOAS.read_text(encoding="utf-8").splitlines(), 1):
        m = RULE.match(line.strip())
        if m:
            user_rules.setdefault(m.group("user"), []).append(
                (n, m.group("cmd"), m.group("args"))
            )
    assert not user_rules.get(
        "gadnet-browser-gateway"
    ), "gadnet-browser-gateway must have zero doas permits"
    forbidden_for_split = (
        "gadnet-ssh-apply.sh",
        "gadnet-key-escrow.sh",
        "gadnet-wan-switch.sh",
        "setup-ap-control.sh",
        "modprobe",
        "rc-update",
        "reboot",
        "poweroff",
    )
    for user in ("gadnet-worker", "gadnet-enforcer"):
        assert user_rules.get(user), f"expected permits for {user}"
        for n, cmd, args in user_rules[user]:
            joined = f"{cmd} {args or ''}"
            for bad in forbidden_for_split:
                assert bad not in joined, f"doas.conf:{n} {user} must not permit {bad}"
            if user == "gadnet-enforcer":
                assert "gadnet-update-apply.sh" not in joined
            else:
                assert "rollback" not in joined


def test_the_wrapper_subcommands_exist() -> None:
    wrapper = (REPO / "scripts" / "security" / "gadnet-priv.sh").read_text(
        encoding="utf-8"
    )
    assert "\n    ip)\n" in wrapper
    assert "\n    hostapd_cli)\n" in wrapper
    assert "\n    nmap)\n" in wrapper


def test_the_dnsmasq_caller_argv_matches_the_permit() -> None:
    src = (REPO / "router/api" / "startup" / "startup_helpers.py").read_text(
        encoding="utf-8"
    )
    assert 'priv_command_argv("setup_dns_start")' in src
    assert "dnsmasq-setup-dns.conf" not in src
    for caller in (
        REPO / "router/api" / "network" / "zones" / "services" / "dhcp_service.py",
        REPO / "router/api" / "network" / "wireless" / "setup_ap.py",
    ):
        assert 'priv_command_argv("dnsmasq_check")' in caller.read_text(
            encoding="utf-8"
        ), caller
