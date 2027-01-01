from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_FIRST_BOOT = _ROOT / "router" / "system" / "first-boot"
_TEMPLATE = _FIRST_BOOT / "config" / "dnsmasq-gadnet-setup.conf.template"
_ADDITIONAL = _FIRST_BOOT / "lib" / "services" / "startup" / "additional.sh"
_DHCP_DNS = _FIRST_BOOT / "lib" / "network" / "dhcp-dns.sh"
_SYSTEM_CONF = _ROOT / "config" / "system.conf"

_SH = shutil.which("sh")


def _prefix_block(path: Path, var: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(
        rf"^\s*(?:local\s+)?{var}=\"# \"\n.*?^\s*fi\n", text, re.MULTILINE | re.DOTALL
    )
    assert match, f"{path.name}: no {var} block"
    return match.group(0)


def _run_prefix(path: Path, var: str, flag: str | None, trusted: str = "false") -> str:
    block = _prefix_block(path, var).replace("local ", "")
    env_line = "" if flag is None else f"SETUP_DHCP_CAPTIVE_API={flag}\n"
    script = f"CAPTIVE_PORTAL_API_TRUSTED={trusted}\n{env_line}{block}printf '[%s]' \"${var}\"\n"
    result = subprocess.run(  # noqa: S603
        [_SH, "-c", script], capture_output=True, text=True, timeout=10, check=True
    )
    return result.stdout


@pytest.mark.skipif(_SH is None, reason="sh required to run the renderer logic")
@pytest.mark.parametrize(
    ("path", "var"),
    [
        (_ADDITIONAL, "captive_api_prefix"),
        (_DHCP_DNS, "SETUP_DHCP_CAPTIVE_API_PREFIX"),
    ],
)
def test_option_114_is_commented_out_unless_enabled(path: Path, var: str) -> None:
    assert _run_prefix(path, var, None) == "[# ]"
    assert _run_prefix(path, var, "false") == "[# ]"
    assert _run_prefix(path, var, "true") == "[# ]"
    assert _run_prefix(path, var, "false", "true") == "[# ]"
    assert _run_prefix(path, var, "true", "true") == "[]"


def test_both_renderers_put_the_prefix_on_the_114_line() -> None:
    template = _TEMPLATE.read_text(encoding="utf-8")
    assert re.search(
        r"^\$\{SETUP_DHCP_CAPTIVE_API_PREFIX\}dhcp-option-force=114,",
        template,
        re.MULTILINE,
    )
    assert not re.search(r"^dhcp-option-force=114,", template, re.MULTILINE)
    assert (
        r"s|\${SETUP_DHCP_CAPTIVE_API_PREFIX}|${captive_api_prefix}|g"
        in _ADDITIONAL.read_text(encoding="utf-8")
    )

    dhcp_dns = _DHCP_DNS.read_text(encoding="utf-8")
    assert re.search(
        r"^\$\{SETUP_DHCP_CAPTIVE_API_PREFIX\}dhcp-option-force=114,",
        dhcp_dns,
        re.MULTILINE,
    )
    assert not re.search(r"^dhcp-option-force=114,", dhcp_dns, re.MULTILINE)


def test_ios_probe_hijack_stays_unconditional() -> None:
    for path in (_TEMPLATE, _DHCP_DNS):
        text = path.read_text(encoding="utf-8")
        assert re.search(
            r"^address=/captive\.apple\.com/\$\{ROUTER_IP", text, re.MULTILINE
        ), path.name


def test_system_conf_default_is_off() -> None:
    text = _SYSTEM_CONF.read_text(encoding="utf-8")
    assert re.search(r'^export SETUP_DHCP_CAPTIVE_API="false"$', text, re.MULTILINE)
