from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.unit.network.test_dnsmasq_config_validity import (
    UNIFIED_PRE_ADMIN_TEMPLATE,
    _render_main_dnsmasq,
    _zone,
)

from api.network.dns_filter import dnsmasq_ipset_generator as ipsets
from api.network.dns_filter.encrypted_dns_discovery import (
    ZoneDiscovery,
    render_dnsmasq_encrypted_dns_snippet,
)
from api.network.internet_access.sets import render_dnsmasq_conf
from api.network.zones.services.dhcp_service import DHCPService
from api.startup.startup_helpers import _render_setup_dns_config

REPO = Path(__file__).resolve().parents[2]
TOOL = REPO / "scripts" / "security" / "dnsmasq-config.sh"
RELEASE_LIB = REPO / "scripts" / "lib" / "release-requirements.sh"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="needs a POSIX shell"
)


def _run(tmp_path: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["sh", str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "DC_RUN_DIR": str(tmp_path / "run"), **env},
    )


def _filter(tmp_path: Path, text: str) -> tuple[list[str], str]:
    source = tmp_path / "in.conf"
    source.write_text(text, encoding="utf-8")
    result = _run(tmp_path, "filter", str(source))
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines(), result.stderr


def _directives(text: str) -> list[str]:
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def _generated() -> dict[str, str]:
    service = DHCPService()
    flat = {
        "admin": ("192.168.1.2", "192.168.1.10"),
        "trusted": ("192.168.1.11", "192.168.1.50"),
        "guest": ("192.168.1.51", "192.168.1.100"),
        "iot": ("192.168.1.101", "192.168.1.150"),
        "isolation": ("192.168.1.151", "192.168.1.250"),
    }
    out = {}
    for zone_id, span in flat.items():
        for admin in (True, False):
            out[f"flat {zone_id} {admin}"] = service.generate_dhcp_config(
                _zone(zone_id, flat=span), flat_mode=True, admin_configured=admin
            )
        out[f"vlan {zone_id}"] = service.generate_dhcp_config(
            _zone(zone_id), flat_mode=False
        )
    template = UNIFIED_PRE_ADMIN_TEMPLATE.read_text(encoding="utf-8")
    template = template.replace("${SETUP_DHCP_CAPTIVE_API_PREFIX}", "")
    out["pre-admin"] = re.sub(r"\$\{[A-Z_]+\}", "192.168.1.1", template)
    out["setup dns"] = _render_setup_dns_config("192.168.100.1", "wlan0", "gadnet.lan")
    domains = [f"host{i}.example.com" for i in range(200)]
    out["sets"] = "\n".join(ipsets._set_lines(domains, "a_v4", "a_v6"))
    out["profiles"] = render_dnsmasq_conf(
        [SimpleNamespace(profile_id="tv", domains=["a.example.com", "b.example.com"])]
    )
    out["encrypted dns"] = render_dnsmasq_encrypted_dns_snippet(
        [ZoneDiscovery("trusted", "192.168.1.1", doh=True, doq=True)],
        adn="gadnet.lan",
        doh_port=443,
        dohpath="/dns-query{?dns}",
        doq_port=853,
    )
    out["admin static"] = "dhcp-host=aa:bb:cc:dd:ee:ff,192.168.1.2,admin,3600s\n"
    return out


def test_everything_gadnet_generates_is_kept(tmp_path: Path) -> None:
    for name, text in _generated().items():
        kept, refused = _filter(tmp_path, text)
        assert kept == _directives(text), (name, refused)
        assert not refused, (name, refused)


@pytest.mark.parametrize("captive", [True, False])
def test_the_shipped_main_config_is_kept_whole(tmp_path: Path, captive: bool) -> None:
    text = _render_main_dnsmasq(with_captive=captive)
    main = tmp_path / "main.conf"
    main.write_text(text, encoding="utf-8")
    result = _run(
        tmp_path,
        "render",
        DC_MAIN=str(main),
        DC_DROPIN_DIR=str(tmp_path / "none"),
        DC_ZONES_DIR=str(tmp_path / "none"),
        DC_BIN="true",
    )
    assert result.returncode == 0 and not result.stderr, result.stderr
    written = (tmp_path / "run" / "dnsmasq.conf").read_text(encoding="utf-8")
    expected = [line for line in _directives(text) if not line.startswith("conf-dir=")]
    assert _directives(written) == expected


@pytest.mark.parametrize(
    "line",
    [
        "dhcp-script=/tmp/x",
        "dhcp-script=/opt/gadnet/scripts/network/dhcp-hook.sh;/tmp/x",
        "dhcp-script",
        "  dhcp-script = /tmp/x",
        '"dhcp-script"=/tmp/x',
        "--dhcp-script=/tmp/x",
        "dhcp-luascript=/tmp/x",
        "dhcp-scriptuser=root",
        "conf-script=/tmp/x",
        "conf-file=/tmp/x",
        "conf-dir=/tmp,*.conf",
        "conf-dir=/etc/dhcp/zones,*.conf",
        "user=root",
        "group=root",
        "log-facility=/etc/profile.d/x.sh",
        "dhcp-leasefile=/etc/crontabs/root",
        "pid-file=/etc/x",
        "dumpfile=/etc/x",
        "enable-tftp",
        "tftp-root=/etc",
        "addn-hosts=/etc/shadow",
        "resolv-file=/tmp/x",
        "dhcp-hostsdir=/tmp",
        "server=1.1.1.1" + " " * 1020 + "conf-script=/tmp/x",
        "server=1.1.1.1\x0bconf-script=/tmp/x",
        "address=/\u017c.example/1.1.1.1",
    ],
)
def test_a_line_that_runs_or_writes_something_is_refused(
    tmp_path: Path, line: str
) -> None:
    kept, refused = _filter(tmp_path, f"port=0\n{line}\ncache-size=5\n")
    assert kept == ["port=0", "cache-size=5"]
    assert "line 2" in refused
    assert "/tmp/x" not in refused and "shadow" not in refused


def test_a_long_comment_cannot_carry_an_option(tmp_path: Path) -> None:
    text = "".join(f"#{'x' * n}conf-script=/tmp/x\n" for n in range(1015, 1030))
    assert _filter(tmp_path, text + "port=0\n") == (["port=0"], "")


def test_links_are_not_read_and_fragments_keep_their_place(tmp_path: Path) -> None:
    zones, dropin = tmp_path / "zones", tmp_path / "d"
    zones.mkdir()
    dropin.mkdir()
    secret = tmp_path / "secret"
    secret.write_text("port=9\n", encoding="utf-8")
    (zones / "a.conf").symlink_to(secret)
    (zones / "b.conf").write_text("dhcp-range=10.0.0.2,10.0.0.9\n", encoding="utf-8")
    (dropin / "z.conf").write_text("cache-size=7\n", encoding="utf-8")
    main = tmp_path / "main.conf"
    main.write_text(
        "conf-dir=/etc/dnsmasq.d,*.conf\nno-resolv\n"
        "conf-dir=/etc/dhcp/zones,*.conf\nbogus-priv\n",
        encoding="utf-8",
    )
    env = {
        "DC_MAIN": str(main),
        "DC_DROPIN_DIR": str(dropin),
        "DC_ZONES_DIR": str(zones),
    }
    assert _run(tmp_path, "render", DC_BIN="true", **env).returncode == 0
    out = tmp_path / "run" / "dnsmasq.conf"
    assert _directives(out.read_text(encoding="utf-8")) == [
        "cache-size=7",
        "no-resolv",
        "dhcp-range=10.0.0.2,10.0.0.9",
        "bogus-priv",
    ]
    before = out.read_text(encoding="utf-8")
    (dropin / "z.conf").write_text("cache-size=8\n", encoding="utf-8")
    result = _run(tmp_path, "render", DC_BIN="false", **env)
    assert result.returncode == 0 and "keeping the previous one" in result.stderr
    assert out.read_text(encoding="utf-8") == before
    assert _run(tmp_path, "check", DC_BIN="false", **env).returncode == 1
    assert [p.name for p in (tmp_path / "run").iterdir()] == ["dnsmasq.conf"]
    out.unlink()
    assert _run(tmp_path, "render", DC_BIN="false", **env).returncode == 0
    assert out.read_text(encoding="utf-8") == "port=0\n"


def test_no_listed_option_names_a_program_or_a_path() -> None:
    text = TOOL.read_text(encoding="utf-8")
    listed = set(re.search(r'DC_OPTIONS="(.*?)"', text, re.DOTALL).group(1).split())
    assert len(listed) > 80
    dangerous = {
        *("dhcp-script", "dhcp-luascript", "dhcp-scriptuser", "script-arp"),
        *("conf-script", "conf-file", "conf-dir", "user", "group", "pid-file"),
        *("log-facility", "dhcp-leasefile", "dumpfile", "dnssec-timestamp"),
        *("enable-tftp", "tftp-root", "addn-hosts", "hostsdir", "resolv-file"),
        *("dhcp-hostsfile", "dhcp-hostsdir", "dhcp-optsfile", "dhcp-optsdir"),
        *("enable-dbus", "enable-ubus", "read-ethers"),
    }
    assert not listed & dangerous


def test_the_service_hook_is_added_once(tmp_path: Path) -> None:
    confd = tmp_path / "etc" / "conf.d" / "dnsmasq"
    confd.parent.mkdir(parents=True)
    confd.write_text('rc_need="gadnet-dnsmasq-guard"\n', encoding="utf-8")
    for _ in range(2):
        assert _run(tmp_path, "install-hook", str(tmp_path)).returncode == 0
    text = confd.read_text(encoding="utf-8")
    assert text.startswith('rc_need="gadnet-dnsmasq-guard"\n')
    assert text.count("cfgfile=/run/gadnet-dnsmasq/dnsmasq.conf") == 1


@pytest.mark.parametrize("failure", [None, "check", "restart"])
def test_an_update_moves_the_service_to_the_filtered_copy(
    tmp_path: Path, failure: str | None
) -> None:
    confd = tmp_path / "dnsmasq"
    confd.write_text("old\n", encoding="utf-8")
    calls = tmp_path / "calls"
    tool = tmp_path / "tool.sh"
    tool.write_text(
        f'[ "$1" = check ] && exit {int(failure == "check")}\n'
        f'echo "# GADNET dnsmasq-config hook v1" >> "{confd}"\n',
        encoding="utf-8",
    )
    script = (
        f'. "{RELEASE_LIB}"\n'
        f'rc-service() {{ echo "$*" >> "{calls}"; '
        f'case "$*" in *restart) return {int(failure == "restart")} ;; esac; }}\n'
        "release_dnsmasq_hook; release_dnsmasq_hook\n"
    )
    shell = shutil.which("bash") or "sh"
    result = subprocess.run(  # noqa: S603
        [shell, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
        env={
            **os.environ,
            "RR_DNSMASQ_TOOL": str(tool),
            "RR_DNSMASQ_CONFD": str(confd),
        },
    )
    assert result.returncode == 0, result.stderr
    ran = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    assert ("hook v1" in confd.read_text(encoding="utf-8")) is (failure is None)
    if failure is None:
        assert ran.count("--nodeps dnsmasq restart") == 1
    elif failure == "check":
        assert not ran
    else:
        assert "--nodeps dnsmasq start" in ran
    assert not (tmp_path / "dnsmasq.pre-hook").exists()
