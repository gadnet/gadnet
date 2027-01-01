import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="POSIX shell required")


def functions(path, *names):
    source = path.read_text(encoding="utf-8")
    return "\n".join(
        re.search(
            r"^" + name + r"\(\) \{\n.*?^\}", source, re.MULTILINE | re.DOTALL
        ).group()
        for name in names
    )


@pytest.mark.parametrize(
    "renderer", ["_ib_nft_emergency", "_ib_nft_emergency_standalone"]
)
@pytest.mark.parametrize("stage", ["pre_admin", "post_admin"])
@pytest.mark.parametrize(
    "active,raw,standby",
    [
        ("wan0", "wan0", ""),
        ("ppp0", "raw0", "spare0 sparev0"),
        ("wanv100", "raw0", "spare0"),
    ],
)
def test_emergency_allowlists_lan_and_never_raw_standby_or_unknown(
    tmp_path, renderer, stage, active, raw, standby
):
    program = functions(
        ROOT / "router/system/init.d/iptables-base",
        "_ib_emergency_lan_ifaces",
        "_ib_nft_emergency",
        "_ib_nft_emergency_standalone",
    )
    program += f"""
nft_tmpfile() {{ mktemp ./render.XXXXXX; }}
nft() {{ if [ "$2" = - ]; then cat; else cat "$2"; fi; }}
ewarn() {{ :; }}
NFT_SKELETON=/dev/null
BR_LAN_NAME=br-home
ADMIN_BRIDGE=br-admin
WAN_IFACE={active}
WAN_RAW_IFACE={raw}
WAN_STANDBY_DEVS="{standby}"
{renderer} {stage}
"""
    proc = subprocess.run(
        ["sh", "-s"],
        input=program,
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    incoming = [
        r
        for r in lines
        if (" INPUT " in r or " input " in r or " GADNET_BASE_INPUT " in r)
    ]
    accepts = [r for r in incoming if " accept " in r]
    assert any('iifname "br-home"' in r for r in accepts)
    assert any('iifname "br-admin"' in r for r in accepts)
    assert not any("iifname !=" in r for r in accepts)
    assert all('iifname "' in r or "ct state established,related" in r for r in accepts)
    for external in [active, raw, *standby.split(), "unknown0"]:
        assert not any(f'iifname "{external}"' in r for r in accepts)
    assert not list(tmp_path.iterdir()), "renderer left temporary files behind"


def test_recovery_bridge_cannot_also_be_an_external_interface(tmp_path):
    program = functions(
        ROOT / "router/system/init.d/iptables-base", "_ib_emergency_lan_ifaces"
    )
    program += "\nBR_LAN_NAME=raw0\nADMIN_BRIDGE=spare0\nWAN_IFACE=ppp0\nWAN_RAW_IFACE=raw0\nWAN_STANDBY_DEVS=spare0\n_ib_emergency_lan_ifaces\n"
    proc = subprocess.run(
        ["sh", "-s"],
        input=program,
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert proc.returncode == 0 and not proc.stdout
