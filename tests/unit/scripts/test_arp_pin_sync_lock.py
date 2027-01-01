from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_WRAPPER = (
    Path(__file__).resolve().parents[3] / "scripts" / "security" / "gadnet-priv.sh"
)


pytestmark = pytest.mark.skipif(
    sys.platform == "win32"
    or not shutil.which("sh")
    or not shutil.which("flock")
    or os.geteuid() != 0,
    reason="needs root, POSIX sh and flock(1)",
)

_STUB = """#!/bin/sh
echo "$$ $*" >> "{log}"
case "$1" in
    -A) [ "$2" = GADNET_ARP_PIN ] && sleep 0.2 ;;
    -L) exit 0 ;;
esac
exit 0
"""


def test_concurrent_syncs_do_not_interleave(tmp_path: Path) -> None:
    marker = tmp_path / "firewall-backend"
    marker.write_text("iptables\n", encoding="utf-8")
    wrapper = tmp_path / "gadnet-priv.sh"
    wrapper.write_text(
        _WRAPPER.read_text(encoding="utf-8")
        .replace(
            "/opt/gadnet/scripts/lib/nft-common.sh", str(tmp_path / "missing-library")
        )
        .replace("/run/gadnet-firewall-backend", str(marker))
        .replace("/run/gadnet-priv", str(tmp_path / "gadnet-priv")),
        encoding="utf-8",
    )
    log = tmp_path / "calls.log"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "ebtables"
    stub.write_text(_STUB.format(log=log), encoding="utf-8")
    stub.chmod(0o755)
    if not shutil.which("logger"):
        (bindir / "logger").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (bindir / "logger").chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ.get('PATH', '')}")
    pins = tmp_path / "pins"
    pins.write_bytes(
        b"192.168.1.10 aa:bb:cc:dd:ee:01\n192.168.1.11 aa:bb:cc:dd:ee:02\n"
    )
    procs = []
    for _ in range(2):
        with pins.open("rb") as fh:
            procs.append(
                subprocess.Popen(
                    ["sh", str(wrapper), "arp_pin_sync"],
                    stdin=fh,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
            )
    for p in procs:
        out, err = p.communicate(timeout=30)
        assert p.returncode == 0, err.decode()
        assert out.strip() == b"OK 2"

    chain_calls = [
        line.split(" ", 1)
        for line in log.read_text(encoding="utf-8").splitlines()
        if " GADNET_ARP_PIN" in line and (" -F " in line or " -A " in line)
    ]
    ops = [c[1].split()[0] for c in chain_calls]
    assert ops == ["-F", "-A", "-A", "-A", "-F", "-A", "-A", "-A"], ops
