import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
LOADER = REPO / "scripts/lib/load-system-conf.sh"
KEYS = REPO / "scripts/lib/system-conf-keys.list"
CONF = REPO / "config/system.conf"
SH = shutil.which("sh")

SKIP_DIRS = ("scripts/dev/", "scripts/tools/", "scripts/claude-hooks/")
SKIP_SUFFIX = {".py", ".js", ".mjs", ".md", ".json", ".html", ".css", ".png", ".txt"}
SOURCED = re.compile(
    r"""(?:^|[;&|({]|\bthen|\bdo|\bif|\belse)\s*(?:\.|source)\s+["']?([^\s"';)&|]+)"""
)
STATE_VARS = re.compile(
    r"\$\{?(?:SYSTEM_CONF\w*|CONF|_system_conf|_flags|ROLE_FILE|network_config|"
    r"build_timestamp_file|GADNET_IFACE_CONF|GADNET_ETC_DIR|GADNET_CONF)\b"
)


def _scripts():
    roots = ("router/scripts", "router/system", "scripts", "image/build-lib")
    for root in roots:
        for path in (REPO / root).rglob("*"):
            rel = path.relative_to(REPO).as_posix()
            if (
                path.is_file()
                and path.suffix not in SKIP_SUFFIX
                and not rel.startswith(SKIP_DIRS)
                and "__pycache__" not in rel
                and "/build/" not in rel
            ):
                yield rel, path.read_text(encoding="utf-8", errors="replace")


def test_no_script_sources_a_file_from_etc_gadnet():
    hits = []
    for rel, text in _scripts():
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for target in SOURCED.findall(line):
                if (
                    target.startswith("/etc/gadnet")
                    or (
                        target.endswith("config/system.conf")
                        and not rel.startswith("image/")
                    )
                    or STATE_VARS.match(target)
                ):
                    hits.append(f"{rel}:{number}: {line.strip()}")
    assert not hits, "\n".join(hits)


def test_the_scan_sees_a_sourced_config():
    for line in (
        ". /etc/gadnet/system.conf",
        '    source "/etc/gadnet/system.conf"',
        "[ -r x ] && . /etc/gadnet/system.conf 2>/dev/null || true",
        "x=$(. /etc/gadnet/network-interfaces.conf && echo y)",
    ):
        assert SOURCED.findall(line) and SOURCED.findall(line)[0].startswith(
            "/etc/gadnet"
        )
    assert STATE_VARS.match(SOURCED.findall('    . "$SYSTEM_CONF" 2>/dev/null')[0])


def test_key_list_matches_the_shipped_config():
    shipped = set(
        re.findall(
            r"^#?\s*(?:export\s+)?([A-Z][A-Z0-9_]+)=",
            CONF.read_text("utf-8"),
            re.MULTILINE,
        )
    )
    listed = KEYS.read_text("utf-8").split()
    assert listed == sorted(shipped), "regenerate scripts/lib/system-conf-keys.list"


def _load(tmp_path, body: str, probe: str, *, fn="load_system_conf_file") -> str:
    conf = tmp_path / "f.conf"
    conf.write_bytes(body.encode())
    done = subprocess.run(
        [SH, "-c", f". '{LOADER.as_posix()}'; {fn} '{conf.as_posix()}'; {probe}"],
        capture_output=True,
        text=True,
        timeout=60,
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "GADNET_CONF_KEYS_FILE": KEYS.as_posix(),
            "GADNET_CONF_LOAD_LOG": (tmp_path / "log").as_posix(),
        },
    )
    return done.stdout


pytestmark = pytest.mark.skipif(SH is None, reason="POSIX sh not available")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("GADNET_HOME", "/tmp/evil"),
        ("UPDATE_PUBKEY_PATH", "/tmp/p.pem"),
        ("UPDATE_KEYSET_DIR", "/tmp/keys"),
        ("UPDATE_ROOT_STAGING_DIR", "/tmp/x"),
        ("CONNTRACK_BIN", "/tmp/x"),
        ("PYTHON_PYCACHE_PREFIX", "/tmp/x"),
        ("RSYNC_VFAT_FLAGS", "-e /tmp/x"),
        ("REDIS_USER", "root"),
        ("TAR_OPTIONS", "--to-command=x"),
        ("OPENSSL_BIN", "/tmp/x"),
        ("BACKUP_STATUS_LIB", "/tmp/x"),
        ("GADNET_WORKER_USER", "root"),
        ("BACKUP_PERSISTENT_ROOT", "/etc/periodic"),
        ("BACKUP_PERSISTENT_ROOT", "/var/lib/../../etc"),
        ("ROUTER_IP", "a[$(id)]"),
        ("ROUTER_IP", "`id`"),
    ],
)
def test_loader_refuses_what_steers_a_root_script(tmp_path, key, value):
    out = _load(
        tmp_path,
        f"export {key}='{value}'\nexport ROUTER_PORT_X=1\n",
        f'echo "[${{{key}:-}}]"',
    )
    assert out == "[]\n"


def test_every_shipped_value_is_accepted(tmp_path):
    out = _load(tmp_path, CONF.read_text("utf-8"), "env")
    got = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    active = re.findall(
        r"^(?:export\s+)?([A-Z][A-Z0-9_]+)=", CONF.read_text("utf-8"), re.MULTILINE
    )
    assert set(active) - set(got) == {"EXPECTED_WAN_INTERFACE"}


def test_role_file_is_read_as_data(tmp_path):
    marker = tmp_path / "ran"
    out = _load(
        tmp_path,
        "WAN_IFACE='eth0'\nLAN_INTERFACES='eth1 eth2'\r\n"
        f"WAN_STATE='$(touch {marker.as_posix()})'\nGADNET_HOME='/tmp/evil'\n"
        f"touch {marker.as_posix()}\nIFACE_TOPOLOGY='wan+lan'",
        'echo "$WAN_IFACE|$LAN_INTERFACES|${WAN_STATE:-}|${GADNET_HOME:-}|$IFACE_TOPOLOGY"',
        fn="load_role_conf",
    )
    assert out == "eth0|eth1 eth2|||wan+lan\n"
    assert not marker.exists()


def test_role_loader_takes_every_key_the_writer_emits():
    writer = (REPO / "scripts/lib/interface-roles.sh").read_text("utf-8")
    keys = set(re.findall(r"^\s*_ir_conf_line ([A-Z_]+) ", writer, re.MULTILINE))
    body = LOADER.read_text("utf-8")
    body = body[body.index("load_role_conf() {") :]
    accepted = set(re.findall(r"[A-Z0-9_]{4,}", body[: body.index("*) continue")]))
    assert keys and keys <= accepted


def test_a_refused_role_is_named_so_the_firewall_does_not_guess(tmp_path):
    out = _load(
        tmp_path,
        "WAN_IFACE='wan0;x'\nLAN_INTERFACES='eth1'\nSTANDBY_WAN_IFACE='a$b'\n",
        'echo "[${WAN_IFACE:-}] $LAN_INTERFACES [$ROLE_CONF_REFUSED]"',
        fn="load_role_conf",
    )
    assert out == "[] eth1 [WAN_IFACE STANDBY_WAN_IFACE]\n"
