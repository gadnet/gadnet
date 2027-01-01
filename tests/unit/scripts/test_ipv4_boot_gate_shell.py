import subprocess
from pathlib import Path

import pytest

_GATE_SCRIPT = Path("scripts/lib/ipv4-boot-gate.sh")


@pytest.mark.parametrize(
    ("module_present", "release_line", "expected"),
    [
        (True, "        await _release_startup_ipv4_gate()", True),
        (True, "        await _record_startup_completion()", False),
        (True, "        # await _release_startup_ipv4_gate()", False),
        (False, "        await _release_startup_ipv4_gate()", False),
    ],
)
def test_gate_requires_paired_runtime(tmp_path, module_present, release_line, expected):
    (tmp_path / "configured").touch()
    if module_present:
        (tmp_path / "module.py").touch()
    (tmp_path / "lifespan.py").write_text(release_line + "\n")
    shell = _GATE_SCRIPT.read_text()
    for real, test_name in {
        "/etc/gadnet/.setup-complete": "configured",
        "/run/openrc/started/gadnet": "running",
        "/opt/gadnet/api/network/routing/ipv4_boot_gate.py": "module.py",
        "/opt/gadnet/api/startup/lifespan.py": "lifespan.py",
        "/run/gadnet-ipv4-boot-gate": "armed",
    }.items():
        shell = shell.replace(real, str(tmp_path / test_name))
    fake_ip = """
ip() {
    printf '%s\n' "$*" >> "$log"
    case "$*" in
        '-N -4 rule show pref 0') echo '0: from all lookup 255';;
        '-N -4 rule show pref 1')
            if [ -f "$installed" ]; then echo '1: not from all iif lo 8 proto 242'; fi;;
        '-4 rule add pref 1 not iif lo prohibit protocol 242') : > "$installed";;
        *) return 1;;
    esac
}
"""
    subprocess.run(
        [
            "sh",
            "-ec",
            'log="$1"; installed="$2";\n' + fake_ip + shell + "\narm_ipv4_boot_gate",
            "test-ipv4-gate",
            str(tmp_path / "ip.log"),
            str(tmp_path / "installed"),
        ],
        check=True,
        text=True,
        capture_output=True,
    )
    assert (tmp_path / "armed").exists() is expected
    assert (tmp_path / "ip.log").exists() is expected
    if expected:
        assert (tmp_path / "ip.log").read_text().splitlines() == [
            "-N -4 rule show pref 0",
            "-N -4 rule show pref 1",
            "-4 rule add pref 1 not iif lo prohibit protocol 242",
            "-N -4 rule show pref 1",
        ]
