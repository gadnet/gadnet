import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "image/build-lib/gadnet-install.sh"


@pytest.mark.parametrize(
    "action", ["native", "builtin", "matching_bundle", "wrong_bundle", "missing"]
)
def test_image_requires_native_or_exact_abi_vlan_action(tmp_path, action):
    kernel = tmp_path / "lib/modules/6.18.60-0-rpi"
    kernel.mkdir(parents=True)
    if action == "native":
        (kernel / "act_vlan.ko.xz").write_bytes(b"module")
    elif action == "builtin":
        (kernel / "modules.builtin").write_text("kernel/net/sched/act_vlan.ko\n")
    elif "bundle" in action:
        abi = "6.18.60-0-rpi" if action == "matching_bundle" else "6.18.59-0-rpi"
        module = tmp_path / f"opt/gadnet/scripts/lib/kernel-modules/{abi}/act_vlan.ko"
        module.parent.mkdir(parents=True)
        module.write_bytes(b"module")
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; error() { echo "$*" >&2; }; verify_priority_tag_modules "$2" /opt/gadnet',
            "probe",
            str(SCRIPT),
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) == (
        action in {"native", "builtin", "matching_bundle"}
    ), result.stderr
