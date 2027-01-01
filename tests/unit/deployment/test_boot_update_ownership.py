import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0,
    reason="real ownership repair requires Linux root",
)
def test_boot_repairs_restored_parent_without_taking_over_api(tmp_path):
    home = tmp_path / "gadnet"
    scripts = home / "scripts"
    scripts.mkdir(parents=True)
    api = home / "api"
    api.mkdir()
    for path in (home, api):
        os.chown(path, 65534, 65534)
        path.chmod(0o755)
    helper = scripts / "helper.sh"
    helper.write_text("#!/bin/sh\n")
    helper.chmod(0o777)
    source = Path("router/system/init.d/gadnet-initd-sync").read_text()
    body = source.split("start() {", 1)[1].split("    # After overlay recovery", 1)[0]
    body = body.replace("/opt/gadnet", str(home))
    result = subprocess.run(
        [
            "sh",
            "-c",
            "ebegin() { :; }; ewarn() { :; }; eend() { :; }; start() {"
            + body
            + "\n}; start",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert home.stat().st_uid == 0
    assert home.stat().st_mode & 0o777 == 0o755
    assert scripts.stat().st_uid == 0
    assert helper.stat().st_uid == 0
    assert helper.stat().st_mode & 0o022 == 0
    assert api.stat().st_uid == 65534
