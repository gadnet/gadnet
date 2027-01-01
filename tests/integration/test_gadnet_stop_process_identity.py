import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("argv", "state", "birth", "expected"),
    [
        (["python3", "/opt/gadnet/api/main.py"], "S", "123", 0),
        (["python3", "-m", "api.main"], "S", "123", 0),
        (["python3", "-m", "api.worker"], "S", "123", 1),
        (["python3", "-m", "api.main_other"], "S", "123", 1),
        (["python3", "-c", "print(' -m api.main ')"], "S", "123", 1),
        (["python3", "-m", "api.main"], "Z", "123", 1),
        (["python3", "-m", "api.main"], "S", "456", 1),
    ],
)
def test_main_identity(tmp_path, argv, state, birth, expected):
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("POSIX shell required")
    source = (ROOT / "router/system/init.d/gadnet").read_text()
    function = source.split("_gadnet_main_alive() {", 1)[1].split("\n}\n", 1)[0]
    process = tmp_path / "42"
    process.mkdir()
    fields = ["42", "(python3)", state] + ["0"] * 18 + [birth]
    (process / "stat").write_text(" ".join(fields))
    (process / "cmdline").write_bytes(b"\0".join(s.encode() for s in argv) + b"\0")
    function = function.replace("/proc/", tmp_path.as_posix() + "/")
    result = subprocess.run(
        [
            shell,
            "-c",
            "GADNET_HOME=/opt/gadnet\n_gadnet_main_alive() {"
            + function
            + "\n}\n_gadnet_main_alive 42 123",
        ],
        capture_output=True,
        check=False,
    )
    assert result.returncode == expected, result.stderr.decode()
