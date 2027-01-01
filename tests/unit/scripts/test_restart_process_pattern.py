import re
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("command", "matches"),
    [
        ("/opt/gadnet/venv/bin/python3 -m api.main", True),
        ("/opt/gadnet/venv/bin/uvicorn api.main:app", True),
        ("uvicorn --app-dir /opt/gadnet api.main:app", True),
        ("python3 -m api.worker", False),
        ("redis-server 127.0.0.1:6379", False),
    ],
)
def test_restart_pattern_finds_main_processes(command, matches):
    root = Path(__file__).resolve().parents[3]
    source = (root / "router/scripts/service/gadnet-restart.sh").read_text(
        encoding="utf-8"
    )
    pattern = re.search(
        r"^GADNET_PROCESS_PATTERN='([^']+)'", source, re.MULTILINE
    ).group(1)
    assert bool(re.search(pattern, command)) is matches
