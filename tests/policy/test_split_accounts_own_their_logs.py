from __future__ import annotations

import re
from pathlib import Path

import pytest

INIT_D = Path(__file__).resolve().parents[2] / "router" / "system" / "init.d"


@pytest.mark.parametrize(
    "service", ["gadnet-worker", "gadnet-enforcer", "gadnet-browser-gateway"]
)
def test_service_account_owns_every_output_file(service: str) -> None:
    text = (INIT_D / service).read_text(encoding="utf-8")
    account = re.search(r'^command_user="(\$\{\w+\}):', text, re.MULTILINE)
    outputs = re.findall(r'--std(?:out|err) "([^"]+)"', text)
    assert account and len(outputs) == 2
    for path in outputs:
        line = rf'checkpath -f -m 0644 -o "{account[1]}:${{GADNET_GROUP}}" "{path}"'
        assert line in text, f"{service} does not own {path}"
