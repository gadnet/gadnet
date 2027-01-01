import runpy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


def test_recover_installed_inventory(tmp_path, monkeypatch):
    module = runpy.run_path(str(Path("scripts/tools/rebuild-installed-inventory.py")))
    monkeypatch.setattr(
        "importlib.metadata.distributions",
        lambda: [SimpleNamespace(metadata={"Name": "Example_Package"}, version="1.2")],
    )
    monkeypatch.setattr("subprocess.check_output", Mock(return_value="aarch64\n"))
    apk = tmp_path / "installed"
    apk.write_text("P:unbound\nV:1.24.0-r0\n\n")
    rows = module["installed_components"](apk)
    assert {row["purl"] for row in rows} == {
        "pkg:pypi/example-package@1.2",
        "pkg:apk/alpine/unbound@1.24.0-r0?arch=aarch64",
    }
    apk.write_text("")
    with pytest.raises(ValueError, match="refusing empty inventory"):
        module["installed_components"](apk)
