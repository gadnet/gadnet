from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3] / "scripts/tools/card_updater_build_info.py"
)
SPEC = importlib.util.spec_from_file_location("card_build_info", SCRIPT)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


@pytest.fixture
def build(tmp_path: Path):
    root, out = tmp_path / "repo", tmp_path / "out"
    for rel in (
        "tools/card-updater/main.go",
        "scripts/tools/build_card_updater.sh",
        "scripts/tools/card_updater_build_info.py",
        "config/release-public-key-slhdsa.pem",
        "router/api/static/images/gadnet-logo-192x192.png",
    ):
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("source")
    out.mkdir()
    for name in mod.ARTIFACTS:
        (out / name).write_bytes(name.encode())
    mod.record(root, out, "1.2.3")
    return root, out


def test_matching_build_is_accepted(build):
    root, out = build
    mod.verify(root, out, "1.2.3")


@pytest.mark.parametrize(
    "defect", ["source", "stage-library", "version", "binary", "missing", "receipt"]
)
def test_stale_or_incomplete_build_is_rejected(build, defect):
    root, out = build
    version = "1.2.3"
    if defect == "source":
        (root / "tools/card-updater/main.go").write_text("fixed source")
    elif defect == "stage-library":
        path = root / "router/system/first-boot/lib/new.sh"
        path.parent.mkdir(parents=True)
        path.write_text("new provisioning dependency")
    elif defect == "version":
        version = "1.2.4"
    elif defect == "binary":
        (out / mod.ARTIFACTS[0]).write_bytes(b"damaged")
    elif defect == "missing":
        (out / mod.ARTIFACTS[-1]).unlink()
    else:
        (out / mod.RECEIPT).unlink()
    with pytest.raises((OSError, ValueError)):
        mod.verify(root, out, version)
