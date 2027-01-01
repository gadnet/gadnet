import json

import pytest
from tests.policy import test_rpi_fan_module_loaded as kernel


def _inventory(root, version, *, properties=(), modules=()):
    path = root / "artifacts" / f"sbom-alpine-{version}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "metadata": {"properties": list(properties)},
                "components": [
                    {"name": f"/lib/modules/6.12/kernel/drivers/{name}.ko.gz"}
                    for name in modules
                ],
            }
        ),
        encoding="utf-8",
    )


def test_explicit_package_only_ota_keeps_base_image_kernel(tmp_path, monkeypatch):
    monkeypatch.setattr(kernel, "REPO", tmp_path)
    _inventory(tmp_path, "1.0.0", modules=("pwm-fan",))
    _inventory(
        tmp_path,
        "1.0.1",
        properties=(
            {
                "name": "gadnet:inventory-scope",
                "value": "software packages; no filesystem attestation",
            },
            {"name": "gadnet:ota-base-release", "value": "1.0.0"},
        ),
    )
    assert kernel._shipped_kernel_modules() == {"pwm_fan"}


def test_full_image_without_modules_never_uses_older_image(tmp_path, monkeypatch):
    monkeypatch.setattr(kernel, "REPO", tmp_path)
    _inventory(tmp_path, "1.0.0", modules=("pwm-fan",))
    _inventory(tmp_path, "1.0.1")
    assert kernel._shipped_kernel_modules() == set()


@pytest.mark.parametrize("base", ["1.0.0", "1.0.1", "../../other", ""])
def test_missing_or_invalid_ota_base_fails_closed(tmp_path, monkeypatch, base):
    monkeypatch.setattr(kernel, "REPO", tmp_path)
    _inventory(
        tmp_path,
        "1.0.1",
        properties=(
            {
                "name": "gadnet:inventory-scope",
                "value": "software packages; no filesystem attestation",
            },
            {"name": "gadnet:ota-base-release", "value": base},
        ),
    )
    with pytest.raises(AssertionError):
        kernel._shipped_kernel_modules()
