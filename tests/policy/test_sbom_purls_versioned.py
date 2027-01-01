from __future__ import annotations

import json
from pathlib import Path

import pytest

ARTIFACTS = Path("artifacts")

VERSIONED_SURFACES = ("sbom-python-", "sbom-pwa-")


def _surface_sboms() -> list[Path]:
    found: list[Path] = []
    for prefix in VERSIONED_SURFACES:
        found.extend(sorted(ARTIFACTS.glob(f"{prefix}*.json")))
    return found


@pytest.mark.parametrize("sbom_path", _surface_sboms(), ids=lambda p: p.name)
def test_every_component_has_a_versioned_purl(sbom_path: Path) -> None:
    doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    components = doc.get("components", [])
    assert components, f"{sbom_path.name} has no components — generator likely failed"

    offenders = [
        c.get("name", "<unnamed>")
        for c in components
        if c.get("version") in (None, "") or "@" not in str(c.get("purl", ""))
    ]
    assert not offenders, (
        f"{sbom_path.name}: {len(offenders)} component(s) have no resolvable "
        f"version, so grype cannot match CVEs against them: "
        f"{', '.join(sorted(offenders))}. "
        "Replace the corresponding '>=' pin with '==' and regenerate "
        "(bash scripts/sbom_regen_local.sh)."
    )


def test_requirements_uses_exact_pins_only() -> None:
    req = Path("requirements.txt")
    if not req.exists():
        pytest.skip("requirements.txt missing")

    loose: list[str] = []
    for lineno, raw in enumerate(req.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if ">=" in line or "~=" in line or (">" in line and "==" not in line):
            loose.append(f"{lineno}: {line}")

    assert not loose, (
        "requirements.txt must use exact (==) pins — a loose pin produces a "
        "versionless SBOM purl that the CVE scan cannot match:\n  " + "\n  ".join(loose)
    )
