from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_REQUIREMENTS = _ROOT / "requirements.txt"
_LOCK = _ROOT / "requirements.lock"
_PY_PACKAGES = _ROOT / "image" / "build-lib" / "python-packages.sh"
_SBOM_GEN = _ROOT / "image" / "build-lib" / "sbom-generator.sh"
_FIRST_BOOT = (
    _ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "python-app.sh"
)

_APK_OWNED = ("numpy", "scipy", "scikit-learn", "pyarrow", "netifaces")

_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#\\]+)", re.MULTILINE)


def _pins(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _PIN_RE.match(stripped)
        if match:
            name = match.group(1).split("[")[0].lower().replace("_", "-")
            out[name] = match.group(2)
    return out


@pytest.fixture(scope="module")
def lock_pins() -> dict[str, str]:
    if not _LOCK.exists():
        pytest.fail("requirements.lock is missing — run: sh scripts/lock_regen.sh")
    return _pins(_LOCK)


def test_the_lock_exists_and_is_hash_pinned(lock_pins) -> None:
    text = _LOCK.read_text(encoding="utf-8")
    assert lock_pins, "no `name==version` lines found in requirements.lock"
    assert (
        "--hash=sha256:" in text
    ), "the lock carries no hashes; --require-hashes would reject it outright"
    hashed = text.count("--hash=sha256:")
    assert hashed >= len(lock_pins), (
        f"{len(lock_pins)} packages but only {hashed} hashes — some entry is "
        "version-pinned without a digest"
    )


def test_the_lock_targets_the_device_not_the_maintainer_workstation() -> None:
    header = "\n".join(_LOCK.read_text(encoding="utf-8").splitlines()[:5])
    assert "musl" in header, (
        "the lock header does not mention a musl target; regenerate with "
        "scripts/lock_regen.sh so it resolves for Alpine/aarch64"
    )


def test_every_direct_pin_survives_into_the_lock(lock_pins) -> None:
    direct = _pins(_REQUIREMENTS)
    assert direct, "requirements.txt has no == pins; the parser is wrong"
    missing = {n: v for n, v in direct.items() if n not in lock_pins}
    assert not missing, (
        f"requirements.txt pins these but the lock does not: {sorted(missing)} — "
        "the lock is stale; run: sh scripts/lock_regen.sh"
    )
    drifted = {n: (v, lock_pins[n]) for n, v in direct.items() if lock_pins[n] != v}
    assert not drifted, f"lock disagrees with requirements.txt on: {drifted}"


def test_the_lock_actually_adds_the_transitives(lock_pins) -> None:
    direct = _pins(_REQUIREMENTS)
    assert len(lock_pins) > len(direct), (
        "the lock has no more packages than requirements.txt — it cannot be "
        "resolving transitive dependencies"
    )
    assert "starlette" in lock_pins, (
        "starlette is FastAPI's HTTP core and ships on every device; its absence "
        "is the exact hole this lock exists to close"
    )


def test_the_apk_owned_natives_did_not_leak_into_the_lock(lock_pins) -> None:
    leaked = [name for name in _APK_OWNED if name in lock_pins]
    assert not leaked, (
        f"{leaked} appear in the lock, so pip would install its own copy over "
        "the apk one — on musl that means a source build under qemu and CVE "
        "tracking moving out of Alpine's secdb"
    )


def test_the_build_installs_from_the_lock_with_hash_checking() -> None:
    source = _PY_PACKAGES.read_text(encoding="utf-8")
    assert "requirements.lock" in source, "the build never looks for the lock"
    assert "--require-hashes" in source, (
        "the build installs the lock without verifying digests, which is the "
        "half of the fix that provides the integrity"
    )


def test_hash_checking_is_never_combined_with_the_self_built_wheel_cache() -> None:
    source = _PY_PACKAGES.read_text(encoding="utf-8")
    assert re.search(r'if\s+\[\[\s+-n\s+"\$hash_args"\s+\]\];\s*then', source), (
        "nothing keys the wheel-cache decision on whether hash checking is on; "
        "if both are passed every hash-pinned build fails on the first "
        "locally-built wheel"
    )


def test_the_sbom_is_generated_from_the_lock() -> None:
    source = _SBOM_GEN.read_text(encoding="utf-8")
    assert "requirements.lock" in source, (
        "sbom-generator.sh still reads requirements.txt only; every transitive "
        "stays invisible to grype"
    )


def test_first_boot_does_not_fetch_packages_from_the_internet() -> None:
    source = _FIRST_BOOT.read_text(encoding="utf-8")
    network_install = re.search(
        r"pip install(?![^\n]*--no-index)[^\n]*-r\s+requirements\.txt", source
    )
    assert (
        network_install is None
    ), "first boot still runs an index-backed `pip install -r requirements.txt`"
    assert "--no-index" in source, (
        "the offline repair path should install with --no-index from the "
        "on-image wheelhouse"
    )
