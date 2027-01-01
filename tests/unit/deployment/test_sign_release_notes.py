from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import pytest

_PATH = (
    Path(__file__).resolve().parents[3] / "release" / "publishing" / "sign_release.py"
)
_spec = importlib.util.spec_from_file_location("sign_release", _PATH)
assert _spec and _spec.loader
sign_release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sign_release)

GOOD = {
    "kind": "security",
    "summary": 'Fixes "quoted" things & more.',
    "summary_pl": "Poprawki: zażółć gęślą jaźń.",
    "fix": ["unbound 1.25.2"],
    "min_from": "0.1.2",
    "reboot_required": True,
}


def _write(tmp_path: Path, notes: object) -> Path:
    p = tmp_path / "notes.json"
    p.write_text(json.dumps(notes, ensure_ascii=False), encoding="utf-8")
    return p


def test_valid_notes_build_the_full_command(tmp_path: Path) -> None:
    notes = sign_release.load_notes(_write(tmp_path, GOOD))
    args = argparse.Namespace(
        version="0.1.22",
        channel="stable",
        bundle="/in/gadnet-0.1.22.tar.gz",
        artifacts="/in",
        requirements_sha256="a" * 64,
        releases_dir="releases",
        public_key="",
    )
    argv = sign_release.build_argv(args, notes)[1:]
    assert argv[:1] == ["tools/publish_release.py"]
    pairs = dict(zip(argv[1::2], argv[2::2], strict=False))
    assert pairs["--kind"] == "security"
    assert pairs["--summary-pl"] == "Poprawki: zażółć gęślą jaźń."
    assert pairs["--summary"] == 'Fixes "quoted" things & more.'
    assert pairs["--cve-report"] == "/in/cve-0.1.22.json"
    assert pairs["--sbom"] == "/in/sbom-condensed-0.1.22.json"
    assert argv.count("--sbom-full") == 2
    assert "/in/sbom-python-0.1.22.json" in argv
    assert "/in/sbom-pwa-0.1.22.json" in argv
    assert argv[-1] == "--reboot-required"
    assert "--public-key" not in argv


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"kind": "hotfix"}, "kind must be"),
        ({"summary": ""}, "summary must be"),
        ({"summary_pl": None}, "summary_pl must be"),
        ({"fix": ["unbound CVE-2026-93990"]}, "must not name CVE ids"),
        ({"fix": "unbound"}, "fix must be a list"),
        ({"min_from": "../x"}, "min_from must be"),
        ({"reboot_required": "yes"}, "reboot_required must be"),
        ({"extra": 1}, "unknown key"),
    ],
)
def test_bad_notes_are_refused(tmp_path: Path, change: dict, message: str) -> None:
    with pytest.raises(SystemExit) as exc:
        sign_release.load_notes(_write(tmp_path, {**GOOD, **change}))
    assert message in str(exc.value)


def test_notes_must_be_an_object(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        sign_release.load_notes(_write(tmp_path, ["not", "an", "object"]))


def test_offline_update_inputs_are_passed_through(tmp_path: Path) -> None:
    notes = {"kind": "feature", "summary": "S.", "summary_pl": "S."}
    args = argparse.Namespace(
        version="0.1.52",
        channel="stable",
        bundle="/in/gadnet-0.1.52.tar.gz",
        artifacts="/in",
        requirements_sha256="a" * 64,
        releases_dir="releases",
        public_key="",
        image="/img/gadnet-alpine-rpi5.img.gz",
        bmap="/img/gadnet-alpine-rpi5.bmap",
        tools_dir="/in/card-updater",
    )
    argv = sign_release.build_argv(args, notes)
    assert argv[argv.index("--image") + 1] == "/img/gadnet-alpine-rpi5.img.gz"
    assert argv[argv.index("--bmap") + 1] == "/img/gadnet-alpine-rpi5.bmap"
    assert argv[argv.index("--tools-dir") + 1] == "/in/card-updater"
