from __future__ import annotations

from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_INITD = _REPO / "router" / "system" / "init.d"
_OVERLAY_CHECK = _INITD / "overlay-check"

_MARKER = "/run/gadnet-overlay-degraded"

_DEPENDENTS = [
    "gadnet",
    "redis",
    "iptables-base",
    "iptables-zones",
    "bridge-interfaces",
    "first-boot-stage2",
    "avahi-daemon",
    "ippeveprinter",
]

_DEGRADED_REASONS = [
    "sig-strict",
    "missing-files-strict",
    "recovery-incomplete",
    "recovery-extract-failed",
    "unknown-mode",
]


def _read(p: Path) -> str:
    assert p.is_file(), f"missing: {p}"
    return p.read_text(encoding="utf-8", errors="replace")


def _start_region(txt: str) -> str:
    begin = txt.index("start() {")
    end = txt.index("# Check what overlay files exist on boot media")
    return txt[begin:end]


class TestOverlayCheckNeverFailsTheRunlevel:
    def test_start_clears_stale_marker(self):
        assert f"rm -f {_MARKER}" in _start_region(_read(_OVERLAY_CHECK))

    @pytest.mark.parametrize("reason", _DEGRADED_REASONS)
    def test_every_failure_path_marks_degraded(self, reason):
        assert f'_oc_mark_degraded "{reason}"' in _read(_OVERLAY_CHECK)

    def test_start_never_returns_failure(self):
        region = _start_region(_read(_OVERLAY_CHECK))
        assert "eend 1" not in region, (
            "overlay-check start() must never fail the runlevel — a failure "
            "is the degraded marker + return 0 (incident 2026-07-02)"
        )

    def test_marker_carries_reason_and_kmsg(self):
        txt = _read(_OVERLAY_CHECK)
        assert "_oc_mark_degraded()" in txt
        assert "printf 'reason=%s\\n'" in txt
        assert "/dev/kmsg" in txt

    def test_factory_first_boot_path_untouched(self):
        txt = _read(_OVERLAY_CHECK)
        assert "overlay-check-first-boot" in txt, (
            "the factory Stage-1 early-return must survive — it returns 0 "
            "WITHOUT the degraded marker so Stage 1/2 proceed normally"
        )


class TestDependentsFailFast:
    @pytest.mark.parametrize("svc", _DEPENDENTS)
    def test_dependent_refuses_on_degraded_marker(self, svc):
        txt = _read(_INITD / svc)
        assert _MARKER in txt, f"{svc} must check the degraded marker"
        assert "refusing to start" in txt, f"{svc} must refuse loudly"

    @pytest.mark.parametrize("svc", _DEPENDENTS)
    def test_check_lives_in_start_pre(self, svc):
        txt = _read(_INITD / svc)
        pre = txt.index("start_pre()")
        marker = txt.index(_MARKER)
        assert marker > pre, f"{svc}: the marker check must live inside start_pre"

    @pytest.mark.parametrize("svc", _DEPENDENTS)
    def test_need_overlay_loaded_kept_for_ordering(self, svc):
        txt = _read(_INITD / svc)
        assert "need overlay-loaded" in txt, f"{svc} must keep `need overlay-loaded`"


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
