from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "image" / "build-lib" / "cve-autoheal.sh"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")

CONTINUE = 0
STOP = 1

ALL_HEAL_CODES = [0, 1, 2, 7, 10, 11, 12]


def _run(
    scan_rc: int,
    heal_rc: int,
    stage: str | None = None,
    **env_overrides: str,
) -> tuple[int, str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "SBOM_SCAN_FAIL_CLOSED",
            "GADNET_RELEASE_BUILD",
            "CVE_AUTOHEAL_ALLOW_RELEASE",
            "CVE_GATE_STRICT_UNACTIONABLE",
            "CVE_GATE_PUBLICATION_FATAL",
            "SBOM_SKIP",
        }
    }
    env.update(env_overrides)
    call = f"cve_gate_decision {scan_rc} {heal_rc}"
    if stage is not None:
        call += f" {stage}"
    script = (
        f"source '{WRAPPER.as_posix()}'; "
        f'{call}; echo "DECISION=$?"; '
        'echo "VERDICT=${CVE_PUBLICATION_VERDICT:-}"'
    )
    assert BASH is not None
    proc = subprocess.run(  # noqa: S603
        [BASH, "-c", script], env=env, capture_output=True, text=True, check=False
    )
    decision: int | None = None
    verdict = ""
    for line in proc.stdout.splitlines():
        if line.startswith("DECISION="):
            decision = int(line.split("=", 1)[1])
        elif line.startswith("VERDICT="):
            verdict = line.split("=", 1)[1]
    if decision is None:
        raise AssertionError(
            f"the gate printed no decision:\n{proc.stdout}\n{proc.stderr}"
        )
    return decision, verdict, proc.stderr


def _decide(
    scan_rc: int, heal_rc: int, stage: str | None = None, **env_overrides: str
) -> int:
    return _run(scan_rc, heal_rc, stage, **env_overrides)[0]


def _verdict(
    scan_rc: int, heal_rc: int, stage: str | None = None, **env_overrides: str
) -> str:
    return _run(scan_rc, heal_rc, stage, **env_overrides)[1]


@pytest.mark.parametrize("heal_rc", ALL_HEAL_CODES)
@pytest.mark.parametrize("scan_rc", [0, 1, 2])
def test_construction_never_stops_the_build(heal_rc: int, scan_rc: int) -> None:
    assert _decide(scan_rc, heal_rc, "construction") == CONTINUE


@pytest.mark.parametrize("heal_rc", [1, 7, 10, 12])
def test_construction_still_records_an_adverse_verdict(heal_rc: int) -> None:
    assert _verdict(0, heal_rc, "construction").startswith("unfit:")


@pytest.mark.parametrize(
    ("release", "fail_closed"),
    [("1", "1"), ("1", "0"), ("0", "1")],
)
def test_construction_ignores_every_strictness_knob(
    release: str, fail_closed: str
) -> None:
    assert (
        _decide(
            0,
            10,
            "construction",
            GADNET_RELEASE_BUILD=release,
            SBOM_SCAN_FAIL_CLOSED=fail_closed,
            CVE_GATE_STRICT_UNACTIONABLE="1",
        )
        == CONTINUE
    )


def test_construction_says_which_phase_takes_the_verdict() -> None:
    _, _, stderr = _run(0, 10, "construction")
    assert "11.5" in stderr
    assert "publication" in stderr


@pytest.mark.parametrize("scan_rc", [0, 1, 2, 3])
def test_a_clean_healer_verdict_continues_whatever_the_delta_said(
    scan_rc: int,
) -> None:
    assert _decide(scan_rc, 0, "publication") == CONTINUE
    assert _verdict(scan_rc, 0, "publication") == "fit"


@pytest.mark.parametrize("scan_rc", [0, 1, 2, 3])
def test_a_healer_that_could_not_run_does_not_block_a_first_build(
    scan_rc: int,
) -> None:
    assert _decide(scan_rc, 2, "publication") == CONTINUE
    assert _verdict(scan_rc, 2, "publication") == "unknown"


@pytest.mark.parametrize("scan_rc", [0, 1, 2])
def test_a_dev_build_keeps_its_image_when_a_refusal_stands(scan_rc: int) -> None:
    decision, verdict, _ = _run(scan_rc, 10, "publication")
    assert decision == CONTINUE
    assert verdict == "unfit:10"


def test_a_release_build_refuses_to_publish_on_a_refusal() -> None:
    assert _decide(0, 10, "publication", GADNET_RELEASE_BUILD="1") == STOP


def test_publication_is_the_default_stage_so_a_forgotten_argument_fails_closed() -> (
    None
):
    assert _decide(0, 10, None, GADNET_RELEASE_BUILD="1") == STOP


def test_the_escape_hatch_covers_every_adverse_arm() -> None:
    for heal_rc in (1, 10, 12):
        assert (
            _decide(
                0,
                heal_rc,
                "publication",
                GADNET_RELEASE_BUILD="1",
                SBOM_SCAN_FAIL_CLOSED="0",
            )
            == CONTINUE
        )


def test_the_publication_fatal_knob_makes_a_dev_build_strict() -> None:
    assert _decide(0, 10, "publication", CVE_GATE_PUBLICATION_FATAL="1") == STOP
    assert _decide(0, 10, "publication", CVE_GATE_PUBLICATION_FATAL="0") == CONTINUE


def test_a_release_build_without_the_knob_is_fatal_by_default() -> None:
    assert _decide(0, 10, "publication", GADNET_RELEASE_BUILD="1") == STOP
    assert _decide(0, 10, "publication") == CONTINUE


def test_an_unfixable_refusal_does_not_stop_a_dev_build() -> None:
    assert _decide(0, 12, "publication") == CONTINUE
    assert _decide(1, 12, "publication") == CONTINUE


def test_the_strict_knob_restores_blocking_on_an_unfixable_refusal() -> None:
    assert _decide(0, 12, "publication", CVE_GATE_STRICT_UNACTIONABLE="1") == STOP


def test_the_explicit_opt_out_outranks_the_opt_in_to_strictness() -> None:
    assert (
        _decide(
            0,
            12,
            "publication",
            CVE_GATE_STRICT_UNACTIONABLE="1",
            SBOM_SCAN_FAIL_CLOSED="0",
        )
        == CONTINUE
    )


def test_a_release_build_refuses_to_publish_an_unfixable_refusal() -> None:
    assert _decide(0, 12, "publication", GADNET_RELEASE_BUILD="1") == STOP


def test_the_release_override_lets_a_refusal_through() -> None:
    for heal_rc in (10, 12):
        assert (
            _decide(
                0,
                heal_rc,
                "publication",
                GADNET_RELEASE_BUILD="1",
                CVE_AUTOHEAL_ALLOW_RELEASE="1",
            )
            == CONTINUE
        )


def test_a_release_build_continues_on_an_all_waived_report() -> None:
    assert _decide(1, 0, "publication", GADNET_RELEASE_BUILD="1") == CONTINUE


def test_the_stop_names_the_waiver_file() -> None:
    decision, _, stderr = _run(0, 10, "publication", GADNET_RELEASE_BUILD="1")
    assert decision == STOP
    assert "cve-autoheal-REFUSED.md" in stderr
    assert "cve_autoheal.py --apply" in stderr

    decision, _, stderr = _run(0, 12, "publication", GADNET_RELEASE_BUILD="1")
    assert decision == STOP
    assert "audit-reports/waivers/cve-waivers.json" in stderr


def test_a_delta_alert_is_reported_but_not_decided_on() -> None:
    _, _, stderr = _run(1, 0, "publication")
    assert "sbom-scan-ALERT.md" in stderr


@pytest.mark.parametrize("heal_rc", [1, 7])
@pytest.mark.parametrize("scan_rc", [0, 1, 2])
def test_a_broken_healer_poisons_the_verdict_rather_than_the_build(
    heal_rc: int, scan_rc: int
) -> None:
    decision, verdict, _ = _run(scan_rc, heal_rc, "construction")
    assert decision == CONTINUE
    assert verdict == "unfit:gate-broken"


@pytest.mark.parametrize("heal_rc", [1, 7])
def test_a_broken_healer_stops_a_release_at_publication(heal_rc: int) -> None:
    assert _decide(0, heal_rc, "publication", GADNET_RELEASE_BUILD="1") == STOP
    assert _verdict(0, heal_rc, "publication") == "unfit:gate-broken"


@pytest.mark.parametrize("scan_rc", [0, 1, 2])
def test_a_deferred_verdict_lets_the_build_reach_the_phase_that_settles_it(
    scan_rc: int,
) -> None:
    assert _decide(scan_rc, 11, "construction") == CONTINUE
    assert _verdict(scan_rc, 11, "construction") == "deferred"


def test_a_deferral_is_not_recorded_as_fit() -> None:
    assert _verdict(0, 11, "construction") != "fit"


def test_a_deferral_degrades_when_no_phase_will_re_take_the_verdict() -> None:
    assert _verdict(0, 11, "construction", SBOM_SKIP="1") == "unfit:10"
    assert _decide(0, 11, "construction", SBOM_SKIP="1") == CONTINUE
    assert (
        _decide(0, 11, "publication", SBOM_SKIP="1", GADNET_RELEASE_BUILD="1") == STOP
    )


def test_a_deferral_with_no_re_gate_still_honours_the_escape_hatch() -> None:
    assert (
        _decide(
            0,
            11,
            "publication",
            SBOM_SKIP="1",
            GADNET_RELEASE_BUILD="1",
            SBOM_SCAN_FAIL_CLOSED="0",
        )
        == CONTINUE
    )


def test_a_release_build_also_defers_rather_than_stopping_early() -> None:
    assert _decide(0, 11, "construction", GADNET_RELEASE_BUILD="1") == CONTINUE


def test_the_deferral_says_which_phase_owes_the_verdict() -> None:
    _, _, stderr = _run(0, 11, "construction")
    assert "11.5" in stderr

    _, _, stderr = _run(0, 11, "construction", SBOM_SKIP="1")
    assert "SBOM_SKIP=1" in stderr
