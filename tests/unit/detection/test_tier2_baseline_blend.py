from __future__ import annotations

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("sklearn")

from api.detection.tier2 import IncrementalMLDetector  # noqa: E402


def _window(rng, centre: float, rows: int, cols: int):
    return rng.normal(centre, 1.0, size=(rows, cols)).astype(np.float32)


@pytest.fixture
def detector():
    return IncrementalMLDetector(min_training_samples=10)


def test_wholesale_replacement_reproduces_the_oscillation(detector):
    rng = np.random.default_rng(1234)
    detector.baseline_blend = 1.0
    first = _window(rng, 0.0, 400, 6)
    detector._baseline_features = first

    second = _window(rng, 4.0, 400, 6)
    reference = detector._blend_baseline(second)
    psi_next = IncrementalMLDetector._compute_psi(reference, second)

    assert np.array_equal(reference, second), "blend=1.0 must replace wholesale"
    assert psi_next < 0.05, (
        "with wholesale replacement the reference IS the new window, so the "
        "very next measurement is trivially clean - that is the alternation"
    )


def test_blending_keeps_history_so_a_burst_cannot_own_the_reference(detector):
    rng = np.random.default_rng(1234)
    detector.baseline_blend = 0.5
    old = _window(rng, 0.0, 400, 6)
    detector._baseline_features = old

    burst = _window(rng, 6.0, 400, 6)
    reference = detector._blend_baseline(burst)

    from_old = sum(1 for row in reference if row.mean() < 3.0)
    assert 0.35 * len(reference) <= from_old <= 0.65 * len(reference), (
        f"a single burst moved {1 - from_old / len(reference):.0%} of the "
        "reference; at most the blend share may move"
    )


def test_blended_reference_reports_the_shift_the_frozen_one_would_exaggerate(
    detector,
):
    rng = np.random.default_rng(99)
    old = _window(rng, 0.0, 400, 6)
    new = _window(rng, 4.0, 400, 6)

    frozen_psi = IncrementalMLDetector._compute_psi(old, new)

    detector.baseline_blend = 0.5
    detector._baseline_features = old
    mixture = detector._blend_baseline(new)
    mixed_psi = IncrementalMLDetector._compute_psi(mixture, new)

    assert (
        mixed_psi < frozen_psi
    ), "the mixture must sit between a frozen reference and the new window"
    assert mixed_psi > 0.0, "the mixture must still register that traffic moved"


def test_blend_zero_freezes_the_reference(detector):
    rng = np.random.default_rng(7)
    old = _window(rng, 0.0, 200, 6)
    detector.baseline_blend = 0.0
    detector._baseline_features = old

    reference = detector._blend_baseline(_window(rng, 9.0, 200, 6))
    assert np.array_equal(reference, old)


def test_first_adoption_takes_the_window_whole(detector):
    rng = np.random.default_rng(7)
    detector.baseline_blend = 0.5
    detector._baseline_features = None
    first = _window(rng, 0.0, 200, 6)
    assert np.array_equal(detector._blend_baseline(first), first)


def test_reference_never_grows_past_the_buffer(detector):
    rng = np.random.default_rng(3)
    detector.baseline_blend = 0.5
    reference = _window(rng, 0.0, 300, 6)
    detector._baseline_features = reference
    cap = detector.normal_buffer.maxlen

    for _ in range(20):
        detector._baseline_features = detector._blend_baseline(
            _window(rng, 0.0, 300, 6)
        )
        assert len(detector._baseline_features) <= cap

    assert len(detector._baseline_features) <= 300


def test_old_windows_decay_out_so_the_reference_cannot_freeze(detector):
    rng = np.random.default_rng(11)
    detector.baseline_blend = 0.5
    ancient = _window(rng, -10.0, 400, 6)
    detector._baseline_features = ancient

    for _ in range(8):
        detector._baseline_features = detector._blend_baseline(
            _window(rng, 0.0, 400, 6)
        )

    survivors = sum(1 for row in detector._baseline_features if row.mean() < -5.0)
    assert survivors <= 0.05 * len(detector._baseline_features), (
        f"{survivors} rows of an 8-adoptions-old window survive; the reference "
        "is effectively frozen, which is the 2026-08-31 failure"
    )


def test_blend_is_clamped_to_a_valid_share():
    assert IncrementalMLDetector(baseline_blend=5.0).baseline_blend == 1.0
    assert IncrementalMLDetector(baseline_blend=-1.0).baseline_blend == 0.0


def test_default_blend_is_neither_extreme():
    blend = IncrementalMLDetector().baseline_blend
    assert (
        0.0 < blend < 1.0
    ), "the default must not reproduce either documented failure mode"
