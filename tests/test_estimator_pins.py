"""Regression pins: estimator/model numbers must not drift silently.
If these fail after a model edit, the change is real -- update docs/08
deliberately, not accidentally. Tolerances are generous (model outputs
are integers/costs, not floats)."""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from estimate_security import dual_beta
from hybrid_attack import (hybrid, guess_trials, shipped_counts,
                           shipped_moments, shipped_val_guess_factor)
from math import comb


def test_dual_beta_kyber512():
    beta, _ = dual_beta(512, 3329, 1.0, 1.0, 512)
    assert beta == 394, f"Kyber512 dual beta moved: {beta}"


def test_dual_beta_uq_k2():
    # frozen W_total=256 -> per-coeff RMS 1.0 -> matches Kyber512 in-model
    beta, _ = dual_beta(512, 3329, 1.0, 1.0, 512)
    assert beta == 394, f"RMD-Q-512 dual beta moved: {beta}"


def test_dual_beta_rmdq768():
    import math
    sig_s = math.sqrt(480 / 768 * 2.0)
    beta, _ = dual_beta(768, 3329, sig_s, 1.0, 768)
    assert beta == 709, f"RMD-Q-768 dual beta moved: {beta}"


def test_dual_beta_rmdq1024():
    import math
    sig_s = math.sqrt(640 / 1024 * 2.0)
    beta, _ = dual_beta(1024, 3329, sig_s, 1.0, 1024)
    assert beta == 1041, f"RMD-Q-1024 dual beta moved: {beta}"


def test_hybrid_optimum_g0():
    best, _ = hybrid(512, 3329, 256, 2, 1.0)
    assert best[0] == 0, f"hybrid optimum moved: g={best[0]}"
    assert round(best[3]) == 115, f"hybrid cl moved: {best[3]}"


def test_hybrid_optimum_g0_all_sets():
    for N, W, cl in ((768, 480, 207), (1024, 640, 304)):
        best, _ = hybrid(N, 3329, W, 2, 1.0)
        assert best[0] == 0, f"hybrid optimum moved N={N}: g={best[0]}"
        assert round(best[3]) == cl, f"hybrid cl moved N={N}: {best[3]}"


def test_guess_trials_closed_form():
    # shipped law (K15): v = (b mod (2 eta + 1)) - eta over uniform bytes.
    # eta=1: counts (86, 85, 85) for v = (-1, 0, +1); optimal nonzero value
    # guess has conditional mass 86/171, so
    # T = C(16,2)/C(4,2) * (171/86)^2 = 584820/7396 (was 80 under the old
    # "uniform in {-1..1}" value model; the shipped law is exact, not uniform).
    assert abs(guess_trials(16, 4, 1, 2) - 584820.0 / 7396.0) < 1e-12
    assert guess_trials(32, 6, 1, 0) == 1.0
    assert comb(512, 128) > 2 ** 400  # support floor sanity


def test_shipped_value_law_moments():
    # exact moments of the KAT-pinned value law (c/rmdq.c::rmdq_val_mod):
    # eta=2 -> counts (52, 51, 51, 51, 51) on v = (-2, -1, 0, +1, +2).
    m1, m2 = shipped_moments(2)
    assert m1 == -2.0 / 256.0, f"mean moved: {m1}"
    assert m2 == 514.0 / 256.0, f"second moment moved: {m2}"
    c, total = shipped_counts(2)
    assert c == [52, 51, 51, 51, 51] and total == 256
    # eta=1: (86, 85, 85)
    c1, _ = shipped_counts(1)
    assert c1 == [86, 85, 85]
    # optimal nonzero value-guess multiplier
    assert abs(shipped_val_guess_factor(2) - 205.0 / 52.0) < 1e-12


def test_shipped_law_outputs_unchanged():
    # The K15 model-exactness change must not move the pinned security outputs:
    # hybrid optima stay g=0 at the frozen weights (see also the cl pins above).
    for N, W in ((512, 256), (768, 480), (1024, 640)):
        best, _ = hybrid(N, 3329, W, 2, 1.0)
        assert best[0] == 0, f"hybrid optimum moved N={N}: g={best[0]}"


if __name__ == "__main__":
    test_dual_beta_kyber512()
    test_dual_beta_uq_k2()
    test_dual_beta_rmdq768()
    test_dual_beta_rmdq1024()
    test_hybrid_optimum_g0()
    test_hybrid_optimum_g0_all_sets()
    test_guess_trials_closed_form()
    test_shipped_value_law_moments()
    test_shipped_law_outputs_unchanged()
    print("ESTIMATOR PINS OK")
