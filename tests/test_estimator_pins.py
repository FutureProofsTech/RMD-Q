"""Regression pins: estimator/model numbers must not drift silently.
If these fail after a model edit, the change is real -- update docs/08
deliberately, not accidentally. Tolerances are generous (model outputs
are integers/costs, not floats)."""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from estimate_security import dual_beta
from hybrid_attack import hybrid, guess_trials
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
    # C(16,2)*2^2/C(4,2) = 120*4/6 = 80
    assert guess_trials(16, 4, 1, 2) == 80.0
    assert guess_trials(32, 6, 1, 0) == 1.0
    assert comb(512, 128) > 2 ** 400  # support floor sanity


if __name__ == "__main__":
    test_dual_beta_kyber512()
    test_dual_beta_uq_k2()
    test_hybrid_optimum_g0()
    test_guess_trials_closed_form()
    print("ESTIMATOR PINS OK")
