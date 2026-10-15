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
    beta, _ = dual_beta(512, 3329, 0.7071, 1.0, 512)
    assert beta == 375, f"UQ k=2 dual beta moved: {beta}"


def test_hybrid_optimum_g0():
    best, _ = hybrid(512, 3329, 128, 2, 1.0)
    assert best[0] == 0, f"hybrid optimum moved: g={best[0]}"
    assert round(best[3]) == 110, f"hybrid cl moved: {best[3]}"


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
