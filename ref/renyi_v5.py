"""G-B2': exact Rényi (order-2) constants for v5 rejection sampling.

v5 has a single response leg z = y + c*s (no MQ leg), conditioned on
||z||_inf <= B = gamma1 - beta_lat, beta_lat = tau*eta. Per coordinate,
y is uniform on [-gamma1+1, gamma1] (2*gamma1 values); w = (c*s)_i has
|w| <= beta_lat (tau terms of |c|=1 times |s|<=eta). The accepted
conditional law of z_i is uniform on an interval of length
   L(w) = 2B+1      if w <= beta-1  (the generic case)
   L(w) = 2B        if w  = beta    (one-sided clip at -gamma1+1+w)
and the ML-DSA-style simulator target is uniform on [-B, B] (2B+1
values). Per-coordinate order-2 Rényi divergence:
   R2_i = (2B+1)/L(w_i) <= (2B+1)/(2B) = 1 + 1/(2B);
over n*k coefficients:
   R2_total <= (1 + 1/(2B))^{n*k} <= exp(n*k/(2B)).
Also reports the exact acceptance probability a = (2B+1)/(2*gamma1)
per coordinate, a^{nk} overall, expected retry count 1/a^{nk}.

Usage: python3 ref/renyi_v5.py
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rmdq_sig5 import SETS5, TAU_BY_K, GAMMA1


def main():
    print("G-B2' v5 single-leg Renyi constants (exact integer arithmetic)")
    for N, p in sorted(SETS5.items()):
        tau = TAU_BY_K[p.k]
        beta = tau * p.eta
        B = GAMMA1 - beta
        nk = p.k * p.n
        r2_worst = (2 * B + 1) / (2 * B)          # exact rational float
        log2_r2 = math.log2(r2_worst) * nk        # <= exp bound too
        exp_bound = math.exp(nk / (2 * B))        # exp upper bound
        a1 = (2 * B + 1) / (2 * GAMMA1)
        acc = a1 ** nk
        print("k=%d tau=%d beta=%d B=%d:" % (p.k, tau, beta, B))
        print("  per-coord R2 worst      = (2B+1)/(2B) = %.12f"
              % r2_worst)
        print("  total R2 <= (1+1/(2B))^nk            = %.12f"
              % (r2_worst ** nk))
        print("  log2 total R2                       = %.6f bits"
              % (math.log2(r2_worst ** nk)))
        print("  exp-bound exp(nk/(2B))              = %.12f"
              % exp_bound)
        print("  per-coord acceptance a              = %.12f" % a1)
        print("  total acceptance a^nk               = %.6f"
              % acc)
        print("  expected mask retries 1/a^nk        = %.4f" % (1.0 / acc))
    print("Note: hints are a deterministic public function of the")
    print("transcript (no divergence contribution); no low-bit window")
    print("rejection exists at beta <= 120 << gamma2 = 95232.")


if __name__ == "__main__":
    main()
