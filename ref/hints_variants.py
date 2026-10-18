"""Hints-variant analysis (K7): value-hints, zero-hints, exact-support,
and the MQ-filter accounting for the frozen sets.

Model lineage: same dual-BKZ machinery as ref/hybrid_attack.py (docs/08/09).
- value-hints: attacker learns exact VALUES of h random coordinates
  (side-channel class); remaining (N-h) dims attacked with the hybrid.
- zero-hints: attacker learns h random coordinates are ZERO; dims drop,
  weight unchanged (strictly worse than value-hints for the attacker).
- exact-support: attacker learns the full support (all W nonzero
  positions, no values); attack becomes dense small-secret LWE on W
  unknown values {-1,0? no: values in {+-1,+-2} at known positions}
  -> dual_beta(W, q, sig_s=sqrt(2), sig_e).
- MQ-filter accounting: planted P has t equations homogeneous-quadratic;
  a random candidate passes all t with probability ~q^-t; the filter is
  a verifier, not a generator -- post-filter candidate count quoted.

Closes the "hints-variants" part of spec/07 N3c (the perfect-hints curve
of docs/09 is extended to all frozen sets and the zero/support variants).
"""
import math
import os
import sys
sys.path.insert(0, os.path.dirname(__file__))
from hybrid_attack import hybrid
from estimate_security import dual_beta

SETS = [("RMD-Q-512 k=2", 512, 256), ("RMD-Q-768 k=3", 768, 480),
        ("RMD-Q-1024 k=4", 1024, 640)]
HINTS = [0, 16, 32, 64, 96]


def qw_bits(best):
    g, logT, beta = best[0], best[1], best[2]
    return 0.5 * logT + 0.257 * beta


def curve(name, N, wt):
    print(f"== {name}: N={N} wt={wt} ==")
    print(" value-hints (random coords, exact values leaked):")
    for h in HINTS:
        N2 = N - h
        wt2 = round(wt * N2 / N)
        best, _ = hybrid(N2, 3329, wt2, 2, 1.0)
        print(f"  h={h:3d}: N'={N2} wt'={wt2}: hybrid 2^{best[3]:.0f} cl / "
              f"2^{best[4]:.0f} qu(0.265) / 2^{qw_bits(best):.0f} qu(0.257, QRAM)")
    print(" zero-hints (random coords known zero; weight kept):")
    for h in HINTS:
        N2 = N - h
        best, _ = hybrid(N2, 3329, wt, 2, 1.0)
        print(f"  h={h:3d}: N'={N2} wt={wt}: hybrid 2^{best[3]:.0f} cl / "
              f"2^{best[4]:.0f} qu")
    # exact support known: attack the W unknown values at known positions
    sig_s = math.sqrt(2.0)
    r = dual_beta(wt, 3329, sig_s, 1.0, wt)
    if r[0]:
        beta, le = r[0], r[1]
        print(f" exact support known: dense {wt}-dim values in {{+-1,+-2}}: "
              f"beta={beta} (logeps~{le:.1f}) -> 2^{0.292*beta:.0f} cl / "
              f"2^{0.265*beta:.0f} qu / 2^{0.257*beta:.0f} qu(QRAM)")
    else:
        print(f" exact support known: W={wt} values in {{+-1,+-2}}: "
              "no beta <= 2000 reaches eps >= 2^-32 (W too large to shortcut)")
    # MQ filter accounting
    log2S = math.log2(math.comb(N, wt)) + wt * 2.0  # supports x 4 value opts
    t = {512: 8, 768: 10, 1024: 12}[N]
    post = log2S - t * math.log2(3329)
    print(f" MQ-filter accounting: log2(sparse space)={log2S:.0f}; t={t} "
          f"equations -> pass prob 2^-{t * math.log2(3329):.0f}; "
          f"post-filter count 2^{post:.0f} (verifier, not generator; "
          f"generation cost dominated by the hybrid row above)")
    print()


if __name__ == "__main__":
    for name, N, wt in SETS:
        curve(name, N, wt)
