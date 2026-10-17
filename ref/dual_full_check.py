"""[P3] Full dual-attack cross-check at production q.

Closes the queued "fpylll full-attack cross-check" item and adds G-A2
evidence: the dual attack's BKZ-length -> advantage chain is validated
end-to-end at q=3329 with the EXACT RMD-Q distributions:

  * s: fixed-weight W=N/2, values uniform {-2..2} (our sampler; RMS 1.0)
  * e: uniform {-2..2}^N per sample (our sparse bag)

Method: build the dual lattice {(v,w): v = A^T w mod q}, run fpylll
LLL+BKZ (beta=40, max_loops=8) at production q, take the shortest found
dual vector, and compare:
  * GSA length model L_pred = delta(beta)^(2N) * q^(1/2),
  * model Gaussian advantage eps = exp(-pi * (||v||^2 + ||w||^2) * 2pi/q^2)
    (sig_s = sig_e = 1.0, exactly the estimator's formula),
  * the EXACT advantage |Phi_s| * |Phi_e| of the found vector under the
    real distributions:
      |Phi_e| = prod_i (1 + 2cos(2pi w_i/q) + 2cos(4pi w_i/q)) / 5
      |Phi_s| = prod_i [ (1-W/N) + (W/N) * same char at v_i ]
    (constant-weight product approximation for s, exact per-coordinate).

No sampling is needed for the advantage side: Phi_e is the exact
characteristic function of our error sampler (validated against the
sampler in tests/test_hybrid.py plumbing), so the comparison is
budget-cheap. The expensive side -- real BKZ vectors at production q --
is what we actually measure.

Expected: L_meas ~ L_pred (within the usual few %), and
|Phi_s|*|Phi_e| ~ eps_gauss (same order); i.e., sparse s behaves like
its RMS-matched Gaussian (G-A2 first-cut evidence).

Run: python3 ref/dual_full_check.py [N ...]   (default 64; ~2 min).
Larger N scales roughly like dim-2N BKZ cost (N=128 is a bounded attempt,
tens of minutes; record timeout honestly if unfinished).
"""
import math
import random
import sys
import time

sys.path.insert(0, "ref")
from estimate_security import delta_beta  # noqa: E402

Q = 3329
BETAS = (40,)
MAX_LOOPS = 8


def build_dual(A, N, m):
    from fpylll import IntegerMatrix
    d = N + m
    B = IntegerMatrix(d, d)
    for i in range(N):
        B[i, i] = Q
    for j in range(m):  # v-block: row j of A; w-block: unit
        for i in range(N):
            B[N + j, i] = A[j][i] % Q
        B[N + j, N + j] = 1
    return B


def best_dual_vector(B, d, N, beta):
    from fpylll import LLL, BKZ
    t0 = time.time()
    LLL.reduction(B)
    print(f"    LLL done ({time.time()-t0:.0f}s), BKZ-{beta} "
          f"dim={d} ...", flush=True)
    BKZ.reduction(B, BKZ.Param(beta, max_loops=MAX_LOOPS))
    print(f"    BKZ-{beta} done ({time.time()-t0:.0f}s)", flush=True)
    best = None
    for r in range(min(5, d)):
        row = [int(B[r, j]) for j in range(d)]
        v, w = row[:N], row[N:]
        L2 = sum(x * x for x in v) + sum(x * x for x in w)
        if best is None or L2 < best[0]:
            best = (L2, v, w)
    L2, v, w = best
    return math.sqrt(L2), v, w


def char5(x):
    pv = (x % Q) / Q
    return (1 + 2 * math.cos(2 * math.pi * pv)
            + 2 * math.cos(4 * math.pi * pv)) / 5.0


def phi_s_exact(v, N, W):
    prod = 1.0
    for i in range(N):
        prod *= (1 - W / N) + (W / N) * char5(v[i])
    return abs(prod)


def phi_e_exact(w, N):
    prod = 1.0
    for i in range(N):
        prod *= char5(w[i])
    return abs(prod)


def run(N, seed=0xC0FFEE):
    m = N
    W = N // 2
    sig_s = math.sqrt(W / N * 2.0)  # RMS of sparse s = 1.0 exactly
    print(f"\n== N={N} q={Q} sparse W={W} (RMS {sig_s:.3f}), "
          f"betas={BETAS}", flush=True)
    rnd = random.Random(seed)
    A = [[rnd.randrange(Q) for _ in range(N)] for _ in range(m)]
    d = 2 * N
    for beta in BETAS:
        B = build_dual(A, N, m)
        Lm, v, w = best_dual_vector(B, d, N, beta)
        Lp = (delta_beta(beta) ** d) * (Q ** (N / d))
        norm2 = sum(x * x for x in v) + sum(x * x for x in w)
        eps_gauss = math.exp(-math.pi * norm2 * 2 * math.pi / Q ** 2)
        ps = phi_s_exact(v, N, W)
        pe = phi_e_exact(w, N)
        exact = ps * pe
        print(f"    beta={beta}: L_pred={Lp:.0f} L_meas={Lm:.0f} "
              f"({Lm/Lp:.3f}x) | eps_gauss_act=2^{math.log2(max(eps_gauss, 1e-300)):.1f}"
              f" |Phi_s|={ps:.4f} |Phi_e|={pe:.4f} "
              f"exact=2^{math.log2(max(exact, 1e-300)):.1f}", flush=True)


if __name__ == "__main__":
    ns = [int(x) for x in sys.argv[1:]] or [64]
    for N in ns:
        run(N)
    print("\nIf L_meas tracks L_pred and exact tracks eps_gauss at production")
    print("q, the dual chain is validated with our exact distributions, and")
    print("sparse s gives no lift over its RMS-matched Gaussian (G-A2).")
