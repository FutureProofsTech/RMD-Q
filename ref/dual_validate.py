"""Empirical validation of the dual-advantage formula (estimate_security).

At small dims: BKZ-reduce the dual q-ary lattice with fpylll, take the
shortest found vector length L, compute achieved eps = exp(-pi*(L*alpha)^2)
with alpha = sig_s*sqrt(2pi)/q, and compare against the model's predicted
eps at the same beta. Agreement validates the full chain
(BKZ-length -> advantage), not just the Hermite constant.
"""
import math
import sys
sys.path.insert(0, "ref")


def measured_advantage(n, m, q, sig_s, beta, seed):
    import random
    from fpylll import IntegerMatrix, LLL, BKZ
    rnd = random.Random(seed)
    A = [[rnd.randrange(q) for _ in range(n)] for _ in range(m)]
    # dual lattice rows: [qI_m 0; -A^T? ] standard q-ary dual: basis of
    # {(x,y): Ax=y mod q} as rows [qI 0; A I] in dimension m+n
    d = m + n
    B = IntegerMatrix(d, d)
    for i in range(m):
        B[i, i] = q
    for i in range(m):
        for j in range(n):
            B[m + j, i] = A[i][j] % q
    for j in range(n):
        B[m + j, m + j] = 1
    LLL.reduction(B)
    BKZ.reduction(B, BKZ.Param(beta, max_loops=4))
    v0 = [int(B[0, j]) for j in range(d)]
    L = math.sqrt(sum(x * x for x in v0))
    alpha = sig_s * math.sqrt(2 * math.pi) / q
    return math.exp(-math.pi * (L * alpha) ** 2), L


def predicted_advantage(n, m, q, sig_s, sig_e, beta):
    sys.path.insert(0, "ref")
    from estimate_security import delta_beta
    d = m + n
    L = (delta_beta(beta) ** d) * (q ** (n / d))
    var = (L ** 2 / 2) * (sig_s ** 2 + sig_e ** 2) * 2 * math.pi / q ** 2
    return math.exp(-math.pi * var), L


if __name__ == "__main__":
    for n, m, q, sig_s, beta in [(16, 16, 17, 0.8, 15), (24, 24, 97, 0.8, 20)]:
        got, L = measured_advantage(n, m, q, sig_s, beta, 7)
        pred, Lp = predicted_advantage(n, m, q, sig_s, 1.0, beta)
        print(f"n={n} beta={beta}: measured eps=2^{math.log2(max(got,1e-300)):.1f} (L={L:.1f}) "
              f"vs model eps=2^{math.log2(max(pred,1e-300)):.1f} (L={Lp:.1f})", flush=True)
