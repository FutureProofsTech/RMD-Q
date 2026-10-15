"""fpylll BKZ key-recovery attempts (toy scales). Methodology: Kannan Mbps-style
embedding, LLL then BKZ with rising blocksizes, test exact recovery; then
pruned enumeration (fpylll Enumeration) around the Babai point.
Reports success/failure + cost. Bounded budgets; stalls documented."""
import sys
import time
sys.path.insert(0, "ref")
from rmdq_toy import Params, keygen, flatten
from break_lll_xl import rot_negacyclic


def attack(n, q, w, beta_max, enum_nodes, tag):
    from fpylll import IntegerMatrix, LLL, BKZ, Enumeration, GSO
    p = Params(n=n, q=q, k=1, eta=1, w=w, eta_e=1, t=2, m=4)
    kg = keygen(p, f"{tag}A".encode().ljust(16, b"0")[:16],
                f"{tag}P".encode().ljust(16, b"0")[:16],
                f"{tag}S".encode().ljust(16, b"0")[:16])
    A, bvec = kg["A"], kg["b"]
    true = flatten(kg["s"])
    R = rot_negacyclic(A[0][0])
    M = 5
    d = 2 * n + 1
    B = IntegerMatrix(d, d)
    for i in range(n):
        B[i, i] = q
    for i in range(n):
        for j in range(n):
            B[n + i, j] = (-R[i][j]) % q
        B[n + i, n + i] = 1
    for j in range(n):
        B[2 * n, j] = (-bvec[0][j]) % q
    B[2 * n, 2 * n] = M
    t0 = time.time()
    LLL.reduction(B)
    print(f"n={n}: LLL done {time.time()-t0:.0f}s", flush=True)
    for beta in range(10, beta_max + 1, 5):
        par = BKZ.Param(beta, max_loops=2)
        BKZ.reduction(B, par)
        print(f"n={n}: BKZ-{beta} done {time.time()-t0:.0f}s", flush=True)
        # scan rows for (e,s,M)-shaped short vector matching true key
        for i in range(d):
            row = [int(B[i, j]) % q for j in range(d)]
            if row[-1] in (M, q - M):
                sgn = 1 if row[-1] == M else -1
                s = [(sgn * x) % q for x in row[n:2 * n]]
                if s == [x % q for x in true]:
                    print(f"n={n} BKZ-{beta}: RECOVERED in {time.time()-t0:.0f}s")
                    return True
    # pruned enumeration around target
    M2 = GSO.Mat(B)
    M2.update_gso()
    target = [float(x) for x in list(bvec[0]) + [0] * n + [M]]
    enum = Enumeration(M2, nr_solutions=1)
    try:
        best = enum.enumerate(0, d, float(3 * n * 4), 0, target)
    except Exception as e:
        print(f"n={n}: BKZ to {beta_max} no recovery; enumeration: {type(e).__name__} "
              f"({time.time()-t0:.0f}s)")
        return False
    print(f"n={n}: BKZ to {beta_max} + enum -> best={best is not None} "
          f"({time.time()-t0:.0f}s)")
    return False


if __name__ == "__main__":
    attack(16, 17, 4, 25, 10 ** 6, "BK16")
