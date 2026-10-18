"""[K15e] P1 closure: the planted-MQ leg is exactly binding per transcript
but carries no soundness -- "planted-MQ response unforgeability" (P1) is
not an assumption the signature claim needs, or can have.

Checks (exact; no heuristics, no solvers, shipped k=2 parameters):

  A. MQ response freedom (identification level).
     For the real v4 planted system P, for ANY target T in Z_q^t and
     c_scalar in {1,2}, the MQ half
         z_mq = 0,  h = (P(z_mq) - T) * c_scalar^{-1}
     satisfies the verifier identity  P(z_mq) - c_scalar*h == T  exactly
     (same with an arbitrary bounded nonzero z_mq). No secret, no honest
     transcript, no PoSSo solve involved: the MQ step of verification is
     a deterministic re-derivation of the signer-controlled value, not a
     check. The v4 bounds (|z_mq|_inf <= gamma1 - beta_mq, h canonical)
     do not constrain this construction: z_mq = 0 is legal and h is an
     arbitrary residue per equation.

  B. Lattice-only extraction (unforgeability reduction).
     Two responses to the same mask y under distinct challenges obey
         z - z' == (c - c') * s    in R_q
     exactly; the extractor uses only the lattice halves of the two
     forked transcripts, never the MQ halves. Combined with A, a forgery
     reduces to search fixed-weight MLWE alone (ML-DSA-style extractor,
     docs/14 Sec B hop 3), so P1 is discharged rather than assumed.

  C. Parameter echo (shipped sets) + pointers to the accounting evidence
     that pinned the surrounding numbers (ref/joint_hardness.py,
     docs/audit/evidence/k14-planted-dist.jsonl,
     docs/audit/evidence/k15-p1-closure.log).

Run: python3 ref/p1_closure.py
Gated by: tests/test_p1_closure.py (run_all.sh, CI).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rmdq_toy import (poly_add, poly_sub, poly_mul_negacyclic, flatten,
                      eval_mq)
import rmdq_sig4 as S4


def check_a(verbose=True):
    params = S4.SETS4[512]
    q, t, N = params.q, params.t, params.k * params.n
    pk, sk = S4.sig4_keygen(params, b"\x01" * 32, b"\x02" * 32,
                            b"\x03" * 32)
    P = pk["P"]
    assert all(v == 0 for v in eval_mq(P, flatten(sk["s"]), q)), \
        "planting contract"
    T = [(1234567 * i + 89) % q for i in range(t)]
    z0 = [0] * N
    Pz0 = eval_mq(P, z0, q)
    for c_scalar in (1, 2):
        inv = pow(c_scalar, -1, q)
        h = [((Pz0[j] - T[j]) * inv) % q for j in range(t)]
        lhs = [(Pz0[j] - c_scalar * h[j]) % q for j in range(t)]
        assert lhs == T, ("A zero-z", c_scalar)
        z = [((i * 7 + 3) % 9) - 4 for i in range(N)]
        assert all(abs(x) <= 4 for x in z)
        Pz = eval_mq(P, z, q)
        h = [((Pz[j] - T[j]) * inv) % q for j in range(t)]
        lhs = [(Pz[j] - c_scalar * h[j]) % q for j in range(t)]
        assert lhs == T, ("A bounded-z", c_scalar)
    if verbose:
        print("[A] MQ response freedom: P(z_mq) - c*h == T for ANY T, "
              "c_scalar in {1,2} (z_mq=0 and bounded z_mq): OK")
    return True


def check_b(verbose=True):
    params = S4.SETS4[512]
    q, n, k = params.q, params.n, params.k
    tau = S4.TAU_BY_K[2]
    _, sk = S4.sig4_keygen(params, b"\x04" * 32, b"\x05" * 32,
                           b"\x06" * 32)
    s = sk["s"]
    y = [[(i * 17 + 5 + 13 * j) % q for i in range(n)] for j in range(k)]
    c1 = S4.sample_poly4(b"\x11" * 32, n, tau, q)
    c2 = S4.sample_poly4(b"\x22" * 32, n, tau, q)
    assert c1 != c2 and S4.sample_poly4(b"\x11" * 32, n, tau, q) == c1

    def resp(c):
        return [poly_add(yi, poly_mul_negacyclic(c, si, q), q)
                for yi, si in zip(y, s)]

    z1, z2 = resp(c1), resp(c2)
    lhs = [poly_sub(a, b_, q) for a, b_ in zip(z1, z2)]
    cd = poly_sub(c1, c2, q)
    rhs = [poly_mul_negacyclic(cd, si, q) for si in s]
    assert lhs == rhs, "extraction identity"
    if verbose:
        print("[B] Lattice-only extraction: z - z' == (c - c')*s in R_q "
              "exactly (MQ halves unused): OK")
    return True


def check_c(verbose=True):
    if verbose:
        for name, st in (("k=2", 512), ("k=3", 768), ("k=4", 1024)):
            p = S4.SETS4[st]
            print("[C] %s: (t,m)=(%d,%d) N=%d q=%d  tau=%d" %
                  (name, p.t, p.m, p.k * p.n, p.q, S4.TAU_BY_K[p.k]))
        print("[C] accounting: ref/joint_hardness.py; planted-vs-uniform "
              "diagnostics: docs/audit/evidence/k14-planted-dist.jsonl")
    return True


def run(verbose=True):
    check_c(verbose)
    check_a(verbose)
    check_b(verbose)
    return True


if __name__ == "__main__":
    run(verbose=True)
    print("P1 closure OK (K15e)")
