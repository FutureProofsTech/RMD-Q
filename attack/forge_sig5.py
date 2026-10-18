"""[P0 regression, retargeted to v5] Public-data forgery attempt.

The v3 break (docs/audit/P0-signature-forgery.md) built a signature from
public data only. v4/v5 close it structurally: the verifier recomputes
the commitment and enforces |z|_inf <= gamma1 - beta_lat, so the forged
uniform solve is rejected on range. v5 has no MQ leg at all (P0.2), so
there is not even an h/py/z_mq slot to fill -- the whole v3/v4
construction collapses to: pick w1, derive c~ = H(mu || pack_w1(w1)),
solve A*z = c*b + ALPHA*w1. The solution z is uniform over R_q and
violates the bound with overwhelming probability.

Exit 0 = forge rejected (scheme holds at v5).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rmdq_toy import hash_xof, poly_mul_negacyclic
from rmdq_sig5 import (Q5, ALPHA, M_HIGH, TAU_BY_K, SETS5, sample_poly5,
                       _pk_hash5, _challenge_hash5, sig5_keygen, sig5_verify)
from forge_sig4 import solve_matrix


def forged_signature5(pk, msg, params, seed=b"forge5-0000000000"):
    A = pk["A"]
    k, n, q = params.k, params.n, params.q
    kN = k * n
    tau = TAU_BY_K[k]
    pk_hash = _pk_hash5(pk, params)
    mu = hash_xof(b"\x02sig5-mu" + pk_hash + msg, 32)

    stream = hash_xof(b"\x02forge5-seed" + seed, 2 * kN + 64)
    w1_flat = [stream[i] % M_HIGH for i in range(kN)]

    c_tilde = _challenge_hash5(mu, w1_flat)
    c_poly = sample_poly5(c_tilde, n, tau, q)

    wprime_flat = [ALPHA * v for v in w1_flat]
    wprime = [wprime_flat[i * n:(i + 1) * n] for i in range(k)]
    rhs = [None] * k
    for i in range(k):
        cb = poly_mul_negacyclic(c_poly, pk["b"][i], q)
        rhs[i] = [(wprime[i][j] + cb[j]) % q for j in range(n)]
    z = solve_matrix(A, rhs, n, q)
    if z is None:
        raise RuntimeError("A singular for this key (retry with other seeds)")
    return {"c_tilde": c_tilde, "z": z, "hints": [], "w1": w1_flat,
            "mu": mu, "tau": tau}


def main():
    p = SETS5[512]
    pk, _ = sig5_keygen(p, b"\x05" * 32, b"\x06" * 32)
    msg = b"forge5-probe"
    sig = forged_signature5(pk, msg, p)
    ok, why = sig5_verify(pk, msg, sig, p)
    print("forged v5 signature verified: %s (%s)" % (ok, why))
    if ok:
        print("FORGE ACCEPTED -- v5 BROKEN")
        return 1
    print("forge rejected with reason %r -- expected 'z range'" % why)
    return 0 if why == "z range" else 1


if __name__ == "__main__":
    sys.exit(main())
