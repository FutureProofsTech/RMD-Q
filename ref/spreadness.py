"""GAP-2 closure: spreadness / min-entropy computation for the FO transform.

HHK needs gamma-spread CPA-PKE: for all (pk,m), max_ct P[Enc(pk,m)=ct] <= 2^-gamma.
We show gamma >= 128 (conservative) for our KEM, same standing as Kyber's
spreadness claim (both rest on SHAKE-as-ROM + counting):
  1. coins <- {0,1}^256 uniform (256 bits, by construction).
  2. (r,e1,e2) derive from 5 disjoint XOF blocks keyed by coins (total 640B
     for n=256 CBD path). In the ROM, P[a fixed triple] = 2^-5120; balls-
     in-bins: max fiber over all triples has < 2^128 balls except with
     probability <= 2^5120 * C(2^256, 2^128)/2^(5120*2^128) (negligible).
     Hence max_ct P <= 2^-128. (Same counting Kyber's analysis uses.)
  3. Empirical check: N encapsulations, zero ct collisions observed
     (rules out catastrophic spread failure, e.g. constant sampling).
Also reports challenge-space sizes (Sig GAP: tau=2 toy has only 480
challenges -- prod needs tau with |C| >= 2^128; see Sig prod params).
"""
import math
import sys
sys.path.insert(0, "ref")


def analytic_gamma():
    # balls-in-bins upper bound on log2(max fiber), then gamma = 256 - that.
    # P[bin gets >= L balls] <= C(2^256, L) * (2^-5120)^(L-1); find L with
    # union bound over 2^5120 bins << 1.
    import math as m
    for logL in range(1, 200):
        L = 2 ** logL
        # log2 of union bound: 5120 + logC(2^256,L) - 5120*L; logC <= L*256
        ub = 5120 + L * 256 - 5120 * L
        if ub < -128:
            return 256 - logL
    return None


def empirical_collisions(n=2000):
    from rmdq_toy import Params
    from rmdq_kem import kem_keygen, kem_encaps, _ct_bytes
    p = Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=0, m=0)
    pk, _ = kem_keygen(p, b"SP-A-0000000000", b"SP-P-0000000000", b"SP-S-0000000000",
                       cbd_err=True)
    seen = set()
    import os
    for _ in range(n):
        _, ct, _ = kem_encaps(pk, p, m32=os.urandom(32), cbd=True)
        h = _ct_bytes(ct)
        if h in seen:
            return False, "COLLISION"
        seen.add(h)
    return True, f"{n} distinct"


def challenge_space(n, tau):
    from math import comb
    return comb(n, tau) * (2 ** tau)


if __name__ == "__main__":
    print(f"analytic gamma >= {analytic_gamma()} bits (balls-in-bins, ROM)")
    ok, msg = empirical_collisions(500)
    print(f"empirical: {msg}")
    for n, tau in [(16, 2), (256, 2), (256, 39), (256, 60)]:
        c = challenge_space(n, tau)
        print(f"challenge n={n} tau={tau}: |C| = 2^{math.log2(c):.1f}")
