"""G-A1 analysis draft: spreadness / collision evidence for the FO transform.

HHK needs gamma-spread CPA-PKE: for all (pk,m),
    max_ct P[Enc(pk,m)=ct] <= 2^-gamma.

This script is deliberately NOT a closure of G-A1.  The encryption coins
are 256 uniform bits, so a lower bound of 256 bits would follow if the
map from coins to ciphertext were injective.  That injectivity/collision
bound is the open proof obligation; the empirical check below can only
rule out catastrophic failures (for example, a constant sampler), not
prove a bound.  The live status is in docs/security-roadmap.md.

Also reports challenge-space sizes for the signature-side discussion:
the toy tau=2 challenge space is far below 2^128; production tau is sized
to clear it.
"""
import math
import os
import sys

sys.path.insert(0, "ref")


def coin_domain_bits():
    """The encapsulation message/coins are 256 bits by construction."""
    return 256


def empirical_collisions(n=2000):
    """Check N encapsulations for identical wire bytes.

    This is a sanity check, not a proof of gamma-spreadness.  A collision
    would be a serious red flag; no collision does not establish the bound.
    """
    from rmdq_toy import Params
    from rmdq_kem import kem_keygen, kem_encaps, _ct_bytes

    p = Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=0, m=0)
    pk, _ = kem_keygen(p, b"SP-A-0000000000", b"SP-P-0000000000",
                       b"SP-S-0000000000", cbd_err=True)
    seen = set()
    for _ in range(n):
        _, ct, _ = kem_encaps(pk, p, m32=os.urandom(32), cbd=True)
        h = _ct_bytes(ct)
        if h in seen:
            return False, "COLLISION"
        seen.add(h)
    return True, f"{n} distinct wires"


def challenge_space(n, tau):
    from math import comb
    return comb(n, tau) * (2 ** tau)


if __name__ == "__main__":
    print(f"coin-domain entropy: {coin_domain_bits()} bits")
    print("G-A1 status: OPEN -- full ciphertext-spreadness proof not written")
    ok, msg = empirical_collisions(500)
    print(f"empirical collision check: {msg}")
    for n, tau in [(16, 2), (256, 2), (256, 39), (256, 60)]:
        c = challenge_space(n, tau)
        print(f"challenge n={n} tau={tau}: |C| = 2^{math.log2(c):.1f}")
