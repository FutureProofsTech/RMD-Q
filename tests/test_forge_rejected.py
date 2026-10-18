"""[P0 REGRESSION -- v4 gate (G4.3): forged signatures must be REJECTED]

History: on v3 the public-data forgery (attack/forge_sig.py, kept frozen
as the documented-broken corpus) was ACCEPTED -- the P0 break, see
docs/audit/P0-signature-forgery.md. This file re-targets the same
construction to the v4 verifier (attack/forge_sig4.py) and asserts:
  1. the v4-shape forgery singleton is rejected by the NEW z_lat bound
     (v3 had no response bound at all), and cannot be woven in range
     because that requires solving a bounded lattice problem;
  2. an honest v4 signature with a z_mq coordinate pushed past
     gamma1 - beta_mq is rejected by the z_mq bound.
Wired into run_all.sh from G4.3 (it must pass, i.e. reject, from now on).

Run: python3 tests/test_forge_rejected.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
sys.path.insert(0, os.path.join(HERE, "..", "attack"))

from rmdq_sig4 import (SETS4, GAMMA1, sig4_keygen, sig4_sign, sig4_verify)
from forge_sig4 import forged_signature4


def main():
    p = SETS4[512]
    seeds = (b"SP512-A-00000000", b"SP512-P-00000000", b"SP512-S-00000000")
    pk, sk = sig4_keygen(p, *seeds)
    msg = b"RMD-Q P0 regression message"

    sig = forged_signature4(pk, msg, p)
    ok, why = sig4_verify(pk, msg, sig, p)
    assert not ok, "P0 REGRESSION: v4 forgery accepted (%s)" % why
    assert why == "z_lat range", "rejected, but not by the z_lat bound: %s" % why
    print("forged singleton rejected by z_lat bound")

    honest = sig4_sign(sk, msg, p)
    tam = dict(honest)
    tam["z_mq"] = [list(x) for x in honest["z_mq"]]
    tam["z_mq"][0][0] = GAMMA1  # centered = gamma1 > gamma1 - beta_mq
    okt, whyt = sig4_verify(pk, msg, tam, p)
    assert not okt, "out-of-range z_mq accepted"
    assert whyt == "z_mq range", whyt
    print("out-of-range z_mq rejected by z_mq bound")
    print("P0 REGRESSION PASSED (v4 rejects both)")


if __name__ == "__main__":
    main()
