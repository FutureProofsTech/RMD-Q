"""[P0 REGRESSION -- KNOWN BREAK: FAILS BY DESIGN until the signature
redesign lands]

Forged signatures (built with public data only, see
attack/forge_sig.py) must be rejected by sig_verify_prod. On current
code they are ACCEPTED -- the P0 break is open and this test fails on
purpose, documenting the secure-oracle property until the verifier
bounds the response.

Intentionally NOT wired into run_all.sh: re-add it there when the
signature redesign (docs/audit/P0-signature-forgery.md) lands, at which
point it must pass.

Run: python3 tests/test_forge_rejected.py [--prod]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "attack"))

from rmdq_toy import Params
from rmdq_planted import keygen_planted
from rmdq_sig_prod import sig_verify_prod
from forge_sig import forged_signature


def forged_accepted(prod=False):
    if prod:
        p = Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=8, m=12)
        seeds = (b"P256-A-00000000", b"P256-P-00000000", b"P256-S-00000000")
    else:
        p = Params(n=16, q=17, k=1, eta=1, w=4, eta_e=1, t=2, m=4)
        seeds = (b"forge-toy-A-00", b"forge-toy-P-00", b"forge-toy-S-00")
    kg = keygen_planted(p, *seeds)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"],
          "seed_A": seeds[0], "seed_P": seeds[1]}
    msg = b"RMD-Q P0 regression message"
    sig = forged_signature(pk, msg, p)
    ok, why = sig_verify_prod(pk, msg, sig, p)
    return ok, why


def test_forge_rejected():
    ok, why = forged_accepted(prod=False)
    assert not ok, (
        f"P0-KNOWN-BREAK: signature forged with public data only was "
        f"accepted by verify ({why}) -- see docs/audit/P0-signature-forgery.md")


if __name__ == "__main__":
    ok, why = forged_accepted(prod="--prod" in sys.argv)
    if ok:
        print(f"P0-KNOWN-BREAK: forged signature accepted (verify: {why})")
        print("FAILS BY DESIGN until the signature redesign lands "
              "(docs/audit/P0-signature-forgery.md).")
        sys.exit(1)
    print("PASS: forged signature rejected")
    sys.exit(0)
