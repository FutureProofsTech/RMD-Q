"""[P0 regression -- v5 gate] forged signatures must be REJECTED.

History: on v3 the public-data forgery was ACCEPTED (P0, see
docs/audit/P0-signature-forgery.md); v4/v5 close it with recomputed
commitment + response bounds. v5 has no MQ leg (P0.2 removal), so the
forgery reduces to solving A*z = c*b + ALPHA*w1 -- which still lands on
the z range check. This test also pins the P0.2 no-leak schema on the
serialized wire: nothing but c~ || z || hints exists to carry a secret.
Wired into run_all.sh from K16.4 (must pass, i.e. reject).

Run: python3 tests/test_forge_rejected5.py
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
sys.path.insert(0, os.path.join(HERE, "..", "attack"))

from rmdq_sig5 import SETS5, sig5_keygen, sig5_sign, sig5_verify, \
    sig5_serialize, sig5_deserialize
from forge_sig5 import forged_signature5


def main():
    p = SETS5[512]
    seeds = (b"F5T-A-0000000000", b"F5T-S-0000000000")
    pk, sk = sig5_keygen(p, *seeds)
    msg = b"forge5-reject-test"

    sig = forged_signature5(pk, msg, p)
    ok, why = sig5_verify(pk, msg, sig, p)
    assert not ok, "forged v5 signature ACCEPTED"
    assert why == "z range", "forged reject reason %r" % why
    print("forged public-data signature rejected (z range)")

    honest = sig5_sign(sk, msg, p)
    ok, why = sig5_verify(pk, msg, honest, p)
    assert ok, why
    wire = sig5_serialize(honest, p)
    parsed, err = sig5_deserialize(wire, p)
    assert err is None, err
    assert set(parsed.keys()) == {"c_tilde", "z", "hints"}, \
        "v5 wire carries unexpected fields: %s" % sorted(parsed.keys())
    print("honest roundtrip ok; wire schema is exactly c~ || z || hints")

    print("PASS forge-rejected5")


if __name__ == "__main__":
    main()
