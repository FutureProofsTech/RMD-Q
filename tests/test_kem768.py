import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from rmdq_toy import Params, keygen, mat_vec_mul
from rmdq_ntt import mat_vec_mul_ntt
from rmdq_kem import kem_keygen, kem_encaps, kem_decaps

P768 = Params(n=256, q=3329, k=3, eta=2, w=160, eta_e=2, t=0, m=0)

def test_ntt_path_matches_schoolbook():
    p = P768
    kg = keygen(p, b"NTT-A7-000000000", b"NP", b"NTT-S7-000000000")
    r = mat_vec_mul_ntt(kg["A"], kg["s"], p.q, p.n, p.k)
    assert r == mat_vec_mul(kg["A"], kg["s"], p.q), "NTT mat-vec must match schoolbook at k=3"
    print("ntt path matches schoolbook (k=3 n=256)")

def test_kem768_roundtrip():
    for cbd, tag in ((False, "sparse"), (True, "cbd")):
        p = P768
        pk, sk = kem_keygen(p, ("K768-A-%s" % tag).encode().ljust(16, b"0"),
                              ("K768-P-%s" % tag).encode().ljust(16, b"0"),
                              ("K768-S-%s" % tag).encode().ljust(16, b"0"),
                              cbd_err=cbd)
        m = bytes(range(32))
        K, ct, mout = kem_encaps(pk, p, m32=m, cbd=cbd)
        assert mout == m
        K2, ok = kem_decaps(sk, ct, p, cbd=cbd)
        assert ok and K == K2, "FO roundtrip k=3 %s" % tag
        ct["v"][0] = (ct["v"][0] + 1) % p.q
        K3, ok3 = kem_decaps(sk, ct, p, cbd=cbd)
        assert not ok3 and K3 != K, "tamper must reject k=3 %s" % tag
        print("kem768 FO ok (%s, full 32B msg)" % tag)

if __name__ == "__main__":
    test_ntt_path_matches_schoolbook()
    test_kem768_roundtrip()
    print("ALL KEM768 TESTS PASSED")
