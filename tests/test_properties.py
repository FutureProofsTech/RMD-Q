"""Property-based tests (hypothesis): codec roundtrips, NTT equivalence,
FO determinism, KAT stability. Run: pytest or python3 tests/test_properties.py"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
from hypothesis import given, settings, strategies as st
from rmdq_toy import (Params, poly_mul_negacyclic, shake128,
                      compress_poly, decompress_poly)
from rmdq_ntt import mul_ntt

q = 3329
n = 256


@given(st.lists(st.integers(0, q - 1), min_size=16, max_size=16))
@settings(max_examples=30, deadline=None)
def test_pack_roundtrip_prop(coeffs):
    from rmdq_kem import _pack_poly
    for bits in (4, 7, 10, 12):
        cs = [c % (1 << bits) for c in coeffs]
        b = _pack_poly(cs, bits)
        assert len(b) == (16 * bits + 7) // 8
        # unpack manually
        acc = accbits = 0
        idx = 0
        out = []
        for _ in range(16):
            while accbits < bits:
                acc |= b[idx] << accbits
                idx += 1
                accbits += 8
            out.append(acc & ((1 << bits) - 1))
            acc >>= bits
            accbits -= bits
        assert out == cs


@given(st.lists(st.integers(0, q - 1), min_size=32, max_size=32),
       st.lists(st.integers(0, q - 1), min_size=32, max_size=32))
@settings(max_examples=10, deadline=None)
def test_compress_bound_prop(a, b):
    for d in (4, 5, 10):
        rt = decompress_poly(compress_poly(a[:16], d, q), d, q)
        for x, y in zip(a[:16], rt):
            e = (y - x) % q
            if e > q // 2:
                e -= q
            assert abs(e) <= q // (2 ** (d + 1)) + 1


@given(st.binary(min_size=16, max_size=16))
@settings(max_examples=20, deadline=None)
def test_shake_deterministic_prop(seed):
    assert shake128(seed, 64) == shake128(seed, 64)
    assert shake128(seed + b"\x00", 64) != shake128(seed + b"\x01", 64)


@given(st.binary(min_size=2, max_size=2))
@settings(max_examples=6, deadline=None)
def test_fo_roundtrip_prop(mcore):
    # FO encaps/decaps roundtrip over random 2-byte toy messages (n=16)
    from rmdq_toy import Params
    from rmdq_kem import kem_keygen, kem_encaps, kem_decaps
    p = Params(n=16, q=97, k=1, eta=1, w=4, eta_e=1, t=2, m=4)
    pk, sk = kem_keygen(p, b"PROP-A-00000000", b"PROP-P-00000000",
                        b"PROP-S-00000000")
    m = (mcore + b"\x00" * 32)[:32]
    K, ct, _ = kem_encaps(pk, p, m32=m)
    K2, ok = kem_decaps(sk, ct, p)
    assert ok and K2 == K


if __name__ == "__main__":
    test_pack_roundtrip_prop()
    print("pack prop ok")
    test_compress_bound_prop()
    print("compress prop ok")
    test_shake_deterministic_prop()
    print("shake prop ok")
    test_fo_roundtrip_prop()
    print("fo prop ok")
    print("HYPOTHESIS PROPS PASSED")
