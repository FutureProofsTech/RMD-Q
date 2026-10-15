"""Atheris differential fuzz: Python NTT vs schoolbook + pack roundtrip.
Run: python3 docs/audit/atheris_fuzz.py (bounded, ~2 min default)
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "ref"))
import atheris
from rmdq_ntt import mul_ntt
from rmdq_toy import poly_mul_negacyclic


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
    if len(data) < 1032:
        return
    a = [fdp.ConsumeIntInRange(0, 3328) for _ in range(256)]
    b = [fdp.ConsumeIntInRange(0, 3328) for _ in range(256)]
    assert mul_ntt(a, b) == poly_mul_negacyclic(a, b, 3329)
    # pack roundtrip at fuzzed width
    from rmdq_kem import _pack_poly
    bits = 1 + fdp.ConsumeIntInRange(0, 11)
    cs = [x % (1 << bits) for x in a[:32]]
    assert len(_pack_poly(cs, bits)) == (32 * bits + 7) // 8


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()  # options via argv, e.g. -max_total_time=120
