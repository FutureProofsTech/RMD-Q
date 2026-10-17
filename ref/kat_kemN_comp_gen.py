"""n=256 q=3329 k=3/4 COMPRESSED KEM KATs for C cross-check (t=0 lattice path).

K4 sweep wires (docs/audit/evidence/k4-failure-sweep.log): the smallest
exact per-KEM failure >= 2^-160 wire per set:
  k=3 (RMD-Q-768):  (12,3) 1248B  exact 2^-192.7  (replaces raw (12,12) 1536B)
  k=4 (RMD-Q-1024): (12,4) 1664B  exact 2^-205.3  (replaces raw (12,12) 1920B)
The C harness recomputes uu/vv, compresses, compares cu/cv, and checks
K / K_reject over the packed compressed bytes (mirrors kem_decaps du/dv
path exactly). Variants: sparse + CBD.
Usage: python3 ref/kat_kemN_comp_gen.py 3  -> tests/kat_kem768_comp.json (+_cbd)
       python3 ref/kat_kemN_comp_gen.py 4  -> tests/kat_kem1024_comp.json (+_cbd)
"""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import Params, flatten, keygen
from rmdq_kem import kem_keygen, kem_encaps, kem_decaps

DUDV_BY_K = {3: (12, 3), 4: (12, 4)}
W_BY_K = {3: 160, 4: 160}


def gen(p, du, dv, tag, cbd, out):
    seed_A = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_P = ("%s-P-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_S = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
    kg = keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"], "seed_A": seed_A, "seed_P": seed_P}
    _, sk = kem_keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    assert sk["s"] == kg["s"]
    m = bytes(range(32))
    K, ct, _ = kem_encaps(pk, p, m32=m, cbd=cbd, du=du, dv=dv)
    K2, ok = kem_decaps(sk, ct, p, cbd=cbd, du=du, dv=dv)
    assert ok and K == K2
    bad = {"u": [list(x) for x in ct["u"]], "v": list(ct["v"])}
    bad["v"][0] = (bad["v"][0] + 1) % (1 << dv)
    K_bad, ok_bad = kem_decaps(sk, bad, p, cbd=cbd, du=du, dv=dv)
    assert not ok_bad
    # uncompressed recompute values for the C harness path
    from rmdq_kem import kem_encaps as enc2
    _, ctu, _ = enc2(pk, p, m32=m, cbd=cbd)
    kat = {
        "n": p.n, "q": p.q, "k": p.k, "eta": p.eta, "w": p.w, "eta_e": p.eta_e,
        "du": du, "dv": dv, "sampling": "cbd" if cbd else "sparse",
        "seed_A_hex": seed_A.hex(), "seed_P_hex": seed_P.hex(),
        "seed_S_hex": seed_S.hex(),
        "pk_hash_hex": sk["pk_hash"].hex(), "sigma_hex": sk["sigma"].hex(),
        "m_hex": m.hex(), "K_hex": K.hex(), "K_reject_hex": K_bad.hex(),
        "A_flat": [c for row in pk["A"] for poly in row for c in poly],
        "b_flat": flatten(pk["b"]),
        "s_flat": flatten(sk["s"]), "e_flat": flatten(kg["e"]),
        "u_flat": flatten(ctu["u"]), "v": ctu["v"],
        "cu_flat": flatten(ct["u"]), "cv": ct["v"],
    }
    with open(out, "w") as f:
        json.dump(kat, f)
    print(f"wrote {out} ct={(sum(len(x) for x in ct['u']) * du + len(ct['v']) * dv) // 8}B-wire")


def main():
    k = int(sys.argv[1])
    assert k in DUDV_BY_K, "k must be 3 or 4"
    du, dv = DUDV_BY_K[k]
    p = Params(n=256, q=3329, k=k, eta=2, w=W_BY_K[k], eta_e=2, t=0, m=0)
    N = 256 * k
    d = os.path.join(os.path.dirname(__file__), "..", "tests")
    gen(p, du, dv, "C%dS" % N, False, os.path.join(d, "kat_kem%d_comp.json" % N))
    gen(p, du, dv, "C%dC" % N, True, os.path.join(d, "kat_kem%d_comp_cbd.json" % N))


if __name__ == "__main__":
    main()
