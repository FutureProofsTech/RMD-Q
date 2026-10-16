"""n=256 q=3329 k=2 COMPRESSED (10,5) FO-KEM KATs for C cross-check.
RMD-Q-512 default wire. Variants: sparse + CBD. The C harness recomputes
uu/vv, compresses, compares cu/cv, and checks K / K_reject over the packed
compressed bytes (mirrors kem_decaps du/dv path exactly)."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import Params, flatten, keygen, compress_poly
from rmdq_kem import kem_keygen, kem_encaps, kem_decaps

DU, DV = 10, 4  # frozen RMD-Q-512 wire: exact 2^-184.9, 768B = ML-KEM-512 tie


def gen(p, tag, cbd, out):
    seed_A = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_P = ("%s-P-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_S = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
    kg = keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"], "seed_A": seed_A, "seed_P": seed_P}
    _, sk = kem_keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    assert sk["s"] == kg["s"]
    m = bytes(range(32))
    K, ct, _ = kem_encaps(pk, p, m32=m, cbd=cbd, du=DU, dv=DV)
    K2, ok = kem_decaps(sk, ct, p, cbd=cbd, du=DU, dv=DV)
    assert ok and K == K2
    bad = {"u": [list(x) for x in ct["u"]], "v": list(ct["v"])}
    bad["v"][0] = (bad["v"][0] + 1) % (1 << DV)
    K_bad, ok_bad = kem_decaps(sk, bad, p, cbd=cbd, du=DU, dv=DV)
    assert not ok_bad
    # uncompressed recompute values for the C harness path
    from rmdq_kem import kem_encaps as enc2
    _, ctu, _ = enc2(pk, p, m32=m, cbd=cbd)
    kat = {
        "n": p.n, "q": p.q, "k": p.k, "eta": p.eta, "w": p.w, "eta_e": p.eta_e,
        "du": DU, "dv": DV, "sampling": "cbd" if cbd else "sparse",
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
    print(f"wrote {out} ct={(sum(len(x) for x in ct['u']) * DU + len(ct['v']) * DV) // 8}B-wire")


def main():
    p = Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=0, m=0)
    d = os.path.join(os.path.dirname(__file__), "..", "tests")
    gen(p, "C52S", False, os.path.join(d, "kat_kem256_comp.json"))
    gen(p, "C52C", True, os.path.join(d, "kat_kem256_comp_cbd.json"))

if __name__ == "__main__":
    main()
