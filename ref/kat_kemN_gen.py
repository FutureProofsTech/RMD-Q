"""n=256 q=3329 k=K KEM KATs for C cross-check (t=0: lattice path only).
Usage: python3 ref/kat_kemN_gen.py 3  -> tests/kat_kem768.json (+_cbd)
       python3 ref/kat_kemN_gen.py 4  -> tests/kat_kem1024.json (+_cbd)
N = 256*K mirrors the ML-KEM-768/1024 naming (dimension, not n)."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import Params, flatten, keygen
from rmdq_kem import kem_keygen, kem_encaps, kem_decaps

W_BY_K = {3: 160, 4: 160}

def gen(p, tag, cbd, out):
    seed_A = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_P = ("%s-P-000000000" % tag).encode()[:16].ljust(16, b"0")
    seed_S = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
    kg = keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"], "seed_A": seed_A, "seed_P": seed_P}
    _, sk = kem_keygen(p, seed_A, seed_P, seed_S, cbd_err=cbd)
    assert sk["s"] == kg["s"]  # deterministic: same seeds -> same key (t=0)
    m = bytes(range(32))
    K, ct, _ = kem_encaps(pk, p, m32=m, cbd=cbd)
    K2, ok = kem_decaps(sk, ct, p, cbd=cbd)
    assert ok and K == K2
    ct_bad = {"u": [list(x) for x in ct["u"]], "v": list(ct["v"])}
    ct_bad["v"][0] = (ct_bad["v"][0] + 1) % p.q
    K_bad, ok_bad = kem_decaps(sk, ct_bad, p, cbd=cbd)
    assert not ok_bad
    kat = {
        "n": p.n, "q": p.q, "k": p.k, "eta": p.eta, "w": p.w, "eta_e": p.eta_e,
        "seed_A_hex": seed_A.hex(), "seed_P_hex": seed_P.hex(),
        "seed_S_hex": seed_S.hex(),
        "pk_hash_hex": sk["pk_hash"].hex(), "sigma_hex": sk["sigma"].hex(),
        "m_hex": m.hex(), "K_hex": K.hex(), "K_reject_hex": K_bad.hex(),
        "A_flat": [c for row in pk["A"] for poly in row for c in poly],
        "b_flat": flatten(pk["b"]),
        "s_flat": flatten(sk["s"]), "e_flat": flatten(kg["e"]),
        "u_flat": flatten(ct["u"]), "v": ct["v"],
    }
    if cbd:
        kat["sampling"] = "cbd"
    with open(out, "w") as f:
        json.dump(kat, f)
    print(f"wrote {out} K={K.hex()[:16]}...")

def main():
    k = int(sys.argv[1])
    assert k in W_BY_K, "k must be 3 or 4"
    p = Params(n=256, q=3329, k=k, eta=2, w=W_BY_K[k], eta_e=2, t=0, m=0)
    N = 256 * k
    d = os.path.join(os.path.dirname(__file__), "..", "tests")
    gen(p, "E%dS" % N, False, os.path.join(d, "kat_kem%d.json" % N))
    gen(p, "E%dC" % N, True, os.path.join(d, "kat_kem%d_cbd.json" % N))

if __name__ == "__main__":
    main()
