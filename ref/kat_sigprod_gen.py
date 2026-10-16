"""Production-signature KATs for future C cross-check.
Usage: python3 ref/kat_sigprod_gen.py  -> tests/kat_sigprod_{512,768,1024}.json
Keys are planted (deterministic seeds); transcripts deterministic (rnd=None)."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import Params, flatten
from rmdq_planted import keygen_planted_stream as keygen_planted
from rmdq_sig import _pk_hash
from rmdq_sig_prod import sig_sign_prod, sig_verify_prod

SETS = {
    512: Params(n=256, q=3329, k=2, eta=2, w=128, eta_e=2, t=8, m=12),
    768: Params(n=256, q=3329, k=3, eta=2, w=160, eta_e=2, t=10, m=12),
    1024: Params(n=256, q=3329, k=4, eta=2, w=160, eta_e=2, t=12, m=16),
}

MSG = b"RMD-Q-SIG-PROD-KAT-v1"


def main():
    d = os.path.join(os.path.dirname(__file__), "..", "tests")
    for N, p in SETS.items():
        tag = "SP%d" % N
        sA = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
        sP = ("%s-P-000000000" % tag).encode()[:16].ljust(16, b"0")
        sS = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
        kg = keygen_planted(p, sA, sP, sS)
        pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"], "seed_A": sA, "seed_P": sP}
        sk = {"s": kg["s"], "e": kg["e"], "pk": pk, "pk_hash": _pk_hash(pk, p)}
        sig = sig_sign_prod(sk, MSG, p)
        ok, why = sig_verify_prod(pk, MSG, sig, p)
        assert ok, f"self-check N={N}: {why}"
        triples, off, ln = [], [], []
        idx = 0
        for terms in pk["P"]:
            off.append(idx)
            ln.append(len(terms))
            for c, vi, vj in terms:
                triples.extend([c, vi, vj])
            idx += len(terms)
        kat = {
            "n": p.n, "q": p.q, "k": p.k, "eta": p.eta, "w": p.w,
            "eta_e": p.eta_e, "t": p.t, "m": p.m, "tau": sig["tau"],
            "D": 10,
            "msg_hex": MSG.hex(), "mu_hex": sig["mu"].hex(),
            "seed_A_hex": sA.hex(), "seed_P_hex": sP.hex(), "seed_S_hex": sS.hex(),
            "s_flat": flatten(sk["s"]), "e_flat": flatten(sk["e"]),
            "b_flat": flatten(pk["b"]),
            "P_triples": triples, "P_off": off, "P_len": ln,
            "w_flat": flatten(sig["w"]), "w1_flat": flatten(sig["w1"]),
            "hints_flat": [x for h in sig["hints"] for x in h],
            "nhints": len(sig["hints"]),
            "py": sig["py"],
            "c_poly": sig["c_poly"], "c_scalar": sig["c_scalar"],
            "z_lat_flat": flatten(sig["z_lat"]), "z_mq_flat": flatten(sig["z_mq"]),
            "h": sig["h"],
        }
        out = os.path.join(d, "kat_sigprod_%d.json" % N)
        with open(out, "w") as f:
            json.dump(kat, f)
        print(f"wrote {out} ok={ok}")

if __name__ == "__main__":
    main()
