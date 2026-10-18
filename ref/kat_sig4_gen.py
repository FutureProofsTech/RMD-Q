"""Signature v4 KATs for the C cross-check (G4.2/G4.3).
Usage: python3 ref/kat_sig4_gen.py  -> tests/kat_sig4_{512,768,1024}.json
Keys are planted (deterministic seeds); transcripts deterministic (rnd=None).
Byte-exact contract: sig_wire_hex is the frozen serializer output; every
field below is cross-check material for c/sig4.c debug mode."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import flatten
from rmdq_sig4 import (Q4, GAMMA1, GAMMA2, TAU_BY_K, SETS4, sig4_keygen,
                       sig4_sign, sig4_verify, sig4_serialize)

MSG = b"RMD-Q-SIG4-KAT-v1"


def _hint_vectors(sk, p, want=2, cap=400):
    """Extra vectors whose transcript contains hints (the C hint path must
    be covered); deterministic search over message suffixes."""
    out = []
    m = 1
    while len(out) < want and m <= cap:
        msg = MSG + b"-H%d" % m
        sig = sig4_sign(sk, msg, p)
        if sig["hints"]:
            ok, why = sig4_verify(sk["pk"], msg, sig, p)
            assert ok, why
            wire = sig4_serialize(sig, p)
            out.append({
                "msg_hex": msg.hex(), "kappa": sig["kappa"],
                "c_tilde_hex": sig["c_tilde"].hex(),
                "w1_flat": sig["w1"],
                "hints_flat": [x for h in sig["hints"] for x in h],
                "nhints": len(sig["hints"]),
                "sig_wire_hex": wire.hex(), "sig_wire_len": len(wire),
            })
        m += 1
    return out


def main():
    d = os.path.join(os.path.dirname(__file__), "..", "tests")
    for N, p in sorted(SETS4.items()):
        tag = "SP4%d" % N
        sA = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
        sP = ("%s-P-000000000" % tag).encode()[:16].ljust(16, b"0")
        sS = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
        pk, sk = sig4_keygen(p, sA, sP, sS)
        sig = sig4_sign(sk, MSG, p)
        ok, why = sig4_verify(pk, MSG, sig, p)
        assert ok, "self-check N=%d: %s" % (N, why)
        wire = sig4_serialize(sig, p)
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
            "eta_e": p.eta_e, "t": p.t, "m": p.m,
            "tau": TAU_BY_K[p.k], "gamma1": GAMMA1, "gamma2": GAMMA2,
            "msg_hex": MSG.hex(), "mu_hex": sig["mu"].hex(),
            "seed_A_hex": sA.hex(), "seed_P_hex": sP.hex(),
            "seed_S_hex": sS.hex(),
            "s_flat": flatten(sk["s"]), "e_flat": flatten(sk["e"]),
            "b_flat": flatten(pk["b"]),
            "P_triples": triples, "P_off": off, "P_len": ln,
            "kappa": sig["kappa"],
            "w_flat": flatten(sig["w"]), "w1_flat": sig["w1"],
            "py": sig["py"],
            "c_tilde_hex": sig["c_tilde"].hex(),
            "c_poly": sig["c_poly"], "c_scalar": sig["c_scalar"],
            "z_lat_flat": flatten(sig["z_lat"]),
            "z_mq_flat": flatten(sig["z_mq"]),
            "h": sig["h"],
            "hints_flat": [x for h in sig["hints"] for x in h],
            "nhints": len(sig["hints"]),
            "sig_wire_hex": wire.hex(), "sig_wire_len": len(wire),
            "hint_vectors": _hint_vectors(sk, p),
        }
        out = os.path.join(d, "kat_sig4_%d.json" % N)
        with open(out, "w") as f:
            json.dump(kat, f)
        print("wrote %s ok=%s kappa=%d nhints=%d wire=%d B hintvec=%d" %
              (out, ok, sig["kappa"], len(sig["hints"]), len(wire),
               len(kat["hint_vectors"])))


if __name__ == "__main__":
    main()
