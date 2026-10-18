"""Signature v5 KATs for the C cross-check (K16.2/K16.3).
Usage: python3 ref/kat_sig5_gen.py  -> tests/kat_sig5_{512,768,1024}.json
Deterministic seeds and transcripts (rnd=None). Byte-exact contract:
sig_wire_hex is the frozen serializer output; every field below is cross
check material for c/sig5.c debug mode. No P/py/h/z_mq/c_scalar fields:
v5 has no MQ leg (docs/audit/P0.2-signature-key-recovery.md)."""
import json
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import flatten
from rmdq_sig5 import (Q5, GAMMA1, GAMMA2, TAU_BY_K, SETS5, sig5_keygen,
                       sig5_sign, sig5_verify, sig5_serialize)

MSG = b"RMD-Q-SIG5-KAT-v1"


def _hint_vectors(sk, p, want=2, cap=400):
    out = []
    m = 1
    while len(out) < want and m <= cap:
        msg = MSG + b"-H%d" % m
        sig = sig5_sign(sk, msg, p)
        if sig["hints"]:
            ok, why = sig5_verify(sk["pk"], msg, sig, p)
            assert ok, why
            wire = sig5_serialize(sig, p)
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
    for N, p in sorted(SETS5.items()):
        tag = "SP5%d" % N
        sA = ("%s-A-000000000" % tag).encode()[:16].ljust(16, b"0")
        sS = ("%s-S-000000000" % tag).encode()[:16].ljust(16, b"0")
        pk, sk = sig5_keygen(p, sA, sS)
        sig = sig5_sign(sk, MSG, p)
        ok, why = sig5_verify(pk, MSG, sig, p)
        assert ok, "self-check N=%d: %s" % (N, why)
        wire = sig5_serialize(sig, p)
        kat = {
            "n": p.n, "q": p.q, "k": p.k, "eta": p.eta, "w": p.w,
            "eta_e": p.eta_e,
            "tau": TAU_BY_K[p.k], "gamma1": GAMMA1, "gamma2": GAMMA2,
            "msg_hex": MSG.hex(), "mu_hex": sig["mu"].hex(),
            "seed_A_hex": sA.hex(), "seed_S_hex": sS.hex(),
            "s_flat": flatten(sk["s"]), "e_flat": flatten(sk["e"]),
            "b_flat": flatten(pk["b"]),
            "kappa": sig["kappa"],
            "w_flat": flatten(sig["w"]), "w1_flat": sig["w1"],
            "c_tilde_hex": sig["c_tilde"].hex(),
            "c_poly": sig["c_poly"],
            "z_lat_flat": flatten(sig["z"]),
            "hints_flat": [x for h in sig["hints"] for x in h],
            "nhints": len(sig["hints"]),
            "sig_wire_hex": wire.hex(), "sig_wire_len": len(wire),
            "hint_vectors": _hint_vectors(sk, p),
        }
        out = os.path.join(d, "kat_sig5_%d.json" % N)
        with open(out, "w") as f:
            json.dump(kat, f)
        print("wrote %s ok=%s kappa=%d nhints=%d wire=%d B hintvec=%d" %
              (out, ok, sig["kappa"], len(sig["hints"]), len(wire),
               len(kat["hint_vectors"])))


if __name__ == "__main__":
    main()
