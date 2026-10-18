"""Signature v4 fast checks (G4.3 gate, Python side): KAT byte-equality
against tests/kat_sig4_512.json (including the hint-bearing vectors),
determinism + hedging, tamper battery, and wire canonicality. Runs from
tests/ like the other fast suites (KAT regen happens in run_all.sh)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))
from rmdq_sig4 import (SETS4, sig4_keygen, sig4_sign, sig4_verify,
                       sig4_serialize, sig4_deserialize)


def main():
    kat = os.path.join(HERE, "kat_sig4_512.json")
    d = json.load(open(kat))
    p = SETS4[512]
    assert d["k"] == 2 and d["tau"] == 39
    sA = bytes.fromhex(d["seed_A_hex"])
    sP = bytes.fromhex(d["seed_P_hex"])
    sS = bytes.fromhex(d["seed_S_hex"])
    msg = bytes.fromhex(d["msg_hex"])
    pk, sk = sig4_keygen(p, sA, sP, sS)
    sig = sig4_sign(sk, msg, p)
    wire = sig4_serialize(sig, p)
    assert sig["kappa"] == d["kappa"], "kappa loop diverged from KAT"
    assert wire.hex() == d["sig_wire_hex"], "wire != KAT sig_wire_hex"
    assert len(wire) == d["sig_wire_len"] == d["nhints"] * 0 + len(wire)
    sig2, err = sig4_deserialize(wire, p)
    assert err is None, err
    ok, why = sig4_verify(pk, msg, sig2, p)
    assert ok, why
    print("KAT wire byte-exact + verify ok (kappa=%d, %dB, %d hints)"
          % (sig["kappa"], len(wire), len(sig["hints"])))

    # determinism and hedging
    sig_b = sig4_sign(sk, msg, p)
    assert sig_b["z_lat"] == sig["z_lat"], "deterministic sign must repeat"
    sig_h = sig4_sign(sk, msg, p, rnd=b"\x01" * 32)
    assert sig_h["z_lat"] != sig["z_lat"], "hedge must rerandomize"
    okh, whyh = sig4_verify(pk, msg, sig_h, p)
    assert okh, whyh
    print("determinism + hedge ok")

    # hint-bearing KAT vectors re-sign byte-exact
    for i, hv in enumerate(d["hint_vectors"]):
        hm = bytes.fromhex(hv["msg_hex"])
        hs = sig4_sign(sk, hm, p)
        hw = sig4_serialize(hs, p)
        assert len(hs["hints"]) == hv["nhints"], "hint count %d" % i
        assert hw.hex() == hv["sig_wire_hex"], "hint vector %d wire" % i
        okh, whyh = sig4_verify(pk, hm, hs, p)
        assert okh, whyh
    print("hint vectors byte-exact (%d)" % len(d["hint_vectors"]))

    # tamper battery
    bad = dict(sig)
    bad["z_lat"] = [list(x) for x in sig["z_lat"]]
    bad["z_lat"][0][0] = 131072 % p.q  # |z| = gamma1 > gamma1 - beta
    okt, whyt = sig4_verify(pk, msg, bad, p)
    assert not okt and whyt == "z_lat range", whyt
    bad2 = dict(sig)
    bad2["z_mq"] = [list(x) for x in sig["z_mq"]]
    v0 = d["P_triples"][1]  # vi of eq-0 term-0: occurs in P by construction
    bad2["z_mq"][v0 // p.n][v0 % p.n] = (bad2["z_mq"][v0 // p.n]
                                         [v0 % p.n] + 100) % p.q
    ok2, _ = sig4_verify(pk, msg, bad2, p)
    assert not ok2, "z_mq tamper accepted"
    okw, _ = sig4_verify(pk, b"wrong message", sig, p)
    assert not okw, "wrong message accepted"
    hv = d["hint_vectors"][0]
    hw = bytearray(bytes.fromhex(hv["sig_wire_hex"]))
    hw[-1] ^= 1  # flip the only hint's sign bit
    site, err = sig4_deserialize(bytes(hw), p)
    assert err is None, err
    okw2, _ = sig4_verify(pk, bytes.fromhex(hv["msg_hex"]), site, p)
    assert not okw2, "wire sign-bit flip accepted"
    badw = bytearray(bytes.fromhex(d["sig_wire_hex"]))
    off = 32 + 3 * d["t"] + 2 * d["k"] * 576
    badw[off] = 1  # nh = 1 but no hint bytes follow -> length mismatch
    _, err2 = sig4_deserialize(bytes(badw), p)
    assert err2 is not None, "nh inflation must fail deserialize"
    print("tamper battery rejected (range/binding/msg/wire/canonical)")
    print("ALL SIG4 TESTS PASSED")


if __name__ == "__main__":
    main()
