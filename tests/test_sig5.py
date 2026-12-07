"""RMD-Q-SIG v5 tests (K16.2): roundtrip at all sets, wire contract,
tamper rejection, and the P0.2 no-leak schema assertions.

The v5 redesign (docs/audit/P0.2-signature-key-recovery.md) removed the
MQ leg: no h, no z_mq, no py, no seed_P/P, no c_scalar anywhere in
public data, secret data, or the wire. These tests pin that property so
the leaky fields cannot reappear silently.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))

from rmdq_sig5 import (SETS5, GAMMA1, Q5, sig5_keygen, sig5_sign,
                       sig5_verify, sig5_serialize, sig5_deserialize,
                       sig5_size_bytes)


def _seeds(N):
    tag = "SP5T%d" % N
    return (("%s-A-00000000" % tag).encode()[:16].ljust(16, b"0"),
            ("%s-S-00000000" % tag).encode()[:16].ljust(16, b"0"))


def main():
    t0 = time.time()
    for N, p in sorted(SETS5.items()):
        sA, sS = _seeds(N)
        pk, sk = sig5_keygen(p, sA, sS)
        msg = b"sig5-test-%d" % N
        sig = sig5_sign(sk, msg, p)
        ok, why = sig5_verify(pk, msg, sig, p)
        assert ok, "N=%d roundtrip: %s" % (N, why)
        wire = sig5_serialize(sig, p)
        assert len(wire) == sig5_size_bytes(p, len(sig["hints"])), "size law"
        sig2, err = sig5_deserialize(wire, p)
        assert err is None, "deserialize N=%d: %s" % (N, err)
        ok, why = sig5_verify(pk, msg, sig2, p)
        assert ok, "N=%d wire roundtrip: %s" % (N, why)
        assert sig5_verify(pk, msg + b"!", sig2, p)[0] is False, "msg bound"

        # tamper: c~ flip
        bad = dict(sig2, c_tilde=bytes([sig2["c_tilde"][0] ^ 1]) +
                   sig2["c_tilde"][1:])
        ok, why = sig5_verify(pk, msg, bad, p)
        assert not ok and why == "challenge binding", "ctilde tamper: %s" % why

        # tamper: z out of range (centered GAMMA1 > gamma1 - beta_lat)
        z = [list(zi) for zi in sig2["z"]]
        z[0][0] = GAMMA1 % Q5
        ok, why = sig5_verify(pk, msg, dict(sig2, z=z), p)
        assert not ok and why == "z range", "z tamper: %s" % why

        # tamper: hint channel (search a hint-bearing transcript; the C
        # KAT harness also flips real hint signs). Fall back to a synthetic
        # canonical hint add so both reject paths are always covered.
        hsig, hmsg = sig, msg
        for m in range(12):
            if hsig["hints"]:
                break
            hmsg = msg + b"-h%d" % m
            hsig = sig5_sign(sk, hmsg, p)
        if hsig["hints"]:
            ok, why = sig5_verify(pk, hmsg, hsig, p)
            assert ok, "N=%d: hint-bearing roundtrip: %s" % (N, why)
            nh = len(hsig["hints"])
            if nh % 8:
                badwire = bytearray(sig5_serialize(hsig, p))
                badwire[-1] ^= 1 << (nh % 8)
                ds, err = sig5_deserialize(bytes(badwire), p)
                assert ds is None and err == "hints padding", \
                    "N=%d: padding-bit malleability: %s" % (N, err)
            hs = [(hsig["hints"][0][0], -hsig["hints"][0][1])] + \
                hsig["hints"][1:]
            ok, why = sig5_verify(pk, hmsg, dict(hsig, hints=hs), p)
            assert not ok and why == "challenge binding", \
                "hint tamper: %s" % why
        else:
            hs = [(0, 1)]
            ok, why = sig5_verify(pk, msg, dict(sig2, hints=hs), p)
            assert not ok and why == "challenge binding", \
                "synthetic hint: %s" % why
            hs = [(1, 1), (0, 1)]
            ok, why = sig5_verify(pk, msg, dict(sig2, hints=hs), p)
            assert not ok and why == "hints canonical", \
                "hint order: %s" % why

        # P0.2 no-leak schema: no MQ-leg material anywhere
        for d in (pk, sk, sig, sig2):
            for bad_field in ("P", "seed_P", "h", "z_mq", "py", "c_scalar"):
                assert bad_field not in d, \
                    "N=%d: v4 leak field %r reappeared" % (N, bad_field)

    print("test_sig5: all sets roundtrip + wire + tamper + schema OK "
          "(%.1fs)" % (time.time() - t0))


if __name__ == "__main__":
    main()
