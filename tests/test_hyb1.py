"""HYB1 hybrid signature KAT cross-check (K18.2): envelope framing +
independent v5-leg verification against the frozen C-generated KATs.

The MAYO leg is checked byte-exactly in C against the vendored upstream
library (make -C c test-hyb1); this Python suite re-derives the v5 leg
from the reference implementation and pins:
  - the envelope law (version byte, u16le length split, exact lengths);
  - pk/sk framing both split as 0x01 || v5 || mayo with exact sizes;
  - label binding: the embedded v5 wire verifies over
    "RMDQ-HYB1-LAT-v1" || msg but NOT over msg or the MQ label;
  - all sizes match the frozen design table (K18 plan).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ref"))

from rmdq_sig5 import (SETS5, expand_matrix5, sig5_deserialize,
                       sig5_verify)


def pk_from_wire(pk5, p):
    """pk wire = seed_A(16) || pack23(b): rebuild the ref pk dict."""
    seed_a = pk5[:16]
    b = []
    off = 16
    for _ in range(p.k):
        poly = []
        for _ in range(p.n):
            poly.append(int.from_bytes(pk5[off:off + 3], "little"))
            off += 3
        b.append(poly)
    assert off == len(pk5), "pk5 length law"
    return {"A": expand_matrix5(seed_a, p.k, p.n), "b": b, "seed_A": seed_a}

LAB_LAT = b"RMDQ-HYB1-LAT-v1"
LAB_MQ = b"RMDQ-HYB1-MQ-v1"
VERSION = 1

EXPECT = {
    512: dict(k=2, mayo=b"MAYO_1", cpk=1456, csk=24, sig=464,
              pk=3009, sk=4649, wire=1653, v5=1186),
    768: dict(k=3, mayo=b"MAYO_3", cpk=2986, csk=32, sig=681,
              pk=5307, sk=6961, wire=2446, v5=1762),
    1024: dict(k=4, mayo=b"MAYO_5", cpk=5554, csk=40, sig=964,
               pk=8643, sk=9273, wire=3305, v5=2338),
}


def main():
    for N in sorted(EXPECT):
        e = EXPECT[N]
        with open(os.path.join(HERE, "kat_hyb1_%d.json" % N)) as f:
            kat = json.load(f)
        assert kat["level"] == N and kat["k"] == e["k"], N
        assert kat["mayo_param"] == e["mayo"].decode(), N
        assert kat["w"] == SETS5[N].w and kat["eta_e"] == 2, N
        assert kat["tau"] == {2: 39, 3: 49, 4: 60}[e["k"]], N
        assert kat["mayo_cpk_bytes"] == e["cpk"], N
        assert kat["mayo_csk_bytes"] == e["csk"], N
        assert kat["mayo_sig_bytes"] == e["sig"], N
        assert bytes.fromhex(kat["lbl_lat_hex"]) == LAB_LAT, N
        assert bytes.fromhex(kat["lbl_mq_hex"]) == LAB_MQ, N

        msg = bytes.fromhex(kat["msg_hex"])
        pk = bytes.fromhex(kat["pk_hex"])
        sk = bytes.fromhex(kat["sk_hex"])
        pk5 = bytes.fromhex(kat["pk5_hex"])
        mayopk = bytes.fromhex(kat["mayopk_hex"])
        wire = bytes.fromhex(kat["sig_wire_hex"])
        v5w = bytes.fromhex(kat["v5_wire_hex"])
        mqw = bytes.fromhex(kat["mq_sig_hex"])

        # size table law
        assert len(pk) == e["pk"] == 1 + len(pk5) + e["cpk"], N
        assert len(sk) == e["sk"], N
        assert len(wire) == e["wire"], N
        assert kat["pk_len"] == e["pk"] and kat["sk_len"] == e["sk"], N

        # envelope framing law
        assert len(wire) == kat["sig_wire_len"], N
        assert wire[0] == VERSION and pk[0] == VERSION and sk[0] == VERSION, N
        l5 = wire[1] | (wire[2] << 8)
        assert l5 == e["v5"] == kat["v5_wire_len"] == len(v5w), N
        assert len(wire) == 3 + l5 + e["sig"], N
        assert wire[3:3 + l5] == v5w, N
        assert wire[3 + l5:] == mqw and len(mqw) == e["sig"], N
        assert pk[1:1 + len(pk5)] == pk5, N
        assert pk[1 + len(pk5):] == mayopk and len(mayopk) == e["cpk"], N

        # independent v5-leg verification (reference implementation)
        p = SETS5[N]
        pkref = pk_from_wire(pk5, p)
        sig, err = sig5_deserialize(v5w, p)
        assert err is None, "N=%d deserialize: %s" % (N, err)
        ok, why = sig5_verify(pkref, LAB_LAT + msg, sig, p)
        assert ok, "N=%d labeled verify: %s" % (N, why)
        assert not sig5_verify(pkref, msg, sig, p)[0], \
            "N=%d label not binding (msg alone verified)" % N
        assert not sig5_verify(pkref, LAB_MQ + msg, sig, p)[0], \
            "N=%d label domain confusion (MQ label verified)" % N
        assert not sig5_verify(pkref, LAB_LAT + msg + b"!", sig, p)[0], \
            "N=%d message not bound" % N

        print("hyb1_%d: framing ok, v5 leg verifies over LAT label only "
              "(pk=%d sk=%d wire=%d v5=%d mq=%d)"
              % (N, len(pk), len(sk), len(wire), l5, len(mqw)))
    print("hyb1 python cross-check ok")


if __name__ == "__main__":
    main()
