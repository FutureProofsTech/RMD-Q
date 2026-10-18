"""Derive the 16-bit Montgomery tables used by the K10/K11 AVX2 NTT.

Source of truth: c/ntt_tables.h (RMDQ_FWT, RMDQ_ZINVW, RMDQ_ZP, RMDQ_NINV128;
q=3329, n=256). The K10 wide layers and K11 tail layers keep coefficients in
[0,q) as 16-bit lanes (16 per ymm) and multiply by zetas with 16-bit
Montgomery REDC: R = 2^16, QINV16 = q^-1 mod 2^16 = 62209,
result = (a*b*R^-1) mod q computed as
    lo = mullo(a,b); m = mullo(lo,QINV16); s = int16(m)
    r = mulhi(a,b) - mulhi(s,q)  (+q if negative)
with all intermediates exact in 16-bit signed lanes because both operands are
in [0,q) < 2^15 and a*b < 2^24. Exactness of r == a*b*R^-1 mod q follows from
REDC (s*q == a*b mod 2^16, so a*b - s*q is divisible by R; the two-mulhi
form equals the exact quotient) and is emulated exhaustively below on a grid
plus random pairs against (a*b*169) % q, since R^-1 = 169 (mod q).

Montgomery-domain tables fold R into the constants so every kernel outputs
canonical residues identical to the Barrett path (NTT dump byte-identical):
    RMDQ_FWT_M[k]    = RMDQ_FWT[k]    * 2^16 mod q   (wide fwd zetas)
    RMDQ_ZINVW_M[k]  = RMDQ_ZINVW[k]  * 2^16 mod q   (wide inv zetas)
    RMDQ_NINV128_M   = RMDQ_NINV128   * 2^16 mod q   (final 128^-1 scale)
    RMDQ_ZP16M       = pointwise pair zetas in [1, ZP[p]*2^16] pattern
Dup tables align zetas with the tail kernels' per-block lane layouts:
    RMDQ_FWT_D4[j]    = RMDQ_FWT_M[32 + j//4]    (fwd len=4, zeta x4 shorts)
    RMDQ_ZINVW_D4[j]  = RMDQ_ZINVW_M[32 + j//4]  (inv len=4)
    RMDQ_FWT_D2[j]    = RMDQ_FWT_M[64 + j//2]    (fwd len=2, zeta x2 shorts)
    RMDQ_ZINVW_D2[j]  = RMDQ_ZINVW_M[64 + j//2]  (inv len=2)
RMDQ_MONT_R2 = 2^32 mod q folds the R^-1 of the pointwise basemul16 back out
(mont16(mont16(a,b), R2) == a*b mod q).

Emits c/ntt_tables_mont.h (generated -- do not hand-edit).
Usage: python3 ref/ntt_mont_tables.py
"""
import os
import random
import re
import sys

Q = 3329
QINV16 = 62209
RINV = 169            # 2^-16 mod q
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT_DIR, "c", "ntt_tables.h")
DST = os.path.join(ROOT_DIR, "c", "ntt_tables_mont.h")

_fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (("  -- " + detail) if detail and not ok else ""))
    if not ok:
        _fails.append(name)


def arr(text, name):
    m = re.search(name + r"\[\d+\]\s*=\s*\{([^}]*)\}", text)
    if not m:
        raise SystemExit("missing array " + name)
    return [int(x) for x in m.group(1).split(",")]


def redc16(a, b):
    """Emulate the AVX2 16-bit Montgomery lane ops exactly (signed semantics)."""
    t = a * b
    lo = t & 0xFFFF
    hi = (t >> 16) & 0xFFFF
    m = (lo * QINV16) & 0xFFFF
    s = m - 0x10000 if m >= 0x8000 else m
    sq = s * Q
    mhi = (sq >> 16) if sq >= 0 else -((-sq + 0xFFFF) >> 16)  # floor division by 2^16
    r = hi - mhi
    if r < 0:
        r += Q
    return r


def main():
    check("q*QINV16 == 1 (mod 2^16)", (Q * QINV16) % 0x10000 == 1)
    check("R^-1 == 169 (mod q)", (0x10000 * RINV) % Q == 1)

    random.seed(20261018)
    cases = [(a, b) for b in (0, 1, 2, 3, 4, 5, 63, 64, 127, 128, 255, 256,
                              511, 1024, 1664, 1665, 3000, 3328)
             for a in range(Q)]
    cases += [(random.randrange(Q), random.randrange(Q)) for _ in range(200000)]
    bad = [c for c in cases if redc16(c[0], c[1]) != (c[0] * c[1] * RINV) % Q]
    check("REDC16 == a*b*R^-1 mod q on %d pairs" % len(cases), not bad,
          ("first bad %s" % bad[0]) if bad else "")

    src = open(SRC).read()
    FWT = arr(src, "RMDQ_FWT")
    ZINVW = arr(src, "RMDQ_ZINVW")
    ZP = arr(src, "RMDQ_ZP")
    m = re.search(r"RMDQ_NINV128\s*=\s*(\d+)", src)
    if not m:
        raise SystemExit("missing RMDQ_NINV128")
    NINV128 = int(m.group(1))
    check("FWT/ZINVW/ZP length 128", len(FWT) == 128 and len(ZINVW) == 128 and len(ZP) == 128)
    check("FWT/ZINVW/ZP in [0,q)", all(0 <= v < Q for v in FWT + ZINVW + ZP))
    check("NINV128 in [0,q)", 0 <= NINV128 < Q)

    FWT_M = [v * 0x10000 % Q for v in FWT]
    ZINVW_M = [v * 0x10000 % Q for v in ZINVW]
    NINV128_M = NINV128 * 0x10000 % Q
    R2 = pow(0x10000, 2, Q)
    check("ZM in [0,q)", all(0 <= v < Q for v in FWT_M + ZINVW_M + [NINV128_M]))
    # mont(a, zM) must reproduce the plain product mod q for all a
    bad = [(a, k) for k in range(128) for a in range(Q)
           if redc16(a, FWT_M[k]) != (a * FWT[k]) % Q]
    check("mont(a,FWT_M) == a*FWT mod q (all a, all k)", not bad,
          ("first bad %s" % bad[0]) if bad else "")

    FWT_D4 = [FWT_M[32 + j // 4] for j in range(128)]
    ZINVW_D4 = [ZINVW_M[32 + j // 4] for j in range(128)]
    FWT_D2 = [FWT_M[64 + j // 2] for j in range(128)]
    ZINVW_D2 = [ZINVW_M[64 + j // 2] for j in range(128)]
    check("D4 pattern", all(FWT_D4[j] == FWT_M[32 + j // 4] for j in range(128)))
    check("D2 pattern", all(FWT_D2[j] == FWT_M[64 + j // 2] for j in range(128)))
    for name, tab, plain, div in (("RMDQ_FWT_D4", FWT_D4, FWT, 4),
                                  ("RMDQ_FWT_D2", FWT_D2, FWT, 2),
                                  ("RMDQ_ZINVW_D4", ZINVW_D4, ZINVW, 4),
                                  ("RMDQ_ZINVW_D2", ZINVW_D2, ZINVW, 2)):
        base = 32 if div == 4 else 64
        badk = [j for j in range(128)
                if any(redc16(a, tab[j]) != (a * plain[base + j // div]) % Q
                       for a in range(0, Q, 97))]
        check("%s mont spot-check" % name, not badk, ("first bad %s" % badk[0]) if badk else "")

    ZP16M = []
    for i in range(16):
        for p in range(8):
            ZP16M.append(1)
            ZP16M.append(ZP[8 * i + p] * 0x10000 % Q)
    check("ZP16M pattern", all(ZP16M[2 * t] == 1 for t in range(128)))
    bad = [(a, i) for i in (0, 1, 5, 15) for p in range(8) for a in range(Q)
           if redc16(a, ZP16M[16 * i + 2 * p + 1]) != (a * ZP[8 * i + p]) % Q]
    check("mont spot-check ZP16M (sampled blocks)", not bad,
          ("first bad %s" % bad[0]) if bad else "")

    bad = [c for c in cases
           if redc16(redc16(c[0], c[1]), R2) != (c[0] * c[1]) % Q]
    check("R2 fold-back: mont(mont(a,b),R2) == a*b mod q", not bad,
          ("first bad %s" % bad[0]) if bad else "")
    bad = [a for a in range(Q) if redc16(a, NINV128_M) != (a * NINV128) % Q]
    check("mont(a,NINV128_M) == a*NINV128 mod q (all a)", not bad,
          ("first bad %s" % bad[0]) if bad else "")

    with open(DST, "w") as f:
        f.write("/* Generated by ref/ntt_mont_tables.py from c/ntt_tables.h -- "
                "do not hand-edit.\n"
                " * Montgomery-domain constants for the K10/K11 16-bit "
                "kernels: X_M = X * 2^16 mod q (q=3329); QINV16 = 62209;\n"
                " * RMDQ_MONT_R2 = 2^32 mod q folds the pointwise R^-1 back "
                "out. Self-checks (REDC emulation,\n"
                " * table folding, dup patterns) run in the generator.\n */\n")
        f.write("#ifndef RMDQ_NTT_TABLES_MONT_H\n#define RMDQ_NTT_TABLES_MONT_H\n")
        for name, tab in (("RMDQ_FWT_M", FWT_M), ("RMDQ_ZINVW_M", ZINVW_M)):
            f.write("static const int %s[128] = {%s};\n"
                    % (name, ",".join(str(v) for v in tab)))
        for name, tab in (("RMDQ_FWT_D4", FWT_D4), ("RMDQ_ZINVW_D4", ZINVW_D4),
                          ("RMDQ_FWT_D2", FWT_D2), ("RMDQ_ZINVW_D2", ZINVW_D2),
                          ("RMDQ_ZP16M", ZP16M)):
            f.write("static const short %s[%d] = {%s};\n"
                    % (name, len(tab), ",".join(str(v) for v in tab)))
        f.write("#define RMDQ_MONT_R2 ((short)%d)\n" % R2)
        f.write("#define RMDQ_NINV128_M ((short)%d)\n" % NINV128_M)
        f.write("#endif\n")
    print("wrote c/ntt_tables_mont.h")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
