"""Derive the 32-bit Montgomery NTT tables for the v4 signature ring.

q = 8380417 (ML-DSA modulus), n = 256, R = 2^32, REDC32 with QINV32 =
q^-1 mod 2^32. Fresh tables; the KEM (q=3329) tables and code paths are
untouched.

Scheme (self-checked below against schoolbook negacyclic multiplication):
  * psi = primitive 512th root of unity mod q (generator 3 derived).
  * Forward NTT: Cooley-Tukey, len 128 -> 1, twiddles
    ZETAS[k] = psi^brv8(k) * 2^32 mod q, k = 1..255; layer L (len=L)
    block m uses k = 256/(2L) + m ascending; butterflies:
    t = montmul(z, a[j+len]); a[j+len] = a[j] - t; a[j] = a[j] + t.
    Data is converted into the Montgomery domain with R2 on entry.
  * Pointwise: coefficient-wise montmul of the two NTT outputs (bit-
    reversed storage; no basemul zetas needed in this convention).
  * Inverse: Gentleman-Sande, len 1 -> 128 with the same k = 256/(2L)+m
    per layer (IZETAS[k] = psi^-brv8(k) * 2^32 mod q); final montmul fold
    by NINV = 256^-1 mod q strips the Montgomery scale.

Emits c/ntt32_tables.h (generated -- do not hand-edit).
Usage: python3 ref/ntt32_tables_gen.py
"""
import os
import random
import sys

Q = 8380417
N = 256
R = 1 << 32
RINV = pow(R, -1, Q)
QINV32 = pow(Q, -1, R)
R2 = pow(R, 2, Q)
NINV = pow(N, -1, Q)
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DST = os.path.join(ROOT_DIR, "c", "ntt32_tables.h")

_fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name +
          (("  -- " + detail) if detail and not ok else ""))
    if not ok:
        _fails.append(name)


def brv8(x):
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


def redc32(a, b):
    """Emulate REDC32 1:1 (Dilithium-style signed form): t = a*b < q*2^32;
    m = (uint32)t * QINV32 mod 2^32 with QINV32 = +q^-1 mod 2^32;
    r = (int64)t - (int64)m*q, arithmetic >> 32, +q if negative.
    Result = a*b*2^-32 mod q in [0,q)."""
    t = a * b
    m = ((t & (R - 1)) * QINV32) & (R - 1)
    r = (t - m * Q) >> 32
    if r < 0:
        r += Q
    return r


def find_psi():
    """ML-DSA's published primitive 512th root is 1753; verify order, and
    fall back to a search over small generators only if it fails."""
    cands = [1753]
    qm1 = Q - 1
    for g in range(2, 200):
        ok = all(pow(g, qm1 // p, Q) != 1 for p in (2, 3, 11, 31))
        if ok:
            cands.append(pow(g, qm1 // 512, Q))
    for psi in cands:
        if (pow(psi, 512, Q) == 1 and pow(psi, 256, Q) == Q - 1
                and pow(psi, 128, Q) != 1):
            return psi
    raise SystemExit("no primitive 512th root found")


def ntt_fwd(a, zetas):
    a = [redc32(x, R2) for x in a]
    k = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            k += 1
            z = zetas[k]
            for j in range(start, start + length):
                t = redc32(z, a[j + length])
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length >>= 1
    return a


def ntt_inv(a, izetas):
    """Gentleman-Sande inverse; per layer L (1..128) the block m uses the
    same k = 256/(2L) + m as the forward layer it undoes, consumed in
    ascending order within the layer."""
    length = 1
    while length <= 128:
        kbase = 256 // (2 * length)
        start = 0
        m = 0
        while start < N:
            k = kbase + m
            z = izetas[k]
            for j in range(start, start + length):
                u = a[j]
                v = a[j + length]
                a[j] = (u + v) % Q
                a[j + length] = redc32((u - v) % Q, z)
            start += 2 * length
            m += 1
        length <<= 1
    return [redc32(x, NINV) for x in a]


def pointwise_mont(a, b):
    """Coefficient-wise Montgomery product of two forward NTT outputs
    (both Mont-scaled): redc32(a_i, b_i) = R * (E_a E_b) at index i, which
    ntt_inv turns back into the negacyclic product. No basemul zetas are
    needed in this (radix-2, bit-reversed storage) convention."""
    return [redc32(x, y) for x, y in zip(a, b)]


def schoolbook(a, b):
    tmp = [0] * (2 * N)
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            tmp[i + j] = (tmp[i + j] + ai * bj) % Q
    res = tmp[:N]
    for i in range(N, 2 * N):
        res[i - N] = (res[i - N] - tmp[i]) % Q
    return res


def main():
    check("QINV32 * q == 1 (mod 2^32)", (QINV32 * Q) % R == 1)
    check("RINV * 2^32 == 1 (mod q)", (R * RINV) % Q == 1)
    check("R2 == 2^64 mod q (Montgomery conversion constant)",
          R2 == pow(R, 2, Q))

    psi = find_psi()
    check("psi^512 == 1", pow(psi, 512, Q) == 1)
    check("psi^256 == -1 (order exactly 512)",
          pow(psi, 256, Q) == Q - 1 and pow(psi, 128, Q) != 1)

    zetas = [0] * 256
    izetas = [0] * 256
    for k in range(1, 256):
        zetas[k] = pow(psi, brv8(k), Q) * R % Q
        izetas[k] = pow(psi, (-brv8(k)) % 512, Q) * R % Q
    check("zetas/izetas in [0,q)", all(0 < v < Q for v in zetas[1:] + izetas[1:]))

    random.seed(20261018)
    cases = [(a, b) for b in (0, 1, 2, 3, 4, 5, 63, 64, 127, 128, 255, 256,
                              511, 1024, 1664, 1665, 3000, 3328)
             for a in range(0, Q, 997)]
    cases += [(random.randrange(Q), random.randrange(Q)) for _ in range(200000)]
    bad = [c for c in cases if redc32(c[0], c[1]) != (c[0] * c[1] * RINV) % Q]
    check("REDC32 == a*b*2^-32 mod q on %d pairs" % len(cases), not bad,
          ("first bad %r" % (bad[0],)) if bad else "")

    for trial in range(20):
        a = [random.randrange(Q) for _ in range(N)]
        b = [random.randrange(Q) for _ in range(N)]
        got = ntt_inv(pointwise_mont(ntt_fwd(a, zetas), ntt_fwd(b, zetas)),
                      izetas)
        want = schoolbook(a, b)
        if got != want:
            check("NTT mult == schoolbook negacyclic (trial %d)" % trial, False,
                  "first diff at %d" % next(i for i in range(N) if got[i] != want[i]))
            break
        rt = ntt_inv(ntt_fwd(a, zetas), izetas)
        if rt != a:
            check("NTT/INTT roundtrip (trial %d)" % trial, False)
            break
    else:
        check("NTT mult == schoolbook negacyclic + roundtrip (20 trials)", True)

    with open(DST, "w") as f:
        f.write("/* Generated by ref/ntt32_tables_gen.py -- do not hand-edit.\n"
                " * Signature v4 ring: q = 8380417, n = 256, R = 2^32,\n"
                " * QINV32 = q^-1 mod 2^32, R2 = 2^64 mod q (REDC conversion),\n"
                " * NINV = 256^-1 mod q. REDC32 (C): t = (u64)a*b;\n"
                " * m = (u32)t * RMDQ32_QINV; r = ((i64)t - (i64)m*q) >> 32;\n"
                " * if (r < 0) r += q;\n"
                " * ZETAS[k] = psi^brv8(k) * 2^32 mod q (forward), IZETAS[k] =\n"
                " * psi^-brv8(k) * 2^32 mod q (inverse); both k = 1..255.\n"
                " * Consumed by c/ntt32.c; self-checks run in the generator. */\n")
        f.write("#ifndef RMDQ_NTT32_TABLES_H\n#define RMDQ_NTT32_TABLES_H\n")
        for name, tab in (("RMDQ32_ZETAS", zetas), ("RMDQ32_IZETAS", izetas)):
            f.write("static const unsigned long %s[256] = {%s};\n"
                    % (name, ",".join(str(v) for v in tab)))
        f.write("#define RMDQ32_QINV %dUL\n" % QINV32)
        f.write("#define RMDQ32_R2 %dUL\n" % R2)
        f.write("#define RMDQ32_NINV %dUL\n" % NINV)
        f.write("#endif\n")
    print("wrote c/ntt32_tables.h (psi=%d)" % psi)
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
