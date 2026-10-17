"""K3 NTT network completeness check (exact integer arithmetic, no deps).

Argument (docs/results/formal-core.md, NTT section):
  1. Every butterfly step is WP-proven to output the canonical residue of a
     Z_q-linear combination of its inputs (docs/audit/wp_butterfly.c), hence
     each transform is linear over Z_q and determined by its values on the
     256 standard basis vectors.
  2. This script verifies, from the PRODUCTION binaries' matrices
     (c/ntt_probe, built from c/ntt.c / c/ntt_avx2.c):
       - the forward map equals the CRT isomorphism
         Z_q[X]/(X^256+1) -> prod_p Z_q[X]/(X^2 - ZP[p]) in the standard
         basis: output (2p) = constant, (2p+1) = linear coefficient of
         a(X) mod (X^2 - ZP[p]);
       - the inverse map equals NINV128 * the inverse CRT basis
         (coefficient 2t of component 2p: NINV128 * ZP[p]^(-t));
       - forward * inverse == inverse * forward == identity over Z_q;
       - the shipped tables satisfy closed forms FWT[k]=17^bitrev7(k),
         ZP[p]=17^(bitrev7(64+p//2)+128*(p&1)), ZINVW[k]=FWT[k]^-1,
         NINV128=128^-1;
       - prod_p (X^2 - ZP[p]) == X^256+1 exactly (so the CRT is the
         negacyclic ring);
       - scalar / CT / AVX2 matrices identical;
       - linearity trials fwd(x+y)=fwd(x)+fwd(y) mod q;
       - negacyclic multiply trials == schoolbook.

Usage: python3 ref/ntt_matrix_check.py [probe_binary]
"""
import os
import re
import subprocess
import sys

Q = 3329
N = 256
ROOT = 17
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE = os.path.join(ROOT_DIR, "c", "ntt_probe")
HEADER = os.path.join(ROOT_DIR, "c", "ntt_tables.h")

_fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (("  -- " + detail) if detail and not ok else ""))
    if not ok:
        _fails.append(name)


def rev(x, bits):
    r = 0
    for _ in range(bits):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


def parse_probe(text):
    tags, tag, rows = {}, None, []
    for line in text.splitlines():
        if line.startswith("TAG "):
            tags[tag] = rows
            tag, rows = line[4:], []
        elif line == "END":
            tags[tag] = rows
        elif line.strip():
            rows.append([int(x) for x in line.split()])
    tags.pop(None, None)
    return tags


def parse_tables():
    src = open(HEADER).read()
    def arr(name):
        m = re.search(name + r"\[128\] = \{([^}]*)\}", src)
        return [int(x) for x in m.group(1).split(",")]
    ninv = int(re.search(r"RMDQ_NINV128 = (\d+)", src).group(1))
    return arr("RMDQ_FWT"), arr("RMDQ_ZP"), arr("RMDQ_ZINVW"), ninv


def mat_mul_mod(A, B):
    BT = list(zip(*B))
    return [[sum(map(lambda p: p[0] * p[1], zip(row, col))) % Q for col in BT] for row in A]


def main():
    if not os.path.exists(PROBE):
        subprocess.run(["make", "-C", os.path.join(ROOT_DIR, "c"), "ntt_probe"], check=True)
    out = subprocess.run([PROBE], capture_output=True, text=True, check=True).stdout
    tags = parse_probe(out)
    FWT, ZP, ZINVW, NINV128 = parse_tables()

    # --- shipped tables against closed forms -------------------------------
    check("FWT[k] == 17^bitrev7(k), k=1..127 (FWT[0]=1 placeholder)",
          all(FWT[k] == pow(ROOT, rev(k, 7), Q) for k in range(1, 128)) and FWT[0] == 1)
    check("ZP[p] == 17^(bitrev7(64+p//2) + 128*(p%2))",
          all(ZP[p] == pow(ROOT, (rev(64 + p // 2, 7) + 128 * (p % 2)) % 256, Q) for p in range(128)))
    check("ZINVW[k] == FWT[k]^-1", all(ZINVW[k] == pow(FWT[k], -1, Q) for k in range(128)))
    check("NINV128 == 128^-1 mod q", NINV128 == pow(128, -1, Q))

    # --- canonical ranges: the NttTableBounds axiomatic in c/ntt.c ---------
    check("0 <= FWT[k] < q for all k (NttTableBounds)",
          0 <= FWT[0] < Q and all(0 <= FWT[k] < Q for k in range(128)))
    check("0 <= ZP[p] < q for all p (NttTableBounds)",
          all(0 <= ZP[p] < Q for p in range(128)))
    check("0 <= ZINVW[k] < q for all k (NttTableBounds)",
          all(0 <= ZINVW[k] < Q for k in range(128)))
    check("0 <= NINV128 < q (NttTableBounds)", 0 <= NINV128 < Q)

    # --- prod (X^2 - ZP[p]) == X^256 + 1 -----------------------------------
    poly = [1]
    for z in ZP:
        new = [0] * (len(poly) + 2)
        for i, c in enumerate(poly):
            new[i] = (new[i] - c * z) % Q
            new[i + 2] = (new[i + 2] + c) % Q
        poly = new
    check("prod_p (X^2 - ZP[p]) == X^256+1",
          len(poly) == 257 and poly[0] == 1 and poly[256] == 1 and all(v == 0 for v in poly[1:256]))

    # --- probe transfer matrices (M[i][j] = out_i for input e_j) -----------
    def transfer(tag):
        rows = tags[tag]
        return [[rows[j][i] for j in range(N)] for i in range(N)]

    Afwd, Ainv = transfer("FWD"), transfer("INV")

    m_crt = []
    for p in range(128):
        r0 = [0] * N
        r1 = [0] * N
        for k in range(128):
            v = pow(ZP[p], k, Q)
            r0[2 * k] = v
            r1[2 * k + 1] = v
        m_crt.append(r0)
        m_crt.append(r1)
    check("FWD matrix == CRT basis map", Afwd == m_crt)

    m_inv = []
    for i in range(N):
        k = i // 2
        row = [0] * N
        for p in range(128):
            row[2 * p + (i % 2)] = NINV128 * pow(ZP[p], -k, Q) % Q
        m_inv.append(row)
    check("INV matrix == NINV128 * inverse CRT basis", Ainv == m_inv)

    # --- mutual inverse over Z_q ------------------------------------------
    check("FWD * INV == I", mat_mul_mod(Afwd, Ainv) == [[1 if i == j else 0 for j in range(N)] for i in range(N)])
    check("INV * FWD == I", mat_mul_mod(Ainv, Afwd) == [[1 if i == j else 0 for j in range(N)] for i in range(N)])

    # --- implementation twins identical ------------------------------------
    for tag in ("FWD_CT", "FWD_AVX2"):
        if tag in tags:
            check("%s matrix == FWD" % tag, transfer(tag) == Afwd)
    for tag in ("INV_CT", "INV_AVX2"):
        if tag in tags:
            check("%s matrix == INV" % tag, transfer(tag) == Ainv)

    # --- linearity trials ---------------------------------------------------
    lin = tags.get("LIN", [])
    ok = len(lin) == 15
    for t in range(5):
        fx, fy, fs = lin[3 * t], lin[3 * t + 1], lin[3 * t + 2]
        ok = ok and all(fs[i] == (fx[i] + fy[i]) % Q for i in range(N))
    check("linearity trials: fwd(x+y) == fwd(x)+fwd(y) mod q", ok)

    # --- negacyclic multiply trials vs schoolbook ---------------------------
    mul = tags.get("MUL", [])
    ok = len(mul) == 9
    for t in range(3):
        a, b, c = mul[3 * t], mul[3 * t + 1], mul[3 * t + 2]
        acc = [0] * (2 * N)
        for i, ai in enumerate(a):
            for j, bj in enumerate(b):
                acc[i + j] = (acc[i + j] + ai * bj) % Q
        ref = [(acc[i] - acc[i + N]) % Q for i in range(N)]
        ok = ok and c == ref
    check("poly_mul_ntt trials == schoolbook negacyclic", ok)

    if _fails:
        print("\nntt_matrix_check: %d CHECK(S) FAILED" % len(_fails))
        return 1
    print("\nntt_matrix_check: ALL CHECKS PASSED (tables, ranges, CRT map, inverse, products, twins, linearity, mul)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
