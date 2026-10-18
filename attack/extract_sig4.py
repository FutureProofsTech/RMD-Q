"""[P0.2] RMD-Q-SIG v4 secret-key recovery from signatures (record attack).

Two independent leak channels in shipped v4 (docs/audit/P0.2):
  (a) Both responses share one mask y, so
          z_mq - z_lat = (c_scalar - c) * s   in R_q
      holds exactly and is computable from ONE signature's wire (c is
      public). Dividing by the public (c_scalar - c) recovers the full
      secret s (a 256x256 linear solve per polynomial).
  (b) Even with independent masks, h = B(s, z_mq) with P(s) = 0:
      h is a public linear image of s given the public z_mq. Collecting
      signatures yields a growing linear system in s (rank saturates at
      the number of coordinates appearing in P, <= 2*t*m).

Exit 0 = key recovery demonstrated (this file gates the v4 RECORD as
broken). The v5 redesign removes the MQ leg entirely; it has no z_mq/h
fields for this attack to touch (tests/test_sig5.py asserts the schema).
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))

from rmdq_toy import poly_sub, poly_mul_negacyclic, flatten
import rmdq_sig4 as S4


def solve_cols(Acols, bvec, nn, q):
    M = [[Acols[j][i] for j in range(nn)] + [bvec[i]] for i in range(nn)]
    row = 0
    for col in range(nn):
        piv = None
        for r in range(row, nn):
            if M[r][col] % q:
                piv = r
                break
        if piv is None:
            continue
        M[row], M[piv] = M[piv], M[row]
        inv = pow(M[row][col], -1, q)
        M[row] = [(v * inv) % q for v in M[row]]
        for r in range(nn):
            if r != row and M[r][col] % q:
                fct = M[r][col]
                M[r] = [(a - fct * b) % q for a, b in zip(M[r], M[row])]
        row += 1
        if row == nn:
            break
    if row < nn:
        return None
    return [M[i][nn] for i in range(nn)]


def eye(j, nn):
    return [1 if i == j else 0 for i in range(nn)]


def main():
    p = S4.SETS4[512]
    q, n, k = p.q, p.n, p.k
    pk, sk = S4.sig4_keygen(p, b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    s = sk["s"]

    print("[a] shared-mask channel: z_mq - z_lat = (c_scalar - c)*s")
    t0 = time.time()
    for attempt in range(8):
        sig = S4.sig4_sign(sk, b"p02-extract-%d" % attempt, p)
        d = [poly_sub(a, b, q) for a, b in zip(sig["z_mq"], sig["z_lat"])]
        cs = sig["c_scalar"]
        cpoly = sig["c_poly"]
        f = [((cs if i == 0 else 0) - cpoly[i]) % q for i in range(n)]
        rhs = [poly_mul_negacyclic(f, si, q) for si in s]
        rel = (d == rhs)
        cols = [poly_mul_negacyclic(f, eye(j, n), q) for j in range(n)]
        rec = [solve_cols(cols, d[i], n, q) for i in range(k)]
        if rel and all(r is not None and r == s[i] for i, r in enumerate(rec)):
            print("   relation holds; full s recovered from signature #%d "
                  "(%.1fs)" % (attempt + 1, time.time() - t0))
            break
        print("   attempt %d: singular or mismatch, retrying" % (attempt + 1))
    else:
        print("   NO RECOVERY (unexpected)")
        return 1

    print("[b] h-linearity channel: h = B(s, z_mq)")
    P = pk["P"]

    def polar_rows(P, z_flat, q):
        rows = []
        for terms in P:
            row = [0] * len(z_flat)
            for coeff, vi, vj in terms:
                row[vi] = (row[vi] + coeff * z_flat[vj]) % q
                row[vj] = (row[vj] + coeff * z_flat[vi]) % q
            rows.append(row)
        return rows

    sig2 = S4.sig4_sign(sk, b"p02-extract-h", p)
    zf = flatten(sig2["z_mq"])
    sf = flatten(s)
    ok = True
    for j, terms in enumerate(P):
        acc = 0
        for coeff, vi, vj in terms:
            acc = (acc + coeff * (sf[vi] * zf[vj] + sf[vj] * zf[vi])) % q
        ok &= (acc == sig2["h"][j])
    print("   identity h == B(s, z_mq) exact on one signature:", ok)

    elim = []
    nrow = 0

    def add(row, rhs):
        nonlocal nrow
        row = row[:]
        rhs %= q
        for col, er, ev in elim:
            if row[col]:
                fct = row[col]
                row = [(a - fct * b) % q for a, b in zip(row, er)]
                rhs = (rhs - fct * ev) % q
        for c2 in range(len(row)):
            if row[c2] % q:
                inv = pow(row[c2], -1, q)
                row = [(v * inv) % q for v in row]
                elim.append((c2, row, rhs * inv % q))
                nrow += 1
                return

    t0 = time.time()
    marks = (40, 80, 120, 200)
    for it in range(max(marks)):
        sg = S4.sig4_sign(sk, b"p02-rank-%03d" % it, p)
        zf = flatten(sg["z_mq"])
        for row, hj in zip(polar_rows(P, zf, q), sg["h"]):
            add(row, hj)
        if (it + 1) in marks:
            print("   after %3d signatures: rank %3d of %d unknowns (%.1fs)"
                  % (it + 1, nrow, k * n, time.time() - t0))
    print("   rank saturates at the %d coordinates touched by P "
          "(linear leak of those secret positions)" % nrow)
    print("VERDICT: v4 key recovery CONFIRMED (channel a complete, "
          "channel b partial)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
