"""K14: planted-MQ distinguishability at n=32 and n=64.

Extends the n=16 toy result ("no planted non-genericity measurable",
docs/results/cryptanalysis.md finding 3) into regimes with meaningful
lattice hardness, using the same dreg protocol (ref/dreg_study.py):

  * planted-RMD-Q instances: ref/rmdq_planted.keygen_planted, and
  * uniform-random MQ twins: ref/rmdq_toy.expand_mq (identical shape,
    no planted solution),
  solved with msolve -v2 under a time budget AND a hard address-space
  cap (ulimit -v) so a blowup cannot OOM the host (the n=32 bounds=True
  OOM was kernel-logged in the earlier campaign; bounded attempts are
  recorded honestly as such).

Signals compared per class: wall time, max F4 round degree, max matrix
dimension, plus a cheap exact invariant: rank of the degree-3 XL
Macaulay matrix over GF(q) (pure Python; full row rank expected in both
classes -- reported as a null calibration, not as a distinguisher).

Also prints Bardet semi-regular d_reg predictions for context.

Run: python3 ref/k14_planted_dist.py [--budget 300] [--mem-mb 12000]
                                    [--trials 2] [--ns 32,64]
Writes JSONL evidence to docs/audit/evidence/k14-planted-dist.jsonl
(append). Budgets are per msolve invocation.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, "ref")
from dreg_study import to_msolve, bardet_dreg  # noqa: E402
from rmdq_toy import Params, expand_mq  # noqa: E402
from rmdq_planted import keygen_planted  # noqa: E402

MSOLVE = "/usr/sbin/msolve" if os.path.exists("/usr/sbin/msolve") else "msolve"
EVIDENCE = "docs/audit/evidence/k14-planted-dist.jsonl"


def run_msolve_bounded(src, budget, mem_mb, tag):
    """msolve -v2 under time budget + ulimit -v (hard RSS safety)."""
    path = f"/tmp/k14_{tag}.ms"
    out = f"/tmp/k14_{tag}.out"
    open(path, "w").write(src)
    cmd = (f"ulimit -v {mem_mb * 1024}; exec {MSOLVE} -g 2 -v 2 "
           f"-f {path} -o {out}")
    t0 = time.time()
    try:
        r = subprocess.run(["bash", "-c", cmd], capture_output=True,
                           text=True, timeout=budget)
        dt = time.time() - t0
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "time": budget}
    degs, mats = [2], [(0, 0)]
    for line in (r.stdout + r.stderr).splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*x\s*(\d+)", line)
        if m:
            degs.append(int(m.group(1)))
            mats.append((int(m.group(4)), int(m.group(5))))
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip().splitlines()
        return {"status": "error", "time": dt, "rc": r.returncode,
                "err": err[-1][:200] if err else "?"}
    return {"status": "done", "time": dt, "rc": r.returncode,
            "maxdeg": max(degs), "maxmat": max(a * b for a, b in mats)}


def xl_rank3(P, N, q):
    """Rank of the degree-3 XL Macaulay matrix over GF(q) (sparse rows).

    Columns: monomials of total degree <= 3 in N variables (indexed).
    Rows: each input equation multiplied by every monomial of degree <= 1.
    Expected full row rank for random and planted alike at these shapes;
    a rank drop in planted instances would be an algebraic distinguisher.
    """
    cols = ((N * (N + 1) * (N + 2)) // 6 + (N * (N + 1)) // 2 + N + 1)
    rows = []
    mults = [None] + [(i,) for i in range(N)]
    for terms in P:
        for mu in mults:
            row = {}
            for c, vi, vj in terms:
                if mu is None:
                    m = (vi, vj) if vj != -1 else (vi,)
                elif vj == -1:
                    m = (vi, mu[0])
                else:
                    m = (vi, vj, mu[0])
                cs = sorted(m)
                d = len(cs)
                idx = 0
                if d == 3:
                    a, b, e = cs
                    idx = (a * (a + 1) * (a + 2)) // 6 + (b * (b + 1)) // 2 + e
                elif d == 2:
                    a, b = cs
                    idx = (N * (N + 1) * (N + 2)) // 6 + (a * (a + 1)) // 2 + b
                elif d == 1:
                    idx = (N * (N + 1) * (N + 2)) // 6 + (N * (N + 1)) // 2 + cs[0]
                else:
                    idx = cols - 1
                row[idx] = (row.get(idx, 0) + c) % q
            rows.append({k: v for k, v in row.items() if v})
    pivots = {}
    rank = 0
    for row in rows:
        row = dict(row)
        while row:
            pivot = min(row)
            if pivot not in pivots:
                inv = pow(row[pivot], -1, q)
                row = {k: (v * inv) % q for k, v in row.items()}
                pivots[pivot] = row
                rank += 1
                break
            pr = pivots[pivot]
            f = row[pivot]
            for k, v in pr.items():
                nv = (row.get(k, 0) - f * v) % q
                if nv:
                    row[k] = nv
                elif k in row:
                    del row[k]
    return rank, len(rows)


def make_instance(n, q, t, m, tag, planted):
    p = Params(n=n, q=q, k=1, eta=1, w=6, eta_e=1, t=t, m=m)
    if planted:
        kg = keygen_planted(p, f"{tag}A".encode().ljust(16, b"0")[:16],
                            f"{tag}P".encode().ljust(16, b"0")[:16],
                            f"{tag}S".encode().ljust(16, b"0")[:16])
        return kg["P"]
    return expand_mq(f"{tag}R".encode(), t, n, m, q)


def run_point(n, q, t, m, tag, planted, bounds, budget, mem_mb):
    P = make_instance(n, q, t, m, tag, planted)
    rec = {"n": n, "q": q, "t": t, "m": m, "tag": tag,
           "class": "planted" if planted else "random", "bounds": bounds}
    rank, rows = xl_rank3(P, n, q)
    rec["xl_rank3"] = rank
    rec["xl_rows3"] = rows
    r = run_msolve_bounded(to_msolve(P, n, q, bounds=bounds),
                           budget, mem_mb, f"{tag}_{'P' if planted else 'R'}")
    rec.update(r)
    print(json.dumps(rec), flush=True)
    os.makedirs(os.path.dirname(EVIDENCE), exist_ok=True)
    with open(EVIDENCE, "a") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=int, default=300)
    ap.add_argument("--mem-mb", type=int, default=12000)
    ap.add_argument("--trials", type=int, default=2)
    ap.add_argument("--ns", default="32,64")
    ap.add_argument("--with-bounds", action="store_true",
                    help="also attempt the cubic-bounds system (bounded, "
                         "memory-capped; documented blowup region)")
    a = ap.parse_args()

    shape = {32: (97, 3, 6), 64: (193, 4, 8)}
    print("Bardet d_reg (MQ + cubic bounds, semi-regular model):")
    for n in [int(x) for x in a.ns.split(",")]:
        t = shape[n][1]
        print(f"  n={n} t={t}: d_reg={bardet_dreg(n, [(2, t), (3, n)])}")

    for n in [int(x) for x in a.ns.split(",")]:
        q, t, m = shape[n]
        for trial in range(a.trials):
            for planted in (True, False):
                tag = f"K14n{n}{'P' if planted else 'R'}{trial}"
                run_point(n, q, t, m, tag, planted, False,
                          a.budget, a.mem_mb)
        if a.with_bounds:
            for planted in (True, False):
                tag = f"K14n{n}b{'P' if planted else 'R'}"
                run_point(n, q, t, m, tag, planted, True,
                          a.budget, a.mem_mb)


if __name__ == "__main__":
    main()
