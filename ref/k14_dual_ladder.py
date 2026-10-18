"""[K14] fpylll BKZ ladder at dim 128/160/192 (N=64/80/96), production q.

Extends the validated dim-128 dual-attack cross-check (ref/dual_full_check.py,
docs/results/security-estimates.md "L_meas/L_pred=1.05") into the ladder
requested by Track 3: recorded beta schedules and wall budgets, honest
timeout/stall entries.

Each (N, beta) point runs in a *separate process* under `timeout -s KILL`
so a stalled BKZ is killed cleanly and recorded as such (fpylll BKZ is C
code; in-process alarms are unreliable). Worker mode prints one JSON line;
the driver appends it to docs/audit/evidence/k14-dual-ladder.jsonl.

Per point we report: LLL+BKZ wall time, L_meas (shortest dual vector found),
L_pred = delta(beta)^(2N) * q^(N/d) (GSA), ratio L_meas/L_pred, Gaussian
advantage eps (estimator formula), and the exact |Phi_s|*|Phi_e| advantage
under the real sparse/uniform distributions.

Note: a timed-out point means "not reached within budget", not "attack
failed"; larger budgets are the nightly workflow's job.

Run: python3 ref/k14_dual_ladder.py --ns 64,80,96 --betas 40,50,60 \
        --budget 600 --loops 8
"""
import argparse
import json
import math
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, "ref")
from dual_full_check import (build_dual, best_dual_vector, phi_s_exact,  # noqa: E402
                             phi_e_exact)
from estimate_security import delta_beta  # noqa: E402

Q = 3329
EVIDENCE = "docs/audit/evidence/k14-dual-ladder.jsonl"


def run_point_process(N, beta, budget, loops, seed):
    cmd = ["timeout", "-s", "KILL", f"{budget}s",
           sys.executable, "-u", __file__,
           "--worker", str(N), str(beta), str(loops), str(seed)]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    wall = time.time() - t0
    rec = {"n": N, "d": 2 * N, "beta": beta, "loops": loops,
           "budget": budget, "wall": round(wall, 1)}
    last = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    if r.returncode == 137 or (not last and r.returncode != 0):
        rec["status"] = "killed"
    elif not last:
        rec["status"] = "error"
        rec["err"] = (r.stderr or r.stdout).strip().splitlines()[-1][:160]
    else:
        rec.update(json.loads(last[-1]))
        rec["status"] = "done"
    os.makedirs(os.path.dirname(EVIDENCE), exist_ok=True)
    with open(EVIDENCE, "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(json.dumps(rec), flush=True)
    return rec


def worker(N, beta, loops, seed):
    import dual_full_check as dfc
    dfc.MAX_LOOPS = loops
    rnd = random.Random(seed)
    m = N
    A = [[rnd.randrange(Q) for _ in range(N)] for _ in range(m)]
    d = 2 * N
    B = build_dual(A, N, m)
    t0 = time.time()
    Lm, v, w = best_dual_vector(B, d, N, beta)
    dt = time.time() - t0
    Lp = (delta_beta(beta) ** d) * (Q ** (N / d))
    norm2 = sum(x * x for x in v) + sum(x * x for x in w)
    eps = math.exp(-math.pi * norm2 * 2 * math.pi / Q ** 2)
    W = N // 2
    exact = phi_s_exact(v, N, W) * phi_e_exact(w, N)
    out = {"lll_bkz_time": round(dt, 1),
           "L_meas": int(round(Lm)), "L_pred": int(round(Lp)),
           "ratio": round(Lm / Lp, 3),
           "eps_gauss_log2": round(math.log2(max(eps, 1e-300)), 1),
           "exact_log2": round(math.log2(max(exact, 1e-300)), 1),
           "phi_s": round(phi_s_exact(v, N, W), 4),
           "phi_e": round(phi_e_exact(w, N), 4)}
    print(json.dumps(out), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ns", default="64,80,96")
    ap.add_argument("--betas", default="40,50,60")
    ap.add_argument("--budget", type=int, default=600)
    ap.add_argument("--loops", type=int, default=8)
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    ap.add_argument("--worker", nargs=4, help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.worker:
        worker(int(a.worker[0]), int(a.worker[1]),
               int(a.worker[2]), int(a.worker[3]))
        return
    for N in [int(x) for x in a.ns.split(",")]:
        for beta in [int(x) for x in a.betas.split(",")]:
            run_point_process(N, beta, a.budget, a.loops, a.seed)


if __name__ == "__main__":
    main()
