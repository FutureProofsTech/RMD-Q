"""Pruned MITM with lattice-residual buckets for noisy TOY-32 (K14).

Improvement over hill-climb: enumerate left half (16 vars, wt<=3, ~5k
cands) materialized, enumerate right half streaming, check combined
residual <= 2 AND MQ==0. Bounded budget per instance, reports the
closest miss if no break.

K14 re-baseline: the original single-instance harness (first commit)
went stale when the K5 suite swap changed the deterministic toy
streams -- its seed-0 instance became degenerate (secret of weight 1,
noise inf-norm 1), so the enumeration reaches the true key at position
17 and "breaks" trivially. This version runs a fixed seed battery and
separates that artifact from real breaks:

  * true_enum_index = position of the true key in the enumeration
    (outer = right half, inner = left half). If true_enum_index <=
    budget the instance is winnable by construction whenever the true
    key satisfies the residual bound (noise inf-norm <= 2); a break at
    exactly that index is flagged `artifact`.
  * a break at index < true_enum_index would be a genuine forgery
    (nonzero MQ==0 collision that is not the true key) -- report it.
  * stalls report the best residual seen; the filter needs <= 2.

Deterministic. Used by the nightly campaign and quoted in
docs/results/cryptanalysis.md.
"""
import itertools
import sys
sys.path.insert(0, "ref")
from rmdq_toy import Params, keygen, mat_vec_mul, poly_sub, norm_inf_poly, flatten, unflatten, eval_mq

def gen_half(A, idxs, q, wt_max=3):
    out = []
    for wt in range(wt_max + 1):
        for sup in itertools.combinations(idxs, wt) if wt else [()]:
            for signs in itertools.product([1, q - 1], repeat=wt) if wt else [()]:
                v = [0] * 32
                for i, s in zip(sup, signs):
                    v[i] = s
                Av = mat_vec_mul(A, unflatten(v, 1, 32), q)[0]
                out.append((v, Av))
    return out

def run_instance(si, budget, p, verbose=True):
    """One deterministic instance. Returns (verdict, stats) where verdict
    is 'break', 'artifact' or 'stall'."""
    seeds = (("noisy-A-%08d" % si).encode(), ("noisy-P-%08d" % si).encode(),
             ("noisy-S-%08d" % si).encode())
    kg = keygen(p, seeds[0], seeds[1], seeds[2])
    A, b, P = kg["A"], kg["b"], kg["P"]
    true = flatten(kg["s"])
    left = gen_half(A, list(range(16)), 97)
    res_true = [(x - y) % 97 for x, y in
                zip(mat_vec_mul(A, [true], 97)[0], b[0])]
    noise_inf = norm_inf_poly(res_true, 97)
    s_wt = sum(1 for x in true if x)
    # true-key enumeration index (outer loop = right half); None when a
    # half's support exceeds wt_max=3 and the true key is out of space
    # (then only a genuine forgery can end the run early).
    tl = [0] * 32
    for i in range(16):
        tl[i] = true[i]
    tr = [0] * 32
    for i in range(16):
        tr[16 + i] = true[i + 16]
    i_true = next((k for k, (v, _) in enumerate(left) if v == tl), None)
    right = gen_half(A, list(range(16, 32)), 97)
    j_true = next((k for k, (v, _) in enumerate(right) if v == tr), None)
    true_idx = ((j_true * len(left) + i_true + 1)
                if (i_true is not None and j_true is not None) else None)
    best = (10**9, None)
    tried = 0
    verdict = "stall"
    for v2, Av2 in right:
        for v1, Av1 in left:
            tried += 1
            if tried > budget:
                verdict = "stall"
                if verbose:
                    print("seed=%02d |s|=%d noise_inf=%d true_idx=%s "
                          "STALL budget=%d best_residual=%d" %
                          (si, s_wt, noise_inf, true_idx, budget, best[0]))
                return verdict, {"tried": tried, "best": best[0],
                                 "true_idx": true_idx, "s_wt": s_wt,
                                 "noise_inf": noise_inf}
            s = [(a + c) % 97 for a, c in zip(Av1, Av2)]
            r = norm_inf_poly(poly_sub(s, b[0], 97), 97)
            if r < best[0]:
                cand = [(a + c) % 97 for a, c in zip(v1, v2)]
                mq = sum(1 for x in eval_mq(P, cand, 97) if x)
                best = (r, (sum(1 for x in cand if x), mq))
            if r <= 2:
                cand = [(a + c) % 97 for a, c in zip(v1, v2)]
                if all(x == 0 for x in eval_mq(P, cand, 97)):
                    match = (cand == true)
                    art = (match and true_idx is not None and
                           noise_inf <= 2 and tried == true_idx)
                    verdict = "artifact" if art else "break"
                    if verbose:
                        print("seed=%02d |s|=%d noise_inf=%d true_idx=%s "
                              "%s after %d: match=%s" %
                              (si, s_wt, noise_inf, true_idx,
                               verdict.upper(), tried, match))
                    return verdict, {"tried": tried, "best": best[0],
                                     "true_idx": true_idx, "s_wt": s_wt,
                                     "noise_inf": noise_inf}
    if verbose:
        print("seed=%02d |s|=%d noise_inf=%d true_idx=%s exhausted "
              "best_residual=%d" % (si, s_wt, noise_inf, true_idx, best[0]))
    return verdict, {"tried": tried, "best": best[0], "true_idx": true_idx,
                     "s_wt": s_wt, "noise_inf": noise_inf}

def main(budget=400000, seeds=16):
    p = Params(n=32, q=97, k=1, eta=1, w=6, eta_e=1, t=3, m=6)
    counts = {"break": 0, "artifact": 0, "stall": 0}
    bests = []
    for si in range(seeds):
        v, st = run_instance(si, budget, p)
        counts[v] += 1
        if v == "stall":
            bests.append(st["best"])
    bests.sort()
    med = bests[len(bests) // 2] if bests else None
    print("MITM-pruned campaign: seed battery 0..%d, budget %d each" %
          (seeds - 1, budget))
    print("  breaks=%d (forgeries=%d, degenerate-instance artifacts=%d) "
          "stalls=%d" % (counts["break"] + counts["artifact"],
                         counts["break"], counts["artifact"],
                         counts["stall"]))
    print("  stalled best-residual min/median: %s / %s (filter needs <= 2)" %
          (bests[0] if bests else "-", med if bests else "-"))
    return counts["break"] > 0

if __name__ == "__main__":
    ok = main()
    sys.exit(0 if ok else 2)
