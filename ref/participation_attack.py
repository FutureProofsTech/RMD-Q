"""Participation-bias attack: rank variables by term-participation count.

Hypothesis under test: planted fix monomials sit on support(s), so support
variables MIGHT appear more often than background. Attacker ranks vars by
total appearances across all equations and guesses top-K as support.
Measures precision@K vs random baseline (wt/N). A significant excess =
exploitable planting signal (must fix); none = evidence for planting.
"""
import sys
from collections import Counter
sys.path.insert(0, "ref")
from rmdq_toy import Params, flatten
from rmdq_planted import plant_mq
import random


def participation_ranking(P, N):
    cnt = Counter()
    for terms in P:
        for _, vi, vj in terms:
            cnt[vi] += 1
            if vj != -1:
                cnt[vj] += 1
    return [v for v, _ in cnt.most_common()]


def trial(N, q, t, m, wt, seed):
    rnd = random.Random(seed)
    vals = [0, 1, q - 1, 2, q - 2]
    s = [rnd.choice(vals) if rnd.random() < wt / N else 0 for _ in range(N)]
    if sum(1 for x in s if x) < 2:
        s[0], s[1] = 1, 1
    P, _ = plant_mq(f"PB-{seed}".encode(), s, t, m, q)
    supp = {i for i, x in enumerate(s) if x}
    ranked = participation_ranking(P, N)
    K = len(supp)
    top = set(ranked[:K])
    return len(top & supp) / K if K else 0.0, len(supp) / N


def main():
    import statistics as S
    for name, N, q, t, m, wt, trials in [("toy", 16, 17, 2, 4, 4, 40),
                                         ("mid", 64, 3329, 4, 8, 16, 20),
                                         ("prod-shape", 512, 3329, 8, 12, 128, 12)]:
        ps = [trial(N, q, t, m, wt, 1000 + i)[0] for i in range(trials)]
        bl = trial(N, q, t, m, wt, 1000)[1]
        print(f"{name}: N={N} t={t} m={m} wt~{wt}: precision@{wt} "
              f"mean={S.mean(ps):.3f} (baseline {bl:.3f})", flush=True)


if __name__ == "__main__":
    main()
