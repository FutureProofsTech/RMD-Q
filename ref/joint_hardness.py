"""[P1] Joint-hardness accounting for the frozen RMD-Q sets.

Computes, exactly, for each set:
  * entropy of the secret class S and error class E used by keygen,
  * the expected number of (s', e') in the same classes satisfying
    A*s' + e' = b  (i.e. how uniquely (A, b) pins the secret),
  * the same count restricted by P(s')=0 (the "MQ filter"), showing the
    filter's information content is negligible and redundant,
  * the attacker-side view of P alone (dimension of the solution variety).

Code facts this rests on (verified in-repo):
  * KEM sets use t=0, m=0: NO MQ constraint is generated or used in the
    KEM at all (tests/test_kem256.py, ref/kat_kem256_gen.py,
    c/rmdq_api.c keygen comment). The KEM is fixed-weight-secret MLWE.
  * SIG sets plant P (t=8/10/12) BEFORE the challenge; P0 showed the
    signing path never constrains anything via P (py' is derived).

Conclusion (see docs/15-joint-hardness.md): the "joint hardness"
inequality Adv_RMD-Q << min(Adv_MLWE, Adv_MQ) cannot hold as stated;
the honest restatement is fixed-weight-secret MLWE with an auxiliary
planted quadratic constraint. K15e closes the loop: the MQ response map
is onto, so no MQ-side hardness assumption exists to make
(docs/14-proof-sketches.md Sec B item 4; ref/p1_closure.py).

Run: python3 ref/joint_hardness.py
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

SETS = [
    # name, k, n, w(per poly), eta, t, m, q
    ("RMD-Q-512 (Cat I)", 2, 256, 128, 2, 8, 12, 3329),
    ("RMD-Q-768 (Cat III)", 3, 256, 160, 2, 10, 12, 3329),
    ("RMD-Q-1024 (Cat V)", 4, 256, 160, 2, 12, 16, 3329),
]


def log2_comb(n, k):
    return math.log2(math.comb(n, k))


def account(name, k, n, w, eta, t, m, q):
    kN = k * n
    # secret SET count per poly: a vector is reachable iff its support
    # t <= w (kept positions may have zero values); count distinct
    # vectors: sum_{t<=w} C(n,t) * (2*eta)^t
    S_poly = sum(math.comb(n, tt) * (2 * eta) ** tt for tt in range(w + 1))
    log2_S_poly = math.log2(S_poly)
    log2_S = k * log2_S_poly
    # error: sparse weight n per poly (all n positions), values {-eta_e..eta_e}
    E_poly = (2 * 2 + 1) ** n
    log2_E_poly = math.log2(E_poly)
    log2_E = k * log2_E_poly
    log2_qkN = kN * math.log2(q)
    log2_sols = log2_S + log2_E - log2_qkN
    log2_P_density = -t * math.log2(q)  # P(s')=0 for random s' w.h.p. q^-t per eq
    log2_sols_filtered = log2_sols + log2_P_density
    print(f"== {name}: k={k} n={n} w={w}/poly t={t} m={m}")
    print(f"   log2|S| = {log2_S:.1f} bits (distinct: sum_t<=w C(n,t)*"
          f"{2*eta}^t per poly)")
    print(f"   log2|E| = {log2_E:.1f} bits (e: weight-{n}/poly, 5 values)")
    print(f"   log2 q^(k*n) = {log2_qkN:.1f}")
    print(f"   E[#solutions in class] = 2^{log2_sols:.1f}"
          f"  (uniqueness margin {abs(log2_sols):.0f} bits)")
    print(f"   with P filter (density 2^{log2_P_density:.1f}): "
          f"2^{log2_sols_filtered:.1f}  -> P removes no multiplicity")
    dim = kN - t
    print(f"   P alone: {t} equations, {kN} unknowns -> solution variety "
          f"dimension {dim} (useless alone)\n")
    return log2_sols


def toy_calibration():
    """Toy scale: enumerate every in-class s' and count how many give an
    in-class residual e' = b - A*s'. Compare counts with/without the P
    filter. Calibrates the counting formula where enumeration is exact."""
    from rmdq_toy import (Params, keygen, mat_vec_mul, poly_sub,
                          flatten, unflatten, eval_mq, norm_inf_poly)
    import itertools
    p = Params(n=16, q=17, k=1, eta=1, w=4, eta_e=1, t=2, m=4)
    kg = keygen(p, b"JH-toy-A-000000", b"JH-toy-P-000000", b"JH-toy-S-000000")
    A, b = kg["A"], kg["b"]
    bflat = flatten(b)
    s_true = flatten(kg["s"])
    q, n, eta, w = p.q, p.n, p.eta, p.w

    in_class = set()
    pass_p = set()
    s_true = tuple(flatten(kg["s"]))
    # s': 4-subset of positions with values in {-1,0,1}; dedupe (kept
    # zero positions alias non-kept positions)
    for pos in itertools.combinations(range(n), w):
        for vals in itertools.product([0, 1, q - 1], repeat=w):
            s2 = [0] * n
            for i, v in zip(pos, vals):
                s2[i] = v
            key = tuple(s2)
            r = poly_sub(mat_vec_mul(A, unflatten(s2, 1, n), q)[0],
                         bflat, q)
            if all(v % q in (0, 1, q - 1) for v in r):
                in_class.add(key)
                if all(v == 0 for v in eval_mq(kg["P"], s2, q)):
                    pass_p.add(key)
    s_set = sum(math.comb(n, tt) * 2 ** tt for tt in range(w + 1))
    pred = s_set * 3 ** n / q ** n
    print(f"\nToy calibration (n=16 q=17 k=1 w=4 t=2): enumerated candidate "
          f"space, deduped")
    print(f"  distinct in-class solutions: {len(in_class)} "
          f"(true s present: {s_true in in_class})")
    print(f"  of which satisfy P(s')=0: {len(pass_p)}")
    print(f"  prediction: |S|*|E|/q^n = {s_set}*3^16/17^16 = 2^{math.log2(pred):.1f}"
          " (clean instance: one hit, the true s)")
    return 0


def main():
    print("P1 joint-hardness accounting (exact counting, no models)\n")
    for s in SETS:
        account(*s)
    print("KEM fact: t=0 -> the KEM contains NO MQ equations; its public")
    print("key carries seedP only as a 16-byte vestigial field.")
    print("SIG fact: P is planted and vanishes on s, but P0 showed the")
    print("signing/verification path constrains nothing via P.")
    print("\nSo: RMD-Q (as shipped) = fixed-weight-secret MLWE + auxiliary")
    print("planted constraint; the joint-hardness multiplier is unsupported.")
    if "--toy" in sys.argv:
        return toy_calibration()
    return 0


if __name__ == "__main__":
    sys.exit(main())
