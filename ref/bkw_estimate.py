"""BKW complexity at RMD-Q parameters, pinned to published analyses.

Constants pinned from:
- M. R. Albrecht, C. Cid, J.-C. Faugere, R. Fitzpatrick, L. Perret,
  "On the complexity of the BKW algorithm on LWE", Des. Codes Cryptogr.
  (2015), eprint 2012/636, Theorem 1 + Corollary 2:
      a = ceil(log2(1/(2 alpha)^2)),  b = n_lwe / a
      cost ~= ((q^b - 1)/2) * (a(a-1)/2) * (n+1)
              + (q^b/2) * (ceil(n/d) + 1) * d * a + poly(n)
      samples and storage ~= a * q^b / 2
  (d a small constant; dominant first term used; `d` enters only the
  lower-order term, set d=1 = most favorable to the attacker).
- M. R. Albrecht, J.-C. Faugere, R. Fitzpatrick, L. Perret, "Lazy modulus
  switching for the BKW algorithm on LWE", PKC 2014, eprint 2014/019:
      p_naive ~= min(q, (sig_s/sig_e) * sqrt(n/12) * q)
  (their lazy variant shaves up to sqrt(log2 n) more under assumptions we
  do not credit to the attacker; we report p_naive only).

Model notes (conservative, attacker-favorable):
- Plain-LWE snapshot of the module instance with n_lwe = k*n = N.
- Unlimited samples assumed per the theorem; the public key supplies only
  N direct samples and module-multiplication amplification inflates noise,
  so this table over-states the attacker's position.
- Noise: e uniform {-2..2}, sigma_e = sqrt(2); alpha = sigma_e/q.

K7 evidence: closes the "BKW unmodeled" gap in spec/07 N3c.
"""
import math

Q = 3329
SIG_E = math.sqrt(2.0)


def acffp_cost(N, q=Q, sig_e=SIG_E):
    alpha = sig_e / q
    a = math.ceil(math.log2(1.0 / (2.0 * alpha) ** 2))
    b = N // a
    if b < 1:
        return None
    qb = q ** b
    cost = ((qb - 1) / 2.0) * (a * (a - 1) / 2.0) * (N + 1)
    cost += (qb / 2.0) * (N / 1.0 + 1.0) * 1.0 * a
    samples = a * qb / 2.0
    return a, b, cost, samples


def lazy_p(N, wt, eta, q=Q, sig_e=SIG_E):
    m2 = sum(v * v for v in range(-eta, eta + 1)) / (2 * eta + 1)
    sig_s = math.sqrt(wt / N * m2)
    return min(q, (sig_s / sig_e) * math.sqrt(N / 12.0) * q)


def run():
    print("BKW at RMD-Q parameters (ACFFP 2012/636 pinned; dominant term)")
    print("sensitivity: 'halved' = q^b/2 -> q^(b/2)/2 (far beyond published")
    print("coded-BKW gains at this modulus/noise; reported for margin only)")
    sets = [("RMD-Q-512 k=2", 512, 256), ("RMD-Q-768 k=3", 768, 480),
            ("RMD-Q-1024 k=4", 1024, 640)]
    for name, N, wt in sets:
        a, b, cost, samples = acffp_cost(N)
        p = lazy_p(N, wt, 2)
        lc, ls = math.log2(cost), math.log2(samples)
        lhalf = (a * (a - 1) / 2.0) * (N + 1)
        lhalf = math.log2((Q ** (b / 2.0) / 2.0) * lhalf)
        print(f"{name}: n_lwe={N} wt={wt}")
        print(f"  a={a} b={b}  cost=2^{lc:.1f}  samples/storage=2^{ls:.1f}")
        print(f"  eager modulus switch: p_naive={p:.0f} "
              f"(q={Q}; {'p >= q -> no gain' if p >= Q else 'p < q -> gain'})")
        print(f"  q^b-exponent halved (sensitivity): 2^{lhalf:.1f}")


if __name__ == "__main__":
    run()
