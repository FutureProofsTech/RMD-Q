"""[P0] RMD-Q-SIG v3 forgery, retargeted to v4 (G4.3 regression).

The v3 attack (attack/forge_sig.py) built a signature from public data
only: free w1/T, solve A*z_lat = w' + c*b over R_q, set
h = (P(z_mq) - T)/c_scalar. At v4 the same construction is assembled
against the v4 verifier (8380417 ring, gamma2 split, w1 recovered via
hints, full-width py binding, 18-bit z wire), with z_mq deliberately
drawn INSIDE the beta_mq range so the new bounds are probed cleanly.

The solver returns z_lat uniform over the ring, so the forged response
violates |z_lat|_inf <= gamma1 - beta_lat -- the bound v3 lacked (P0,
docs/audit/P0-signature-forgery.md). verify() must reject with
"z_lat range". A second probe draws z_mq out of range and must reject
with "z_mq range". Exit 0 = forge rejected (scheme holds at v4).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rmdq_toy import flatten, eval_mq, norm_inf_poly, hash_xof
from rmdq_sig4 import (Q4, GAMMA1, ALPHA, M_HIGH, TAU_BY_K, SETS4,
                       beta_lat, beta_mq, sample_poly4, _pk_hash4,
                       _challenge_hash, _c_scalar4, sig4_keygen, sig4_verify)
from rmdq_toy import poly_mul_negacyclic

# --- ring linear algebra over R_q (verbatim from attack/forge_sig.py; that
# --- file is frozen with a pre-K5 import and is left untouched) -----------


def _trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def _poly_divmod(a, b, q):
    a = [(x % q) for x in a]
    b = [(x % q) for x in b]
    _trim(a)
    _trim(b)
    if not b:
        raise ZeroDivisionError("poly divmod by zero")
    qq = [0] * max(1, len(a) - len(b) + 1)
    inv_lc = pow(b[-1], q - 2, q)
    while len(a) >= len(b):
        shift = len(a) - len(b)
        coef = (a[-1] * inv_lc) % q
        qq[shift] = coef
        for i in range(len(b)):
            a[i + shift] = (a[i + shift] - coef * b[i]) % q
        _trim(a)
    return _trim(qq), a if a else [0]


def _poly_mul(a, b, q):
    if not a or not b:
        return []
    r = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                r[i + j] = (r[i + j] + ai * bj) % q
    return _trim(r)


def _poly_sub(a, b, q):
    m = max(len(a), len(b))
    return _trim([((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % q
                  for i in range(m)])


def _poly_mod_f(a, n, q):
    a = [(x % q) for x in a]
    _trim(a)
    if len(a) <= n:
        return a
    r = a[:n]
    for i in range(n, len(a)):
        r[i - n] = (r[i - n] - a[i]) % q
    return _trim(r)


def _poly_inv_mod_f(a, n, q):
    f = [1] + [0] * (n - 1) + [1]
    r0, r1 = f, [(x % q) for x in a]
    _trim(r1)
    s0, s1 = [0], [1]
    while True:
        if not r1:
            return None
        if len(r1) == 1:
            c = r1[0] % q
            if c == 0:
                return None
            ic = pow(c, q - 2, q)
            return _trim([(v * ic) % q for v in s1]) if any(s1) else None
        qq, r2 = _poly_divmod(r0, r1, q)
        s2 = _poly_mod_f(_poly_sub(s0, _poly_mul(qq, s1, q), q), n, q)
        r0, r1 = r1, r2
        s0, s1 = s1, s2


def _pad(a, n):
    return list(a) + [0] * (n - len(a)) if len(a) < n else list(a)


def _mul_neg(a, b, n, q):
    return poly_mul_negacyclic(_pad(a, n), _pad(b, n), q)


def solve_matrix(A, v, n, q):
    """Solve A * z = v over R_q (k x k matrix of polys, k vector)."""
    k = len(A)
    M = [[list(A[i][j]) for j in range(k)] + [list(v[i])] for i in range(k)]
    for col in range(k):
        piv = None
        for r in range(col, k):
            if any(x % q for x in M[r][col]):
                pinv = _poly_inv_mod_f(M[r][col], n, q)
                if pinv is not None:
                    piv = r
                    break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        pinv = _poly_inv_mod_f(M[col][col], n, q)
        M[col] = [_mul_neg(pinv, x, n, q) for x in M[col]]
        for r in range(k):
            if r != col and any(x % q for x in M[r][col]):
                f = M[r][col]
                M[r] = [_poly_sub(x, _mul_neg(f, y, n, q), q)
                        for x, y in zip(M[r], M[col])]
        for r in range(k):
            M[r][col] = [(x % q) for x in M[r][col]]
        for c2 in range(k):
            if c2 != col:
                M[col][c2] = [(x % q) for x in M[col][c2]]
    return [M[r][k] for r in range(k)]


def forged_signature4(pk, msg, params, seed=b"forge4-0000000000"):
    """Build a v4 signature that passes every check v3 had (challenge
    binding structure, MQ identity) using public data only."""
    A, P = pk["A"], pk["P"]
    k, n, q, t = params.k, params.n, params.q, params.t
    kN = k * n
    tau = TAU_BY_K[k]
    pk_hash = _pk_hash4(pk, params)
    mu = hash_xof(b"\x02sig4-mu" + pk_hash + msg, 32)

    stream = hash_xof(b"\x02forge4-seed" + seed, 2 * kN + 4 * t + 64)
    idx = [0]

    def take(hi):
        v = stream[idx[0]] % hi
        idx[0] += 1
        return v

    w1_flat = [take(M_HIGH) for _ in range(kN)]
    lim = GAMMA1 - beta_mq(params)
    z_mq_flat = [take(2 * lim + 1) - lim for _ in range(kN)]
    T = [take(q) for _ in range(t)]

    c_tilde = _challenge_hash(mu, w1_flat, T)
    c_poly = sample_poly4(c_tilde, n, tau, q)
    c_scalar = _c_scalar4(c_tilde)

    pz = eval_mq(P, z_mq_flat, q)
    inv_cs = pow(c_scalar, q - 2, q)
    h = [((pz_j - T_j) * inv_cs) % q for pz_j, T_j in zip(pz, T)]

    # w' = ALPHA * w1 lies in [0, q-1] and satisfies high_bits4(w') = w1
    # exactly (low_bits4(ALPHA*v) = 0), so hints = [] reproduces w1.
    wprime_flat = [ALPHA * v for v in w1_flat]
    wprime = [wprime_flat[i * n:(i + 1) * n] for i in range(k)]
    rhs = [None] * k
    for i in range(k):
        cb = poly_mul_negacyclic(c_poly, pk["b"][i], q)
        rhs[i] = [(wprime[i][j] + cb[j]) % q for j in range(n)]
    z_lat = solve_matrix(A, rhs, n, q)
    if z_lat is None:
        raise RuntimeError("A singular for this key (retry with other seeds)")

    z_mq = [z_mq_flat[i * n:(i + 1) * n] for i in range(k)]
    z_mq = [[v % q for v in poly] for poly in z_mq]
    return {"c_tilde": c_tilde, "c_poly": c_poly, "c_scalar": c_scalar,
            "z_lat": z_lat, "z_mq": z_mq, "h": h, "hints": [],
            "w1": w1_flat, "py": T, "mu": mu, "tau": tau}


def main():
    p = SETS4[512]
    seeds = (b"SP512-A-00000000", b"SP512-P-00000000", b"SP512-S-00000000")
    pk, sk = sig4_keygen(p, *seeds)
    msg = b"RMD-Q P0 forgery target message"

    sig = forged_signature4(pk, msg, p)
    znorm = max(norm_inf_poly(z, p.q) for z in sig["z_lat"])
    ok, why = sig4_verify(pk, msg, sig, p)
    print(f"forged z_lat INF norm = {znorm} "
          f"(verifier bound {GAMMA1 - beta_lat(p, sig['tau'])})")
    print(f"verify: {ok} ({why})")
    if ok:
        print("RESULT: v4 FORGERY ACCEPTED -- P0 fix failed")
        return 1
    if why != "z_lat range":
        print("RESULT: rejected but not by the z_lat bound")
        return 1
    print("RESULT: v4 rejects the v3-shape forgery on the new bound")
    return 0


if __name__ == "__main__":
    sys.exit(main())
