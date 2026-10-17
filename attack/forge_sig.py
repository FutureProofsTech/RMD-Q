"""[P0] RMD-Q-SIG v3 forgery: verification has no norm bound on (z_lat,
z_mq, h), so a signature can be built with public data only.

Construction (matches sig_verify_prod / rmdq_sig_verify checks exactly):
  1. choose w1 in {0,1,2,3}^(k*n) and py-target T in Z_q^t freely
  2. derive the challenge c = H(mu, w1, T) exactly as the verifier will
  3. set z_mq freely; define h := (P(z_mq) - T) / c_scalar  (mod q)
     -> the verifier's MQ leg yields py' = P(z_mq) - c_scalar*h = T
  4. set w' = 1024 * w1 (hints empty: high(w') = w1 exactly) and solve
     A * z_lat = w' + c*b  over R_q (A invertible w.h.p.)
  5. run the public verify() on the result

If verify() accepts (it does, on current code), the signature scheme is
existentially forgeable without any secret key. Exit code 0 = forgery
accepted (break reproduced), 1 = forgery rejected (scheme holds).

Usage:
  python3 attack/forge_sig.py            # production k=2 (default)
  python3 attack/forge_sig.py --toy      # toy params (fast regression)
  python3 attack/forge_sig.py --k 3      # production k=3
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "ref"))

from rmdq_toy import (Params, flatten, unflatten, mat_vec_mul,
                      poly_mul_negacyclic, shake256, eval_mq,
                      norm_inf_poly)
from rmdq_sig import _pk_hash, _serialize_poly
from rmdq_sig_prod import sig_verify_prod, TAU_BY_K
from rmdq_sig_v1 import sample_poly_challenge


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


def poly_inv_mod_f(a, n, q):
    """Inverse of a modulo x^n + 1 over Z_q, via extended Euclid; None if
    a is not a unit."""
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
                pinv = poly_inv_mod_f(M[r][col], n, q)
                if pinv is not None:
                    piv = r
                    break
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        pinv = poly_inv_mod_f(M[col][col], n, q)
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


def forged_signature(pk, msg, params, tau=None, seed=b"forge"):
    """Build a signature that passes sig_verify_prod without any secret."""
    A, P = pk["A"], pk["P"]
    k, n, q, t = params.k, params.n, params.q, params.t
    kN = k * n
    tau = TAU_BY_K.get(k, 39) if tau is None else tau
    pk_hash = _pk_hash(pk, params)
    mu = shake256(b"\x02sig-mu" + pk_hash + msg, 32)

    stream = shake256(b"\x02forge-seed" + seed, 2 * kN + 4 * t)
    idx = 0

    def take(hi):
        nonlocal idx
        v = stream[idx] % hi
        idx += 1
        return v

    allowed = [w for w in range(4) if 1024 * w < q and (1024 * w) >> 10 == w]
    if not allowed:
        raise RuntimeError(f"q={q} too small for D=10 high-bit window")
    w1 = [[allowed[take(len(allowed))] for _ in range(n)] for _ in range(k)]
    z_mq = [[take(q) for _ in range(n)] for _ in range(k)]
    T = [take(q) for _ in range(t)]

    c_seed = shake256(b"\x02sig-cpoly-hash" + mu +
                      b"".join(bytes(v & 0x03 for v in p) for p in w1) +
                      b"".join(_serialize_poly([v]) for v in T), 32)
    c_poly = sample_poly_challenge(c_seed, n, tau, q)
    c_scalar = (int.from_bytes(shake256(b"\x02sig-cscal" + c_seed, 2),
                               "little") % 2) + 1

    pz = eval_mq(P, flatten(z_mq), q)
    inv_cs = pow(c_scalar, q - 2, q)
    h = [((pz_j - T_j) * inv_cs) % q for pz_j, T_j in zip(pz, T)]

    wprime = [[1024 * v for v in p] for p in w1]
    rhs = [None] * k
    for i in range(k):
        cb = poly_mul_negacyclic(c_poly, pk["b"][i], q)
        rhs[i] = [(wprime[i][j] + cb[j]) % q for j in range(n)]
    z_lat = solve_matrix(A, rhs, n, q)
    if z_lat is None:
        raise RuntimeError("A singular for this key (retry with other seeds)")

    check = mat_vec_mul(A, z_lat, q)
    back = [[(check[i][j] - poly_mul_negacyclic(c_poly, pk["b"][i], q)[j]) % q
             for j in range(n)] for i in range(k)]
    assert flatten(back) == flatten(wprime), "linear solve self-check failed"

    sig = {"mu": mu, "w1": w1, "hints": [], "c_poly": c_poly,
           "c_scalar": c_scalar, "z_lat": z_lat, "z_mq": z_mq, "h": h,
           "tau": tau}
    return sig


def main():
    args = sys.argv[1:]
    if "--toy" in args:
        params = Params(n=16, q=17, k=1, eta=1, w=4, eta_e=1, t=2, m=4)
        seeds = (b"forge-toy-A-00", b"forge-toy-P-00", b"forge-toy-S-00")
    else:
        k = 3 if "--k" in args and "3" in args else 2
        t = 10 if k == 3 else 8
        w = 160 if k == 3 else 128
        params = Params(n=256, q=3329, k=k, eta=2, w=w, eta_e=2, t=t, m=12)
        seeds = (b"P256-A-00000000", b"P256-P-00000000", b"P256-S-00000000")
    msg = b"RMD-Q P0 forgery target message"

    from rmdq_planted import keygen_planted
    t0 = time.time()
    kg = keygen_planted(params, *seeds)
    pk = {"A": kg["A"], "P": kg["P"], "b": kg["b"],
          "seed_A": seeds[0], "seed_P": seeds[1]}
    print(f"keygen: {time.time() - t0:.2f}s")

    t0 = time.time()
    sig = forged_signature(pk, msg, params)
    print(f"forged in {time.time() - t0:.2f}s: z_lat INF norm = "
          f"{max(norm_inf_poly(z, params.q) for z in sig['z_lat'])} "
          f"(no verifier bound to violate), hints = {len(sig['hints'])}, "
          f"z_mq INF norm = "
          f"{max(norm_inf_poly(z, params.q) for z in sig['z_mq'])}")

    t0 = time.time()
    ok, why = sig_verify_prod(pk, msg, sig, params)
    print(f"verify: {ok} ({why}), {time.time() - t0:.2f}s")
    if ok:
        print("RESULT: FORGERY ACCEPTED -- scheme broken as specified (P0 confirmed)")
        return 0
    print("RESULT: forgery rejected -- verify() holds")
    return 1


if __name__ == "__main__":
    sys.exit(main())
