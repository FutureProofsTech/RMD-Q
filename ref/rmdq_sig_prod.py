"""RMD-Q-SIG production track (v3): Fiat-Shamir with uniform masking + hints.

v3 changes vs v2: the lattice commitment w (k*n full coefficients) is
replaced by high bits w1 (2 bits/coeff at D=10) plus signed hints that let
the verifier recover w1 from w' = A*z - c*b EXACTLY. Saves ~10 bits/coeff
(~640B at k=2). No aborts (hints computed from the true transcript, always
correct), no wrap ambiguity (signed hints in {-1,0,+1} with mod-4 recovery
-- the unsigned variant would confuse 0->3 wraps with plain crossings).

Design:
  * masking y UNIFORM mod q: z = y + c*s is a one-time pad (perfect ZK),
    ZERO aborts, deterministic signing.
  * challenge c: tau distinct +/-1 positions (Dilithium-shaped space).
    tau = 39 / 49 / 60 per set (mirrors ML-DSA tiers).
  * D = 10: high(r) = r >> 10 in {0,1,2,3} (q = 3329 < 2^12).
  * signer knows e (sk carries it): ce = c*e exactly; hint per coeff =
    sign of (high(w) - high(w - ce)) in {-1,0,+1}, i.e. how to step from
    high(w') back to high(w) mod 4. Positions strictly increasing
    (canonical encoding; verifier rejects non-canonical).
  * MQ check: exact P(z_mq) == py + c_scalar*h (no slack, exact identity).
  * wire: (w1, hints, c_poly, c_scalar, z_lat, z_mq, h). py is NOT sent
    (verifier recomputes py' exactly, feeds challenge re-derivation).
  * hedged nonces: rnd bytes mixed into the mask stream (pass rnd=None
    for deterministic).
Soundness basis: FS special-soundness with low-part slack absorbed into
the extraction noise bound (two transcripts sharing (w1, py) give a noisy
linear relation with noise < 2^D + 2*tau < q/2) + MQ dual binding (same
transcript) -> joint assumption. Full proof sketch queued (plan M4).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import (Params, mat_vec_mul, poly_add, poly_sub,
                      poly_mul_negacyclic, shake256, shake128, flatten,
                      eval_mq, norm_inf_poly)
from rmdq_sig import _pk_hash, _serialize_poly, _linear_opening, _poly_scalar_mul
from rmdq_sig_v1 import sample_poly_challenge

TAU_BY_K = {1: 2, 2: 39, 3: 49, 4: 60}
SLACK_MULT = 8  # retained for residual analysis (tests), not verification
D_HINT = 10
M_HIGH = 4  # 2^(12-D) possible high values (q < 2^12)


def high_bits(poly, D=D_HINT):
    return [c >> D for c in poly]


def make_hints(w, ce, q, D=D_HINT):
    """Signed hints: per coeff, step from high(w - ce) back to high(w).
    Signer-side: exact (knows ce). Returns sorted [(pos, sgn)] with
    sgn in {-1, +1} (zero entries omitted)."""
    M = 1 << (12 - D)
    hints = []
    for i, (wi, ci) in enumerate(zip(w, ce)):
        h1 = wi >> D
        r = (wi - ci) % q
        h2 = r >> D
        d = (h1 - h2) % M
        if d == 1:
            hints.append((i, 1))
        elif d == M - 1:
            hints.append((i, -1))
        elif d != 0:
            raise AssertionError(f"hint step >1 at {i}: high {h1}->{h2} (ce out of range?)")
    return hints


def use_hints(hints, wprime, n, q, D=D_HINT):
    """Recover w1 from w' via hints: w1[i] = (high(w'[i]) + sgn) % M at
    hinted positions, high(w'[i]) elsewhere."""
    M = 1 << (12 - D)
    w1 = [c >> D for c in wprime]
    for pos, sgn in hints:
        w1[pos] = (w1[pos] + sgn) % M
    return w1


def _mask_vec(stream_seed: bytes, k: int, n: int, q: int):
    """Uniform mod-q mask vector. 2 bytes/coeff mod q (residual mod-bias
    documented in v2; ZK needs only that the shift hides s)."""
    y = []
    for i in range(k):
        buf = shake128(stream_seed + bytes([i]), 2 * n + 16)
        y.append([int.from_bytes(buf[2 * j:2 * j + 2], "little") % q
                  for j in range(n)])
    return y


def sig_sign_prod(sk, msg: bytes, params: Params, tau=None, rnd=None):
    A, P = sk["pk"]["A"], sk["pk"]["P"]
    s_flat = flatten(sk["s"])
    tau = TAU_BY_K.get(params.k, 39) if tau is None else tau
    mu = shake256(b"\x02sig-mu" + sk["pk_hash"] + msg, 32)
    seed = mu if rnd is None else shake256(b"\x02sig-rnd" + mu + rnd, 32)
    y = _mask_vec(b"\x02sig-mask" + seed, params.k, params.n, params.q)
    y_flat = flatten(y)
    w = mat_vec_mul(A, y, params.q)
    py = eval_mq(P, y_flat, params.q)
    w1 = [high_bits(p) for p in w]
    c_seed = shake256(b"\x02sig-cpoly-hash" + mu +
                      b"".join(bytes(v & 0x03 for v in p) for p in w1) +
                      b"".join(_serialize_poly([v]) for v in py), 32)
    c_poly = sample_poly_challenge(c_seed, params.n, tau, params.q)
    c_scalar = (int.from_bytes(shake256(b"\x02sig-cscal" + c_seed, 2),
                               "little") % 2) + 1
    # lattice + MQ openings (same as v2)
    z_lat = [poly_add(yi, poly_mul_negacyclic(c_poly, si, params.q), params.q)
             for yi, si in zip(y, sk["s"])]
    z_mq = [poly_add(yi, _poly_scalar_mul(si, c_scalar, params.q), params.q)
            for yi, si in zip(y, sk["s"])]
    h = _linear_opening(P, y_flat, s_flat, params.q)
    assert eval_mq(P, flatten(z_mq), params.q) == \
        [(py_j + c_scalar * h_j) % params.q for py_j, h_j in zip(py, h)], \
        "sign self-check: MQ identity"
    # hints from the true transcript (signer knows e via sk["e"])
    ce = [poly_mul_negacyclic(c_poly, ei, params.q) for ei in sk["e"]]
    hints = []
    off = 0
    for wi, ci in zip(w, ce):
        for pos, sgn in make_hints(wi, ci, params.q):
            hints.append((off + pos, sgn))
        off += len(wi)
    # signer self-check: hints recover w1 from w' = w - ce exactly
    wprime_self = [[(a - b) % params.q for a, b in zip(p, c)] for p, c in zip(w, ce)]
    assert use_hints(hints, flatten(wprime_self), params.k * params.n,
                     params.q) == flatten(w1), "sign self-check: hint recovery"
    # "py"/"w" returned for KAT cross-checks only -- NOT on the wire.
    return {"w1": w1, "hints": hints, "py": py, "w": w,
            "c_poly": c_poly, "c_scalar": c_scalar, "c_seed": c_seed,
            "z_lat": z_lat, "z_mq": z_mq, "h": h,
            "tau": tau, "mu": mu}


def sig_verify_prod(pk, msg: bytes, sig, params: Params, tau=None):
    A, P = pk["A"], pk["P"]
    tau = TAU_BY_K.get(params.k, 39) if tau is None else tau
    pk_hash = _pk_hash(pk, params)
    mu = shake256(b"\x02sig-mu" + pk_hash + msg, 32)
    if mu != sig["mu"]:
        return False, "mu"
    c_poly, c_scalar = sig["c_poly"], sig["c_scalar"]
    if sum(1 for x in c_poly if x) != tau:
        return False, "c_poly weight"
    if c_scalar not in (1, 2):
        return False, "c_scalar domain"
    z_lat, z_mq, h = sig["z_lat"], sig["z_mq"], sig["h"]
    w1, hints = sig["w1"], sig["hints"]
    # hint canonicality: positions strictly increasing, in range, signs +-1
    ntot = params.k * params.n
    prev = -1
    for pos, sgn in hints:
        if not (0 <= pos < ntot) or sgn not in (-1, 1) or pos <= prev:
            return False, "hints canonical"
        prev = pos
    if len(w1) != params.k or any(len(p) != params.n for p in w1):
        return False, "w1 shape"
    if any(v < 0 or v >= M_HIGH for p in w1 for v in p):
        return False, "w1 range"
    # lattice leg: w' = A*z_lat - c*b, then w1' = use_hints(hints, w')
    Az = mat_vec_mul(A, z_lat, params.q)
    cb = [poly_mul_negacyclic(c_poly, bi, params.q) for bi in pk["b"]]
    wprime = [poly_sub(a, b_, params.q) for a, b_ in zip(Az, cb)]
    w1got = use_hints(hints, flatten(wprime), ntot, params.q)
    if w1got != flatten(w1):
        return False, "w1 recovery"
    # MQ leg: py' = P(z_mq) - c*h, exact (P homogeneous-quadratic).
    pz = eval_mq(P, flatten(z_mq), params.q)
    pyprime = [(pz_j - c_scalar * h_j) % params.q for pz_j, h_j in zip(pz, h)]
    # challenge binding: re-derive from (mu, w1, py')
    c_seed2 = shake256(b"\x02sig-cpoly-hash" + mu +
                       b"".join(bytes(v & 0x03 for v in p) for p in w1) +
                       b"".join(_serialize_poly([v]) for v in pyprime), 32)
    c_poly2 = sample_poly_challenge(c_seed2, params.n, tau, params.q)
    if c_poly2 != c_poly:
        return False, "challenge binding"
    c_scalar2 = (int.from_bytes(shake256(b"\x02sig-cscal" + c_seed2, 2),
                                "little") % 2) + 1
    if c_scalar2 != c_scalar:
        return False, "c_scalar binding"
    return True, "ok"


def sig_size_bytes(sig, params: Params):
    """Wire estimate v3: w1 (2b/coeff) + hints (pos+sign each) + c
    positions/signs + z_lat + z_mq (12b) + h (12b). py NOT sent."""
    import math
    tau = sig["tau"]
    ntot = params.k * params.n
    w1_bits = ntot * 2
    hint_bits = len(sig["hints"]) * (math.ceil(math.log2(ntot)) + 1)
    c_bits = tau * (math.ceil(math.log2(params.n)) + 1)
    z_bits = 2 * ntot * 12
    h_bits = len(sig["h"]) * 12
    return (w1_bits + hint_bits + c_bits + z_bits + h_bits + 7) // 8
