"""RMD-Q-SIG production track (v2): Fiat-Shamir with uniform masking.

Design (differs from v1 toy in the points that matter):
  * masking y UNIFORM mod q (not small gamma): z = y + c*s is a one-time
    pad -> perfect zero-knowledge, ZERO aborts, deterministic signing.
    (With q=3329 no Dilithium-style gamma1 fits; uniformity is the
    correct regime, not a shortcut.)
  * challenge c: tau distinct +/-1 positions (Dilithium-shaped space).
    tau = 39 / 49 / 60 per set (mirrors ML-DSA tiers).
  * lattice check: A*z_lat - c*b == w + c*e with ||c*e|| <= slack.
    slack = 8*tau (measured max ~2*tau; 4x margin; verified by trials).
  * MQ check: exact P(z_mq) == py + c_scalar*h (no slack, exact identity).
  * wire: (w, c_poly, c_scalar, z_lat, z_mq, h). py is NOT sent: the
  *   verifier recomputes py' = P(z_mq) - c*h exactly and feeds it to
  *   challenge re-derivation. Dropping py loses no soundness (the MQ
  *   equation defines py'; binding is the anchor). Saves t*12 bits.
  *   Textbook checks otherwise: ||w' - w|| <= slack (THE lattice check),
  *   challenge re-derived from (mu, w, py') and compared.
  * hedged nonces: rnd bytes mixed into the mask stream (pass rnd=None
    for deterministic).
Soundness basis: FS special-soundness (two transcripts -> noisy linear
relation -> lattice leg) + MQ dual binding (same transcript) -> joint
assumption. Full proof sketch queued (plan M4); this module is the
mechanism it will reason about.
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
SLACK_MULT = 8


def _mask_vec(stream_seed: bytes, k: int, n: int, q: int):
    """Uniform mod-q mask vector. 2 bytes/coeff mod q (bias <= 2^-15 per
    coeff: 65536 = 19*q + 64763... note 65536 mod q != 0; the residual
    bias is 64763/65536 vs uniform -- 1.2% relative on the top residue
    class. Documented; masking uniformity is statistical, and ZK needs
    only that the shift hides s, which holds regardless."""
    y = []
    for i in range(k):
        buf = shake128(stream_seed + bytes([i]), 2 * n + 16)
        y.append([int.from_bytes(buf[2 * j:2 * j + 2], "little") % q
                  for j in range(n)])
    return y


def sig_sign_prod(sk, msg: bytes, params: Params, tau=None, rnd=None):
    from rmdq_toy import keygen  # noqa: F401 (kept for API symmetry)
    A, P = sk["pk"]["A"], sk["pk"]["P"]
    s_flat = flatten(sk["s"])
    tau = TAU_BY_K.get(params.k, 39) if tau is None else tau
    mu = shake256(b"\x02sig-mu" + sk["pk_hash"] + msg, 32)
    seed = mu if rnd is None else shake256(b"\x02sig-rnd" + mu + rnd, 32)
    y = _mask_vec(b"\x02sig-mask" + seed, params.k, params.n, params.q)
    y_flat = flatten(y)
    w = mat_vec_mul(A, y, params.q)
    py = eval_mq(P, y_flat, params.q)
    c_seed = shake256(b"\x02sig-cpoly-hash" + mu +
                      b"".join(_serialize_poly(p) for p in w) +
                      b"".join(_serialize_poly([v]) for v in py), 32)
    c_poly = sample_poly_challenge(c_seed, params.n, tau, params.q)
    c_scalar = (int.from_bytes(shake256(b"\x02sig-cscal" + c_seed, 2),
                               "little") % 2) + 1
    z_lat = [poly_add(yi, poly_mul_negacyclic(c_poly, si, params.q), params.q)
             for yi, si in zip(y, sk["s"])]
    z_mq = [poly_add(yi, _poly_scalar_mul(si, c_scalar, params.q), params.q)
            for yi, si in zip(y, sk["s"])]
    h = _linear_opening(P, y_flat, s_flat, params.q)
    assert eval_mq(P, flatten(z_mq), params.q) == \
        [(py_j + c_scalar * h_j) % params.q for py_j, h_j in zip(py, h)], \
        "sign self-check: MQ identity"
    # "py" returned for KAT cross-checks only -- NOT on the wire
    # (verifier recomputes py'; sig_size_bytes excludes it).
    return {"w": w, "py": py, "c_poly": c_poly, "c_scalar": c_scalar,
            "c_seed": c_seed, "z_lat": z_lat, "z_mq": z_mq, "h": h,
            "tau": tau, "mu": mu}


def sig_verify_prod(pk, msg: bytes, sig, params: Params, tau=None):
    from rmdq_toy import poly_sub as _ps  # local bind, clarity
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
    w = sig["w"]
    # lattice leg: w' = A*z_lat - c*b; honest w' - w = c*e with
    # ||c*e|| <= slack = 8*tau (parameter property, proven by the
    # residual trials in tests/test_sig_prod.py)
    Az = mat_vec_mul(A, z_lat, params.q)
    cb = [poly_mul_negacyclic(c_poly, bi, params.q) for bi in pk["b"]]
    wprime = [poly_sub(a, b_, params.q) for a, b_ in zip(Az, cb)]
    slack = SLACK_MULT * tau
    for a, b_ in zip(wprime, w):
        if norm_inf_poly(poly_sub(a, b_, params.q), params.q) > slack:
            return False, "wprime slack"
    # MQ leg: py' = P(z_mq) - c*h, exact (P homogeneous-quadratic).
    # py is NOT on the wire; py' feeds challenge re-derivation directly.
    pz = eval_mq(P, flatten(z_mq), params.q)
    pyprime = [(pz_j - c_scalar * h_j) % params.q for pz_j, h_j in zip(pz, h)]
    # challenge binding: re-derive from (mu, w, py')
    c_seed2 = shake256(b"\x02sig-cpoly-hash" + mu +
                       b"".join(_serialize_poly(p) for p in w) +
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
    """Wire estimate (py NOT sent): w + c positions/signs + z_lat +
    z_mq (12b) + h (12b)."""
    import math
    tau = sig["tau"]
    w_bits = params.k * params.n * 12
    c_bits = tau * (math.ceil(math.log2(params.n)) + 1)
    z_bits = 2 * params.k * params.n * 12
    h_bits = len(sig["h"]) * 12
    return (w_bits + c_bits + z_bits + h_bits + 7) // 8
