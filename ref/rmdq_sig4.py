"""RMD-Q-SIG v4 reference (large-q redesign, G4.2) — pure stdlib, byte-exact.

Implements docs/17-sig-v4-design.md (reviewer-approved 2026-10-18, G4.1).
This is the REFERENCE for the C port (c/sig4.c, G4.3); every stream,
packing, and loop order below is part of the frozen contract. Numbers and
calibration outcomes recorded at the bottom.

Parameters: q = 8380417 (ML-DSA modulus), n = 256, gamma1 = 2^17,
gamma2 = (q-1)/88 = 95232, alpha = 2*gamma2 = 190464, challenge tau in
{39,49,60}; secret s in {-2..2} sparse, same shape as the KEM's.

Calibration decisions (docs/17 section 11 items 4):
  * w1 = HighBits(w) lives in [0,44] (45 values, 6 bits) and is NOT
    transmitted: the verifier recomputes w1' from A*z_lat - c*b plus the
    hints and hashes THAT (ML-DSA structure). The doc's 2/3-bit row was a
    pre-implementation guess; the gamma2 split fixes 6 bits.
  * hints stay v3-style signed steps (+-1, canonical increasing
    positions); direction is explicit on the wire, so no r0 rejection is
    needed for hint correctness. Hint rate ~ 2*beta_lat/alpha per coeff.
  * c_scalar is derived from ctilde (auxiliary binding as in v3), NOT
    transmitted: wire = ctilde(32) || h(t x 3B, the MQ polar opening,
    needed by the verifier for the exact py' recomputation) ||
    z_lat(18b/coeff) || z_mq(18b/coeff) || hints.

Signing loop is deterministic given (sk, msg, rnd): attempt kappa draws
its own mask stream, so KATs freeze kappa and all per-attempt data.
Signing is variable-time by design (rejection sampling, ML-DSA-style);
verification is shaped for constant time (fixed loops, no data-dependent
control flow beyond aggregate accept/reject).

NOT constant-time in Python. NOT production. Reference + KAT contract only.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import (Params, mat_vec_mul, poly_add, poly_sub,
                      poly_mul_negacyclic, hash_xof, prf_stream, flatten,
                      eval_mq, norm_inf_poly, sample_vec)
from rmdq_sig import _linear_opening, _poly_scalar_mul
from rmdq_planted import plant_mq_stream

Q4 = 8380417
N = 256
GAMMA1 = 1 << 17               # 131072
GAMMA2 = (Q4 - 1) // 88        # 95232
ALPHA = 2 * GAMMA2             # 190464
M_HIGH = 45                    # HighBits values {0..44}, recovered mod 45
Z_BITS = 18

TAU_BY_K = {2: 39, 3: 49, 4: 60}
SETS4 = {
    512: Params(n=256, q=Q4, k=2, eta=2, w=128, eta_e=2, t=8, m=12),
    768: Params(n=256, q=Q4, k=3, eta=2, w=160, eta_e=2, t=10, m=12),
    1024: Params(n=256, q=Q4, k=4, eta=2, w=160, eta_e=2, t=12, m=16),
}


def beta_lat(params: Params, tau: int) -> int:
    return tau * params.eta            # 78 / 98 / 120


def beta_mq(params: Params) -> int:
    return 2 * params.eta              # 4


# ---------------- rounding (ML-DSA gamma2 split, exact integers) ----------------

def low_bits4(r: int) -> int:
    """r mod+- alpha, representative in (-gamma2, gamma2]."""
    return ((r % Q4 + GAMMA2) % ALPHA) - GAMMA2


def high_bits4(r: int) -> int:
    """w1 in [0, 44] (r1 = 44 occurs only for r = q-1)."""
    r %= Q4
    return (r - low_bits4(r)) // ALPHA


def make_hints4(w_poly, ce_poly):
    """Signed steps from HighBits(w - ce) back to HighBits(w), mod 45.
    Deterministic order (increasing position); zero steps omitted."""
    hs = []
    for i, (wi, ci) in enumerate(zip(w_poly, ce_poly)):
        h1 = high_bits4(wi)
        h2 = high_bits4((wi - ci) % Q4)
        d = (h1 - h2) % M_HIGH
        if d == 1:
            hs.append((i, 1))
        elif d == M_HIGH - 1:
            hs.append((i, -1))
        elif d != 0:
            raise AssertionError("hint step >1 at %d: %d" % (i, d))
    return hs


def use_hints4(wprime_flat, hints):
    """Recover w1 from w' via signed steps mod 45 (v3 rule, large-q domain)."""
    w1 = [high_bits4(c) for c in wprime_flat]
    for pos, sgn in hints:
        w1[pos] = (w1[pos] + sgn) % M_HIGH
    return w1


# ---------------- packing (frozen wire contract) ----------------

def pack_w1(w1_flat):
    """6 bits per coefficient, 4 coeffs -> 3 bytes LE (24-bit word)."""
    out = bytearray()
    for g in range(0, len(w1_flat), 4):
        v = (w1_flat[g] | (w1_flat[g + 1] << 6) | (w1_flat[g + 2] << 12) |
             (w1_flat[g + 3] << 18))
        out += v.to_bytes(3, "little")
    return bytes(out)


def pack_z18(poly):
    """18-bit centered packing: u = (z mod+- q) + GAMMA1 in [0, 2^18);
    4 coeffs -> 9 bytes LE (72-bit word)."""
    out = bytearray()
    vals = []
    for c in poly:
        cc = c % Q4
        if cc > Q4 // 2:
            cc -= Q4
        vals.append(cc + GAMMA1)
    for g in range(0, N, 4):
        v = (vals[g] | (vals[g + 1] << 18) | (vals[g + 2] << 36) |
             (vals[g + 3] << 54))
        out += v.to_bytes(9, "little")
    return bytes(out)


def unpack_z18(buf, off):
    """Inverse of pack_z18; returns (poly mod q, centered values, new_off,
    ok). ok=False on any 18-bit field out of [0, 2^18)."""
    vals = []
    for g in range(0, N, 4):
        v = int.from_bytes(buf[off:off + 9], "little")
        off += 9
        for s in (0, 18, 36, 54):
            u = (v >> s) & 0x3FFFF
            vals.append(u)
    poly = []
    cents = []
    for u in vals:
        if u >= (1 << Z_BITS):
            return None, None, off, False
        cc = u - GAMMA1
        cents.append(cc)
        poly.append(cc % Q4)
    return poly, cents, off, True


def pack_py(py):
    """Full-width py serialization for H_full: 3 bytes LE per coefficient."""
    out = bytearray()
    for c in py:
        out += (c % Q4).to_bytes(3, "little")
    return bytes(out)


def pack_poly23(poly):
    """Full-width 3-byte packing of a mod-q polynomial (b in pk_hash)."""
    out = bytearray()
    for c in poly:
        out += (c % Q4).to_bytes(3, "little")
    return bytes(out)


def _pk_hash4(pk, params):
    out = b"\x00sig4-pk" + pk["seed_A"] + pk["seed_P"]
    for poly in pk["b"]:
        out += pack_poly23(poly)
    return hash_xof(out, 32)


# ---------------- streams (frozen draw disciplines) ----------------

def expand_matrix4(seed, k, n, tag=b"\x00sig4-a", q=Q4):
    """A entries: sequential 3-byte chunks masked to 23 bits, rejected if
    >= q; refills by counter when a block is exhausted. Deterministic."""
    A = []
    for i in range(k):
        row = []
        for j in range(k):
            coeffs = []
            ctr = 0
            while len(coeffs) < n:
                buf = hash_xof(tag + seed + bytes([i, j]) +
                               ctr.to_bytes(4, "little"), 3 * n + 16)
                ctr += 1
                for o in range(0, len(buf) - 2, 3):
                    v = int.from_bytes(buf[o:o + 3], "little") & 0x7FFFFF
                    if v < q:
                        coeffs.append(v)
                        if len(coeffs) == n:
                            break
            row.append(coeffs)
        A.append(row)
    return A


def _mask_vec4(seed, k, n):
    """y in [-gamma1+1, gamma1]^n per poly: 3 bytes per coeff, low 18 bits,
    centered by (gamma1 - 1). One stream for the whole vector."""
    buf = prf_stream(b"\x02sig4-mask" + seed, 3 * k * n + 16)
    y = []
    o = 0
    for _ in range(k):
        poly = []
        for _ in range(n):
            u = int.from_bytes(buf[o:o + 3], "little") & 0x3FFFF
            o += 3
            poly.append((u - (GAMMA1 - 1)) % Q4)
        y.append(poly)
    return y


def sample_poly4(ctilde, n, tau, q=Q4):
    """SampleInBall4: tau distinct positions +-1 from block-counter PRF
    stream. Block b: prf_stream(dom + ctilde + le32(b), 64); consume 2
    bytes per draw (pos = b0 % n, sign: b1 even -> +1 else q-1); duplicates
    skipped (first occurrence wins)."""
    c = [0] * n
    seen = set()
    block = 0
    while len(seen) < tau:
        buf = prf_stream(b"\x02sig4-cpoly" + ctilde + block.to_bytes(4, "little"), 64)
        block += 1
        for o in range(0, 63, 2):
            p = buf[o] % n
            s = 1 if (buf[o + 1] % 2 == 0) else q - 1
            if p not in seen:
                seen.add(p)
                c[p] = s
                if len(seen) == tau:
                    break
    return c


def _c_scalar4(ctilde):
    return (int.from_bytes(hash_xof(b"\x02sig4-cscal" + ctilde, 2),
                           "little") % 2) + 1


def _challenge_hash(mu, w1_flat, py):
    return hash_xof(b"\x02sig4-c" + mu + pack_w1(w1_flat) +
                    hash_xof(b"\x02sig4-py" + pack_py(py), 32), 32)


# ---------------- keygen ----------------

def sig4_keygen(params: Params, seed_A: bytes, seed_P: bytes, seed_s: bytes):
    """Planted keygen, v4 ring. Same planted-P contract as v3
    (docs/07-planted-keygen.md); A expansion and pk_hash are v4-specific."""
    A = expand_matrix4(seed_A, params.k, params.n)
    for nonce in range(16):
        s = sample_vec(params.k, params.n, params.q, params.eta, params.w,
                       seed_s, nonce)
        if sum(1 for x in flatten(s) if x % params.q != 0) >= 2:
            break
    else:
        raise RuntimeError("no suitable s in 16 tries")
    P, meta = plant_mq_stream(seed_P, flatten(s), params.t, params.m, params.q)
    assert all(v == 0 for v in eval_mq(P, flatten(s), params.q)), "planting bug"
    e = sample_vec(params.k, params.n, params.q, params.eta_e, params.n,
                   seed_s, 1)
    b = mat_vec_mul(A, s, params.q)
    b = [poly_add(bi, ei, params.q) for bi, ei in zip(b, e)]
    pk = {"A": A, "P": P, "b": b, "seed_A": seed_A, "seed_P": seed_P}
    sk = {"s": s, "e": e, "pk": pk, "pk_hash": _pk_hash4(pk, params)}
    return pk, sk


# ---------------- sign / verify ----------------

def sig4_sign(sk, msg: bytes, params: Params, tau=None, rnd=None,
              max_tries=10000):
    A, P = sk["pk"]["A"], sk["pk"]["P"]
    s_flat = flatten(sk["s"])
    tau = TAU_BY_K[params.k] if tau is None else tau
    bl, bm = beta_lat(params, tau), beta_mq(params)
    mu = hash_xof(b"\x02sig4-mu" + sk["pk_hash"] + msg, 32)
    seed = mu if rnd is None else hash_xof(b"\x02sig4-rnd" + mu + rnd, 32)
    for kappa in range(max_tries):
        y = _mask_vec4(seed + b"\x02sig4-kappa" + kappa.to_bytes(4, "little"),
                       params.k, params.n)
        y_flat = flatten(y)
        w = mat_vec_mul(A, y, params.q)
        py = eval_mq(P, y_flat, params.q)
        w1 = [high_bits4(c) for poly in w for c in poly]
        c_tilde = _challenge_hash(mu, w1, py)
        c_poly = sample_poly4(c_tilde, params.n, tau, params.q)
        c_scalar = _c_scalar4(c_tilde)
        z_lat = [poly_add(yi, poly_mul_negacyclic(c_poly, si, params.q),
                          params.q) for yi, si in zip(y, sk["s"])]
        z_mq = [poly_add(yi, _poly_scalar_mul(si, c_scalar, params.q),
                         params.q) for yi, si in zip(y, sk["s"])]
        if any(norm_inf_poly(zi, params.q) > GAMMA1 - bl for zi in z_lat):
            continue
        if any(norm_inf_poly(zi, params.q) > GAMMA1 - bm for zi in z_mq):
            continue
        h = _linear_opening(P, y_flat, s_flat, params.q)
        assert eval_mq(P, flatten(z_mq), params.q) == \
            [(py_j + c_scalar * h_j) % params.q for py_j, h_j in zip(py, h)], \
            "sign self-check: MQ identity"
        ce = [poly_mul_negacyclic(c_poly, ei, params.q) for ei in sk["e"]]
        hints = []
        off = 0
        for wi, ci in zip(w, ce):
            for pos, sgn in make_hints4(wi, ci):
                hints.append((off + pos, sgn))
            off += params.n
        wprime_self = [[(a - b) % params.q for a, b in zip(p, c)]
                       for p, c in zip(w, ce)]
        assert use_hints4(flatten(wprime_self), hints) == w1, \
            "sign self-check: hint recovery"
        return {"c_tilde": c_tilde, "c_poly": c_poly, "c_scalar": c_scalar,
                "z_lat": z_lat, "z_mq": z_mq, "h": h, "hints": hints,
                "w": w, "w1": w1, "py": py, "mu": mu, "kappa": kappa,
                "tau": tau}
    raise RuntimeError("sig4 sign failed rejection loop")


def sig4_verify(pk, msg: bytes, sig, params: Params, tau=None):
    A, P = pk["A"], pk["P"]
    tau = TAU_BY_K[params.k] if tau is None else tau
    bl, bm = beta_lat(params, tau), beta_mq(params)
    pk_hash = _pk_hash4(pk, params)
    mu = hash_xof(b"\x02sig4-mu" + pk_hash + msg, 32)
    c_tilde = sig["c_tilde"]
    if len(c_tilde) != 32:
        return False, "ctilde length"
    c_poly = sample_poly4(c_tilde, params.n, tau, params.q)
    c_scalar = _c_scalar4(c_tilde)
    z_lat, z_mq, hints = sig["z_lat"], sig["z_mq"], sig["hints"]
    # hint canonicality (strictly increasing positions, in range, +-1)
    ntot = params.k * params.n
    prev = -1
    for pos, sgn in hints:
        if not (0 <= pos < ntot) or sgn not in (-1, 1) or pos <= prev:
            return False, "hints canonical"
        prev = pos
    # range checks FIRST (the P0 fix; v3 had no bound here)
    if any(norm_inf_poly(zi, params.q) > GAMMA1 - bl for zi in z_lat):
        return False, "z_lat range"
    if any(norm_inf_poly(zi, params.q) > GAMMA1 - bm for zi in z_mq):
        return False, "z_mq range"
    # lattice leg: w' = A*z_lat - c*b; recover w1' via signed hints
    Az = mat_vec_mul(A, z_lat, params.q)
    cb = [poly_mul_negacyclic(c_poly, bi, params.q) for bi in pk["b"]]
    wprime = [poly_sub(a, b_, params.q) for a, b_ in zip(Az, cb)]
    w1got = use_hints4(flatten(wprime), hints)
    # MQ leg: py' = P(z_mq) - c_scalar*h, exact
    pz = eval_mq(P, flatten(z_mq), params.q)
    pyprime = [(pz_j - c_scalar * h_j) % params.q
               for pz_j, h_j in zip(pz, sig["h"])]
    # challenge rebind: full-width py binding
    c2 = _challenge_hash(mu, w1got, pyprime)
    if c2 != c_tilde:
        return False, "challenge binding"
    return True, "ok"


# ---------------- wire (frozen serializer, consumed by c/sig4.c) ----------------

def sig4_serialize(sig, params: Params):
    wire = bytearray()
    wire += sig["c_tilde"]
    for hv in sig["h"]:
        wire += (hv % Q4).to_bytes(3, "little")
    for poly in sig["z_lat"]:
        wire += pack_z18(poly)
    for poly in sig["z_mq"]:
        wire += pack_z18(poly)
    hints = sig["hints"]
    wire += len(hints).to_bytes(2, "little")
    for pos, _ in hints:
        wire += pos.to_bytes(2, "little")
    sb = bytearray((len(hints) + 7) // 8)
    for i, (_, sgn) in enumerate(hints):
        if sgn == 1:
            sb[i >> 3] |= 1 << (i & 7)
    wire += sb
    return bytes(wire)


def sig4_deserialize(wire, params: Params):
    """Returns (sig_dict, None) or (None, reason). Enforces all wire
    canonicality; range checks happen later in sig4_verify."""
    off = 0
    if len(wire) < 32:
        return None, "short"
    sig = {"c_tilde": wire[0:32]}
    off = 32
    h = []
    for _ in range(params.t):
        if len(wire) < off + 3:
            return None, "short h"
        hv = int.from_bytes(wire[off:off + 3], "little")
        if hv >= Q4:
            return None, "h range"
        h.append(hv)
        off += 3
    sig["h"] = h
    z_lat = []
    cents_lat = []
    for _ in range(params.k):
        poly, cents, off, ok = unpack_z18(wire, off)
        if not ok:
            return None, "z_lat 18-bit"
        z_lat.append(poly)
        cents_lat.append(cents)
    z_mq = []
    for _ in range(params.k):
        poly, cents, off, ok = unpack_z18(wire, off)
        if not ok:
            return None, "z_mq 18-bit"
        z_mq.append(poly)
    if len(wire) < off + 2:
        return None, "short hints"
    nh = int.from_bytes(wire[off:off + 2], "little")
    off += 2
    if nh > params.k * params.n:
        return None, "too many hints"
    if len(wire) != off + 2 * nh + (nh + 7) // 8:
        return None, "hints length"
    positions = []
    for _ in range(nh):
        positions.append(int.from_bytes(wire[off:off + 2], "little"))
        off += 2
    sbytes = wire[off:off + (nh + 7) // 8]
    hints = []
    prev = -1
    for i, pos in enumerate(positions):
        if pos >= params.k * params.n or pos <= prev:
            return None, "hints canonical"
        prev = pos
        sgn = 1 if (sbytes[i >> 3] >> (i & 7)) & 1 else -1
        hints.append((pos, sgn))
    sig["z_lat"] = z_lat
    sig["z_mq"] = z_mq
    sig["hints"] = hints
    return sig, None


def sig4_size_bytes(params: Params, nhints: int):
    z = 2 * params.k * N * Z_BITS // 8
    return 32 + 3 * params.t + z + 2 + 2 * nhints + (nhints + 7) // 8


# ---------------- self-tests ----------------

def _selftest():
    import random
    # 1. rounding boundary sweep (exhaustive near each alpha boundary and q)
    rng = random.Random(4)
    probes = set()
    for base in (0, GAMMA2, ALPHA, Q4 - 1, Q4 - GAMMA2 - 1, Q4 - 1 - ALPHA):
        for d in range(-3, 4):
            probes.add((base + d) % Q4)
    for _ in range(4000):
        probes.add(rng.randrange(Q4))
    for w in probes:
        for ce in list(range(0, 121, 7)) + list(range(-120, 1, 7)) + \
                [0, 1, -1, 120, -120, 77, -77]:
            h1 = high_bits4(w)
            h2 = high_bits4((w - ce) % Q4)
            d = (h1 - h2) % M_HIGH
            assert d in (0, 1, M_HIGH - 1), (w, ce, d)
            # recovery from w' = w - ce with the signer's step
            sgn = 1 if d == 1 else (-1 if d == M_HIGH - 1 else 0)
            rec = (h2 + sgn) % M_HIGH
            assert rec == h1, (w, ce)
    # 2. pack/unpack roundtrip on random in-range polynomials
    for _ in range(50):
        poly = []
        for _ in range(N):
            cc = rng.randint(-(GAMMA1 - 1), GAMMA1 - 1)
            poly.append(cc % Q4)
        blob = pack_z18(poly)
        got, cents, off, ok = unpack_z18(blob, 0)
        assert ok and off == len(blob)
        assert all(-(GAMMA1 - 1) <= c <= GAMMA1 - 1 for c in cents)
        assert got == [c % Q4 for c in cents]
    print("selftest: rounding + packing ok (%d probes)" % len(probes))


if __name__ == "__main__":
    _selftest()
