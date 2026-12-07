"""RMD-Q-SIG v5 reference (P0.2 redesign) -- pure stdlib, byte-exact.

v5 removes the planted-MQ leg entirely (see
docs/audit/P0.2-signature-key-recovery.md): in v4 the shared response
mask leaked z_mq - z_lat = (c_scalar - c)*s, and even with independent
masks the public h field was the polar image h = B(s, z_mq), so one
signature recovered the secret. K15e had already shown the MQ leg
carries no soundness (docs/14 Sec B item 4); v5 therefore deletes it
rather than repairing it.

Scheme (ML-DSA-shaped, exact responses, one mask):

  pk = seed_A || pack23(b),   b = A*s + e
  wire = c~ || z || hints,    z = y + c*s, ||z||_inf <= gamma1 - beta_lat
  c~ = H(mu || pack_w1(w1')), w1' recovered from A*z - c*b via hints
  hints from HighBits(w) vs HighBits(w - c*e), w = A*y

No py, no h, no z_mq, no seed_P/P anywhere: c_scalar, the polar
opening, and the planted keygen are gone. The verifier has strictly
fewer attacker-controlled hash inputs than v4.

Parameters: q = 8380417, n = 256, gamma1 = 2^17,
gamma2 = (q-1)/88 = 95232, alpha = 2*gamma2 = 190464, challenge tau in
{39,49,60}; secret s in {-2..2} sparse, same shape as the KEM's.

Domains are versioned (sig5) so v4 and v5 transcripts cannot collide.
v4 entry points (ref/rmdq_sig4.py, c/sig4.c) are retained as the
documented-broken regression record, like v3.

NOT constant-time in Python. NOT production. Reference + KAT contract.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from rmdq_toy import (Params, mat_vec_mul, poly_add, poly_sub,
                      poly_mul_negacyclic, hash_xof, prf_stream, flatten,
                      norm_inf_poly, sample_vec)

Q5 = 8380417
N = 256
GAMMA1 = 1 << 17
GAMMA2 = (Q5 - 1) // 88        # 95232
ALPHA = 2 * GAMMA2             # 190464
M_HIGH = 45                    # HighBits values {0..44}
Z_BITS = 18

TAU_BY_K = {2: 39, 3: 49, 4: 60}
SETS5 = {
    512: Params(n=256, q=Q5, k=2, eta=2, w=128, eta_e=2),
    768: Params(n=256, q=Q5, k=3, eta=2, w=160, eta_e=2),
    1024: Params(n=256, q=Q5, k=4, eta=2, w=160, eta_e=2),
}


def beta_lat(params: Params, tau: int) -> int:
    return tau * params.eta            # 78 / 98 / 120


# ---------------- rounding (ML-DSA gamma2 split, exact integers) -----------

def low_bits5(r: int) -> int:
    return ((r % Q5 + GAMMA2) % ALPHA) - GAMMA2


def high_bits5(r: int) -> int:
    r %= Q5
    return (r - low_bits5(r)) // ALPHA


def make_hints5(w_poly, ce_poly):
    hs = []
    for i, (wi, ci) in enumerate(zip(w_poly, ce_poly)):
        h1 = high_bits5(wi)
        h2 = high_bits5((wi - ci) % Q5)
        d = (h1 - h2) % M_HIGH
        if d == 1:
            hs.append((i, 1))
        elif d == M_HIGH - 1:
            hs.append((i, -1))
        elif d != 0:
            raise AssertionError("hint step >1 at %d: %d" % (i, d))
    return hs


def use_hints5(wprime_flat, hints):
    w1 = [high_bits5(c) for c in wprime_flat]
    for pos, sgn in hints:
        w1[pos] = (w1[pos] + sgn) % M_HIGH
    return w1


# ---------------- packing (frozen wire contract) ---------------------------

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
        cc = c % Q5
        if cc > Q5 // 2:
            cc -= Q5
        vals.append(cc + GAMMA1)
    for g in range(0, N, 4):
        v = (vals[g] | (vals[g + 1] << 18) | (vals[g + 2] << 36) |
             (vals[g + 3] << 54))
        out += v.to_bytes(9, "little")
    return bytes(out)


def unpack_z18(buf, off):
    vals = []
    for g in range(0, N, 4):
        v = int.from_bytes(buf[off:off + 9], "little")
        off += 9
        for s in (0, 18, 36, 54):
            vals.append((v >> s) & 0x3FFFF)
    poly = []
    cents = []
    for u in vals:
        if u >= (1 << Z_BITS):
            return None, None, off, False
        cc = u - GAMMA1
        cents.append(cc)
        poly.append(cc % Q5)
    return poly, cents, off, True


def pack_poly23(poly):
    out = bytearray()
    for c in poly:
        out += (c % Q5).to_bytes(3, "little")
    return bytes(out)


def _pk_hash5(pk, params):
    out = b"\x00sig5-pk" + pk["seed_A"]
    for poly in pk["b"]:
        out += pack_poly23(poly)
    return hash_xof(out, 32)


# ---------------- streams (frozen draw disciplines) ------------------------

def expand_matrix5(seed, k, n, tag=b"\x00sig5-a", q=Q5):
    """A entries: sequential 3-byte chunks masked to 23 bits, rejected if
    >= q; refills by counter when a block is exhausted. Deterministic.
    (Same discipline as v4/KEM; only the domain tag is versioned.)"""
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


def _mask_vec5(seed, k, n):
    buf = prf_stream(b"\x02sig5-mask" + seed, 3 * k * n + 16)
    y = []
    o = 0
    for _ in range(k):
        poly = []
        for _ in range(n):
            u = int.from_bytes(buf[o:o + 3], "little") & 0x3FFFF
            o += 3
            poly.append((u - (GAMMA1 - 1)) % Q5)
        y.append(poly)
    return y


def sample_poly5(ctilde, n, tau, q=Q5):
    c = [0] * n
    seen = set()
    block = 0
    while len(seen) < tau:
        buf = prf_stream(b"\x02sig5-cpoly" + ctilde +
                         block.to_bytes(4, "little"), 64)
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


def _challenge_hash5(mu, w1_flat):
    return hash_xof(b"\x02sig5-c" + mu + pack_w1(w1_flat), 32)


# ---------------- keygen ------------------------------------------------

def sig5_keygen(params: Params, seed_A: bytes, seed_s: bytes):
    A = expand_matrix5(seed_A, params.k, params.n)
    for nonce in range(16):
        s = sample_vec(params.k, params.n, params.q, params.eta, params.w,
                       seed_s, nonce)
        if sum(1 for x in flatten(s) if x % params.q != 0) >= 2:
            break
    else:
        raise RuntimeError("no suitable s in 16 tries")
    e = sample_vec(params.k, params.n, params.q, params.eta_e, params.n,
                   seed_s, 1)
    b = mat_vec_mul(A, s, params.q)
    b = [poly_add(bi, ei, params.q) for bi, ei in zip(b, e)]
    pk = {"A": A, "b": b, "seed_A": seed_A}
    sk = {"s": s, "e": e, "pk": pk, "pk_hash": _pk_hash5(pk, params)}
    return pk, sk


# ---------------- sign / verify -------------------------------------------

def sig5_sign(sk, msg: bytes, params: Params, tau=None, rnd=None,
              max_tries=10000):
    A = sk["pk"]["A"]
    tau = TAU_BY_K[params.k] if tau is None else tau
    bl = beta_lat(params, tau)
    mu = hash_xof(b"\x02sig5-mu" + sk["pk_hash"] + msg, 32)
    seed = mu if rnd is None else hash_xof(b"\x02sig5-rnd" + mu + rnd, 32)
    for kappa in range(max_tries):
        y = _mask_vec5(seed + b"\x02sig5-kappa" + kappa.to_bytes(4, "little"),
                       params.k, params.n)
        w = mat_vec_mul(A, y, params.q)
        w1 = [high_bits5(c) for poly in w for c in poly]
        c_tilde = _challenge_hash5(mu, w1)
        c_poly = sample_poly5(c_tilde, params.n, tau, params.q)
        z = [poly_add(yi, poly_mul_negacyclic(c_poly, si, params.q),
                      params.q) for yi, si in zip(y, sk["s"])]
        if any(norm_inf_poly(zi, params.q) > GAMMA1 - bl for zi in z):
            continue
        ce = [poly_mul_negacyclic(c_poly, ei, params.q) for ei in sk["e"]]
        hints = []
        off = 0
        for wi, ci in zip(w, ce):
            for pos, sgn in make_hints5(wi, ci):
                hints.append((off + pos, sgn))
            off += params.n
        wprime_self = [[(a - b) % params.q for a, b in zip(p, c)]
                       for p, c in zip(w, ce)]
        assert use_hints5(flatten(wprime_self), hints) == w1, \
            "sign self-check: hint recovery"
        return {"c_tilde": c_tilde, "c_poly": c_poly, "z": z, "hints": hints,
                "w": w, "w1": w1, "mu": mu, "kappa": kappa, "tau": tau}
    raise RuntimeError("sig5 sign failed rejection loop")


def sig5_verify(pk, msg: bytes, sig, params: Params, tau=None):
    A = pk["A"]
    tau = TAU_BY_K[params.k] if tau is None else tau
    bl = beta_lat(params, tau)
    pk_hash = _pk_hash5(pk, params)
    mu = hash_xof(b"\x02sig5-mu" + pk_hash + msg, 32)
    c_tilde = sig["c_tilde"]
    if len(c_tilde) != 32:
        return False, "ctilde length"
    c_poly = sample_poly5(c_tilde, params.n, tau, params.q)
    z, hints = sig["z"], sig["hints"]
    ntot = params.k * params.n
    prev = -1
    for pos, sgn in hints:
        if not (0 <= pos < ntot) or sgn not in (-1, 1) or pos <= prev:
            return False, "hints canonical"
        prev = pos
    if any(norm_inf_poly(zi, params.q) > GAMMA1 - bl for zi in z):
        return False, "z range"
    Az = mat_vec_mul(A, z, params.q)
    cb = [poly_mul_negacyclic(c_poly, bi, params.q) for bi in pk["b"]]
    wprime = [poly_sub(a, b_, params.q) for a, b_ in zip(Az, cb)]
    w1got = use_hints5(flatten(wprime), hints)
    c2 = _challenge_hash5(mu, w1got)
    if c2 != c_tilde:
        return False, "challenge binding"
    return True, "ok"


# ---------------- wire (frozen serializer, consumed by c/sig5.c) ----------

def sig5_serialize(sig, params: Params):
    wire = bytearray()
    wire += sig["c_tilde"]
    for poly in sig["z"]:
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


def sig5_deserialize(wire, params: Params):
    off = 0
    if len(wire) < 32:
        return None, "short"
    sig = {"c_tilde": wire[0:32]}
    off = 32
    z = []
    for _ in range(params.k):
        poly, cents, off, ok = unpack_z18(wire, off)
        if not ok:
            return None, "z 18-bit"
        z.append(poly)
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
    # Canonical hint padding: unused high bits of the final sign byte
    # MUST be zero.  Otherwise a padding-bit flip yields a second accepted
    # encoding (K20 red-team sUF/signature-uniqueness finding).
    if nh % 8 and (sbytes[-1] & (0xFF << (nh % 8))):
        return None, "hints padding"
    hints = []
    prev = -1
    for i, pos in enumerate(positions):
        if pos >= params.k * params.n or pos <= prev:
            return None, "hints canonical"
        prev = pos
        sgn = 1 if (sbytes[i >> 3] >> (i & 7)) & 1 else -1
        hints.append((pos, sgn))
    sig["z"] = z
    sig["hints"] = hints
    return sig, None


def sig5_size_bytes(params: Params, nhints: int):
    z = params.k * N * Z_BITS // 8
    return 32 + z + 2 + 2 * nhints + (nhints + 7) // 8
