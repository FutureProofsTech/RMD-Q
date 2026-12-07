/* RMD-Q-SIG v5 implementation (see sig5.h). Byte-exact C port of
 * ref/rmdq_sig5.py; every domain string, draw order, and packing below
 * is part of the frozen contract pinned by
 * tests/kat_sig5_{512,768,1024}.json (K16.3). No MQ leg: no seed_P, no
 * P triples, no py/h/z_mq/c_scalar anywhere (P0.2 removal). */
#include <string.h>
#include "sig5.h"
#include "rmdq.h"
#include "blake3.h"
#include "ntt32.h"

#define N 256
#define KMAX 4
#define ETAS 2
#define Q5L 8380417L
#define GAMMA1L (1L << 17)
#define GAMMA2L 95232L
#define ALPHA5L 190464L
#define M_HIGH 45
#define MAXTRIES 10000

static const unsigned char DOM_A[] = "\x00sig5-a";
static const unsigned char DOM_PK[] = "\x00sig5-pk";
static const unsigned char DOM_MU[] = "\x02sig5-mu";
static const unsigned char DOM_RND[] = "\x02sig5-rnd";
static const unsigned char DOM_KAPPA[] = "\x02sig5-kappa";
static const unsigned char DOM_MASK[] = "\x02sig5-mask";
static const unsigned char DOM_CPOLY[] = "\x02sig5-cpoly";
static const unsigned char DOM_C[] = "\x02sig5-c";

#define DL(x) ((int)(sizeof(x) - 1))
#define Q5U ((unsigned long)Q5L)

static int tau5(int k) {
    return k == 2 ? 39 : (k == 3 ? 49 : (k == 4 ? 60 : -1));
}

/* ---------------- rounding (ML-DSA gamma2 split), Python-mirrored ------- */

static long low_bits5(unsigned long r) {
    long x = (long)(r % Q5U);
    return (long)(((unsigned long)x + (unsigned long)GAMMA2L) %
                  (unsigned long)ALPHA5L) - GAMMA2L;
}

static int high_bits5(unsigned long r) {
    long rr = (long)(r % Q5U);
    return (int)((rr - low_bits5(r)) / ALPHA5L);
}

/* ---------------- centered helpers -------------------------------------- */

static unsigned long rq(long x) {
    x %= Q5L;
    if (x < 0) x += Q5L;
    return (unsigned long)x;
}

static long cent5(unsigned long v) {
    long c = (long)v;
    return c <= Q5L / 2 ? c : c - Q5L;
}

static long norm_inf5(const unsigned long *v, int n) {
    long m = 0, cc;
    int i;
    for (i = 0; i < n; i++) {
        cc = cent5(v[i]);
        if (cc < 0) cc = -cc;
        if (cc > m) m = cc;
    }
    return m;
}

/* ---------------- packing ------------------------------------------------ */

static void pack23(unsigned char *out, const unsigned long *v, int n) {
    int i, o = 0;
    for (i = 0; i < n; i++) {
        out[o++] = (unsigned char)(v[i] & 0xFF);
        out[o++] = (unsigned char)((v[i] >> 8) & 0xFF);
        out[o++] = (unsigned char)((v[i] >> 16) & 0xFF);
    }
}

static void unpack23(const unsigned char *in, int n, unsigned long *v) {
    int i;
    for (i = 0; i < n; i++)
        v[i] = (unsigned long)in[3 * i] |
               ((unsigned long)in[3 * i + 1] << 8) |
               ((unsigned long)in[3 * i + 2] << 16);
}

/* 18-bit centered packing, 4 coeffs -> 9 bytes LE (72-bit word). Byte-wise
 * (NOT a single 72-bit accumulator: that overflows u64 at shift 54). */
static void pack_z18(unsigned char *out, const unsigned long *poly) {
    int g, o = 0;
    for (g = 0; g < N; g += 4) {
        unsigned long u0 = (unsigned long)(cent5(poly[g]) + GAMMA1L);
        unsigned long u1 = (unsigned long)(cent5(poly[g + 1]) + GAMMA1L);
        unsigned long u2 = (unsigned long)(cent5(poly[g + 2]) + GAMMA1L);
        unsigned long u3 = (unsigned long)(cent5(poly[g + 3]) + GAMMA1L);
        out[o++] = (unsigned char)(u0 & 0xFF);
        out[o++] = (unsigned char)((u0 >> 8) & 0xFF);
        out[o++] = (unsigned char)(((u0 >> 16) | (u1 << 2)) & 0xFF);
        out[o++] = (unsigned char)((u1 >> 6) & 0xFF);
        out[o++] = (unsigned char)(((u1 >> 14) | (u2 << 4)) & 0xFF);
        out[o++] = (unsigned char)((u2 >> 4) & 0xFF);
        out[o++] = (unsigned char)(((u2 >> 12) | (u3 << 6)) & 0xFF);
        out[o++] = (unsigned char)((u3 >> 2) & 0xFF);
        out[o++] = (unsigned char)((u3 >> 10) & 0xFF);
    }
}

/* Inverse of pack_z18; fields are exact 18-bit, so the Python >= 2^18
 * check is unreachable by construction (kept there for symmetry only). */
static void unpack_z18(const unsigned char *in, unsigned long *poly,
                       long *cents) {
    int g, o = 0;
    for (g = 0; g < N; g += 4) {
        const unsigned char *b = in + o;
        unsigned long u0 = (unsigned long)b[0] |
                           ((unsigned long)b[1] << 8) |
                           (((unsigned long)b[2] & 0x03UL) << 16);
        unsigned long u1 = ((unsigned long)b[2] >> 2) |
                           ((unsigned long)b[3] << 6) |
                           (((unsigned long)b[4] & 0x0FUL) << 14);
        unsigned long u2 = ((unsigned long)b[4] >> 4) |
                           ((unsigned long)b[5] << 4) |
                           (((unsigned long)b[6] & 0x3FUL) << 12);
        unsigned long u3 = ((unsigned long)b[6] >> 6) |
                           ((unsigned long)b[7] << 2) |
                           ((unsigned long)b[8] << 10);
        unsigned long u[4];
        int s;
        u[0] = u0;
        u[1] = u1;
        u[2] = u2;
        u[3] = u3;
        o += 9;
        for (s = 0; s < 4; s++) {
            cents[g + s] = (long)u[s] - GAMMA1L;
            poly[g + s] = rq(cents[g + s]);
        }
    }
}

/* ---------------- streams (frozen v5 disciplines) ------------------------ */

static void expand_a5(const unsigned char *seedA, int k,
                      unsigned long *A) {
    static unsigned char buf[3 * N + 16];
    unsigned char in[DL(DOM_A) + 16 + 2 + 4];
    int i, j, ctr, cnt, o;
    memcpy(in, DOM_A, DL(DOM_A));
    memcpy(in + DL(DOM_A), seedA, 16);
    for (i = 0; i < k; i++) {
        for (j = 0; j < k; j++) {
            unsigned long *dst = A + (i * k + j) * N;
            in[DL(DOM_A) + 16] = (unsigned char)i;
            in[DL(DOM_A) + 17] = (unsigned char)j;
            cnt = 0;
            for (ctr = 0; cnt < N; ctr++) {
                in[DL(DOM_A) + 18] = (unsigned char)(ctr & 0xFF);
                in[DL(DOM_A) + 19] = (unsigned char)((ctr >> 8) & 0xFF);
                in[DL(DOM_A) + 20] = (unsigned char)((ctr >> 16) & 0xFF);
                in[DL(DOM_A) + 21] = (unsigned char)((ctr >> 24) & 0xFF);
                rmdq_blake3_xof(buf, 3 * N + 16, in,
                                (unsigned long)(DL(DOM_A) + 22));
                for (o = 0; o + 3 <= 3 * N + 16 && cnt < N; o += 3) {
                    unsigned long v = (unsigned long)buf[o] |
                                      ((unsigned long)buf[o + 1] << 8) |
                                      ((unsigned long)buf[o + 2] << 16);
                    v &= 0x7FFFFFUL;
                    if (v < Q5U) dst[cnt++] = v;
                }
            }
        }
    }
}

/* key47 = seed32 || DOM_KAPPA || le32(kappa) (47 bytes), mirroring the
 * Python call mask_vec5(seed + b"\x02sig5-kappa" + kappa.to_bytes(4)). */
static void mask_vec5_out(const unsigned char *key47, int k,
                          unsigned long *y) {
    static unsigned char buf[3 * KMAX * N + 16];
    unsigned char in[DL(DOM_MASK) + 47];
    unsigned long len = (unsigned long)(3 * k * N + 16);
    int i;
    unsigned long o = 0;
    memcpy(in, DOM_MASK, DL(DOM_MASK));
    memcpy(in + DL(DOM_MASK), key47, 47);
    rmdq_prf_stream(buf, len, in, (unsigned long)(DL(DOM_MASK) + 47));
    for (i = 0; i < k * N; i++) {
        unsigned long u = (unsigned long)buf[o] |
                          ((unsigned long)buf[o + 1] << 8) |
                          ((unsigned long)buf[o + 2] << 16);
        o += 3;
        u &= 0x3FFFFUL;
        y[i] = rq((long)u - (GAMMA1L - 1L));
    }
}

static void sample_poly5(const unsigned char *ctilde, int tau,
                         unsigned long *c) {
    static unsigned char buf[64];
    unsigned char in[DL(DOM_CPOLY) + 32 + 4];
    unsigned char seen[N];
    int i, block, o, cnt = 0;
    for (i = 0; i < N; i++) {
        c[i] = 0;
        seen[i] = 0;
    }
    memcpy(in, DOM_CPOLY, DL(DOM_CPOLY));
    memcpy(in + DL(DOM_CPOLY), ctilde, 32);
    for (block = 0; cnt < tau; block++) {
        int p = DL(DOM_CPOLY) + 32;
        in[p] = (unsigned char)(block & 0xFF);
        in[p + 1] = (unsigned char)((block >> 8) & 0xFF);
        in[p + 2] = (unsigned char)((block >> 16) & 0xFF);
        in[p + 3] = (unsigned char)((block >> 24) & 0xFF);
        rmdq_prf_stream(buf, 64, in, (unsigned long)(p + 4));
        for (o = 0; o + 1 < 64 && cnt < tau; o += 2) {
            int pos = buf[o];
            if (seen[pos]) continue;
            seen[pos] = 1;
            c[pos] = (buf[o + 1] % 2 == 0) ? 1UL
                                           : (unsigned long)(Q5L - 1);
            cnt++;
        }
    }
}

static void challenge_hash5(unsigned char out[32], const unsigned char *mu,
                            const unsigned long *w1flat, int k) {
    static unsigned char w1p[KMAX * 256];
    static unsigned char in[DL(DOM_C) + 32 + KMAX * 192];
    int g, n = 0;
    for (g = 0; g < k * N; g += 4) {
        unsigned long long v = (unsigned long long)w1flat[g] |
            ((unsigned long long)w1flat[g + 1] << 6) |
            ((unsigned long long)w1flat[g + 2] << 12) |
            ((unsigned long long)w1flat[g + 3] << 18);
        w1p[n++] = (unsigned char)(v & 0xFF);
        w1p[n++] = (unsigned char)((v >> 8) & 0xFF);
        w1p[n++] = (unsigned char)((v >> 16) & 0xFF);
    }
    memcpy(in, DOM_C, DL(DOM_C));
    memcpy(in + DL(DOM_C), mu, 32);
    memcpy(in + DL(DOM_C) + 32, w1p, (size_t)(k * 192));
    rmdq_blake3_xof(out, 32, in, (unsigned long)(DL(DOM_C) + 32 + k * 192));
}

static void pk_hash5(unsigned char out[32], const unsigned char *seedA,
                     const unsigned long *b, int kN) {
    static unsigned char in[DL(DOM_PK) + 16 + 3 * KMAX * 256];
    int i, o;
    memcpy(in, DOM_PK, DL(DOM_PK));
    memcpy(in + DL(DOM_PK), seedA, 16);
    o = DL(DOM_PK) + 16;
    for (i = 0; i < kN; i++) {
        unsigned long v = b[i] % Q5U;
        in[o + 3 * i] = (unsigned char)(v & 0xFF);
        in[o + 3 * i + 1] = (unsigned char)((v >> 8) & 0xFF);
        in[o + 3 * i + 2] = (unsigned char)((v >> 16) & 0xFF);
    }
    rmdq_blake3_xof(out, 32, in, (unsigned long)(o + 3 * kN));
}

/* ---------------- hints -------------------------------------------------- */

static int make_hints5(const unsigned long *w, const unsigned long *ce,
                       int *pos, int *sgn, int *n_out) {
    int i, n = 0;
    for (i = 0; i < N; i++) {
        int h1 = high_bits5(w[i]);
        int h2 = high_bits5(rq((long)w[i] - (long)ce[i]));
        int d = (h1 - h2 + M_HIGH) % M_HIGH;
        if (d == 1) {
            pos[n] = i;
            sgn[n] = 1;
            n++;
        } else if (d == M_HIGH - 1) {
            pos[n] = i;
            sgn[n] = -1;
            n++;
        } else if (d != 0) {
            return -1;
        }
    }
    *n_out = n;
    return 0;
}

/* ---------------- key/wire parsing --------------------------------------- */

static int parse_pk5(const unsigned char *pk, int k, unsigned char *seedA,
                     unsigned long *b) {
    int kN = k * N, i;
    memcpy(seedA, pk, 16);
    unpack23(pk + 16, kN, b);
    for (i = 0; i < kN; i++)
        if (b[i] >= Q5U) return -1;
    return 0;
}

/* ---------------- wire serializer ---------------------------------------- */

static int ser5(unsigned char *out, const unsigned char *ct,
                const unsigned long *z, int k, const int *hp,
                const int *hs, int nh) {
    int i, o = 32;
    memcpy(out, ct, 32);
    for (i = 0; i < k; i++) {
        pack_z18(out + o, z + i * N);
        o += 576;
    }
    out[o++] = (unsigned char)(nh & 0xFF);
    out[o++] = (unsigned char)((nh >> 8) & 0xFF);
    for (i = 0; i < nh; i++) {
        out[o++] = (unsigned char)(hp[i] & 0xFF);
        out[o++] = (unsigned char)((hp[i] >> 8) & 0xFF);
    }
    {
        int nb = (nh + 7) / 8;
        for (i = 0; i < nb; i++) out[o + i] = 0;
        for (i = 0; i < nh; i++)
            if (hs[i] == 1) out[o + (i >> 3)] |= (unsigned char)(1 << (i & 7));
        o += nb;
    }
    return o;
}

/* Parse + canonicality-check the wire. Returns 0 ok (-1 reject) and fills
 * ctilde/z (packed) / zc (centered) / hint positions and signs. */
static int de5(const unsigned char *sig, int siglen, int k,
               unsigned char *ct, unsigned long *z, long *zc,
               int *hp, int *hs, int *nh_out) {
    int kN = k * N, i, off = 32, nh, prev;
    if (siglen < 32) return -1;
    memcpy(ct, sig, 32);
    if (siglen < off + k * 576 + 2) return -1;
    for (i = 0; i < k; i++) {
        unpack_z18(sig + off, z + i * N, zc + i * N);
        off += 576;
    }
    nh = (int)sig[off] | ((int)sig[off + 1] << 8);
    off += 2;
    if (nh > kN) return -1;
    if (siglen != off + 2 * nh + (nh + 7) / 8) return -1;
    prev = -1;
    for (i = 0; i < nh; i++) {
        int pos = (int)sig[off] | ((int)sig[off + 1] << 8);
        off += 2;
        if (pos >= kN || pos <= prev) return -1;
        prev = pos;
        hp[i] = pos;
    }
    {
        int nb = (nh + 7) / 8;
        /* Canonical hint padding: the unused high bits of the final sign
         * byte are part of the wire and MUST be zero.  Without this check
         * flipping a padding bit yields a second accepted encoding (sUF /
         * signature-uniqueness break, K20 red-team). */
        if ((nh & 7) != 0 &&
            (sig[off + nb - 1] &
             (unsigned char)(0xFF << (nh & 7))) != 0)
            return -1;
        for (i = 0; i < nh; i++)
            hs[i] = ((sig[off + (i >> 3)] >> (i & 7)) & 1) ? 1 : -1;
        off += nb;
    }
    *nh_out = nh;
    return 0;
}

/* ---------------- public API --------------------------------------------- */

int rmdq_sig5_pklen(int k) {
    return 16 + 3 * k * N;
}

int rmdq_sig5_sklen(int k) {
    return 6 * k * N + rmdq_sig5_pklen(k);
}

int rmdq_sig5_siglen_max(int k) {
    int kN = k * N;
    return 32 + k * 576 + 2 + 2 * kN + (kN + 7) / 8;
}

int rmdq_sig5_keygen(int k, int w, int eta_e,
                     const unsigned char *seedA,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long su[KMAX * N], eu[KMAX * N];
    static int s[KMAX * N], e[KMAX * N];
    int kN, i, nonce, nnz;
    if (k < 2 || k > KMAX) return -1;
    if (w <= 0 || w > N || eta_e < 1 || eta_e > ETAS) return -1;
    kN = k * N;
    expand_a5(seedA, k, A);
    for (nonce = 0; nonce < 16; nonce++) {
        unsigned char rb[3 * N], si[18];
        memcpy(si, seedS, 16);
        si[16] = (unsigned char)nonce;
        nnz = 0;
        for (i = 0; i < k; i++) {
            si[17] = (unsigned char)i;
            rmdq_prf_stream(rb, 3 * N, si, 18);
            rmdq_sample_sparse_ct(rb, N, (int)Q5L, ETAS, w, s + i * N);
        }
        for (i = 0; i < kN; i++)
            if (s[i] % (int)Q5L != 0) nnz++;
        if (nnz >= 2) break;
    }
    if (nonce >= 16) return -1;
    for (i = 0; i < k; i++) {
        unsigned char rb[3 * N], si[18];
        memcpy(si, seedS, 16);
        si[16] = 1;
        si[17] = (unsigned char)i;
        rmdq_prf_stream(rb, 3 * N, si, 18);
        rmdq_sample_sparse_ct(rb, N, (int)Q5L, eta_e, N, e + i * N);
    }
    for (i = 0; i < kN; i++) {
        su[i] = (unsigned long)s[i];
        eu[i] = (unsigned long)e[i];
    }
    for (i = 0; i < k; i++) {
        unsigned long tmp[N];
        int jj, cc;
        for (cc = 0; cc < N; cc++) b[i * N + cc] = 0;
        for (jj = 0; jj < k; jj++) {
            rmdq32_polymul(tmp, A + (i * k + jj) * N, su + jj * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = b[i * N + cc] + tmp[cc];
                if (v >= Q5U) v -= Q5U;
                b[i * N + cc] = v;
            }
        }
        for (cc = 0; cc < N; cc++) {
            unsigned long v = b[i * N + cc] + eu[i * N + cc];
            if (v >= Q5U) v -= Q5U;
            b[i * N + cc] = v;
        }
    }
    memcpy(pk, seedA, 16);
    pack23(pk + 16, b, kN);
    pack23(sk, su, kN);
    pack23(sk + 3 * kN, eu, kN);
    memcpy(sk + 6 * kN, pk, (size_t)rmdq_sig5_pklen(k));
    return 0;
}

int rmdq_sig5_sign(int k, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long s[KMAX * N], e[KMAX * N];
    static unsigned long y[KMAX * N], w[KMAX * N], z[KMAX * N];
    static unsigned long ce[KMAX * N], cpoly[N], w1flat[KMAX * N];
    static int hp[KMAX * N], hs[KMAX * N];
    static unsigned char mubuf[DL(DOM_MU) + 32 + RMDQ_SIG5_MAXMSG];
    static unsigned char rndbuf[DL(DOM_RND) + 32 + 32];
    unsigned char pk_hash[32], mu[32], seed[32], ct[32];
    unsigned char seedA[16], key47[47];
    const unsigned char *pk;
    int kN, i, j, tau, kappa, nh;
    long bl;
    if (k < 1 || k > KMAX) return -1;
    if (msglen < 0 || msglen > RMDQ_SIG5_MAXMSG) return -1;
    tau = tau5(k);
    if (tau < 0) return -1;
    kN = k * N;
    pk = sk + 6 * kN;
    unpack23(sk, kN, s);
    unpack23(sk + 3 * kN, kN, e);
    for (i = 0; i < kN; i++)
        if (s[i] >= Q5U || e[i] >= Q5U) return -1;
    if (parse_pk5(pk, k, seedA, b) != 0) return -1;
    expand_a5(seedA, k, A);
    pk_hash5(pk_hash, seedA, b, kN);
    memcpy(mubuf, DOM_MU, DL(DOM_MU));
    memcpy(mubuf + DL(DOM_MU), pk_hash, 32);
    memcpy(mubuf + DL(DOM_MU) + 32, msg, (size_t)msglen);
    rmdq_blake3_xof(mu, 32, mubuf, (unsigned long)(DL(DOM_MU) + 32 + msglen));
    if (rnd_or_null) {
        memcpy(rndbuf, DOM_RND, DL(DOM_RND));
        memcpy(rndbuf + DL(DOM_RND), mu, 32);
        memcpy(rndbuf + DL(DOM_RND) + 32, rnd_or_null, 32);
        rmdq_blake3_xof(seed, 32, rndbuf, (unsigned long)(DL(DOM_RND) + 64));
    } else {
        memcpy(seed, mu, 32);
    }
    bl = (long)tau * ETAS;
    for (kappa = 0; kappa < MAXTRIES; kappa++) {
        memcpy(key47, seed, 32);
        memcpy(key47 + 32, DOM_KAPPA, DL(DOM_KAPPA));
        key47[43] = (unsigned char)(kappa & 0xFF);
        key47[44] = (unsigned char)((kappa >> 8) & 0xFF);
        key47[45] = (unsigned char)((kappa >> 16) & 0xFF);
        key47[46] = (unsigned char)((kappa >> 24) & 0xFF);
        mask_vec5_out(key47, k, y);
        for (i = 0; i < k; i++) {
            unsigned long tmp[N];
            int jj, cc;
            for (cc = 0; cc < N; cc++) w[i * N + cc] = 0;
            for (jj = 0; jj < k; jj++) {
                rmdq32_polymul(tmp, A + (i * k + jj) * N, y + jj * N);
                for (cc = 0; cc < N; cc++) {
                    unsigned long v = w[i * N + cc] + tmp[cc];
                    if (v >= Q5U) v -= Q5U;
                    w[i * N + cc] = v;
                }
            }
        }
        for (i = 0; i < kN; i++)
            w1flat[i] = (unsigned long)high_bits5(w[i]);
        challenge_hash5(ct, mu, w1flat, k);
        sample_poly5(ct, tau, cpoly);
        for (i = 0; i < k; i++) {
            unsigned long tmp[N];
            int cc;
            rmdq32_polymul(tmp, cpoly, s + i * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = y[i * N + cc] + tmp[cc];
                if (v >= Q5U) v -= Q5U;
                z[i * N + cc] = v;
            }
        }
        if (norm_inf5(z, kN) > GAMMA1L - bl) continue;
        nh = 0;
        for (i = 0; i < k; i++) {
            int npos[N], nsg[N], np;
            rmdq32_polymul(ce + i * N, cpoly, e + i * N);
            if (make_hints5(w + i * N, ce + i * N, npos, nsg, &np) != 0)
                return -1;
            for (j = 0; j < np; j++) {
                hp[nh] = i * N + npos[j];
                hs[nh] = nsg[j];
                nh++;
            }
        }
        *siglen_out = ser5(sig, ct, z, k, hp, hs, nh);
        return 0;
    }
    return -1;
}

int rmdq_sig5_verify(int k, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long z[KMAX * N], cpoly[N];
    static unsigned long w[KMAX * N], w1flat[KMAX * N];
    static long zc[KMAX * N];
    static int hp[KMAX * N], hs[KMAX * N];
    static unsigned char mubuf[DL(DOM_MU) + 32 + RMDQ_SIG5_MAXMSG];
    unsigned char pk_hash[32], mu[32], ct[32], c2[32];
    unsigned char seedA[16];
    int kN, i, tau, nh, diff;
    long bl;
    if (k < 1 || k > KMAX) return 0;
    if (msglen < 0 || msglen > RMDQ_SIG5_MAXMSG) return 0;
    tau = tau5(k);
    if (tau < 0) return 0;
    kN = k * N;
    if (parse_pk5(pk, k, seedA, b) != 0) return 0;
    if (de5(sig, siglen, k, ct, z, zc, hp, hs, &nh) != 0) return 0;
    bl = (long)tau * ETAS;
    /* range check FIRST (the P0 fix; v3 had no bound here) */
    for (i = 0; i < kN; i++) {
        long a = zc[i] < 0 ? -zc[i] : zc[i];
        if (a > GAMMA1L - bl) return 0;
    }
    expand_a5(seedA, k, A);
    for (i = 0; i < k; i++) {
        unsigned long tmp[N];
        int jj, cc;
        for (cc = 0; cc < N; cc++) w[i * N + cc] = 0;
        for (jj = 0; jj < k; jj++) {
            rmdq32_polymul(tmp, A + (i * k + jj) * N, z + jj * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = w[i * N + cc] + tmp[cc];
                if (v >= Q5U) v -= Q5U;
                w[i * N + cc] = v;
            }
        }
    }
    sample_poly5(ct, tau, cpoly);
    for (i = 0; i < k; i++) {
        unsigned long cb[N];
        int cc;
        rmdq32_polymul(cb, cpoly, b + i * N);
        for (cc = 0; cc < N; cc++) {
            unsigned long v = w[i * N + cc];
            unsigned long wp = v >= cb[cc] ? v - cb[cc]
                                           : v + Q5U - cb[cc];
            w1flat[i * N + cc] = (unsigned long)high_bits5(wp);
        }
    }
    for (i = 0; i < nh; i++)
        w1flat[hp[i]] = (unsigned long)
            (((int)w1flat[hp[i]] + hs[i] + M_HIGH) % M_HIGH);
    pk_hash5(pk_hash, seedA, b, kN);
    memcpy(mubuf, DOM_MU, DL(DOM_MU));
    memcpy(mubuf + DL(DOM_MU), pk_hash, 32);
    memcpy(mubuf + DL(DOM_MU) + 32, msg, (size_t)msglen);
    rmdq_blake3_xof(mu, 32, mubuf, (unsigned long)(DL(DOM_MU) + 32 + msglen));
    challenge_hash5(c2, mu, w1flat, k);
    diff = 0;
    for (i = 0; i < 32; i++) diff |= (int)(c2[i] ^ ct[i]);
    return diff == 0;
}
