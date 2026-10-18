/* RMD-Q-SIG v4 implementation (see sig4.h). Byte-exact C port of
 * ref/rmdq_sig4.py; every domain string, draw order, and packing below is
 * part of the frozen contract pinned by tests/kat_sig4_{512,768,1024}.json
 * (G4.2). Planted-P stream mirror is duplicated from rmdq_api.c (static
 * there; duplicated here so the v3 file stays frozen and this module is
 * standalone-auditable). */
#include <string.h>
#include "sig4.h"
#include "rmdq.h"
#include "blake3.h"
#include "ntt32.h"

#define N 256
#define KMAX 4
#define ETAS 2
#define Q4L 8380417L
#define GAMMA1L (1L << 17)
#define GAMMA2L 95232L
#define ALPHA4L 190464L
#define M_HIGH 45
#define MAXTRIES 10000

static const unsigned char DOM_A[] = "\x00sig4-a";
static const unsigned char DOM_PK[] = "\x00sig4-pk";
static const unsigned char DOM_MU[] = "\x02sig4-mu";
static const unsigned char DOM_RND[] = "\x02sig4-rnd";
static const unsigned char DOM_KAPPA[] = "\x02sig4-kappa";
static const unsigned char DOM_MASK[] = "\x02sig4-mask";
static const unsigned char DOM_CPOLY[] = "\x02sig4-cpoly";
static const unsigned char DOM_C[] = "\x02sig4-c";
static const unsigned char DOM_PY[] = "\x02sig4-py";
static const unsigned char DOM_CSCAL[] = "\x02sig4-cscal";

#define DL(x) ((int)(sizeof(x) - 1))
#define Q4U ((unsigned long)Q4L)

static int tau4(int k) {
    return k == 2 ? 39 : (k == 3 ? 49 : (k == 4 ? 60 : -1));
}

/* ---------------- rounding (ML-DSA gamma2 split), Python-mirrored ------- */

static long low_bits4(unsigned long r) {
    long x = (long)(r % Q4U);
    return (long)(((unsigned long)x + (unsigned long)GAMMA2L) %
                  (unsigned long)ALPHA4L) - GAMMA2L;
}

static int high_bits4(unsigned long r) {
    long rr = (long)(r % Q4U);
    return (int)((rr - low_bits4(r)) / ALPHA4L);
}

/* ---------------- centered helpers -------------------------------------- */

static unsigned long rq(long x) {
    x %= Q4L;
    if (x < 0) x += Q4L;
    return (unsigned long)x;
}

static long cent4(unsigned long v) {
    long c = (long)v;
    return c <= Q4L / 2 ? c : c - Q4L;
}

static long norm_inf4(const unsigned long *v, int n) {
    long m = 0, cc;
    int i;
    for (i = 0; i < n; i++) {
        cc = cent4(v[i]);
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

/* Wire h/j values: 3-byte LE read (validation is the caller's job). */
static unsigned long get23(const unsigned char *in) {
    return (unsigned long)in[0] | ((unsigned long)in[1] << 8) |
           ((unsigned long)in[2] << 16);
}

/* 18-bit centered packing, 4 coeffs -> 9 bytes LE (72-bit word). Byte-wise
 * (NOT a single 72-bit accumulator: that overflows u64 at shift 54). */
static void pack_z18(unsigned char *out, const unsigned long *poly) {
    int g, o = 0;
    for (g = 0; g < N; g += 4) {
        unsigned long u0 = (unsigned long)(cent4(poly[g]) + GAMMA1L);
        unsigned long u1 = (unsigned long)(cent4(poly[g + 1]) + GAMMA1L);
        unsigned long u2 = (unsigned long)(cent4(poly[g + 2]) + GAMMA1L);
        unsigned long u3 = (unsigned long)(cent4(poly[g + 3]) + GAMMA1L);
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

/* P triples: per term 3B LE coefficient (< q), 2B LE vi, 2B LE vj. */
static void pack_tri4(unsigned char *out, const int *T, int ntrip) {
    int i, o = 0;
    for (i = 0; i < ntrip; i++) {
        unsigned long c = (unsigned long)T[3 * i];
        unsigned long vi = (unsigned long)T[3 * i + 1];
        unsigned long vj = (unsigned long)T[3 * i + 2];
        out[o++] = (unsigned char)(c & 0xFF);
        out[o++] = (unsigned char)((c >> 8) & 0xFF);
        out[o++] = (unsigned char)((c >> 16) & 0xFF);
        out[o++] = (unsigned char)(vi & 0xFF);
        out[o++] = (unsigned char)((vi >> 8) & 0xFF);
        out[o++] = (unsigned char)(vj & 0xFF);
        out[o++] = (unsigned char)((vj >> 8) & 0xFF);
    }
}

static int unpack_tri4(const unsigned char *in, int ntrip, int kN, int *T) {
    int i, o = 0;
    for (i = 0; i < ntrip; i++) {
        unsigned long c = (unsigned long)in[o] |
                          ((unsigned long)in[o + 1] << 8) |
                          ((unsigned long)in[o + 2] << 16);
        unsigned long vi = (unsigned long)in[o + 3] |
                           ((unsigned long)in[o + 4] << 8);
        unsigned long vj = (unsigned long)in[o + 5] |
                           ((unsigned long)in[o + 6] << 8);
        o += 7;
        if (c >= Q4U || vi >= (unsigned long)kN || vj >= (unsigned long)kN)
            return -1;
        T[3 * i] = (int)c;
        T[3 * i + 1] = (int)vi;
        T[3 * i + 2] = (int)vj;
    }
    return 0;
}

/* ---------------- MQ evaluation + linear opening ------------------------- */

static void eval4(const int *P, const unsigned long *x, int t, int m,
                  unsigned long *out) {
    int e, i;
    for (e = 0; e < t; e++) {
        unsigned long long acc = 0;
        const int *T = P + e * m * 3;
        for (i = 0; i < m; i++) {
            unsigned long long c = (unsigned long long)T[3 * i];
            unsigned long long p =
                (unsigned long long)x[T[3 * i + 1]] *
                (unsigned long long)x[T[3 * i + 2]] %
                (unsigned long long)Q4L;
            acc = (acc + c * p) % (unsigned long long)Q4L;
        }
        out[e] = (unsigned long)acc;
    }
}

static void linear4(const int *P, const unsigned long *y,
                    const unsigned long *s, int t, int m,
                    unsigned long *out) {
    int e, i;
    for (e = 0; e < t; e++) {
        unsigned long long acc = 0;
        const int *T = P + e * m * 3;
        for (i = 0; i < m; i++) {
            unsigned long long c = (unsigned long long)T[3 * i];
            unsigned long long t1 =
                (unsigned long long)y[T[3 * i + 1]] *
                (unsigned long long)s[T[3 * i + 2]] %
                (unsigned long long)Q4L;
            unsigned long long t2 =
                (unsigned long long)y[T[3 * i + 2]] *
                (unsigned long long)s[T[3 * i + 1]] %
                (unsigned long long)Q4L;
            acc = (acc + c * ((t1 + t2) % (unsigned long long)Q4L)) %
                  (unsigned long long)Q4L;
        }
        out[e] = (unsigned long)acc;
    }
}

/* ---------------- planted-P stream (q = 8380417 twin) ------------------- */

typedef struct {
    unsigned char seed[16];
    unsigned long ctr;
    unsigned char buf[128];
    int len, pos;
} sig4_stream;

static void stream_init(sig4_stream *st, const unsigned char *seed) {
    memcpy(st->seed, seed, 16);
    st->ctr = 0;
    st->len = 0;
    st->pos = 0;
}

static void stream_refill(sig4_stream *st, int need) {
    unsigned char in[11 + 16 + 4];
    while (st->len - st->pos < need) {
        int keep = st->len - st->pos, i;
        for (i = 0; i < keep; i++) st->buf[i] = st->buf[st->pos + i];
        st->len = keep;
        st->pos = 0;
        memcpy(in, "planted-mqs", 11);
        memcpy(in + 11, st->seed, 16);
        in[27] = (unsigned char)(st->ctr & 0xFF);
        in[28] = (unsigned char)((st->ctr >> 8) & 0xFF);
        in[29] = (unsigned char)((st->ctr >> 16) & 0xFF);
        in[30] = (unsigned char)((st->ctr >> 24) & 0xFF);
        rmdq_prf_stream(st->buf + st->len, 64, in, 31);
        st->len += 64;
        st->ctr++;
    }
}

static int stream_bitlen(int n) {
    int k = 0;
    while ((1 << k) <= n && k < 31) k++;
    return k;
}

static int stream_randrange(sig4_stream *st, int n) {
    int k = stream_bitlen(n), nbytes = (k + 7) / 8, b;
    unsigned long v, mask;
    if (n <= 0 || nbytes > 4) return -1;
    mask = (k >= 32) ? 0xFFFFFFFFUL : ((1UL << k) - 1);
    for (;;) {
        stream_refill(st, nbytes);
        v = 0;
        for (b = 0; b < nbytes; b++)
            v |= (unsigned long)st->buf[st->pos + b] << (8 * b);
        st->pos += nbytes;
        v &= mask;
        if ((long)v < n) return (int)v;
    }
}

static unsigned long modpow4(unsigned long base, unsigned long exp,
                             unsigned long mod) {
    unsigned long long r = 1, b = base % mod;
    while (exp) {
        if (exp & 1) r = r * b % (unsigned long long)mod;
        b = b * b % (unsigned long long)mod;
        exp >>= 1;
    }
    return (unsigned long)r;
}

/* Plant t homogeneous-quadratic equations around s_flat (len kN); same
 * draw discipline as ref/rmdq_planted.py plant_mq_stream at q = 2^23-2^22+1.
 * triples flat: eq e occupies [e*m*3, (e+1)*m*3). Returns 0 ok. */
static int plant4(const unsigned char *seedP, const int *s_flat, int kN,
                  int t, int m, int *triples) {
    sig4_stream st;
    int e, i;
    stream_init(&st, seedP);
    for (e = 0; e < t; e++) {
        int sup_vi[16], sup_vj[16], n_try = 0;
        int fix0, fix1, slot, *T = triples + e * m * 3;
        if (m > 16) return -1;
        for (i = 0; i < m - 1; i++) {
            sup_vi[i] = stream_randrange(&st, kN);
            sup_vj[i] = stream_randrange(&st, kN);
            if (sup_vi[i] < 0 || sup_vj[i] < 0) return -1;
        }
        {
            static int nz[1024];
            int nnz = 0, a, b;
            for (i = 0; i < kN; i++)
                if (s_flat[i] % (int)Q4L != 0) nz[nnz++] = i;
            if (nnz < 2) return -1;
            a = stream_randrange(&st, nnz);
            b = stream_randrange(&st, nnz);
            if (a < 0 || b < 0) return -1;
            fix0 = nz[a];
            fix1 = nz[b];
        }
        slot = stream_randrange(&st, m);
        if (slot < 0) return -1;
        for (;;) {
            int free_[16], j;
            unsigned long long rest = 0;
            int allzero = 1;
            n_try++;
            for (i = 0; i < m - 1; i++) {
                free_[i] = stream_randrange(&st, (int)Q4L);
                if (free_[i] < 0) return -1;
            }
            for (i = 0; i < m - 1; i++) {
                unsigned long long ev =
                    (unsigned long long)s_flat[sup_vi[i]] *
                    (unsigned long long)s_flat[sup_vj[i]] %
                    (unsigned long long)Q4L;
                if (ev != 0) allzero = 0;
                rest = (rest + (unsigned long long)free_[i] * ev) %
                       (unsigned long long)Q4L;
            }
            if (allzero) {
                static int zeros[1024];
                int nzero = 0, j0, j1, ipos, cf;
                for (i = 0; i < kN; i++)
                    if (s_flat[i] % (int)Q4L == 0) zeros[nzero++] = i;
                for (i = 0; i < m - 1; i++) {
                    T[3 * i] = free_[i];
                    T[3 * i + 1] = sup_vi[i];
                    T[3 * i + 2] = sup_vj[i];
                }
                if (nzero > 0) {
                    int r0 = stream_randrange(&st, nzero);
                    if (r0 < 0) return -1;
                    j0 = zeros[r0];
                    j1 = stream_randrange(&st, kN);
                    ipos = stream_randrange(&st, m);
                    cf = stream_randrange(&st, (int)Q4L);
                    if (j1 < 0 || ipos < 0 || cf < 0) return -1;
                    for (j = m - 1; j > ipos; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * ipos] = cf;
                    T[3 * ipos + 1] = j0;
                    T[3 * ipos + 2] = j1;
                } else {
                    int ipos0 = stream_randrange(&st, m);
                    if (ipos0 < 0) return -1;
                    for (j = m - 1; j > ipos0; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * ipos0] = 0;
                    T[3 * ipos0 + 1] = 0;
                    T[3 * ipos0 + 2] = 0;
                }
                break;
            } else {
                unsigned long long fev =
                    (unsigned long long)s_flat[fix0] *
                    (unsigned long long)s_flat[fix1] %
                    (unsigned long long)Q4L;
                long c_fix =
                    (long)(((unsigned long long)(Q4L - (long)rest) *
                            (unsigned long long)modpow4(
                                (unsigned long)fev,
                                (unsigned long)(Q4L - 2), Q4U)) %
                           (unsigned long long)Q4L);
                if (c_fix != 0 || n_try >= 16) {
                    for (i = 0; i < m - 1; i++) {
                        T[3 * i] = free_[i];
                        T[3 * i + 1] = sup_vi[i];
                        T[3 * i + 2] = sup_vj[i];
                    }
                    for (j = m - 1; j > slot; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * slot] = (int)c_fix;
                    T[3 * slot + 1] = fix0;
                    T[3 * slot + 2] = fix1;
                    break;
                }
            }
        }
    }
    return 0;
}

/* ---------------- streams (frozen v4 disciplines) ------------------------ */

static void expand_a4(const unsigned char *seedA, int k,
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
                    if (v < Q4U) dst[cnt++] = v;
                }
            }
        }
    }
}

/* key47 = seed32 || DOM_KAPPA || le32(kappa) (47 bytes), mirroring the
 * Python call mask_vec4(seed + b"\x02sig4-kappa" + kappa.to_bytes(4)). */
static void mask_vec4_out(const unsigned char *key47, int k,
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

static void sample_poly4(const unsigned char *ctilde, int tau,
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
                                           : (unsigned long)(Q4L - 1);
            cnt++;
        }
    }
}

static int cscal4(const unsigned char *ctilde) {
    unsigned char in[DL(DOM_CSCAL) + 32], out[2];
    memcpy(in, DOM_CSCAL, DL(DOM_CSCAL));
    memcpy(in + DL(DOM_CSCAL), ctilde, 32);
    rmdq_blake3_xof(out, 2, in, (unsigned long)(DL(DOM_CSCAL) + 32));
    return (int)(((unsigned long)out[0] |
                  ((unsigned long)out[1] << 8)) % 2) + 1;
}

static void challenge_hash4(unsigned char out[32], const unsigned char *mu,
                            const unsigned long *w1flat, int k,
                            const unsigned long *pv, int t) {
    static unsigned char pybuf[DL(DOM_PY) + 3 * 16 * 256];
    static unsigned char w1p[KMAX * 256];
    static unsigned char in[DL(DOM_C) + 32 + KMAX * 192 + 32];
    unsigned char hpy[32];
    int i, g, n = 0;
    memcpy(pybuf, DOM_PY, DL(DOM_PY));
    for (i = 0; i < t; i++) {
        unsigned long v = pv[i] % Q4U;
        pybuf[DL(DOM_PY) + 3 * i] = (unsigned char)(v & 0xFF);
        pybuf[DL(DOM_PY) + 3 * i + 1] = (unsigned char)((v >> 8) & 0xFF);
        pybuf[DL(DOM_PY) + 3 * i + 2] = (unsigned char)((v >> 16) & 0xFF);
    }
    rmdq_blake3_xof(hpy, 32, pybuf, (unsigned long)(DL(DOM_PY) + 3 * t));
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
    memcpy(in + DL(DOM_C) + 32 + k * 192, hpy, 32);
    rmdq_blake3_xof(out, 32, in,
                    (unsigned long)(DL(DOM_C) + 32 + k * 192 + 32));
}

static void pk_hash4(unsigned char out[32], const unsigned char *seedA,
                     const unsigned char *seedP, const unsigned long *b,
                     int kN) {
    static unsigned char in[DL(DOM_PK) + 16 + 16 + 3 * KMAX * 256];
    int i, o;
    memcpy(in, DOM_PK, DL(DOM_PK));
    memcpy(in + DL(DOM_PK), seedA, 16);
    memcpy(in + DL(DOM_PK) + 16, seedP, 16);
    o = DL(DOM_PK) + 32;
    for (i = 0; i < kN; i++) {
        unsigned long v = b[i] % Q4U;
        in[o + 3 * i] = (unsigned char)(v & 0xFF);
        in[o + 3 * i + 1] = (unsigned char)((v >> 8) & 0xFF);
        in[o + 3 * i + 2] = (unsigned char)((v >> 16) & 0xFF);
    }
    rmdq_blake3_xof(out, 32, in, (unsigned long)(o + 3 * kN));
}

/* ---------------- hints -------------------------------------------------- */

static int make_hints4(const unsigned long *w, const unsigned long *ce,
                       int *pos, int *sgn, int *n_out) {
    int i, n = 0;
    for (i = 0; i < N; i++) {
        int h1 = high_bits4(w[i]);
        int h2 = high_bits4(rq((long)w[i] - (long)ce[i]));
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

static int parse_pk4(const unsigned char *pk, int k, int t, int m,
                     unsigned char *seedA, unsigned char *seedP,
                     unsigned long *b, int *T) {
    int kN = k * N, i;
    memcpy(seedA, pk, 16);
    memcpy(seedP, pk + 16, 16);
    unpack23(pk + 32, kN, b);
    for (i = 0; i < kN; i++)
        if (b[i] >= Q4U) return -1;
    if (unpack_tri4(pk + 32 + 3 * kN, t * m, kN, T) != 0) return -1;
    return 0;
}

/* ---------------- wire serializer ---------------------------------------- */

static int ser4(unsigned char *out, const unsigned char *ct,
                const unsigned long *h, int t, const unsigned long *zl,
                const unsigned long *zm, int k, const int *hp,
                const int *hs, int nh) {
    int i, o = 32;
    memcpy(out, ct, 32);
    for (i = 0; i < t; i++) {
        unsigned long v = h[i] % Q4U;
        out[o++] = (unsigned char)(v & 0xFF);
        out[o++] = (unsigned char)((v >> 8) & 0xFF);
        out[o++] = (unsigned char)((v >> 16) & 0xFF);
    }
    for (i = 0; i < k; i++) {
        pack_z18(out + o, zl + i * N);
        o += 576;
    }
    for (i = 0; i < k; i++) {
        pack_z18(out + o, zm + i * N);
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
 * ctilde/h/zl/zm (centered packed) / hint positions and signs. */
static int de4(const unsigned char *sig, int siglen, int k, int t,
               unsigned char *ct, unsigned long *h, unsigned long *zl,
               unsigned long *zm, long *zlc, long *zmc, int *hp, int *hs,
               int *nh_out) {
    int kN = k * N, i, off = 32, nh, prev;
    if (siglen < 32) return -1;
    memcpy(ct, sig, 32);
    for (i = 0; i < t; i++) {
        unsigned long hv = get23(sig + off);
        off += 3;
        if (hv >= Q4U) return -1;
        h[i] = hv;
    }
    if (siglen < off + 2 * k * 576 + 2) return -1;
    for (i = 0; i < k; i++) {
        unpack_z18(sig + off, zl + i * N, zlc + i * N);
        off += 576;
    }
    for (i = 0; i < k; i++) {
        unpack_z18(sig + off, zm + i * N, zmc + i * N);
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
    for (i = 0; i < nh; i++)
        hs[i] = ((sig[off + (i >> 3)] >> (i & 7)) & 1) ? 1 : -1;
    off += (nh + 7) / 8;
    *nh_out = nh;
    return 0;
}

/* ---------------- public API --------------------------------------------- */

int rmdq_sig4_pklen(int k, int t, int m) {
    return 32 + 3 * k * N + 7 * t * m;
}

int rmdq_sig4_sklen(int k, int t, int m) {
    return 6 * k * N + rmdq_sig4_pklen(k, t, m);
}

int rmdq_sig4_keygen(int k, int t, int m, int w, int eta_e,
                     const unsigned char *seedA, const unsigned char *seedP,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long su[KMAX * N], eu[KMAX * N], chk[16];
    static int s[KMAX * N], e[KMAX * N], P[16 * 16 * 3];
    int kN, i, nonce, nnz;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return -1;
    if (w <= 0 || eta_e < 1 || eta_e > ETAS) return -1;
    kN = k * N;
    expand_a4(seedA, k, A);
    for (nonce = 0; nonce < 16; nonce++) {
        unsigned char rb[3 * N], si[18];
        memcpy(si, seedS, 16);
        si[16] = (unsigned char)nonce;
        nnz = 0;
        for (i = 0; i < k; i++) {
            si[17] = (unsigned char)i;
            rmdq_prf_stream(rb, 3 * N, si, 18);
            rmdq_sample_sparse_ct(rb, N, (int)Q4L, ETAS, w, s + i * N);
        }
        for (i = 0; i < kN; i++)
            if (s[i] % (int)Q4L != 0) nnz++;
        if (nnz >= 2) break;
    }
    if (nonce >= 16) return -1;
    for (i = 0; i < k; i++) {
        unsigned char rb[3 * N], si[18];
        memcpy(si, seedS, 16);
        si[16] = 1;
        si[17] = (unsigned char)i;
        rmdq_prf_stream(rb, 3 * N, si, 18);
        rmdq_sample_sparse_ct(rb, N, (int)Q4L, eta_e, N, e + i * N);
    }
    if (plant4(seedP, s, kN, t, m, P) != 0) return -1;
    for (i = 0; i < kN; i++) su[i] = (unsigned long)s[i];
    eval4(P, su, t, m, chk);
    for (i = 0; i < t; i++)
        if (chk[i] != 0) return -1;
    for (i = 0; i < kN; i++) eu[i] = (unsigned long)e[i];
    for (i = 0; i < k; i++) {
        unsigned long tmp[N];
        int jj, cc;
        for (cc = 0; cc < N; cc++) b[i * N + cc] = 0;
        for (jj = 0; jj < k; jj++) {
            rmdq32_polymul(tmp, A + (i * k + jj) * N, su + jj * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = b[i * N + cc] + tmp[cc];
                if (v >= Q4U) v -= Q4U;
                b[i * N + cc] = v;
            }
        }
        for (cc = 0; cc < N; cc++) {
            unsigned long v = b[i * N + cc] + eu[i * N + cc];
            if (v >= Q4U) v -= Q4U;
            b[i * N + cc] = v;
        }
    }
    memcpy(pk, seedA, 16);
    memcpy(pk + 16, seedP, 16);
    pack23(pk + 32, b, kN);
    pack_tri4(pk + 32 + 3 * kN, P, t * m);
    pack23(sk, su, kN);
    pack23(sk + 3 * kN, eu, kN);
    memcpy(sk + 6 * kN, pk, (size_t)rmdq_sig4_pklen(k, t, m));
    return 0;
}

int rmdq_sig4_sign(int k, int t, int m, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long s[KMAX * N], e[KMAX * N];
    static unsigned long y[KMAX * N], w[KMAX * N], zl[KMAX * N];
    static unsigned long zm[KMAX * N], ce[KMAX * N], cpoly[N];
    static unsigned long h[16], py[16], w1flat[KMAX * N];
    static int P[16 * 16 * 3], hp[KMAX * N], hs[KMAX * N];
    static unsigned char mubuf[DL(DOM_MU) + 32 + RMDQ_SIG4_MAXMSG];
    static unsigned char rndbuf[DL(DOM_RND) + 32 + 32];
    unsigned char pk_hash[32], mu[32], seed[32], ct[32];
    unsigned char seedA[16], seedP[16], key47[47];
    const unsigned char *pk;
    int kN, i, j, tau, kappa, nh, csc;
    long bl, bm;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return -1;
    if (msglen < 0 || msglen > RMDQ_SIG4_MAXMSG) return -1;
    tau = tau4(k);
    if (tau < 0) return -1;
    kN = k * N;
    pk = sk + 6 * kN;
    unpack23(sk, kN, s);
    unpack23(sk + 3 * kN, kN, e);
    for (i = 0; i < kN; i++)
        if (s[i] >= Q4U || e[i] >= Q4U) return -1;
    if (parse_pk4(pk, k, t, m, seedA, seedP, b, P) != 0) return -1;
    expand_a4(seedA, k, A);
    pk_hash4(pk_hash, seedA, seedP, b, kN);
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
    bm = 2L * ETAS;
    for (kappa = 0; kappa < MAXTRIES; kappa++) {
        memcpy(key47, seed, 32);
        memcpy(key47 + 32, DOM_KAPPA, DL(DOM_KAPPA));
        key47[43] = (unsigned char)(kappa & 0xFF);
        key47[44] = (unsigned char)((kappa >> 8) & 0xFF);
        key47[45] = (unsigned char)((kappa >> 16) & 0xFF);
        key47[46] = (unsigned char)((kappa >> 24) & 0xFF);
        mask_vec4_out(key47, k, y);
        for (i = 0; i < k; i++) {
            unsigned long tmp[N];
            int jj, cc;
            for (cc = 0; cc < N; cc++) w[i * N + cc] = 0;
            for (jj = 0; jj < k; jj++) {
                rmdq32_polymul(tmp, A + (i * k + jj) * N, y + jj * N);
                for (cc = 0; cc < N; cc++) {
                    unsigned long v = w[i * N + cc] + tmp[cc];
                    if (v >= Q4U) v -= Q4U;
                    w[i * N + cc] = v;
                }
            }
        }
        eval4(P, y, t, m, py);
        for (i = 0; i < kN; i++)
            w1flat[i] = (unsigned long)high_bits4(w[i]);
        challenge_hash4(ct, mu, w1flat, k, py, t);
        sample_poly4(ct, tau, cpoly);
        csc = cscal4(ct);
        for (i = 0; i < k; i++) {
            unsigned long tmp[N];
            int cc;
            rmdq32_polymul(tmp, cpoly, s + i * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = y[i * N + cc] + tmp[cc];
                if (v >= Q4U) v -= Q4U;
                zl[i * N + cc] = v;
            }
            for (cc = 0; cc < N; cc++) {
                unsigned long cs = (unsigned long)csc * s[i * N + cc];
                unsigned long v;
                if (cs >= Q4U) cs -= Q4U;
                v = y[i * N + cc] + cs;
                if (v >= Q4U) v -= Q4U;
                zm[i * N + cc] = v;
            }
        }
        if (norm_inf4(zl, kN) > GAMMA1L - bl) continue;
        if (norm_inf4(zm, kN) > GAMMA1L - bm) continue;
        linear4(P, y, s, t, m, h);
        nh = 0;
        for (i = 0; i < k; i++) {
            int npos[N], nsg[N], np;
            rmdq32_polymul(ce + i * N, cpoly, e + i * N);
            if (make_hints4(w + i * N, ce + i * N, npos, nsg, &np) != 0)
                return -1;
            for (j = 0; j < np; j++) {
                hp[nh] = i * N + npos[j];
                hs[nh] = nsg[j];
                nh++;
            }
        }
        *siglen_out = ser4(sig, ct, h, t, zl, zm, k, hp, hs, nh);
        return 0;
    }
    return -1;
}

int rmdq_sig4_verify(int k, int t, int m, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen) {
    static unsigned long A[KMAX * KMAX * N], b[KMAX * N];
    static unsigned long zl[KMAX * N], zm[KMAX * N], cpoly[N];
    static unsigned long w[KMAX * N], w1flat[KMAX * N];
    static unsigned long h[16], py[16], pz[16];
    static long zlc[KMAX * N], zmc[KMAX * N];
    static int P[16 * 16 * 3], hp[KMAX * N], hs[KMAX * N];
    static unsigned char mubuf[DL(DOM_MU) + 32 + RMDQ_SIG4_MAXMSG];
    unsigned char pk_hash[32], mu[32], ct[32], c2[32];
    unsigned char seedA[16], seedP[16];
    int kN, i, tau, nh, csc, diff;
    long bl, bm;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return 0;
    if (msglen < 0 || msglen > RMDQ_SIG4_MAXMSG) return 0;
    tau = tau4(k);
    if (tau < 0) return 0;
    kN = k * N;
    if (parse_pk4(pk, k, t, m, seedA, seedP, b, P) != 0) return 0;
    if (de4(sig, siglen, k, t, ct, h, zl, zm, zlc, zmc, hp, hs, &nh) != 0)
        return 0;
    bl = (long)tau * ETAS;
    bm = 2L * ETAS;
    /* range checks FIRST (the P0 fix; v3 had no bound here) */
    for (i = 0; i < kN; i++) {
        long a = zlc[i] < 0 ? -zlc[i] : zlc[i];
        if (a > GAMMA1L - bl) return 0;
    }
    for (i = 0; i < kN; i++) {
        long a = zmc[i] < 0 ? -zmc[i] : zmc[i];
        if (a > GAMMA1L - bm) return 0;
    }
    expand_a4(seedA, k, A);
    for (i = 0; i < k; i++) {
        unsigned long tmp[N];
        int jj, cc;
        for (cc = 0; cc < N; cc++) w[i * N + cc] = 0;
        for (jj = 0; jj < k; jj++) {
            rmdq32_polymul(tmp, A + (i * k + jj) * N, zl + jj * N);
            for (cc = 0; cc < N; cc++) {
                unsigned long v = w[i * N + cc] + tmp[cc];
                if (v >= Q4U) v -= Q4U;
                w[i * N + cc] = v;
            }
        }
    }
    sample_poly4(ct, tau, cpoly);
    csc = cscal4(ct);
    for (i = 0; i < k; i++) {
        unsigned long cb[N];
        int cc;
        rmdq32_polymul(cb, cpoly, b + i * N);
        for (cc = 0; cc < N; cc++) {
            unsigned long v = w[i * N + cc];
            unsigned long wp = v >= cb[cc] ? v - cb[cc]
                                           : v + Q4U - cb[cc];
            w1flat[i * N + cc] = (unsigned long)high_bits4(wp);
        }
    }
    for (i = 0; i < nh; i++)
        w1flat[hp[i]] = (unsigned long)
            (((int)w1flat[hp[i]] + hs[i] + M_HIGH) % M_HIGH);
    eval4(P, zm, t, m, pz);
    for (i = 0; i < t; i++)
        py[i] = rq((long)pz[i] - (long)csc * (long)h[i]);
    pk_hash4(pk_hash, seedA, seedP, b, kN);
    memcpy(mubuf, DOM_MU, DL(DOM_MU));
    memcpy(mubuf + DL(DOM_MU), pk_hash, 32);
    memcpy(mubuf + DL(DOM_MU) + 32, msg, (size_t)msglen);
    rmdq_blake3_xof(mu, 32, mubuf, (unsigned long)(DL(DOM_MU) + 32 + msglen));
    challenge_hash4(c2, mu, w1flat, k, py, t);
    diff = 0;
    for (i = 0; i < 32; i++) diff |= (int)(c2[i] ^ ct[i]);
    return diff == 0;
}
