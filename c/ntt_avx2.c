/* AVX2 NTT backend for (q=3329, n=256). x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise), and the TU
 * must be compiled with -mavx2 (see Makefile: x86_64 only, m4-check
 * untouched). Dispatch in ntt.h selects these when __AVX2__ is defined.
 *
 * Arithmetic: exact 32/64-bit Barrett (MU=20158, SHIFT=26), value-preserving
 * drop-in for the scalar _ct twins -- all KATs and selftest equivalence
 * checks prove byte-identical outputs. All ops are data-independent
 * integer SIMD (no table lookups, no branches on secrets).
 *
 * Barrett-AVX2 design (all inputs < q < 2^12, products < 2^24):
 *   full 64-bit products via mul_epu32 even+odd dance, then t = p*MU>>26
 *   via 16-bit split (exact in 32-bit lanes), r = p - t*Q in 32-bit range,
 *   two masked corrections. ~20 uops per 8 butterflies.
 */
#ifdef __AVX2__
#include <immintrin.h>
#include "ntt.h"
#include "rmdq.h"
#include "ntt_tables.h"

#define Q 3329
#define NTT_MU 20158

/* Barrett-reduce 8 lanes: v = 8x32b values < 2^24 times broadcast z < 2^12.
 * Returns 8x32b in [0,Q). Exact: matches scalar barrett_u32 bit-for-bit. */
/* Barrett-reduce 8 lanes: v = 8x32b values < 2^24 times broadcast z < 2^12.
 * Returns 8x32b in [0,Q). Exact: matches scalar barrett_u32 bit-for-bit.
 * Layout note: even/odd products live in separate 64-bit-lane vectors;
 * each side is reduced independently and the odd side is shifted down
 * (srli_epi64 32) BEFORE the 32-bit blend -- blending unshifted 64-bit
 * lanes would take zeroes (caught by selftest avx2-equiv, fixed). */
static __m256i barrett8_side(__m256i p) {
    __m256i mu = _mm256_set1_epi32(NTT_MU);
    __m256i qv = _mm256_set1_epi32(Q);
    /* 64-bit Q for the corrections below: set1_epi64x gives [Q,0] per
     * 64-bit lane. (Using the 32-bit broadcast here would subtract Q
     * from the high half too -- caught by selftest avx2-equiv, fixed.) */
    __m256i q64 = _mm256_set1_epi64x(Q);
    __m256i m16 = _mm256_set1_epi32(0xFFFF);
    __m256i l, h, t, tq, r, m;
    /* t = p*MU>>26 via 16-bit split (exact: l*MU < 2^31, h*MU < 2^23) */
    l = _mm256_and_si256(p, m16);
    h = _mm256_srli_epi64(p, 16);
    t = _mm256_add_epi32(_mm256_srli_epi32(_mm256_mullo_epi32(l, mu), 26),
                         _mm256_srli_epi32(_mm256_mullo_epi32(h, mu), 10));
    /* r = p - t*Q (t < 2^13 so t*Q < 2^25: exact 32-bit) */
    tq = _mm256_mullo_epi32(t, qv);
    r = _mm256_sub_epi64(p, tq);
    /* two masked corrections (verified max 1 needed, same as scalar) */
    m = _mm256_cmpgt_epi64(r, _mm256_set1_epi64x(Q - 1));
    r = _mm256_sub_epi64(r, _mm256_and_si256(m, q64));
    m = _mm256_cmpgt_epi64(r, _mm256_set1_epi64x(Q - 1));
    r = _mm256_sub_epi64(r, _mm256_and_si256(m, q64));
    return r;
}

static __m256i barrett8(__m256i v, __m256i z) {
    __m256i e, o, xs, re, ro;
    e = _mm256_mul_epu32(v, z);
    xs = _mm256_shuffle_epi32(v, 0xB1);
    o = _mm256_mul_epu32(xs, z);
    re = barrett8_side(e);
    ro = barrett8_side(o);
    /* odd results sit in even 32-bit lanes; swap adjacent pairs so the
     * 0xAA blend takes result bits from both sides (garbage halves land
     * in even lanes, discarded by the blend) */
    ro = _mm256_shuffle_epi32(ro, 0xB1);
    return _mm256_blend_epi32(re, ro, 0xAA);
}

/* x in (-Q,Q) -> [0,Q), 8 lanes: x += Q & (x>>31) */
static __m256i add_q8(__m256i x) {
    __m256i qv = _mm256_set1_epi32(Q);
    return _mm256_add_epi32(x, _mm256_and_si256(qv, _mm256_srai_epi32(x, 31)));
}

/* x in [0,2Q) -> [0,Q), 8 lanes: x -= Q & (x>=Q) */
static __m256i sub_q8(__m256i x) {
    __m256i qv = _mm256_set1_epi32(Q);
    __m256i m = _mm256_cmpgt_epi32(x, _mm256_set1_epi32(Q - 1));
    return _mm256_sub_epi32(x, _mm256_and_si256(m, qv));
}

/* scalar masked helpers for tails (branch-free, same as ntt.c twins) */
static int add_q_m(int x) {
    x += Q & (x >> 31);
    return x;
}
static int sub_q_m(int x) {
    x -= Q & -((x >= Q) ? 1 : 0);
    return x;
}

void rmdq_ntt_fwd_avx2(int *a) {
    int len, start, j, k = 1;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < 256; start += 2 * len) {
            __m256i zeta = _mm256_set1_epi32(RMDQ_FWT[k++]);
            int jend = start + len - 7;
            for (j = start; j < jend; j += 8) {
                __m256i aj = _mm256_loadu_si256((__m256i *)(a + j));
                __m256i ah = _mm256_loadu_si256((__m256i *)(a + j + len));
                __m256i t = barrett8(ah, zeta);
                _mm256_storeu_si256((__m256i *)(a + j + len),
                                    add_q8(_mm256_sub_epi32(aj, t)));
                _mm256_storeu_si256((__m256i *)(a + j),
                                    sub_q8(_mm256_add_epi32(aj, t)));
            }
            for (; j < start + len; j++) {
                int tt = (int)_mm_cvtsi128_si32(
                    _mm256_castsi256_si128(barrett8(
                        _mm256_set1_epi32(a[j + len]), zeta)));
                a[j + len] = add_q_m(a[j] - tt);
                a[j] = sub_q_m(a[j] + tt);
            }
        }
    }
}

void rmdq_ntt_inv_avx2(int *a) {
    int lens[7], starts[7], li = 0;
    int len, L = 128;
    int k = 1, kk;
    while (L >= 2) { lens[li] = L; starts[li] = k; k += 128 / L; L >>= 1; li++; }
    for (li = 6; li >= 0; li--) {
        int B, bb, j;
        len = lens[li];
        B = 128 / len;
        for (bb = 0; bb < B; bb++) {
            __m256i zi = _mm256_set1_epi32(RMDQ_ZINVW[starts[li] + bb]);
            int base = bb * 2 * len, bend = base + len - 7;
            for (j = base; j < bend; j += 8) {
                __m256i u = _mm256_loadu_si256((__m256i *)(a + j));
                __m256i v = _mm256_loadu_si256((__m256i *)(a + j + len));
                __m256i s = sub_q8(_mm256_add_epi32(u, v));
                __m256i d = add_q8(_mm256_sub_epi32(u, v));
                _mm256_storeu_si256((__m256i *)(a + j), s);
                _mm256_storeu_si256((__m256i *)(a + j + len), barrett8(d, zi));
            }
            for (; j < base + len; j++) {
                int u = a[j], v = a[j + len];
                int s = sub_q_m(u + v), d = add_q_m(u - v);
                a[j] = s;
                a[j + len] = (int)_mm_cvtsi128_si32(
                    _mm256_castsi256_si128(barrett8(_mm256_set1_epi32(d), zi)));
            }
        }
    }
    {
        __m256i ninv = _mm256_set1_epi32(RMDQ_NINV128);
        int j;
        for (j = 0; j < 256; j += 8) {
            _mm256_storeu_si256((__m256i *)(a + j),
                                barrett8(_mm256_loadu_si256((__m256i *)(a + j)), ninv));
        }
    }
    (void)kk;
}

/* local scalar Barrett (branchless twin of ntt.c barrett_u32, same MU) */
static int barrett_s(unsigned long x) {
    unsigned long t = (x * NTT_MU) >> 26;
    unsigned long r = x - t * Q;
    unsigned long m;
    m = 0UL - (r >= Q ? 1UL : 0UL);
    r -= Q & m;
    m = 0UL - (r >= Q ? 1UL : 0UL);
    r -= Q & m;
    return (int)r;
}

void rmdq_poly_mul_ntt_avx2(const int *a, const int *b, int *out, int n, int q) {
    int fa[256], fb[256];
    int i;
    if (n != 256 || q != Q) {
        rmdq_poly_mul_ct(a, b, out, n, q);
        return;
    }
    for (i = 0; i < 256; i++) { fa[i] = a[i]; fb[i] = b[i]; }
    rmdq_ntt_fwd_avx2(fa);
    rmdq_ntt_fwd_avx2(fb);
    for (i = 0; i < 128; i++) {
        int p1 = barrett_s((unsigned long)fa[2*i] * (unsigned long)fb[2*i]);
        int p2 = barrett_s((unsigned long)fa[2*i+1] * (unsigned long)fb[2*i+1]);
        int p3 = barrett_s((unsigned long)p2 * (unsigned long)RMDQ_ZP[i]);
        int p4 = barrett_s((unsigned long)fa[2*i] * (unsigned long)fb[2*i+1]);
        int p5 = barrett_s((unsigned long)fa[2*i+1] * (unsigned long)fb[2*i]);
        fa[2*i] = sub_q_m(p1 + p3);
        fa[2*i+1] = sub_q_m(p4 + p5);
    }
    rmdq_ntt_inv_avx2(fa);
    for (i = 0; i < 256; i++) out[i] = fa[i];
}

/* Mat-vec via AVX2 NTT: identical body to rmdq_mat_vec_mul_ntt_ct with
 * avx2 transforms and local Barrett/masked helpers. Own 24KB static
 * workspace mirror (single-threaded, same discipline as ntt.c). */
static int avx_ws[16 * 256 + 4 * 256 + 4 * 256];

void rmdq_mat_vec_mul_ntt_avx2(const int *A, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > 4) {
        rmdq_mat_vec_mul_ct(A, s, out, p);
        return;
    }
    {
        int *Ahat = avx_ws, *shat = avx_ws + 16 * 256, *ohat = avx_ws + 16 * 256 + 4 * 256;
        int i, j, t;
        for (i = 0; i < p->k; i++)
            for (j = 0; j < p->k; j++) {
                int tmp[256];
                for (t = 0; t < 256; t++) tmp[t] = A[(i * p->k + j) * 256 + t];
                rmdq_ntt_fwd_avx2(tmp);
                for (t = 0; t < 256; t++) Ahat[(i * p->k + j) * 256 + t] = tmp[t];
            }
        for (j = 0; j < p->k; j++) {
            int tmp[256];
            for (t = 0; t < 256; t++) tmp[t] = s[j * 256 + t];
            rmdq_ntt_fwd_avx2(tmp);
            for (t = 0; t < 256; t++) shat[j * 256 + t] = tmp[t];
        }
        for (i = 0; i < p->k; i++) {
            int acc[256];
            for (t = 0; t < 256; t++) acc[t] = 0;
            for (j = 0; j < p->k; j++) {
                int k2;
                for (k2 = 0; k2 < 128; k2++) {
                    int a0 = Ahat[(i * p->k + j) * 256 + 2 * k2];
                    int a1 = Ahat[(i * p->k + j) * 256 + 2 * k2 + 1];
                    int b0 = shat[j * 256 + 2 * k2];
                    int b1 = shat[j * 256 + 2 * k2 + 1];
                    int p1 = barrett_s((unsigned long)a0 * (unsigned long)b0);
                    int p2 = barrett_s((unsigned long)a1 * (unsigned long)b1);
                    int p3 = barrett_s((unsigned long)p2 * (unsigned long)RMDQ_ZP[k2]);
                    int p4 = barrett_s((unsigned long)a0 * (unsigned long)b1);
                    int p5 = barrett_s((unsigned long)a1 * (unsigned long)b0);
                    int c0 = sub_q_m(p1 + p3);
                    int c1 = sub_q_m(p4 + p5);
                    acc[2 * k2] = sub_q_m(acc[2 * k2] + c0);
                    acc[2 * k2 + 1] = sub_q_m(acc[2 * k2 + 1] + c1);
                }
            }
            for (t = 0; t < 256; t++) ohat[i * 256 + t] = acc[t];
            rmdq_ntt_inv_avx2(ohat + i * 256);
            for (t = 0; t < 256; t++) out[i * 256 + t] = ohat[i * 256 + t];
        }
    }
}

#endif /* __AVX2__ */
