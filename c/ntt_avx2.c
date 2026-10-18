/* AVX2 NTT backend for (q=3329, n=256). x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise), and the TU
 * must be compiled with -mavx2 (see Makefile: x86_64 only, m4-check
 * untouched). Dispatch in ntt.h selects these when __AVX2__ is defined.
 *
 * Arithmetic: exact Barrett (MU=20158, SHIFT=26), value-preserving
 * drop-in for the scalar _ct twins -- all KATs and selftest equivalence
 * checks prove byte-identical outputs. All ops are data-independent
 * integer SIMD (no table lookups, no branches on secrets).
 *
 * Barrett-AVX2 design (all inputs < q < 2^12, products < 2^24):
 *   8x32-bit products via vpmulld (one uop; no 64-bit lane dance needed
 *   because every product is < 2^24), then t = p*MU>>26 via 16-bit split
 *   (exact in 32-bit lanes: low16*MU < 2^31, high8*MU < 2^23), r = p - t*Q
 *   in 32-bit range, two masked 32-bit corrections. ~16 uops per 8 values.
 */
#ifdef __AVX2__
#include <immintrin.h>
#include "ntt.h"
#include "rmdq.h"
#include "ntt_tables.h"

#define Q 3329
#define NTT_MU 20158

/* Barrett-reduce 8 lanes: v = 8x32b values < Q (< 2^12) times broadcast
 * z < 2^12. Returns 8x32b in [0,Q). Exact: matches scalar barrett_u32
 * bit-for-bit (barrett8 output is the canonical representative p mod Q).
 *
 * K9: all four 32x32 products are done with vpmaddwd (16x16 signed
 * multiply-add, ~2x vpmulld throughput on Raptor Cove; measured in
 * k9-simd-bench.log). Exact because every operand is < 2^15 and each
 * 32-bit lane is [value, 0] in 16-bit view:
 *   p = madd(v, z)                    v*z < Q^2 < 2^24
 *   A = [l, h] with p = l + h*2^15    (l = p & 0x7FFF < 2^15, h < 2^9)
 *   t = madd(A,[mu,0])>>26 + madd(A,[0,mu])>>11
 *                                     l*mu < 2^30, h*mu < 2^24
 *   r = p - madd(t,[q,0])             t < 2^14 so t*q < 2^26
 * The 15-bit split undershoots floor(p*MU/2^26) by at most 1 (fractional
 * parts < 2) and MU = 20158 < 2^26/Q undershoots floor(p/Q) by at most
 * 1 for p < 2^24, so r < 3Q and the K4.4-proven two masked corrections
 * (see docs/audit/barrett_bound.c) land r in [0,Q) canonically. */
static __m256i barrett8(__m256i v, __m256i z) {
    __m256i muw = _mm256_set1_epi32(NTT_MU);            /* 16-bit view [mu, 0] */
    __m256i muh = _mm256_set1_epi32((int)((unsigned)NTT_MU << 16)); /* [0, mu] */
    __m256i qw = _mm256_set1_epi32(Q);                  /* 16-bit view [q, 0] */
    __m256i qv = _mm256_set1_epi32(Q);
    __m256i qm1 = _mm256_set1_epi32(Q - 1);
    __m256i p, a, t, r, m;
    p = _mm256_madd_epi16(v, z);
    a = _mm256_or_si256(
            _mm256_and_si256(_mm256_slli_epi32(p, 1),
                             _mm256_set1_epi32((int)0xFFFF0000u)),
            _mm256_and_si256(p, _mm256_set1_epi32(0x7FFF)));
    t = _mm256_add_epi32(
            _mm256_srli_epi32(_mm256_madd_epi16(a, muw), 26),
            _mm256_srli_epi32(_mm256_madd_epi16(a, muh), 11));
    r = _mm256_sub_epi32(p, _mm256_madd_epi16(t, qw));
    m = _mm256_cmpgt_epi32(r, qm1);
    r = _mm256_sub_epi32(r, _mm256_and_si256(m, qv));
    m = _mm256_cmpgt_epi32(r, qm1);
    return _mm256_sub_epi32(r, _mm256_and_si256(m, qv));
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

/* K4.4: vectorized base-mul for one 8-coeff block (4 pairs), result
 * interleaved [c0,c1,c0,c1,...] canonical. Pairs live in 64-bit units
 * (lanes 2t,2t+1) because the NTT keeps them adjacent; Z holds the
 * per-pair zeta duplicated in both lanes. Chain (all operands < q so
 * every barrett8 argument product is < q^2 < 2^24 -- exactness domain):
 *   P  = barrett(A,B)          [a0b0, a1b1, ...]
 *   Y  = barrett(P,Z)          [r1z, r2z, ...] (even lane is junk, canonical)
 *   S  = swap64(Y)             puts r2z next to r1
 *   C0 = sub_q(P + S)          even lanes = a0b0 + a1b1*z
 *   R  = barrett(A, swap64(B)) [a0b1, a1b0, ...]
 *   C1 = sub_q(R + swap64(R))  both lanes = a0b1 + a1b0 (symmetric)
 *   result = blend(C0, C1, odd) */
static __m256i basemul8(__m256i A, __m256i B, __m256i Z) {
    __m256i Bs = _mm256_shuffle_epi32(B, 0xB1);
    __m256i P = barrett8(A, B);
    __m256i Y = barrett8(P, Z);
    __m256i S = _mm256_shuffle_epi32(Y, 0xB1);
    __m256i C0 = sub_q8(_mm256_add_epi32(P, S));
    __m256i R = barrett8(A, Bs);
    __m256i Rs = _mm256_shuffle_epi32(R, 0xB1);
    __m256i C1 = sub_q8(_mm256_add_epi32(R, Rs));
    return _mm256_blend_epi32(C0, C1, 0xAA);
}

/* acc = acc + basemul8(...) kept canonical (acc, result both < q) */
static __m256i basemul_acc8(__m256i acc, __m256i A, __m256i B, __m256i Z) {
    return sub_q8(_mm256_add_epi32(acc, basemul8(A, B, Z)));
}

/* zeta duplication: 4 consecutive zetas -> per-pair duplicated 8 lanes */
static const int ZDUP_LO[8] = { 0, 0, 1, 1, 2, 2, 3, 3 };
static const int ZDUP_HI[8] = { 4, 4, 5, 5, 6, 6, 7, 7 };

static __m256i zeta8(int k2base, const int *dup) {
    __m256i z = _mm256_loadu_si256((const __m256i *)(RMDQ_ZP + k2base));
    return _mm256_permutevar8x32_epi32(z, _mm256_loadu_si256((const __m256i *)dup));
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

/* K8 tail-layer kernels (len=4 and len=2). These two layers carry half of
 * all butterflies and the scalar tail dominated fwd/inv time; the merges
 * below process 2 blocks (len=4) or 4 blocks (len=2) per 8-lane vector
 * using exactly the same per-butterfly arithmetic (barrett8 / add_q8 /
 * sub_q8 are value-identical to the scalar tail's helpers). Zetas are the
 * same table entries in the same block order, so outputs are bit-identical
 * (differentially verified against the pre-K8 build). */

/* fwd len=4: blocks 2m,2m+1 share one vector: lo=[b0 j0..3 | b1 j0..3],
 * hi=[b0 j4..7 | b1 j4..7]; t = barrett(hi, z); hi' = addq(lo-t);
 * lo' = subq(lo+t). Z_b = RMDQ_FWT[32+b]. */
static void fwd_len4_avx2(int *a) {
    int m;
    for (m = 0; m < 16; m++) {
        int base = 16 * m;
        __m256i lo = _mm256_inserti128_si256(_mm256_castsi128_si256(
            _mm_loadu_si128((const __m128i *)(a + base))),
            _mm_loadu_si128((const __m128i *)(a + base + 8)), 1);
        __m256i hi = _mm256_inserti128_si256(_mm256_castsi128_si256(
            _mm_loadu_si128((const __m128i *)(a + base + 4))),
            _mm_loadu_si128((const __m128i *)(a + base + 12)), 1);
        __m256i z = _mm256_setr_epi32(RMDQ_FWT[32 + 2 * m], RMDQ_FWT[32 + 2 * m],
                                      RMDQ_FWT[32 + 2 * m], RMDQ_FWT[32 + 2 * m],
                                      RMDQ_FWT[32 + 2 * m + 1], RMDQ_FWT[32 + 2 * m + 1],
                                      RMDQ_FWT[32 + 2 * m + 1], RMDQ_FWT[32 + 2 * m + 1]);
        __m256i t = barrett8(hi, z);
        __m256i nlo = sub_q8(_mm256_add_epi32(lo, t));
        __m256i nhi = add_q8(_mm256_sub_epi32(lo, t));
        _mm_storeu_si128((__m128i *)(a + base), _mm256_castsi256_si128(nlo));
        _mm_storeu_si128((__m128i *)(a + base + 8), _mm256_extracti128_si256(nlo, 1));
        _mm_storeu_si128((__m128i *)(a + base + 4), _mm256_castsi256_si128(nhi));
        _mm_storeu_si128((__m128i *)(a + base + 12), _mm256_extracti128_si256(nhi, 1));
    }
}

/* fwd len=2: blocks 4m..4m+3 (16 coeffs) per vector; shuffle [0,1,4,5,
 * 2,3,6,7] + 128-lane split gathers lo=[a0,a1,a4,a5,a8,a9,a12,a13] and
 * hi=[a2,a3,a6,a7,a10,a11,a14,a15] (involution restores order).
 * Z_b = RMDQ_FWT[64+b]. */
static void fwd_len2_avx2(int *a) {
    const __m256i idx = _mm256_setr_epi32(0, 1, 4, 5, 2, 3, 6, 7);
    int m;
    for (m = 0; m < 16; m++) {
        int base = 16 * m;
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + base));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + base + 8));
        __m256i p0 = _mm256_permutevar8x32_epi32(v0, idx);
        __m256i p1 = _mm256_permutevar8x32_epi32(v1, idx);
        __m256i lo = _mm256_permute2x128_si256(p0, p1, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p0, p1, 0x31);
        __m256i z = _mm256_setr_epi32(RMDQ_FWT[64 + 4 * m], RMDQ_FWT[64 + 4 * m],
                                      RMDQ_FWT[64 + 4 * m + 1], RMDQ_FWT[64 + 4 * m + 1],
                                      RMDQ_FWT[64 + 4 * m + 2], RMDQ_FWT[64 + 4 * m + 2],
                                      RMDQ_FWT[64 + 4 * m + 3], RMDQ_FWT[64 + 4 * m + 3]);
        __m256i t = barrett8(hi, z);
        __m256i nlo = sub_q8(_mm256_add_epi32(lo, t));
        __m256i nhi = add_q8(_mm256_sub_epi32(lo, t));
        p0 = _mm256_permute2x128_si256(nlo, nhi, 0x20);
        p1 = _mm256_permute2x128_si256(nlo, nhi, 0x31);
        _mm256_storeu_si256((__m256i *)(a + base), _mm256_permutevar8x32_epi32(p0, idx));
        _mm256_storeu_si256((__m256i *)(a + base + 8), _mm256_permutevar8x32_epi32(p1, idx));
    }
}

/* inv len=2 (bb = 0..63, zi = RMDQ_ZINVW[64+bb]): same gather; per lane
 * lo' = subq(lo+hi); hi' = barrett(addq(lo-hi), z). */
static void inv_len2_avx2(int *a) {
    const __m256i idx = _mm256_setr_epi32(0, 1, 4, 5, 2, 3, 6, 7);
    int m;
    for (m = 0; m < 16; m++) {
        int base = 16 * m;
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(a + base));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(a + base + 8));
        __m256i p0 = _mm256_permutevar8x32_epi32(v0, idx);
        __m256i p1 = _mm256_permutevar8x32_epi32(v1, idx);
        __m256i lo = _mm256_permute2x128_si256(p0, p1, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p0, p1, 0x31);
        __m256i z = _mm256_setr_epi32(RMDQ_ZINVW[64 + 4 * m], RMDQ_ZINVW[64 + 4 * m],
                                      RMDQ_ZINVW[64 + 4 * m + 1], RMDQ_ZINVW[64 + 4 * m + 1],
                                      RMDQ_ZINVW[64 + 4 * m + 2], RMDQ_ZINVW[64 + 4 * m + 2],
                                      RMDQ_ZINVW[64 + 4 * m + 3], RMDQ_ZINVW[64 + 4 * m + 3]);
        {
            __m256i nlo = sub_q8(_mm256_add_epi32(lo, hi));
            __m256i nhi = barrett8(add_q8(_mm256_sub_epi32(lo, hi)), z);
            p0 = _mm256_permute2x128_si256(nlo, nhi, 0x20);
            p1 = _mm256_permute2x128_si256(nlo, nhi, 0x31);
            _mm256_storeu_si256((__m256i *)(a + base), _mm256_permutevar8x32_epi32(p0, idx));
            _mm256_storeu_si256((__m256i *)(a + base + 8), _mm256_permutevar8x32_epi32(p1, idx));
        }
    }
}

/* inv len=4 (bb = 0..31, zi = RMDQ_ZINVW[32+bb]): 2-block merge. */
static void inv_len4_avx2(int *a) {
    int m;
    for (m = 0; m < 16; m++) {
        int base = 16 * m;
        __m256i lo = _mm256_inserti128_si256(_mm256_castsi128_si256(
            _mm_loadu_si128((const __m128i *)(a + base))),
            _mm_loadu_si128((const __m128i *)(a + base + 8)), 1);
        __m256i hi = _mm256_inserti128_si256(_mm256_castsi128_si256(
            _mm_loadu_si128((const __m128i *)(a + base + 4))),
            _mm_loadu_si128((const __m128i *)(a + base + 12)), 1);
        __m256i z = _mm256_setr_epi32(RMDQ_ZINVW[32 + 2 * m], RMDQ_ZINVW[32 + 2 * m],
                                      RMDQ_ZINVW[32 + 2 * m], RMDQ_ZINVW[32 + 2 * m],
                                      RMDQ_ZINVW[32 + 2 * m + 1], RMDQ_ZINVW[32 + 2 * m + 1],
                                      RMDQ_ZINVW[32 + 2 * m + 1], RMDQ_ZINVW[32 + 2 * m + 1]);
        {
            __m256i nlo = sub_q8(_mm256_add_epi32(lo, hi));
            __m256i nhi = barrett8(add_q8(_mm256_sub_epi32(lo, hi)), z);
            _mm_storeu_si128((__m128i *)(a + base), _mm256_castsi256_si128(nlo));
            _mm_storeu_si128((__m128i *)(a + base + 8), _mm256_extracti128_si256(nlo, 1));
            _mm_storeu_si128((__m128i *)(a + base + 4), _mm256_castsi256_si128(nhi));
            _mm_storeu_si128((__m128i *)(a + base + 12), _mm256_extracti128_si256(nhi, 1));
        }
    }
}

void rmdq_ntt_fwd_avx2(int *a) {
    int len, start, j, k = 1;
    for (len = 128; len >= 8; len >>= 1) {
        for (start = 0; start < 256; start += 2 * len) {
            __m256i zeta = _mm256_set1_epi32(RMDQ_FWT[k++]);
            int j16 = start + len - 15;
            int jend = start + len - 7;
            j = start;
            for (; j < j16; j += 16) {
                __m256i aj0 = _mm256_loadu_si256((__m256i *)(a + j));
                __m256i ah0 = _mm256_loadu_si256((__m256i *)(a + j + len));
                __m256i aj1 = _mm256_loadu_si256((__m256i *)(a + j + 8));
                __m256i ah1 = _mm256_loadu_si256((__m256i *)(a + j + len + 8));
                __m256i t0 = barrett8(ah0, zeta);
                __m256i t1 = barrett8(ah1, zeta);
                _mm256_storeu_si256((__m256i *)(a + j + len),
                                    add_q8(_mm256_sub_epi32(aj0, t0)));
                _mm256_storeu_si256((__m256i *)(a + j + len + 8),
                                    add_q8(_mm256_sub_epi32(aj1, t1)));
                _mm256_storeu_si256((__m256i *)(a + j),
                                    sub_q8(_mm256_add_epi32(aj0, t0)));
                _mm256_storeu_si256((__m256i *)(a + j + 8),
                                    sub_q8(_mm256_add_epi32(aj1, t1)));
            }
            for (; j < jend; j += 8) {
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
    fwd_len4_avx2(a);
    fwd_len2_avx2(a);
}

void rmdq_ntt_inv_avx2(int *a) {
    int lens[7], starts[7], li = 0;
    int len, L = 128;
    int k = 1, kk;
    while (L >= 2) { lens[li] = L; starts[li] = k; k += 128 / L; L >>= 1; li++; }
    inv_len2_avx2(a);
    inv_len4_avx2(a);
    for (li = 4; li >= 0; li--) {
        int B, bb, j;
        len = lens[li];
        B = 128 / len;
        for (bb = 0; bb < B; bb++) {
            __m256i zi = _mm256_set1_epi32(RMDQ_ZINVW[starts[li] + bb]);
            int base = bb * 2 * len, bend = base + len - 7;
            int b16 = base + len - 15;
            j = base;
            for (; j < b16; j += 16) {
                __m256i u0 = _mm256_loadu_si256((__m256i *)(a + j));
                __m256i v0 = _mm256_loadu_si256((__m256i *)(a + j + len));
                __m256i u1 = _mm256_loadu_si256((__m256i *)(a + j + 8));
                __m256i v1 = _mm256_loadu_si256((__m256i *)(a + j + len + 8));
                __m256i s0 = sub_q8(_mm256_add_epi32(u0, v0));
                __m256i d0 = add_q8(_mm256_sub_epi32(u0, v0));
                __m256i s1 = sub_q8(_mm256_add_epi32(u1, v1));
                __m256i d1 = add_q8(_mm256_sub_epi32(u1, v1));
                _mm256_storeu_si256((__m256i *)(a + j), s0);
                _mm256_storeu_si256((__m256i *)(a + j + 8), s1);
                _mm256_storeu_si256((__m256i *)(a + j + len), barrett8(d0, zi));
                _mm256_storeu_si256((__m256i *)(a + j + len + 8), barrett8(d1, zi));
            }
            for (; j < bend; j += 8) {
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
    for (i = 0; i < 16; i++) {             /* 16 blocks x 16 coeffs (8 pairs) */
        int base = 16 * i;
        __m256i zl = zeta8(base / 2, ZDUP_LO);
        __m256i zh = zeta8(base / 2, ZDUP_HI);
        __m256i a0 = _mm256_loadu_si256((const __m256i *)(fa + base));
        __m256i b0 = _mm256_loadu_si256((const __m256i *)(fb + base));
        __m256i a1 = _mm256_loadu_si256((const __m256i *)(fa + base + 8));
        __m256i b1 = _mm256_loadu_si256((const __m256i *)(fb + base + 8));
        _mm256_storeu_si256((__m256i *)(fa + base), basemul8(a0, b0, zl));
        _mm256_storeu_si256((__m256i *)(fa + base + 8), basemul8(a1, b1, zh));
    }
    rmdq_ntt_inv_avx2(fa);
    for (i = 0; i < 256; i++) out[i] = fa[i];
}

/* Mat-vec via AVX2 NTT: identical body to rmdq_mat_vec_mul_ntt_ct with
 * avx2 transforms and local Barrett/masked helpers. Own 28KB static
 * workspace mirror (single-threaded, same discipline as ntt.c). */
static int avx_ws[28 * 256];

/* Core: out[i] = inv(sum_j Ahat[(i*k+j)*256] * shat[j*256]) for i < k,
 * 16 blocks x 16 coeffs per row, canonical hat-products accumulated with
 * basemul_acc8 exactly as the K4 matvec did. scratch: 256-int tail. */
static void mvn_core_avx2(const int *Ahat, const int *shat, int k, int *scratch, int *out) {
    int i, blk, j, t;
    for (i = 0; i < k; i++) {
        for (blk = 0; blk < 16; blk++) {   /* 16 blocks x 16 coeffs */
            int base = 16 * blk;
            __m256i zl = zeta8(base / 2, ZDUP_LO);
            __m256i zh = zeta8(base / 2, ZDUP_HI);
            __m256i acc0 = _mm256_setzero_si256();
            __m256i acc1 = _mm256_setzero_si256();
            for (j = 0; j < k; j++) {
                const int *ar = Ahat + (i * k + j) * 256 + base;
                const int *br = shat + j * 256 + base;
                acc0 = basemul_acc8(acc0, _mm256_loadu_si256((const __m256i *)ar),
                                    _mm256_loadu_si256((const __m256i *)br), zl);
                acc1 = basemul_acc8(acc1, _mm256_loadu_si256((const __m256i *)(ar + 8)),
                                    _mm256_loadu_si256((const __m256i *)(br + 8)), zh);
            }
            _mm256_storeu_si256((__m256i *)(scratch + base), acc0);
            _mm256_storeu_si256((__m256i *)(scratch + base + 8), acc1);
        }
        rmdq_ntt_inv_avx2(scratch);
        for (t = 0; t < 256; t++) out[i * 256 + t] = scratch[t];
    }
}

/* Core: out[0..255] = inv(sum_j ahat[j*256] * bhat[j*256]) with a single
 * inverse (hat-domain accumulation, same star operator and canonical
 * reductions). scratch: 256 ints. */
static void dot_core_avx2(const int *ahat, const int *bhat, int k, int *scratch, int *out) {
    int blk, j, t;
    for (blk = 0; blk < 16; blk++) {
        int base = 16 * blk;
        __m256i zl = zeta8(base / 2, ZDUP_LO);
        __m256i zh = zeta8(base / 2, ZDUP_HI);
        __m256i acc0 = _mm256_setzero_si256();
        __m256i acc1 = _mm256_setzero_si256();
        for (j = 0; j < k; j++) {
            const int *ar = ahat + j * 256 + base;
            const int *br = bhat + j * 256 + base;
            acc0 = basemul_acc8(acc0, _mm256_loadu_si256((const __m256i *)ar),
                                _mm256_loadu_si256((const __m256i *)br), zl);
            acc1 = basemul_acc8(acc1, _mm256_loadu_si256((const __m256i *)(ar + 8)),
                                _mm256_loadu_si256((const __m256i *)(br + 8)), zh);
        }
        _mm256_storeu_si256((__m256i *)(scratch + base), acc0);
        _mm256_storeu_si256((__m256i *)(scratch + base + 8), acc1);
    }
    rmdq_ntt_inv_avx2(scratch);
    for (t = 0; t < 256; t++) out[t] = scratch[t];
}

void rmdq_mat_vec_mul_ntt_avx2(const int *A, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > 4) {
        rmdq_mat_vec_mul_ct(A, s, out, p);
        return;
    }
    {
        int *Ahat = avx_ws, *shat = avx_ws + 16 * 256, *scratch = avx_ws + 27 * 256;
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
        mvn_core_avx2(Ahat, shat, p->k, scratch, out);
    }
}

/* Encaps-side shared-transform algebra (K8): with rhat computed once,
 * u = A^T r (A in natural order, transposed on fill) and v = b^T r is a
 * single hat-domain accumulation + one inverse instead of k fresh
 * transform pairs. Byte-identical to the per-product K4 composition
 * (canonical outputs; proven by test-api KATs). k in [1,4]. */
void rmdq_encaps_uv_avx2(const int *A, const int *b, const int *r, int k, int *u, int *v) {
    int *Ahat = avx_ws, *rhat = avx_ws + 16 * 256, *bhat = avx_ws + 20 * 256,
        *scratch = avx_ws + 24 * 256;
    int i, j, t;
    for (i = 0; i < k; i++)
        for (j = 0; j < k; j++) {
            int tmp[256];
            for (t = 0; t < 256; t++) tmp[t] = A[(j * k + i) * 256 + t];
            rmdq_ntt_fwd_avx2(tmp);
            for (t = 0; t < 256; t++) Ahat[(i * k + j) * 256 + t] = tmp[t];
        }
    for (j = 0; j < k; j++) {
        int tmp[256];
        for (t = 0; t < 256; t++) tmp[t] = r[j * 256 + t];
        rmdq_ntt_fwd_avx2(tmp);
        for (t = 0; t < 256; t++) rhat[j * 256 + t] = tmp[t];
    }
    for (j = 0; j < k; j++) {
        int tmp[256];
        for (t = 0; t < 256; t++) tmp[t] = b[j * 256 + t];
        rmdq_ntt_fwd_avx2(tmp);
        for (t = 0; t < 256; t++) bhat[j * 256 + t] = tmp[t];
    }
    mvn_core_avx2(Ahat, rhat, k, scratch, u);
    dot_core_avx2(bhat, rhat, k, scratch, v);
}

/* out[0..255] = sum_j a[j*256] * b[j*256] (single inverse). k in [1,4]. */
void rmdq_ntt_dot_avx2(const int *a, const int *b, int k, int *out) {
    int *ahat = avx_ws, *bhat = avx_ws + 4 * 256, *scratch = avx_ws + 8 * 256;
    int j, t;
    for (j = 0; j < k; j++) {
        int tmp[256];
        for (t = 0; t < 256; t++) tmp[t] = a[j * 256 + t];
        rmdq_ntt_fwd_avx2(tmp);
        for (t = 0; t < 256; t++) ahat[j * 256 + t] = tmp[t];
        for (t = 0; t < 256; t++) tmp[t] = b[j * 256 + t];
        rmdq_ntt_fwd_avx2(tmp);
        for (t = 0; t < 256; t++) bhat[j * 256 + t] = tmp[t];
    }
    dot_core_avx2(ahat, bhat, k, scratch, out);
}

#endif /* __AVX2__ */
