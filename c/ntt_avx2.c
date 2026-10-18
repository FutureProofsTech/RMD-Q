/* AVX2 NTT backend for (q=3329, n=256). x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise), and the TU
 * must be compiled with -mavx2 (see Makefile: x86_64 only, m4-check
 * untouched). Dispatch in ntt.h selects these when __AVX2__ is defined.
 *
 * Arithmetic: exact, value-preserving drop-in for the scalar _ct twins --
 * all KATs and selftest equivalence checks prove byte-identical outputs.
 * All ops are data-independent integer SIMD (no lookups, no branches on
 * secrets).
 *
 * K10/K11 layout (all outputs canonical residues in [0,Q)): the entire
 * transform and the pointwise multiply run on 16-bit lanes (16 coeffs
 * per ymm) with 16-bit Montgomery REDC (mont16); zetas are folded into
 * the Montgomery domain by ref/ntt_mont_tables.py and coefficients are
 * converted once per transform (pack16/expand16). Exact and
 * value-identical to the scalar _ct twins: NTT differential dump + all
 * KATs byte-identical.
 */
#ifdef __AVX2__
#include <immintrin.h>
#include "ntt.h"
#include "rmdq.h"
#include "ntt_tables.h"
#include "ntt_tables_mont.h"

#define Q 3329

/* ---------- K10/K11: 16-bit Montgomery arithmetic (16 coeffs per ymm) ----------

 * Coefficients are kept as canonical 16-bit lanes ([0,Q), Q < 2^15).
 *   mont16(a,z) = a*z*R^-1 mod Q, R = 2^16, QINV16 = Q^-1 mod 2^16
 * computed as lo = mullo(a,z); hi = mulhi(a,z) = floor(a*z/2^16) (exact:
 * a,z < 2^15); m = mullo(lo,QINV16) (signed value s); r = hi -
 * mulhi(s,Q) (exact quotient since a*z - s*Q == 0 mod 2^16); then
 * r += Q & (r>>15) canonicalizes to [0,Q). Zetas are folded into the
 * Montgomery domain by ref/ntt_mont_tables.py, so mont16 returns the same
 * canonical a*z mod Q as the K4/K9 barrett8 path -- every kernel output
 * is value-identical to it (NTT dump byte-identical), and the add/sub
 * canonicalization mirrors add_q8/sub_q8 exactly. */
#define QINV16 ((short)-3327)   /* 62209 = Q^-1 mod 2^16 */

/* x,y in [0,Q) -> x+y mod Q, canonical */
static __m256i cadd16(__m256i x, __m256i y) {
    __m256i q16 = _mm256_set1_epi16(Q);
    __m256i t = _mm256_add_epi16(x, y);
    __m256i m = _mm256_cmpgt_epi16(t, _mm256_set1_epi16(Q - 1));
    return _mm256_sub_epi16(t, _mm256_and_si256(m, q16));
}

/* x,y in [0,Q) -> x-y mod Q, canonical */
static __m256i csub16(__m256i x, __m256i y) {
    __m256i q16 = _mm256_set1_epi16(Q);
    __m256i s = _mm256_sub_epi16(x, y);
    return _mm256_add_epi16(s, _mm256_and_si256(q16, _mm256_srai_epi16(s, 15)));
}

/* a,z in [0,Q) (z may be a per-lane Montgomery zeta vector) -> a*z mod Q */
static __m256i mont16(__m256i a, __m256i z) {
    __m256i q16 = _mm256_set1_epi16(Q);
    __m256i qinv = _mm256_set1_epi16(QINV16);
    __m256i lo = _mm256_mullo_epi16(a, z);
    __m256i hi = _mm256_mulhi_epi16(a, z);
    __m256i m = _mm256_mullo_epi16(lo, qinv);
    __m256i r = _mm256_sub_epi16(hi, _mm256_mulhi_epi16(m, q16));
    return _mm256_add_epi16(r, _mm256_and_si256(q16, _mm256_srai_epi16(r, 15)));
}

/* int[256] (canonical, values < Q < 2^15) -> short[256]; 0xD8 undoes the
 * 128-bit-lane interleave of vpackssdw. */
static void pack16(short *w, const int *a) {
    int i;
    for (i = 0; i < 256; i += 16) {
        __m256i a0 = _mm256_loadu_si256((const __m256i *)(const void *)(a + i));
        __m256i a1 = _mm256_loadu_si256((const __m256i *)(const void *)(a + i + 8));
        __m256i p = _mm256_packs_epi32(a0, a1);
        _mm256_storeu_si256((__m256i *)(void *)(w + i),
                            _mm256_permute4x64_epi64(p, 0xD8));
    }
}

static void expand16(int *a, const short *w) {
    int i;
    for (i = 0; i < 256; i += 16) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(w + i));
        _mm256_storeu_si256((__m256i *)(void *)(a + i),
                            _mm256_cvtepi16_epi32(_mm256_castsi256_si128(v)));
        _mm256_storeu_si256((__m256i *)(void *)(a + i + 8),
                            _mm256_cvtepi16_epi32(_mm256_extracti128_si256(v, 1)));
    }
}

/* K11: 16-bit pointwise base-mul, 16 coeffs = 8 pairs per ymm. Pairs are
 * 32-bit units (lanes 2t,2t+1); the result is interleaved [c0,c1,...]
 * canonical, scaled by R^-1 (Montgomery) -- callers fold it back with
 * fix16 once per accumulation:
 *   P  = mont16(A,B)             [a0b0 R^-1, a1b1 R^-1, ...]
 *   T  = mont16(P,ZR)            ZR odd lanes = ZP[p]*R, even = 1 (junk)
 *   C0 = cadd16(P, swap32(T))    even lanes = (a0b0 + a1b1*z) R^-1
 *   Rv = mont16(A, swap32(B))    [a0b1 R^-1, a1b0 R^-1, ...]
 *   C1 = cadd16(Rv, swap32(Rv))  both = (a0b1 + a1b0) R^-1
 *   res = blend16(even<-C0, odd<-C1)
 * Zeta lane assignment is the K4 scheme unchanged (pair p of a 16-coeff
 * block uses RMDQ_ZP[8*blk+p]), pre-folded by the generator into
 * RMDQ_ZP16M as [1, ZP[p]*R] so the odd-lane multiply needs one load.
 * All operands are canonical < Q, so every mont16 argument is < 2^15. */
static __m256i swap32(__m256i x) {
    return _mm256_shufflehi_epi16(_mm256_shufflelo_epi16(x, 0xB1), 0xB1);
}

static __m256i basemul16(__m256i A, __m256i B, __m256i ZR) {
    __m256i P = mont16(A, B);
    __m256i T = mont16(P, ZR);
    __m256i C0 = cadd16(P, swap32(T));
    __m256i Rv = mont16(A, swap32(B));
    __m256i C1 = cadd16(Rv, swap32(Rv));
    return _mm256_blend_epi16(C0, C1, 0xAA);
}

/* x = c*R^-1 -> c (folds the three basemul16 R^-1 factors back out) */
static __m256i fix16(__m256i x) {
    return mont16(x, _mm256_set1_epi16(RMDQ_MONT_R2));
}

/* K11 tail-layer kernels (len=4 and len=2), same merges as the K8 32-bit
 * kernels but on 16-bit lanes: two 16-coeff vectors per iteration, the
 * 0xD8 permute (len=4) / a gather pshufb + 0xD8 (len=2) split each into
 * lo = [u blocks] and hi = [v blocks]; t = mont16(v, zR), u' = u+t,
 * v' = u-t, with the same zeta entries in the same block order
 * (RMDQ_FWT_D4/D2, RMDQ_ZINVW_D4/D2), so outputs stay byte-identical. */

/* fwd len=4: blocks 2m..2m+3 over vectors v0=[b0|b1], v1=[b2|b3];
 * lo=[b0 j0..3 | b1 j0..3 | b2 ... | b3 ...], same for hi=[j4..7]. */
static void fwd_len4_16(short *w) {
    int m;
    for (m = 0; m < 256; m += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m + 16));
        __m256i p = _mm256_permute4x64_epi64(v0, 0xD8);
        __m256i q = _mm256_permute4x64_epi64(v1, 0xD8);
        __m256i lo = _mm256_permute2x128_si256(p, q, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p, q, 0x31);
        __m256i z = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_FWT_D4 + m / 2));
        __m256i t = mont16(hi, z);
        __m256i nlo = cadd16(lo, t);
        __m256i nhi = csub16(lo, t);
        _mm256_storeu_si256((__m256i *)(void *)(w + m),
            _mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x20), 0xD8));
        _mm256_storeu_si256((__m256i *)(void *)(w + m + 16),
            _mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x31), 0xD8));
    }
}

/* len=2 gather: coefficient-level perm [0,1,4,5,2,3,6,7] per 128 lane
 * (involution), same as the 32-bit kernel's permutevar8x32 index. */
static const unsigned char GATHER2_B[16] = {
    0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7, 12, 13, 14, 15
};

static __m256i gather2(__m256i x) {
    const __m256i g = _mm256_broadcastsi128_si256(
        _mm_loadu_si128((const __m128i *)(const void *)GATHER2_B));
    return _mm256_shuffle_epi8(x, g);
}

/* fwd len=2: blocks 4m..4m+7 over v0 (b0..b3) and v1 (b4..b7). */
static void fwd_len2_16(short *w) {
    int m;
    for (m = 0; m < 256; m += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m + 16));
        __m256i p = _mm256_permute4x64_epi64(gather2(v0), 0xD8);
        __m256i q = _mm256_permute4x64_epi64(gather2(v1), 0xD8);
        __m256i lo = _mm256_permute2x128_si256(p, q, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p, q, 0x31);
        __m256i z = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_FWT_D2 + m / 2));
        __m256i t = mont16(hi, z);
        __m256i nlo = cadd16(lo, t);
        __m256i nhi = csub16(lo, t);
        _mm256_storeu_si256((__m256i *)(void *)(w + m),
            gather2(_mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x20), 0xD8)));
        _mm256_storeu_si256((__m256i *)(void *)(w + m + 16),
            gather2(_mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x31), 0xD8)));
    }
}

/* inv len=2: u' = u+v, v' = (u-v)*zi (same gathers as fwd). */
static void inv_len2_16(short *w) {
    int m;
    for (m = 0; m < 256; m += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m + 16));
        __m256i p = _mm256_permute4x64_epi64(gather2(v0), 0xD8);
        __m256i q = _mm256_permute4x64_epi64(gather2(v1), 0xD8);
        __m256i lo = _mm256_permute2x128_si256(p, q, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p, q, 0x31);
        __m256i z = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_ZINVW_D2 + m / 2));
        __m256i nlo = cadd16(lo, hi);
        __m256i nhi = mont16(csub16(lo, hi), z);
        _mm256_storeu_si256((__m256i *)(void *)(w + m),
            gather2(_mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x20), 0xD8)));
        _mm256_storeu_si256((__m256i *)(void *)(w + m + 16),
            gather2(_mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x31), 0xD8)));
    }
}

/* inv len=4: same 0xD8 two-block merge with RMDQ_ZINVW_D4. */
static void inv_len4_16(short *w) {
    int m;
    for (m = 0; m < 256; m += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(w + m + 16));
        __m256i p = _mm256_permute4x64_epi64(v0, 0xD8);
        __m256i q = _mm256_permute4x64_epi64(v1, 0xD8);
        __m256i lo = _mm256_permute2x128_si256(p, q, 0x20);
        __m256i hi = _mm256_permute2x128_si256(p, q, 0x31);
        __m256i z = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_ZINVW_D4 + m / 2));
        __m256i nlo = cadd16(lo, hi);
        __m256i nhi = mont16(csub16(lo, hi), z);
        _mm256_storeu_si256((__m256i *)(void *)(w + m),
            _mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x20), 0xD8));
        _mm256_storeu_si256((__m256i *)(void *)(w + m + 16),
            _mm256_permute4x64_epi64(_mm256_permute2x128_si256(nlo, nhi, 0x31), 0xD8));
    }
}

/* K10 wide layers, forward (len 128..8), same zeta order as the 32-bit
 * loop (RMDQ_FWT[k++] per block, k = 1..31); len=8 blocks are single
 * 16-coeff vectors [aj(8) | ah(8)], processed two blocks per iteration. */
static void fwd_wide16(short *w) {
    int len, start, j, k = 1;
    for (len = 128; len >= 16; len >>= 1) {
        for (start = 0; start < 256; start += 2 * len) {
            __m256i z = _mm256_set1_epi16((short)RMDQ_FWT_M[k++]);
            for (j = start; j < start + len; j += 16) {
                __m256i aj = _mm256_loadu_si256((__m256i *)(void *)(w + j));
                __m256i ah = _mm256_loadu_si256((__m256i *)(void *)(w + j + len));
                __m256i t = mont16(ah, z);
                _mm256_storeu_si256((__m256i *)(void *)(w + j + len),
                                    csub16(aj, t));
                _mm256_storeu_si256((__m256i *)(void *)(w + j),
                                    cadd16(aj, t));
            }
        }
    }
    for (start = 0; start < 256; start += 32) {
        __m256i z0 = _mm256_set1_epi16((short)RMDQ_FWT_M[k++]);
        __m256i z1 = _mm256_set1_epi16((short)RMDQ_FWT_M[k++]);
        __m256i zz = _mm256_inserti128_si256(
            z0, _mm256_castsi256_si128(z1), 1);
        __m256i v0 = _mm256_loadu_si256((__m256i *)(void *)(w + start));
        __m256i v1 = _mm256_loadu_si256((__m256i *)(void *)(w + start + 16));
        __m256i p = _mm256_permute2x128_si256(v0, v1, 0x20);
        __m256i q = _mm256_permute2x128_si256(v0, v1, 0x31);
        __m256i t = mont16(q, zz);
        __m256i lo = cadd16(p, t);
        __m256i hi = csub16(p, t);
        _mm256_storeu_si256((__m256i *)(void *)(w + start),
                            _mm256_permute2x128_si256(lo, hi, 0x20));
        _mm256_storeu_si256((__m256i *)(void *)(w + start + 16),
                            _mm256_permute2x128_si256(lo, hi, 0x31));
    }
}

/* K10 wide layers, inverse (len 8..128 in this order), same zeta drives as
 * the 32-bit loop (RMDQ_ZINVW[starts[li] + bb], starts = 1,2,4,8,16). */
static void inv_wide16(short *w) {
    int li, j, bb;
    for (li = 0; li < 5; li++) {
        int len = 8 << li;      /* 8, 16, 32, 64, 128 */
        int base_k = 16 >> li;  /* 16, 8, 4, 2, 1 */
        int B = 128 / len;      /* 16, 8, 4, 2, 1 */
        if (len == 8) {
            for (bb = 0; bb < B; bb += 2) {
                __m256i z0 = _mm256_set1_epi16((short)RMDQ_ZINVW_M[base_k + bb]);
                __m256i z1 = _mm256_set1_epi16((short)RMDQ_ZINVW_M[base_k + bb + 1]);
                __m256i zz = _mm256_inserti128_si256(
                    z0, _mm256_castsi256_si128(z1), 1);
                __m256i v0 = _mm256_loadu_si256((__m256i *)(void *)(w + 16 * bb));
                __m256i v1 = _mm256_loadu_si256((__m256i *)(void *)(w + 16 * bb + 16));
                __m256i p = _mm256_permute2x128_si256(v0, v1, 0x20);
                __m256i q = _mm256_permute2x128_si256(v0, v1, 0x31);
                __m256i s = cadd16(p, q);
                __m256i d = mont16(csub16(p, q), zz);
                _mm256_storeu_si256((__m256i *)(void *)(w + 16 * bb),
                                    _mm256_permute2x128_si256(s, d, 0x20));
                _mm256_storeu_si256((__m256i *)(void *)(w + 16 * bb + 16),
                                    _mm256_permute2x128_si256(s, d, 0x31));
            }
        } else {
            for (bb = 0; bb < B; bb++) {
                __m256i z = _mm256_set1_epi16((short)RMDQ_ZINVW_M[base_k + bb]);
                int base = bb * 2 * len;
                for (j = base; j < base + len; j += 16) {
                    __m256i u = _mm256_loadu_si256((__m256i *)(void *)(w + j));
                    __m256i v = _mm256_loadu_si256((__m256i *)(void *)(w + j + len));
                    _mm256_storeu_si256((__m256i *)(void *)(w + j), cadd16(u, v));
                    _mm256_storeu_si256((__m256i *)(void *)(w + j + len),
                                        mont16(csub16(u, v), z));
                }
            }
        }
    }
}

/* inverse transform on 16-bit lanes: len 2, len 4, wide layers, then the
 * final 128^-1 scale (mont16 by NINV128*R, same value as barrett8 by
 * RMDQ_NINV128 in the K4-K10 code). Shared with the pointwise cores. */
static void inv16_core(short *w) {
    __m256i ninv = _mm256_set1_epi16(RMDQ_NINV128_M);
    int j;
    inv_len2_16(w);
    inv_len4_16(w);
    inv_wide16(w);
    for (j = 0; j < 256; j += 16) {
        _mm256_storeu_si256((__m256i *)(void *)(w + j),
            mont16(_mm256_loadu_si256((const __m256i *)(const void *)(w + j)), ninv));
    }
}

void rmdq_ntt_fwd_avx2(int *a) {
    short w[256];
    pack16(w, a);
    fwd_wide16(w);
    fwd_len4_16(w);
    fwd_len2_16(w);
    expand16(a, w);
}

void rmdq_ntt_inv_avx2(int *a) {
    short w[256];
    pack16(w, a);
    inv16_core(w);
    expand16(a, w);
}

void rmdq_poly_mul_ntt_avx2(const int *a, const int *b, int *out, int n, int q) {
    int fa[256], fb[256];
    short wa[256], wb[256];
    int i;
    if (n != 256 || q != Q) {
        rmdq_poly_mul_ct(a, b, out, n, q);
        return;
    }
    for (i = 0; i < 256; i++) { fa[i] = a[i]; fb[i] = b[i]; }
    rmdq_ntt_fwd_avx2(fa);
    rmdq_ntt_fwd_avx2(fb);
    pack16(wa, fa);
    pack16(wb, fb);
    for (i = 0; i < 16; i++) {             /* 16 blocks x 16 coeffs (8 pairs) */
        int base = 16 * i;
        __m256i zr = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_ZP16M + base));
        __m256i t = basemul16(
            _mm256_loadu_si256((const __m256i *)(const void *)(wa + base)),
            _mm256_loadu_si256((const __m256i *)(const void *)(wb + base)), zr);
        _mm256_storeu_si256((__m256i *)(void *)(wa + base), fix16(t));
    }
    expand16(fa, wa);
    rmdq_ntt_inv_avx2(fa);
    for (i = 0; i < 256; i++) out[i] = fa[i];
}

/* Mat-vec via AVX2 NTT: identical body to rmdq_mat_vec_mul_ntt_ct with
 * avx2 transforms and local Montgomery helpers. Own 28KB int workspace
 * mirror plus a 10KB short mirror for the 16-bit pointwise stage
 * (single-threaded, same discipline as ntt.c). */
static int avx_ws[28 * 256];
static short avx_ws16[20 * 256];

/* Core: out[i] = inv(sum_j Ahat[(i*k+j)*256] * shat[j*256]) for i < k,
 * 16 blocks x 16 coeffs per row; hat-products accumulated canonical in
 * 16-bit lanes (basemul16 has the same star operator and canonical
 * reductions as the K4 basemul_acc8), R^-1 folded out once per block. */
static void mvn_core_avx2(const int *Ahat, const int *shat, int k, int *out) {
    short *ah16 = avx_ws16, *sh16 = avx_ws16 + 16 * 256;
    short ws16[256];
    int i, blk, j, poly;
    for (poly = 0; poly < k * k; poly++) pack16(ah16 + poly * 256, Ahat + poly * 256);
    for (poly = 0; poly < k; poly++) pack16(sh16 + poly * 256, shat + poly * 256);
    for (i = 0; i < k; i++) {
        for (blk = 0; blk < 16; blk++) {   /* 16 blocks x 16 coeffs */
            int base = 16 * blk;
            __m256i zr = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_ZP16M + base));
            __m256i acc = _mm256_setzero_si256();
            for (j = 0; j < k; j++) {
                const short *ar = ah16 + (i * k + j) * 256 + base;
                const short *br = sh16 + j * 256 + base;
                acc = cadd16(acc, basemul16(
                    _mm256_loadu_si256((const __m256i *)(const void *)ar),
                    _mm256_loadu_si256((const __m256i *)(const void *)br), zr));
            }
            _mm256_storeu_si256((__m256i *)(void *)(ws16 + base), fix16(acc));
        }
        inv16_core(ws16);
        expand16(out + i * 256, ws16);
    }
}

/* Core: out[0..255] = inv(sum_j ahat[j*256] * bhat[j*256]) with a single
 * inverse (hat-domain accumulation, same star operator and canonical
 * reductions). */
static void dot_core_avx2(const int *ahat, const int *bhat, int k, int *out) {
    short *ah16 = avx_ws16, *bh16 = avx_ws16 + 4 * 256;
    short ws16[256];
    int blk, j, poly;
    for (poly = 0; poly < k; poly++) {
        pack16(ah16 + poly * 256, ahat + poly * 256);
        pack16(bh16 + poly * 256, bhat + poly * 256);
    }
    for (blk = 0; blk < 16; blk++) {
        int base = 16 * blk;
        __m256i zr = _mm256_loadu_si256((const __m256i *)(const void *)(RMDQ_ZP16M + base));
        __m256i acc = _mm256_setzero_si256();
        for (j = 0; j < k; j++) {
            const short *ar = ah16 + j * 256 + base;
            const short *br = bh16 + j * 256 + base;
            acc = cadd16(acc, basemul16(
                _mm256_loadu_si256((const __m256i *)(const void *)ar),
                _mm256_loadu_si256((const __m256i *)(const void *)br), zr));
        }
        _mm256_storeu_si256((__m256i *)(void *)(ws16 + base), fix16(acc));
    }
    inv16_core(ws16);
    expand16(out, ws16);
}

void rmdq_mat_vec_mul_ntt_avx2(const int *A, const int *s, int *out, const rmdq_params *p) {
    if (p->n != 256 || p->q != Q || p->k > 4) {
        rmdq_mat_vec_mul_ct(A, s, out, p);
        return;
    }
    {
        int *Ahat = avx_ws, *shat = avx_ws + 16 * 256;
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
        mvn_core_avx2(Ahat, shat, p->k, out);
    }
}

/* Encaps-side shared-transform algebra (K8): with rhat computed once,
 * u = A^T r (A in natural order, transposed on fill) and v = b^T r is a
 * single hat-domain accumulation + one inverse instead of k fresh
 * transform pairs. Byte-identical to the per-product K4 composition
 * (canonical outputs; proven by test-api KATs). k in [1,4]. */
void rmdq_encaps_uv_avx2(const int *A, const int *b, const int *r, int k, int *u, int *v) {
    int *Ahat = avx_ws, *rhat = avx_ws + 16 * 256, *bhat = avx_ws + 20 * 256;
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
    mvn_core_avx2(Ahat, rhat, k, u);
    dot_core_avx2(bhat, rhat, k, v);
}

/* out[0..255] = sum_j a[j*256] * b[j*256] (single inverse). k in [1,4]. */
void rmdq_ntt_dot_avx2(const int *a, const int *b, int k, int *out) {
    int *ahat = avx_ws, *bhat = avx_ws + 4 * 256;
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
    dot_core_avx2(ahat, bhat, k, out);
}

#endif /* __AVX2__ */
