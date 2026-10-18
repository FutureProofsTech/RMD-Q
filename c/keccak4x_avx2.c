/* 4-way AVX2 Keccak-f1600 for batched SHAKE128 squeezes. x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise). Each lane is a
 * __m256i holding the same lane of 4 independent states; the rho/pi chain,
 * chi rows and round constants mirror c/fips202.c exactly. Byte-exactness vs
 * 4 scalar rmdq_shake128 calls is proven by the selftest equivalence check
 * ("avx2 shake128x4 equiv") and by every KAT (expand_A consumers).
 *
 * Use: expand_A only -- batching the k^2 independent matrix-entry squeezes.
 * All ops are data-independent integer SIMD (no table lookups, no branches);
 * inputs are public (seed_A), so no secret-dependent timing surface exists.
 * AVX2 has no 64-bit rotate (vprolq is AVX-512): R64 is shift+shift+or.
 */
#ifdef __AVX2__
#include <immintrin.h>
#include <string.h>
#include <immintrin.h>
#include <string.h>

#define R64(x, n) _mm256_or_si256(_mm256_slli_epi64((x), (n)), _mm256_srli_epi64((x), 64 - (n)))
#define XOR(a, b) _mm256_xor_si256((a), (b))

static const unsigned long long RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static void keccakf4(__m256i a[25]) {
    int r;
    __m256i a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    __m256i a5 = a[5], a6 = a[6], a7 = a[7], a8 = a[8], a9 = a[9];
    __m256i a10 = a[10], a11 = a[11], a12 = a[12], a13 = a[13], a14 = a[14];
    __m256i a15 = a[15], a16 = a[16], a17 = a[17], a18 = a[18], a19 = a[19];
    __m256i a20 = a[20], a21 = a[21], a22 = a[22], a23 = a[23], a24 = a[24];
    for (r = 0; r < 24; r++) {
        __m256i c0, c1, c2, c3, c4, d0, d1, d2, d3, d4, t;
        c0 = XOR(XOR(XOR(XOR(a0, a5), a10), a15), a20);
        c1 = XOR(XOR(XOR(XOR(a1, a6), a11), a16), a21);
        c2 = XOR(XOR(XOR(XOR(a2, a7), a12), a17), a22);
        c3 = XOR(XOR(XOR(XOR(a3, a8), a13), a18), a23);
        c4 = XOR(XOR(XOR(XOR(a4, a9), a14), a19), a24);
        d0 = XOR(c4, R64(c1, 1));
        d1 = XOR(c0, R64(c2, 1));
        d2 = XOR(c1, R64(c3, 1));
        d3 = XOR(c2, R64(c4, 1));
        d4 = XOR(c3, R64(c0, 1));
        a0 = XOR(a0, d0); a5 = XOR(a5, d0); a10 = XOR(a10, d0); a15 = XOR(a15, d0); a20 = XOR(a20, d0);
        a1 = XOR(a1, d1); a6 = XOR(a6, d1); a11 = XOR(a11, d1); a16 = XOR(a16, d1); a21 = XOR(a21, d1);
        a2 = XOR(a2, d2); a7 = XOR(a7, d2); a12 = XOR(a12, d2); a17 = XOR(a17, d2); a22 = XOR(a22, d2);
        a3 = XOR(a3, d3); a8 = XOR(a8, d3); a13 = XOR(a13, d3); a18 = XOR(a18, d3); a23 = XOR(a23, d3);
        a4 = XOR(a4, d4); a9 = XOR(a9, d4); a14 = XOR(a14, d4); a19 = XOR(a19, d4); a24 = XOR(a24, d4);
        /* rho+pi chain, mirrors fips202.c exactly */
        t = a1;
        { __m256i u = a10; a10 = R64(t, 1);  t = u; }
        { __m256i u = a7;  a7  = R64(t, 3);  t = u; }
        { __m256i u = a11; a11 = R64(t, 6);  t = u; }
        { __m256i u = a17; a17 = R64(t, 10); t = u; }
        { __m256i u = a18; a18 = R64(t, 15); t = u; }
        { __m256i u = a3;  a3  = R64(t, 21); t = u; }
        { __m256i u = a5;  a5  = R64(t, 28); t = u; }
        { __m256i u = a16; a16 = R64(t, 36); t = u; }
        { __m256i u = a8;  a8  = R64(t, 45); t = u; }
        { __m256i u = a21; a21 = R64(t, 55); t = u; }
        { __m256i u = a24; a24 = R64(t, 2);  t = u; }
        { __m256i u = a4;  a4  = R64(t, 14); t = u; }
        { __m256i u = a15; a15 = R64(t, 27); t = u; }
        { __m256i u = a23; a23 = R64(t, 41); t = u; }
        { __m256i u = a19; a19 = R64(t, 56); t = u; }
        { __m256i u = a13; a13 = R64(t, 8);  t = u; }
        { __m256i u = a12; a12 = R64(t, 25); t = u; }
        { __m256i u = a2;  a2  = R64(t, 43); t = u; }
        { __m256i u = a20; a20 = R64(t, 62); t = u; }
        { __m256i u = a14; a14 = R64(t, 18); t = u; }
        { __m256i u = a22; a22 = R64(t, 39); t = u; }
        { __m256i u = a9;  a9  = R64(t, 61); t = u; }
        { __m256i u = a6;  a6  = R64(t, 20); t = u; }
        { __m256i u = a1;  a1  = R64(t, 44); t = u; }
        (void)t;
        /* chi, 5 rows; temporaries avoid clobbering */
        { __m256i x0 = a0, x1 = a1, x2 = a2, x3 = a3, x4 = a4;
          a0 = XOR(x0, _mm256_andnot_si256(x1, x2));
          a1 = XOR(x1, _mm256_andnot_si256(x2, x3));
          a2 = XOR(x2, _mm256_andnot_si256(x3, x4));
          a3 = XOR(x3, _mm256_andnot_si256(x4, x0));
          a4 = XOR(x4, _mm256_andnot_si256(x0, x1)); }
        { __m256i x0 = a5, x1 = a6, x2 = a7, x3 = a8, x4 = a9;
          a5 = XOR(x0, _mm256_andnot_si256(x1, x2));
          a6 = XOR(x1, _mm256_andnot_si256(x2, x3));
          a7 = XOR(x2, _mm256_andnot_si256(x3, x4));
          a8 = XOR(x3, _mm256_andnot_si256(x4, x0));
          a9 = XOR(x4, _mm256_andnot_si256(x0, x1)); }
        { __m256i x0 = a10, x1 = a11, x2 = a12, x3 = a13, x4 = a14;
          a10 = XOR(x0, _mm256_andnot_si256(x1, x2));
          a11 = XOR(x1, _mm256_andnot_si256(x2, x3));
          a12 = XOR(x2, _mm256_andnot_si256(x3, x4));
          a13 = XOR(x3, _mm256_andnot_si256(x4, x0));
          a14 = XOR(x4, _mm256_andnot_si256(x0, x1)); }
        { __m256i x0 = a15, x1 = a16, x2 = a17, x3 = a18, x4 = a19;
          a15 = XOR(x0, _mm256_andnot_si256(x1, x2));
          a16 = XOR(x1, _mm256_andnot_si256(x2, x3));
          a17 = XOR(x2, _mm256_andnot_si256(x3, x4));
          a18 = XOR(x3, _mm256_andnot_si256(x4, x0));
          a19 = XOR(x4, _mm256_andnot_si256(x0, x1)); }
        { __m256i x0 = a20, x1 = a21, x2 = a22, x3 = a23, x4 = a24;
          a20 = XOR(x0, _mm256_andnot_si256(x1, x2));
          a21 = XOR(x1, _mm256_andnot_si256(x2, x3));
          a22 = XOR(x2, _mm256_andnot_si256(x3, x4));
          a23 = XOR(x3, _mm256_andnot_si256(x4, x0));
          a24 = XOR(x4, _mm256_andnot_si256(x0, x1)); }
        a0 = XOR(a0, _mm256_set1_epi64x((long long)RC[r]));
    }
    a[0] = a0; a[1] = a1; a[2] = a2; a[3] = a3; a[4] = a4;
    a[5] = a5; a[6] = a6; a[7] = a7; a[8] = a8; a[9] = a9;
    a[10] = a10; a[11] = a11; a[12] = a12; a[13] = a13; a[14] = a14;
    a[15] = a15; a[16] = a16; a[17] = a17; a[18] = a18; a[19] = a19;
    a[20] = a20; a[21] = a21; a[22] = a22; a[23] = a23; a[24] = a24;
}

/* out: 4 x 1024 bytes; in: 4 x 24 bytes */
void rmdq_shake128x4_1024(unsigned char *out, const unsigned char *in) {
    __m256i st[25];
    unsigned char blk[4][168];
    unsigned long long lane[4];
    int s, l, b;
    memset(blk, 0, sizeof(blk));
    for (s = 0; s < 4; s++) {
        memcpy(blk[s], in + 24 * s, 24);
        blk[s][24] = 0x1F;
        blk[s][167] = 0x80;
    }
    for (l = 0; l < 21; l++) {
        for (s = 0; s < 4; s++) memcpy(&lane[s], blk[s] + 8 * l, 8);
        st[l] = _mm256_set_epi64x((long long)lane[3], (long long)lane[2],
                                  (long long)lane[1], (long long)lane[0]);
    }
    for (l = 21; l < 25; l++) st[l] = _mm256_setzero_si256();
    keccakf4(st);
    {
        unsigned char tmp[32];
        int off = 0;
        for (b = 0; b < 7; b++) {
            int nb = (1024 - off < 168) ? (1024 - off) : 168;
            int nl = nb / 8;
            for (l = 0; l < nl; l++) {
                _mm256_storeu_si256((__m256i *)tmp, st[l]);
                for (s = 0; s < 4; s++) memcpy(out + 1024 * s + off + 8 * l, tmp + 8 * s, 8);
            }
            off += nb;
            if (off < 1024) keccakf4(st);
        }
    }
}

#endif /* __AVX2__ */
