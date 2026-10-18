/* AVX2/SSE SIMD backend for the K5 primitives (BLAKE3 + ChaCha20).
 * x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise), compiled
 * with -mavx2 (see Makefile). blake3.c / chacha20.c call these kernels
 * when __AVX2__ is defined; all other platforms keep the portable C90
 * path. Every op is data-independent integer SIMD (no table lookups,
 * no branches on data).
 *
 * Kernels:
 *   rmdq_blake3_compress_avx2  -- single compression, 4x32-bit rows (SSE)
 *       lane-parallel over the 4 independent G columns of a round.
 *   rmdq_blake3_root8_avx2     -- 8 BLAKE3 root-output compressions at
 *       once (8x32-bit lanes = 8 counter blocks sharing cv/block/flags);
 *       covers the 512-byte XOF squeezes used by expand_A and sampling.
 * ChaCha20 has its own kernel TU (chacha20_avx2.c).
 * Byte-exactness is enforced by the KATs (kat_*_gen.py regenerated test
 * vectors) and c/primitives_test.c; no divergent arithmetic anywhere.
 */
#ifdef __AVX2__
#include <immintrin.h>

/* BLAKE3 flags must match blake3.c */
#define A3_CHUNK_START 1u
#define A3_CHUNK_END   2u
#define A3_PARENT      4u
#define A3_ROOT        8u

static const unsigned a3_iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};
static const unsigned char a3_perm[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static void a3_store32(unsigned char *p, unsigned w) {
    p[0] = (unsigned char)(w & 0xFFu);
    p[1] = (unsigned char)((w >> 8) & 0xFFu);
    p[2] = (unsigned char)((w >> 16) & 0xFFu);
    p[3] = (unsigned char)((w >> 24) & 0xFFu);
}

/* ---------------- BLAKE3: single compression, row form ---------------- */

/* byte-rotate tables for the 16/8 rotations (vpshufb) */
static const unsigned char a3_rot16b[16] = {
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
};
static const unsigned char a3_rot8b[16] = {
    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12
};
static const unsigned char a3_rot16b8[32] = {
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
};
static const unsigned char a3_rot8b8[32] = {
    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12
};

static __m128i a3_rot16(__m128i x) {
    return _mm_shuffle_epi8(x, _mm_loadu_si128((const __m128i *)(const void *)a3_rot16b));
}
static __m128i a3_rot8(__m128i x) {
    return _mm_shuffle_epi8(x, _mm_loadu_si128((const __m128i *)(const void *)a3_rot8b));
}
static __m128i a3_rot(__m128i x, int n) {
    return _mm_or_si128(_mm_srli_epi32(x, n), _mm_slli_epi32(x, 32 - n));
}

/* lane l <- src[(l+s) mod 4] */
static __m128i a3_shuf1(__m128i x) {  /* s=1 */
    return _mm_shuffle_epi32(x, _MM_SHUFFLE(0, 3, 2, 1));
}
static __m128i a3_shuf2(__m128i x) {  /* s=2 (self-inverse) */
    return _mm_shuffle_epi32(x, _MM_SHUFFLE(1, 0, 3, 2));
}
static __m128i a3_shuf3(__m128i x) {  /* s=3 */
    return _mm_shuffle_epi32(x, _MM_SHUFFLE(2, 1, 0, 3));
}

/* Four parallel G's in vector lanes. */
static void a3_g4(__m128i *a, __m128i *b, __m128i *c, __m128i *d,
                  __m128i mx, __m128i my) {
    *a = _mm_add_epi32(_mm_add_epi32(*a, *b), mx);
    *d = a3_rot16(_mm_xor_si128(*d, *a));
    *c = _mm_add_epi32(*c, *d);
    *b = a3_rot(_mm_xor_si128(*b, *c), 12);
    *a = _mm_add_epi32(_mm_add_epi32(*a, *b), my);
    *d = a3_rot8(_mm_xor_si128(*d, *a));
    *c = _mm_add_epi32(*c, *d);
    *b = a3_rot(_mm_xor_si128(*b, *c), 7);
}

static void a3_round(__m128i r[4], const unsigned m[16]) {
    __m128i mx, my, b, c, d;
    mx = _mm_setr_epi32((int)m[0], (int)m[2], (int)m[4], (int)m[6]);
    my = _mm_setr_epi32((int)m[1], (int)m[3], (int)m[5], (int)m[7]);
    a3_g4(&r[0], &r[1], &r[2], &r[3], mx, my);
    mx = _mm_setr_epi32((int)m[8], (int)m[10], (int)m[12], (int)m[14]);
    my = _mm_setr_epi32((int)m[9], (int)m[11], (int)m[13], (int)m[15]);
    b = a3_shuf1(r[1]);
    c = a3_shuf2(r[2]);
    d = a3_shuf3(r[3]);
    a3_g4(&r[0], &b, &c, &d, mx, my);
    r[1] = a3_shuf3(b);
    r[2] = a3_shuf2(c);
    r[3] = a3_shuf1(d);
}

void rmdq_blake3_compress_avx2(unsigned out[16], const unsigned cv[8],
                               const unsigned block[16], unsigned counter,
                               unsigned blen, unsigned flags) {
    __m128i r[4], o0, o1, o2, o3;
    unsigned m[16], t[16], lo[4], hi[4];
    int i, rr;
    r[0] = _mm_setr_epi32((int)cv[0], (int)cv[1], (int)cv[2], (int)cv[3]);
    r[1] = _mm_setr_epi32((int)cv[4], (int)cv[5], (int)cv[6], (int)cv[7]);
    r[2] = _mm_setr_epi32((int)a3_iv[0], (int)a3_iv[1], (int)a3_iv[2],
                          (int)a3_iv[3]);
    r[3] = _mm_setr_epi32((int)counter, 0, (int)blen, (int)flags);
    for (i = 0; i < 16; i++) m[i] = block[i];
    for (rr = 0; rr < 7; rr++) {
        a3_round(r, m);
        if (rr < 6) {
            for (i = 0; i < 16; i++) t[i] = m[a3_perm[i]];
            for (i = 0; i < 16; i++) m[i] = t[i];
        }
    }
    o0 = _mm_xor_si128(r[0], r[2]);
    o1 = _mm_xor_si128(r[1], r[3]);
    o2 = _mm_xor_si128(r[2], _mm_setr_epi32((int)cv[0], (int)cv[1],
                                            (int)cv[2], (int)cv[3]));
    o3 = _mm_xor_si128(r[3], _mm_setr_epi32((int)cv[4], (int)cv[5],
                                            (int)cv[6], (int)cv[7]));
    _mm_storeu_si128((__m128i *)(void *)lo, o0);
    _mm_storeu_si128((__m128i *)(void *)hi, o1);
    for (i = 0; i < 4; i++) out[i] = lo[i];
    for (i = 0; i < 4; i++) out[4 + i] = hi[i];
    _mm_storeu_si128((__m128i *)(void *)lo, o2);
    _mm_storeu_si128((__m128i *)(void *)hi, o3);
    for (i = 0; i < 4; i++) out[8 + i] = lo[i];
    for (i = 0; i < 4; i++) out[12 + i] = hi[i];
}

/* ---------------- BLAKE3: 8 root blocks at once (AVX2) ---------------- */

static __m256i a3_rot16_v(__m256i x) {
    return _mm256_shuffle_epi8(x, _mm256_loadu_si256((const __m256i *)(const void *)a3_rot16b8));
}
static __m256i a3_rot8_v(__m256i x) {
    return _mm256_shuffle_epi8(x, _mm256_loadu_si256((const __m256i *)(const void *)a3_rot8b8));
}
static __m256i a3_rotv(__m256i x, int n) {
    return _mm256_or_si256(_mm256_srli_epi32(x, n),
                           _mm256_slli_epi32(x, 32 - n));
}

static void a3_g8(__m256i *a, __m256i *b, __m256i *c, __m256i *d,
                  __m256i mx, __m256i my) {
    *a = _mm256_add_epi32(_mm256_add_epi32(*a, *b), mx);
    *d = a3_rot16_v(_mm256_xor_si256(*d, *a));
    *c = _mm256_add_epi32(*c, *d);
    *b = a3_rotv(_mm256_xor_si256(*b, *c), 12);
    *a = _mm256_add_epi32(_mm256_add_epi32(*a, *b), my);
    *d = a3_rot8_v(_mm256_xor_si256(*d, *a));
    *c = _mm256_add_epi32(*c, *d);
    *b = a3_rotv(_mm256_xor_si256(*b, *c), 7);
}

/* One BLAKE3 round over 16 lane-vectors (S[i] = word i of each of the 8
 * blocks; same message block in all lanes). */
static void a3_round8(__m256i s[16], const __m256i m[16]) {
    a3_g8(&s[0], &s[4], &s[8], &s[12], m[0], m[1]);
    a3_g8(&s[1], &s[5], &s[9], &s[13], m[2], m[3]);
    a3_g8(&s[2], &s[6], &s[10], &s[14], m[4], m[5]);
    a3_g8(&s[3], &s[7], &s[11], &s[15], m[6], m[7]);
    a3_g8(&s[0], &s[5], &s[10], &s[15], m[8], m[9]);
    a3_g8(&s[1], &s[6], &s[11], &s[12], m[10], m[11]);
    a3_g8(&s[2], &s[7], &s[8], &s[13], m[12], m[13]);
    a3_g8(&s[3], &s[4], &s[9], &s[14], m[14], m[15]);
}

/* Write N consecutive root output blocks (N*64 bytes), N in 1..8. Same
 * computation as root8 (all 8 lanes); lanes >= N are computed but not
 * stored (no output overrun). Used to batch XOF tails: e.g. the 784-byte
 * signature squeeze = root8 (512) + root8-tail(4) (256) + one single
 * block (16). Byte-identical to N single compressions with counters
 * ob..ob+N-1 (KATs + primitives_test enforce). */
void rmdq_blake3_root8_tail_avx2(unsigned char *out, int nblocks,
                                 const unsigned cv[8],
                                 const unsigned block[16], unsigned ob,
                                 unsigned blen, unsigned flags) {
    __m256i s[16], m[16], t8;
    unsigned mm[16], t[16], tmp[16][8];
    int i, rr, j;
    for (i = 0; i < 8; i++) s[i] = _mm256_set1_epi32((int)cv[i]);
    for (i = 0; i < 8; i++) s[8 + i] = _mm256_set1_epi32((int)a3_iv[i]);
    s[12] = _mm256_setr_epi32((int)ob, (int)(ob + 1u), (int)(ob + 2u),
                              (int)(ob + 3u), (int)(ob + 4u), (int)(ob + 5u),
                              (int)(ob + 6u), (int)(ob + 7u));
    s[13] = _mm256_setzero_si256();
    s[14] = _mm256_set1_epi32((int)blen);
    s[15] = _mm256_set1_epi32((int)flags);
    for (i = 0; i < 16; i++) mm[i] = block[i];
    for (rr = 0; rr < 7; rr++) {
        for (i = 0; i < 16; i++) m[i] = _mm256_set1_epi32((int)mm[i]);
        a3_round8(s, m);
        if (rr < 6) {
            for (i = 0; i < 16; i++) t[i] = mm[a3_perm[i]];
            for (i = 0; i < 16; i++) mm[i] = t[i];
        }
    }
    for (i = 0; i < 16; i++) {
        t8 = (i < 8) ? _mm256_xor_si256(s[i], s[i + 8])
                     : _mm256_xor_si256(s[i], _mm256_set1_epi32((int)cv[i - 8]));
        _mm256_storeu_si256((__m256i *)(void *)tmp[i], t8);
    }
    for (j = 0; j < nblocks && j < 8; j++)
        for (i = 0; i < 16; i++)
            a3_store32(out + 64 * j + 4 * i, tmp[i][j]);
}

/* Write 8 consecutive root output blocks (512 bytes). cv/block/blen/flags
 * describe the root node; lane j uses counter ob+j. */
void rmdq_blake3_root8_avx2(unsigned char *out, const unsigned cv[8],
                            const unsigned block[16], unsigned ob,
                            unsigned blen, unsigned flags) {
    rmdq_blake3_root8_tail_avx2(out, 8, cv, block, ob, blen, flags);
}

#endif /* __AVX2__ */
