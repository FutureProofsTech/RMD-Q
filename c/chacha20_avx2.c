/* AVX2 backend for the K5 ChaCha20 keystream. x86-64 only.
 *
 * Entire file is inside #ifdef __AVX2__ (empty TU otherwise), compiled
 * with -mavx2 (see Makefile). chacha20.c calls the kernel when __AVX2__
 * is defined; other platforms keep the portable C90 path. All ops are
 * data-independent integer SIMD.
 *
 * Kernel: rmdq_chacha20_blocks8_avx2 -- 8 blocks at once (one 32-bit
 * lane per block; shared key/nonce; counter..counter+7). Covers the
 * 512-byte rmdq_prf_stream squeezes (matrix sampling). Byte-exactness is
 * enforced by the KATs and c/primitives_test.c.
 */
#ifdef __AVX2__
#include <immintrin.h>

static unsigned cc_load32(const unsigned char *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static void cc_store32(unsigned char *p, unsigned w) {
    p[0] = (unsigned char)(w & 0xFFu);
    p[1] = (unsigned char)((w >> 8) & 0xFFu);
    p[2] = (unsigned char)((w >> 16) & 0xFFu);
    p[3] = (unsigned char)((w >> 24) & 0xFFu);
}

static const unsigned char cc_rot16b8[32] = {
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
};
static const unsigned char cc_rot8b8[32] = {
    3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14
};

static __m256i cc_rotl8(__m256i x, int n) {
    return _mm256_or_si256(_mm256_slli_epi32(x, n),
                           _mm256_srli_epi32(x, 32 - n));
}
static __m256i cc_rotl16_v(__m256i x) {
    return _mm256_shuffle_epi8(x, _mm256_loadu_si256((const __m256i *)(const void *)cc_rot16b8));
}
static __m256i cc_rotl8_v(__m256i x) {
    return _mm256_shuffle_epi8(x, _mm256_loadu_si256((const __m256i *)(const void *)cc_rot8b8));
}

static void cc_qr8(__m256i s[16], int a, int b, int c, int d) {
    s[a] = _mm256_add_epi32(s[a], s[b]);
    s[d] = cc_rotl16_v(_mm256_xor_si256(s[d], s[a]));
    s[c] = _mm256_add_epi32(s[c], s[d]);
    s[b] = cc_rotl8(_mm256_xor_si256(s[b], s[c]), 12);
    s[a] = _mm256_add_epi32(s[a], s[b]);
    s[d] = cc_rotl8_v(_mm256_xor_si256(s[d], s[a]));
    s[c] = _mm256_add_epi32(s[c], s[d]);
    s[b] = cc_rotl8(_mm256_xor_si256(s[b], s[c]), 7);
}

/* 8 consecutive ChaCha20 keystream blocks (512 bytes) at counter..counter+7. */
void rmdq_chacha20_blocks8_avx2(unsigned char *out,
                                const unsigned char key[32],
                                const unsigned char nonce[12],
                                unsigned counter) {
    __m256i s[16], x[16];
    unsigned tmp[16][8];
    int i, r, j;
    s[0] = _mm256_set1_epi32((int)0x61707865u);
    s[1] = _mm256_set1_epi32((int)0x3320646Eu);
    s[2] = _mm256_set1_epi32((int)0x79622D32u);
    s[3] = _mm256_set1_epi32((int)0x6B206574u);
    for (i = 0; i < 8; i++)
        s[4 + i] = _mm256_set1_epi32((int)cc_load32(key + 4 * i));
    s[12] = _mm256_setr_epi32((int)counter, (int)(counter + 1u),
                              (int)(counter + 2u), (int)(counter + 3u),
                              (int)(counter + 4u), (int)(counter + 5u),
                              (int)(counter + 6u), (int)(counter + 7u));
    for (i = 0; i < 3; i++)
        s[13 + i] = _mm256_set1_epi32((int)cc_load32(nonce + 4 * i));
    for (i = 0; i < 16; i++) x[i] = s[i];
    for (r = 0; r < 10; r++) {
        cc_qr8(x, 0, 4, 8, 12);
        cc_qr8(x, 1, 5, 9, 13);
        cc_qr8(x, 2, 6, 10, 14);
        cc_qr8(x, 3, 7, 11, 15);
        cc_qr8(x, 0, 5, 10, 15);
        cc_qr8(x, 1, 6, 11, 12);
        cc_qr8(x, 2, 7, 8, 13);
        cc_qr8(x, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++)
        _mm256_storeu_si256((__m256i *)(void *)tmp[i],
                            _mm256_add_epi32(x[i], s[i]));
    for (j = 0; j < 8; j++)
        for (i = 0; i < 16; i++)
            cc_store32(out + 64 * j + 4 * i, tmp[i][j]);
}
#endif /* __AVX2__ */
