/* ChaCha20 (RFC 8439) keystream. Portable C90, constant-time (no
 * data-dependent branches; fixed 10 double rounds; 32-bit lanes).
 * Validated against RFC 8439 2.3.2 and OpenSSL (ref model selftest +
 * c/primitives_test.c cross-check).
 */
#include "chacha20.h"

#ifdef __AVX2__
/* AVX2 twins (c/chacha20_avx2.c, compiled with -mavx2 on x86_64 only):
 * 8 blocks (512 B) and 16 blocks (1024 B) at once, byte-identical
 * keystream; parity enforced by the KATs and c/primitives_test.c. */
void rmdq_chacha20_blocks8_avx2(unsigned char *out,
                                const unsigned char key[32],
                                const unsigned char nonce[12],
                                unsigned counter);
void rmdq_chacha20_blocks16_avx2(unsigned char *out,
                                 const unsigned char key[32],
                                 const unsigned char nonce[12],
                                 unsigned counter);
#endif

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

static unsigned cc_rotl(unsigned x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void cc_qr(unsigned s[16], int a, int b, int c, int d) {
    s[a] = s[a] + s[b];
    s[d] = cc_rotl(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = cc_rotl(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b];
    s[d] = cc_rotl(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = cc_rotl(s[b] ^ s[c], 7);
}

void rmdq_chacha20_keystream(unsigned char *out, unsigned long outlen,
                             const unsigned char key[32],
                             const unsigned char nonce[12],
                             unsigned counter) {
    unsigned st[16];
    unsigned long pos = 0;
    int i, r;
    st[0] = 0x61707865u;
    st[1] = 0x3320646Eu;
    st[2] = 0x79622D32u;
    st[3] = 0x6B206574u;
    for (i = 0; i < 8; i++) st[4 + i] = cc_load32(key + 4 * i);
    st[12] = counter;
    for (i = 0; i < 3; i++) st[13 + i] = cc_load32(nonce + 4 * i);
#ifdef __AVX2__
    while (outlen - pos >= 1024u) {
        rmdq_chacha20_blocks16_avx2(out + pos, key, nonce, st[12]);
        pos += 1024u;
        st[12] = st[12] + 16u;
    }
    if (outlen - pos >= 768u) {
        /* K15: 768 B (the 3*N PRF stream) is the dominant length. One
         * 16-block batch into scratch beats 512 B + tail (two kernel
         * calls) by ~25% on that path; the waste beyond `take` is never
         * observable (byte-identical output, counter advanced by the
         * consumed whole blocks exactly like the tail path below). */
        unsigned char scratch[1024];
        unsigned long take = outlen - pos, k;
        rmdq_chacha20_blocks16_avx2(scratch, key, nonce, st[12]);
        for (k = 0; k < take; k++) out[pos + k] = scratch[k];
        pos = outlen;
        st[12] = st[12] + (unsigned)((take + 63u) / 64u);
    }
    while (outlen - pos >= 512u) {
        rmdq_chacha20_blocks8_avx2(out + pos, key, nonce, st[12]);
        pos += 512u;
        st[12] = st[12] + 8u;
    }
    if (outlen - pos >= 256u) {
        /* tail >= 4 blocks: one 8-block batch into scratch beats scalar;
         * wasted blocks are never observable (byte-identical output). */
        unsigned char scratch[512];
        unsigned long take = outlen - pos, k;
        rmdq_chacha20_blocks8_avx2(scratch, key, nonce, st[12]);
        for (k = 0; k < take; k++) out[pos + k] = scratch[k];
        pos = outlen;
        st[12] = st[12] + (unsigned)((take + 63u) / 64u);
    }
#endif
    while (pos < outlen) {
        unsigned x[16];
        unsigned char block[64];
        unsigned long take = outlen - pos, k;
        for (i = 0; i < 16; i++) x[i] = st[i];
        for (r = 0; r < 10; r++) {
            cc_qr(x, 0, 4, 8, 12);
            cc_qr(x, 1, 5, 9, 13);
            cc_qr(x, 2, 6, 10, 14);
            cc_qr(x, 3, 7, 11, 15);
            cc_qr(x, 0, 5, 10, 15);
            cc_qr(x, 1, 6, 11, 12);
            cc_qr(x, 2, 7, 8, 13);
            cc_qr(x, 3, 4, 9, 14);
        }
        for (i = 0; i < 16; i++) cc_store32(block + 4 * i, x[i] + st[i]);
        if (take > 64) take = 64;
        for (k = 0; k < take; k++) out[pos + k] = block[k];
        pos += take;
        st[12] = st[12] + 1u;
    }
}
