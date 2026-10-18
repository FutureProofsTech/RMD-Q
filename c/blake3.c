/* BLAKE3 (unkeyed) one-shot hash + XOF. Portable C90, constant-time
 * (no data-dependent branches or table lookups; all indices fixed).
 * Reference model: ref/rmdq_primitives.py (validated against the
 * official blake3 package + canonical vectors); cross-checked by
 * c/primitives_test.c. One-shot only; inputs are caller-resident.
 */
#include <string.h>
#include "blake3.h"
#include "chacha20.h"

#ifdef __AVX2__
/* AVX2 twins (c/blake3_avx2.c, compiled with -mavx2 on x86_64 only):
 * byte-identical outputs, data-independent integer SIMD. See that file
 * for the kernel design and the parity argument (KATs + primitives_test). */
void rmdq_blake3_compress_avx2(unsigned out[16], const unsigned cv[8],
                               const unsigned block[16], unsigned counter,
                               unsigned blen, unsigned flags);
void rmdq_blake3_root8_avx2(unsigned char *out, const unsigned cv[8],
                            const unsigned block[16], unsigned ob,
                            unsigned blen, unsigned flags);
void rmdq_blake3_root8_tail_avx2(unsigned char *out, int nblocks,
                                 const unsigned cv[8],
                                 const unsigned block[16], unsigned ob,
                                 unsigned blen, unsigned flags);
#endif

static const unsigned b3_iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};
#ifndef __AVX2__
static const unsigned char b3_perm[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};
#endif

#define B3_CHUNK_START 1u
#define B3_CHUNK_END   2u
#define B3_PARENT      4u
#define B3_ROOT        8u

#ifndef __AVX2__
static unsigned b3_rotr(unsigned x, int n) {
    return (x >> n) | (x << (32 - n));
}
#endif

static unsigned b3_load32(const unsigned char *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static void b3_store32(unsigned char *p, unsigned w) {
    p[0] = (unsigned char)(w & 0xFFu);
    p[1] = (unsigned char)((w >> 8) & 0xFFu);
    p[2] = (unsigned char)((w >> 16) & 0xFFu);
    p[3] = (unsigned char)((w >> 24) & 0xFFu);
}

#ifndef __AVX2__
static void b3_g(unsigned s[16], int a, int b, int c, int d,
                 unsigned mx, unsigned my) {
    s[a] = s[a] + s[b] + mx;
    s[d] = b3_rotr(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my;
    s[d] = b3_rotr(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr(s[b] ^ s[c], 7);
}

static void b3_round(unsigned s[16], const unsigned m[16]) {
    b3_g(s, 0, 4, 8, 12, m[0], m[1]);
    b3_g(s, 1, 5, 9, 13, m[2], m[3]);
    b3_g(s, 2, 6, 10, 14, m[4], m[5]);
    b3_g(s, 3, 7, 11, 15, m[6], m[7]);
    b3_g(s, 0, 5, 10, 15, m[8], m[9]);
    b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    b3_g(s, 2, 7, 8, 13, m[12], m[13]);
    b3_g(s, 3, 4, 9, 14, m[14], m[15]);
}
#endif

static void b3_compress(unsigned out[16], const unsigned cv[8],
                        const unsigned block[16], unsigned counter,
                        unsigned blen, unsigned flags) {
#ifdef __AVX2__
    rmdq_blake3_compress_avx2(out, cv, block, counter, blen, flags);
#else
    unsigned s[16], m[16], t[16];
    int i, r;
    for (i = 0; i < 8; i++) s[i] = cv[i];
    s[8] = b3_iv[0]; s[9] = b3_iv[1]; s[10] = b3_iv[2]; s[11] = b3_iv[3];
    s[12] = counter; s[13] = 0u; s[14] = blen; s[15] = flags;
    for (i = 0; i < 16; i++) m[i] = block[i];
    for (r = 0; r < 7; r++) {
        b3_round(s, m);
        if (r < 6) {
            for (i = 0; i < 16; i++) t[i] = m[b3_perm[i]];
            for (i = 0; i < 16; i++) m[i] = t[i];
        }
    }
    for (i = 0; i < 8; i++) {
        out[i] = s[i] ^ s[i + 8];
        out[i + 8] = s[i + 8] ^ cv[i];
    }
#endif
}

/* Read one 64-byte block of the virtual stream a(la)||b(lb) at absolute
 * position pos, zero-padded past la+lb. */
static void b3_block_words(unsigned w[16], const unsigned char *a,
                           unsigned long la, const unsigned char *b,
                           unsigned long lb, unsigned long pos) {
    unsigned char buf[64];
    unsigned long i = 0, n;
    memset(buf, 0, 64u);
    if (pos < la) {
        n = la - pos;
        if (n > 64u) n = 64u;
        memcpy(buf, a + pos, n);
        i = n;
    }
    if (i < 64u) {
        unsigned long q = pos + i;
        unsigned long bpos = (q > la) ? (q - la) : 0u;
        if (bpos < lb) {
            n = lb - bpos;
            if (n > 64u - i) n = 64u - i;
            memcpy(buf + i, b + bpos, n);
        }
    }
    for (i = 0; i < 16u; i++) w[i] = b3_load32(buf + 4 * i);
}

/* Last-block node of a (possibly partial) chunk at absolute position
 * start; chunk spans [start, start+clen). */
static void b3_chunk_node(const unsigned char *a, unsigned long la,
                          const unsigned char *b, unsigned long lb,
                          unsigned long start, unsigned long clen,
                          unsigned counter, unsigned cv_in[8],
                          unsigned block[16], unsigned *blen,
                          unsigned *flags) {
    unsigned long nblocks = (clen + 63) / 64, j;
    unsigned cv[8], tmp[16];
    int i;
    if (nblocks == 0) nblocks = 1;
    for (i = 0; i < 8; i++) cv[i] = b3_iv[i];
    for (j = 0; j < nblocks; j++) {
        unsigned long off = 64 * j;
        unsigned long bl = (clen - off < 64) ? clen - off : 64;
        unsigned f = (j == 0 ? B3_CHUNK_START : 0u) |
                     (j == nblocks - 1 ? B3_CHUNK_END : 0u);
        b3_block_words(block, a, la, b, lb, start + off);
        if (j == nblocks - 1) {
            for (i = 0; i < 8; i++) cv_in[i] = cv[i];
            *blen = (unsigned)bl;
            *flags = f;
            return;
        }
        b3_compress(tmp, cv, block, counter, 64u, f);
        for (i = 0; i < 8; i++) cv[i] = tmp[i];
    }
}

/* cv of a complete subtree of `len` bytes starting at absolute position
 * `start` (chunk-aligned); iterative tree rule: left = largest power of
 * two strictly below the chunk count. */
static void b3_sub_cv(const unsigned char *a, unsigned long la,
                      const unsigned char *b, unsigned long lb,
                      unsigned long start, unsigned long len,
                      unsigned cv_out[8]) {
    unsigned long count = (len + 1023) / 1024;
    if (count == 0) count = 1;
    if (count == 1) {
        unsigned cv_in[8], block[16], out[16], blen = 0, flags = 0;
        int i;
        b3_chunk_node(a, la, b, lb, start, len, (unsigned)(start / 1024),
                      cv_in, block, &blen, &flags);
        b3_compress(out, cv_in, block, (unsigned)(start / 1024), blen, flags);
        for (i = 0; i < 8; i++) cv_out[i] = out[i];
        return;
    }
    {
        unsigned long left = 1;
        unsigned l[8], r[8], block[16], out[16];
        int i;
        while (left * 2 < count) left *= 2;
        b3_sub_cv(a, la, b, lb, start, left * 1024, l);
        b3_sub_cv(a, la, b, lb, start + left * 1024, len - left * 1024, r);
        for (i = 0; i < 8; i++) { block[i] = l[i]; block[8 + i] = r[i]; }
        b3_compress(out, b3_iv, block, 0u, 64u, B3_PARENT);
        for (i = 0; i < 8; i++) cv_out[i] = out[i];
    }
}

static void b3_xof2(unsigned char *out, unsigned long outlen,
                    const unsigned char *a, unsigned long la,
                    const unsigned char *b, unsigned long lb) {
    unsigned long total = la + lb, count = (total + 1023) / 1024;
    unsigned cv_in[8], block[16], words[16], blen = 64, flags = 0;
    unsigned char tmp[64];
    unsigned long pos = 0;
    unsigned ob = 0;
    int i;
    if (count == 0) count = 1;
    if (count == 1) {
        b3_chunk_node(a, la, b, lb, 0, total, 0u, cv_in, block, &blen, &flags);
        flags |= B3_ROOT;
    } else {
        unsigned long left = 1;
        unsigned l[8], r[8];
        while (left * 2 < count) left *= 2;
        b3_sub_cv(a, la, b, lb, 0, left * 1024, l);
        b3_sub_cv(a, la, b, lb, left * 1024, total - left * 1024, r);
        for (i = 0; i < 8; i++) { block[i] = l[i]; block[8 + i] = r[i]; }
        for (i = 0; i < 8; i++) cv_in[i] = b3_iv[i];
        blen = 64;
        flags = B3_PARENT | B3_ROOT;
    }
    while (pos < outlen) {
        unsigned long take = outlen - pos, k;
#ifdef __AVX2__
        if (take >= 512u) {
            rmdq_blake3_root8_avx2(out + pos, cv_in, block, ob, blen, flags);
            pos += 512u;
            ob += 8u;
            continue;
        }
        if (take >= 256u) {
            /* K15 tail batching: 4..7 whole blocks in one 8-lane pass
             * (lanes >= nblocks computed but not stored). */
            unsigned long nb = take / 64u;
            rmdq_blake3_root8_tail_avx2(out + pos, (int)nb, cv_in, block,
                                        ob, blen, flags);
            pos += nb * 64u;
            ob += (unsigned)nb;
            continue;
        }
#endif
        b3_compress(words, cv_in, block, ob, blen, flags);
        for (i = 0; i < 16; i++) b3_store32(tmp + 4 * i, words[i]);
        if (take > 64) take = 64;
        for (k = 0; k < take; k++) out[pos + k] = tmp[k];
        pos += take;
        ob++;
    }
}

void rmdq_blake3_xof(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen) {
    b3_xof2(out, outlen, in, inlen, (const unsigned char *)0, 0);
}

void rmdq_blake3(unsigned char *out32, const unsigned char *in,
                 unsigned long inlen) {
    rmdq_blake3_xof(out32, 32, in, inlen);
}

void rmdq_prf_stream(unsigned char *out, unsigned long outlen,
                     const unsigned char *in, unsigned long inlen) {
    static const unsigned char pfx[8] = {
        'R', 'M', 'D', 'Q', '-', 'p', 'r', 'f'
    };
    unsigned char key[32];
    static unsigned char zero_nonce[12] = { 0 };
    b3_xof2(key, 32, pfx, 8, in, inlen);
    rmdq_chacha20_keystream(out, outlen, key, zero_nonce, 0u);
}
